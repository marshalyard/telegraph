//! A stationmaster for the tests of components, which holds whatever the test says, a stand-in for
//! any other server that they follow, such as signalbox, and one where users of applications sign in.
//! Only with the feature `testing`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use http::{Request, StatusCode};
use http_body_util::Either;
use hyper::body::Incoming;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::connection::{Claim, Feed, Id, Item, Times, CONNECT, REPORT};
use crate::deletion;
use crate::guard::{component, item_id, Entry};
use crate::identity::{take, Identity, Key, Name, Signer, Signers, SHORT};
use crate::issuer::Issuer;
use crate::outside::Origin;
use crate::server::{answer, read, serve};

/// Much shorter than in use, so that tests do not wait.
pub const TIMES: Times = Times {
    heartbeat: Duration::from_millis(50),
    silence: Duration::from_millis(600),
    retry: Duration::from_millis(100),
    reconnect: (Duration::from_millis(5), Duration::from_millis(40)),
};

/// Ends what serves, when dropped.
struct Serving(JoinHandle<()>);

impl Drop for Serving {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// It stops when dropped.
pub struct Stationmaster {
    folder: PathBuf,
    pub identity: Identity,
    pub feed: Feed,
    pub address: String,
    revision: u64,
    _serving: Serving,
}

impl Stationmaster {
    /// Serves the component called `name`, which has its key in `storage`. One is made if there is
    /// none. Keys of others are in `folder`.
    pub async fn new(name: &str, storage: &Path, folder: &Path, times: Times) -> Self {
        let server = Followed::new("stationmaster", name, storage, folder, times).await;
        Self {
            folder: folder.into(),
            identity: server.identity,
            feed: server.feed,
            address: server.address,
            revision: 0,
            _serving: server._serving,
        }
    }

    /// Someone with a key, which stationmaster only knows once it is [set](Self::set).
    pub fn identity(&self, name: &str) -> Identity {
        identity(&self.folder, name)
    }

    pub fn set(&mut self, name: &str, entry: &Entry) {
        self.revision += 1;
        let item = entry.item(&name.parse().unwrap(), self.revision).unwrap();
        self.feed.set(item).unwrap();
    }

    pub fn remove(&mut self, name: &str) {
        self.revision += 1;
        let id = item_id(&name.parse().unwrap());
        self.feed.remove(&id, self.revision).unwrap();
    }

    /// Tells the component that this tenant was deleted.
    pub fn delete_tenant(&mut self, tenant: &str) {
        self.revision += 1;
        let item = deletion::item(tenant, self.revision).unwrap();
        self.feed.set(item).unwrap();
    }

    /// Waits until the component has dealt with every change.
    pub async fn settled(&self) {
        heard(&self.feed, self.revision).await;
    }
}

/// A server that a component follows, which says whatever the test says. It stops when dropped.
pub struct Followed {
    pub identity: Identity,
    pub feed: Feed,
    pub address: String,
    revision: u64,
    _serving: Serving,
}

impl Followed {
    /// `server`, such as `signalbox`, followed by the component called `name`, which has its key in
    /// `storage`. One is made if there is none. The server's own is in `folder`.
    pub async fn new(
        server: &str,
        name: &str,
        storage: &Path,
        folder: &Path,
        times: Times,
    ) -> Self {
        let own = component(server).unwrap();
        let identity = self::identity(folder, own.as_str());
        let to = component(name).unwrap();
        std::fs::create_dir_all(storage).unwrap();
        let key = Key::open(&storage.join("identity.key")).unwrap();
        let signers = Arc::new(Signers::new([Signer {
            name: to.clone(),
            key: key.public().clone(),
            speaks_for: Vec::new(),
            longest: SHORT,
        }]));
        let now = Claim {
            identity: "test".into(),
            revision: 0,
        };
        let feed = Feed::new(to, identity.key.clone(), now, Vec::new(), times);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let handler = feed.clone();
        let handle = move |mut request: Request<Incoming>| {
            let (feed, signers, own) = (handler.clone(), signers.clone(), own.clone());
            async move {
                let token = take(request.headers_mut(), false).unwrap_or_default();
                if signers.check(&token, &own).is_err() {
                    return answer(StatusCode::UNAUTHORIZED, "").map(Either::Left);
                }
                match request.uri().path() {
                    CONNECT => feed.connect(request.uri().query()).map(Either::Right),
                    REPORT => match read(request.into_body(), 1 << 20, SHORT).await {
                        Ok(body) => feed.report(&body).map(Either::Left),
                        Err(refusal) => refusal.map(Either::Left),
                    },
                    _ => answer(StatusCode::NOT_FOUND, "").map(Either::Left),
                }
            }
        };
        Self {
            identity,
            feed,
            address,
            revision: 0,
            _serving: Serving(tokio::spawn(serve(
                listener,
                8,
                std::future::pending(),
                handle,
            ))),
        }
    }

    pub fn set(&mut self, kind: &str, name: &str, spec: Value) {
        self.revision += 1;
        let item = Item {
            id: id(kind, name),
            revision: self.revision,
            spec,
        };
        self.feed.set(item).unwrap();
    }

    pub fn remove(&mut self, kind: &str, name: &str) {
        self.revision += 1;
        self.feed.remove(&id(kind, name), self.revision).unwrap();
    }

    /// Waits until the component has heard every change. What it refuses or still works on is then in
    /// `feed.seen()`.
    pub async fn settled(&self) {
        heard(&self.feed, self.revision).await;
    }
}

fn id(kind: &str, name: &str) -> Id {
    Id {
        kind: kind.into(),
        name: name.into(),
    }
}

async fn heard(feed: &Feed, revision: u64) {
    let start = Instant::now();
    while feed.seen().revision != Some(revision) {
        let within = Duration::from_secs(60);
        assert!(start.elapsed() < within, "the component never followed");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

fn identity(folder: &Path, name: &str) -> Identity {
    let name: Name = name.parse().unwrap();
    let file = folder.join(name.as_str().replace([':', '/'], "-"));
    let key = Arc::new(Key::open(&file).unwrap());
    Identity { name, key }
}

/// What stationmaster says of someone who signs, also for these components and kinds.
pub fn signs(who: &Identity, speaks_for: &[(&str, &str)]) -> Entry {
    let speaks_for = speaks_for
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()));
    Entry {
        signer: Some(Signer {
            name: who.name.clone(),
            key: who.key.public().clone(),
            speaks_for: speaks_for.collect(),
            longest: SHORT,
        }),
        ..Entry::default()
    }
}

/// Where users of an application sign in. It stops when dropped.
pub struct Provider {
    pub issuer: Issuer,
    folder: PathBuf,
    /// The newest is last, and signs.
    keys: Arc<Mutex<Vec<(String, Key)>>>,
    down: Arc<AtomicBool>,
    asked: Arc<AtomicUsize>,
    _serving: Serving,
}

impl Provider {
    /// Its keys are kept in `folder`.
    pub async fn new(folder: &Path) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let keys = Arc::new(Mutex::new(Vec::new()));
        let down = Arc::new(AtomicBool::new(false));
        let asked = Arc::new(AtomicUsize::new(0));
        let about = json!({ "issuer": url, "jwks_uri": format!("{url}/keys") }).to_string();
        let (known, away, count) = (keys.clone(), down.clone(), asked.clone());
        let handle = move |request: Request<Incoming>| {
            let found = match request.uri().path() {
                _ if away.load(Ordering::SeqCst) => None,
                "/.well-known/openid-configuration" => Some(about.clone()),
                "/keys" => {
                    count.fetch_add(1, Ordering::SeqCst);
                    Some(published(&known.lock().unwrap()))
                }
                _ => None,
            };
            let answer = match found {
                Some(document) => answer(StatusCode::OK, &document),
                None => answer(StatusCode::SERVICE_UNAVAILABLE, ""),
            };
            async { answer }
        };
        let stop = std::future::pending();
        let provider = Self {
            issuer: url.parse().unwrap(),
            folder: folder.into(),
            keys,
            down,
            asked,
            _serving: Serving(tokio::spawn(serve(listener, 64, stop, handle))),
        };
        provider.rotate();
        provider
    }

    /// Where it is, which has to be allowed, as it is not on the public internet.
    pub fn origin(&self) -> Origin {
        self.issuer.origin().unwrap()
    }

    /// Signs with a new key from now on, and no longer publishes the old ones.
    pub fn rotate(&self) {
        let mut keys = self.keys.lock().unwrap();
        let next = keys.last().map_or(0, |(id, _): &(String, Key)| {
            id.parse::<usize>().unwrap() + 1
        });
        let port = self.issuer.as_str().rsplit(':').next().unwrap();
        let file = self.folder.join(format!("provider-{port}-{next}"));
        *keys = vec![(next.to_string(), Key::open(&file).unwrap())];
    }

    pub fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::SeqCst);
    }

    /// How often its keys were fetched.
    pub fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }

    /// A token that is valid for an hour, unless `claims` say otherwise. Those that are null are left out.
    pub fn token(&self, claims: Value) -> String {
        let id = self.keys.lock().unwrap().last().unwrap().0.clone();
        self.sign(&json!({ "alg": "EdDSA", "typ": "JWT", "kid": id }), claims)
    }

    /// The same, with this header.
    pub fn sign(&self, header: &Value, claims: Value) -> String {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let mut all = json!({ "iss": self.issuer.as_str(), "exp": now.as_secs() + 3600 });
        let all = all.as_object_mut().unwrap();
        all.extend(claims.as_object().unwrap().clone());
        all.retain(|_, value| !value.is_null());
        let all = serde_json::to_string(all).unwrap();
        let content = format!(
            "{}.{}",
            base64(header.to_string().as_bytes()),
            base64(all.as_bytes())
        );
        let keys = self.keys.lock().unwrap();
        let signature = keys.last().unwrap().1.sign(content.as_bytes());
        format!("{content}.{signature}")
    }
}

fn published(keys: &[(String, Key)]) -> String {
    let keys = keys.iter().map(|(id, key)| {
        let x = base64(&key.public().bytes());
        json!({ "kty": "OKP", "crv": "Ed25519", "use": "sig", "kid": id, "x": x })
    });
    json!({ "keys": keys.collect::<Vec<_>>() }).to_string()
}

/// As tokens have it: for addresses, and without padding.
fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::new();
    for three in bytes.chunks(3) {
        let byte = |at: usize| u32::from(three.get(at).copied().unwrap_or(0));
        let bits = byte(0) << 16 | byte(1) << 8 | byte(2);
        for digit in 0..=three.len() {
            text.push(DIGITS[(bits >> (18 - 6 * digit) & 63) as usize].into());
        }
    }
    text
}
