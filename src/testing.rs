//! A stationmaster for the tests of components, which holds whatever the test says. Only with the
//! feature `testing`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::{Request, StatusCode};
use http_body_util::Either;
use hyper::body::Incoming;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::connection::{Claim, Feed, Times, CONNECT, REPORT};
use crate::guard::{component, item_id, Entry};
use crate::identity::{take, Identity, Key, Name, Signer, Signers, SHORT};
use crate::server::{answer, read, serve};

/// Much shorter than in use, so that tests do not wait.
pub const TIMES: Times = Times {
    heartbeat: Duration::from_millis(50),
    silence: Duration::from_millis(600),
    retry: Duration::from_millis(100),
    reconnect: (Duration::from_millis(5), Duration::from_millis(40)),
};

/// It stops when dropped.
pub struct Stationmaster {
    folder: PathBuf,
    pub identity: Identity,
    pub feed: Feed,
    pub address: String,
    revision: u64,
    serving: JoinHandle<()>,
}

impl Stationmaster {
    /// Serves the component called `name`, which has its key in `storage`. One is made if there is
    /// none. Keys of others are in `folder`.
    pub async fn new(name: &str, storage: &Path, folder: &Path, times: Times) -> Self {
        let own = component("stationmaster").unwrap();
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
            folder: folder.into(),
            identity,
            feed,
            address,
            revision: 0,
            serving: tokio::spawn(serve(listener, 8, std::future::pending(), handle)),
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

    /// Waits until the component has dealt with every change.
    pub async fn settled(&self) {
        let start = Instant::now();
        while self.feed.seen().revision != Some(self.revision) {
            let within = Duration::from_secs(60);
            assert!(start.elapsed() < within, "the component never followed");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
}

impl Drop for Stationmaster {
    fn drop(&mut self) {
        self.serving.abort();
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
