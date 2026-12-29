//! The component's end.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::future::{pending, Future};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Method, Request, Response, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::time::{sleep_until, timeout, Instant};

use super::{
    digest, signed, Claim, Health, Id, Item, Message, Refusal, Report, Times, Usage, CONNECT,
    MAX_LINE, REPORT,
};
use crate::client::{self, Http};
use crate::files;
use crate::identity::{unguessable, Identity, Name, PublicKey};
use crate::trace::random;

/// For the server to answer; what follows a connection's head may take forever.
const ANSWER: Duration = Duration::from_secs(10);

/// The most totals in one report, so that no report is too large for the server.
const TOTALS: usize = 5_000;

/// More than a signature and a space take.
const SIGNATURE: usize = 100;

/// What a component does with its items. A change that is refused, with a reason, must leave what was
/// there before as it is. It is tried again from time to time, as the reason may pass.
///
/// Changes are made one after the other, and nothing is heard or reported meanwhile. So whatever may
/// take long, such as fetching, is only started here, and the answer is [`Progress::Working`].
pub trait Apply: Send {
    /// Called again with the same item while it is worked on, and with another one if that is wanted
    /// now. The last call counts, also if it is for what runs already.
    fn set(&mut self, item: &Item) -> impl Future<Output = Result<Progress, String>> + Send;

    /// Also called for an item that is still worked on and never ran, so that the work can be ended.
    fn remove(&mut self, id: &Id) -> impl Future<Output = Result<Progress, String>> + Send;

    /// Waits until the work on some item has ended, well or not, and says which. The change is then
    /// tried again at once. This is dropped and called again often, which must lose nothing, as with
    /// the `recv` of a channel.
    fn ended(&mut self) -> impl Future<Output = Id> + Send {
        pending()
    }
}

/// How far a change is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Progress {
    Done,
    /// What was there before goes on until it is done. The text is for a person, such as "fetching its
    /// code".
    Working(String),
}

/// The server to follow.
pub struct Server {
    /// Such as `https://signalbox:8070`.
    pub url: Uri,
    pub client: Http,
    /// Who this component is.
    pub identity: Identity,
    /// Who the server is, and the key that it signs with.
    pub name: Name,
    pub key: PublicKey,
    pub times: Times,
}

/// How the connection is doing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub connected: bool,
    /// Up to where the items are known. `None` if this component never had any from a server.
    pub revision: Option<u64>,
    pub refused: usize,
    /// How many changes are still worked on.
    pub working: usize,
    /// When the last connection ended. `None` before that, and while connected.
    pub lost: Option<std::time::Instant>,
    /// Why it is not connected.
    pub problem: Option<String>,
}

/// Holds the items of a component, on disk too, and keeps them the same as the server's.
pub struct Follower<A> {
    server: Server,
    path: PathBuf,
    apply: A,
    from: Option<Claim>,
    items: BTreeMap<Id, Held>,
    /// Whether the file is behind.
    unsaved: bool,
    /// Both with the reason. An item is in one of them at most.
    refused: BTreeMap<Id, String>,
    working: BTreeMap<Id, String>,
    retry_at: Instant,
    status: watch::Sender<Status>,
    telling: Option<Telling>,
}

/// What a component says of itself, besides its items.
struct Telling {
    health: Box<dyn Fn() -> Health + Send + Sync>,
    usage: Usage,
}

#[derive(Default, Serialize, Deserialize)]
struct Saved {
    from: Option<Claim>,
    items: Vec<Held>,
}

/// `running` differs from `wanted` while the component refuses the change or works on it.
#[derive(Clone, Serialize, Deserialize)]
struct Held {
    /// `None` when it should be removed.
    wanted: Option<Item>,
    running: Option<Item>,
}

impl<A: Apply> Follower<A> {
    /// Applies the items saved at `path`, without waiting for the server. The file is made if there is
    /// none, and is only readable by this user, as items can hold secrets.
    pub async fn open(server: Server, path: PathBuf, apply: A) -> io::Result<Self> {
        let saved = load(&path)?;
        let mut follower = Self {
            retry_at: Instant::now() + server.times.retry,
            server,
            path,
            apply,
            from: saved.from,
            items: BTreeMap::new(),
            unsaved: false,
            refused: BTreeMap::new(),
            working: BTreeMap::new(),
            status: watch::channel(Status::default()).0,
            telling: None,
        };
        for held in saved.items {
            follower.start(held).await;
        }
        follower.tell(None);
        Ok(follower)
    }

    /// Applies a saved item. Nothing runs yet, whatever ran before.
    async fn start(&mut self, held: Held) {
        let Some(id) = held.id() else { return };
        self.change(id.clone(), held.wanted.clone()).await;
        let runs = |held: &Held| held.running.is_some();
        if self.items.get(&id).is_some_and(runs) {
            return;
        }
        // It was refused, needs longer, or is being removed: go on with what there was.
        let Some(before) = held.running else { return };
        let mut again = held.wanted.is_none() || self.working.contains_key(&id);
        match self.apply.set(&before).await {
            Ok(Progress::Done) => {
                let wanted = held.wanted.clone();
                let running = Some(before);
                self.items.insert(id.clone(), Held { wanted, running });
            }
            // It is not there any more, so what is wanted now comes first.
            Ok(Progress::Working(what)) => {
                self.working.insert(id.clone(), what);
                again = true;
            }
            Err(reason) if !again => self.refuse(&id, reason),
            Err(_) => {}
        }
        if again {
            self.change(id, held.wanted).await;
        }
    }

    /// Also tells the server how this component is, and what was counted in `usage`, with each report.
    /// `health` is asked every time, and must not take long.
    pub fn telling(
        mut self,
        health: impl Fn() -> Health + Send + Sync + 'static,
        usage: Usage,
    ) -> Self {
        let health = Box::new(health);
        self.telling = Some(Telling { health, usage });
        self
    }

    pub fn status(&self) -> watch::Receiver<Status> {
        self.status.subscribe()
    }

    /// Follows the server until dropped.
    pub async fn run(mut self) {
        let (first, most) = self.server.times.reconnect;
        let mut wait = first;
        loop {
            let mut connected = false;
            let problem = self.follow(&mut connected).await;
            if connected {
                wait = first;
            }
            if self.status.borrow().problem.as_ref() != Some(&problem) {
                eprintln!("warning: not connected to {}: {problem}", self.server.url);
            }
            self.tell(Some(problem));
            // Between half and all of it, so that components do not all return at once.
            let part = (random() >> 11) as f64 / (1u64 << 53) as f64;
            let again = Instant::now() + wait.mul_f64(0.5 + part / 2.0);
            // Refusals can pass while the server is away.
            while Instant::now() < again {
                tokio::select! {
                    () = sleep_until(again.min(self.retry_at)) => {}
                    id = self.apply.ended() => {
                        self.try_again(id).await;
                    }
                }
                if Instant::now() >= self.retry_at {
                    self.retry().await;
                }
            }
            wait = most.min(wait * 2);
        }
    }

    /// One connection, until something goes wrong.
    async fn follow(&mut self, connected: &mut bool) -> String {
        match self.connection(connected).await {
            Ok(never) => match never {},
            Err(problem) => problem,
        }
    }

    async fn connection(
        &mut self,
        connected: &mut bool,
    ) -> Result<std::convert::Infallible, String> {
        let times = self.server.times;
        self.save().await?;
        let nonce = unguessable()?;
        let mut lines = Lines {
            body: self.connect(&nonce).await?.into_body(),
            read: BytesMut::new(),
            component: self.server.identity.name.clone(),
            key: self.server.key.clone(),
            nonce,
            count: 0,
        };
        let hello = timeout(times.silence, lines.next()).await;
        let Message::Hello { server, replaces } = hello.map_err(|_| "no greeting")?? else {
            return Err("it did not greet first".into());
        };
        self.check(&server, replaces.as_ref())?;
        if let Some(telling) = &self.telling {
            telling.usage.forget();
        }
        *connected = true;
        eprintln!("connected to {}", self.server.url);
        self.status.send_modify(|status| {
            status.connected = true;
            status.lost = None;
            status.problem = None;
        });
        // The number of the revision, and the items still to come.
        let mut list: Option<(u64, usize, Vec<Item>)> = None;
        // A server that replaces another must begin with all of its items.
        let mut only_list = self
            .from
            .as_ref()
            .is_none_or(|held| held.identity != server.identity || held.revision > server.revision);
        let mut heard = Instant::now();
        let mut report = Instant::now();
        loop {
            // Saving and reporting wait until all that has arrived is dealt with.
            let more = lines.has_one();
            if !more && list.is_none() && !only_list && Instant::now() >= report {
                self.save().await?;
                self.report().await?;
                report = Instant::now() + times.heartbeat;
            }
            let message = tokio::select! {
                biased;
                message = lines.next() => message?,
                () = sleep_until(heard + times.silence) => return Err("it went silent".into()),
                () = sleep_until(report), if list.is_none() && !only_list => continue,
                id = self.apply.ended() => {
                    if self.try_again(id).await {
                        report = Instant::now();
                    }
                    continue;
                }
                () = sleep_until(self.retry_at) => {
                    if self.retry().await {
                        report = Instant::now();
                    }
                    continue;
                }
            };
            heard = Instant::now();
            match message {
                Message::Alive {} => continue,
                Message::List { revision, count } if list.is_none() => {
                    list = Some((revision, count, Vec::new()));
                }
                Message::Set(item) => match &mut list {
                    Some((_, _, items)) => items.push(item),
                    None if !only_list => {
                        let revision = item.revision;
                        self.change(item.id.clone(), Some(item)).await;
                        self.reached(&server, revision);
                    }
                    None => return Err("it sent a change before the full list".into()),
                },
                Message::Remove { id, revision } if list.is_none() && !only_list => {
                    self.change(id, None).await;
                    self.reached(&server, revision);
                }
                _ => return Err("it sent a message out of order".into()),
            }
            if let Some((revision, _, items)) = list.take_if(|(_, count, all)| all.len() == *count)
            {
                self.replace(items).await;
                self.reached(&server, revision);
                only_list = false;
            }
            // Applying may have taken long, which is not the server's silence.
            heard = Instant::now();
            report = Instant::now();
        }
    }

    /// Whether what this server has follows from what is held here. If not, nothing may change: it
    /// may have lost its data, and would have everything removed.
    fn check(&self, server: &Claim, replaces: Option<&Claim>) -> Result<(), String> {
        let safe = |c: char| c.is_ascii_alphanumeric() || c == '-';
        if server.identity.is_empty() || !server.identity.chars().all(safe) {
            return Err("its identity has characters other than letters, digits and -".into());
        }
        let Some(held) = &self.from else {
            return Ok(());
        };
        if replaces == Some(held) {
            eprintln!("an operator accepted another state of the server");
            return Ok(());
        }
        if held.identity != server.identity {
            return Err(
                "it has another identity than before, so nothing is changed; \
                        if that is right, accept it there"
                    .into(),
            );
        }
        if held.revision > server.revision {
            return Err(format!(
                "it is at revision {}, before {} here, so nothing is changed; \
                 if that is right, accept it there",
                server.revision, held.revision
            ));
        }
        Ok(())
    }

    /// Makes the items those of a full list.
    async fn replace(&mut self, items: Vec<Item>) {
        let listed: BTreeSet<Id> = items.iter().map(|item| item.id.clone()).collect();
        let held: Vec<Id> = self.items.keys().cloned().collect();
        for item in items {
            self.change(item.id.clone(), Some(item)).await;
        }
        for id in held.into_iter().filter(|id| !listed.contains(id)) {
            self.change(id, None).await;
        }
    }

    async fn change(&mut self, id: Id, wanted: Option<Item>) {
        self.unsaved = true;
        let running = self.items.remove(&id).and_then(|held| held.running);
        let mut held = Held { wanted, running };
        self.settle(&id, &mut held).await;
        if held.id().is_some() {
            self.items.insert(id, held);
        }
    }

    /// Makes what runs what is wanted, unless the component refuses or needs longer.
    async fn settle(&mut self, id: &Id, held: &mut Held) {
        let working = self.working.contains_key(id);
        let result = match (&held.wanted, &held.running) {
            (Some(wanted), Some(running)) if wanted.spec == running.spec && !working => {
                Ok(Progress::Done)
            }
            (Some(wanted), _) => self.apply.set(wanted).await,
            (None, Some(_)) => self.apply.remove(id).await,
            (None, None) => {
                // Nothing runs that would have to be waited for.
                if working {
                    let _ = self.apply.remove(id).await;
                }
                Ok(Progress::Done)
            }
        };
        match result {
            Ok(Progress::Done) => {
                self.refused.remove(id);
                self.working.remove(id);
                held.running = held.wanted.clone();
            }
            Ok(Progress::Working(what)) => {
                self.refused.remove(id);
                self.working.insert(id.clone(), what);
            }
            Err(reason) => self.refuse(id, reason),
        }
    }

    fn refuse(&mut self, id: &Id, reason: String) {
        self.working.remove(id);
        if self.refused.get(id) != Some(&reason) {
            eprintln!("warning: {} {} was refused: {reason}", id.kind, id.name);
            self.refused.insert(id.clone(), reason);
        }
    }

    /// Tries what is not done again. `true` if there is something new to report.
    async fn retry(&mut self) -> bool {
        let open = self.refused.keys().chain(self.working.keys());
        let mut news = false;
        for id in open.cloned().collect::<Vec<_>>() {
            news |= self.try_again(id).await;
        }
        self.retry_at = Instant::now() + self.server.times.retry;
        news
    }

    /// The same for one item, which may be done already.
    async fn try_again(&mut self, id: Id) -> bool {
        let state = |all: &Self| (all.refused.get(&id).cloned(), all.working.get(&id).cloned());
        let before = state(self);
        if before == (None, None) {
            return false;
        }
        let wanted = self.items.get(&id).and_then(|held| held.wanted.clone());
        self.change(id.clone(), wanted).await;
        self.tell_items();
        state(self) != before
    }

    fn reached(&mut self, server: &Claim, revision: u64) {
        self.unsaved = true;
        self.from = Some(Claim {
            identity: server.identity.clone(),
            revision,
        });
        self.tell_items();
    }

    fn tell(&self, problem: Option<String>) {
        self.status.send_modify(|status| {
            if status.connected {
                status.lost = Some(std::time::Instant::now());
            }
            status.connected = false;
            status.problem = problem;
        });
        self.tell_items();
    }

    fn tell_items(&self) {
        self.status.send_modify(|status| {
            status.revision = self.from.as_ref().map(|from| from.revision);
            status.refused = self.refused.len();
            status.working = self.working.len();
        });
    }

    async fn save(&mut self) -> Result<(), String> {
        if !self.unsaved {
            return Ok(());
        }
        let saved = Saved {
            from: self.from.clone(),
            items: self.items.values().cloned().collect(),
        };
        let text = serde_json::to_vec(&saved).map_err(|problem| problem.to_string())?;
        let path = self.path.clone();
        let written = tokio::task::spawn_blocking(move || files::write(&path, &text)).await;
        written
            .map_err(io::Error::other)
            .and_then(|result| result)
            .map_err(|problem| format!("cannot save {}: {problem}", self.path.display()))?;
        self.unsaved = false;
        Ok(())
    }

    async fn connect(&self, nonce: &str) -> Result<Response<Incoming>, String> {
        let query = self.from.as_ref().map_or(String::new(), |held| {
            format!("&identity={}&revision={}", held.identity, held.revision)
        });
        let path = format!("{CONNECT}?nonce={nonce}{query}");
        self.send(Method::GET, &path, Bytes::new()).await
    }

    async fn report(&self) -> Result<(), String> {
        let Some(held) = self.from.clone() else {
            return Ok(());
        };
        let wanted = self.items.values().filter_map(|held| held.wanted.as_ref());
        let with_reasons = |all: &BTreeMap<Id, String>| {
            let one = |(id, reason): (&Id, &String)| Refusal {
                id: id.clone(),
                reason: reason.clone(),
            };
            all.iter().map(one).collect()
        };
        let mut report = Report {
            held,
            digest: digest(wanted),
            refused: with_reasons(&self.refused),
            working: with_reasons(&self.working),
            health: None,
            run: String::new(),
            usage: Vec::new(),
        };
        let mut totals = Vec::new();
        if let Some(telling) = &self.telling {
            report.health = Some((telling.health)());
            report.run = telling.usage.run().into();
            totals = telling.usage.changed();
        }
        // One report, or as many as the totals need.
        let mut rest = totals.as_slice();
        loop {
            let (now, later) = rest.split_at(rest.len().min(TOTALS));
            report.usage = now.to_vec();
            let body = serde_json::to_vec(&report).map_err(|problem| problem.to_string())?;
            self.send(Method::POST, REPORT, body.into()).await?;
            if let Some(telling) = &self.telling {
                telling.usage.arrived(now);
            }
            if later.is_empty() {
                return Ok(());
            }
            rest = later;
        }
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Bytes,
    ) -> Result<Response<Incoming>, String> {
        let base = self.server.url.to_string();
        let uri = format!("{}{path}", base.trim_end_matches('/'));
        let mut request = Request::new(Full::new(body));
        *request.uri_mut() = uri.parse().map_err(|_| "the address is not valid")?;
        *request.headers_mut() = self.server.identity.headers(&self.server.name);
        if method == Method::POST {
            let json = HeaderValue::from_static("application/json");
            request.headers_mut().insert(CONTENT_TYPE, json);
        }
        *request.method_mut() = method;
        let response = timeout(ANSWER, self.server.client.request(request))
            .await
            .map_err(|_| "it did not answer in time")?
            .map_err(|problem| client::describe(&problem))?;
        let status = response.status();
        if status.is_success() {
            Ok(response)
        } else {
            Err(format!("it answered {}", status.as_u16()))
        }
    }
}

impl Held {
    fn id(&self) -> Option<Id> {
        let item = self.wanted.as_ref().or(self.running.as_ref());
        item.map(|item| item.id.clone())
    }
}

/// Splits the answer into messages. Dropping `next` loses nothing.
struct Lines {
    body: Incoming,
    read: BytesMut,
    component: Name,
    key: PublicKey,
    nonce: String,
    count: u64,
}

impl Lines {
    fn has_one(&self) -> bool {
        self.read.contains(&b'\n')
    }

    fn message(&mut self, line: &[u8]) -> Result<Message, String> {
        let wrong = "it sent something that its key did not sign; is the public key right?";
        let space = line.iter().position(|&byte| byte == b' ').ok_or(wrong)?;
        let (signature, message) = (&line[..space], &line[space + 1..]);
        let signature = std::str::from_utf8(signature).map_err(|_| wrong)?;
        let content = signed(&self.component, &self.nonce, self.count, message);
        if !self.key.signed(&content, signature) {
            return Err(wrong.into());
        }
        self.count += 1;
        serde_json::from_slice(message).map_err(|_| "it sent an unknown message".into())
    }

    async fn next(&mut self) -> Result<Message, String> {
        loop {
            if let Some(end) = self.read.iter().position(|&byte| byte == b'\n') {
                let line = self.read.split_to(end + 1);
                return self.message(&line[..end]);
            }
            if self.read.len() > MAX_LINE + SIGNATURE {
                return Err("it sent a message that is too long".into());
            }
            match self.body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        self.read.extend_from_slice(&data);
                    }
                }
                Some(Err(problem)) => return Err(client::describe(&problem)),
                None => return Err("it ended the connection".into()),
            }
        }
    }
}

fn load(path: &Path) -> io::Result<Saved> {
    match fs::read(path) {
        Ok(text) => serde_json::from_slice(&text).map_err(|problem| {
            let path = path.display();
            io::Error::other(format!(
                "{path} is damaged ({problem}); without it, everything is fetched again"
            ))
        }),
        Err(problem) if problem.kind() == io::ErrorKind::NotFound => Ok(Saved::default()),
        Err(problem) => Err(problem),
    }
}
