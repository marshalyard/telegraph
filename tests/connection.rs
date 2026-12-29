//! A server with a feed, and a component that follows it, over HTTP.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Either;
use hyper::body::{Body, Frame, Incoming};
use serde_json::json;
use telegraph::client::http;
use telegraph::connection::{
    Apply, Claim, Feed, Follower, Health, Id, Item, Progress, Server, Status, Stream, Times, Total,
    Usage, Used, CONNECT, REPORT,
};
use telegraph::identity::{take, Identity, Key, Signer, Signers, HEADER, SHORT};
use telegraph::server::{answer, read, serve};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::task::JoinHandle;

const TIMES: Times = Times {
    heartbeat: Duration::from_millis(50),
    silence: Duration::from_millis(600),
    retry: Duration::from_millis(100),
    reconnect: (Duration::from_millis(5), Duration::from_millis(40)),
};

fn id(name: &str) -> Id {
    let (kind, name) = ("function".into(), name.into());
    Id { kind, name }
}

fn item(name: &str, revision: u64, spec: &str) -> Item {
    Item {
        id: id(name),
        revision,
        spec: json!(spec),
    }
}

fn claim(identity: &str, revision: u64) -> Claim {
    let identity = identity.into();
    Claim { identity, revision }
}

/// The server and the component, each with its own key.
static STATION: LazyLock<Identity> = LazyLock::new(|| identity("stationmaster"));
static ROUNDHOUSE: LazyLock<Identity> = LazyLock::new(|| identity("roundhouse"));

fn identity(name: &str) -> Identity {
    let folder = tempfile::tempdir().unwrap();
    let key = Arc::new(Key::open(&folder.path().join("key")).unwrap());
    let name = format!("stationmaster::component/{name}").parse().unwrap();
    Identity { name, key }
}

fn feed(identity: &str, revision: u64, items: Vec<Item>) -> Feed {
    let (to, key) = (ROUNDHOUSE.name.clone(), STATION.key.clone());
    Feed::new(to, key, claim(identity, revision), items, TIMES)
}

/// What a man in the middle makes of each line, given its number.
type Change = Arc<Mutex<dyn FnMut(usize, Bytes) -> Vec<Bytes> + Send>>;

/// The server's lines on their way to the component.
struct Way {
    from: Stream,
    change: Option<Change>,
    count: usize,
    ready: Vec<Bytes>,
}

impl Body for Way {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        loop {
            if !self.ready.is_empty() {
                return Poll::Ready(Some(Ok(Frame::data(self.ready.remove(0)))));
            }
            let line = match Pin::new(&mut self.from).poll_frame(context) {
                Poll::Ready(Some(Ok(frame))) => frame.into_data().unwrap(),
                Poll::Ready(_) => return Poll::Ready(None),
                Poll::Pending => return Poll::Pending,
            };
            self.ready = match &self.change {
                Some(change) => (change.lock().unwrap())(self.count, line),
                None => vec![line],
            };
            self.count += 1;
        }
    }
}

/// Serves the feed. Callers have to say who they are.
struct Serving {
    address: String,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

async fn serving(feed: &Feed) -> Serving {
    between(feed, None).await
}

async fn between(feed: &Feed, change: Option<Change>) -> Serving {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let (stop, stopped) = oneshot::channel::<()>();
    let feed = feed.clone();
    let signers = Arc::new(Signers::new([Signer {
        name: ROUNDHOUSE.name.clone(),
        key: ROUNDHOUSE.key.public().clone(),
        speaks_for: Vec::new(),
        longest: SHORT,
    }]));
    let handle = move |mut request: Request<Incoming>| {
        let (feed, signers, change) = (feed.clone(), signers.clone(), change.clone());
        async move {
            let token = take(request.headers_mut(), false).unwrap_or_default();
            if signers.check(&token, &STATION.name).is_err() {
                return answer(StatusCode::UNAUTHORIZED, "who?").map(Either::Left);
            }
            match request.uri().path() {
                CONNECT => feed.connect(request.uri().query()).map(|from| {
                    Either::Right(Way {
                        from,
                        change,
                        count: 0,
                        ready: Vec::new(),
                    })
                }),
                REPORT => {
                    let body = read(request.into_body(), 1 << 20, Duration::from_secs(1)).await;
                    let reply = match body {
                        Ok(body) => feed.report(&body),
                        Err(refusal) => refusal,
                    };
                    reply.map(Either::Left)
                }
                _ => Response::new(Either::Left(Default::default())),
            }
        }
    };
    let stopped = async {
        let _ = stopped.await;
    };
    let task = tokio::spawn(serve(listener, 64, stopped, handle));
    let stop = Some(stop);
    Serving {
        address,
        stop,
        task,
    }
}

/// What the component runs, and what it refuses.
#[derive(Clone, Default)]
struct Yard(Arc<Mutex<Inside>>);

#[derive(Default)]
struct Inside {
    runs: BTreeMap<String, String>,
    /// Specs that are not taken, and names that are not let go of.
    refuses: BTreeSet<String>,
    applied: usize,
    /// Specs that need work first, and names that need it to go.
    slow: BTreeSet<String>,
    /// What is worked on, by name: a spec, or nothing for a removal.
    works: BTreeMap<String, Option<String>>,
    /// For whoever waits for work to end.
    ends: Vec<Id>,
    news: Arc<Notify>,
}

impl Inside {
    /// Whether it takes longer, and nothing is applied yet.
    fn takes_longer(&mut self, name: &str, spec: Option<&str>) -> bool {
        // The last call counts.
        self.works.remove(name);
        let slow = self.slow.contains(spec.unwrap_or(name));
        if slow {
            self.works.insert(name.into(), spec.map(Into::into));
        }
        slow
    }
}

impl Apply for Yard {
    async fn set(&mut self, item: &Item) -> Result<Progress, String> {
        let mut inside = self.0.lock().unwrap();
        let spec = item.spec.as_str().unwrap().to_string();
        if inside.refuses.contains(&spec) {
            return Err(format!("no {spec}"));
        }
        if inside.takes_longer(&item.id.name, Some(&spec)) {
            return Ok(Progress::Working(format!("fetching {spec}")));
        }
        inside.applied += 1;
        inside.runs.insert(item.id.name.clone(), spec);
        Ok(Progress::Done)
    }

    async fn remove(&mut self, id: &Id) -> Result<Progress, String> {
        let mut inside = self.0.lock().unwrap();
        if inside.refuses.contains(&id.name) {
            return Err("still busy".into());
        }
        if inside.takes_longer(&id.name, None) {
            return Ok(Progress::Working("emptying".into()));
        }
        inside.runs.remove(&id.name);
        Ok(Progress::Done)
    }

    async fn ended(&mut self) -> Id {
        loop {
            let news = {
                let mut inside = self.0.lock().unwrap();
                if let Some(id) = inside.ends.pop() {
                    return id;
                }
                inside.news.clone()
            };
            news.notified().await;
        }
    }
}

impl Yard {
    fn runs(&self) -> String {
        let inside = self.0.lock().unwrap();
        let runs: Vec<String> = inside
            .runs
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        runs.join(" ")
    }

    fn refuse(&self, what: &str) {
        self.0.lock().unwrap().refuses.insert(what.into());
    }

    fn relent(&self) {
        self.0.lock().unwrap().refuses.clear();
    }

    /// `what` is a spec, or a name to remove.
    fn slow(&self, what: &str) {
        self.0.lock().unwrap().slow.insert(what.into());
    }

    fn works(&self) -> String {
        let inside = self.0.lock().unwrap();
        let works = inside.works.iter();
        let works = works.map(|(k, v)| format!("{k}={}", v.as_deref().unwrap_or("-")));
        works.collect::<Vec<_>>().join(" ")
    }

    /// The work on one item ends, so that `what` is quick from now on.
    fn end(&self, name: &str, what: &str) {
        let mut inside = self.0.lock().unwrap();
        inside.slow.remove(what);
        inside.ends.push(id(name));
        inside.news.notify_one();
    }
}

/// A component, until dropped.
struct Component {
    yard: Yard,
    status: watch::Receiver<Status>,
    task: JoinHandle<()>,
}

impl Drop for Component {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn component(address: &str, folder: &Path, yard: Yard) -> Component {
    component_with(address, folder, yard, TIMES).await
}

/// One that tries nothing again by itself for as long as a test runs.
async fn patient(address: &str, folder: &Path, yard: Yard) -> Component {
    let retry = Duration::from_secs(3600);
    component_with(address, folder, yard, Times { retry, ..TIMES }).await
}

async fn component_with(address: &str, folder: &Path, yard: Yard, times: Times) -> Component {
    telling(address, folder, yard, times, None).await
}

type Says = Box<dyn Fn() -> Health + Send + Sync>;

/// One that also says how it is and what was used.
async fn telling(
    address: &str,
    folder: &Path,
    yard: Yard,
    times: Times,
    tells: Option<(Says, Usage)>,
) -> Component {
    let server = Server {
        url: format!("http://{address}").parse().unwrap(),
        client: http(false).unwrap().0,
        identity: ROUNDHOUSE.clone(),
        name: STATION.name.clone(),
        key: STATION.key.public().clone(),
        times,
    };
    let follower = Follower::open(server, folder.join("items.json"), yard.clone());
    let mut follower = follower.await.unwrap();
    if let Some((health, usage)) = tells {
        follower = follower.telling(health, usage);
    }
    let status = follower.status();
    let task = tokio::spawn(follower.run());
    Component { yard, status, task }
}

async fn until(what: &str, holds: impl Fn() -> bool) {
    let start = Instant::now();
    while !holds() {
        assert!(start.elapsed() < Duration::from_secs(60), "never: {what}");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// Long enough for several connections, reports and retries.
async fn a_while() {
    tokio::time::sleep(Duration::from_millis(400)).await;
}

#[tokio::test]
async fn a_component_follows_every_change() {
    let folder = tempfile::tempdir().unwrap();
    let feed = feed("a", 2, vec![item("one", 1, "x"), item("two", 2, "x")]);
    let server = serving(&feed).await;
    let c = component(&server.address, folder.path(), Yard::default()).await;
    until("the list", || c.yard.runs() == "one=x two=x").await;
    feed.set(item("one", 3, "y")).unwrap();
    feed.remove(&id("two"), 4).unwrap();
    feed.set(item("three", 5, "z")).unwrap();
    until("the changes", || c.yard.runs() == "one=y three=z").await;
    until("the report", || feed.seen().revision == Some(5)).await;
    assert!(feed.seen().connected && feed.seen().refused.is_empty());
    let status = c.status.borrow().clone();
    assert!(status.connected && status.revision == Some(5) && status.problem.is_none());
    // Nothing is applied again without a change.
    a_while().await;
    assert_eq!(c.yard.0.lock().unwrap().applied, 4);
    drop(c);
    until("it is seen to have left", || !feed.seen().connected).await;
}

#[tokio::test]
async fn a_component_starts_from_its_own_copy_when_the_server_is_down() {
    let folder = tempfile::tempdir().unwrap();
    let feed = feed("a", 1, vec![item("one", 1, "x")]);
    let server = serving(&feed).await;
    let c = component(&server.address, folder.path(), Yard::default()).await;
    until("a report", || feed.seen().revision == Some(1)).await;
    drop(c);
    let file = folder.path().join("items.json");
    let mode = std::fs::metadata(file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    let c = component("127.0.0.1:1", folder.path(), Yard::default()).await;
    assert_eq!(c.yard.runs(), "one=x");
    assert_eq!(c.status.borrow().revision, Some(1));
    until("a reason", || c.status.borrow().problem.is_some()).await;
    assert!(!c.status.borrow().connected);
}

#[tokio::test]
async fn what_happened_while_away_is_made_up_for() {
    for restarted in [false, true] {
        let folder = tempfile::tempdir().unwrap();
        let first = feed("a", 2, vec![item("one", 1, "x"), item("two", 2, "x")]);
        let server = serving(&first).await;
        let c = component(&server.address, folder.path(), Yard::default()).await;
        until("a report", || first.seen().revision == Some(2)).await;
        drop(c);
        // A server that restarted no longer knows what was removed.
        let (feed, server) = if restarted {
            let feed = feed("a", 4, vec![item("one", 1, "x"), item("three", 4, "x")]);
            (feed.clone(), serving(&feed).await)
        } else {
            first.remove(&id("two"), 3).unwrap();
            first.set(item("three", 4, "x")).unwrap();
            (first, server)
        };
        let c = component(&server.address, folder.path(), Yard::default()).await;
        until("the changes", || c.yard.runs() == "one=x three=x").await;
        until("a report", || feed.seen().revision == Some(4)).await;
    }
}

#[tokio::test]
async fn more_removals_than_are_remembered_are_made_up_for() {
    let folder = tempfile::tempdir().unwrap();
    let items: Vec<Item> = (1..=1500).map(|n| item(&n.to_string(), n, "x")).collect();
    let feed = feed("a", 1500, items);
    let server = serving(&feed).await;
    let c = component(&server.address, folder.path(), Yard::default()).await;
    until("a report", || feed.seen().revision == Some(1500)).await;
    drop(c);
    for n in 1..1500 {
        feed.remove(&id(&n.to_string()), 1500 + n).unwrap();
    }
    let c = component(&server.address, folder.path(), Yard::default()).await;
    until("the removals", || c.yard.runs() == "1500=x").await;
}

#[tokio::test]
async fn a_refused_change_leaves_the_rest_alone_and_is_tried_again() {
    let folder = tempfile::tempdir().unwrap();
    let feed = feed("a", 1, vec![item("one", 1, "x")]);
    let server = serving(&feed).await;
    let yard = Yard::default();
    yard.refuse("bad");
    let c = component(&server.address, folder.path(), yard).await;
    until("the list", || c.yard.runs() == "one=x").await;
    feed.set(item("one", 2, "bad")).unwrap();
    feed.set(item("two", 3, "x")).unwrap();
    until("the other", || c.yard.runs() == "one=x two=x").await;
    until("the reason", || !feed.seen().refused.is_empty()).await;
    // It saves before it reports, and only what is saved is there after a restart.
    until("the last report", || feed.seen().revision == Some(3)).await;
    let seen = feed.seen();
    assert_eq!(seen.refused[0].id, id("one"));
    assert_eq!(seen.refused[0].reason, "no bad");
    assert_eq!(c.status.borrow().refused, 1);
    drop(c);

    // After a restart, what ran before runs again.
    let yard = Yard::default();
    yard.refuse("bad");
    let c = component(&server.address, folder.path(), yard).await;
    assert_eq!(c.yard.runs(), "one=x two=x");
    assert_eq!(c.status.borrow().refused, 1);
    c.yard.relent();
    until("another try", || c.yard.runs() == "one=bad two=x").await;
    until("the report", || feed.seen().refused.is_empty()).await;
}

#[tokio::test]
async fn a_refused_removal_is_tried_again() {
    let folder = tempfile::tempdir().unwrap();
    let feed = feed("a", 1, vec![item("one", 1, "x")]);
    let server = serving(&feed).await;
    for (name, restart) in [("one", false), ("two", true)] {
        let next = c_revision(&feed);
        if name == "two" {
            feed.set(item(name, next, "x")).unwrap();
        }
        let yard = Yard::default();
        yard.refuse(name);
        let mut c = component(&server.address, folder.path(), yard).await;
        until("it runs", || c.yard.runs() == format!("{name}=x")).await;
        feed.remove(&id(name), next + 1).unwrap();
        until("the reason", || !feed.seen().refused.is_empty()).await;
        assert_eq!(c.yard.runs(), format!("{name}=x"));
        if restart {
            drop(c);
            let yard = Yard::default();
            yard.refuse(name);
            c = component(&server.address, folder.path(), yard).await;
            assert_eq!(c.yard.runs(), format!("{name}=x"));
            assert_eq!(c.status.borrow().refused, 1);
        }
        c.yard.relent();
        until("it is gone", || c.yard.runs().is_empty()).await;
        until("the report", || feed.seen().refused.is_empty()).await;
    }
}

/// The reasons for what a component is not done with.
fn working(feed: &Feed) -> String {
    let working = feed.seen().working.into_iter();
    let working = working.map(|item| format!("{}: {}", item.id.name, item.reason));
    working.collect::<Vec<_>>().join(", ")
}

#[tokio::test]
async fn what_takes_long_holds_up_nothing_else() {
    let folder = tempfile::tempdir().unwrap();
    let feed = feed("a", 2, vec![item("one", 1, "big"), item("two", 2, "x")]);
    let server = serving(&feed).await;
    let yard = Yard::default();
    yard.slow("big");
    let c = patient(&server.address, folder.path(), yard).await;
    until("the other", || c.yard.runs() == "two=x").await;
    until("the report", || working(&feed) == "one: fetching big").await;
    assert_eq!(c.status.borrow().working, 1);
    // For longer than a silent component is taken for lost.
    let start = Instant::now();
    for revision in 3.. {
        feed.set(item("two", revision, &format!("x{revision}")))
            .unwrap();
        let seen = || feed.seen().revision == Some(revision);
        until("a later change", seen).await;
        assert!(feed.seen().connected && c.status.borrow().connected);
        if start.elapsed() > TIMES.silence * 2 {
            break;
        }
    }
    assert!(feed.seen().refused.is_empty() && c.status.borrow().refused == 0);
    assert_eq!(working(&feed), "one: fetching big");

    c.yard.end("one", "big");
    until("it runs", || c.yard.runs().starts_with("one=big ")).await;
    until("the report", || feed.seen().working.is_empty()).await;
    assert_eq!(c.status.borrow().working, 0);
}

#[tokio::test]
async fn work_that_ends_badly_is_a_refusal() {
    let folder = tempfile::tempdir().unwrap();
    let feed = feed("a", 1, vec![item("one", 1, "big")]);
    let server = serving(&feed).await;
    let yard = Yard::default();
    yard.slow("big");
    let c = patient(&server.address, folder.path(), yard).await;
    until("the report", || !feed.seen().working.is_empty()).await;
    c.yard.refuse("big");
    c.yard.end("one", "big");
    until("the reason", || !feed.seen().refused.is_empty()).await;
    assert_eq!(feed.seen().refused[0].reason, "no big");
    assert!(feed.seen().working.is_empty());
    // An end that says nothing new does no harm.
    c.yard.end("one", "");
    c.yard.end("unknown", "");
    // Another one that is worked on is no longer refused.
    c.yard.slow("bigger");
    feed.set(item("one", 2, "bigger")).unwrap();
    until("the report", || working(&feed) == "one: fetching bigger").await;
    assert!(feed.seen().refused.is_empty());
    c.yard.refuse("bigger");
    c.yard.end("one", "bigger");
    until("the reason", || !feed.seen().refused.is_empty()).await;
    feed.set(item("one", 3, "x")).unwrap();
    until("the next change", || c.yard.runs() == "one=x").await;
    until("the report", || feed.seen().refused.is_empty()).await;
}

#[tokio::test]
async fn work_ends_while_the_server_is_away() {
    let folder = tempfile::tempdir().unwrap();
    let feed = feed("a", 1, vec![item("one", 1, "big")]);
    let mut server = serving(&feed).await;
    let yard = Yard::default();
    yard.slow("big");
    let c = patient(&server.address, folder.path(), yard).await;
    until("the report", || !feed.seen().working.is_empty()).await;
    server.stop.take().unwrap().send(()).unwrap();
    feed.close();
    until("it is alone", || !c.status.borrow().connected).await;
    c.yard.end("one", "big");
    until("it runs", || c.yard.runs() == "one=big").await;
}

#[tokio::test]
async fn what_was_there_goes_on_during_the_work() {
    let folder = tempfile::tempdir().unwrap();
    let feed = feed("a", 1, vec![item("one", 1, "x")]);
    let server = serving(&feed).await;
    let yard = Yard::default();
    yard.slow("big");
    let c = patient(&server.address, folder.path(), yard).await;
    until("the first", || c.yard.runs() == "one=x").await;
    feed.set(item("one", 2, "big")).unwrap();
    until("the report", || !feed.seen().working.is_empty()).await;
    assert_eq!(c.yard.runs(), "one=x");
    drop(c);

    // After a restart too, and the work begins again.
    let yard = Yard::default();
    yard.slow("big");
    let c = patient("127.0.0.1:1", folder.path(), yard).await;
    assert_eq!(
        (c.yard.runs(), c.yard.works()),
        ("one=x".into(), "one=big".into())
    );
    assert_eq!(c.status.borrow().working, 1);
    c.yard.end("one", "big");
    until("the new one", || c.yard.runs() == "one=big").await;
    drop(c);

    // What ran cannot always be had back at once. What is wanted now comes first then.
    let yard = Yard::default();
    yard.refuse("bigger");
    let c = patient(&server.address, folder.path(), yard).await;
    feed.set(item("one", 3, "bigger")).unwrap();
    until("the reason", || !feed.seen().refused.is_empty()).await;
    assert_eq!(c.yard.runs(), "one=big");
    drop(c);
    let yard = Yard::default();
    yard.slow("big");
    yard.slow("bigger");
    let c = patient("127.0.0.1:1", folder.path(), yard).await;
    assert_eq!(
        (c.yard.runs(), c.yard.works()),
        (String::new(), "one=bigger".into())
    );
    assert_eq!(c.status.borrow().working, 1);
}

#[tokio::test]
async fn work_that_is_no_longer_wanted_ends() {
    let folder = tempfile::tempdir().unwrap();
    let feed = feed("a", 1, vec![item("one", 1, "x")]);
    let server = serving(&feed).await;
    let yard = Yard::default();
    yard.slow("big");
    yard.slow("bigger");
    let c = patient(&server.address, folder.path(), yard).await;
    until("the first", || c.yard.runs() == "one=x").await;
    feed.set(item("one", 2, "big")).unwrap();
    until("work", || c.yard.works() == "one=big").await;
    feed.set(item("one", 3, "bigger")).unwrap();
    until("other work", || c.yard.works() == "one=bigger").await;
    // Back to what still runs.
    feed.set(item("one", 4, "x")).unwrap();
    until("no work", || c.yard.works().is_empty()).await;
    until("the report", || feed.seen().revision == Some(4)).await;
    assert!(feed.seen().working.is_empty() && c.yard.runs() == "one=x");

    // It goes before it ever ran.
    feed.set(item("two", 5, "big")).unwrap();
    until("work", || c.yard.works() == "two=big").await;
    feed.remove(&id("two"), 6).unwrap();
    until("no work", || c.yard.works().is_empty()).await;
    until("the report", || feed.seen().revision == Some(6)).await;
    assert!(feed.seen().working.is_empty() && c.yard.runs() == "one=x");
}

#[tokio::test]
async fn a_removal_may_take_long_too() {
    let folder = tempfile::tempdir().unwrap();
    let feed = feed("a", 1, vec![item("one", 1, "x")]);
    let server = serving(&feed).await;
    let yard = Yard::default();
    yard.slow("one");
    let c = patient(&server.address, folder.path(), yard).await;
    until("it runs", || c.yard.runs() == "one=x").await;
    feed.remove(&id("one"), 2).unwrap();
    until("the report", || working(&feed) == "one: emptying").await;
    // It is wanted again before it has gone.
    feed.set(item("one", 3, "x")).unwrap();
    until("no work", || c.yard.works().is_empty()).await;
    feed.remove(&id("one"), 4).unwrap();
    until("work", || c.yard.works() == "one=-").await;
    until("the report", || feed.seen().revision == Some(4)).await;
    drop(c);

    let yard = Yard::default();
    yard.slow("one");
    let c = patient(&server.address, folder.path(), yard).await;
    assert_eq!(
        (c.yard.runs(), c.yard.works()),
        ("one=x".into(), "one=-".into())
    );
    c.yard.end("one", "one");
    until("it is gone", || c.yard.runs().is_empty()).await;
    until("the report", || feed.seen().working.is_empty()).await;
}

#[tokio::test]
async fn a_server_is_told_of_every_report() {
    let folder = tempfile::tempdir().unwrap();
    let feed = feed("a", 1, vec![item("one", 1, "x")]);
    let server = serving(&feed).await;
    let mut heard = feed.heard();
    let mut told = async |what: &str, holds: &dyn Fn() -> bool| {
        let looks = async {
            while !holds() {
                heard.changed().await.unwrap();
            }
        };
        let told = tokio::time::timeout(Duration::from_secs(60), looks).await;
        told.unwrap_or_else(|_| panic!("never: {what}"));
    };
    let c = component(&server.address, folder.path(), Yard::default()).await;
    told("it is there", &|| feed.seen().connected).await;
    told("its report", &|| feed.seen().revision == Some(1)).await;
    drop(c);
    told("it has left", &|| !feed.seen().connected).await;
}

#[tokio::test]
async fn reports_are_understood_by_older_and_newer_ends() {
    // As released up to 0.8.
    let old = json!({"identity": "a", "revision": 1, "digest": "x",
        "refused": [{"kind": "function", "name": "one", "reason": "no"}]});
    let server = feed("a", 1, vec![item("one", 1, "x")]);
    let answer = server.report(old.to_string().as_bytes());
    assert_eq!(answer.status(), StatusCode::NO_CONTENT);
    assert_eq!(server.seen().refused[0].reason, "no");
    assert!(server.seen().working.is_empty());
    // From a later one.
    let mut new = old;
    new["working"] = json!([{"kind": "function", "name": "two", "reason": "soon", "since": 1}]);
    new["health"] = json!({"ready": true, "since": 1});
    new["later"] = json!([1]);
    let answer = server.report(new.to_string().as_bytes());
    assert_eq!(answer.status(), StatusCode::NO_CONTENT);
    assert_eq!(working(&server), "two: soon");
    assert!(server.seen().health.unwrap().ready);
    assert_eq!(server.take_used(), []);
}

fn well(reason: &str) -> Health {
    Health {
        ready: reason.is_empty(),
        reason: reason.into(),
        version: "1.2.3".into(),
    }
}

fn total(resource: &str, number: u64) -> Total {
    Total {
        tenant: "shop".into(),
        resource: resource.into(),
        measure: "calls".into(),
        number,
    }
}

/// What has arrived, until there is this many.
async fn used(feed: &Feed, many: usize) -> Vec<Used> {
    let mut all = Vec::new();
    let start = Instant::now();
    while all.len() < many {
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "never: {many} totals"
        );
        all.extend(feed.take_used());
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    all
}

fn totals(all: &[Used]) -> Vec<Total> {
    all.iter().map(|one| one.total.clone()).collect()
}

/// A component that says it is well and counts in `usage`.
async fn counting(address: &str, folder: &Path, usage: &Usage) -> Component {
    let says: Says = Box::new(|| well(""));
    let tells = Some((says, usage.clone()));
    telling(address, folder, Yard::default(), TIMES, tells).await
}

#[tokio::test]
async fn a_component_says_how_it_is() {
    let folder = tempfile::tempdir().unwrap();
    let feed = feed("a", 1, vec![item("one", 1, "x")]);
    let server = serving(&feed).await;
    let reason = Arc::new(Mutex::new("starting".to_string()));
    let own = reason.clone();
    let says: Says = Box::new(move || well(&own.lock().unwrap()));
    let tells = Some((says, Usage::default()));
    let _c = telling(
        &server.address,
        folder.path(),
        Yard::default(),
        TIMES,
        tells,
    )
    .await;
    until("why not", || feed.seen().health == Some(well("starting"))).await;
    reason.lock().unwrap().clear();
    until("ready", || feed.seen().health == Some(well(""))).await;
}

#[tokio::test]
async fn what_was_used_arrives_and_again_only_when_it_grows() {
    let folder = tempfile::tempdir().unwrap();
    let feed = feed("a", 1, vec![item("one", 1, "x")]);
    let server = serving(&feed).await;
    let usage = Usage::default();
    usage.add("shop", "function/one", "calls", 2);
    let _c = counting(&server.address, folder.path(), &usage).await;
    let first = used(&feed, 1).await;
    assert_eq!(totals(&first), [total("function/one", 2)]);
    a_while().await;
    assert_eq!(feed.take_used(), []);

    usage.add("shop", "function/one", "calls", 3);
    let next = used(&feed, 1).await;
    // The total of the same run, not what was added.
    assert_eq!(totals(&next), [total("function/one", 5)]);
    assert_eq!(next[0].run, first[0].run);
    assert!(!first[0].run.is_empty());
    assert_ne!(Usage::default().run(), Usage::default().run());
}

#[tokio::test]
async fn every_total_is_sent_again_on_a_new_connection() {
    let folder = tempfile::tempdir().unwrap();
    let feed_a = feed("a", 1, vec![item("one", 1, "x")]);
    let server = serving(&feed_a).await;
    let usage = Usage::default();
    usage.add("shop", "function/one", "calls", 2);
    let _c = counting(&server.address, folder.path(), &usage).await;
    used(&feed_a, 1).await;
    // The server may have lost it, as when a backup of it is restored.
    assert!(feed_a
        .connect(Some(&format!("nonce={}", "0".repeat(32))))
        .status()
        .is_success());
    assert_eq!(totals(&used(&feed_a, 1).await), [total("function/one", 2)]);
}

#[tokio::test]
async fn many_totals_arrive_in_several_reports() {
    let folder = tempfile::tempdir().unwrap();
    let feed = feed("a", 1, vec![item("one", 1, "x")]);
    let server = serving(&feed).await;
    let usage = Usage::default();
    for number in 0..12_000 {
        usage.add("shop", &format!("function/f{number}"), "calls", 1);
    }
    let _c = counting(&server.address, folder.path(), &usage).await;
    // The server here takes no more than 1 MiB in one.
    let all = used(&feed, 12_000).await;
    let names: BTreeSet<_> = all.iter().map(|one| one.total.resource.clone()).collect();
    assert_eq!(names.len(), 12_000);
}

fn c_revision(feed: &Feed) -> u64 {
    feed.seen().revision.unwrap_or(1) + 1
}

#[tokio::test]
async fn an_empty_server_erases_nothing_until_accepted() {
    // Another database, and the same one from an old backup.
    for (identity, revision) in [("b", 9), ("a", 1)] {
        let folder = tempfile::tempdir().unwrap();
        let before = feed("a", 2, vec![item("one", 1, "x"), item("two", 2, "x")]);
        let server = serving(&before).await;
        let c = component(&server.address, folder.path(), Yard::default()).await;
        until("a report", || before.seen().revision == Some(2)).await;
        drop(c);

        let empty = feed(identity, revision, Vec::new());
        assert!(!empty.accept(), "nothing to accept yet");
        let server = serving(&empty).await;
        let c = component(&server.address, folder.path(), Yard::default()).await;
        until("the mismatch", || empty.seen().mismatch.is_some()).await;
        a_while().await;
        assert_eq!(c.yard.runs(), "one=x two=x");
        assert_eq!(empty.seen().mismatch, Some(claim("a", 2)));
        assert!(!empty.seen().connected && !c.status.borrow().connected);
        let problem = c.status.borrow().problem.clone().unwrap();
        assert!(problem.contains("nothing is changed"), "{problem}");

        assert!(empty.accept());
        until("the change", || c.yard.runs().is_empty()).await;
        until("a report", || empty.seen().revision == Some(revision)).await;
        empty.set(item("three", revision + 1, "x")).unwrap();
        until("what follows", || c.yard.runs() == "three=x").await;
    }
}

#[tokio::test]
async fn a_copy_that_differs_is_corrected() {
    let folder = tempfile::tempdir().unwrap();
    let feed = feed("a", 2, vec![item("one", 1, "x"), item("two", 2, "x")]);
    let server = serving(&feed).await;
    let c = component(&server.address, folder.path(), Yard::default()).await;
    until("a report", || feed.seen().revision == Some(2)).await;
    drop(c);
    let file = folder.path().join("items.json");
    let mut saved: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    saved["items"].as_array_mut().unwrap().remove(0);
    std::fs::write(&file, saved.to_string()).unwrap();
    let c = component(&server.address, folder.path(), Yard::default()).await;
    until("both", || c.yard.runs() == "one=x two=x").await;
}

/// Passes `limit` bytes of each answer on, then closes, and lets everything through after
/// `cuts` times.
async fn cutting(to: String, limit: usize, cuts: usize) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let mut count = 0;
        while let Ok((client, _)) = listener.accept().await {
            count += 1;
            let limit = if count > cuts { usize::MAX } else { limit };
            let to = to.clone();
            tokio::spawn(async move {
                let server = TcpStream::connect(to).await.unwrap();
                let (mut from_client, mut to_client) = client.into_split();
                let (from_server, mut to_server) = server.into_split();
                let up = async { tokio::io::copy(&mut from_client, &mut to_server).await };
                let mut from_server = from_server.take(limit as u64);
                let down = async { tokio::io::copy(&mut from_server, &mut to_client).await };
                tokio::select! { _ = up => {}, _ = down => {} }
            });
        }
    });
    address
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_can_break_anywhere() {
    // Up to past the end of what is sent at once, so that later messages are cut too.
    let tries: Vec<JoinHandle<()>> = (0..900)
        .step_by(7)
        .map(|limit| {
            tokio::spawn(async move {
                let folder = tempfile::tempdir().unwrap();
                let feed = feed("a", 2, vec![item("one", 1, "x"), item("two", 2, "x")]);
                let server = serving(&feed).await;
                let through = cutting(server.address.clone(), limit, 3).await;
                let c = component(&through, folder.path(), Yard::default()).await;
                feed.set(item("one", 3, "y")).unwrap();
                tokio::time::sleep(Duration::from_millis(limit as u64 % 50)).await;
                feed.remove(&id("two"), 4).unwrap();
                feed.set(item("three", 5, "z")).unwrap();
                until("all changes", || c.yard.runs() == "one=y three=z").await;
                until("the report", || feed.seen().revision == Some(5)).await;
            })
        })
        .collect();
    for one in tries {
        one.await.unwrap();
    }
}

#[tokio::test]
async fn a_silent_server_is_left() {
    let folder = tempfile::tempdir().unwrap();
    let feed = feed("a", 0, Vec::new());
    let (greeted, mut greetings) = mpsc::unbounded_channel();
    let silent: Change = Arc::new(Mutex::new(move |number, line| {
        if number > 0 {
            return Vec::new();
        }
        greeted.send(()).unwrap();
        vec![line]
    }));
    let server = between(&feed, Some(silent)).await;
    let _c = component(&server.address, folder.path(), Yard::default()).await;
    for _ in 0..2 {
        let greeting = tokio::time::timeout(Duration::from_secs(5), greetings.recv()).await;
        greeting.expect("it stays").unwrap();
    }
}

#[tokio::test]
async fn nobody_in_between_can_change_what_is_sent() {
    let replace = |line: Bytes, from: &str, to: &str| {
        let text = String::from_utf8(line.to_vec()).unwrap();
        Bytes::from(text.replace(from, to))
    };
    let mut kept: Vec<Bytes> = Vec::new();
    let mut held: Option<Bytes> = None;
    // Lines 0 and 1 are the greeting and the head of the list, 2 and 3 the items, then heartbeats.
    let changes: Vec<(&str, Change)> = vec![
        (
            "another content",
            Arc::new(Mutex::new(move |_, line| {
                vec![replace(line, r#""spec":"x""#, r#""spec":"z""#)]
            })),
        ),
        (
            "a shorter list",
            Arc::new(Mutex::new(move |number, line| match number {
                1 => vec![replace(line, r#""count":2"#, r#""count":1"#)],
                _ => vec![line],
            })),
        ),
        (
            "a line left out",
            Arc::new(Mutex::new(|number, line| match number {
                2 => vec![],
                _ => vec![line],
            })),
        ),
        (
            "a line repeated",
            Arc::new(Mutex::new(|number, line: Bytes| match number {
                2 => vec![line.clone(), line],
                _ => vec![line],
            })),
        ),
        (
            "another order",
            Arc::new(Mutex::new(move |number, line| match number {
                2 => {
                    held = Some(line);
                    vec![]
                }
                3 => vec![line, held.take().unwrap()],
                _ => vec![line],
            })),
        ),
        (
            "an earlier conversation",
            Arc::new(Mutex::new(move |number, line: Bytes| {
                if kept.len() < 4 {
                    // Nothing gets through the first time.
                    kept.push(line);
                    return vec![Bytes::from("x y\n")];
                }
                kept.get(number).cloned().into_iter().collect()
            })),
        ),
    ];
    for (what, change) in changes {
        let folder = tempfile::tempdir().unwrap();
        let feed = feed("a", 2, vec![item("one", 1, "x"), item("two", 2, "x")]);
        let server = between(&feed, Some(change)).await;
        let c = component(&server.address, folder.path(), Yard::default()).await;
        a_while().await;
        assert_eq!(c.yard.runs(), "", "{what}");
        assert_eq!(c.status.borrow().revision, None, "{what}");
        let problem = c.status.borrow().problem.clone().unwrap();
        assert!(problem.contains("did not sign"), "{what}: {problem}");
    }
}

#[tokio::test]
async fn items_for_another_component_or_from_another_server_are_not_taken() {
    let other = identity("other");
    let items = || vec![item("one", 1, "x")];
    let (now, name, key) = (claim("a", 1), ROUNDHOUSE.name.clone(), STATION.key.clone());
    for feed in [
        Feed::new(other.name.clone(), key, now.clone(), items(), TIMES),
        Feed::new(name, other.key.clone(), now, items(), TIMES),
    ] {
        let folder = tempfile::tempdir().unwrap();
        let server = serving(&feed).await;
        let c = component(&server.address, folder.path(), Yard::default()).await;
        until("a reason", || c.status.borrow().problem.is_some()).await;
        a_while().await;
        assert_eq!(c.yard.runs(), "");
    }
}

/// A caller that only listens, and never reports.
async fn listen(address: &str) -> TcpStream {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let token = ROUNDHOUSE.token(&ROUNDHOUSE.name, &[&STATION.name], SHORT);
    let nonce = "0".repeat(32);
    let request =
        format!("GET {CONNECT}?nonce={nonce} HTTP/1.1\r\nhost: x\r\n{HEADER}: {token}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = [0; 512];
    assert!(stream.read(&mut head).await.unwrap() > 0);
    stream
}

#[tokio::test]
async fn a_new_connection_ends_the_one_before() {
    let feed = feed("a", 0, Vec::new());
    let server = serving(&feed).await;
    let mut first = listen(&server.address).await;
    let _second = listen(&server.address).await;
    let ends = async {
        let mut rest = [0; 512];
        let mut all = Vec::new();
        // The last chunk is empty.
        while !all.ends_with(b"0\r\n\r\n") {
            let read = first.read(&mut rest).await.unwrap();
            assert!(read > 0);
            all.extend_from_slice(&rest[..read]);
        }
    };
    let ended = tokio::time::timeout(Duration::from_secs(5), ends).await;
    assert!(ended.is_ok() && feed.seen().connected);
}

#[tokio::test]
async fn a_server_can_stop_once_its_feed_is_closed() {
    let feed = feed("a", 0, Vec::new());
    let mut server = serving(&feed).await;
    let _open = listen(&server.address).await;
    server.stop.take().unwrap().send(()).unwrap();
    feed.close();
    let stopped = tokio::time::timeout(Duration::from_secs(5), server.task).await;
    assert!(stopped.is_ok(), "still serving");
}

#[tokio::test]
async fn mistakes_are_reported() {
    let feed = feed("a", 5, Vec::new());
    let stale = feed.set(item("one", 5, "x")).unwrap_err();
    assert_eq!(stale, "revision 5 does not follow 5");
    let large = feed.set(item("one", 6, &"x".repeat(1 << 20))).unwrap_err();
    assert!(large.starts_with("too large"), "{large}");
    assert_eq!(feed.report(b"{}").status(), StatusCode::BAD_REQUEST);
    let nonce = "0".repeat(32);
    for query in [
        String::new(),
        "nonce=1".into(),
        format!("nonce={nonce}&identity=a"),
    ] {
        let half = feed.connect(Some(&query));
        assert_eq!(half.status(), StatusCode::BAD_REQUEST, "{query}");
    }

    let folder = tempfile::tempdir().unwrap();
    std::fs::write(folder.path().join("items.json"), "{").unwrap();
    let server = Server {
        url: "http://127.0.0.1:1".parse().unwrap(),
        client: http(false).unwrap().0,
        identity: ROUNDHOUSE.clone(),
        name: STATION.name.clone(),
        key: STATION.key.public().clone(),
        times: TIMES,
    };
    let opened = Follower::open(server, folder.path().join("items.json"), Yard::default()).await;
    let problem = opened.err().unwrap().to_string();
    assert!(problem.contains("is damaged"), "{problem}");
}
