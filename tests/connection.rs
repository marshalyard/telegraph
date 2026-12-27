//! A server with a feed, and a component that follows it, over HTTP.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use http_body_util::Either;
use hyper::body::Incoming;
use serde_json::json;
use telegraph::client::http;
use telegraph::connection::{
    Apply, Claim, Feed, Follower, Id, Item, Server, Status, Times, CONNECT, REPORT,
};
use telegraph::server::{answer, read, serve};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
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

fn feed(identity: &str, revision: u64, items: Vec<Item>) -> Feed {
    Feed::new(claim(identity, revision), items, TIMES)
}

/// Serves the feed. Callers have to say who they are.
struct Serving {
    address: String,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

async fn serving(feed: &Feed) -> Serving {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let (stop, stopped) = oneshot::channel::<()>();
    let feed = feed.clone();
    let handle = move |request: Request<Incoming>| {
        let feed = feed.clone();
        async move {
            if request.headers().get("who").is_none_or(|who| who != "me") {
                return answer(StatusCode::UNAUTHORIZED, "who?").map(Either::Left);
            }
            match request.uri().path() {
                CONNECT => feed.connect(request.uri().query()).map(Either::Right),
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
}

impl Apply for Yard {
    async fn set(&mut self, item: &Item) -> Result<(), String> {
        let mut inside = self.0.lock().unwrap();
        let spec = item.spec.as_str().unwrap().to_string();
        if inside.refuses.contains(&spec) {
            return Err(format!("no {spec}"));
        }
        inside.applied += 1;
        inside.runs.insert(item.id.name.clone(), spec);
        Ok(())
    }

    async fn remove(&mut self, id: &Id) -> Result<(), String> {
        let mut inside = self.0.lock().unwrap();
        if inside.refuses.contains(&id.name) {
            return Err("still busy".into());
        }
        inside.runs.remove(&id.name);
        Ok(())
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
    let server = Server {
        url: format!("http://{address}").parse().unwrap(),
        client: http(false).unwrap().0,
        sign: Box::new(|| {
            HeaderMap::from_iter([("who".parse().unwrap(), HeaderValue::from_static("me"))])
        }),
        times: TIMES,
    };
    let follower = Follower::open(server, folder.join("items.json"), yard.clone());
    let follower = follower.await.unwrap();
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
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let folder = tempfile::tempdir().unwrap();
    let _c = component(&address, folder.path(), Yard::default()).await;
    let mut open = Vec::new();
    for _ in 0..2 {
        let accepted = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await;
        let (mut stream, _) = accepted.expect("it stays").unwrap();
        let mut head = [0; 1024];
        let _ = stream.read(&mut head).await.unwrap();
        let hello = "{\"hello\":{\"identity\":\"a\",\"revision\":0}}\n";
        let length = hello.len();
        let answer = format!(
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n{length:x}\r\n{hello}\r\n"
        );
        stream.write_all(answer.as_bytes()).await.unwrap();
        // Kept open, and nothing more is said.
        open.push(stream);
    }
}

/// A caller that only listens, and never reports.
async fn listen(address: &str) -> TcpStream {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let request = format!("GET {CONNECT} HTTP/1.1\r\nhost: x\r\nwho: me\r\n\r\n");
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
    let half = feed.connect(Some("identity=a"));
    assert_eq!(half.status(), StatusCode::BAD_REQUEST);

    let folder = tempfile::tempdir().unwrap();
    std::fs::write(folder.path().join("items.json"), "{").unwrap();
    let server = Server {
        url: "http://127.0.0.1:1".parse().unwrap(),
        client: http(false).unwrap().0,
        sign: Box::new(HeaderMap::new),
        times: TIMES,
    };
    let opened = Follower::open(server, folder.path().join("items.json"), Yard::default()).await;
    let problem = opened.err().unwrap().to_string();
    assert!(problem.contains("is damaged"), "{problem}");
}
