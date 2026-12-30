//! Lines on their way to logbook.

use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::{Response, StatusCode};
use serde_json::Value;
use telegraph::identity::{Identity, Key, Signer, Signers, HEADER};
use telegraph::log::{Level, Line, Shipper};
use telegraph::server::{answer, read, serve};
use tokio::net::TcpListener;

/// A logbook that answers with `status`, and keeps the lines of what it accepted.
struct Logbook {
    url: String,
    status: Arc<AtomicU16>,
    lines: Arc<Mutex<Vec<Value>>>,
    /// The path, token and resource of each request.
    requests: Arc<Mutex<Vec<(String, String, Value)>>>,
}

async fn logbook() -> Logbook {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let status = Arc::new(AtomicU16::new(200));
    let lines = Arc::new(Mutex::new(Vec::new()));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let (answers, kept, seen) = (status.clone(), lines.clone(), requests.clone());
    tokio::spawn(serve(listener, 8, std::future::pending(), move |request| {
        let (status, lines, requests) = (answers.clone(), kept.clone(), seen.clone());
        async move {
            let path = request.uri().path().to_string();
            let token = request.headers().get(HEADER);
            let token = token
                .map_or("", |token| token.to_str().unwrap())
                .to_string();
            let body = read(request.into_body(), 16 << 20, Duration::from_secs(5)).await;
            let body: Value = serde_json::from_slice(&body.unwrap()).unwrap();
            let status = StatusCode::from_u16(status.load(Ordering::SeqCst)).unwrap();
            let resource = &body["resourceLogs"][0]["resource"];
            requests
                .lock()
                .unwrap()
                .push((path, token, resource.clone()));
            if status.is_success() {
                let records = &body["resourceLogs"][0]["scopeLogs"][0]["logRecords"];
                lines
                    .lock()
                    .unwrap()
                    .extend(records.as_array().unwrap().clone());
            }
            let mut reply: Response<_> = answer(status, "");
            *reply.status_mut() = status;
            reply
        }
    }));
    Logbook {
        url,
        status,
        lines,
        requests,
    }
}

impl Logbook {
    fn shipper(&self, identity: Option<Identity>) -> Shipper {
        Shipper::start(&self.url.parse().unwrap(), "roundhouse", identity).unwrap()
    }

    fn texts(&self) -> Vec<String> {
        let lines = self.lines.lock().unwrap();
        let text = |line: &Value| line["body"]["stringValue"].as_str().unwrap().to_string();
        lines.iter().map(text).collect()
    }
}

fn attribute<'a>(of: &'a Value, key: &str) -> &'a Value {
    let attributes = of["attributes"].as_array().unwrap();
    let found = attributes.iter().find(|one| one["key"] == key);
    found.map_or(&Value::Null, |one| &one["value"])
}

const ABOUT: &str = "roundhouse:shop:function/resize";

fn push(shipper: &Shipper, about: &str, text: &str) {
    shipper.push(&Line::about(about), SystemTime::now(), text);
}

#[tokio::test]
async fn a_line_arrives_as_opentelemetry_has_it_and_signed() {
    let logbook = logbook().await;
    let dir = tempfile::tempdir().unwrap();
    let identity = Identity {
        name: "stationmaster::component/roundhouse".parse().unwrap(),
        key: Arc::new(Key::open(&dir.path().join("key")).unwrap()),
    };
    let shipper = logbook.shipper(Some(identity.clone()));
    let line = Line {
        level: Some(Level::Error),
        call: Some("9f2c"),
        trace: Some("0af7651916cd43dd8448eb211c80319c"),
        event: Some("A-1042"),
        ..Line::about(ABOUT)
    };
    let time = UNIX_EPOCH + Duration::from_millis(1_798_643_045_123);
    shipper.push(&line, time, "stopped\u{1b}\n");
    push(&shipper, ABOUT, &"é".repeat(10_000));
    shipper.flush().await;

    let lines = logbook.lines.lock().unwrap().clone();
    let first = &lines[0];
    assert_eq!(first["timeUnixNano"], "1798643045123000000");
    assert_eq!(first["severityNumber"], 17);
    assert_eq!(first["traceId"], "0af7651916cd43dd8448eb211c80319c");
    // As it was printed: whoever shows it makes it safe.
    assert_eq!(first["body"]["stringValue"], "stopped\u{1b}");
    assert_eq!(attribute(first, "logbook.about")["stringValue"], ABOUT);
    assert_eq!(attribute(first, "logbook.call")["stringValue"], "9f2c");
    assert_eq!(attribute(first, "logbook.event")["stringValue"], "A-1042");
    assert_eq!(attribute(first, "logbook.number")["intValue"], "1");
    assert_eq!(attribute(&lines[1], "logbook.number")["intValue"], "2");
    assert_eq!(attribute(&lines[1], "logbook.cut")["boolValue"], true);
    assert_eq!(
        lines[1]["body"]["stringValue"].as_str().unwrap().len(),
        16 << 10
    );

    let (path, token, resource) = logbook.requests.lock().unwrap()[0].clone();
    assert_eq!(path, "/v1/logs");
    assert_eq!(
        attribute(&resource, "service.name")["stringValue"],
        "roundhouse"
    );
    let run = attribute(&resource, "logbook.run")["stringValue"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(run.len(), 32);
    let signer = Signer {
        name: identity.name.clone(),
        key: identity.key.public().clone(),
        speaks_for: Vec::new(),
        longest: Duration::from_secs(60),
    };
    let audience = "stationmaster::component/logbook".parse().unwrap();
    let caller = Signers::new([signer]).check(&token, &audience).unwrap();
    assert_eq!(caller.name, identity.name);
    assert_eq!(shipper.counts(), (2, 0));
}

#[tokio::test]
async fn lines_wait_while_logbook_cannot_take_them() {
    let logbook = logbook().await;
    logbook.status.store(503, Ordering::SeqCst);
    let shipper = logbook.shipper(None);
    push(&shipper, ABOUT, "one");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    push(&shipper, ABOUT, "two");
    assert!(logbook.texts().is_empty());
    logbook.status.store(200, Ordering::SeqCst);
    shipper.flush().await;
    assert_eq!(logbook.texts(), ["one", "two"]);
    assert_eq!(shipper.counts(), (2, 0));
}

#[tokio::test]
async fn what_logbook_refuses_is_not_sent_again() {
    let logbook = logbook().await;
    logbook.status.store(400, Ordering::SeqCst);
    let shipper = logbook.shipper(None);
    push(&shipper, ABOUT, "one");
    shipper.flush().await;
    assert_eq!(shipper.counts(), (0, 1));
    assert_eq!(logbook.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn one_that_prints_too_much_leaves_room_for_others_and_the_gap_is_said() {
    let logbook = logbook().await;
    logbook.status.store(503, Ordering::SeqCst);
    let shipper = logbook.shipper(None);
    let large = "x".repeat(16 << 10);
    for _ in 0..100 {
        push(&shipper, ABOUT, &large);
    }
    push(&shipper, "roundhouse:shop:function/send", "quiet");
    let (_, dropped) = shipper.counts();
    assert!((30..=45).contains(&dropped), "{dropped}");
    logbook.status.store(200, Ordering::SeqCst);
    shipper.flush().await;
    let texts = logbook.texts();
    assert!(texts.contains(&"quiet".to_string()));
    let said = format!("{dropped} lines are missing here");
    assert_eq!(texts.last(), Some(&said));
    let lines = logbook.lines.lock().unwrap();
    assert_eq!(
        attribute(lines.last().unwrap(), "logbook.about")["stringValue"],
        ABOUT
    );
}
