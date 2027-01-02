//! Lines on their way to logbook.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use telegraph::identity::{Identity, Key, Signer, Signers};
use telegraph::log::{Level, Line, Shipper};

mod common;
use common::{attribute, logbook};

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
        instance: Some("k3x9"),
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
    assert_eq!(attribute(first, "logbook.instance")["stringValue"], "k3x9");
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
async fn lines_wait_until_logbook_knows_who_signs_them() {
    let logbook = logbook().await;
    // As before stationmaster has told of the component's key.
    logbook.status.store(401, Ordering::SeqCst);
    let dir = tempfile::tempdir().unwrap();
    let identity = Identity {
        name: "stationmaster::component/roundhouse".parse().unwrap(),
        key: Arc::new(Key::open(&dir.path().join("key")).unwrap()),
    };
    let shipper = logbook.shipper(Some(identity));
    push(&shipper, ABOUT, "one");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(shipper.counts(), (0, 0));
    logbook.status.store(200, Ordering::SeqCst);
    shipper.flush().await;
    assert_eq!(logbook.texts(), ["one"]);
    assert_eq!(shipper.counts(), (1, 0));
}

#[tokio::test]
async fn one_that_does_not_sign_is_never_known() {
    let logbook = logbook().await;
    logbook.status.store(401, Ordering::SeqCst);
    let shipper = logbook.shipper(None);
    push(&shipper, ABOUT, "one");
    shipper.flush().await;
    assert_eq!(shipper.counts(), (0, 1));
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
