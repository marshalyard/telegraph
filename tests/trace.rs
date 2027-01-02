//! The spans that a collector receives.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http::StatusCode;
use serde_json::{json, Value};
use telegraph::config::Tracing;
use telegraph::server::{answer, read, serve};
use telegraph::trace::{Context, Kind, Tracer};
use tokio::net::TcpListener;

const PARENT: &str = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";

type Received = Arc<Mutex<Vec<(String, Value)>>>;

/// A collector that answers with `status`, and the `authorization` and body of what it received.
async fn collector(status: StatusCode) -> (String, Received) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let received = Received::default();
    let into = received.clone();
    let handle = move |request: http::Request<hyper::body::Incoming>| {
        let into = into.clone();
        async move {
            let key = request.headers()["authorization"].to_str().unwrap().into();
            let body = read(request.into_body(), 1 << 20, Duration::from_secs(5));
            let body = serde_json::from_slice(&body.await.unwrap()).unwrap();
            into.lock().unwrap().push((key, body));
            answer(status, "")
        }
    };
    tokio::spawn(serve(listener, 8, std::future::pending(), handle));
    (address, received)
}

fn tracer(address: &str, sample: f64) -> Tracer {
    let config = Tracing {
        endpoint: format!("http://{address}/v1/traces").parse().unwrap(),
        sample,
        headers: BTreeMap::from([("Authorization".into(), "k".into())]),
    };
    Tracer::start("yard", "1.2.3", &config).unwrap()
}

#[tokio::test]
async fn a_span_reaches_the_collector() {
    let (address, received) = collector(StatusCode::OK).await;
    let tracer = tracer(&address, 0.0);
    assert!(tracer.is_on());
    let parent = Context::parse(PARENT);
    let mut span = tracer.start_span("first", Kind::Server, parent).unwrap();
    assert!(span.has_parent());
    let context = span.context();
    assert_eq!(context.trace_id, parent.unwrap().trace_id);
    assert_ne!(context.span_id, parent.unwrap().span_id);
    span.rename("work");
    span.text("a.text", "x");
    span.number("a.number", 7);
    span.end(None);
    let span = tracer.start_span("send", Kind::Client, Some(context));
    span.unwrap().end(Some("it broke".into()));
    tracer.flush().await;
    assert_eq!(tracer.counts(), Some((2, 0)));

    let received = received.lock().unwrap();
    let [(key, body)] = &received[..] else {
        panic!("{received:?}")
    };
    assert_eq!(key, "k");
    let of = &body["resourceSpans"][0];
    assert_eq!(
        of["resource"]["attributes"],
        json!([
            {"key": "service.name", "value": {"stringValue": "yard"}},
            {"key": "service.version", "value": {"stringValue": "1.2.3"}},
        ])
    );
    let [work, send] = &of["scopeSpans"][0]["spans"].as_array().unwrap()[..] else {
        panic!("{of}")
    };
    assert_eq!(work["name"], "work");
    assert_eq!(work["kind"], 2);
    assert_eq!(work["traceId"], "0af7651916cd43dd8448eb211c80319c");
    assert_eq!(work["parentSpanId"], "b7ad6b7169203331");
    assert_eq!(work["status"], Value::Null);
    assert_eq!(
        work["attributes"],
        json!([
            {"key": "a.text", "value": {"stringValue": "x"}},
            {"key": "a.number", "value": {"intValue": "7"}},
        ])
    );
    let time = |key: &str| work[key].as_str().unwrap().parse::<u64>().unwrap();
    assert!(time("startTimeUnixNano") <= time("endTimeUnixNano"));
    assert_eq!(send["kind"], 3);
    assert_eq!(send["parentSpanId"], work["spanId"]);
    assert_eq!(send["status"], json!({"code": 2, "message": "it broke"}));
}

#[tokio::test]
async fn a_span_that_is_dropped_is_recorded_as_unfinished() {
    let (address, received) = collector(StatusCode::OK).await;
    let tracer = tracer(&address, 1.0);
    // Starts a trace, which `sample: 1` always records.
    let span = tracer.start_span("a", Kind::Internal, None).unwrap();
    assert!(!span.has_parent() && span.context().sampled);
    drop(span);
    tracer.flush().await;
    let received = received.lock().unwrap();
    let span = &received[0].1["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
    assert_eq!(span["status"]["message"], "never finished");
    assert_eq!(span["parentSpanId"], Value::Null);
    assert_eq!(span["kind"], 1);
}

#[tokio::test]
async fn an_unsampled_trace_has_ids_but_is_not_recorded() {
    let (address, received) = collector(StatusCode::OK).await;
    let tracer = tracer(&address, 0.0);
    let parent = Context::parse(&PARENT.replace("-01", "-00"));
    for parent in [None, parent] {
        let span = tracer.start_span("a", Kind::Server, parent).unwrap();
        assert!(span.context().header().ends_with("-00"));
        span.end(None);
    }
    tracer.flush().await;
    assert_eq!(tracer.counts(), Some((0, 0)));
    assert!(received.lock().unwrap().is_empty());
}

#[tokio::test]
async fn spans_that_a_collector_refuses_or_misses_are_counted() {
    let (refusing, _) = collector(StatusCode::SERVICE_UNAVAILABLE).await;
    for address in [refusing.as_str(), "127.0.0.1:1"] {
        let tracer = tracer(address, 1.0);
        drop(tracer.start_span("a", Kind::Server, None));
        tracer.flush().await;
        assert_eq!(tracer.counts(), Some((0, 1)), "{address}");
    }
}

#[tokio::test]
async fn a_collector_that_never_answers_holds_nothing_up() {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tracer = tracer(&silent.local_addr().unwrap().to_string(), 1.0);
    let start = Instant::now();
    // More than can wait.
    for _ in 0..5000 {
        drop(tracer.start_span("a", Kind::Server, None));
    }
    assert!(start.elapsed() < Duration::from_secs(2));
    let (_, dropped) = tracer.counts().unwrap();
    assert!(dropped >= 5000 - 2048, "{dropped}");
    tracer.flush().await;
    assert!(start.elapsed() < Duration::from_secs(12));
}

#[tokio::test]
async fn nothing_happens_when_tracing_is_off() {
    let tracer = Tracer::off();
    assert!(!tracer.is_on());
    assert!(tracer.start_span("a", Kind::Server, None).is_none());
    assert_eq!(tracer.counts(), None);
    tracer.flush().await;
}
