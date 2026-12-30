//! A logbook for tests of what is sent to it.
#![allow(dead_code)]

use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::{Response, StatusCode};
use serde_json::Value;
use telegraph::identity::{Identity, HEADER};
use telegraph::log::Shipper;
use telegraph::server::{answer, read, serve};
use tokio::net::TcpListener;

/// A logbook that answers with `status`, and keeps the lines of what it accepted.
pub struct Logbook {
    pub url: String,
    pub status: Arc<AtomicU16>,
    pub lines: Arc<Mutex<Vec<Value>>>,
    /// The path, token and resource of each request.
    pub requests: Arc<Mutex<Vec<(String, String, Value)>>>,
}

pub async fn logbook() -> Logbook {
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
    pub fn shipper(&self, identity: Option<Identity>) -> Shipper {
        Shipper::start(&self.url.parse().unwrap(), "roundhouse", identity).unwrap()
    }

    pub fn texts(&self) -> Vec<String> {
        let lines = self.lines.lock().unwrap();
        let text = |line: &Value| line["body"]["stringValue"].as_str().unwrap().to_string();
        lines.iter().map(text).collect()
    }
}

pub fn attribute<'a>(of: &'a Value, key: &str) -> &'a Value {
    let attributes = of["attributes"].as_array().unwrap();
    let found = attributes.iter().find(|one| one["key"] == key);
    found.map_or(&Value::Null, |one| &one["value"])
}
