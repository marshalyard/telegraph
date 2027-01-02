//! Sending lines to logbook, as OpenTelemetry's logs over HTTP.
//!
//! A call never waits for this. Lines wait in a queue of bounded size, in which one thing may use
//! only a share, so that one that prints without end does not push out the lines of the others.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{HeaderValue, CONTENT_TYPE};
use http::{Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full, Limited};
use serde_json::{json, Value};
use tokio::sync::Notify;

use super::{cut, Level, Line, MOST_ID, MOST_TEXT};
use crate::client::{self, Http};
use crate::identity::{Identity, Name};
use crate::trace::random;

/// The most that waits, in bytes.
const QUEUE: usize = 4 << 20;
/// The most of it for one thing.
const SHARE: usize = QUEUE / 4;
/// The most lines and bytes in one request.
const BATCH: usize = 512;
const BATCH_BYTES: usize = 1 << 20;
const EVERY: Duration = Duration::from_secs(1);
/// The longest pause before trying again.
const PAUSE: Duration = Duration::from_secs(30);
const ANSWER: Duration = Duration::from_secs(5);
/// How long stopping waits for the lines to be sent.
const LAST: Duration = Duration::from_secs(5);
/// About what a line takes besides its text.
const EACH: usize = 200;

/// Sends lines. Cheap to clone.
#[derive(Clone)]
pub struct Shipper(Arc<Shared>);

struct Shared {
    queue: Mutex<Queue>,
    /// There is a full batch, or somebody waits for all to be sent.
    now: Notify,
    sent: AtomicU64,
    dropped: AtomicU64,
    /// The name of the component that sends.
    own: String,
}

#[derive(Default)]
struct Queue {
    lines: VecDeque<Queued>,
    bytes: usize,
    /// The bytes that each thing has in the queue.
    by: HashMap<String, usize>,
    /// The lines of each thing that there was no room for, and that nothing was said about yet.
    missing: HashMap<String, u64>,
    /// Numbers the lines of this run.
    number: u64,
}

struct Queued {
    about: String,
    bytes: usize,
    record: Value,
}

impl Queue {
    fn has_room(&self, about: &str, bytes: usize) -> bool {
        let used = self.by.get(about).copied().unwrap_or(0);
        self.bytes + bytes <= QUEUE && used + bytes <= SHARE
    }

    fn put(&mut self, line: &Line, time: SystemTime, text: &str) {
        self.number += 1;
        let bytes = EACH + line.about.len() + text.len();
        let record = record(line, time, text, self.number);
        self.bytes += bytes;
        *self.by.entry(line.about.into()).or_default() += bytes;
        self.lines.push_back(Queued {
            about: line.about.into(),
            bytes,
            record,
        });
    }

    /// Says where lines are missing, for every thing that has room again.
    fn tell_missing(&mut self) {
        let room: Vec<String> = self
            .missing
            .keys()
            .filter(|about| self.has_room(about, SHARE / 4))
            .cloned()
            .collect();
        for about in room {
            let Some(count) = self.missing.remove(&about) else {
                continue;
            };
            let line = Line {
                level: Some(Level::Warn),
                ..Line::about(&about)
            };
            let text = format!("{count} lines are missing here");
            self.put(&line, SystemTime::now(), &text);
        }
    }

    fn take_front(&mut self, count: usize) {
        for line in self.lines.drain(..count) {
            self.bytes -= line.bytes;
            if let Some(used) = self.by.get_mut(&line.about) {
                *used -= line.bytes;
                if *used == 0 {
                    self.by.remove(&line.about);
                }
            }
        }
    }
}

impl Shipper {
    /// Sends to the logbook at `url`, as the component `service`, signed by `identity` if it has
    /// one. Spawns the task that does so, so it must be called within the runtime.
    pub fn start(url: &Uri, service: &str, identity: Option<Identity>) -> io::Result<Self> {
        let (client, _) = client::http(url.scheme_str() == Some("https"))?;
        let endpoint = format!("{}/v1/logs", url.to_string().trim_end_matches('/'));
        let endpoint = endpoint.parse().map_err(io::Error::other)?;
        let shared = Arc::new(Shared {
            queue: Mutex::default(),
            now: Notify::new(),
            sent: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            own: match &identity {
                Some(identity) => identity.name.to_string(),
                None => format!("stationmaster::component/{service}"),
            },
        });
        let sender = Sender {
            client,
            endpoint,
            service: service.into(),
            run: format!("{:016x}{:016x}", random(), random()),
            identity,
            audience: crate::guard::component("logbook").map_err(io::Error::other)?,
        };
        tokio::spawn(send(shared.clone(), sender));
        Ok(Self(shared))
    }

    /// Puts a line in the queue, or counts it as dropped if there is no room.
    pub fn push(&self, line: &Line, time: SystemTime, text: &str) {
        let text = text.trim_end_matches(['\r', '\n']);
        let mut queue = self.0.queue();
        let missing = queue.missing.contains_key(line.about);
        // What is missing is said first, so that there has to be room for that too.
        let needed = EACH + line.about.len() + text.len().min(MOST_TEXT);
        let needed = needed + if missing { 2 * EACH } else { 0 };
        if !queue.has_room(line.about, needed) {
            *queue.missing.entry(line.about.into()).or_default() += 1;
            self.0.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if missing {
            queue.tell_missing();
        }
        queue.put(line, time, text);
        if queue.lines.len() >= BATCH {
            self.0.now.notify_one();
        }
    }

    pub(super) fn own(&self) -> &str {
        &self.0.own
    }

    /// How many lines were sent and how many were dropped.
    pub fn counts(&self) -> (u64, u64) {
        let (sent, dropped) = (&self.0.sent, &self.0.dropped);
        (
            sent.load(Ordering::Relaxed),
            dropped.load(Ordering::Relaxed),
        )
    }

    /// Sends what is waiting, giving logbook a few seconds. For stopping.
    pub async fn flush(&self) {
        let until = Instant::now() + LAST;
        while Instant::now() < until {
            {
                let mut queue = self.0.queue();
                queue.tell_missing();
                if queue.lines.is_empty() {
                    return;
                }
            }
            self.0.now.notify_one();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

impl Shared {
    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Sender {
    client: Http,
    endpoint: Uri,
    service: String,
    run: String,
    identity: Option<Identity>,
    audience: Name,
}

enum Sent {
    Taken,
    /// It would be refused again.
    Refused(StatusCode),
    /// It may be taken later.
    Failed(String),
}

async fn send(shared: Arc<Shared>, sender: Sender) {
    let mut pause = EVERY;
    let mut failing = false;
    loop {
        tokio::select! {
            () = shared.now.notified() => {}
            () = tokio::time::sleep(pause) => {}
        }
        loop {
            let records: Vec<Value> = {
                let queue = shared.queue();
                let mut bytes = 0;
                let fits = queue.lines.iter().take(BATCH).take_while(|line| {
                    let first = bytes == 0;
                    bytes += line.bytes;
                    first || bytes <= BATCH_BYTES
                });
                fits.map(|line| line.record.clone()).collect()
            };
            let count = records.len();
            if count == 0 {
                break;
            }
            match sender.post(records).await {
                Sent::Taken => {
                    shared.sent.fetch_add(count as u64, Ordering::Relaxed);
                    if failing {
                        eprintln!("logbook is taking lines again");
                        failing = false;
                    }
                    pause = EVERY;
                }
                Sent::Refused(status) => {
                    shared.dropped.fetch_add(count as u64, Ordering::Relaxed);
                    if !failing {
                        eprintln!("warning: logbook refuses lines: status {status}");
                        failing = true;
                    }
                    pause = EVERY;
                }
                Sent::Failed(problem) => {
                    if !failing {
                        eprintln!("warning: cannot send lines to logbook: {problem}");
                        failing = true;
                    }
                    pause = (pause * 2).min(PAUSE);
                    break;
                }
            }
            let mut queue = shared.queue();
            queue.take_front(count);
            queue.tell_missing();
        }
    }
}

impl Sender {
    async fn post(&self, records: Vec<Value>) -> Sent {
        let body = json!({"resourceLogs": [{
            "resource": {"attributes": [
                string("service.name", &self.service),
                string("logbook.run", &self.run),
            ]},
            "scopeLogs": [{"scope": {"name": self.service}, "logRecords": records}],
        }]});
        let body = match serde_json::to_vec(&body) {
            Ok(body) => body,
            Err(problem) => return Sent::Failed(problem.to_string()),
        };
        let mut request = Request::new(Full::new(Bytes::from(body)));
        *request.method_mut() = Method::POST;
        *request.uri_mut() = self.endpoint.clone();
        if let Some(identity) = &self.identity {
            request
                .headers_mut()
                .extend(identity.headers(&self.audience));
        }
        let json = HeaderValue::from_static("application/json");
        request.headers_mut().insert(CONTENT_TYPE, json);
        let response = match tokio::time::timeout(ANSWER, self.client.request(request)).await {
            Ok(Ok(response)) => response,
            Ok(Err(problem)) => return Sent::Failed(client::describe(&problem)),
            Err(_) => return Sent::Failed("timed out".into()),
        };
        let status = response.status();
        let body = Limited::new(response.into_body(), 64 << 10).collect();
        let _ = tokio::time::timeout(ANSWER, body).await;
        if status.is_success() {
            Sent::Taken
        } else if status == StatusCode::TOO_MANY_REQUESTS
            || status.is_server_error()
            // logbook may not have this component's key yet, as when it was just registered.
            || (status == StatusCode::UNAUTHORIZED && self.identity.is_some())
        {
            Sent::Failed(format!("status {status}"))
        } else {
            Sent::Refused(status)
        }
    }
}

fn string(key: &str, value: &str) -> Value {
    json!({"key": key, "value": {"stringValue": value}})
}

/// A line as OpenTelemetry's log data model has it.
fn record(line: &Line, time: SystemTime, text: &str, number: u64) -> Value {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let kept = cut(text, MOST_TEXT);
    let mut attributes = vec![
        string("logbook.about", cut(line.about, MOST_ID)),
        json!({"key": "logbook.number", "value": {"intValue": number.to_string()}}),
    ];
    if let Some(instance) = line.instance {
        attributes.push(string("logbook.instance", cut(instance, MOST_ID)));
    }
    if let Some(call) = line.call {
        attributes.push(string("logbook.call", cut(call, MOST_ID)));
    }
    if let Some(event) = line.event {
        attributes.push(string("logbook.event", cut(event, MOST_ID)));
    }
    if kept.len() < text.len() {
        attributes.push(json!({"key": "logbook.cut", "value": {"boolValue": true}}));
    }
    let mut record = json!({
        "timeUnixNano": since.as_nanos().to_string(),
        "body": {"stringValue": kept},
        "attributes": attributes,
    });
    if let Some(level) = line.level {
        record["severityNumber"] = json!(level.severity());
        record["severityText"] = json!(level.name());
    }
    if let Some(trace) = line.trace {
        record["traceId"] = json!(cut(trace, MOST_ID));
    }
    record
}
