//! The server's end.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Response, StatusCode};
use hyper::body::{Body, Frame};
use tokio::sync::{mpsc, watch};

use super::{
    digest, signed, Claim, Health, Id, Item, Message, Refusal, Report, Times, Total, Used, MAX_LINE,
};
use crate::identity::{Key, Name};
use crate::server::{answer, Reply};

/// How many removals are remembered. A component that missed more gets the full list.
const REMOVALS: usize = 1024;

/// What one component should hold. It is kept in memory: the server stores the items, and makes the
/// feed from them when it starts.
///
/// Every change needs a higher revision than the one before. A server whose data was restored from a
/// backup **must take a new identity**, because it will use revisions again for other changes.
#[derive(Clone)]
pub struct Feed(Arc<Shared>);

struct Shared {
    component: Name,
    key: Arc<Key>,
    times: Times,
    state: Mutex<State>,
    /// Counts what the open connection should look at.
    news: watch::Sender<u64>,
    /// Counts what was heard of the component.
    heard: watch::Sender<u64>,
}

struct State {
    now: Claim,
    items: BTreeMap<Id, Item>,
    /// By revision. Those up to `forgotten` are not here.
    removed: BTreeMap<u64, Id>,
    forgotten: u64,
    /// The number of the newest connection; older ones end.
    connection: u64,
    connected: bool,
    closed: bool,
    /// The component's digest did not match, so it needs the full list.
    differs: bool,
    /// That list was sent already on this connection. Once is enough: if it did not help, neither
    /// would the next.
    corrected: bool,
    /// What the component holds instead, if that does not lead to `now`.
    mismatch: Option<Claim>,
    /// What an operator said may be replaced.
    accepted: Option<Claim>,
    heard: Option<Instant>,
    revision: Option<u64>,
    refused: Vec<Refusal>,
    working: Vec<Refusal>,
    health: Option<Health>,
    /// The totals not yet taken, by run, tenant, resource and measure.
    used: BTreeMap<(String, String, String, String), u64>,
}

/// What a server knows about a component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    /// It is connected and has reported lately. If not, it may still be running.
    pub connected: bool,
    /// It has dealt with every change up to this one, as of its last report.
    pub revision: Option<u64>,
    pub refused: Vec<Refusal>,
    /// What it knows of and is not done with yet. What was there before goes on.
    pub working: Vec<Refusal>,
    /// As of its last report that said it. A component that says nothing has none.
    pub health: Option<Health>,
    /// It holds the state of another server, or a later one, and changes nothing until
    /// [`Feed::accept`].
    pub mismatch: Option<Claim>,
}

impl Feed {
    /// `key` is the server's, and `component` is who the items are for.
    pub fn new(component: Name, key: Arc<Key>, now: Claim, items: Vec<Item>, times: Times) -> Self {
        let state = State {
            forgotten: now.revision,
            now,
            items: items
                .into_iter()
                .map(|item| (item.id.clone(), item))
                .collect(),
            removed: BTreeMap::new(),
            connection: 0,
            connected: false,
            closed: false,
            differs: false,
            corrected: false,
            mismatch: None,
            accepted: None,
            heard: None,
            revision: None,
            refused: Vec::new(),
            working: Vec::new(),
            health: None,
            used: BTreeMap::new(),
        };
        Self(Arc::new(Shared {
            component,
            key,
            times,
            state: Mutex::new(state),
            news: watch::channel(0).0,
            heard: watch::channel(0).0,
        }))
    }

    /// Adds or replaces an item. An error is one that can never be sent.
    pub fn set(&self, item: Item) -> Result<(), String> {
        let long = json(&Message::Set(item.clone())).len();
        if long > MAX_LINE {
            return Err(format!("too large: {long} bytes of {MAX_LINE}"));
        }
        let mut state = self.state();
        state.next(item.revision)?;
        state.items.insert(item.id.clone(), item);
        drop(state);
        self.wake();
        Ok(())
    }

    pub fn remove(&self, id: &Id, revision: u64) -> Result<(), String> {
        let mut state = self.state();
        state.next(revision)?;
        if state.items.remove(id).is_some() {
            state.removed.insert(revision, id.clone());
        }
        if state.removed.len() > REMOVALS {
            if let Some((forgotten, _)) = state.removed.pop_first() {
                state.forgotten = forgotten;
            }
        }
        drop(state);
        self.wake();
        Ok(())
    }

    /// Answers [`CONNECT`](super::CONNECT), once the caller has been checked. `query` is that of the
    /// request. The connection that the component had before ends.
    pub fn connect(&self, query: Option<&str>) -> Response<Stream> {
        let (to, stream) = mpsc::channel(16);
        let mut response = Response::new(Stream(stream));
        let (nonce, held) = match asked(query.unwrap_or_default()) {
            Some(asked) => asked,
            None => {
                *response.status_mut() = StatusCode::BAD_REQUEST;
                return response;
            }
        };
        let mut state = self.state();
        if state.closed {
            *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
            return response;
        }
        state.connection += 1;
        let own = state.connection;
        let follows = held.as_ref().is_none_or(|held| {
            held.identity == state.now.identity && held.revision <= state.now.revision
        });
        let replaces = state.accepted.clone().filter(|_| held == state.accepted);
        let hello = Message::Hello {
            server: state.now.clone(),
            replaces: replaces.clone(),
        };
        state.heard = Some(Instant::now());
        state.connected = follows || replaces.is_some();
        state.mismatch = held.clone().filter(|_| !state.connected);
        state.differs = false;
        state.corrected = false;
        let sent = held.filter(|_| follows).map(|held| held.revision);
        let goes_on = state.connected;
        drop(state);
        // An older connection ends.
        self.wake();
        self.tell();
        let feed = self.clone();
        tokio::spawn(async move {
            let mut lines = Lines {
                to,
                nonce,
                count: 0,
            };
            // Without the rest, the component has nothing to act on.
            if feed.line(&mut lines, &json(&hello)).await && goes_on {
                feed.send(lines, own, sent).await;
            }
            let mut state = feed.state();
            if state.connection == own {
                state.connected = false;
            }
            drop(state);
            feed.tell();
        });
        let lines = HeaderValue::from_static("text/plain");
        response.headers_mut().insert(CONTENT_TYPE, lines);
        response
    }

    /// Sends what changed after `sent` until the component leaves or connects again.
    async fn send(&self, mut lines: Lines, own: u64, mut sent: Option<u64>) {
        let mut news = self.0.news.subscribe();
        loop {
            news.mark_unchanged();
            let messages = {
                let mut state = self.state();
                if state.connection != own || state.closed {
                    return;
                }
                if std::mem::take(&mut state.differs) {
                    sent = None;
                }
                let messages = state.after(sent);
                sent = Some(state.now.revision);
                messages
            };
            for message in messages {
                if !self.line(&mut lines, &message).await {
                    return;
                }
            }
            tokio::select! {
                _ = news.changed() => {}
                () = lines.to.closed() => return,
                () = tokio::time::sleep(self.0.times.heartbeat) => {
                    if !self.line(&mut lines, &json(&Message::Alive {})).await {
                        return;
                    }
                }
            }
        }
    }

    /// Signs and sends one message. `false` if the component has left.
    async fn line(&self, lines: &mut Lines, message: &[u8]) -> bool {
        let Shared { component, key, .. } = &*self.0;
        let signature = key.sign(&signed(component, &lines.nonce, lines.count, message));
        lines.count += 1;
        let line = [signature.as_bytes(), b" ", message, b"\n"].concat();
        lines.to.send(line.into()).await.is_ok()
    }

    /// Answers [`REPORT`](super::REPORT), once the caller has been checked.
    pub fn report(&self, body: &[u8]) -> Reply {
        let Ok(report) = serde_json::from_slice::<Report>(body) else {
            return answer(StatusCode::BAD_REQUEST, "not a report");
        };
        let mut state = self.state();
        if report.held.identity != state.now.identity || report.held.revision > state.now.revision {
            return answer(StatusCode::CONFLICT, "from another state");
        }
        state.heard = Some(Instant::now());
        state.accepted = None;
        state.revision = Some(report.held.revision);
        state.refused = report.refused;
        state.working = report.working;
        state.health = report.health.or(state.health.take());
        for total in report.usage {
            let run = report.run.clone();
            let key = (run, total.tenant, total.resource, total.measure);
            let number = state.used.entry(key).or_default();
            *number = total.number.max(*number);
        }
        let differs = report.held.revision == state.now.revision
            && report.digest != digest(state.items.values())
            && !state.corrected;
        state.differs |= differs;
        state.corrected |= differs;
        drop(state);
        self.tell();
        if differs {
            eprintln!("warning: a component holds other items than it should; sending all of them");
            self.wake();
        }
        answer(StatusCode::NO_CONTENT, "")
    }

    /// The totals that arrived since this was last called. Each is the whole of its run so far.
    pub fn take_used(&self) -> Vec<Used> {
        let used = std::mem::take(&mut self.state().used);
        let used = used.into_iter();
        used.map(|((run, tenant, resource, measure), number)| Used {
            run,
            total: Total {
                tenant,
                resource,
                measure,
                number,
            },
        })
        .collect()
    }

    /// Lets this server replace what the component holds, although it came from another state. An
    /// operator decides that. `false` if there is no mismatch.
    pub fn accept(&self) -> bool {
        let mut state = self.state();
        state.accepted = state.mismatch.clone();
        state.accepted.is_some()
    }

    pub fn seen(&self) -> Seen {
        let state = self.state();
        let lately = |heard: Instant| heard.elapsed() < self.0.times.silence;
        Seen {
            connected: state.connected && state.heard.is_some_and(lately),
            revision: state.revision,
            refused: state.refused.clone(),
            working: state.working.clone(),
            health: state.health.clone(),
            mismatch: state.mismatch.clone(),
        }
    }

    /// Changes whenever the component reports, connects or leaves, so that the server can look at once
    /// at what it has [`seen`](Self::seen). Nothing tells that a component has gone silent.
    pub fn heard(&self) -> watch::Receiver<u64> {
        self.0.heard.subscribe()
    }

    /// Ends the connection and takes no other. Needed before the server can stop.
    pub fn close(&self) {
        self.state().closed = true;
        self.wake();
    }

    fn wake(&self) {
        self.0.news.send_modify(|count| *count += 1);
    }

    fn tell(&self) {
        self.0.heard.send_modify(|count| *count += 1);
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // Nothing can panic between two changes that belong together.
        self.0.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl State {
    fn next(&mut self, revision: u64) -> Result<(), String> {
        let last = self.now.revision;
        if revision <= last {
            return Err(format!("revision {revision} does not follow {last}"));
        }
        self.now.revision = revision;
        Ok(())
    }

    /// The messages that lead from `sent` to now, in the order of the changes.
    fn after(&self, sent: Option<u64>) -> Vec<Vec<u8>> {
        let known = sent.filter(|sent| *sent >= self.forgotten);
        let mut changes: Vec<(u64, Message)> = self
            .items
            .values()
            .filter(|item| known.is_none_or(|known| item.revision > known))
            .map(|item| (item.revision, Message::Set(item.clone())))
            .collect();
        let mut lines = Vec::new();
        match known {
            Some(known) => {
                let removed = self.removed.range(known + 1..);
                changes.extend(removed.map(|(&revision, id)| {
                    let id = id.clone();
                    (revision, Message::Remove { id, revision })
                }));
            }
            None => lines.push(json(&Message::List {
                revision: self.now.revision,
                count: changes.len(),
            })),
        }
        changes.sort_by_key(|(revision, _)| *revision);
        lines.extend(changes.iter().map(|(_, message)| json(message)));
        lines
    }
}

fn json(message: &Message) -> Vec<u8> {
    // Only maps with keys that are not text cannot be written, and there are none.
    serde_json::to_vec(message).unwrap_or_default()
}

/// One connection's way to the component.
struct Lines {
    to: mpsc::Sender<Bytes>,
    /// Chosen by the component, so that nothing said before can be repeated to it.
    nonce: String,
    count: u64,
}

/// The nonce, and what the component says it holds. An identity is letters, digits and `-`, so
/// nothing is escaped.
fn asked(query: &str) -> Option<(String, Option<Claim>)> {
    let (mut nonce, mut identity, mut revision) = (None, None, None);
    for pair in query.split('&') {
        match pair.split_once('=') {
            Some(("nonce", value)) => nonce = Some(value.to_string()),
            Some(("identity", value)) => identity = Some(value.to_string()),
            Some(("revision", value)) => revision = Some(value.parse().ok()?),
            _ => {}
        }
    }
    let held = match (identity, revision) {
        (Some(identity), Some(revision)) => Some(Claim { identity, revision }),
        (None, None) => None,
        _ => return None,
    };
    let random = |nonce: &String| nonce.len() == 32 && nonce.bytes().all(|b| b.is_ascii_hexdigit());
    Some((nonce.filter(random)?, held))
}

/// The body that never ends by itself.
pub struct Stream(mpsc::Receiver<Bytes>);

impl Body for Stream {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let line = self.0.poll_recv(context);
        line.map(|line| line.map(|line| Ok(Frame::data(line))))
    }
}
