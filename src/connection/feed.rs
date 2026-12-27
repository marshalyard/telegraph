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

use super::{digest, Claim, Id, Item, Message, Refusal, Report, Times, MAX_LINE};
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
    times: Times,
    state: Mutex<State>,
    /// Counts what the open connection should look at.
    news: watch::Sender<u64>,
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
}

/// What a server knows about a component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    /// It is connected and has reported lately. If not, it may still be running.
    pub connected: bool,
    /// It has dealt with every change up to this one, as of its last report.
    pub revision: Option<u64>,
    pub refused: Vec<Refusal>,
    /// It holds the state of another server, or a later one, and changes nothing until
    /// [`Feed::accept`].
    pub mismatch: Option<Claim>,
}

impl Feed {
    pub fn new(now: Claim, items: Vec<Item>, times: Times) -> Self {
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
        };
        Self(Arc::new(Shared {
            times,
            state: Mutex::new(state),
            news: watch::channel(0).0,
        }))
    }

    /// Adds or replaces an item. An error is one that can never be sent.
    pub fn set(&self, item: Item) -> Result<(), String> {
        let long = line(&Message::Set(item.clone())).len();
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
        let (lines, stream) = mpsc::channel(16);
        let mut response = Response::new(Stream(stream));
        let held = match held(query.unwrap_or_default()) {
            Ok(held) => held,
            Err(()) => {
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
        let feed = self.clone();
        tokio::spawn(async move {
            // Without the rest, the component has nothing to act on.
            if lines.send(line(&hello)).await.is_ok() && goes_on {
                feed.send(&lines, own, sent).await;
            }
            let mut state = feed.state();
            if state.connection == own {
                state.connected = false;
            }
        });
        let json = HeaderValue::from_static("application/x-ndjson");
        response.headers_mut().insert(CONTENT_TYPE, json);
        response
    }

    /// Sends what changed after `sent` until the component leaves or connects again.
    async fn send(&self, lines: &mpsc::Sender<Bytes>, own: u64, mut sent: Option<u64>) {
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
                if lines.send(message).await.is_err() {
                    return;
                }
            }
            tokio::select! {
                _ = news.changed() => {}
                () = lines.closed() => return,
                () = tokio::time::sleep(self.0.times.heartbeat) => {
                    if lines.send(line(&Message::Alive {})).await.is_err() {
                        return;
                    }
                }
            }
        }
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
        let differs = report.held.revision == state.now.revision
            && report.digest != digest(state.items.values())
            && !state.corrected;
        state.differs |= differs;
        state.corrected |= differs;
        drop(state);
        if differs {
            eprintln!("warning: a component holds other items than it should; sending all of them");
            self.wake();
        }
        answer(StatusCode::NO_CONTENT, "")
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
            mismatch: state.mismatch.clone(),
        }
    }

    /// Ends the connection and takes no other. Needed before the server can stop.
    pub fn close(&self) {
        self.state().closed = true;
        self.wake();
    }

    fn wake(&self) {
        self.0.news.send_modify(|count| *count += 1);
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
    fn after(&self, sent: Option<u64>) -> Vec<Bytes> {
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
            None => lines.push(line(&Message::List {
                revision: self.now.revision,
                count: changes.len(),
            })),
        }
        changes.sort_by_key(|(revision, _)| *revision);
        lines.extend(changes.iter().map(|(_, message)| line(message)));
        lines
    }
}

fn line(message: &Message) -> Bytes {
    // Only maps with keys that are not text cannot be written, and there are none.
    let mut line = serde_json::to_vec(message).unwrap_or_default();
    line.push(b'\n');
    line.into()
}

/// What a component says it holds. An identity is letters, digits and `-`, so nothing is escaped.
fn held(query: &str) -> Result<Option<Claim>, ()> {
    let (mut identity, mut revision) = (None, None);
    for pair in query.split('&') {
        match pair.split_once('=') {
            Some(("identity", value)) => identity = Some(value.to_string()),
            Some(("revision", value)) => revision = Some(value.parse().map_err(|_| ())?),
            _ => {}
        }
    }
    match (identity, revision) {
        (Some(identity), Some(revision)) => Ok(Some(Claim { identity, revision })),
        (None, None) => Ok(None),
        _ => Err(()),
    }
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
