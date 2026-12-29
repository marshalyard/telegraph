//! Keeps the items that a component holds the same as those on a server, such as stationmaster or
//! signalbox.
//!
//! The component connects and listens, with a [`Follower`]; the server has a [`Feed`] for each
//! component. The [design](https://marshalyard.github.io/docs/design/signalbox.html) says why.
//!
//! `GET /v1/connect?nonce=...&identity=...&revision=...` says what the component has. The answer
//! never ends, and has a signature and a JSON message on each line. `POST /v1/report` says what became
//! of it.
//!
//! Each signature covers the component, the nonce, the number of the line and the message, so that
//! nobody in between can change, repeat, leave out or reorder anything. What is sent can be read
//! without TLS, though.

mod feed;
mod follow;
mod usage;

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::identity::Name;

pub use feed::{Feed, Seen, Stream};
pub use follow::{Apply, Follower, Progress, Server, Status};
pub use usage::{Total, Usage, Used};

/// Where a component connects, and where it reports.
pub const CONNECT: &str = "/v1/connect";
pub const REPORT: &str = "/v1/report";

/// The longest message, so that a broken server cannot fill the memory.
const MAX_LINE: usize = 1024 * 1024;

/// What an item is known by.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Id {
    pub kind: String,
    pub name: String,
}

/// One thing that a component needs to know, always whole.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Item {
    #[serde(flatten)]
    pub id: Id,
    /// Grows with every change on the server.
    pub revision: u64,
    pub spec: Value,
}

/// A state of a server: which database, and how far it had come.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub identity: String,
    pub revision: u64,
}

/// An item that a component did not take or let go of, or not yet, and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    #[serde(flatten)]
    pub id: Id,
    pub reason: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Message {
    /// Always first.
    Hello {
        #[serde(flatten)]
        server: Claim,
        /// What an operator allowed this server to replace, although it does not follow from it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        replaces: Option<Claim>,
    },
    /// The next `count` messages are items, and there are no others.
    List {
        revision: u64,
        count: usize,
    },
    Set(Item),
    Remove {
        #[serde(flatten)]
        id: Id,
        revision: u64,
    },
    /// Sent when there is nothing to say, so that silence means a broken connection.
    Alive {},
}

/// Whether a component can take work, as its `/readyz` says, and which version it is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Health {
    pub ready: bool,
    /// Why not. Empty when it is.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default)]
    pub version: String,
}

/// Everything that the server needs to know, so that a lost report is made good by the next.
#[derive(Debug, Serialize, Deserialize)]
struct Report {
    #[serde(flatten)]
    held: Claim,
    digest: String,
    refused: Vec<Refusal>,
    /// Left out by older components, and ignored by older servers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    working: Vec<Refusal>,
    /// This and what follows is also left out by older components, and by those that do not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    health: Option<Health>,
    /// Of `usage`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    run: String,
    /// The totals that changed since a report that arrived. There can be more in further reports.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    usage: Vec<Total>,
}

/// How long things may take. Both ends need the same.
#[derive(Clone, Copy, Debug)]
pub struct Times {
    /// Between messages, and between reports.
    pub heartbeat: Duration,
    /// Without a message or a report, the other end is taken for lost.
    pub silence: Duration,
    /// Before a refused item is tried again.
    pub retry: Duration,
    /// Before connecting again: at first, and at most.
    pub reconnect: (Duration, Duration),
}

impl Default for Times {
    fn default() -> Self {
        Self {
            heartbeat: Duration::from_secs(15),
            silence: Duration::from_secs(45),
            retry: Duration::from_secs(30),
            reconnect: (Duration::from_secs(1), Duration::from_secs(60)),
        }
    }
}

/// What the signature of a line covers. No part before the message can contain a line break.
fn signed(component: &Name, nonce: &str, number: u64, message: &[u8]) -> Vec<u8> {
    let mut all = format!("marshalyard-feed\n{component}\n{nonce}\n{number}\n").into_bytes();
    all.extend_from_slice(message);
    all
}

/// Differs when the items differ. It finds mistakes, not forgeries: this is FNV-1a.
fn digest<'a>(items: impl Iterator<Item = &'a Item>) -> String {
    let mut lines: Vec<String> = items
        .map(|item| format!("{:?} {:?} {}\n", item.id.kind, item.id.name, item.revision))
        .collect();
    lines.sort_unstable();
    let hash = lines
        .iter()
        .flat_map(|line| line.bytes())
        .fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
        });
    format!("{hash:016x}")
}
