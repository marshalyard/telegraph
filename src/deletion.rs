//! Tenants that were deleted, for a component that keeps something of them.
//!
//! stationmaster tells of each as an item, for good. The component hands [`Deletions`] to its guard with
//! [`Guard::open_removing`](crate::guard::Guard::open_removing), removes what is [`wanted`](Deletions::wanted),
//! and says [`done`](Deletions::done). It is asked again each time it starts, so removing has to be safe
//! to repeat.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::json;
use tokio::sync::{mpsc, Notify};

use crate::connection::{Id, Item, Progress};
use crate::identity::Name;

/// The kind of the item, as in its name.
pub const KIND: &str = "deletion";

/// The item that tells a component that `tenant` was deleted. Its field is one that a component from
/// before there were deletions does not know, so that it refuses it and does not take it for done.
pub fn item(tenant: &str, revision: u64) -> Result<Item, String> {
    let name: Name = format!("stationmaster::{KIND}/{tenant}").parse()?;
    Ok(Item {
        id: id(&name),
        revision,
        spec: json!({ "deletion": tenant }),
    })
}

fn id(name: &Name) -> Id {
    crate::guard::item_id(name)
}

/// The tenants that a component has been told of. Clones are the same.
#[derive(Clone)]
pub struct Deletions(Arc<Shared>);

struct Shared {
    all: Mutex<BTreeMap<String, State>>,
    asked: Notify,
    /// Told when the work on a tenant has ended.
    ended: mpsc::UnboundedSender<String>,
    to_hear: Mutex<Option<mpsc::UnboundedReceiver<String>>>,
}

enum State {
    Wanted,
    Done,
    Failed {
        why: String,
        /// Said to stationmaster, so that the next time it is tried anew.
        is_told: bool,
    },
}

impl Default for Deletions {
    fn default() -> Self {
        let (ended, to_hear) = mpsc::unbounded_channel();
        Self(Arc::new(Shared {
            all: Mutex::default(),
            asked: Notify::new(),
            ended,
            to_hear: Mutex::new(Some(to_hear)),
        }))
    }
}

impl Deletions {
    /// Those to remove now.
    pub fn wanted(&self) -> Vec<String> {
        let all = self.all();
        let wanted = all
            .iter()
            .filter(|(_, state)| matches!(state, State::Wanted));
        wanted.map(|(tenant, _)| tenant.clone()).collect()
    }

    /// Waits until something is asked for, which may have been before. For one caller.
    pub async fn asked(&self) {
        self.0.asked.notified().await;
    }

    /// Whether this tenant was deleted, removed here or not yet. Nothing is to be made in it.
    pub fn is_deleted(&self, tenant: &str) -> bool {
        self.all().contains_key(tenant)
    }

    /// Nothing of `tenant` is left here.
    pub fn done(&self, tenant: &str) {
        self.end(tenant, State::Done);
    }

    /// It cannot be removed now, and will be asked for again later.
    pub fn failed(&self, tenant: &str, why: &str) {
        let why = why.into();
        self.end(
            tenant,
            State::Failed {
                why,
                is_told: false,
            },
        );
    }

    fn end(&self, tenant: &str, state: State) {
        self.all().insert(tenant.into(), state);
        // Nobody listens in a component that has no stationmaster.
        let _ = self.0.ended.send(tenant.into());
    }

    fn all(&self) -> MutexGuard<'_, BTreeMap<String, State>> {
        // Each entry is whole after every change.
        self.0.all.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How far the removal is, asking for it if it is not asked for.
    pub(crate) fn progress(&self, tenant: &str) -> Result<Progress, String> {
        let mut all = self.all();
        let state = all.entry(tenant.into()).or_insert_with(|| {
            self.0.asked.notify_one();
            State::Wanted
        });
        match state {
            State::Done => return Ok(Progress::Done),
            State::Failed { why, is_told } if !*is_told => {
                *is_told = true;
                return Err(why.clone());
            }
            State::Failed { .. } => {
                *state = State::Wanted;
                self.0.asked.notify_one();
            }
            State::Wanted => {}
        }
        Ok(Progress::Working("removing what the tenant had".into()))
    }

    /// For the one that reports to stationmaster.
    pub(crate) fn to_hear(&self) -> Option<mpsc::UnboundedReceiver<String>> {
        let mut to_hear = self.0.to_hear.lock();
        to_hear
            .as_deref_mut()
            .ok()
            .and_then(std::option::Option::take)
    }
}
