//! What a component counts for its server: running totals since it started, so that one that is sent again adds
//! nothing, and a lost one is made good by the next.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use serde::{Deserialize, Serialize};

use crate::trace::random;

/// How much of one thing was used since a run of a component began.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Total {
    pub tenant: String,
    /// Such as `function/resize`. Empty for what is the tenant's as a whole.
    pub resource: String,
    /// Such as `calls`.
    pub measure: String,
    pub number: u64,
}

/// A total as a server gets it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Used {
    /// Totals of another run started from zero again.
    pub run: String,
    pub total: Total,
}

/// Where a component counts. Clones count in the same place.
#[derive(Clone)]
pub struct Usage(Arc<Shared>);

struct Shared {
    run: String,
    counts: Mutex<BTreeMap<Key, Count>>,
}

/// Tenant, resource and measure.
type Key = (String, String, String);

#[derive(Default)]
struct Count {
    total: u64,
    /// What the server was last sent, on this connection.
    sent: Option<u64>,
}

impl Default for Usage {
    fn default() -> Self {
        let run = format!("{:016x}", random());
        let counts = Mutex::default();
        Self(Arc::new(Shared { run, counts }))
    }
}

impl Usage {
    /// Takes a moment only, so that it can be called while a request waits.
    pub fn add(&self, tenant: &str, resource: &str, measure: &str, by: u64) {
        if by == 0 {
            return;
        }
        let key = (tenant.into(), resource.into(), measure.into());
        let mut counts = self.counts();
        let count = counts.entry(key).or_default();
        count.total = count.total.saturating_add(by);
    }

    /// The name of this run.
    pub fn run(&self) -> &str {
        &self.0.run
    }

    fn counts(&self) -> MutexGuard<'_, BTreeMap<Key, Count>> {
        // A count is whole after every change.
        self.0
            .counts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Those that the server has not been sent as they are now.
    pub(super) fn changed(&self) -> Vec<Total> {
        let counts = self.counts();
        let changed = counts
            .iter()
            .filter(|(_, count)| count.sent != Some(count.total));
        changed
            .map(|((tenant, resource, measure), count)| Total {
                tenant: tenant.clone(),
                resource: resource.clone(),
                measure: measure.clone(),
                number: count.total,
            })
            .collect()
    }

    pub(super) fn arrived(&self, totals: &[Total]) {
        let mut counts = self.counts();
        for one in totals {
            let key = (
                one.tenant.clone(),
                one.resource.clone(),
                one.measure.clone(),
            );
            if let Some(count) = counts.get_mut(&key) {
                count.sent = Some(one.number);
            }
        }
    }

    /// Everything is sent anew, as the server may hold less than it did.
    pub(super) fn forget(&self) {
        self.counts()
            .values_mut()
            .for_each(|count| count.sent = None);
    }
}
