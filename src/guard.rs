//! Who is calling a component, and whether they may: the one question that each component asks.
//!
//! A [`Guard`] holds a component's copy of what stationmaster knows, and keeps it up to date over the
//! [connection](crate::connection). Requests are checked against the copy, so nothing waits for
//! stationmaster, and nothing stops when it is down.

use std::collections::{BTreeMap, BTreeSet};
use std::future::{pending, Future};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use http::header::WWW_AUTHENTICATE;
use http::{HeaderMap, StatusCode, Uri};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};

use crate::access::{Access, Ask, Decision, Policy};
use crate::client;
use crate::connection::{Apply, Follower, Id, Item, Progress, Server, Status, Times};
use crate::deletion::{self, Deletions};
use crate::identity::{take, Caller, Identity, Key, Name, PublicKey, Refused, Signer, Signers};
use crate::live::Live;
use crate::metrics::Text;
use crate::server::{answer, with, Reply};

/// Repeated refusals are written to the log again only after this.
const QUIET: Duration = Duration::from_secs(60);
/// How many different refusals are remembered for that.
const REMEMBERED: usize = 1024;

/// All that a component needs to know about one thing, such as a policy, a group or an account.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// What it says, if it is a policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<Policy>,
    /// The policies that it gives.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub holds: Vec<Name>,
    /// Who gets what it gives, if it is a group.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<Name>,
    /// How to recognise its tokens, if it signs any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<Signer>,
}

impl Entry {
    /// As an item for a [`Feed`](crate::connection::Feed).
    pub fn item(&self, name: &Name, revision: u64) -> Result<Item, String> {
        let spec = serde_json::to_value(self).map_err(|problem| problem.to_string())?;
        let id = item_id(name);
        Ok(Item { id, revision, spec })
    }
}

/// What the item of a thing is known by.
pub fn item_id(name: &Name) -> Id {
    Id {
        kind: name.kind().into(),
        name: name.to_string(),
    }
}

/// Everything known about identities and permissions, always ready to decide.
#[derive(Default)]
pub struct Rules {
    access: Access,
    signers: Live<Signers>,
    known: Mutex<Known>,
}

#[derive(Default)]
struct Known {
    entries: BTreeMap<Name, Entry>,
    groups_of: BTreeMap<Name, BTreeSet<Name>>,
}

impl Rules {
    /// Adds or replaces what is known about one thing. If there is something wrong with it, nothing
    /// changes.
    pub fn set(&self, name: &Name, entry: Entry) -> Result<(), String> {
        if entry.signer.as_ref().is_some_and(|s| s.name != *name) {
            return Err(format!("the key of {name} is another's"));
        }
        if let Some(policy) = &entry.policy {
            self.access.set_policy(name, policy)?;
        }
        self.change(name, Some(entry));
        Ok(())
    }

    pub fn remove(&self, name: &Name) {
        self.change(name, None);
    }

    fn change(&self, name: &Name, entry: Option<Entry>) {
        let mut known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        let known = &mut *known;
        let new = entry.clone().unwrap_or_default();
        let old = match entry {
            Some(entry) => known.entries.insert(name.clone(), entry),
            None => known.entries.remove(name),
        };
        let old = old.unwrap_or_default();
        if old.policy.is_some() && new.policy.is_none() {
            self.access.remove_policy(name);
        }
        for member in &old.members {
            if let Some(groups) = known.groups_of.get_mut(member) {
                groups.remove(name);
                if groups.is_empty() {
                    known.groups_of.remove(member);
                }
            }
        }
        for member in &new.members {
            let groups = known.groups_of.entry(member.clone()).or_default();
            groups.insert(name.clone());
        }
        let changed: BTreeSet<&Name> = old.members.iter().chain(&new.members).collect();
        for changed in changed.into_iter().chain([name]) {
            let own = known.entries.get(changed).map(|entry| &entry.holds);
            let groups = known.groups_of.get(changed);
            let all = own
                .into_iter()
                .flatten()
                .chain(groups.into_iter().flatten());
            self.access.set_holds(changed, all.cloned());
        }
        if old.signer != new.signer {
            let signers = known.entries.values().filter_map(|e| e.signer.clone());
            self.signers.replace(Signers::new(signers));
        }
    }

    /// Who sent this token to `audience`.
    pub fn caller(&self, token: &str, audience: &Name) -> Result<Caller, Refused> {
        self.signers.with(|signers| signers.check(token, audience))
    }

    /// Like [`caller`](Self::caller), and an account may use one token for an hour.
    pub fn signed_in(&self, token: &str, audience: &Name) -> Result<Caller, Refused> {
        self.signers
            .with(|signers| signers.check_sign_in(token, audience))
    }

    pub fn decide(&self, ask: &Ask<'_>) -> Decision {
        self.access.decide(ask)
    }
}

/// Writes refusals to the log, without repeating one that happens again and again.
#[derive(Default)]
pub struct Refusals(Mutex<BTreeMap<String, (Instant, u64)>>);

impl Refusals {
    /// The line to write, if there should be one.
    pub fn line(&self, ask: &Ask<'_>, decision: &Decision, trace: Option<&str>) -> Option<String> {
        let what = refused(ask);
        let now = Instant::now();
        let recent = |(at, _): &(Instant, u64)| now.duration_since(*at) < QUIET;
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(seen) = all.get_mut(&what).filter(|seen| recent(seen)) {
            seen.1 += 1;
            return None;
        }
        if all.len() >= REMEMBERED {
            all.retain(|_, seen| recent(seen));
        }
        // Someone may be asking for one thing after another. `/metrics` counts them all.
        if all.len() >= REMEMBERED {
            return None;
        }
        let more = match all.insert(what.clone(), (now, 0)) {
            Some((_, more)) if more > 0 => format!(", and {more} more like it before"),
            _ => String::new(),
        };
        let trace = trace.map_or_else(String::new, |id| format!(" trace_id={id}"));
        Some(format!("refused: {what}: {decision}{more}{trace}"))
    }
}

/// What a refused caller learns: not which policy decided.
pub fn refused(ask: &Ask<'_>) -> String {
    format!("{} may not {} on {}", ask.caller, ask.action, ask.resource)
}

/// The `stationmaster` section of a config, once checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub url: Uri,
    pub public_key: PublicKey,
    /// The name of this instance, if it is not that of the component.
    pub name: Option<String>,
    /// How old the copy may be while stationmaster cannot be reached. `None` is without limit.
    pub max_age: Option<Duration>,
}

/// Knows who may do what with a component.
pub struct Guard {
    /// Whom tokens have to be for. All instances of a component have the same.
    audience: Name,
    identity: Identity,
    rules: Arc<Rules>,
    status: watch::Receiver<Status>,
    /// When the copy that was there at the start had last changed.
    copied: Option<SystemTime>,
    max_age: Option<Duration>,
    refusals: Refusals,
    allowed: AtomicU64,
    denied: AtomicU64,
    unknown: AtomicU64,
}

/// What components are called as callers and as receivers of tokens.
pub fn component(name: &str) -> Result<Name, String> {
    format!("stationmaster::component/{name}").parse()
}

impl Guard {
    /// Opens the key and the copy in `storage`, and makes them if there are none. The copy is kept up to
    /// date for as long as the returned future runs.
    pub async fn open(
        component: &str,
        settings: &Settings,
        storage: &Path,
        times: Times,
    ) -> io::Result<(Self, impl Future<Output = ()> + Send)> {
        Self::follow(component, settings, storage, times, None).await
    }

    /// The same, for a component that keeps something of tenants: it learns from `deletions` which to
    /// remove. A component opened without cannot, and says so to stationmaster.
    pub async fn open_removing(
        component: &str,
        settings: &Settings,
        storage: &Path,
        times: Times,
        deletions: &Deletions,
    ) -> io::Result<(Self, impl Future<Output = ()> + Send)> {
        let deletions = Some(deletions.clone());
        Self::follow(component, settings, storage, times, deletions).await
    }

    async fn follow(
        component: &str,
        settings: &Settings,
        storage: &Path,
        times: Times,
        deletions: Option<Deletions>,
    ) -> io::Result<(Self, impl Future<Output = ()> + Send)> {
        let audience = self::component(component).map_err(io::Error::other)?;
        let own = settings.name.as_deref().unwrap_or(component);
        let identity = Identity {
            name: self::component(own).map_err(io::Error::other)?,
            key: Arc::new(Key::open(&storage.join("identity.key"))?),
        };
        let (client, _) = client::http(settings.url.scheme_str() == Some("https"))?;
        let server = Server {
            url: settings.url.clone(),
            client,
            identity: identity.clone(),
            name: self::component("stationmaster").map_err(io::Error::other)?,
            key: settings.public_key.clone(),
            times,
        };
        let copy = storage.join("stationmaster.json");
        let changed = std::fs::metadata(&copy).and_then(|copy| copy.modified());
        let rules = Arc::<Rules>::default();
        let ended = deletions.as_ref().and_then(Deletions::to_hear);
        let apply = Copy {
            rules: rules.clone(),
            deletions,
            ended,
        };
        let follower = Follower::open(server, copy, apply).await?;
        let guard = Self {
            audience,
            identity,
            rules,
            status: follower.status(),
            copied: changed.ok(),
            max_age: settings.max_age,
            refusals: Refusals::default(),
            allowed: AtomicU64::new(0),
            denied: AtomicU64::new(0),
            unknown: AtomicU64::new(0),
        };
        Ok((guard, follower.run()))
    }

    /// Who this component is, for signing. An operator has to tell stationmaster its public key.
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// Who sent a request, or the answer that refuses it. The token is taken out of `headers`, also if it
    /// is not accepted. `bearer` allows it in `Authorization` too.
    pub fn caller(&self, headers: &mut HeaderMap, bearer: bool) -> Result<Name, Reply> {
        let token = take(headers, bearer);
        self.usable()?;
        let Some(token) = token else {
            return Err(challenged(
                self.stranger("a Marshalyard-Token is needed"),
                bearer,
            ));
        };
        self.rules
            .caller(&token, &self.audience)
            .map(|caller| caller.name)
            .map_err(|refused| match refused {
                Refused::Wrong(_) => challenged(self.stranger("the token is not valid"), bearer),
                // The clock may be set right soon, and an event must not be lost until then.
                Refused::Time => {
                    self.unknown.fetch_add(1, Ordering::Relaxed);
                    let text = "the token's time is not now: is the clock right?";
                    answer(StatusCode::SERVICE_UNAVAILABLE, text)
                }
            })
    }

    /// Who sent a request, where people sign in with a token and use it for up to an hour. Each tool
    /// sends it in its own way, so the component takes it out of the request.
    pub fn signed_in(&self, token: Option<&str>) -> Result<Name, Reply> {
        self.usable()?;
        let Some(token) = token else {
            return Err(self.stranger("a token is needed; sign in first"));
        };
        self.rules
            .signed_in(token, &self.audience)
            .map(|caller| caller.name)
            .map_err(|refused| match refused {
                Refused::Wrong(_) => self.stranger("the token is not valid"),
                Refused::Time => self.stranger("the token has ended; sign in again"),
            })
    }

    fn stranger(&self, text: &str) -> Reply {
        self.unknown.fetch_add(1, Ordering::Relaxed);
        answer(StatusCode::UNAUTHORIZED, text)
    }

    /// Whether a caller may do something, or the answer that refuses it. `trace` is for the log.
    pub fn allow(&self, ask: &Ask<'_>, trace: Option<&str>) -> Result<(), Reply> {
        self.usable()?;
        let decision = self.rules.decide(ask);
        if decision.allowed() {
            self.allowed.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        self.denied.fetch_add(1, Ordering::Relaxed);
        if let Some(line) = self.refusals.line(ask, &decision, trace) {
            crate::info!("{line}");
        }
        Err(answer(StatusCode::FORBIDDEN, &refused(ask)))
    }

    /// Without a copy nobody can be known. This passes, so callers should try again.
    fn usable(&self) -> Result<(), Reply> {
        let later = |text| Err(answer(StatusCode::SERVICE_UNAVAILABLE, text));
        match (self.age(), self.max_age) {
            (None, _) => later("no permissions were received from stationmaster yet"),
            (Some(age), Some(most)) if age > most => {
                later("the copy of the permissions is too old")
            }
            _ => Ok(()),
        }
    }

    /// For how long the copy may have been out of date. `None` if there is none.
    fn age(&self) -> Option<Duration> {
        let status = self.status.borrow();
        status.revision?;
        if status.connected {
            return Some(Duration::ZERO);
        }
        if let Some(lost) = status.lost {
            return Some(lost.elapsed());
        }
        // Not connected since the start. It may have been checked later than it changed, but nothing
        // says so.
        let changed = self.copied.map(|at| at.elapsed().unwrap_or_default());
        Some(changed.unwrap_or(Duration::MAX))
    }

    /// Adds what an operator should watch, with names that start with that of the component.
    pub fn metrics(&self, component: &str, text: &mut Text) {
        let name = format!("{component}_access_checks_total");
        text.head(&name, "counter", "Requests that were checked, by result.");
        for (result, count) in [
            ("allowed", &self.allowed),
            ("denied", &self.denied),
            ("unknown", &self.unknown),
        ] {
            let count = count.load(Ordering::Relaxed);
            text.sample(&name, &format!("result=\"{result}\""), count);
        }
        let status = self.status.borrow().clone();
        let name = format!("{component}_stationmaster_connected");
        text.head(&name, "gauge", "Whether stationmaster can be reached.");
        text.sample(&name, "", u8::from(status.connected));
        let name = format!("{component}_policies_refused");
        let help = "Changes from stationmaster that could not be used.";
        text.head(&name, "gauge", help);
        text.sample(&name, "", status.refused);
        if let Some(age) = self.age() {
            let name = format!("{component}_policies_age_seconds");
            let help = "For how long the copy of the policies may have been out of date.";
            text.head(&name, "gauge", help);
            text.sample(&name, "", age.as_secs());
        }
    }
}

/// Tells a caller that was not recognised what would be: a bearer token, where that is taken.
fn challenged(refusal: Reply, bearer: bool) -> Reply {
    match bearer {
        true => with(refusal, WWW_AUTHENTICATE, "Bearer"),
        false => refusal,
    }
}

struct Copy {
    rules: Arc<Rules>,
    deletions: Option<Deletions>,
    ended: Option<mpsc::UnboundedReceiver<String>>,
}

impl Apply for Copy {
    async fn set(&mut self, item: &Item) -> Result<Progress, String> {
        if item.id.kind == deletion::KIND {
            let problem = "this component cannot remove what a tenant had";
            let deletions = self.deletions.as_ref().ok_or(problem)?;
            let tenant = item.spec["deletion"].as_str().ok_or("it names no tenant")?;
            return deletions.progress(tenant);
        }
        let entry = Entry::deserialize(&item.spec).map_err(|problem| problem.to_string())?;
        self.rules.set(&item.id.name.parse()?, entry)?;
        Ok(Progress::Done)
    }

    async fn remove(&mut self, id: &Id) -> Result<Progress, String> {
        // A deletion is told for good, and if it were not, there would be nothing to take back.
        if id.kind != deletion::KIND {
            self.rules.remove(&id.name.parse()?);
        }
        Ok(Progress::Done)
    }

    async fn ended(&mut self) -> Id {
        let tenant = match &mut self.ended {
            Some(ended) => ended.recv().await,
            None => None,
        };
        let name = tenant.and_then(|tenant| deletion::item(&tenant, 0).ok());
        match name {
            Some(item) => item.id,
            None => pending().await,
        }
    }
}
