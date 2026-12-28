//! A component's guard, with a stationmaster that only has a feed.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD};
use http::header::AUTHORIZATION;
use http::HeaderMap;
use ring::signature::Ed25519KeyPair;
use serde_json::{json, Value};
use telegraph::access::{Ask, Decision};
use telegraph::guard::{component, Entry, Guard, Refusals, Rules, Settings};
use telegraph::identity::{Identity, Key, Name, HEADER, SHORT, SIGN_IN};
use telegraph::metrics::Text;
use telegraph::testing::{signs, Stationmaster, TIMES};
use tokio::task::JoinHandle;

const CALL: &str = "roundhouse:CallFunction";
const RESIZE: &str = "roundhouse:shop:function/resize";

fn name(text: &str) -> Name {
    text.parse().unwrap()
}

fn entry(value: Value) -> Entry {
    serde_json::from_value(value).unwrap()
}

fn policy(effect: &str) -> Entry {
    entry(json!({"policy": {"applies_to": "holders", "statements": [
        {"effect": effect, "actions": [CALL], "resources": ["roundhouse:shop:*"]}]}}))
}

/// Stationmaster, a roundhouse that follows it, an account and pointsman.
struct Station {
    folder: tempfile::TempDir,
    station: Stationmaster,
    ci: Identity,
    pointsman: Identity,
}

impl std::ops::Deref for Station {
    type Target = Stationmaster;

    fn deref(&self) -> &Stationmaster {
        &self.station
    }
}

impl std::ops::DerefMut for Station {
    fn deref_mut(&mut self) -> &mut Stationmaster {
        &mut self.station
    }
}

impl Station {
    async fn new() -> Self {
        Self::with("roundhouse").await
    }

    /// With this name for the instance of roundhouse.
    async fn with(instance: &str) -> Self {
        let folder = tempfile::tempdir().unwrap();
        let storage = folder.path().join("storage");
        let station = Stationmaster::new(instance, &storage, folder.path(), TIMES).await;
        Self {
            ci: station.identity("stationmaster:shop:account/ci"),
            pointsman: station.identity("stationmaster::component/pointsman"),
            folder,
            station,
        }
    }

    fn settings(&self) -> Settings {
        Settings {
            url: format!("http://{}", self.address).parse().unwrap(),
            public_key: self.identity.key.public().clone(),
            name: None,
            max_age: None,
        }
    }

    async fn guard(&self, settings: &Settings) -> (Arc<Guard>, JoinHandle<()>) {
        let storage = self.folder.path().join("storage");
        let opened = Guard::open("roundhouse", settings, &storage, TIMES).await;
        let (guard, run) = opened.unwrap();
        (Arc::new(guard), tokio::spawn(run))
    }

    /// An account that may call the functions of `shop`.
    async fn shop(&mut self) {
        self.set("stationmaster:shop:policy/call", &policy("allow"));
        let mut ci = signs(&self.ci, &[]);
        ci.holds = vec![name("stationmaster:shop:policy/call")];
        self.set("stationmaster:shop:account/ci", &ci);
        let pointsman = signs(&self.pointsman, &[("pointsman", "destination")]);
        self.set("stationmaster::component/pointsman", &pointsman);
    }
}

/// A token of the account for roundhouse, with these times.
fn signed(station: &Station, mut claims: Value) -> String {
    let name = station.ci.name.as_str();
    claims["iss"] = json!(name);
    claims["sub"] = json!(name);
    claims["aud"] = json!([component("roundhouse").unwrap()]);
    let key = station.ci.key.public().to_string();
    let header = json!({"alg": "EdDSA", "typ": "marshalyard+jwt", "kid": key});
    let encode = |value: &Value| BASE64_URL_SAFE_NO_PAD.encode(value.to_string());
    let text = format!("{}.{}", encode(&header), encode(&claims));
    let file = station.folder.path().join(name.replace([':', '/'], "-"));
    let pair = Ed25519KeyPair::from_pkcs8(&std::fs::read(file).unwrap()).unwrap();
    let signature = BASE64_URL_SAFE_NO_PAD.encode(pair.sign(text.as_bytes()));
    format!("{text}.{signature}")
}

async fn until(what: &str, holds: impl Fn() -> bool) {
    let start = Instant::now();
    while !holds() {
        assert!(start.elapsed() < Duration::from_secs(60), "never: {what}");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// The status for a request by `who`, in the name of `subject`, to call `function`.
fn call(guard: &Guard, who: &Identity, subject: &str, function: &str) -> u16 {
    let to = component("roundhouse").unwrap();
    let token = who.token(&name(subject), &[&to], SHORT);
    let mut headers = HeaderMap::from_iter([(HEADER, token.parse().unwrap())]);
    let caller = match guard.caller(&mut headers, false) {
        Ok(caller) => caller,
        Err(refusal) => return refusal.status().as_u16(),
    };
    assert_eq!(caller.as_str(), subject);
    assert!(headers.is_empty());
    let ask = Ask {
        caller: &caller,
        action: CALL,
        resource: &name(function),
        facts: &[],
    };
    guard
        .allow(&ask, None)
        .map_or_else(|no| no.status().as_u16(), |()| 200)
}

#[tokio::test]
async fn changes_count_as_soon_as_they_arrive() {
    let mut station = Station::new().await;
    let (guard, _run) = station.guard(&station.settings()).await;
    let ci = station.ci.clone();
    let ci = |guard: &Guard| call(guard, &ci, "stationmaster:shop:account/ci", RESIZE);
    station.shop().await;
    station.settled().await;
    assert_eq!(ci(&guard), 200);
    // Through a group, which comes and goes.
    station.set("stationmaster:shop:policy/no", &policy("deny"));
    let trap = json!({"holds": ["stationmaster:shop:policy/no"], "members": ["stationmaster:shop:account/ci"]});
    station.set("stationmaster:shop:group/g", &entry(trap));
    station.settled().await;
    assert_eq!(ci(&guard), 403);
    let empty = json!({"holds": ["stationmaster:shop:policy/no"]});
    station.set("stationmaster:shop:group/g", &entry(empty));
    station.settled().await;
    assert_eq!(ci(&guard), 200);
    station.remove("stationmaster:shop:policy/call");
    station.settled().await;
    assert_eq!(ci(&guard), 403);
    // The key is gone.
    station.remove("stationmaster:shop:account/ci");
    station.settled().await;
    assert_eq!(ci(&guard), 401);

    let mut text = Text::default();
    guard.metrics("roundhouse", &mut text);
    let text = text.finish();
    for line in [
        "roundhouse_access_checks_total{result=\"allowed\"} 2\n",
        "roundhouse_access_checks_total{result=\"denied\"} 2\n",
        "roundhouse_access_checks_total{result=\"unknown\"} 1\n",
        "roundhouse_stationmaster_connected 1\n",
        "roundhouse_policies_age_seconds 0\n",
    ] {
        assert!(text.contains(line), "{line} is not in {text}");
    }
}

#[tokio::test]
async fn a_destination_may_call_its_target_and_do_nothing_else() {
    let mut station = Station::new().await;
    let (guard, _run) = station.guard(&station.settings()).await;
    station.shop().await;
    station.settled().await;
    let pointsman = station.pointsman.clone();
    let there = "roundhouse:billing:function/f";
    let to = "pointsman:shop:destination/resize";
    assert_eq!(call(&guard, &pointsman, to, RESIZE), 200);
    // Not across tenants, not as pointsman itself, and not as what pointsman does not speak for.
    assert_eq!(call(&guard, &pointsman, to, there), 403);
    assert_eq!(
        call(&guard, &pointsman, pointsman.name.as_str(), RESIZE),
        403
    );
    for other in [
        RESIZE,
        "gatehouse:shop:route/r",
        "stationmaster:shop:account/ci",
    ] {
        assert_eq!(call(&guard, &pointsman, other, RESIZE), 401);
    }
    // An account does not become a destination by saying so.
    assert_eq!(call(&guard, &station.ci, to, RESIZE), 401);
    // The other tenant can allow it, and any tenant can deny it.
    let mut open = entry(
        json!({"policy": {"applies_to": {"resource": there}, "statements": [
        {"effect": "allow", "actions": [CALL], "principals": [to]}]}}),
    );
    station.set("stationmaster:billing:policy/open", &open);
    let limit = json!({"policy": {"applies_to": "tenant", "statements": [
        {"effect": "deny", "actions": [CALL], "resources": [RESIZE]}]}});
    station.set("stationmaster:shop:limit/limit", &entry(limit));
    station.settled().await;
    assert_eq!(call(&guard, &pointsman, to, there), 200);
    assert_eq!(call(&guard, &pointsman, to, RESIZE), 403);
    open.policy = None;
    station.set("stationmaster:billing:policy/open", &open);
    station.settled().await;
    assert_eq!(call(&guard, &pointsman, to, there), 403);
}

#[tokio::test]
async fn it_goes_on_without_stationmaster() {
    let mut station = Station::new().await;
    let ci = station.ci.clone();
    let ci = |guard: &Guard| call(guard, &ci, "stationmaster:shop:account/ci", RESIZE);
    let settings = station.settings();
    let mut nowhere = settings.clone();
    nowhere.url = "http://127.0.0.1:1".parse().unwrap();

    // Nothing was ever received, so an event has to wait.
    let (guard, run) = station.guard(&nowhere).await;
    assert_eq!(ci(&guard), 503);
    run.abort();
    let (guard, run) = station.guard(&settings).await;
    station.shop().await;
    station.settled().await;
    assert_eq!(ci(&guard), 200);
    run.abort();
    let _ = run.await;

    let (guard, run) = station.guard(&nowhere).await;
    assert_eq!(ci(&guard), 200);
    run.abort();
    // The copy is a second old at most, as far as the disk knows.
    let limited = |age| Settings {
        max_age: Some(age),
        ..nowhere.clone()
    };
    let (guard, _run) = station.guard(&limited(Duration::from_secs(60))).await;
    assert_eq!(ci(&guard), 200);
    let (guard, _run) = station.guard(&limited(Duration::from_millis(1))).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert_eq!(ci(&guard), 503);
}

#[tokio::test]
async fn the_age_counts_from_when_the_connection_was_lost() {
    let mut station = Station::new().await;
    let ci = station.ci.clone();
    let ci = |guard: &Guard| call(guard, &ci, "stationmaster:shop:account/ci", RESIZE);
    let settings = Settings {
        max_age: Some(Duration::from_millis(300)),
        ..station.settings()
    };
    let (guard, _run) = station.guard(&settings).await;
    station.shop().await;
    station.settled().await;
    // For longer than the limit, but connected.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(ci(&guard), 200);
    station.feed.close();
    until("it is too old", || ci(&guard) == 503).await;
}

#[tokio::test]
async fn a_token_is_taken_from_where_it_may_be() {
    let mut station = Station::new().await;
    let (guard, _run) = station.guard(&station.settings()).await;
    station.shop().await;
    station.settled().await;
    let to = component("roundhouse").unwrap();
    let token = station.ci.token(&station.ci.name, &[&to], SHORT);
    let bearer =
        || HeaderMap::from_iter([(AUTHORIZATION, format!("Bearer {token}").parse().unwrap())]);
    assert!(guard.caller(&mut bearer(), true).is_ok());
    // It is removed all the same.
    let mut headers = bearer();
    assert_eq!(guard.caller(&mut headers, false).unwrap_err().status(), 401);
    assert!(headers.is_empty());
    assert_eq!(
        guard
            .caller(&mut HeaderMap::new(), true)
            .unwrap_err()
            .status(),
        401
    );
    let elsewhere = station.ci.headers(&component("pointsman").unwrap());
    assert_eq!(
        guard
            .caller(&mut elsewhere.clone(), true)
            .unwrap_err()
            .status(),
        401
    );
}

#[tokio::test]
async fn a_stranger_is_told_what_would_be_taken() {
    let mut station = Station::new().await;
    let (guard, _run) = station.guard(&station.settings()).await;
    station.shop().await;
    station.settled().await;
    for token in [None, Some("x")] {
        for bearer in [true, false] {
            let mut headers = HeaderMap::new();
            if let Some(token) = token {
                headers.insert(HEADER, token.parse().unwrap());
            }
            let refusal = guard.caller(&mut headers, bearer).unwrap_err();
            assert_eq!(refusal.status(), 401);
            // Where `Authorization` is not taken, offering it would mislead.
            let challenge = refusal.headers().get("www-authenticate");
            assert_eq!(
                challenge.map(|c| c.as_bytes()),
                bearer.then_some(&b"Bearer"[..])
            );
        }
    }
}

#[tokio::test]
async fn an_account_signs_in() {
    let mut station = Station::new().await;
    let (guard, _run) = station.guard(&station.settings()).await;
    let here = component("roundhouse").unwrap();
    let token = |valid| station.ci.token(&station.ci.name, &[&here], valid);
    let (hour, day) = (token(SIGN_IN), token(SIGN_IN * 24));
    let status = |token: Option<&str>| match guard.signed_in(token) {
        Ok(caller) => {
            assert_eq!(caller.as_str(), "stationmaster:shop:account/ci");
            200
        }
        Err(refusal) => refusal.status().as_u16(),
    };
    // Nobody is known yet, which will pass.
    assert_eq!(status(Some(&hour)), 503);
    station.shop().await;
    station.settled().await;
    assert_eq!(status(Some(&hour)), 200);
    for wrong in [None, Some(""), Some("x"), Some(&*day)] {
        assert_eq!(status(wrong), 401);
    }
    // One that has ended is no reason to wait, but to sign in again.
    let ended = signed(&station, json!({"iat": 1000, "exp": 4600}));
    let refusal = guard.signed_in(Some(&ended)).unwrap_err();
    assert_eq!(refusal.status(), 401);
    let mut headers = HeaderMap::from_iter([(HEADER, ended.parse().unwrap())]);
    assert_eq!(guard.caller(&mut headers, true).unwrap_err().status(), 503);
    // Everywhere else a minute is still the limit.
    let mut headers = HeaderMap::from_iter([(HEADER, hour.parse().unwrap())]);
    assert_eq!(guard.caller(&mut headers, true).unwrap_err().status(), 401);
    // Its key is gone, so the hour is over.
    station.remove("stationmaster:shop:account/ci");
    station.settled().await;
    assert_eq!(status(Some(&hour)), 401);
    let mut text = Text::default();
    guard.metrics("x", &mut text);
    let unknown = "x_access_checks_total{result=\"unknown\"} 8\n";
    assert!(text.finish().contains(unknown));
}

#[tokio::test]
async fn an_instance_has_its_own_name_and_the_audience_of_all() {
    let mut station = Station::with("roundhouse-2").await;
    let mut settings = station.settings();
    settings.name = Some("roundhouse-2".into());
    let (guard, _run) = station.guard(&settings).await;
    station.shop().await;
    station.settled().await;
    assert_eq!(guard.identity().name, component("roundhouse-2").unwrap());
    // Senders say `roundhouse`, as they do not know which one answers.
    let ci = station.ci.clone();
    assert_eq!(
        call(&guard, &ci, "stationmaster:shop:account/ci", RESIZE),
        200
    );
}

#[test]
fn a_change_with_a_mistake_changes_nothing() {
    let folder = tempfile::tempdir().unwrap();
    let rules = Rules::default();
    let call = name("stationmaster:shop:policy/call");
    rules.set(&call, policy("allow")).unwrap();
    let ci = Identity {
        name: name("stationmaster:shop:account/ci"),
        key: Arc::new(Key::open(&folder.path().join("ci")).unwrap()),
    };
    let holder = Entry {
        holds: vec![call.clone()],
        ..signs(&ci, &[])
    };
    rules.set(&ci.name, holder.clone()).unwrap();
    let mut broken = policy("allow");
    broken.policy.as_mut().unwrap().statements.clear();
    assert!(rules.set(&call, broken).is_err());
    // A key that is said to be someone else's.
    assert!(rules
        .set(&name("stationmaster:shop:account/eve"), holder)
        .is_err());
    let resource = name(RESIZE);
    let ask = Ask {
        caller: &ci.name,
        action: CALL,
        resource: &resource,
        facts: &[],
    };
    assert!(rules.decide(&ask).allowed());
    let audience = component("roundhouse").unwrap();
    let token = ci.token(&ci.name, &[&audience], SHORT);
    assert_eq!(rules.caller(&token, &audience).unwrap().name, ci.name);
    // What an older version cannot read is refused, and not half understood.
    let odd: Result<Entry, _> = serde_json::from_value(json!({"holds": [], "expires": 7}));
    assert!(odd.is_err());
}

#[test]
fn a_repeated_refusal_is_written_once() {
    let refusals = Refusals::default();
    let (caller, resource) = (name("stationmaster::user/mira"), name(RESIZE));
    let ask = Ask {
        caller: &caller,
        action: CALL,
        resource: &resource,
        facts: &[],
    };
    let no = Decision::NothingAllows {
        tenant: "shop".into(),
    };
    let line = refusals.line(&ask, &no, Some("7")).unwrap();
    assert_eq!(
        line,
        "refused: stationmaster::user/mira may not roundhouse:CallFunction on \
         roundhouse:shop:function/resize: no policy of tenant shop allows it trace_id=7"
    );
    assert_eq!(refusals.line(&ask, &no, None), None);
    // Asking for ever more things does not fill the memory or the log.
    let lines: BTreeMap<_, _> = (0..5000)
        .filter_map(|i| {
            let resource = name(&format!("{RESIZE}{i}"));
            let ask = Ask {
                resource: &resource,
                ..ask
            };
            refusals.line(&ask, &no, None).map(|line| (i, line))
        })
        .collect();
    assert_eq!(lines.len(), 1023);
}
