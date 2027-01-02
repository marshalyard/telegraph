//! Users of applications, whose tokens come from any [OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html)
//! provider. These are not the tokens of [`identity`](crate::identity), which say who runs the platform.
//!
//! What is accepted is strict, going by [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725): the keys
//! come from the issuer that was named before, never from the token, and a key decides the algorithm.

use std::fmt;
use std::str::FromStr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use http::Uri;
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk, KeyAlgorithm, PublicKeyUse};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde_json::{Map, Value};

use crate::identity::install;
use crate::outside::{Fetcher, Origin};

/// What a token says about its user.
pub type Claims = Map<String, Value>;

/// Tokens with many groups are long. Longer ones would not fit into the headers of a request.
const MAX_TOKEN: usize = 16 << 10;
const MAX_KEYS: usize = 100;
const MAX_DOCUMENT: usize = 256 << 10;
/// How far two clocks may be apart, in seconds.
const LEEWAY: u64 = 60;

/// How often keys are fetched. Shorter in tests.
#[derive(Debug, Clone, Copy)]
pub struct Times {
    /// Once they are this old and used again. So a key that the issuer took back is forgotten.
    pub refresh: Duration,
    /// At most, for a token whose key is not known. Anyone can make one up.
    pub unknown: Duration,
    /// After it failed, when there are none yet.
    pub retry: Duration,
}

impl Default for Times {
    fn default() -> Self {
        Self {
            refresh: Duration::from_secs(10 * 60),
            unknown: Duration::from_secs(60),
            retry: Duration::from_secs(5),
        }
    }
}

/// The address that an issuer is known by, such as `https://login.example`. It is compared as it is
/// written, as the `iss` of a token has to be the same.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Issuer(String);

impl Issuer {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Which server it is on.
    pub fn origin(&self) -> Option<Origin> {
        Origin::of(&self.0.parse().ok()?)
    }
}

impl fmt::Display for Issuer {
    fn fmt(&self, to: &mut fmt::Formatter) -> fmt::Result {
        to.write_str(&self.0)
    }
}

impl FromStr for Issuer {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let uri = text.parse::<Uri>().ok();
        let plain = uri.is_some_and(|uri| Origin::of(&uri).is_some() && uri.query().is_none());
        match plain && !text.contains('#') {
            true => Ok(Self(text.into())),
            false => Err(format!(
                "`{text}` is not an address such as https://login.example"
            )),
        }
    }
}

/// Why a token is not accepted. What it says is for the log, not for whoever sent the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    Wrong(&'static str),
    /// Its key is not one that is known.
    UnknownKey,
    /// The issuer's keys could not be fetched, so nothing is known about the token.
    Unavailable(String),
}

impl fmt::Display for Refused {
    fn fmt(&self, to: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Wrong(why) => to.write_str(why),
            Self::UnknownKey => to.write_str("signed with an unknown key"),
            Self::Unavailable(why) => write!(to, "the keys of the issuer are not known: {why}"),
        }
    }
}

struct Key {
    id: Option<String>,
    algorithm: Algorithm,
    key: DecodingKey,
}

/// The public keys of an issuer.
pub struct Keys(Vec<Key>);

impl Keys {
    /// Reads a [set of keys](https://www.rfc-editor.org/rfc/rfc7517#section-5). Those of other kinds are
    /// left out, as issuers have some that are not for tokens.
    pub fn read(document: &[u8]) -> Result<Self, String> {
        let document: Value =
            serde_json::from_slice(document).map_err(|_| "its keys are not JSON")?;
        let all = document["keys"].as_array().ok_or("it has no `keys`")?;
        if all.len() > MAX_KEYS {
            return Err(format!("it has more than {MAX_KEYS} keys"));
        }
        let keys: Vec<Key> = all.iter().filter_map(key).collect();
        match keys.is_empty() {
            true => Err("it has no key for RS256, ES256 or EdDSA".into()),
            false => Ok(Self(keys)),
        }
    }

    /// What a token says, if `issuer` made it for `audience` and it is valid now.
    pub fn check(&self, token: &str, issuer: &Issuer, audience: &str) -> Result<Claims, Refused> {
        use Refused::Wrong;
        install();
        if token.len() > MAX_TOKEN {
            return Err(Wrong("too long"));
        }
        // Nothing in the header is trusted: it only chooses among the keys that are known here.
        let header = decode_header(token).map_err(|_| Wrong("not a token"))?;
        // Issuers sign other things too, such as notes that someone signed out.
        let kind = header.typ.unwrap_or_default().to_ascii_lowercase();
        if !["", "jwt", "at+jwt", "application/at+jwt"].contains(&kind.as_str()) {
            return Err(Wrong("another kind of token"));
        }
        if header.crit.is_some() {
            return Err(Wrong("it asks for something that is not known here"));
        }
        let fits = |key: &&Key| key.algorithm == header.alg;
        let key = match &header.kid {
            Some(id) => self
                .0
                .iter()
                .filter(|key| key.id.as_ref() == Some(id))
                .find(fits),
            None => {
                let mut all = self.0.iter().filter(fits);
                // Which one is not a guess if there is only one.
                all.next().filter(|_| all.next().is_none())
            }
        };
        let key = key.ok_or(Refused::UnknownKey)?;

        let mut rules = Validation::new(key.algorithm);
        rules.leeway = LEEWAY;
        rules.validate_nbf = true;
        rules.set_audience(&[audience]);
        rules.set_required_spec_claims(&["exp", "aud", "iss", "sub"]);
        let claims = decode::<Claims>(token, &key.key, &rules);
        let claims = claims.map_err(|problem| match problem.kind() {
            ErrorKind::ExpiredSignature => Wrong("its time is over"),
            ErrorKind::ImmatureSignature => Wrong("its time has not come"),
            ErrorKind::InvalidAudience => Wrong("meant for someone else"),
            _ => Wrong("not valid"),
        })?;
        let claims = claims.claims;
        // The library would take a list of issuers too, which nobody has a use for.
        if claims.get("iss").and_then(Value::as_str) != Some(issuer.as_str()) {
            return Err(Wrong("another issuer's"));
        }
        if claims
            .get("sub")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            return Err(Wrong("it names no user"));
        }
        // It is only good together with a key of the sender, which was not asked for.
        if claims.contains_key("cnf") {
            return Err(Wrong("bound to a key of its sender"));
        }
        Ok(claims)
    }
}

fn key(raw: &Value) -> Option<Key> {
    let jwk: Jwk = serde_json::from_value(raw.clone()).ok()?;
    let common = &jwk.common;
    if !matches!(common.public_key_use, None | Some(PublicKeyUse::Signature)) {
        return None;
    }
    let (algorithm, named) = match &jwk.algorithm {
        AlgorithmParameters::RSA(_) => (Algorithm::RS256, KeyAlgorithm::RS256),
        AlgorithmParameters::EllipticCurve(one) if one.curve == EllipticCurve::P256 => {
            (Algorithm::ES256, KeyAlgorithm::ES256)
        }
        AlgorithmParameters::OctetKeyPair(one) if one.curve == EllipticCurve::Ed25519 => {
            (Algorithm::EdDSA, KeyAlgorithm::EdDSA)
        }
        _ => return None,
    };
    if common.key_algorithm.is_some_and(|other| other != named) {
        return None;
    }
    Some(Key {
        id: common.key_id.clone(),
        algorithm,
        key: DecodingKey::from_jwk(&jwk).ok()?,
    })
}

/// Fetches the keys of an issuer, by [what it says about itself](https://openid.net/specs/openid-connect-discovery-1_0.html).
pub async fn fetch(issuer: &Issuer, fetcher: &Fetcher) -> Result<Keys, String> {
    let of = issuer.as_str().trim_end_matches('/');
    let about = format!("{of}/.well-known/openid-configuration");
    let about = fetcher.get(&about, MAX_DOCUMENT).await?;
    let about: Value =
        serde_json::from_slice(&about).map_err(|_| "what it says about itself is not JSON")?;
    // Or someone who can put a file there could speak for another.
    if about["issuer"].as_str() != Some(issuer.as_str()) {
        return Err(format!("it says that it is {}", about["issuer"]));
    }
    let keys = about["jwks_uri"].as_str().ok_or("it has no `jwks_uri`")?;
    Keys::read(&fetcher.get(keys, MAX_DOCUMENT).await?)
}

/// An issuer with its keys, which are fetched when they are needed and kept. If the issuer is away, those
/// that are known go on. Have one for each tenant: what one does can make the others wait for a key.
pub struct Known {
    issuer: Issuer,
    fetcher: Arc<Fetcher>,
    times: Times,
    state: Mutex<State>,
    /// Held while they are fetched, so that it is done once.
    fetching: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct State {
    keys: Option<Arc<Keys>>,
    /// When it was last tried, and why it failed if it did.
    tried: Option<(Instant, Option<String>)>,
}

impl Known {
    pub fn new(issuer: Issuer, fetcher: Arc<Fetcher>, times: Times) -> Arc<Self> {
        Arc::new(Self {
            issuer,
            fetcher,
            times,
            state: Mutex::default(),
            fetching: tokio::sync::Mutex::default(),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What a token says, going by the keys that are known now. With [`Refused::UnknownKey`] or
    /// [`Refused::Unavailable`], [`check`](Self::check) may know more.
    pub fn check_known(self: &Arc<Self>, token: &str, audience: &str) -> Result<Claims, Refused> {
        let (keys, why) = {
            let state = self.state();
            let why = state.tried.as_ref().and_then(|(_, why)| why.clone());
            (state.keys.clone(), why)
        };
        let Some(keys) = keys else {
            return Err(Refused::Unavailable(why.unwrap_or_default()));
        };
        let checked = keys.check(token, &self.issuer, audience);
        if checked != Err(Refused::UnknownKey) && !self.is_recent(self.times.refresh) {
            self.refresh();
        }
        checked
    }

    /// What a token says, if the issuer made it for `audience` and it is valid now. This waits for the
    /// issuer if there are no keys, or if the token's is not known. Limit how many wait at once, and do
    /// not let those wait for a place whose key is known.
    pub async fn check(self: &Arc<Self>, token: &str, audience: &str) -> Result<Claims, Refused> {
        let pause = match self.check_known(token, audience) {
            Err(Refused::UnknownKey) => self.times.unknown,
            Err(Refused::Unavailable(_)) => self.times.retry,
            known => return known,
        };
        self.fetch(pause).await;
        self.check_known(token, audience)
    }

    /// Whether it was last tried less than `pause` ago.
    fn is_recent(&self, pause: Duration) -> bool {
        let state = self.state();
        let tried = state.tried.as_ref();
        tried.is_some_and(|(when, _)| when.elapsed() < pause)
    }

    /// In the background, unless it is being done.
    fn refresh(self: &Arc<Self>) {
        if self.fetching.try_lock().is_ok() {
            let known = self.clone();
            tokio::spawn(async move { known.fetch(known.times.refresh).await });
        }
    }

    /// Fetches the keys, unless that was tried less than `pause` ago. On its own, so that whoever leaves
    /// does not stop it for the others who wait.
    async fn fetch(self: &Arc<Self>, pause: Duration) {
        let known = self.clone();
        let fetching = tokio::spawn(async move {
            let _one = known.fetching.lock().await;
            if known.is_recent(pause) {
                return;
            }
            let fetched = fetch(&known.issuer, &known.fetcher).await;
            let mut state = known.state();
            let why = fetched.as_ref().err().cloned();
            if let Ok(keys) = fetched {
                state.keys = Some(Arc::new(keys));
            }
            state.tried = Some((Instant::now(), why));
        });
        let _ = fetching.await;
    }
}
