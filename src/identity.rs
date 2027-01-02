//! Who is calling: names, keys, and the tokens that prove them.
//!
//! A token says who the caller is, and never what it may do. The
//! [design](https://marshalyard.github.io/docs/design/stationmaster.html) says why.

use std::collections::BTreeMap;
use std::fmt::{self, Display, Write};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Once};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION};
use jsonwebtoken::crypto::{self, CryptoProvider, JwtSigner, JwtVerifier, KeyUtils};
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::signature::{Error as BadSignature, Signer as Sign, Verifier as Verify};
use jsonwebtoken::{
    decode, decode_header, encode, Algorithm, DecodingKey, DecodingKeyKind, EncodingKey, Header,
    Validation,
};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{
    Ed25519KeyPair, KeyPair, RsaPublicKeyComponents, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED,
    ED25519, RSA_PKCS1_2048_8192_SHA256,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::files;

/// Where a token is sent. `Authorization` may belong to someone else, such as a function.
pub const HEADER: HeaderName = HeaderName::from_static("marshalyard-token");

/// How long the token of a component is valid. It makes one for each request.
pub const SHORT: Duration = Duration::from_secs(60);

/// How long the token may be valid that an account signs in with, where a component lets it.
pub const SIGN_IN: Duration = Duration::from_secs(60 * 60);

/// How far two clocks may be apart.
const LEEWAY: u64 = 60;
/// Tells our tokens from any others.
const TYPE: &str = "marshalyard+jwt";
const MAX_TOKEN: usize = 4096;

/// What something is called on the whole platform: `<component>:<tenant>:<kind>/<name>`, such as
/// `roundhouse:shop:function/resize`. The tenant is empty for what belongs to the installation, and
/// the name is left out where there is only one, as in `pointsman:shop:events`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name {
    text: String,
    /// Where the tenant and the kind start, and where the kind ends.
    parts: [usize; 3],
}

impl Name {
    pub fn component(&self) -> &str {
        &self.text[..self.parts[0] - 1]
    }

    pub fn tenant(&self) -> &str {
        &self.text[self.parts[0]..self.parts[1] - 1]
    }

    pub fn kind(&self) -> &str {
        &self.text[self.parts[1]..self.parts[2]]
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl FromStr for Name {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let wrong = || format!("`{text}` is not a name like component:tenant:kind/name");
        let simple = |part: &str| {
            let allowed = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
            part.bytes().all(allowed)
        };
        let (component, rest) = text.split_once(':').ok_or_else(wrong)?;
        let (tenant, rest) = rest.split_once(':').ok_or_else(wrong)?;
        let (kind, name) = match rest.split_once('/') {
            Some((kind, name)) => (kind, Some(name)),
            None => (rest, None),
        };
        let named = name.is_none_or(|name| {
            let allowed = |b: u8| b.is_ascii_alphanumeric() || b"-_.".contains(&b);
            !name.is_empty() && name.bytes().all(allowed)
        });
        let plain = simple(component) && simple(tenant) && simple(kind);
        if !plain || !named || component.is_empty() || kind.is_empty() {
            return Err(wrong());
        }
        let tenant_at = component.len() + 1;
        let kind_at = tenant_at + tenant.len() + 1;
        Ok(Self {
            text: text.into(),
            parts: [tenant_at, kind_at, kind_at + kind.len()],
        })
    }
}

impl Serialize for Name {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        to.serialize_str(&self.text)
    }
}

impl<'a> Deserialize<'a> for Name {
    fn deserialize<D: Deserializer<'a>>(from: D) -> Result<Self, D::Error> {
        String::deserialize(from)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl Display for Name {
    fn fmt(&self, to: &mut fmt::Formatter<'_>) -> fmt::Result {
        to.write_str(&self.text)
    }
}

/// The public half of a [`Key`], written as 64 hexadecimal digits.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PublicKey(String);

impl PublicKey {
    pub(crate) fn bytes(&self) -> Vec<u8> {
        let digits = self.0.as_bytes().chunks(2);
        let byte = |pair| {
            std::str::from_utf8(pair)
                .ok()
                .map(|pair| u8::from_str_radix(pair, 16))
        };
        digits.filter_map(|pair| byte(pair)?.ok()).collect()
    }

    /// Whether `signature` is this key's, for exactly this message.
    pub(crate) fn signed(&self, message: &[u8], signature: &str) -> bool {
        install();
        let key = DecodingKey::from_ed_der(&self.bytes());
        crypto::verify(signature, message, &key, Algorithm::EdDSA).unwrap_or(false)
    }
}

impl FromStr for PublicKey {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let digit = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
        if text.len() == 64 && text.bytes().all(digit) {
            Ok(Self(text.into()))
        } else {
            Err("a public key has 64 hexadecimal digits, in lower case".into())
        }
    }
}

impl TryFrom<String> for PublicKey {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        text.parse()
    }
}

impl From<PublicKey> for String {
    fn from(key: PublicKey) -> Self {
        key.0
    }
}

impl Display for PublicKey {
    fn fmt(&self, to: &mut fmt::Formatter<'_>) -> fmt::Result {
        to.write_str(&self.0)
    }
}

/// A private key, which never leaves the component. It is an Ed25519 key.
pub struct Key {
    private: EncodingKey,
    public: PublicKey,
}

impl Key {
    /// Reads the key in this file, or makes one if there is no file.
    pub fn open(path: &Path) -> io::Result<Self> {
        let wrong = |why: &str| io::Error::other(format!("{}: {why}", path.display()));
        let content = match fs::read(path) {
            Ok(content) => {
                if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
                    return Err(wrong(
                        "others can use this private key; its mode must be 600",
                    ));
                }
                content
            }
            Err(problem) if problem.kind() == io::ErrorKind::NotFound => {
                let new = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new());
                let new = new.map_err(|_| wrong("no randomness for a key"))?;
                files::write(path, new.as_ref())?;
                new.as_ref().to_vec()
            }
            Err(problem) => return Err(problem),
        };
        let pair = Ed25519KeyPair::from_pkcs8(&content).map_err(|_| wrong("not a private key"))?;
        install();
        Ok(Self {
            private: EncodingKey::from_ed_der(&content),
            public: PublicKey(hex(pair.public_key().as_ref())),
        })
    }

    /// Others need this to check what this key signs.
    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    pub(crate) fn sign(&self, message: &[u8]) -> String {
        // Fails only for a key that is not one, and it was checked when opened. What is empty is
        // never accepted.
        crypto::sign(message, &self.private, Algorithm::EdDSA).unwrap_or_default()
    }
}

/// Someone who can prove who it is, and speak for what it runs.
#[derive(Clone)]
pub struct Identity {
    pub name: Name,
    pub key: Arc<Key>,
}

#[derive(Serialize, Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: Vec<String>,
    iat: u64,
    exp: u64,
}

impl Identity {
    /// A token that says the caller is `subject`, which only the components in `audience` accept.
    pub fn token(&self, subject: &Name, audience: &[&Name], valid: Duration) -> String {
        let now = now();
        let claims = Claims {
            iss: self.name.to_string(),
            sub: subject.to_string(),
            aud: audience.iter().map(|name| name.to_string()).collect(),
            iat: now,
            exp: now + valid.as_secs(),
        };
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some(TYPE.into());
        header.kid = Some(self.key.public.0.clone());
        encode(&header, &claims, &self.key.private).unwrap_or_default()
    }

    /// The headers that tell `audience` who this is.
    pub fn headers(&self, audience: &Name) -> HeaderMap {
        let token = self.token(&self.name, &[audience], SHORT);
        let value = HeaderValue::try_from(token);
        value.map(|value| (HEADER, value)).into_iter().collect()
    }
}

/// Whose tokens are accepted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signer {
    pub name: Name,
    pub key: PublicKey,
    /// The component and kind of what it may speak for, besides itself, such as `roundhouse` and
    /// `function`.
    pub speaks_for: Vec<(String, String)>,
    /// How long its tokens may be valid.
    pub longest: Duration,
}

/// Everyone whose tokens are accepted here.
#[derive(Default)]
pub struct Signers(BTreeMap<String, Signer>);

/// Who made a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    pub name: Name,
    /// The one that signed for it.
    pub signer: Name,
}

/// Why a token is not accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// It will not be accepted later either. The reason is for the log, not for the caller.
    Wrong(&'static str),
    /// The signature is right, but the time is not. If a component sent it, one of the clocks is
    /// probably wrong.
    Time,
}

impl Signers {
    pub fn new(signers: impl IntoIterator<Item = Signer>) -> Self {
        let by_key = |signer: Signer| (signer.key.0.clone(), signer);
        Self(signers.into_iter().map(by_key).collect())
    }

    /// Who sent this token to `audience`.
    pub fn check(&self, token: &str, audience: &Name) -> Result<Caller, Refused> {
        self.checked(token, audience, false)
    }

    /// Like [`check`](Self::check), and an account may use one token for an hour, if it is for nobody
    /// but `audience`. This is for tools that keep a password, such as `docker login`.
    pub fn check_sign_in(&self, token: &str, audience: &Name) -> Result<Caller, Refused> {
        self.checked(token, audience, true)
    }

    fn checked(&self, token: &str, audience: &Name, sign_in: bool) -> Result<Caller, Refused> {
        use Refused::Wrong;
        install();
        if token.len() > MAX_TOKEN {
            return Err(Wrong("too long"));
        }
        // Nothing in the header is trusted: it only chooses among the keys that are known here.
        let header = decode_header(token).map_err(|_| Wrong("not a token"))?;
        if header.typ.as_deref() != Some(TYPE) {
            return Err(Wrong("another kind of token"));
        }
        let signer = header.kid.and_then(|key| self.0.get(&key));
        let signer = signer.ok_or(Wrong("signed with an unknown key"))?;

        let mut rules = Validation::new(Algorithm::EdDSA);
        rules.leeway = LEEWAY;
        rules.set_audience(&[audience.as_str()]);
        rules.set_issuer(&[signer.name.as_str()]);
        rules.set_required_spec_claims(&["exp", "aud", "iss", "sub"]);
        let key = DecodingKey::from_ed_der(&signer.key.bytes());
        let claims =
            decode::<Claims>(token, &key, &rules).map_err(|problem| match problem.kind() {
                ErrorKind::ExpiredSignature => Refused::Time,
                ErrorKind::InvalidAudience => Wrong("meant for someone else"),
                ErrorKind::InvalidIssuer => Wrong("the key is another signer's"),
                _ => Wrong("not valid"),
            })?;
        let claims = claims.claims;
        let account = (signer.name.component(), signer.name.kind()) == ("stationmaster", "account");
        let longest = if sign_in && account && claims.aud.len() == 1 {
            signer.longest.max(SIGN_IN)
        } else {
            signer.longest
        };
        if claims.exp.saturating_sub(claims.iat) > longest.as_secs() {
            return Err(Wrong("valid for too long"));
        }
        let name: Name = claims.sub.parse().map_err(|_| Wrong("not a name"))?;
        let speaks = |(component, kind): &(String, String)| {
            component == name.component() && kind == name.kind()
        };
        if name != signer.name && !signer.speaks_for.iter().any(speaks) {
            return Err(Wrong("the signer may not speak for this caller"));
        }
        if claims.iat > now() + LEEWAY {
            return Err(Refused::Time);
        }
        let signer = signer.name.clone();
        Ok(Caller { name, signer })
    }
}

/// Takes the token out of a request, so that it cannot be passed on by accident. One of ours in
/// `Authorization` is removed as well, but only used if `bearer`. Any other content of that header is
/// left alone.
pub fn take(headers: &mut HeaderMap, bearer: bool) -> Option<String> {
    let text = |value: &HeaderValue| value.to_str().ok().map(str::to_string);
    let own = headers.remove(HEADER).as_ref().and_then(text);
    let (ours, others): (Vec<_>, Vec<_>) = headers
        .get_all(AUTHORIZATION)
        .iter()
        .cloned()
        .partition(|value| platform(value).is_some());
    if !ours.is_empty() {
        headers.remove(AUTHORIZATION);
        for value in others {
            headers.append(AUTHORIZATION, value);
        }
    }
    let first = ours.first().filter(|_| bearer);
    own.or_else(|| first.and_then(platform).map(str::to_string))
}

/// The platform's token in an `Authorization` header, if it is one, valid or not.
fn platform(value: &HeaderValue) -> Option<&str> {
    let (scheme, token) = value.to_str().ok()?.trim().split_once(' ')?;
    let token = token.trim();
    let ours = scheme.eq_ignore_ascii_case("bearer")
        && decode_header(token).is_ok_and(|header| header.typ.as_deref() == Some(TYPE));
    ours.then_some(token)
}

/// 32 hexadecimal digits that nobody can guess.
pub(crate) fn unguessable() -> Result<String, String> {
    let mut bytes = [0; 16];
    let filled = SystemRandom::new().fill(&mut bytes);
    filled.map_err(|_| "no randomness".to_string())?;
    Ok(hex(&bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

fn now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |since| since.as_secs())
}

/// Has the token library use ring, as HTTPS does. It signs with Ed25519 only, as we do. Others may use more.
pub(crate) fn install() {
    static PROVIDER: CryptoProvider = CryptoProvider {
        signer_factory: |algorithm, key| {
            if *algorithm != Algorithm::EdDSA {
                return Err(ErrorKind::InvalidAlgorithm.into());
            }
            let pair = Ed25519KeyPair::from_pkcs8(key.as_bytes());
            let pair = pair.map_err(|_| ErrorKind::InvalidKeyFormat)?;
            Ok(Box::new(Signing(pair)))
        },
        verifier_factory: |algorithm, key| {
            // The key says which, so that a token cannot choose another use of it.
            let key = match (algorithm, key.kind()) {
                (Algorithm::EdDSA, DecodingKeyKind::SecretOrDer(key)) => {
                    Public::Ed25519(key.clone())
                }
                (Algorithm::ES256, DecodingKeyKind::SecretOrDer(key)) => Public::P256(key.clone()),
                (Algorithm::RS256, DecodingKeyKind::RsaModulusExponent { n, e }) => {
                    Public::Rsa(RsaPublicKeyComponents {
                        n: n.clone(),
                        e: e.clone(),
                    })
                }
                _ => return Err(ErrorKind::InvalidAlgorithm.into()),
            };
            Ok(Box::new(Checking(*algorithm, key)))
        },
        key_utils: KeyUtils::new_unimplemented(),
    };
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // Another one would mean that the program chose it.
        let _ = PROVIDER.install_default();
    });
}

struct Signing(Ed25519KeyPair);

impl Sign<Vec<u8>> for Signing {
    fn try_sign(&self, message: &[u8]) -> Result<Vec<u8>, BadSignature> {
        Ok(self.0.sign(message).as_ref().to_vec())
    }
}

impl JwtSigner for Signing {
    fn algorithm(&self) -> Algorithm {
        Algorithm::EdDSA
    }
}

enum Public {
    Ed25519(Vec<u8>),
    /// A point on the curve, not compressed.
    P256(Vec<u8>),
    Rsa(RsaPublicKeyComponents<Vec<u8>>),
}

struct Checking(Algorithm, Public);

impl Verify<Vec<u8>> for Checking {
    fn verify(&self, message: &[u8], signature: &Vec<u8>) -> Result<(), BadSignature> {
        let checked = match &self.1 {
            Public::Ed25519(key) => {
                UnparsedPublicKey::new(&ED25519, key).verify(message, signature)
            }
            Public::P256(key) => {
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key).verify(message, signature)
            }
            // Keys of fewer than 2048 bits are refused.
            Public::Rsa(key) => key.verify(&RSA_PKCS1_2048_8192_SHA256, message, signature),
        };
        checked.map_err(|_| BadSignature::new())
    }
}

impl JwtVerifier for Checking {
    fn algorithm(&self) -> Algorithm {
        self.0
    }
}
