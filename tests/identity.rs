use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD};
use http::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use ring::signature::Ed25519KeyPair;
use serde_json::{json, Value};
use telegraph::identity::{
    take, Caller, Identity, Key, Name, PublicKey, Refused, Signer, Signers, HEADER, SHORT, SIGN_IN,
};

fn name(text: &str) -> Name {
    text.parse().unwrap()
}

/// roundhouse, with its key in a file, and a receiver that accepts it.
struct Setup {
    folder: tempfile::TempDir,
    roundhouse: Identity,
    signers: Signers,
}

const POINTSMAN: &str = "stationmaster::component/pointsman";
const ROUNDHOUSE: &str = "stationmaster::component/roundhouse";
const RESIZE: &str = "roundhouse:shop:function/resize";

fn setup() -> Setup {
    let folder = tempfile::tempdir().unwrap();
    let key = Arc::new(Key::open(&folder.path().join("key")).unwrap());
    let signers = Signers::new([Signer {
        name: name(ROUNDHOUSE),
        key: key.public().clone(),
        speaks_for: vec![("roundhouse".into(), "function".into())],
        longest: SHORT,
    }]);
    let roundhouse = Identity {
        name: name(ROUNDHOUSE),
        key,
    };
    Setup {
        folder,
        roundhouse,
        signers,
    }
}

impl Setup {
    fn path(&self) -> PathBuf {
        self.folder.path().join("key")
    }

    fn check(&self, token: &str) -> Result<Caller, Refused> {
        self.signers.check(token, &name(POINTSMAN))
    }

    /// A token with these changes, and a signature that is right for it.
    fn forge(&self, header: Value, claims: Value) -> String {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let now = i64::try_from(now.as_secs()).unwrap();
        let mut head = json!({
            "alg": "EdDSA", "typ": "marshalyard+jwt", "kid": self.roundhouse.key.public().to_string(),
        });
        let mut body = json!({
            "iss": ROUNDHOUSE, "sub": RESIZE, "aud": [POINTSMAN], "iat": now, "exp": now + 60,
        });
        for (all, changes) in [(&mut head, header), (&mut body, claims)] {
            for (key, value) in changes.as_object().unwrap() {
                // Times are given from now.
                all[key] = match (key.as_str(), value.as_i64()) {
                    ("iat" | "exp", Some(from_now)) => json!(now + from_now),
                    _ => value.clone(),
                };
            }
        }
        let encode = |value: &Value| BASE64_URL_SAFE_NO_PAD.encode(value.to_string());
        let text = format!("{}.{}", encode(&head), encode(&body));
        let pair = Ed25519KeyPair::from_pkcs8(&fs::read(self.path()).unwrap()).unwrap();
        let signature = BASE64_URL_SAFE_NO_PAD.encode(pair.sign(text.as_bytes()));
        format!("{text}.{signature}")
    }
}

#[test]
fn names_have_parts() {
    let function = name(RESIZE);
    let parts = (function.component(), function.tenant(), function.kind());
    assert_eq!(parts, ("roundhouse", "shop", "function"));
    let events = name("pointsman:shop:events");
    assert_eq!((events.tenant(), events.kind()), ("shop", "events"));
    assert_eq!(name(ROUNDHOUSE).tenant(), "");
    assert_eq!(name("a:b:c/D_1.x-y").as_str(), "a:b:c/D_1.x-y");
    for wrong in [
        "",
        "a",
        "a:b",
        "::c",
        ":b:c/d",
        "a:b:/d",
        "a:b:c/",
        "a:b:c/d/e",
        "a:b:c:d/e",
        "A:b:c/d",
        "a:b:c/d e",
        "a:b:c/*",
        "a:b:c/d\n",
        "a:é:c/d",
    ] {
        assert!(wrong.parse::<Name>().is_err(), "{wrong:?}");
    }
}

#[test]
fn a_key_is_made_once_and_kept_private() {
    let setup = setup();
    let mode = fs::metadata(setup.path()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let again = Key::open(&setup.path()).unwrap();
    assert_eq!(again.public(), setup.roundhouse.key.public());
    let written = again.public().to_string();
    assert_eq!(&written.parse::<PublicKey>().unwrap(), again.public());
    assert!(written.to_uppercase().parse::<PublicKey>().is_err());
    assert!("12".parse::<PublicKey>().is_err());

    fs::set_permissions(setup.path(), fs::Permissions::from_mode(0o640)).unwrap();
    let open = Key::open(&setup.path()).err().unwrap().to_string();
    assert!(open.contains("others can use"), "{open}");
    fs::set_permissions(setup.path(), fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(setup.path(), "x").unwrap();
    let broken = Key::open(&setup.path()).err().unwrap().to_string();
    assert!(broken.ends_with("not a private key"), "{broken}");
}

#[test]
fn a_component_speaks_for_itself_and_what_it_runs() {
    let setup = setup();
    for subject in [ROUNDHOUSE, RESIZE] {
        let audience = [&name("stationmaster::component/other"), &name(POINTSMAN)];
        let token = setup.roundhouse.token(&name(subject), &audience, SHORT);
        let caller = setup.check(&token).unwrap();
        assert_eq!(
            (caller.name, caller.signer),
            (name(subject), name(ROUNDHOUSE))
        );
    }
    // The tokens made by hand below are right, except for what each changes.
    assert!(setup.check(&setup.forge(json!({}), json!({}))).is_ok());
}

#[test]
fn a_wrong_token_is_refused() {
    let setup = setup();
    let stranger = self::setup();
    let own = |claims| setup.forge(json!({}), claims);
    let head = |header| setup.forge(header, json!({}));
    let known = setup.roundhouse.key.public().to_string();
    let good = own(json!({}));
    let (text, signature) = good.rsplit_once('.').unwrap();
    let (header, _) = text.split_once('.').unwrap();
    let other = own(json!({"sub": "roundhouse:shop:function/other"}));
    let other = other.split('.').nth(1).unwrap();
    for (what, token, reason) in [
        ("nothing", String::new(), "not a token"),
        ("no signature", format!("{text}."), "not valid"),
        (
            "another content",
            format!("{header}.{other}.{signature}"),
            "not valid",
        ),
        (
            "a stranger",
            stranger.forge(json!({}), json!({})),
            "signed with an unknown key",
        ),
        (
            "a stranger with a known key's number",
            stranger.forge(json!({"kid": known}), json!({})),
            "not valid",
        ),
        (
            "no key",
            head(json!({"kid": null})),
            "signed with an unknown key",
        ),
        (
            "an algorithm with a shared secret",
            head(json!({"alg": "HS256"})),
            "not valid",
        ),
        (
            "another algorithm",
            head(json!({"alg": "RS256"})),
            "not valid",
        ),
        ("no algorithm", head(json!({"alg": "none"})), "not a token"),
        (
            "another kind",
            head(json!({"typ": "JWT"})),
            "another kind of token",
        ),
        (
            "no kind",
            head(json!({"typ": null})),
            "another kind of token",
        ),
        (
            "for another",
            own(json!({"aud": [ROUNDHOUSE]})),
            "meant for someone else",
        ),
        (
            "for nobody",
            own(json!({"aud": []})),
            "meant for someone else",
        ),
        (
            "another signer",
            own(json!({"iss": POINTSMAN})),
            "the key is another signer's",
        ),
        (
            "another component",
            own(json!({"sub": POINTSMAN})),
            "the signer may not speak for this caller",
        ),
        (
            "a user",
            own(json!({"sub": "stationmaster::user/mira"})),
            "the signer may not speak for this caller",
        ),
        ("no caller", own(json!({"sub": null})), "not valid"),
        (
            "not a name",
            own(json!({"sub": "roundhouse:shop:function/*"})),
            "not a name",
        ),
        (
            "for ever",
            own(json!({"exp": 1_000_000})),
            "valid for too long",
        ),
        ("without end", own(json!({"exp": null})), "not valid"),
        (
            "too long",
            own(json!({"more": "x".repeat(5000)})),
            "too long",
        ),
    ] {
        assert_eq!(setup.check(&token), Err(Refused::Wrong(reason)), "{what}");
    }
}

#[test]
fn a_wrong_time_is_told_apart() {
    let setup = setup();
    let at =
        |iat: i64, exp: i64| setup.check(&setup.forge(json!({}), json!({"iat": iat, "exp": exp})));
    // Clocks may differ by up to a minute.
    assert!(at(-100, -40).is_ok() && at(50, 110).is_ok());
    assert_eq!(at(-200, -140), Err(Refused::Time));
    assert_eq!(at(100, 160), Err(Refused::Time));
    let stranger = self::setup().forge(json!({}), json!({"iat": -200, "exp": -140}));
    // Only what is signed can have a wrong time.
    assert!(matches!(setup.check(&stranger), Err(Refused::Wrong(_))));
    let hour = setup.roundhouse.token(
        &name(ROUNDHOUSE),
        &[&name(POINTSMAN)],
        Duration::from_secs(3600),
    );
    assert_eq!(
        setup.check(&hour),
        Err(Refused::Wrong("valid for too long"))
    );
}

#[test]
fn only_an_account_signs_in_for_an_hour() {
    let folder = tempfile::tempdir().unwrap();
    let who = |text: &str| Identity {
        name: name(text),
        key: Arc::new(Key::open(&folder.path().join(text.replace(['/', ':'], "-"))).unwrap()),
    };
    let ci = who("stationmaster:shop:account/ci");
    let ops = who("stationmaster::account/ops");
    let others = [
        who(ROUNDHOUSE),
        who("roundhouse:shop:account/x"),
        who("stationmaster:shop:role/x"),
    ];
    let signers = Signers::new([&ci, &ops].into_iter().chain(&others).map(|who| Signer {
        name: who.name.clone(),
        key: who.key.public().clone(),
        speaks_for: Vec::new(),
        longest: SHORT,
    }));
    let (here, there) = (name(POINTSMAN), name(ROUNDHOUSE));
    let too_long = Err(Refused::Wrong("valid for too long"));
    for who in [&ci, &ops] {
        let hour = who.token(&who.name, &[&here], SIGN_IN);
        let caller = signers.check_sign_in(&hour, &here).unwrap();
        assert_eq!(caller.name, who.name);
        // Where nobody signs in, it is no use, and for others neither.
        assert_eq!(signers.check(&hour, &here), too_long);
        let elsewhere = signers.check_sign_in(&hour, &there);
        assert_eq!(elsewhere, Err(Refused::Wrong("meant for someone else")));
        let longer = who.token(&who.name, &[&here], SIGN_IN + Duration::from_secs(1));
        assert_eq!(signers.check_sign_in(&longer, &here), too_long);
        let both = who.token(&who.name, &[&here, &there], SIGN_IN);
        assert_eq!(signers.check_sign_in(&both, &here), too_long);
        let short = who.token(&who.name, &[&here, &there], SHORT);
        assert!(signers.check_sign_in(&short, &here).is_ok());
    }
    for who in &others {
        let hour = who.token(&who.name, &[&here], SIGN_IN);
        assert_eq!(signers.check_sign_in(&hour, &here), too_long);
        let short = who.token(&who.name, &[&here], SHORT);
        assert!(signers.check_sign_in(&short, &here).is_ok());
    }
}

#[test]
fn a_token_is_taken_out_of_a_request() {
    let setup = setup();
    let token = setup
        .roundhouse
        .token(&name(ROUNDHOUSE), &[&name(POINTSMAN)], SHORT);
    let ours = HeaderValue::try_from(format!("bearer {token}")).unwrap();
    let theirs = HeaderValue::from_static("Bearer eyJhbGciOiJFZERTQSJ9.e30.AAAA");
    let basic = HeaderValue::from_static("Basic eA==");

    let mut headers = setup.roundhouse.headers(&name(POINTSMAN));
    headers.append(AUTHORIZATION, theirs.clone());
    let own = headers[HEADER].to_str().unwrap().to_string();
    assert_eq!(take(&mut headers, true), Some(own));
    assert!(!headers.contains_key(HEADER));
    assert_eq!(headers[AUTHORIZATION], theirs);
    assert_eq!(take(&mut headers, true), None);

    // Removed, whether it is used or not.
    for bearer in [true, false] {
        let mut headers = HeaderMap::new();
        headers.append(AUTHORIZATION, basic.clone());
        headers.append(AUTHORIZATION, ours.clone());
        assert_eq!(take(&mut headers, bearer), bearer.then(|| token.clone()));
        let left: Vec<_> = headers.get_all(AUTHORIZATION).iter().collect();
        assert_eq!(left, [&basic]);
    }
}
