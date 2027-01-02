//! Tokens of an application's users, and what strangers try with them.

use std::sync::Arc;
use std::time::Duration;

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD};
use http::StatusCode;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::{json, Value};
use telegraph::issuer::{Issuer, Keys, Known, Refused, Times};
use telegraph::outside::{Fetcher, Origin};
use telegraph::server::{answer, serve};
use telegraph::testing::Provider;
use tempfile::TempDir;
use tokio::net::TcpListener;

// Made with openssl, and the private keys thrown away. They are valid until the year 9999.
const RSA: &str = "wNLjN2hLXB1-dgM3wpj_Iaw0MN9GZl-feGJhemBQf2LWNTtyOctgLBOhHeIX5-tvfp8MQcUjoQ1ZZVoVIfUnRBjG_HQTeACwGYD4_aFEWOUA7sViTPBtSAzv_pQ88354l93JAfS2Z892WajDrzWqMJOcsCIAUd4ZKdhcDLLshxFVo8C_Z_z-5gnaSMSE9oT56f44gs0bkEhMpJ5O5RmRGVWqcbDBR9ilQxe76fyuyYBaIvShuHzyTY39RF8ttw63pbzvHblAsDiieYH0ZVNved2Rsu6sI-lJRXMdPZKKHO-wkjEDQzewN6rAqfhiON77Cwcx_HPK0d4cPIjGOuSsLw";
const RSA_TOKEN: &str = "eyJhbGciOiAiUlMyNTYiLCAia2lkIjogImsiLCAidHlwIjogIkpXVCJ9.eyJpc3MiOiAiaHR0cHM6Ly9sb2dpbi5leGFtcGxlIiwgImF1ZCI6ICJzaG9wIiwgInN1YiI6ICJyc2EiLCAiZXhwIjogMjUzNDAyMzAwNzk5fQ.D93Ej7WjhEO4NYtP82AX27xPAF-9xLdrMX_oNvoaC9OOqde0awtzfziKFfdHrkEyC0ihvsLnis-e2t9gY4ozYda4-OOc7fLNhlFJB4Qgl5P3KBaBOuYr2Wvj76xe1CeHqDvXaVM9HMUE6fAz8PRX2Vxq_n94W9qvJzu9sFqeReupkLxJpokDYHpW5X5m7k7Lj-9MwWNHUNeSNSyysZ2J5yrN41nTDeGhF5DQkWJXlo9O0O3l7K_EP0Ix0VWuZUx6Py1CGu2ym-2SpwlU2zJPxMITpnmTxr4-YqfN05dLlxpnCfBWRRpgIAPJxWcOvBtwBBZt5bJMuT8D9WuCH-hxJg";
/// One of 1024 bits.
const SMALL: &str = "1vdvxgX93Bso27meDotQyX0fbcSfAK3XWnmAzp0PHTspUu8YELhg3n4QrDKeBa_LGG0MqUY15Vr7Qd-D_FlaOXH_4bBX7vr47YORX5pjcXMlJFGicTpK_RPDCLcmcvDUJWnsrYmYfV4NcT64jEnES5n9vmkQ2fOsaYV1FoqG7eE";
const SMALL_TOKEN: &str = "eyJhbGciOiAiUlMyNTYiLCAia2lkIjogInNtYWxsIiwgInR5cCI6ICJKV1QifQ.eyJpc3MiOiAiaHR0cHM6Ly9sb2dpbi5leGFtcGxlIiwgImF1ZCI6ICJzaG9wIiwgInN1YiI6ICJyc2EiLCAiZXhwIjogMjUzNDAyMzAwNzk5fQ.xq-hZ_J6l9x6er0VfEbOOdINb9C4Ig-e4k_2unCBVVWnPNTnEsi_WvT2oYTL4AnOsK8rl0pGWmsz8aSa99x8a4pMJHHw1gIbUILY90FzW2XUWxkmDfcvrT8xlHOimQ4pv_Y-LZynLRs18gcSuG3RgP169IhjquTTvMpiY34-ahc";

/// As in use, but for what the tests wait for.
const TIMES: Times = Times {
    refresh: Duration::from_secs(600),
    unknown: Duration::from_millis(300),
    retry: Duration::from_millis(300),
};

fn base64(bytes: impl AsRef<[u8]>) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(bytes)
}

fn login() -> Issuer {
    "https://login.example".parse().unwrap()
}

fn rsa(id: &str, n: &str) -> Value {
    json!({ "kty": "RSA", "kid": id, "n": n, "e": "AQAB" })
}

fn keys(all: &[Value]) -> Result<Keys, String> {
    Keys::read(json!({ "keys": all }).to_string().as_bytes())
}

fn known(provider: &Provider, times: Times) -> Arc<Known> {
    let fetcher = Fetcher::new(&[provider.origin()]).unwrap();
    Known::new(provider.issuer.clone(), Arc::new(fetcher), times)
}

/// A provider, and what knows it.
async fn setup() -> (Provider, Arc<Known>, TempDir) {
    let dir = TempDir::new().unwrap();
    let provider = Provider::new(dir.path()).await;
    let known = known(&provider, TIMES);
    (provider, known, dir)
}

fn anna() -> Value {
    json!({ "sub": "anna", "aud": "shop" })
}

/// `claims` with another value.
fn with(name: &str, value: Value) -> Value {
    let mut claims = anna();
    claims[name] = value;
    claims
}

fn now() -> u64 {
    std::time::UNIX_EPOCH.elapsed().unwrap().as_secs()
}

#[test]
fn an_issuer_is_an_address() {
    for right in [
        "https://login.example",
        "https://login.example/eu/",
        "http://127.0.0.1:80",
    ] {
        assert_eq!(right.parse::<Issuer>().unwrap().as_str(), right);
    }
    for wrong in [
        "",
        "login.example",
        "ftp://a.example",
        "https://a.example/?a",
        "https://a.example/#a",
    ] {
        assert!(wrong.parse::<Issuer>().is_err(), "{wrong}");
    }
}

#[test]
fn rsa_keys_need_2048_bits() {
    let all = keys(&[rsa("k", RSA), rsa("small", SMALL)]).unwrap();
    let claims = all.check(RSA_TOKEN, &login(), "shop").unwrap();
    assert_eq!(claims["sub"], "rsa");
    assert!(all.check(SMALL_TOKEN, &login(), "shop").is_err());
    let (rest, _) = RSA_TOKEN.rsplit_once('.').unwrap();
    let other = format!("{rest}.{}", SMALL_TOKEN.rsplit_once('.').unwrap().1);
    assert!(all.check(&other, &login(), "shop").is_err());
}

#[test]
fn elliptic_curves() {
    let random = SystemRandom::new();
    let rules = &ECDSA_P256_SHA256_FIXED_SIGNING;
    let pair = EcdsaKeyPair::generate_pkcs8(rules, &random).unwrap();
    let pair = EcdsaKeyPair::from_pkcs8(rules, pair.as_ref(), &random).unwrap();
    let point = pair.public_key().as_ref();
    let (x, y) = (base64(&point[1..33]), base64(&point[33..]));
    let key = json!({ "kty": "EC", "crv": "P-256", "alg": "ES256", "x": x, "y": y });
    let sign = |header: Value, sub: &str| {
        let claims = json!({ "iss": "https://login.example", "aud": ["a", "shop"], "sub": sub, "exp": now() + 9 });
        let content = format!(
            "{}.{}",
            base64(header.to_string()),
            base64(claims.to_string())
        );
        let signature = pair.sign(&random, content.as_bytes()).unwrap();
        format!("{content}.{}", base64(signature))
    };
    let all = keys(&[key.clone(), rsa("k", RSA)]).unwrap();
    let token = sign(json!({ "alg": "ES256" }), "anna");
    assert_eq!(all.check(&token, &login(), "shop").unwrap()["sub"], "anna");

    // What was signed cannot be changed.
    let other = sign(json!({ "alg": "ES256" }), "root");
    let parts = |token: &str| token.split('.').map(String::from).collect::<Vec<_>>();
    let (one, two) = (parts(&token), parts(&other));
    let mixed = format!("{}.{}.{}", one[0], two[1], one[2]);
    assert!(all.check(&mixed, &login(), "shop").is_err());
    // Without an ID, it has to be clear which key is meant.
    let two = keys(&[key.clone(), key]).unwrap();
    assert_eq!(
        two.check(&token, &login(), "shop"),
        Err(Refused::UnknownKey)
    );
}

#[test]
fn keys_that_are_not_for_this_are_left_out() {
    let but = |name: &str, value: &str| {
        let mut key = rsa("k", RSA);
        key[name] = value.into();
        key
    };
    for key in [
        but("use", "enc"),
        but("alg", "RS512"),
        but("alg", "RSA-OAEP"),
        but("kty", "new"),
        json!({ "kty": "oct", "kid": "k", "k": "c2VjcmV0" }),
        json!({ "kty": "EC", "crv": "P-384", "x": "AA", "y": "AA" }),
        json!("key"),
    ] {
        assert!(keys(std::slice::from_ref(&key)).is_err(), "{key}");
        // They do not make the others useless.
        let both = keys(&[key, rsa("k", RSA)]).unwrap();
        both.check(RSA_TOKEN, &login(), "shop").unwrap();
    }
    assert!(keys(&vec![rsa("k", RSA); 101]).is_err());
    for wrong in ["", "[]", "{}", r#"{"keys":{}}"#] {
        assert!(Keys::read(wrong.as_bytes()).is_err(), "{wrong}");
    }
}

#[tokio::test]
async fn only_the_named_issuers_tokens_for_this_audience_and_time() {
    let (provider, known, _dir) = setup().await;
    let check = async |claims: Value| known.check(&provider.token(claims), "shop").await;
    let claims = check(with("groups", json!(["admin"]))).await.unwrap();
    assert_eq!(
        (&claims["sub"], &claims["groups"][0]),
        (&json!("anna"), &json!("admin"))
    );
    check(with("aud", json!(["web", "shop"]))).await.unwrap();
    // Clocks differ a little.
    check(with("exp", json!(now() - 30))).await.unwrap();
    check(with("nbf", json!(now() + 30))).await.unwrap();

    for (name, value) in [
        ("iss", json!("https://evil.example")),
        ("iss", json!([provider.issuer.as_str()])),
        ("iss", json!(format!("{}/", provider.issuer))),
        ("iss", Value::Null),
        ("aud", json!("web")),
        ("aud", json!(["web"])),
        ("aud", json!([])),
        ("aud", Value::Null),
        ("exp", json!(now() - 90)),
        ("exp", json!("tomorrow")),
        ("exp", Value::Null),
        ("nbf", json!(now() + 90)),
        ("sub", json!("")),
        ("sub", json!(7)),
        ("sub", Value::Null),
        (
            "cnf",
            json!({ "jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I" }),
        ),
    ] {
        let answer = check(with(name, value.clone())).await;
        assert!(
            matches!(answer, Err(Refused::Wrong(_))),
            "{name}: {value}: {answer:?}"
        );
    }
}

#[tokio::test]
async fn a_token_does_not_say_how_it_is_checked() {
    let (provider, known, _dir) = setup().await;
    let check = async |token: &str| known.check(token, "shop").await;
    let right = json!({ "alg": "EdDSA", "kid": "0" });
    let but = |name: &str, value: Value| {
        let mut header = right.clone();
        header[name] = value;
        provider.sign(&header, anna())
    };
    check(&provider.sign(&right, anna())).await.unwrap();
    for kind in ["JWT", "jwt", "at+jwt", "application/at+jwt"] {
        check(&but("typ", kind.into())).await.unwrap();
    }
    for (name, value) in [
        ("alg", "none"),
        ("alg", "None"),
        // With the public key as the secret, which everyone knows.
        ("alg", "HS256"),
        ("alg", "RS256"),
        ("alg", "ES256"),
        ("kid", "1"),
        ("kid", "../../0"),
        ("typ", "logout+jwt"),
        ("typ", "dpop+jwt"),
    ] {
        assert!(
            check(&but(name, value.into())).await.is_err(),
            "{name}: {value}"
        );
    }
    for asks in ["exp", "b64"] {
        assert!(check(&but("crit", json!([asks]))).await.is_err(), "{asks}");
    }

    // Nor does it bring its own key, or say where one is.
    let dir = TempDir::new().unwrap();
    let evil = Provider::new(dir.path()).await;
    let claims = with("iss", json!(provider.issuer.as_str()));
    for extra in [
        json!({}),
        json!({ "jku": format!("{}/keys", evil.issuer) }),
        json!({ "jwk": { "kty": "OKP", "crv": "Ed25519", "x": "AA" } }),
    ] {
        let mut header = right.clone();
        header
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        assert!(check(&evil.sign(&header, claims.clone())).await.is_err());
    }
    assert_eq!(evil.asked(), 0);

    let token = provider.token(anna());
    let (content, _) = token.rsplit_once('.').unwrap();
    let long = provider.token(with("note", "a".repeat(20_000).into()));
    for wrong in [
        "",
        ".",
        "..",
        "a.b.c",
        content,
        &format!("{content}."),
        &format!("{token}A"),
        &long,
    ] {
        assert!(check(wrong).await.is_err(), "{wrong}");
    }
}

#[tokio::test]
async fn keys_are_fetched_once_and_followed() {
    let (provider, known, _dir) = setup().await;
    let token = provider.token(anna());
    let all: Vec<_> = (0..20)
        .map(|_| {
            let (known, token) = (known.clone(), token.clone());
            tokio::spawn(async move { known.check(&token, "shop").await.unwrap() })
        })
        .collect();
    for one in all {
        one.await.unwrap();
    }
    assert_eq!(provider.asked(), 1);

    // Made-up keys do not send everyone to the issuer.
    for id in 0..20 {
        let header = json!({ "alg": "EdDSA", "kid": format!("new-{id}") });
        let answer = known.check(&provider.sign(&header, anna()), "shop").await;
        assert_eq!(answer, Err(Refused::UnknownKey));
    }
    assert!(provider.asked() <= 2, "{}", provider.asked());

    // A new one is found, and the one that was taken back is forgotten.
    provider.rotate();
    tokio::time::sleep(TIMES.unknown).await;
    known.check(&provider.token(anna()), "shop").await.unwrap();
    let answer = known.check(&token, "shop").await;
    assert_eq!(answer, Err(Refused::UnknownKey));
}

#[tokio::test]
async fn keys_taken_back_are_forgotten_also_if_nobody_shows_a_new_one() {
    let dir = TempDir::new().unwrap();
    let provider = Provider::new(dir.path()).await;
    let refresh = Duration::from_millis(50);
    let known = known(&provider, Times { refresh, ..TIMES });
    let token = provider.token(anna());
    known.check(&token, "shop").await.unwrap();
    provider.rotate();
    for _ in 0..200 {
        if known.check(&token, "shop").await.is_err() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the old key is still good");
}

#[tokio::test]
async fn an_issuer_that_is_away() {
    let (provider, known, _dir) = setup().await;
    let token = provider.token(anna());
    provider.set_down(true);
    let answer = known.check(&token, "shop").await;
    let Err(Refused::Unavailable(why)) = answer else {
        panic!("{answer:?}")
    };
    assert!(why.contains("503"), "{why}");
    provider.set_down(false);
    // It is not asked for each request.
    assert!(known.check(&token, "shop").await.is_err());
    tokio::time::sleep(TIMES.retry).await;
    known.check(&token, "shop").await.unwrap();

    // Keys that are known stay, also after someone made up another.
    provider.set_down(true);
    tokio::time::sleep(TIMES.unknown).await;
    let header = json!({ "alg": "EdDSA", "kid": "new" });
    assert!(known
        .check(&provider.sign(&header, anna()), "shop")
        .await
        .is_err());
    known.check(&token, "shop").await.unwrap();
}

#[tokio::test]
async fn whoever_has_a_known_key_does_not_wait() {
    let (provider, known, _dir) = setup().await;
    let token = provider.token(anna());
    let answer = known.check_known(&token, "shop");
    assert!(matches!(answer, Err(Refused::Unavailable(_))), "{answer:?}");
    assert_eq!(provider.asked(), 0);
    known.check(&token, "shop").await.unwrap();
    known.check_known(&token, "shop").unwrap();
    provider.rotate();
    let answer = known.check_known(&provider.token(anna()), "shop");
    assert_eq!(answer, Err(Refused::UnknownKey));
    assert_eq!(provider.asked(), 1);
}

/// A server that answers everything with this, and where it is.
async fn server(status: u16, body: String, location: Option<String>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(serve(listener, 8, std::future::pending(), move |_| {
        let mut answer = answer(StatusCode::from_u16(status).unwrap(), &body);
        if let Some(to) = &location {
            answer.headers_mut().insert("location", to.parse().unwrap());
        }
        async { answer }
    }));
    url
}

#[tokio::test]
async fn an_issuer_speaks_only_for_itself() {
    let about =
        json!({ "issuer": "https://login.example", "jwks_uri": "https://login.example/keys" });
    let url = server(200, about.to_string(), None).await;
    let origin: Origin = url.parse().unwrap();
    let fetcher = Fetcher::new(&[origin]).unwrap();
    let problem = telegraph::issuer::fetch(&url.parse().unwrap(), &fetcher).await;
    let problem = problem.err().unwrap();
    assert!(problem.contains("says that it is"), "{problem}");
}

#[tokio::test]
async fn documents_are_only_fetched_from_where_it_is_allowed() {
    let inside = server(200, "secret".into(), None).await;
    let moved = server(302, String::new(), Some(inside.clone())).await;
    let allow = |url: &str| Fetcher::new(&[url.parse().unwrap()]).unwrap();

    let got = allow(&inside).get(&format!("{inside}/a?b"), 6).await;
    assert_eq!(got.unwrap(), "secret");
    assert!(allow(&inside).get(&inside, 5).await.is_err());
    let problem = allow(&moved).get(&moved, 100).await.unwrap_err();
    assert!(problem.contains("302"), "{problem}");

    let none = Fetcher::new(&[]).unwrap();
    let problem = none.get(&inside, 100).await.unwrap_err();
    assert!(problem.contains("not https"), "{problem}");
    let secure = inside.replace("http:", "https:");
    for internal in [
        secure.as_str(),
        "https://localhost",
        "https://169.254.169.254/latest",
        "https://[::1]",
    ] {
        let problem = none.get(internal, 100).await.unwrap_err();
        assert!(problem.contains("public internet"), "{problem}");
    }
    for wrong in ["", "/a", "file:///etc/passwd"] {
        assert!(none.get(wrong, 100).await.is_err(), "{wrong}");
    }
}
