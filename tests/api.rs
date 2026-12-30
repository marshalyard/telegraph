//! What a command line does: it asks the API of a component, as someone.

use std::sync::Arc;

use http::header::LINK;
use http::{HeaderValue, Method, StatusCode};
use serde_json::json;
use telegraph::client::{account, Api};
use telegraph::identity::{Identity, Key, HEADER};
use telegraph::server::{json as reply, serve};
use tokio::net::TcpListener;

#[tokio::test]
async fn a_request_is_signed_and_the_answer_comes_back() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(serve(
        listener,
        4,
        std::future::pending(),
        |request| async move {
            let signed = request.headers().contains_key(HEADER);
            let asked = json!([request.method().as_str(), request.uri().to_string(), signed]);
            let mut answer = reply(StatusCode::CONFLICT, &asked);
            let more = HeaderValue::from_static("</v1/things?after=b>; rel=\"next\"");
            if request.uri().path() == "/v1/things" {
                let left = HeaderValue::from_static("true");
                answer.headers_mut().insert("logbook-left-out", left);
                answer.headers_mut().insert(LINK, more);
            }
            answer
        },
    ));
    let folder = tempfile::tempdir().unwrap();
    let key = Key::open(&folder.path().join("key")).unwrap();
    let identity = Identity {
        name: "stationmaster::account/mira".parse().unwrap(),
        key: Arc::new(key),
    };
    let api = Api::new(&url, "signalbox", identity).unwrap();
    let answer = api.send(Method::PUT, "/v1/things", "{}").await.unwrap();
    // A refusal is an answer, not a failure.
    assert_eq!(answer.status, StatusCode::CONFLICT);
    assert_eq!(answer.text, r#"["PUT","/v1/things",true]"#);
    assert_eq!(answer.next.as_deref(), Some("/v1/things?after=b"));
    assert_eq!(answer.headers["logbook-left-out"], "true");
    let answer = api.send(Method::GET, "/v1/one", "").await.unwrap();
    assert_eq!(answer.next, None);
}

#[test]
fn an_account_is_read_and_never_made() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("key");
    let env = |name: &str| match name {
        "STATIONMASTER_ACCOUNT" => Some("stationmaster::account/mira".into()),
        "STATIONMASTER_KEY" => Some(path.display().to_string()),
        _ => None,
    };
    let problem = |found: Result<Identity, String>| found.err().unwrap();
    assert!(problem(account(&|_| None)).contains("set STATIONMASTER_ACCOUNT"));
    assert!(problem(account(&env)).contains("there is no such file"));
    assert!(!path.exists());
    Key::open(&path).unwrap();
    let found = account(&env).unwrap();
    assert_eq!(found.name.as_str(), "stationmaster::account/mira");
}
