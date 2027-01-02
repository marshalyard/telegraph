//! One request over a connection that the caller opened.

use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt, Full};
use telegraph::client::once;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

fn request() -> Request<Full<Bytes>> {
    let request = Request::post("/v1/things").header("host", "x");
    request.body(Full::new("hello".into())).unwrap()
}

/// Reads until the request with the body `hello` is whole.
async fn read(stream: &mut UnixStream) -> String {
    let mut all = Vec::new();
    while !all.ends_with(b"hello") {
        assert!(stream.read_buf(&mut all).await.unwrap() > 0);
    }
    String::from_utf8(all).unwrap()
}

#[tokio::test]
async fn an_answer_is_read_as_it_comes() {
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    let asked = tokio::spawn(once(ours, request()));
    let seen = read(&mut theirs).await;
    assert!(seen.starts_with("POST /v1/things HTTP/1.1\r\n"), "{seen}");

    let start = b"HTTP/1.1 201 Created\r\ntransfer-encoding: chunked\r\n\r\n3\r\none\r\n";
    theirs.write_all(start).await.unwrap();
    let mut answer = asked.await.unwrap().unwrap();
    assert_eq!(answer.status(), 201);
    let first = answer.body_mut().frame().await.unwrap().unwrap();
    assert_eq!(first.into_data().unwrap(), "one");

    theirs.write_all(b"3\r\ntwo\r\n0\r\n\r\n").await.unwrap();
    let rest = answer.into_body().collect().await.unwrap();
    assert_eq!(rest.to_bytes(), "two");
    // The connection was for this one.
    assert_eq!(theirs.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test]
async fn whoever_stops_waiting_closes_the_connection() {
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    let asked = tokio::spawn(once(ours, request()));
    read(&mut theirs).await;
    asked.abort();
    assert_eq!(theirs.read(&mut [0]).await.unwrap(), 0);

    // Also in the middle of an answer.
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    let asked = tokio::spawn(once(ours, request()));
    read(&mut theirs).await;
    let start = b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\none";
    theirs.write_all(start).await.unwrap();
    drop(asked.await.unwrap().unwrap());
    assert_eq!(theirs.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test]
async fn a_connection_that_closes_is_an_error() {
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    let asked = tokio::spawn(once(ours, request()));
    read(&mut theirs).await;
    drop(theirs);
    assert!(asked.await.unwrap().is_err());
}

/// As when a request is passed on, whose body is still coming.
#[tokio::test]
async fn any_body_can_be_sent() {
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    let body = Full::new(bytes::Bytes::from("hello")).map_err(|never| match never {});
    let body = body.boxed_unsync();
    let body: http_body_util::combinators::UnsyncBoxBody<_, std::io::Error> = body;
    let asked = tokio::spawn(once(ours, Request::post("/").body(body).unwrap()));
    read(&mut theirs).await;
    let answer = b"HTTP/1.1 204 No Content\r\n\r\n";
    theirs.write_all(answer).await.unwrap();
    assert_eq!(asked.await.unwrap().unwrap().status(), 204);
}
