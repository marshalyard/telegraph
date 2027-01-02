use std::time::{Duration, Instant};

use http::{Request, StatusCode};
use hyper::body::Incoming;
use telegraph::server::{answer, operate, read, remove_hops, same_token, serve, Peer, Reply};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

struct Running {
    address: String,
    stop: oneshot::Sender<()>,
    server: JoinHandle<()>,
}

/// `/slow` takes a while, and `/large` is more than fits on the way to a client. A body may have 5 bytes
/// and take 300 ms.
async fn handle(request: Request<Incoming>) -> Reply {
    if let Some(answer) = operate(&request, || Err("full".into()), || "a 1\n".into()) {
        return answer;
    }
    if request.uri().path() == "/slow" {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    if request.uri().path() == "/large" {
        return answer(StatusCode::OK, &"x".repeat(50_000_000));
    }
    match read(request.into_body(), 5, Duration::from_millis(300)).await {
        Ok(body) => answer(StatusCode::OK, std::str::from_utf8(&body).unwrap()),
        Err(refusal) => refusal,
    }
}

async fn start(connections: usize) -> Running {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let (stop, stopped) = oneshot::channel();
    let stopped = async {
        let _ = stopped.await;
    };
    let server = tokio::spawn(serve(listener, connections, stopped, handle));
    Running {
        address,
        stop,
        server,
    }
}

async fn open(address: &str, request: &str) -> TcpStream {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    stream
}

/// Everything until the server closes the connection.
async fn rest(mut stream: TcpStream) -> String {
    let mut text = String::new();
    stream.read_to_string(&mut text).await.unwrap();
    text
}

async fn send(address: &str, method: &str, path: &str, more: &str) -> String {
    let request = format!("{method} {path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n{more}");
    rest(open(address, &request).await).await
}

#[tokio::test]
async fn health_and_metrics_are_answered() {
    let running = start(8).await;
    let address = running.address.as_str();
    let health = send(address, "GET", "/healthz", "\r\n").await;
    assert!(health.starts_with("HTTP/1.1 200 ") && health.ends_with("\r\n\r\nok"));
    let ready = send(address, "GET", "/readyz", "\r\n").await;
    assert!(ready.starts_with("HTTP/1.1 503 ") && ready.ends_with("\r\n\r\nfull"));
    let metrics = send(address, "GET", "/metrics", "\r\n").await;
    assert!(metrics.contains("content-type: text/plain; version=0.0.4\r\n"));
    assert!(metrics.ends_with("\r\n\r\na 1\n"));
    for path in ["/healthz", "/readyz", "/metrics"] {
        let refused = send(address, "POST", path, "\r\n").await;
        assert!(refused.starts_with("HTTP/1.1 405 ") && refused.contains("allow: GET\r\n"));
    }
}

#[tokio::test]
async fn a_body_has_a_limit_and_a_time() {
    let running = start(8).await;
    let address = running.address.as_str();
    let post = |more| send(address, "POST", "/", more);
    let whole = post("content-length: 5\r\n\r\nhello").await;
    assert!(whole.ends_with("\r\n\r\nhello"), "{whole}");
    // Whether or not its length is given first.
    for large in [
        "content-length: 6\r\n\r\nhello!",
        "transfer-encoding: chunked\r\n\r\n6\r\nhello!\r\n0\r\n\r\n",
    ] {
        let answer = post(large).await;
        assert!(answer.starts_with("HTTP/1.1 413 "), "{answer}");
        assert!(answer.contains("connection: close"), "{answer}");
    }
    let slow = post("content-length: 5\r\n\r\nhe").await;
    assert!(slow.starts_with("HTTP/1.1 408 "), "{slow}");
    let broken = post("transfer-encoding: chunked\r\n\r\nnonsense\r\n").await;
    assert!(broken.starts_with("HTTP/1.1 400 "), "{broken}");
}

#[tokio::test]
async fn further_connections_wait_for_their_turn() {
    let running = start(1).await;
    let address = running.address.as_str();
    let start = Instant::now();
    let slow = || send(address, "GET", "/slow", "\r\n");
    let (first, second) = tokio::join!(slow(), slow());
    assert!(first.starts_with("HTTP/1.1 200 ") && second.starts_with("HTTP/1.1 200 "));
    assert!(start.elapsed() >= Duration::from_secs(1));
}

#[tokio::test]
async fn stopping_answers_what_is_in_progress_and_accepts_no_more() {
    let running = start(8).await;
    // Both would stay open.
    let idle = open(&running.address, "").await;
    let busy = open(&running.address, "GET /slow HTTP/1.1\r\nhost: x\r\n\r\n").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    running.stop.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(TcpStream::connect(&running.address).await.is_err());
    assert!(!running.server.is_finished());
    assert!(rest(busy).await.starts_with("HTTP/1.1 200 "));
    assert_eq!(rest(idle).await, "");
    running.server.await.unwrap();
}

#[tokio::test]
async fn a_client_that_sends_no_request_is_disconnected() {
    let running = start(8).await;
    let address = running.address.as_str();
    let start = Instant::now();
    rest(open(address, "GET / HT").await).await;
    let took = start.elapsed().as_secs();
    assert!((9..15).contains(&took), "{took}");
}

#[tokio::test]
async fn a_client_that_stops_reading_is_disconnected() {
    let running = start(1).await;
    let request = "GET /large HTTP/1.1\r\nhost: x\r\n\r\n";
    let stuck = open(&running.address, request).await;
    let since = Instant::now();
    // It has the only connection.
    let next = send(&running.address, "GET", "/healthz", "\r\n");
    let next = tokio::time::timeout(Duration::from_secs(60), next).await;
    assert!(next.expect("no answer").starts_with("HTTP/1.1 200 "));
    let waited = since.elapsed();
    let expected = Duration::from_secs(29)..Duration::from_secs(40);
    assert!(expected.contains(&waited), "{waited:?}");
    drop(stuck);
}

#[tokio::test]
async fn headers_have_a_limit() {
    let running = start(8).await;
    let mut stream = open(&running.address, "GET / HTTP/1.1\r\nhost: x\r\n").await;
    // The connection may be gone before all is sent, or before the answer is read.
    let large = format!("a: {}\r\n\r\n", "x".repeat(1 << 20));
    let _ = stream.write_all(large.as_bytes()).await;
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer).await;
    let answer = String::from_utf8(answer).unwrap();
    assert!(
        answer.is_empty() || answer.starts_with("HTTP/1.1 431 "),
        "{answer}"
    );
}

#[test]
fn only_the_same_token_is_the_same() {
    assert!(same_token(b"abc", "abc"));
    for wrong in ["", "ab", "abd", "abcd", "ABC"] {
        assert!(!same_token(wrong.as_bytes(), "abc"), "{wrong}");
    }
}

/// The other end of the connection is known to whoever answers, as a gateway tells it further.
#[tokio::test]
async fn a_request_says_who_is_at_the_other_end() {
    async fn whoami(request: Request<Incoming>) -> Reply {
        let peer = request.extensions().get::<Peer>().expect("set by serve");
        answer(StatusCode::OK, &peer.0.to_string())
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(serve(listener, 1, std::future::pending(), whoami));

    let mut stream = TcpStream::connect(&address).await.unwrap();
    let mine = stream.local_addr().unwrap().to_string();
    let request = "GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n";
    stream.write_all(request.as_bytes()).await.unwrap();
    assert!(rest(stream).await.ends_with(&mine));
}

/// A component that only one other may use listens on a file, which has no address to come from.
#[tokio::test]
async fn a_socket_in_a_folder_is_served_too() {
    async fn whoami(request: Request<Incoming>) -> Reply {
        let peer = request.extensions().get::<Peer>();
        answer(StatusCode::OK, &format!("{peer:?}"))
    }
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("a.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let stopped = async {
        let _ = stopped.await;
    };
    let server = tokio::spawn(serve(listener, 1, stopped, whoami));

    let mut stream = UnixStream::connect(&path).await.unwrap();
    let request = "GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n";
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut text = String::new();
    stream.read_to_string(&mut text).await.unwrap();
    assert!(
        text.starts_with("HTTP/1.1 200 ") && text.ends_with("None"),
        "{text}"
    );

    stop.send(()).unwrap();
    server.await.unwrap();
    UnixStream::connect(&path).await.unwrap_err();
}

#[test]
fn what_is_about_one_connection_is_removed() {
    let mut headers = http::HeaderMap::new();
    for (name, value) in [
        ("connection", "close, X-Mine"),
        ("connection", "content-length"),
        ("x-mine", "1"),
        ("keep-alive", "timeout=5"),
        ("proxy-connection", "keep-alive"),
        ("proxy-authorization", "Basic eDp5"),
        ("proxy-authenticate", "Basic"),
        ("te", "trailers"),
        ("trailer", "x"),
        ("transfer-encoding", "chunked"),
        ("upgrade", "websocket"),
        ("content-length", "5"),
        ("authorization", "Bearer x"),
    ] {
        headers.append(name, value.parse().unwrap());
    }
    remove_hops(&mut headers);
    let left: Vec<&str> = headers.keys().map(|name| name.as_str()).collect();
    assert_eq!(left.len(), 2, "{left:?}");
    assert!(left.contains(&"content-length") && left.contains(&"authorization"));
}
