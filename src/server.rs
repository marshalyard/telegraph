//! Serving HTTP: connections, limits, health and stopping.

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{ALLOW, CONNECTION, CONTENT_TYPE};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::{Body, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::{watch, Semaphore};

use crate::metrics;
use crate::taken::Taken;

/// Every answer is held in memory whole.
pub type Reply = Response<Full<Bytes>>;

/// Who is at the other end of the connection. Among the extensions of each request that [`serve`]
/// answers on a port. Behind a proxy it is the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer(pub SocketAddr);

/// Where connections come from: a port, or a file that only some programs can open.
pub trait Listen: Send {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    fn next(&self) -> impl Future<Output = io::Result<(Self::Stream, Option<Peer>)>> + Send;
}

impl Listen for TcpListener {
    type Stream = TcpStream;

    async fn next(&self) -> io::Result<(TcpStream, Option<Peer>)> {
        let (stream, peer) = self.accept().await?;
        Ok((stream, Some(Peer(peer))))
    }
}

impl Listen for UnixListener {
    type Stream = UnixStream;

    async fn next(&self) -> io::Result<(UnixStream, Option<Peer>)> {
        Ok((self.accept().await?.0, None))
    }
}

type Problem = Box<dyn std::error::Error + Send + Sync>;

const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a client may take nothing of its answer.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
/// Bounds the request line and headers, give or take what arrives at once.
const MAX_HEAD: usize = 64 * 1024;

/// Answers requests with `handle` until `stop` completes, then returns once those in progress have
/// been answered. At most `connections` are served at once, and more wait to be accepted. A client that
/// takes nothing of its answer for 30 seconds is disconnected, so that it does not keep one.
///
/// The task of a request is dropped if its caller leaves. An answer that is sent bit by bit counts as
/// in progress until its end, so it has to be ended when stopping.
pub async fn serve<H, A, B>(
    listener: impl Listen,
    connections: usize,
    stop: impl Future<Output = ()>,
    handle: H,
) where
    H: Fn(Request<Incoming>) -> A + Clone + Send + 'static,
    A: Future<Output = Response<B>> + Send + 'static,
    B: Body<Data = Bytes, Error: Into<Problem>> + Send + 'static,
{
    let free = Arc::new(Semaphore::new(connections));
    let (stopping, stopped) = watch::channel(false);
    let mut stop = std::pin::pin!(stop);
    loop {
        let accepted = async {
            let permit = free.clone().acquire_owned().await;
            (permit, listener.next().await)
        };
        let (permit, accepted) = tokio::select! {
            accepted = accepted => accepted,
            () = &mut stop => break,
        };
        match accepted {
            Ok((stream, peer)) => {
                let connection = connection(stream, peer, stopped.clone(), handle.clone());
                tokio::spawn(async move {
                    connection.await;
                    drop(permit);
                });
            }
            // Such as running out of file descriptors, which may pass.
            Err(problem) => {
                crate::warn!("cannot accept a connection: {problem}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    // Closed first, so that new callers are refused rather than left waiting.
    drop(listener);
    let _ = stopping.send(true);
    let all = u32::try_from(connections).unwrap_or(u32::MAX);
    let _ = free.acquire_many(all).await;
}

async fn connection<H, A, B>(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    peer: Option<Peer>,
    mut stopping: watch::Receiver<bool>,
    handle: H,
) where
    H: Fn(Request<Incoming>) -> A,
    A: Future<Output = Response<B>>,
    B: Body<Data = Bytes, Error: Into<Problem>> + 'static,
{
    let service = service_fn(move |mut request: Request<Incoming>| {
        if let Some(peer) = peer {
            request.extensions_mut().insert(peer);
        }
        let answer = handle(request);
        async move { Ok::<_, Infallible>(answer.await) }
    });
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_buf_size(MAX_HEAD);
    let stream = TokioIo::new(Taken::new(stream, SEND_TIMEOUT));
    let mut connection = std::pin::pin!(builder.serve_connection(stream, service));
    // An error here is the client going away or not speaking HTTP.
    tokio::select! {
        _ = connection.as_mut() => {}
        _ = stopping.changed() => {
            connection.as_mut().graceful_shutdown();
            let _ = connection.await;
        }
    }
}

/// Answers `/healthz`, `/readyz` and `/metrics`, which every component has and which need no token.
/// `None` for any other path. `ready` says why it cannot take work, if it cannot.
pub fn operate<B>(
    request: &Request<B>,
    ready: impl FnOnce() -> Result<(), String>,
    metrics: impl FnOnce() -> String,
) -> Option<Reply> {
    let path = request.uri().path();
    if !matches!(path, "/healthz" | "/readyz" | "/metrics") {
        return None;
    }
    if request.method() != Method::GET {
        let answer = answer(StatusCode::METHOD_NOT_ALLOWED, "only GET is served");
        return Some(with(answer, ALLOW, "GET"));
    }
    Some(match path {
        "/healthz" => answer(StatusCode::OK, "ok"),
        "/readyz" => match ready() {
            Ok(()) => answer(StatusCode::OK, "ok"),
            Err(reason) => answer(StatusCode::SERVICE_UNAVAILABLE, &reason),
        },
        _ => {
            let answer = answer(StatusCode::OK, &metrics());
            with(answer, CONTENT_TYPE, metrics::CONTENT_TYPE)
        }
    })
}

/// Reads a whole body of up to `limit` bytes, or gives the answer to refuse it with.
pub async fn read(body: Incoming, limit: usize, within: Duration) -> Result<Bytes, Reply> {
    let body = Limited::new(body, limit).collect();
    let (status, text) = match tokio::time::timeout(within, body).await {
        Ok(Ok(body)) => return Ok(body.to_bytes()),
        Ok(Err(problem)) if problem.is::<LengthLimitError>() => {
            (StatusCode::PAYLOAD_TOO_LARGE, "the body is too large")
        }
        Ok(Err(_)) => (StatusCode::BAD_REQUEST, "the body could not be read"),
        Err(_) => (StatusCode::REQUEST_TIMEOUT, "the body took too long"),
    };
    // The rest of the body is still on its way.
    Err(with(answer(status, text), CONNECTION, "close"))
}

/// About one connection, or for a proxy. They mean nothing behind it.
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Removes what may not be passed on with a request or an answer, and what its `Connection` names.
pub fn remove_hops(headers: &mut HeaderMap) {
    let named: Vec<String> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .collect();
    for name in named {
        // Without its length, the answer to a `HEAD` would say less, and nobody else may name it.
        if name != "content-length" {
            headers.remove(name.as_str());
        }
    }
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
}

/// Whether a caller gave the right token.
pub fn same_token(given: &[u8], expected: &str) -> bool {
    // Every byte is compared, so timing does not show how much of a guess was right.
    let differences = given
        .iter()
        .zip(expected.as_bytes())
        .fold(0, |all, (a, b)| all | (a ^ b));
    given.len() == expected.len() && differences == 0
}

pub fn answer(status: StatusCode, text: &str) -> Reply {
    let mut answer = Response::new(Full::new(Bytes::copy_from_slice(text.as_bytes())));
    *answer.status_mut() = status;
    answer
}

/// An answer with JSON in it.
pub fn json(status: StatusCode, value: &serde_json::Value) -> Reply {
    let answer = answer(status, &value.to_string());
    with(answer, CONTENT_TYPE, "application/json")
}

pub fn with(mut answer: Reply, name: HeaderName, value: &'static str) -> Reply {
    let value = HeaderValue::from_static(value);
    answer.headers_mut().insert(name, value);
    answer
}
