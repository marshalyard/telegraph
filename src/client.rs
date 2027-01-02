//! The HTTP client that components send with, and the one that their command lines ask an [`Api`] with.

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::LINK;
use http::HeaderMap;
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Incoming};
use hyper::client::conn::http1;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::ClientConfig;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::guard::component;
use crate::identity::{Identity, Key, Name};

/// How long a command waits for one answer.
const TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ANSWER: usize = 64 * 1024 * 1024;

/// Sends over `http` and `https`, and keeps connections for the next request.
pub type Http = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

/// How TLS is spoken to servers, and whether there are any certificates to trust. `needs_tls` makes
/// having none an error. [`http`] has this already; it is for connections that are opened in another way.
pub fn tls(needs_tls: bool) -> io::Result<(ClientConfig, bool)> {
    // The system's certificates, so that an internal authority is trusted.
    let found = rustls_native_certs::load_native_certs();
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(found.certs);
    let trusts_any = !roots.is_empty();
    if needs_tls && !trusts_any {
        let problem = format!("no trusted certificates found: {:?}", found.errors);
        return Err(io::Error::other(problem));
    }
    // Deprecated by rustls for lacking post-quantum key exchange. Its replacement, aws-lc-rs,
    // is a large C library; worth revisiting.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let tls = ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok((tls, trusts_any))
}

/// The client, and whether it has any certificates to trust. `needs_tls` makes having none an
/// error.
pub fn http(needs_tls: bool) -> io::Result<(Http, bool)> {
    let (tls, trusts_any) = tls(needs_tls)?;
    let mut connector = HttpConnector::new();
    connector.enforce_http(false);
    connector.set_nodelay(true);
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http1()
        .wrap_connector(connector);
    let client = Client::builder(TokioExecutor::new())
        .pool_timer(TokioTimer::new())
        .build(connector);
    Ok((client, trusts_any))
}

/// Sends one request over `stream`, which is used for nothing else and closes with the answer, or when
/// whoever asked stops waiting. For what is not behind an address, such as a program behind a file.
/// The answer is given as soon as it starts. Nothing is added to the request, and no time limit is set.
pub async fn once<S, B>(stream: S, request: Request<B>) -> Result<Response<Incoming>, hyper::Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: Body<Data: Send, Error: Into<Box<dyn std::error::Error + Send + Sync>>> + Send + 'static,
{
    let (mut send, connection) = http1::handshake(TokioIo::new(stream)).await?;
    // Ends with the answer, or when that is dropped.
    tokio::spawn(connection);
    send.send_request(request).await
}

/// An error with its causes, which say what actually went wrong.
pub fn describe(problem: &dyn std::error::Error) -> String {
    let mut text = problem.to_string();
    let mut cause = problem.source();
    while let Some(next) = cause {
        text = format!("{text}: {next}");
        cause = next.source();
    }
    text
}

/// Who runs a command: `STATIONMASTER_ACCOUNT` and the key in the file that `STATIONMASTER_KEY` names.
/// `env` looks up environment variables.
pub fn account(env: &dyn Fn(&str) -> Option<String>) -> Result<Identity, String> {
    let need = |name: &str, what: &str| env(name).ok_or_else(|| format!("set {name} to {what}"));
    let name = need(
        "STATIONMASTER_ACCOUNT",
        "your account, such as stationmaster::account/mira",
    )?;
    let path = need("STATIONMASTER_KEY", "the file with its key")?;
    // Not made here: a new key would only be refused.
    if !Path::new(&path).exists() {
        return Err(format!("{path}: there is no such file"));
    }
    let key = Key::open(Path::new(&path)).map_err(|problem| format!("{path}: {problem}"))?;
    Ok(Identity {
        name: name.parse()?,
        key: Arc::new(key),
    })
}

/// The API of one component, and who asks it.
pub struct Api {
    url: String,
    identity: Identity,
    audience: Name,
    http: Http,
}

/// What an [`Api`] answered.
#[derive(Debug)]
pub struct Answer {
    pub status: StatusCode,
    pub text: String,
    /// The path of the rest, if a list has more.
    pub next: Option<String>,
    /// What else the component says about the answer.
    pub headers: HeaderMap,
}

impl Api {
    /// The API of `name`, such as `signalbox`, at `url`.
    pub fn new(url: &str, name: &str, identity: Identity) -> Result<Self, String> {
        let (http, _) = http(url.starts_with("https:")).map_err(|problem| problem.to_string())?;
        Ok(Self {
            url: url.trim_end_matches('/').into(),
            identity,
            audience: component(name)?,
            http,
        })
    }

    fn request(
        &self,
        method: Method,
        path: &str,
        body: &str,
    ) -> Result<Request<Full<Bytes>>, String> {
        let uri: Uri = format!("{}{path}", self.url)
            .parse()
            .map_err(|_| format!("{}{path} is not an address", self.url))?;
        let mut request = Request::new(Full::new(Bytes::from(body.to_string())));
        *request.method_mut() = method;
        *request.uri_mut() = uri;
        *request.headers_mut() = self.identity.headers(&self.audience);
        Ok(request)
    }

    /// Sends a signed `GET`, and gives the answer as soon as it starts, for one that goes on. The
    /// time limit is for its start only: whoever reads it decides how long to wait for more.
    pub async fn open(&self, path: &str) -> Result<Response<Incoming>, String> {
        let request = self.request(Method::GET, path, "")?;
        let answer = async {
            let answer = self.http.request(request).await;
            answer.map_err(|problem| describe(&problem))
        };
        let answer = tokio::time::timeout(TIMEOUT, answer).await;
        let answer = answer.unwrap_or_else(|_| Err("no answer in time".into()));
        answer.map_err(|problem| format!("{}: {problem}", self.url))
    }

    /// Sends one request, signed. An answer that refuses it is an answer too.
    pub async fn send(&self, method: Method, path: &str, body: &str) -> Result<Answer, String> {
        let request = self.request(method, path, body)?;
        let answer = async {
            let answer = self.http.request(request).await.map_err(|p| describe(&p))?;
            let status = answer.status();
            let headers = answer.headers().clone();
            let next = answer.headers().get(LINK).and_then(|link| {
                let (next, _) = link.to_str().ok()?.strip_prefix('<')?.split_once('>')?;
                Some(next.to_string())
            });
            let body = Limited::new(answer.into_body(), MAX_ANSWER).collect().await;
            let body = body.map_err(|problem| problem.to_string())?.to_bytes();
            let text = String::from_utf8_lossy(&body).into_owned();
            Ok(Answer {
                status,
                text,
                next,
                headers,
            })
        };
        let answer = tokio::time::timeout(TIMEOUT, answer).await;
        let answer = answer.unwrap_or_else(|_| Err("no answer in time".into()));
        answer.map_err(|problem: String| format!("{}: {problem}", self.url))
    }
}
