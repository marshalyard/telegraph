//! The HTTP client that components send with.

use std::io;

use bytes::Bytes;
use http_body_util::Full;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioTimer};

/// Sends over `http` and `https`, and keeps connections for the next request.
pub type Http = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

/// The client, and whether it has any certificates to trust. `needs_tls` makes having none an
/// error.
pub fn http(needs_tls: bool) -> io::Result<(Http, bool)> {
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
    let tls = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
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
