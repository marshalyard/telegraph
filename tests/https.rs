//! Sending to a server whose certificate comes from a private authority.

use std::sync::Arc;

use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt, Full};
use telegraph::client;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::pki_types::PrivateKeyDer;
use tokio_rustls::rustls::{crypto, ServerConfig};
use tokio_rustls::{TlsAcceptor, TlsConnector};

// The only test in this file, as it sets variables for the whole process.
#[test]
fn only_the_systems_certificates_are_trusted() {
    let new = || rcgen::generate_simple_self_signed(["localhost".to_string()]).unwrap();
    let (trusted, other) = (new(), new());
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("ca.pem");
    std::fs::write(&path, trusted.cert.pem()).unwrap();
    // Where rustls looks for the system's certificates, if set. The second may be set already.
    std::env::set_var("SSL_CERT_FILE", &path);
    std::env::remove_var("SSL_CERT_DIR");

    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let (http, trusts_any) = client::http(true).unwrap();
        assert!(trusts_any);
        let get = |port: u16| {
            let mut request = Request::new(Full::<Bytes>::default());
            *request.uri_mut() = format!("https://localhost:{port}/").parse().unwrap();
            http.request(request)
        };
        let answer = get(serve(&trusted).await).await.unwrap();
        assert_eq!(answer.into_body().collect().await.unwrap().to_bytes(), "ok");
        let refused = get(serve(&other).await).await.unwrap_err();
        let reason = client::describe(&refused);
        assert!(reason.contains("certificate"), "{reason}");

        // Also on a connection that the caller opened.
        let (tls, trusts_any) = client::tls(true).unwrap();
        assert!(trusts_any);
        let tls = TlsConnector::from(Arc::new(tls));
        let open = async |port: u16| {
            let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            tls.connect("localhost".try_into().unwrap(), stream).await
        };
        open(serve(&trusted).await).await.unwrap();
        open(serve(&other).await).await.unwrap_err();
    });

    std::fs::write(&path, "").unwrap();
    assert!(client::http(true).is_err() && client::tls(true).is_err());
    assert!(!client::http(false).unwrap().1);
}

/// Answers one request, showing the certificate `made`, and gives the port.
async fn serve(made: &rcgen::CertifiedKey<rcgen::KeyPair>) -> u16 {
    let key = PrivateKeyDer::Pkcs8(made.signing_key.serialize_der().into());
    #[allow(deprecated)]
    let provider = crypto::ring::default_provider();
    let tls = ServerConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![made.cert.der().clone()], key)
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let accepted = TlsAcceptor::from(Arc::new(tls)).accept(stream).await;
        // Fails if the client does not trust us.
        let Ok(mut stream) = accepted else { return };
        let _ = stream.read(&mut [0; 1024]).await;
        let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
        stream.write_all(answer).await.unwrap();
        stream.flush().await.unwrap();
    });
    port
}
