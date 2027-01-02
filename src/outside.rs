//! Where functions may send requests: to addresses that they were allowed, if those are on the
//! public internet.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{ACCEPT, CONNECTION, HOST};
use http::{Request, StatusCode, Uri};
use http_body_util::{BodyExt, Empty, Limited};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;

use crate::client;

/// The part of a URL that says which server it is for, such as `https://api.example.com`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Origin {
    https: bool,
    host: String,
    port: u16,
}

impl Origin {
    /// `None` if `uri` is not a plain `http` or `https` address.
    pub fn of(uri: &Uri) -> Option<Self> {
        let https = match uri.scheme_str()? {
            "https" => true,
            "http" => false,
            _ => return None,
        };
        let authority = uri.authority()?;
        // `a@b` is for `b`, but not everything that reads it may agree.
        if authority.as_str().contains('@') {
            return None;
        }
        Some(Self {
            https,
            host: authority.host().to_ascii_lowercase(),
            port: authority.port_u16().unwrap_or(if https { 443 } else { 80 }),
        })
    }

    pub fn is_https(&self) -> bool {
        self.https
    }

    /// An IPv6 address is in brackets.
    pub fn host(&self) -> &str {
        &self.host
    }
}

impl FromStr for Origin {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let origin = text.parse::<Uri>().ok().and_then(|uri| {
            let origin = Self::of(&uri)?;
            // A path or a pattern would look like it limits or widens what is allowed.
            let plain = |c: char| c.is_ascii_alphanumeric() || "-._:[]".contains(c);
            let whole = uri.path() == "/" && uri.query().is_none();
            (whole && origin.host.chars().all(plain)).then_some(origin)
        });
        origin.ok_or_else(|| format!("`{text}` is not an address such as https://api.example.com"))
    }
}

/// Without the port if it is the usual one.
impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let (scheme, usual) = match self.https {
            true => ("https", 443),
            false => ("http", 80),
        };
        write!(f, "{scheme}://{}", self.host)?;
        match self.port == usual {
            true => Ok(()),
            false => write!(f, ":{}", self.port),
        }
    }
}

/// Why no address is given for an [`Origin`].
#[derive(Debug)]
pub enum Problem {
    /// Its name leads to this machine, its network, or nowhere on the internet.
    Internal,
    Unknown(io::Error),
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Internal => f.write_str("it is not on the public internet"),
            Self::Unknown(problem) => write!(f, "its name was not found: {problem}"),
        }
    }
}

/// Looks up where `origin` is. **Connect to one of these addresses, and do not look the name up again:**
/// whoever owns it can change the answer in between. One address that is not public is enough to
/// refuse all of them. What is in `internal` may be anywhere.
pub async fn find(origin: &Origin, internal: &[Origin]) -> Result<Vec<SocketAddr>, Problem> {
    let host = origin.host.trim_matches(['[', ']']);
    let found = tokio::net::lookup_host((host, origin.port)).await;
    let found: Vec<SocketAddr> = found.map_err(Problem::Unknown)?.collect();
    let refused = found.iter().any(|one| !is_public(one.ip()));
    match refused && !internal.contains(origin) {
        true => Err(Problem::Internal),
        false => Ok(found),
    }
}

/// Whether an address is on the public internet, going by the registries of
/// [IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry) and
/// [IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry) addresses. A machine of one's
/// own that has a public address is not recognised.
pub fn is_public(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(address) => is_public_v4(address),
        IpAddr::V6(address) => is_public_v6(address),
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    !matches!(
        address.octets(),
        [0 | 10 | 127 | 224.., ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 0, 0 | 2, _]
            | [192, 88, 99, _]
            | [192, 168, ..]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
    )
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    match address.segments() {
        // An IPv4 address, for networks that have only IPv6.
        [0x64, 0xff9b, 0, 0, 0, 0, high, low] => {
            is_public_v4(Ipv4Addr::from(u32::from(high) << 16 | u32::from(low)))
        }
        // For protocols and for documents. Some have an IPv4 address inside.
        [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, 0..=0xfff, ..] => false,
        // Nothing else was given out so far.
        [first, ..] => first & 0xe000 == 0x2000,
    }
}

/// How long a [`Fetcher`] waits for one document.
const TIMEOUT: Duration = Duration::from_secs(10);

/// Gets documents from addresses that someone else chose.
pub struct Fetcher {
    internal: Vec<Origin>,
    tls: TlsConnector,
}

impl Fetcher {
    /// What is in `internal` may be anywhere, and over `http`.
    pub fn new(internal: &[Origin]) -> io::Result<Self> {
        // Without certificates to trust, each `https` address fails and says so.
        let (tls, _) = client::tls(false)?;
        Ok(Self {
            internal: internal.into(),
            tls: TlsConnector::from(Arc::new(tls)),
        })
    }

    /// The document at `address`, of at most `most` bytes. It follows no redirect, which could lead
    /// anywhere.
    pub async fn get(&self, address: &str, most: usize) -> Result<Bytes, String> {
        let wrong = || format!("`{address}` is not an address");
        let uri: Uri = address.parse().map_err(|_| wrong())?;
        let origin = Origin::of(&uri).ok_or_else(wrong)?;
        if !origin.is_https() && !self.internal.contains(&origin) {
            return Err(format!("{address} is not https"));
        }
        let got = tokio::time::timeout(TIMEOUT, self.ask(&origin, &uri, most)).await;
        let got = got.unwrap_or_else(|_| Err("no answer in time".into()));
        got.map_err(|problem| format!("{address}: {problem}"))
    }

    async fn ask(&self, origin: &Origin, uri: &Uri, most: usize) -> Result<Bytes, String> {
        let addresses = find(origin, &self.internal).await;
        let addresses = addresses.map_err(|problem| problem.to_string())?;
        // To what was checked, not to the name.
        let stream = TcpStream::connect(&addresses[..]).await;
        let stream = stream.map_err(|problem| problem.to_string())?;
        let path = uri.path_and_query().map_or("/", |path| path.as_str());
        let host = uri.authority().map_or("", |one| one.as_str());
        let request = Request::get(path)
            .header(HOST, host)
            .header(ACCEPT, "application/json")
            .header(CONNECTION, "close")
            .body(Empty::<Bytes>::new());
        let request = request.map_err(|problem| problem.to_string())?;
        let answer = if origin.is_https() {
            let name = origin.host.trim_matches(['[', ']']).to_string();
            let name = ServerName::try_from(name).map_err(|problem| problem.to_string())?;
            let stream = self.tls.connect(name, stream).await;
            client::once(stream.map_err(|problem| problem.to_string())?, request).await
        } else {
            client::once(stream, request).await
        };
        let answer = answer.map_err(|problem| client::describe(&problem))?;
        if answer.status() != StatusCode::OK {
            return Err(format!("it answered {}", answer.status().as_u16()));
        }
        let body = Limited::new(answer.into_body(), most).collect().await;
        let body = body.map_err(|problem| client::describe(&*problem))?;
        Ok(body.to_bytes())
    }
}
