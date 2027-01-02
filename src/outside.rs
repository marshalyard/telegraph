//! Where functions may send requests: to addresses that they were allowed, if those are on the
//! public internet.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use http::Uri;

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
