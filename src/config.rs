//! Reading and checking a config file.
//!
//! A component describes its file with `serde` types, reads it with [`parse`] and then goes through
//! it with a [`Check`], which collects every mistake so that they can be reported together. No
//! message repeats a value that came from a variable or a file, as it may be a secret.

use std::collections::BTreeMap;
use std::time::Duration;

use http::Uri;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::client::http;
use crate::connection::{Server, Times};
use crate::identity::{Identity, PublicKey};
use crate::{guard, tenant};

/// Everything that is wrong with a config file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Errors(pub Vec<String>);

impl std::fmt::Display for Errors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0.join("\n"))
    }
}

impl std::error::Error for Errors {}

/// One of the YAML documents of a file that declares things.
#[derive(Debug, PartialEq)]
pub struct Document {
    /// The line of the file that it starts at.
    pub line: usize,
    pub fields: Map<String, Value>,
}

/// Reads YAML documents, separated by `---`. A mistake is named with its line in the file.
pub fn documents(text: &str) -> Result<Vec<Document>, String> {
    let is_empty = |line: &str| line.trim().is_empty() || line.trim().starts_with('#');
    let mut all = Vec::new();
    // Each is read alone, after as many empty lines as came before it.
    let mut one = String::new();
    let mut lines = 0;
    for line in text.lines().chain(["---"]) {
        lines += 1;
        if line.trim_end() != "---" {
            one.push_str(line);
            one.push('\n');
            continue;
        }
        if !one.lines().all(is_empty) {
            let fields = parse::<Map<String, Value>>(&one).map_err(|p| p.to_string())?;
            let line = 1 + one.lines().take_while(|line| is_empty(line)).count();
            all.push(Document { line, fields });
        }
        one = "\n".repeat(lines);
    }
    Ok(all)
}

/// Reads YAML. A mistake in its form is reported alone, with its line.
pub fn parse<T: DeserializeOwned>(text: &str) -> Result<T, Errors> {
    // Snippets would quote the file, which may hold secrets.
    let options = serde_saphyr::options! { with_snippet: false };
    serde_saphyr::from_str_with_options(text, options)
        .map_err(|error| Errors(vec![error.to_string()]))
}

/// Goes through the values of a config file and collects what is wrong with them.
pub struct Check<'a> {
    env: &'a dyn Fn(&str) -> Option<String>,
    errors: Vec<String>,
}

impl<'a> Check<'a> {
    /// `env` looks up environment variables.
    pub fn new(env: &'a dyn Fn(&str) -> Option<String>) -> Self {
        Self {
            env,
            errors: Vec::new(),
        }
    }

    pub fn fail(&mut self, field: &str, problem: &str) {
        self.errors.push(format!("{field}: {problem}"));
    }

    /// `value`, if nothing was wrong.
    pub fn finish<T>(self, value: T) -> Result<T, Errors> {
        if self.errors.is_empty() {
            Ok(value)
        } else {
            Err(Errors(self.errors))
        }
    }

    /// A name that is part of an address, and may have to name a host or a container one day.
    ///
    /// A `-` at an end was allowed once. It is only warned of, as a component must not fail to start
    /// after an update because of a name that is in use.
    pub fn short_name(&mut self, field: &str, name: &str) {
        let Err(problem) = tenant::check_name(name) else {
            return;
        };
        if tenant::plain(name) {
            eprintln!("warning: {field}: {problem}; a later version will refuse this one");
        } else {
            self.fail(field, problem);
        }
    }

    /// `value` with each `${NAME}` replaced by a variable and each `${file:/path}` by the contents
    /// of a file. What replaces them is not looked through again.
    pub fn text(&mut self, field: &str, value: &str) -> Option<String> {
        match interpolate(value, self.env) {
            Ok(text) => Some(text),
            Err(problem) => {
                self.fail(field, &problem);
                None
            }
        }
    }

    /// Reads an optional value with `parse`, giving `default` when it is absent. What `parse` says is
    /// wrong follows the value, such as "is not a size".
    pub fn value<T>(
        &mut self,
        field: &str,
        value: Option<String>,
        default: T,
        parse: impl Fn(&str) -> Result<T, String>,
    ) -> T {
        let Some(raw) = value else { return default };
        let Some(text) = self.text(field, &raw) else {
            return default;
        };
        parse(&text).unwrap_or_else(|problem| {
            // As written in the file, not as replaced.
            self.fail(field, &format!("`{raw}` {problem}"));
            default
        })
    }

    /// A token that callers have to show.
    pub fn token(&mut self, field: &str, value: &str) -> Option<String> {
        let token = self.text(field, value)?;
        if token.is_empty() {
            self.fail(field, "must not be empty");
        }
        Some(token)
    }

    /// An `http` or `https` URL with a host and no user name or password.
    pub fn url(&mut self, field: &str, value: &str) -> Option<Uri> {
        let text = self.text(field, value)?;
        match url(&text) {
            Ok(url) => Some(url),
            Err(problem) => {
                self.fail(field, &problem);
                None
            }
        }
    }

    /// Headers to send, besides those that say where a request goes and how long it is.
    pub fn headers(&mut self, at: &str, raw: BTreeMap<String, String>) -> BTreeMap<String, String> {
        let mut headers = BTreeMap::new();
        for (name, value) in raw {
            let field = format!("{at}.headers.{name}");
            let ours = ["content-length", "transfer-encoding", "host", "connection"];
            if ours.iter().any(|header| name.eq_ignore_ascii_case(header)) {
                self.fail(&field, "this header cannot be set");
            }
            if http::HeaderName::try_from(&name).is_err() {
                self.fail(&field, "is not a valid header name");
            }
            let Some(value) = self.text(&field, &value) else {
                continue;
            };
            if http::HeaderValue::from_str(&value).is_err() {
                self.fail(&field, "the value holds a control character");
            }
            headers.insert(name, value);
        }
        headers
    }

    /// `None` when there is no such section: nobody is asked who they are.
    pub fn stationmaster(&mut self, raw: Option<StationmasterFile>) -> Option<guard::Settings> {
        let raw = raw?;
        let url = self.url("stationmaster.url", &raw.url);
        let field = "stationmaster.public_key";
        let key = self.text(field, &raw.public_key)?.parse();
        let key = key.map_err(|problem: String| self.fail(field, &problem));
        let max_age = raw.max_age.map(|age| {
            let field = "stationmaster.max_age";
            self.value(field, Some(age), Duration::MAX, duration)
        });
        let name = raw.name.filter(|name| {
            let good = guard::component(name).is_ok();
            if !good {
                let problem = "can have only letters, digits, `-`, `_` and `.`";
                self.fail("stationmaster.name", problem);
            }
            good
        });
        Some(guard::Settings {
            url: url?,
            public_key: key.ok()?,
            name,
            max_age,
        })
    }

    /// The `signalbox` section, of a component that can be told what to run. It is `connected` if it has
    /// the `stationmaster` section too, as it signs in with the same key.
    pub fn signalbox(&mut self, raw: Option<SignalboxFile>, connected: bool) -> Option<Signalbox> {
        let raw = raw?;
        if !connected {
            self.fail("signalbox", "needs the `stationmaster` section");
        }
        let url = self.url("signalbox.url", &raw.url);
        let field = "signalbox.public_key";
        let key = self.text(field, &raw.public_key)?.parse();
        let key = key.map_err(|problem: String| self.fail(field, &problem));
        Some(Signalbox {
            url: url?,
            public_key: key.ok()?,
        })
    }

    /// The `logbook` section, checked.
    pub fn logbook(&mut self, raw: LogbookFile) -> Option<Logbook> {
        let url = self.url("logbook.url", &raw.url)?;
        Some(Logbook { url })
    }

    /// `None` when no endpoint is named: tracing is off.
    pub fn tracing(&mut self, raw: TracingFile) -> Option<Tracing> {
        let endpoint = self.url("tracing.endpoint", &raw.endpoint?);
        let sample = raw.sample.unwrap_or(0.1);
        if !(0.0..=1.0).contains(&sample) {
            self.fail("tracing.sample", "must be from 0 to 1");
        }
        let headers = self.headers("tracing", raw.headers);
        Some(Tracing {
            endpoint: endpoint?,
            sample,
            headers,
        })
    }
}

/// The `stationmaster` section as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StationmasterFile {
    url: String,
    public_key: String,
    name: Option<String>,
    max_age: Option<String>,
}

/// The `signalbox` section as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalboxFile {
    url: String,
    public_key: String,
}

/// The server that says what a component runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signalbox {
    pub url: Uri,
    /// What it signs with.
    pub public_key: PublicKey,
}

impl Signalbox {
    /// What to give a [follower](crate::connection::Follower) of the component that signs as `me`.
    pub fn to_follow(&self, me: Identity) -> std::io::Result<Server> {
        let plain = self.url.scheme_str() == Some("http");
        Ok(Server {
            url: self.url.clone(),
            client: http(!plain)?.0,
            identity: me,
            name: guard::component("signalbox").expect("a name"),
            key: self.public_key.clone(),
            times: Times::default(),
        })
    }
}

/// The `logbook` section as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogbookFile {
    url: String,
}

/// Where lines go besides standard error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logbook {
    pub url: Uri,
}

/// The `tracing` section as written.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TracingFile {
    endpoint: Option<String>,
    sample: Option<f64>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
}

/// Where spans go.
#[derive(Debug, Clone, PartialEq)]
pub struct Tracing {
    pub endpoint: Uri,
    /// The share of new traces that are recorded, from 0 to 1.
    pub sample: f64,
    pub headers: BTreeMap<String, String>,
}

fn url(text: &str) -> Result<Uri, String> {
    let url: Uri = text
        .parse()
        .map_err(|problem| format!("not a URL: {problem}"))?;
    let authority = url.authority().map_or("", |authority| authority.as_str());
    if authority.contains('@') {
        let problem = "must not hold a user name or password; set an authorization header in \
                       `headers`";
        return Err(problem.into());
    }
    match url.scheme_str() {
        Some("http" | "https") if url.host().is_some_and(|host| !host.is_empty()) => Ok(url),
        Some("http" | "https") | None => {
            Err("needs a scheme and a host, such as http://host/path".into())
        }
        Some(_) => Err("must start with http:// or https://".into()),
    }
}

fn interpolate(value: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = value;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let (name, after) = rest[start + 2..]
            .split_once('}')
            .ok_or("`${` is never closed")?;
        match name.strip_prefix("file:") {
            Some(path) => {
                let contents = std::fs::read_to_string(path)
                    .map_err(|problem| format!("cannot read `{path}`: {problem}"))?;
                out.push_str(contents.trim_end_matches(['\r', '\n']));
            }
            None => out.push_str(&env(name).ok_or_else(|| format!("`{name}` is not set"))?),
        }
        rest = after;
    }
    out.push_str(rest);
    Ok(out)
}

/// An address and port, for [`Check::value`].
pub fn address(text: &str) -> Result<std::net::SocketAddr, String> {
    let address = text.parse();
    address.map_err(|_| "is not an address and port".into())
}

/// A number followed by `ms`, `s`, `m`, `h` or `d`, for [`Check::value`].
pub fn duration(text: &str) -> Result<Duration, String> {
    let units = [
        ("ms", 1),
        ("s", 1000),
        ("m", 60_000),
        ("h", 3_600_000),
        ("d", 86_400_000),
    ];
    with_unit(text, &units)
        .map(Duration::from_millis)
        .ok_or_else(|| "is not a duration such as 500ms, 5s or 7d".into())
}

/// A positive number followed by `B`, `KiB`, `MiB` or `GiB`, for [`Check::value`].
pub fn size(text: &str) -> Result<u64, String> {
    let units = [
        ("B", 1),
        ("KiB", 1 << 10),
        ("MiB", 1 << 20),
        ("GiB", 1 << 30),
    ];
    with_unit(text, &units)
        .filter(|bytes| *bytes > 0)
        .ok_or_else(|| "is not a size such as 64KiB or 2GiB".into())
}

fn with_unit(text: &str, units: &[(&str, u64)]) -> Option<u64> {
    let digits = text.find(|c: char| !c.is_ascii_digit())?;
    let (number, unit) = text.split_at(digits);
    let (_, scale) = units.iter().find(|(name, _)| *name == unit)?;
    number.parse::<u64>().ok()?.checked_mul(*scale)
}
