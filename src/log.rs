//! Lines that components write: what a function prints, and what a component says about the things
//! that it looks after. Each has a time and what it is about, and goes to standard error.

use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::trace::random;

mod ship;

pub use ship::Shipper;

/// Where lines go besides standard error, once a component has said so.
static SHIPPER: OnceLock<Shipper> = OnceLock::new();

/// Sends every line that is written from now on to logbook too. Only the first call does anything.
pub fn send_to(shipper: Shipper) {
    let _ = SHIPPER.set(shipper);
}
/// Writes what a component says: to standard error as it reads, after `warning: ` or `error: `, and
/// to logbook if [`send_to`] was called, as a line about `about` or about the component itself. It
/// is what [`info!`](crate::info), [`warn!`](crate::warn) and [`error!`](crate::error) call.
pub fn say(level: Level, about: Option<&str>, text: std::fmt::Arguments<'_>) {
    let text = text.to_string();
    if let Some(shipper) = SHIPPER.get() {
        let line = Line {
            level: Some(level),
            ..Line::about(about.unwrap_or(shipper.own()))
        };
        shipper.push(&line, SystemTime::now(), &text);
    }
    let start = match level {
        Level::Warn => "warning: ",
        Level::Error => "error: ",
        Level::Trace | Level::Debug | Level::Info => "",
    };
    // Not `eprintln!`, which panics when nobody reads the log any more.
    let _ = writeln!(io::stderr(), "{start}{text}");
}

/// Says something about the component, or with `about: name,` first, about a thing that it looks
/// after. Takes what [`format!`] takes.
#[macro_export]
macro_rules! info {
    (about: $about:expr, $($text:tt)+) => {
        $crate::log::say($crate::log::Level::Info, Some($about.as_ref()), format_args!($($text)+))
    };
    ($($text:tt)+) => {
        $crate::log::say($crate::log::Level::Info, None, format_args!($($text)+))
    };
}

/// Like [`info!`](crate::info), for something that is wrong and goes on.
#[macro_export]
macro_rules! warn {
    (about: $about:expr, $($text:tt)+) => {
        $crate::log::say($crate::log::Level::Warn, Some($about.as_ref()), format_args!($($text)+))
    };
    ($($text:tt)+) => {
        $crate::log::say($crate::log::Level::Warn, None, format_args!($($text)+))
    };
}

/// Like [`info!`](crate::info), for something that failed.
#[macro_export]
macro_rules! error {
    (about: $about:expr, $($text:tt)+) => {
        $crate::log::say($crate::log::Level::Error, Some($about.as_ref()), format_args!($($text)+))
    };
    ($($text:tt)+) => {
        $crate::log::say($crate::log::Level::Error, None, format_args!($($text)+))
    };
}

/// The most of a text that is written, in bytes.
const MOST_TEXT: usize = 16 << 10;
/// The most of the ID of an instance, a call, a trace or an event.
const MOST_ID: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    /// OpenTelemetry's number for the level.
    fn severity(self) -> u8 {
        match self {
            Self::Trace => 1,
            Self::Debug => 5,
            Self::Info => 9,
            Self::Warn => 13,
            Self::Error => 17,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

/// Everything about a line but its time and text.
#[derive(Debug, Clone, Copy)]
pub struct Line<'a> {
    /// The thing it concerns, such as `roundhouse:shop:function/resize`.
    pub about: &'a str,
    /// Only if known.
    pub level: Option<Level>,
    /// Which of several that run the same wrote it, such as one container of a function.
    pub instance: Option<&'a str>,
    pub call: Option<&'a str>,
    pub trace: Option<&'a str>,
    /// The event that caused it.
    pub event: Option<&'a str>,
}

impl<'a> Line<'a> {
    pub fn about(about: &'a str) -> Self {
        Self {
            about,
            level: None,
            instance: None,
            call: None,
            trace: None,
            event: None,
        }
    }

    /// Writes `text` to standard error, as one line, and sends it to logbook if
    /// [`send_to`] was called.
    pub fn write(&self, text: &str) {
        let now = SystemTime::now();
        if let Some(shipper) = SHIPPER.get() {
            shipper.push(self, now, text);
        }
        // Not `eprintln!`, which panics when nobody reads the log any more.
        let _ = writeln!(io::stderr(), "{}", self.format(now, text));
    }

    /// The line as written, without its end. Whatever `about`, the IDs and the text hold, it stays
    /// one line, and only the text can have `: ` followed by anything.
    pub fn format(&self, time: SystemTime, text: &str) -> String {
        let mut line = timestamp(time);
        line.push(' ');
        escape(&mut line, self.about, |c| {
            c.is_control() || c.is_whitespace()
        });
        let level = self.level.map(Level::name);
        let fields = [
            ("level", level),
            ("instance", self.instance),
            ("call", self.call),
            ("trace", self.trace),
            ("event", self.event),
        ];
        for (name, value) in fields {
            let Some(value) = value else { continue };
            let _ = write!(line, " {name}=");
            escape(&mut line, cut(value, MOST_ID), |c| {
                c.is_control() || c.is_whitespace()
            });
        }
        line.push_str(": ");
        let text = text.trim_end_matches(['\r', '\n']);
        let kept = cut(text, MOST_TEXT);
        // Control characters could change the terminal or fake another line.
        escape(&mut line, kept, |c| c.is_control() && c != '\t');
        if kept.len() < text.len() {
            line.push_str(" (cut)");
        }
        line
    }
}

/// A new ID for one call.
pub fn call_id() -> String {
    format!("{:016x}", random())
}

/// A new trace ID, for a call that came without one.
pub fn trace_id() -> String {
    format!("{:016x}{:016x}", random(), random())
}

fn cut(text: &str, most: usize) -> &str {
    let mut end = text.len().min(most);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn escape(into: &mut String, text: &str, unsafe_char: impl Fn(char) -> bool) {
    for c in text.chars() {
        if unsafe_char(c) {
            into.extend(c.escape_unicode());
        } else {
            into.push(c);
        }
    }
}

/// `2026-12-30T15:04:05.123Z`.
fn timestamp(time: SystemTime) -> String {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = since.as_secs();
    let (year, month, day) = date(seconds / 86_400);
    let (hour, minute, second) = (seconds / 3600 % 24, seconds / 60 % 60, seconds % 60);
    let millis = since.subsec_millis();
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// The year, month and day that are `days` after 1970-01-01, by Howard Hinnant's `civil_from_days`.
fn date(days: u64) -> (u64, u64, u64) {
    // Counted from 0000-03-01, so that a leap day ends its year.
    let days = days + 719_468;
    let era = days / 146_097;
    let of_era = days % 146_097;
    let year = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year + year / 4 - year / 100);
    let shifted = (5 * of_year + 2) / 153;
    let day = of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    (era * 400 + year + u64::from(month <= 2), month, day)
}
