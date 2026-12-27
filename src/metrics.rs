//! Writes metrics in the Prometheus text format.

use std::fmt::{Display, Write};

/// What a response with metrics has as its `Content-Type`.
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4";

/// The text being written: for each metric its `head`, then its samples.
#[derive(Default)]
pub struct Text(String);

impl Text {
    /// `kind` is `counter`, `gauge` or `histogram`.
    pub fn head(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {help}\n# TYPE {name} {kind}");
    }

    /// `labels` is such as `result="ok"`, or empty.
    pub fn sample(&mut self, name: &str, labels: &str, value: impl Display) {
        let _ = if labels.is_empty() {
            writeln!(self.0, "{name} {value}")
        } else {
            writeln!(self.0, "{name}{{{labels}}} {value}")
        };
    }

    pub fn finish(self) -> String {
        self.0
    }
}
