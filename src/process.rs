//! Signals, and stopping cleanly.

use std::future::Future;
use std::io;
use std::time::Duration;

use tokio::signal::unix::{signal, Signal, SignalKind};

/// How long stopping may take before what is unfinished is cut off. Orchestrators commonly allow 30
/// seconds.
const GRACE: Duration = Duration::from_secs(25);

/// Asks for the config to be loaded again: `SIGHUP`.
pub struct Reload(Signal);

/// Asks the process to stop: `SIGTERM` or `SIGINT`.
pub struct Stop {
    terminate: Signal,
    interrupt: Signal,
}

/// Starts listening for signals. Until then, any of them ends the process.
pub fn signals() -> io::Result<(Reload, Stop)> {
    let stop = Stop {
        terminate: signal(SignalKind::terminate())?,
        interrupt: signal(SignalKind::interrupt())?,
    };
    Ok((Reload(signal(SignalKind::hangup())?), stop))
}

impl Reload {
    pub async fn asked(&mut self) {
        // `None` would mean that no more can come.
        if self.0.recv().await.is_none() {
            std::future::pending().await
        }
    }
}

impl Stop {
    pub async fn asked(&mut self) {
        tokio::select! {
            _ = self.terminate.recv() => {}
            _ = self.interrupt.recv() => {}
        }
    }

    /// Waits for `work` to finish, but not for longer than 25 seconds or until asked again. `late`
    /// says what becomes of the rest.
    pub async fn finish(&mut self, work: impl Future<Output = ()>, late: &str) {
        tokio::select! {
            () = work => {}
            () = tokio::time::sleep(GRACE) => eprintln!("warning: still busy; {late}"),
            () = self.asked() => eprintln!("stopping at once"),
        }
    }
}
