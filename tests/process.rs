use std::process::Command;
use std::time::{Duration, Instant};

use telegraph::process::signals;

fn signal(name: &str) {
    let id = std::process::id().to_string();
    assert!(Command::new("kill")
        .args([name, &id])
        .status()
        .unwrap()
        .success());
}

// The only test in this file, as a signal is for the whole process.
#[tokio::test]
async fn signals_ask_for_a_reload_or_a_stop() {
    let (mut reload, mut stop) = signals().unwrap();
    signal("-HUP");
    reload.asked().await;
    for name in ["-TERM", "-INT"] {
        signal(name);
        stop.asked().await;
    }

    let start = Instant::now();
    stop.finish(async {}, "").await;
    signal("-TERM");
    stop.finish(std::future::pending(), "").await;
    assert!(start.elapsed() < Duration::from_secs(5));
}
