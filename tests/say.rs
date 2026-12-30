//! What a component says goes to standard error as it always did, and to logbook too.

mod common;

use std::process::Command;

use common::{attribute, logbook};
use telegraph::log::{self, Shipper};

/// Where the logbook is, for the process that speaks.
const AT: &str = "TELEGRAPH_TEST_LOGBOOK";
const DESTINATION: &str = "pointsman:shop:destination/billing";

/// Not a test on its own: the other one runs it in a process of its own, as what is sent to is set
/// for a whole process.
#[tokio::test(flavor = "multi_thread")]
async fn the_speaker() {
    let Ok(url) = std::env::var(AT) else { return };
    telegraph::info!("before anything is sent");
    let shipper = Shipper::start(&url.parse().unwrap(), "pointsman", None).unwrap();
    log::send_to(shipper.clone());
    let port = 8080;
    telegraph::info!("listening on {port}");
    telegraph::warn!("cannot reach {}", "billing");
    telegraph::error!(about: DESTINATION, "gave up after {port} tries");
    shipper.flush().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_said_is_printed_and_sent() {
    let logbook = logbook().await;
    let url = logbook.url.clone();
    let output = tokio::task::spawn_blocking(move || {
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "the_speaker"])
            .env(AT, url)
            .output()
            .unwrap()
    });
    let output = output.await.unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "before anything is sent\n\
         listening on 8080\n\
         warning: cannot reach billing\n\
         error: gave up after 8080 tries\n"
    );

    assert_eq!(
        logbook.texts(),
        [
            "listening on 8080",
            "cannot reach billing",
            "gave up after 8080 tries"
        ]
    );
    let lines = logbook.lines.lock().unwrap();
    let about: Vec<&str> = lines
        .iter()
        .map(|line| {
            attribute(line, "logbook.about")["stringValue"]
                .as_str()
                .unwrap()
        })
        .collect();
    // Without a name of its own, a line is about the component.
    let own = "stationmaster::component/pointsman";
    assert_eq!(about, [own, own, DESTINATION]);
    let levels: Vec<&str> = lines
        .iter()
        .map(|line| line["severityText"].as_str().unwrap())
        .collect();
    assert_eq!(levels, ["info", "warn", "error"]);
}
