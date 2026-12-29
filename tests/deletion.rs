//! Tenants that were deleted, from stationmaster to the component that keeps something of them.

use std::future::Future;
use std::time::{Duration, Instant};

use telegraph::deletion::Deletions;
use telegraph::guard::{Guard, Settings};
use telegraph::testing::{Stationmaster, TIMES};
use tokio::task::JoinHandle;

struct Component {
    folder: tempfile::TempDir,
    station: Stationmaster,
}

impl Component {
    async fn new() -> Self {
        let folder = tempfile::tempdir().unwrap();
        let storage = folder.path().join("storage");
        let station = Stationmaster::new("goodshed", &storage, folder.path(), TIMES).await;
        Self { folder, station }
    }

    /// Starts it, handling deletions with `deletions` if it can.
    async fn start(&self, deletions: Option<&Deletions>) -> (Guard, JoinHandle<()>) {
        let settings = Settings {
            url: format!("http://{}", self.station.address).parse().unwrap(),
            public_key: self.station.identity.key.public().clone(),
            name: None,
            max_age: None,
        };
        let storage = self.folder.path().join("storage");
        let (guard, follow) = match deletions {
            Some(deletions) => {
                Guard::open_removing("goodshed", &settings, &storage, TIMES, deletions)
                    .await
                    .map(|(guard, follow)| (guard, tokio::spawn(follow)))
            }
            None => Guard::open("goodshed", &settings, &storage, TIMES)
                .await
                .map(|(guard, follow)| (guard, tokio::spawn(follow))),
        }
        .unwrap();
        (guard, follow)
    }

    /// What it says it is not done with, and what it refuses.
    fn says(&self) -> (Vec<String>, Vec<String>) {
        let seen = self.station.feed.seen();
        let reasons = |all: Vec<telegraph::connection::Refusal>| {
            all.into_iter().map(|one| one.reason).collect()
        };
        (reasons(seen.working), reasons(seen.refused))
    }

    async fn until(&self, what: &str, holds: impl Fn(&[String], &[String]) -> bool) {
        let start = Instant::now();
        loop {
            let (working, refused) = self.says();
            if holds(&working, &refused) {
                return;
            }
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "never {what}: {working:?} {refused:?}"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

async fn soon<T>(what: impl Future<Output = T>) -> T {
    let within = tokio::time::timeout(Duration::from_secs(20), what);
    within.await.expect("it takes too long")
}

/// The next tenants to remove.
async fn wanted(deletions: &Deletions) -> Vec<String> {
    soon(async {
        loop {
            let wanted = deletions.wanted();
            if !wanted.is_empty() {
                return wanted;
            }
            deletions.asked().await;
        }
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn it_is_working_until_the_component_has_removed_it() {
    let mut component = Component::new().await;
    let deletions = Deletions::default();
    let (_guard, _follow) = component.start(Some(&deletions)).await;
    component.station.delete_tenant("shop");
    assert_eq!(wanted(&deletions).await, ["shop"]);
    assert!(deletions.is_deleted("shop"));
    assert!(!deletions.is_deleted("sho"));
    component
        .until("it works on it", |working, refused| {
            working == ["removing what the tenant had"] && refused.is_empty()
        })
        .await;
    component.station.settled().await;

    deletions.done("shop");
    component
        .until("it is done", |working, refused| {
            working.is_empty() && refused.is_empty()
        })
        .await;
    assert!(deletions.wanted().is_empty());
    assert!(deletions.is_deleted("shop"));
}

#[tokio::test(flavor = "multi_thread")]
async fn what_fails_is_told_and_tried_again() {
    let mut component = Component::new().await;
    let deletions = Deletions::default();
    let (_guard, _follow) = component.start(Some(&deletions)).await;
    component.station.delete_tenant("shop");
    wanted(&deletions).await;
    deletions.failed("shop", "the disk is broken");
    component
        .until("it says why", |_, refused| {
            refused == ["the disk is broken"]
        })
        .await;
    // Not at once, but after a while, as with anything that was refused.
    assert_eq!(wanted(&deletions).await, ["shop"]);
    deletions.done("shop");
    component
        .until("it is done", |working, refused| {
            working.is_empty() && refused.is_empty()
        })
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn it_is_asked_again_after_a_restart() {
    let mut component = Component::new().await;
    let deletions = Deletions::default();
    let (guard, follow) = component.start(Some(&deletions)).await;
    component.station.delete_tenant("shop");
    wanted(&deletions).await;
    deletions.done("shop");
    component
        .until("it is done", |working, _| working.is_empty())
        .await;
    follow.abort();
    drop(guard);
    // What it was told is kept, so that what came back from a backup goes again.
    let again = Deletions::default();
    let (_guard, _follow) = component.start(Some(&again)).await;
    assert_eq!(wanted(&again).await, ["shop"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn one_that_cannot_remove_says_so() {
    let mut component = Component::new().await;
    let (_guard, _follow) = component.start(None).await;
    component.station.delete_tenant("shop");
    component
        .until("it refuses", |_, refused| {
            refused == ["this component cannot remove what a tenant had"]
        })
        .await;
}
