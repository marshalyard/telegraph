//! The stand-ins that telegraph gives to the tests of components.

use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use telegraph::client::http;
use telegraph::connection::{Apply, Follower, Id, Item, Progress, Server};
use telegraph::guard::component;
use telegraph::identity::{Identity, Key};
use telegraph::testing::{Followed, TIMES};

/// Holds what it is told, and refuses a `false`.
#[derive(Clone, Default)]
struct Holds(Arc<Mutex<Vec<(String, Value)>>>);

impl Apply for Holds {
    async fn set(&mut self, item: &Item) -> Result<Progress, String> {
        if item.spec == json!(false) {
            return Err("not that".into());
        }
        let mut held = self.0.lock().unwrap();
        held.push((item.id.name.clone(), item.spec.clone()));
        Ok(Progress::Done)
    }

    async fn remove(&mut self, id: &Id) -> Result<Progress, String> {
        self.0.lock().unwrap().retain(|(name, _)| *name != id.name);
        Ok(Progress::Done)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_component_follows_the_stand_in_for_a_server() {
    let folder = tempfile::tempdir().unwrap();
    let storage = folder.path().join("pointsman");
    let mut signalbox =
        Followed::new("signalbox", "pointsman", &storage, folder.path(), TIMES).await;
    let server = Server {
        url: format!("http://{}", signalbox.address).parse().unwrap(),
        client: http(false).unwrap().0,
        identity: Identity {
            name: component("pointsman").unwrap(),
            key: Arc::new(Key::open(&storage.join("identity.key")).unwrap()),
        },
        name: component("signalbox").unwrap(),
        key: signalbox.identity.key.public().clone(),
        times: TIMES,
    };
    let holds = Holds::default();
    let copy = folder.path().join("copy.json");
    let follower = Follower::open(server, copy, holds.clone()).await.unwrap();
    let run = tokio::spawn(follower.run());

    signalbox.set("subscription", "a", json!(1));
    signalbox.set("subscription", "b", json!(false));
    signalbox.settled().await;
    assert_eq!(*holds.0.lock().unwrap(), [("a".to_string(), json!(1))]);
    let refused = signalbox.feed.seen().refused;
    assert_eq!(refused[0].id.name, "b");
    assert_eq!(refused[0].reason, "not that");

    signalbox.remove("subscription", "a");
    signalbox.settled().await;
    assert!(holds.0.lock().unwrap().is_empty());
    run.abort();
}
