//! The SQLite file of a component that keeps what was declared.

use serde_json::json;
use telegraph::identity::Name;
use telegraph::store::{changes, identity, open, record, renew, revision, CHANGES, IDENTITY};

const THINGS: &str = "CREATE TABLE things (name TEXT PRIMARY KEY) STRICT;";

#[test]
fn only_what_a_file_does_not_have_is_added() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("test.db");
    let old: &[&[&str]] = &[&[THINGS, CHANGES]];
    let db = open(&path, "stationmaster", old).unwrap();
    db.execute("INSERT INTO things VALUES ('kept')", [])
        .unwrap();
    drop(db);
    // The first version again would fail: its tables are there.
    let db = open(&path, "stationmaster", &[&[THINGS, CHANGES], &[IDENTITY]]).unwrap();
    let kept: String = db
        .query_row("SELECT name FROM things", [], |row| row.get(0))
        .unwrap();
    assert_eq!(kept, "kept");
    let first = identity(&db).unwrap();
    assert_eq!(first.len(), 32);
    renew(&db).unwrap();
    assert_ne!(identity(&db).unwrap(), first);
    drop(db);
    // An older program must not touch what a newer one wrote.
    let problem = open(&path, "stationmaster", old).unwrap_err();
    assert!(problem.contains("newer version"), "{problem}");
}

#[test]
fn a_version_that_fails_changes_nothing() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("test.db");
    assert!(open(&path, "test", &[&[THINGS, "no SQL"]]).is_err());
    open(&path, "test", &[&[THINGS]]).unwrap();
}

#[test]
fn a_file_has_one_user_at_a_time() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("test.db");
    let _held = open(&path, "signalbox", &[&[THINGS]]).unwrap();
    let problem = open(&path, "signalbox", &[&[THINGS]]).unwrap_err();
    assert!(
        problem.contains("another signalbox is using it"),
        "{problem}"
    );
}

#[test]
fn changes_are_numbered_and_listed_by_tenant() {
    let folder = tempfile::tempdir().unwrap();
    let db = open(&folder.path().join("test.db"), "test", &[&[CHANGES]]).unwrap();
    assert_eq!(revision(&db).unwrap(), 0);
    let name = |text: &str| text.parse::<Name>().unwrap();
    let resize = name("roundhouse:shop:function/resize");
    let other = name("roundhouse:depot:function/other");
    let spec = json!({"timeout": "1s"});
    assert_eq!(record(&db, "mira", &resize, None, Some(&spec)).unwrap(), 1);
    assert_eq!(record(&db, "mira", &other, None, Some(&spec)).unwrap(), 2);
    assert_eq!(record(&db, "ben", &resize, Some(&spec), None).unwrap(), 3);
    assert_eq!(revision(&db).unwrap(), 3);
    let shop = changes(&db, "shop", 0, 10).unwrap();
    let seen: Vec<_> = shop.iter().map(|c| (c.revision, c.who.as_str())).collect();
    assert_eq!(seen, [(1, "mira"), (3, "ben")]);
    assert_eq!(shop[1].before, Some(spec.clone()));
    assert_eq!(shop[1].after, None);
    assert_eq!(changes(&db, "shop", 1, 10).unwrap().len(), 1);
    assert_eq!(changes(&db, "shop", 0, 1).unwrap()[0].revision, 1);
}
