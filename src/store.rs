//! The SQLite file of a component that keeps what was declared: opening it, telling one database from
//! another, and the record of every change. Behind the feature `store`, as most components keep nothing
//! of this kind.
//!
//! A component puts its own tables beside [`IDENTITY`] and [`CHANGES`], and reads and writes them itself.

use std::path::Path;

use rusqlite::{params, Connection, ErrorCode, OptionalExtension, TransactionBehavior};
use serde::Serialize;
use serde_json::Value;

use crate::identity::Name;

/// The table that [`identity`] and [`renew`] need.
pub const IDENTITY: &str = "
    CREATE TABLE meta (
        -- Tells this database from any other, so that components notice another one.
        identity TEXT NOT NULL
    ) STRICT;
    INSERT INTO meta VALUES (lower(hex(randomblob(16))));
";

/// The table that [`record`] adds to.
pub const CHANGES: &str = "
    -- Only ever added to.
    CREATE TABLE changes (
        revision INTEGER PRIMARY KEY,
        at TEXT NOT NULL,
        who TEXT NOT NULL,
        name TEXT NOT NULL,
        tenant TEXT NOT NULL,
        before TEXT,
        after TEXT
    ) STRICT;
    CREATE INDEX changes_of_tenant ON changes (tenant, revision);
";

/// One line of the record.
#[derive(Debug, Serialize)]
pub struct Change {
    pub revision: u64,
    pub at: String,
    pub who: String,
    pub name: String,
    /// Absent if it was made.
    pub before: Option<Value>,
    /// Absent if it was deleted.
    pub after: Option<Value>,
}

/// Opens the file at `path`, and makes it if there is none. No other process can use it until this one
/// ends, as each keeps in memory what is in it.
///
/// `versions` has what each version added, oldest first, as batches of SQL. What a file does not have yet
/// is run, all of it or nothing. A version that has been released must not change.
pub fn open(path: &Path, component: &str, versions: &[&[&str]]) -> Result<Connection, String> {
    prepare(path, versions).map_err(|problem| match problem.sqlite_error_code() {
        Some(ErrorCode::DatabaseBusy) => {
            format!("{}: another {component} is using it", path.display())
        }
        _ => format!("{}: {problem}", path.display()),
    })
}

fn prepare(path: &Path, versions: &[&[&str]]) -> rusqlite::Result<Connection> {
    let mut db = Connection::open(path)?;
    db.busy_timeout(std::time::Duration::ZERO)?;
    db.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
    db.pragma_update(None, "journal_mode", "WAL")?;
    // A change that was answered survives a power cut.
    db.pragma_update(None, "synchronous", "FULL")?;
    // Writing takes the lock, which is then kept.
    let start = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: usize = start.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version > versions.len() {
        let problem = "it was written by a newer version".into();
        return Err(rusqlite::Error::ToSqlConversionFailure(problem));
    }
    for batch in versions[version..].iter().copied().flatten() {
        start.execute_batch(batch)?;
    }
    start.pragma_update(None, "user_version", versions.len())?;
    start.commit()?;
    Ok(db)
}

pub fn identity(db: &Connection) -> rusqlite::Result<String> {
    db.query_row("SELECT identity FROM meta", [], |row| row.get(0))
}

/// Makes this another database, as after restoring a backup: it will use the same numbers again for
/// other changes.
pub fn renew(db: &Connection) -> rusqlite::Result<()> {
    let renew = "UPDATE meta SET identity = lower(hex(randomblob(16)))";
    db.execute(renew, []).map(|_| ())
}

/// Adds a line to the record and gives its revision, which is higher than all before. Call it in the
/// transaction that makes the change, so that neither is without the other.
pub fn record(
    db: &Connection,
    who: &str,
    name: &Name,
    before: Option<&Value>,
    after: Option<&Value>,
) -> rusqlite::Result<u64> {
    db.execute(
        "INSERT INTO changes (at, who, name, tenant, before, after)
         VALUES (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), ?1, ?2, ?3, ?4, ?5)",
        params![who, name.as_str(), name.tenant(), before, after],
    )?;
    // One more than the highest, as no line is ever deleted.
    Ok(db.last_insert_rowid().unsigned_abs())
}

/// The changes in a tenant after a revision, oldest first, and `most` at once.
pub fn changes(
    db: &Connection,
    tenant: &str,
    after: u64,
    most: usize,
) -> rusqlite::Result<Vec<Change>> {
    let some = "SELECT revision, at, who, name, before, after FROM changes
                WHERE tenant = ?1 AND revision > ?2 ORDER BY revision LIMIT ?3";
    let mut some = db.prepare_cached(some)?;
    let rows = some.query_map(params![tenant, after, most], |row| {
        Ok(Change {
            revision: row.get(0)?,
            at: row.get(1)?,
            who: row.get(2)?,
            name: row.get(3)?,
            before: row.get(4)?,
            after: row.get(5)?,
        })
    })?;
    rows.collect()
}

/// The revision of the last change, or 0.
pub fn revision(db: &Connection) -> rusqlite::Result<u64> {
    let last = "SELECT revision FROM changes ORDER BY revision DESC LIMIT 1";
    let last = db.query_row(last, [], |row| row.get(0)).optional()?;
    Ok(last.unwrap_or(0))
}
