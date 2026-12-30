use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use telegraph::records::{self, FILE_HEADER, RECORD_HEADER};

const MAGIC: [u8; 8] = *b"TEST\0\0\0\x01";

/// A file with these records, the first of which is marked as written after a sync.
fn file(dir: &Path, all: &[&[u8]]) -> (PathBuf, u32) {
    let path = dir.join("file");
    let (mut file, salt) = records::create(&path, &MAGIC).unwrap();
    let mut bytes = Vec::new();
    for (index, record) in all.iter().enumerate() {
        records::encode(record, index == 0, salt, &mut bytes);
    }
    file.write_all(&bytes).unwrap();
    (path, salt)
}

fn append(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new().append(true).open(path).unwrap();
    file.write_all(bytes).unwrap();
}

fn recover(path: &Path, may_be_unfinished: bool) -> (std::io::Result<u64>, Vec<Vec<u8>>) {
    let mut seen = Vec::new();
    let found = records::recover(path, &MAGIC, may_be_unfinished, &mut |_, record| {
        seen.push(record.to_vec());
    });
    (found.map(|found| found.records), seen)
}

#[test]
fn what_was_written_is_found_again() {
    let dir = tempfile::tempdir().unwrap();
    let (path, salt) = file(dir.path(), &[b"one", b"", b"three"]);
    let mut positions = Vec::new();
    let found = records::recover(&path, &MAGIC, false, &mut |at, _| positions.push(at)).unwrap();
    assert_eq!((found.records, found.salt), (3, salt));
    assert_eq!(found.bytes, fs::metadata(&path).unwrap().len());
    assert_eq!(positions[0], FILE_HEADER);
    assert_eq!(positions[1], FILE_HEADER + RECORD_HEADER + 3);
    let read = records::read(&File::open(&path).unwrap(), positions[2], salt).unwrap();
    assert_eq!(read, b"three");
}

#[test]
fn an_unfinished_write_is_cut_off() {
    let dir = tempfile::tempdir().unwrap();
    let (path, salt) = file(dir.path(), &[b"one"]);
    let whole = fs::metadata(&path).unwrap().len();
    let mut half = Vec::new();
    records::encode(b"two", false, salt, &mut half);
    append(&path, &half[..half.len() - 1]);
    // In a file that was finished, the same is damage.
    assert!(recover(&path, false).0.is_err());
    let (records, seen) = recover(&path, true);
    assert_eq!((records.unwrap(), seen), (1, vec![b"one".to_vec()]));
    assert_eq!(fs::metadata(&path).unwrap().len(), whole);
}

#[test]
fn damage_before_something_that_was_synced_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let (path, salt) = file(dir.path(), &[b"one"]);
    let mut more = Vec::new();
    records::encode(b"two", false, salt, &mut more);
    let damaged = more.len() - 1;
    more[damaged] ^= 1;
    records::encode(b"three", true, salt, &mut more);
    append(&path, &more);
    let (records, seen) = recover(&path, true);
    assert_eq!(records.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    // What is before the damage has been handed over.
    assert_eq!(seen, [b"one".to_vec()]);
}

#[test]
fn a_record_cannot_be_posed_by_what_is_in_one() {
    let dir = tempfile::tempdir().unwrap();
    let mut posing = Vec::new();
    records::encode(b"faked", true, 0, &mut posing);
    let (path, salt) = file(dir.path(), &[b"one"]);
    let mut half = Vec::new();
    records::encode(&posing, false, salt, &mut half);
    append(&path, &half[..half.len() - 1]);
    assert_eq!(recover(&path, true).0.unwrap(), 1);
}

#[test]
fn a_file_of_another_kind_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _) = file(dir.path(), &[b"one"]);
    let other = *b"OTHER\0\0\x01";
    assert!(records::recover(&path, &other, true, &mut |_, _| {}).is_err());
    assert!(records::read_salt(&mut File::open(&path).unwrap(), &other)
        .unwrap()
        .is_none());
}

#[test]
fn a_file_that_was_never_started_is_made_anew() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("file");
    fs::write(&path, b"TE").unwrap();
    assert_eq!(recover(&path, true).0.unwrap(), 0);
    assert_eq!(fs::metadata(&path).unwrap().len(), FILE_HEADER);
}
