//! Files of records that survive a crash: the format, recovery and reading.
//!
//! A file starts with a 16-byte header: a magic number that says what it is and includes the
//! format version, a random salt and a CRC32C of both.
//!
//! Each record is a 12-byte header and a payload. The header is a word holding the payload
//! length and a flag, a salted CRC32C of that word and a CRC32C of the payload, all
//! little-endian.
//!
//! The flag marks the first record written after a sync, so it shows that everything before it
//! reached the disk. Damage with no such mark after it is in writes that were never confirmed,
//! and is cut off. The salt stops a payload, which comes from outside, from posing as a record.

use std::collections::hash_map::RandomState;
use std::fs::{self, File, OpenOptions};
use std::hash::BuildHasher;
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;

/// The length of a record's header.
pub const RECORD_HEADER: u64 = 12;
/// The length of a file's header.
pub const FILE_HEADER: u64 = 16;
/// The longest payload; the top bit of the length word is the flag.
pub const MAX_RECORD: u32 = AFTER_SYNC - 1;

const AFTER_SYNC: u32 = 1 << 31;

/// Appends `record` to `into` as it is stored. `after_sync` says that all before it has reached
/// the disk.
///
/// # Panics
///
/// If `record` is longer than [`MAX_RECORD`].
pub fn encode(record: &[u8], after_sync: bool, salt: u32, into: &mut Vec<u8>) {
    let length = u32::try_from(record.len()).ok();
    let length = length.filter(|&length| length <= MAX_RECORD);
    let length = length.expect("a record is shorter than 2 GiB");
    let word = length | if after_sync { AFTER_SYNC } else { 0 };
    let word = word.to_le_bytes();
    into.extend_from_slice(&word);
    into.extend_from_slice(&crc32c::crc32c_append(salt, &word).to_le_bytes());
    into.extend_from_slice(&crc32c::crc32c(record).to_le_bytes());
    into.extend_from_slice(record);
}

/// Creates a file that holds no records yet, makes it durable, and returns it with its salt.
pub fn create(path: &Path, magic: &[u8; 8]) -> io::Result<(File, u32)> {
    let mut file = OpenOptions::new()
        .append(true)
        .create_new(true)
        .open(path)?;
    // The standard library seeds this from the operating system's randomness.
    let salt = RandomState::new().hash_one(path) as u32;
    let mut header = magic.to_vec();
    header.extend_from_slice(&salt.to_le_bytes());
    header.extend_from_slice(&crc32c::crc32c(&header).to_le_bytes());
    file.write_all(&header)?;
    file.sync_all()?;
    sync_dir(path.parent().expect("the file is in a directory"))?;
    Ok((file, salt))
}

/// Makes a file's creation, renaming or removal durable.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    // A bare file name has an empty parent.
    let dir = if dir == Path::new("") {
        Path::new(".")
    } else {
        dir
    };
    File::open(dir)?.sync_all()
}

/// What a file holds.
pub struct Recovered {
    pub salt: u32,
    /// Length of the file.
    pub bytes: u64,
    pub records: u64,
}

/// Checks a file of records, handing each one's position and payload to `visit`. If the file may
/// have been in the middle of a write, an unfinished one is cut off; other damage is an error.
pub fn recover(
    path: &Path,
    magic: &[u8; 8],
    may_be_unfinished: bool,
    visit: &mut dyn FnMut(u64, &[u8]),
) -> io::Result<Recovered> {
    let size = fs::metadata(path)?.len();
    let mut file = BufReader::new(File::open(path)?);
    let Some(salt) = read_salt(&mut file, magic)? else {
        // Records are only written once the header is durable.
        if may_be_unfinished && size <= FILE_HEADER {
            fs::remove_file(path)?;
            let (_, salt) = create(path, magic)?;
            return Ok(Recovered {
                salt,
                bytes: FILE_HEADER,
                records: 0,
            });
        }
        return Err(corrupt(path, 0));
    };
    let scan = scan(&mut file, size, salt, visit)?;
    if scan.bytes < size {
        if !may_be_unfinished || written_after(path, scan.bytes, salt)? {
            return Err(corrupt(path, scan.bytes));
        }
        eprintln!(
            "warning: cutting {} bytes of an unfinished write from {}",
            size - scan.bytes,
            path.display()
        );
        let file = OpenOptions::new().write(true).open(path)?;
        file.set_len(scan.bytes)?;
        file.sync_all()?;
    }
    Ok(Recovered {
        salt,
        bytes: scan.bytes,
        records: scan.records,
    })
}

/// The payload of the record at `position`.
pub fn read(file: &File, position: u64, salt: u32) -> io::Result<Vec<u8>> {
    let mut header = [0; RECORD_HEADER as usize];
    file.read_exact_at(&mut header, position)?;
    let header = Header::read(&mut &header[..])?;
    if header.is_intact(salt) {
        let mut payload = vec![0; header.length() as usize];
        file.read_exact_at(&mut payload, position + RECORD_HEADER)?;
        if crc32c::crc32c(&payload) == header.payload_crc {
            return Ok(payload);
        }
    }
    Err(damaged(format!("the record at byte {position} is corrupt")))
}

/// The salt, if the file starts with an intact header of this kind.
pub fn read_salt(from: &mut impl Read, magic: &[u8; 8]) -> io::Result<Option<u32>> {
    let mut header = [0; FILE_HEADER as usize];
    match from.read_exact(&mut header) {
        Err(problem) if problem.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        other => other?,
    }
    let word = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().expect("four bytes"));
    let intact = header[..8] == magic[..] && crc32c::crc32c(&header[..12]) == word(12);
    Ok(intact.then(|| word(8)))
}

fn damaged(problem: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, problem)
}

fn corrupt(path: &Path, at: u64) -> io::Error {
    damaged(format!("{} is corrupt at byte {at}", path.display()))
}

struct Scan {
    records: u64,
    /// Length of the file up to the first record that is not intact.
    bytes: u64,
}

fn scan(
    file: &mut impl Read,
    size: u64,
    salt: u32,
    visit: &mut dyn FnMut(u64, &[u8]),
) -> io::Result<Scan> {
    let (mut records, mut bytes) = (0, FILE_HEADER);
    let mut payload = Vec::new();
    while size - bytes >= RECORD_HEADER {
        let header = Header::read(file)?;
        let length = u64::from(header.length());
        if !header.is_intact(salt) || length > size - bytes - RECORD_HEADER {
            break;
        }
        payload.resize(header.length() as usize, 0);
        file.read_exact(&mut payload)?;
        if crc32c::crc32c(&payload) != header.payload_crc {
            break;
        }
        visit(bytes, &payload);
        records += 1;
        bytes += RECORD_HEADER + length;
    }
    Ok(Scan { records, bytes })
}

/// Whether an intact record marked as written after a sync starts anywhere from `from` on. The
/// damage there may hide where records begin, so every position is tried.
fn written_after(path: &Path, from: u64, salt: u32) -> io::Result<bool> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(from))?;
    let mut rest = Vec::new();
    file.read_to_end(&mut rest)?;
    Ok((0..rest.len()).any(|at| {
        let mut from = &rest[at..];
        Header::read(&mut from).is_ok_and(|header| {
            header.after_sync()
                && header.is_intact(salt)
                && from
                    .get(..header.length() as usize)
                    .is_some_and(|payload| crc32c::crc32c(payload) == header.payload_crc)
        })
    }))
}

/// A record's header, for reading a file from start to end.
pub struct Header {
    /// The length and the flag.
    word: u32,
    word_crc: u32,
    payload_crc: u32,
}

impl Header {
    pub fn read(from: &mut impl Read) -> io::Result<Self> {
        let mut next = || -> io::Result<u32> {
            let mut bytes = [0; 4];
            from.read_exact(&mut bytes)?;
            Ok(u32::from_le_bytes(bytes))
        };
        Ok(Self {
            word: next()?,
            word_crc: next()?,
            payload_crc: next()?,
        })
    }

    /// The length of the payload. To be trusted only if the header is intact.
    pub fn length(&self) -> u32 {
        self.word & MAX_RECORD
    }

    /// Whether all before this record had reached the disk when it was written.
    pub fn after_sync(&self) -> bool {
        self.word & AFTER_SYNC != 0
    }

    pub fn is_intact(&self, salt: u32) -> bool {
        crc32c::crc32c_append(salt, &self.word.to_le_bytes()) == self.word_crc
    }

    /// Whether `payload` is the one that was written.
    pub fn matches(&self, payload: &[u8]) -> bool {
        crc32c::crc32c(payload) == self.payload_crc
    }
}
