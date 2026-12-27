//! The log of repairs (spec §5): each line's hash covers the hash before it, so an entry that
//! was changed, or removed from the middle, does not fit any more.

use aios_exec::sha256_hex;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// From this size on, refusals are no longer added: nobody fills the disk by asking.
pub const FULL: u64 = 16 << 20;

/// Stands for the hash before the first line.
const START: &str = "start";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Event {
    Refused,
    /// On the disk before anything is done.
    Approved,
    Done,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// `2026-12-27T10:00:00Z`.
    pub at: String,
    /// Who asked.
    pub uid: u32,
    pub event: Event,
    pub what: String,
    pub detail: String,
}

/// The log, open and locked: one repair at a time.
pub struct Log {
    file: File,
    last: String,
    /// The last line has no end: writing it was cut off.
    torn: bool,
    len: u64,
}

fn hash(before: &str, body: &str) -> String {
    sha256_hex(format!("{before} {body}").as_bytes())
}

/// The hash a line gives itself; a damaged one counts by what is left of it.
fn stated(line: &str) -> String {
    match line.split_once(' ') {
        Some((h, _)) if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) => h.to_string(),
        _ => sha256_hex(line.as_bytes()),
    }
}

impl Log {
    /// `None`: another repair is at work, or waits for an answer.
    pub fn open(path: &Path) -> io::Result<Option<Log>> {
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        // It is read whole, and a device or a pipe may have no end.
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("not a regular file"));
        }
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Error(e)) => return Err(e),
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let text = String::from_utf8_lossy(&bytes);
        if bytes.is_empty() {
            // The name of a new file has to reach the disk too.
            if let Some(dir) = path.parent() {
                File::open(dir)?.sync_all()?;
            }
        }
        Ok(Some(Log {
            last: text.lines().last().map_or_else(|| START.into(), stated),
            torn: !bytes.is_empty() && !bytes.ends_with(b"\n"),
            len: bytes.len() as u64,
            file,
        }))
    }

    pub fn is_full(&self) -> bool {
        self.len >= FULL
    }

    /// Add `entry`; it is on the disk when this returns.
    pub fn append(&mut self, entry: &Entry) -> io::Result<()> {
        let body = serde_json::to_string(entry)?;
        let hash = hash(&self.last, &body);
        let start = if self.torn { "\n" } else { "" };
        let line = format!("{start}{hash} {body}\n");
        // Until it is written whole, the next one starts a new line.
        self.torn = true;
        self.file.write_all(line.as_bytes())?;
        self.file.sync_all()?;
        self.torn = false;
        self.len += line.len() as u64;
        self.last = hash;
        Ok(())
    }
}

/// The entries of a log, and the lines that do not fit.
pub fn check(text: &str) -> (Vec<Entry>, Vec<String>) {
    let (mut entries, mut problems) = (Vec::new(), Vec::new());
    let mut before = START.to_string();
    for (at, line) in text.lines().enumerate() {
        let entry = line.split_once(' ').and_then(|(h, body)| {
            let entry: Entry = serde_json::from_str(body).ok()?;
            Some((h == hash(&before, body), entry))
        });
        let n = at + 1;
        match entry {
            Some((fits, entry)) => {
                if !fits {
                    let why = "was changed, or one before it is missing";
                    problems.push(format!("line {n} ({}) {why}", entry.at));
                }
                entries.push(entry);
            }
            None => problems.push(format!("line {n} is damaged")),
        }
        before = stated(line);
    }
    (entries, problems)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn entry(detail: &str) -> Entry {
        Entry {
            at: "2026-12-27T10:00:00Z".into(),
            uid: 1000,
            event: Event::Done,
            what: "Restart".into(),
            detail: detail.into(),
        }
    }

    fn written(details: &[&str]) -> (TempDir, std::path::PathBuf) {
        let d = TempDir::new().unwrap();
        let path = d.path().join("repairs.log");
        for detail in details {
            // Opened anew each time, as by one guard after another.
            let mut log = Log::open(&path).unwrap().unwrap();
            log.append(&entry(detail)).unwrap();
        }
        (d, path)
    }

    #[test]
    fn what_was_written_fits() {
        let (_d, path) = written(&["a", "line\nbreak", "c"]);
        let (entries, problems) = check(&fs::read_to_string(path).unwrap());
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[1], entry("line\nbreak"));
        assert_eq!(problems, Vec::<String>::new());
        assert_eq!(check(""), (vec![], vec![]));
    }

    #[test]
    fn a_change_or_a_gap_is_found_where_it_is() {
        let (_d, path) = written(&["a", "b", "c", "d"]);
        let text = fs::read_to_string(path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        for (at, line) in lines.iter().enumerate() {
            let changed = text.replace(line, &line.replace("1000", "1001"));
            let (_, problems) = check(&changed);
            assert_eq!(problems.len(), 1, "{problems:?}");
            assert!(problems[0].starts_with(&format!("line {} ", at + 1)));
        }
        let without = [lines[0], lines[1], lines[3]].join("\n");
        assert!(check(&without).1[0].starts_with("line 3 "));
        let swapped = [lines[1], lines[0], lines[2], lines[3]].join("\n");
        assert!(!check(&swapped).1.is_empty());
    }

    #[test]
    fn a_line_cut_off_by_a_crash_spoils_only_itself() {
        let (_d, path) = written(&["a", "b"]);
        let bytes = fs::read(&path).unwrap();
        fs::write(&path, &bytes[..bytes.len() - 20]).unwrap();
        let mut log = Log::open(&path).unwrap().unwrap();
        log.append(&entry("c")).unwrap();
        let (entries, problems) = check(&fs::read_to_string(path).unwrap());
        assert_eq!(problems, ["line 2 is damaged"]);
        assert_eq!(entries, [entry("a"), entry("c")]);
    }

    #[test]
    fn one_at_a_time_and_for_root_only() {
        use std::os::unix::fs::PermissionsExt;
        let (_d, path) = written(&["a"]);
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let first = Log::open(&path).unwrap().unwrap();
        assert!(Log::open(&path).unwrap().is_none());
        drop(first);
        assert!(Log::open(&path).unwrap().is_some());
    }
}
