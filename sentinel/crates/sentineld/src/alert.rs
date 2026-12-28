//! The alert record, its canonical form and the SHA-256 chain (spec §9).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The `prev_hash` of the first record of a fresh store (spec §9).
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Leave a field out of the record: `false` and 0 are what a record without it says.
fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// One process as it appears in an alert.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcRef {
    pub pid: u32,
    pub exe: String,
    /// `exe` is a file of the generation's verified `/usr` (spec 2026-12-23 §3.4): by the
    /// file it is, not by its name. `false` is "no, or not known".
    #[serde(default, skip_serializing_if = "is_false")]
    pub system: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub argv: String,
    pub uid: u32,
    /// It has root's rights and another real uid, as `su` has, or what an
    /// exploit of such a program leaves.
    #[serde(default, skip_serializing_if = "is_false")]
    pub raised: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub unit: String,
    /// When it started, in `CLOCK_BOOTTIME` ns as `/proc/<pid>/stat` gives it (spec
    /// 2026-12-23 §3.6): with the pid and the alert's `boot`, this names one process, where a
    /// pid alone names whatever holds it now. 0 when not known.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub started_ns: u64,
    /// See [`Alert::extra`].
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// An alert record (spec §9). The declaration order here does not matter: the
/// hash is taken over the canonical form, which sorts keys.
///
/// A field added later is optional and left out when empty, so the records stored before it
/// keep their hashes.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub id: String,
    pub ts: String,
    /// The boot it was raised in (`/proc/sys/kernel/random/boot_id`, spec 2026-12-23 §3.6).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub boot: String,
    pub rule: String,
    /// The rule's description when the alert was raised (spec 2026-12-23 §3.7).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub desc: String,
    pub severity: String,
    pub action: String,
    pub mode: String,
    pub outcome: String,
    /// Free text for alerts that are not a rule hit: the lockdown gap, an
    /// action failure, a sensor overflow, a configuration change.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
    /// The id of the first alert that said what this one says again
    /// (`crate::repeats`). Empty on a first.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub repeat_of: String,
    /// Which of them this is, 2 for the second. 0 on a first.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub repeat: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ancestors: Vec<ProcRef>,
    pub event: serde_json::Value,
    /// What the process, its ancestors and the programs it started did in the minutes
    /// before, oldest first (`crate::context`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context: Vec<serde_json::Value>,
    /// How many of those events the context's limit left out (spec 2026-12-23 §3.3).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub context_left_out: u64,
    /// Some may be missing for another reason: a flood pushed them out before
    /// the alert, or whose they were could not be told (§3.3).
    #[serde(default, skip_serializing_if = "is_false")]
    pub context_incomplete: bool,
    /// Cut to a short form (`crate::room::shorten`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub shortened: bool,
    pub prev_hash: String,
    pub hash: String,
    /// The fields this version does not know. A later one wrote them, and generations roll
    /// back: dropped on parsing, they would be missing from [`Alert::compute_hash`], and an
    /// untouched record would be reported as tampered with (spec 2026-12-23 §3.8).
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// Serialise `v` with sorted object keys and no whitespace.
///
/// `serde_json`'s map preserves insertion order unless the `preserve_order`
/// feature is on (it is not), so re-walking the value and sorting at each
/// object is what guarantees the ordering the spec asks for, independent of
/// how the value was built.
pub fn canonical(v: &serde_json::Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

// Recursion here is unbounded by construction. That's fine: `event` and
// `context` are built by the daemon from fixed-shape eBPF payloads, not
// parsed from untrusted input, and `serde_json`'s own deserialiser enforces
// a recursion limit (default 128) when a stored record is parsed back into
// a `Value` in Task 4's `verify` walk. Do not add a depth guard here.
fn write_canonical(v: &serde_json::Value, out: &mut String) {
    match v {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                // A bare `String` key can only fail to serialise if its
                // `Serialize` impl errors, which (as in `compute_hash`
                // below) means a non-finite f64 or a non-string map key —
                // neither applies to a `&String`, so this cannot panic.
                out.push_str(&serde_json::to_string(*k).expect("String key serialises"));
                out.push(':');
                write_canonical(&map[*k], out);
            }
            out.push('}');
        }
        serde_json::Value::Array(items) => {
            out.push('[');
            for (i, it) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(it, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

impl Alert {
    /// SHA-256, hex, over the canonical record with `hash` removed (spec §9).
    pub fn compute_hash(&self) -> String {
        // `serde_json::to_value` only fails when a `Serialize` impl errors,
        // which in practice means a non-finite f64 or a non-string map key.
        // `Alert` has no raw float fields, and `serde_json::Value` cannot
        // hold a non-finite number by construction (`Number::from_f64`
        // returns `None` for NaN/Infinity), so this cannot panic today. If
        // you add an `f64` field (e.g. a confidence score) to `Alert` or
        // `ProcRef`, you are reintroducing this panic path — route it
        // through a finite check or `Number::from_f64` first.
        let mut v = serde_json::to_value(self).expect("Alert serialises");
        if let Some(map) = v.as_object_mut() {
            map.remove("hash");
        }
        let mut h = Sha256::new();
        h.update(canonical(&v).as_bytes());
        // Two lowercase hex digits a byte, as `{:x}` gave sha2 0.10's digest: the chains
        // already on disk must keep verifying.
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Chain this record onto `prev` and fill `hash`.
    pub fn seal(&mut self, prev: &str) {
        self.prev_hash = prev.to_string();
        self.hash = self.compute_hash();
    }
}

use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;

use sentinel_sys::dirfd::Dir;

/// The live file's name in the store directory.
const LIVE: &str = "alerts.jsonl";

/// Marks a file the store creates, so the file guard protects it the way it
/// protects the files that existed at start (S5 §1.4): an old hardlink, or
/// `open_by_handle_at`, reaches a mark on the inode itself.
pub trait FileMarker: Send + std::fmt::Debug {
    fn mark(&mut self, f: &std::fs::File) -> Result<(), String>;
    /// `f` is no longer the store's: take its mark off and let go of every
    /// fd held to it, so its blocks are freed with its last name (code
    /// scanning alert #106).
    fn release(&mut self, f: &std::fs::File) -> Result<(), String>;
}

/// Rotation threshold (spec §9).
pub const ROTATE_AT: u64 = 64 * 1024 * 1024;

/// Rotated files kept (spec §9, code scanning alert #68): with the live
/// file, the store holds at most `(KEEP_ROTATED + 1) * ROTATE_AT` bytes, so
/// alerts any user can provoke cannot fill the filesystem it shares.
pub const KEEP_ROTATED: usize = 4;

/// A store error. The daemon downgrades these to "alerts still reach the
/// journal and the TTY" rather than exiting (spec §12).
#[derive(Debug)]
pub struct StoreError(pub String);

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StoreError {}

fn err<T>(msg: impl Into<String>) -> Result<T, StoreError> {
    Err(StoreError(msg.into()))
}

/// Make the store's directory when it is missing, mode 0700 (its parents as
/// `create_dir_all` makes them). The unit sets no `LogsDirectory=`: that
/// gave it `Requires=` on the mount of `/var/log`, whose stop at every
/// shutdown reached the daemon's unit (S5 §4.5).
fn make_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        r => r,
    }
}

/// Write one record to `f` and make it durable. Tests can make it fail.
fn write_and_sync(f: &mut std::fs::File, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(test)]
    if let Some(fault) = tests::WRITE_FAULT.take() {
        return fault(f, bytes);
    }
    f.write_all(bytes)?;
    f.sync_data()
}

/// The hash-chained alert log (spec §9).
#[derive(Debug)]
pub struct Store {
    /// The store directory, held open: every file operation is a plain name
    /// relative to this fd, never followed through a symlink, so a mount
    /// over the path (or an ancestor) cannot redirect the store (S5 §1.4).
    dir: Dir,
    last: String,
    /// The bytes the last record took.
    pub appended: u64,
    /// Bytes after which the live file rotates. Public so tests can shrink it.
    pub rotate_at: u64,
    /// Set by `open` when it dropped an incomplete final record left by a
    /// crash mid-append — a torn write that was never sealed onto the chain
    /// (spec §12: a store problem degrades the store, it does not stop
    /// alerting). `None` means the live file's tail was intact.
    pub recovered_tail: Option<String>,
    /// Set by `open` when the live file has more than one link (one made
    /// before the daemon started: the file guard refuses new ones, and
    /// writes through any other link). The store keeps writing to it; this
    /// names the count for stderr and a start-up alert.
    pub links_warning: Option<String>,
    /// Marks the live file the first time this instance writes it.
    marker: Option<Box<dyn FileMarker>>,
    live_marked: bool,
    /// The good length of the live file after a write that failed part-way
    /// and could not be cut back: nothing is written behind the piece.
    torn_at: Option<u64>,
    /// Set by `open` when a file of the log could not be read to its end and
    /// was put aside: a damaged log must not keep Sentinel from starting, and
    /// everybody from logging in.
    pub damaged: Option<String>,
}

impl Store {
    /// Does the store's path still lead to it ([`Dir::in_place`])?
    pub fn in_place(&self) -> bool {
        self.dir.in_place()
    }

    /// Where it was opened.
    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Open (creating the directory if needed, owner-only) and recover the
    /// chain head.
    pub fn open(dir: &Path) -> Result<Store, StoreError> {
        if let Err(e) = make_private_dir(dir) {
            return err(format!("cannot create {}: {e}", dir.display()));
        }
        let dir = match Dir::open(dir) {
            Ok(d) => d,
            Err(e) => return err(format!("cannot open {}: {e}", dir.display())),
        };
        let mut s = Store {
            dir,
            last: GENESIS.to_string(),
            appended: 0,
            rotate_at: ROTATE_AT,
            recovered_tail: None,
            links_warning: None,
            marker: None,
            live_marked: false,
            torn_at: None,
            damaged: None,
        };
        s.last = s.recover_last_hash()?;
        s.create_live()?;
        s.links_warning = s.live_links_warning()?;
        if let Some(w) = &s.links_warning {
            eprintln!("sentineld: warning: alert store: {w}");
        }
        Ok(s)
    }

    /// A warning when the live file has more than one link. It is not
    /// refused: a link made before the daemon started would otherwise deny
    /// the store, and the file guard refuses writes through the other link.
    fn live_links_warning(&self) -> Result<Option<String>, StoreError> {
        let shown = self.dir.display_of(LIVE);
        let links = match self
            .dir
            .open_file(LIVE, libc::O_RDONLY, 0)
            .and_then(|f| f.metadata())
        {
            Ok(m) => std::os::unix::fs::MetadataExt::nlink(&m),
            Err(e) => return err(format!("cannot stat {shown}: {e}")),
        };
        Ok((links > 1).then(|| {
            format!(
                "{shown} has {links} links: another name reaches the live file \
                 (its writes are refused by the file guard, its reads are not)"
            )
        }))
    }

    /// Mark every live file from now on (the daemon sets this once the
    /// kernel side is loaded; tests and tools leave it unset).
    pub fn set_marker(&mut self, m: Box<dyn FileMarker>) {
        self.marker = Some(m);
        self.live_marked = false;
    }

    /// Create the live file if it is missing, and make its name durable: a
    /// file's own fsync does not persist the directory entry. Called by
    /// `open`, and by `append` only when the live file is gone (after a
    /// rotation, or an admin's cleanup).
    fn create_live(&self) -> Result<(), StoreError> {
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL;
        match self.dir.open_file(LIVE, flags, 0o666) {
            Ok(_) => self.sync_dir(),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => err(format!("cannot create {}: {e}", self.dir.display_of(LIVE))),
        }
    }

    /// `fsync` the store directory after an entry in it was created or
    /// renamed.
    fn sync_dir(&self) -> Result<(), StoreError> {
        self.dir
            .sync()
            .or_else(|e| err(format!("cannot sync {}: {e}", self.dir.path().display())))
    }

    /// The hash the next record will chain from.
    pub fn last_hash(&self) -> String {
        self.last.clone()
    }

    /// Recover the chain head without reading the whole log: only the live
    /// file, or — when it is missing or has nothing usable — the newest
    /// rotated file. This bounds the cost of `open` to one file (at most
    /// `rotate_at` bytes) rather than the store's total history, which can
    /// span an unbounded number of rotated files (spec §13's RSS budget;
    /// the daemon's unit also orders `Before=sysinit.target`, so `open`'s
    /// latency matters). `read_all` and `verify` remain the operations that
    /// walk the full chain; this one deliberately does not.
    fn recover_last_hash(&mut self) -> Result<String, StoreError> {
        if self.dir.exists(LIVE) {
            if let Some(h) = self.recover_from_file(LIVE, true)? {
                return Ok(h);
            }
        }
        if let Some((_, name)) = self.rotated()?.into_iter().next_back() {
            if let Some(h) = self.recover_from_file(&name, false)? {
                return Ok(h);
            }
        }
        Ok(GENESIS.to_string())
    }

    /// Read `name` looking only for its last record's hash. A parse failure
    /// on any line other than the final one, or any parse failure at all
    /// when `tolerate_torn_tail` is false (a rotated file: it was only
    /// renamed into place after a complete, synced write, so it should
    /// never have a torn tail), is tampering or corruption — a hard error.
    ///
    /// A parse failure on the FINAL line when `tolerate_torn_tail` is true
    /// (the live file) is instead treated as a crash mid-append: that
    /// record was never completed, so nothing was ever chained from it —
    /// dropping it leaves the chain intact. The file is truncated back to
    /// the end of the last complete line and `recovered_tail` is set so a
    /// later task can surface this in `Status` and as an alert.
    fn recover_from_file(
        &mut self,
        name: &str,
        tolerate_torn_tail: bool,
    ) -> Result<Option<String>, StoreError> {
        let shown = self.dir.display_of(name);
        let mut bytes = Vec::new();
        if let Err(e) = self
            .dir
            .open_file(name, libc::O_RDONLY, 0)
            .and_then(|mut f| f.read_to_end(&mut bytes))
        {
            return err(format!("cannot read {shown}: {e}"));
        }
        // Byte ranges of each non-empty line, found by scanning for `\n`
        // directly rather than `read_to_string` + `BufRead::lines`, so a
        // crash that tears a multi-byte UTF-8 character mid-write is still
        // just a bad final line rather than a whole-file read failure.
        let mut lines: Vec<(usize, &[u8])> = Vec::new();
        let mut start = 0usize;
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'\n' {
                let line = &bytes[start..i];
                if !line.iter().all(u8::is_ascii_whitespace) {
                    lines.push((start, line));
                }
                start = i + 1;
            }
        }
        if start < bytes.len() {
            let line = &bytes[start..];
            if !line.iter().all(u8::is_ascii_whitespace) {
                lines.push((start, line));
            }
        }

        let last_index = lines.len().saturating_sub(1);
        let mut last_hash: Option<String> = None;
        for (i, &(line_start, line)) in lines.iter().enumerate() {
            match serde_json::from_slice::<Alert>(line) {
                Ok(a) => last_hash = Some(a.hash),
                Err(e) => {
                    if tolerate_torn_tail && i == last_index {
                        let f = match self.dir.open_file(name, libc::O_WRONLY, 0) {
                            Ok(f) => f,
                            Err(e) => {
                                return err(format!(
                                    "cannot open {shown} to drop a torn final record: {e}"
                                ));
                            }
                        };
                        if let Err(e) = f.set_len(line_start as u64).and_then(|()| f.sync_all()) {
                            return err(format!("cannot truncate {shown}: {e}"));
                        }
                        self.recovered_tail = Some(format!(
                            "{shown}: dropped an incomplete final record (line {}): {e}",
                            i + 1
                        ));
                        return Ok(last_hash);
                    }
                    let to = self.put_aside(name)?;
                    self.damaged = Some(format!(
                        "{shown} is damaged (line {}: {e}): it is kept as {to}, and a new file \
                         goes on from the record before",
                        i + 1
                    ));
                    return Ok(last_hash);
                }
            }
        }
        Ok(last_hash)
    }

    /// Give the file `name` a name that no read of the log takes for a part of
    /// it, and say which.
    fn put_aside(&self, name: &str) -> Result<String, StoreError> {
        let to = (1..)
            .map(|n| format!("damaged.{n}.jsonl"))
            .find(|to| !self.dir.exists(to))
            .expect("some number is free");
        match self.dir.rename(name, &to).and_then(|()| self.dir.sync()) {
            Ok(()) => Ok(self.dir.display_of(&to)),
            Err(e) => err(format!(
                "cannot put {} aside: {e}",
                self.dir.display_of(name)
            )),
        }
    }

    /// Parsed `alerts.<n>.jsonl` names in the store directory, sorted by
    /// `n` ascending. Listing errors are surfaced rather than silently
    /// skipped (skipping would make `verify` miss a whole file and
    /// misreport a real I/O problem as a broken chain).
    fn rotated(&self) -> Result<Vec<(u32, String)>, StoreError> {
        let names = match self.dir.names() {
            Ok(n) => n,
            Err(e) => return err(format!("cannot read {}: {e}", self.dir.path().display())),
        };
        let mut rotated: Vec<(u32, String)> = names
            .into_iter()
            .filter_map(|name| {
                let n = name
                    .strip_prefix("alerts.")
                    .and_then(|r| r.strip_suffix(".jsonl"))
                    .and_then(|n| n.parse::<u32>().ok())?;
                Some((n, name))
            })
            .collect();
        rotated.sort_by_key(|(n, _)| *n);
        Ok(rotated)
    }

    /// The rotated files, oldest first, then the live file; and whether the
    /// oldest records were pruned (the oldest rotated file is not the first).
    fn files(&self) -> Result<(Vec<String>, bool), StoreError> {
        let rotated = self.rotated()?;
        let pruned = rotated.first().is_some_and(|(n, _)| *n > 1);
        let mut out: Vec<String> = rotated.into_iter().map(|(_, n)| n).collect();
        if self.dir.exists(LIVE) {
            out.push(LIVE.to_string());
        }
        Ok((out, pruned))
    }

    /// The store's files as they are now -- open, with their lengths -- to
    /// read after the daemon lock is released (S5 §2.6, review): reading
    /// and verifying a big store takes seconds, and the drain, with the
    /// heartbeat it gates, must not wait for it. Cheap: a directory listing
    /// and an open per file.
    pub fn snapshot(&self) -> Result<Snapshot, StoreError> {
        let mut files = Vec::new();
        let (names, pruned) = self.files()?;
        for name in names {
            let shown = self.dir.display_of(&name);
            let f = match self.dir.open_file(&name, libc::O_RDONLY, 0) {
                Ok(f) => f,
                Err(e) => return err(format!("cannot read {shown}: {e}")),
            };
            let len = match f.metadata() {
                Ok(m) => m.len(),
                Err(e) => return err(format!("cannot stat {shown}: {e}")),
            };
            files.push((shown, f, len));
        }
        Ok(Snapshot { files, pruned })
    }

    /// Every record, oldest first, across rotated files.
    pub fn read_all(&self) -> Result<Vec<Alert>, StoreError> {
        self.snapshot()?.read_all()
    }

    /// The chain head: the hash of the most recent record, or [`GENESIS`] for
    /// an empty store. This is what the next `append` will seal onto, so a
    /// caller mirroring records in memory can read it before appending
    /// instead of re-reading the whole log to find the predecessor.
    pub fn head(&self) -> &str {
        &self.last
    }

    /// Seal `a` onto the chain, write it, rotate if the live file is now over
    /// the threshold. Returns the record's hash. An `Err` means the record
    /// is not stored: a failed write is cut back to the last complete record.
    /// A failed rotation is not an `Err` (the record is stored and chained);
    /// it goes to stderr, and the next append retries it.
    pub fn append(&mut self, mut a: Alert) -> Result<String, StoreError> {
        a.seal(&self.last);
        let line = match serde_json::to_string(&a) {
            Ok(l) => l,
            Err(e) => return err(format!("cannot serialise alert {}: {e}", a.id)),
        };
        let shown = self.dir.display_of(LIVE);
        // Append only; the live file is created at `open`, or here after a
        // rotation (or a deletion) took it away.
        let append = libc::O_WRONLY | libc::O_APPEND;
        let mut opened = self.dir.open_file(LIVE, append, 0);
        if matches!(&opened, Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
            self.create_live()?;
            opened = self.dir.open_file(LIVE, append, 0);
        }
        let mut f = match opened {
            Ok(f) => f,
            Err(e) => return err(format!("cannot open {shown}: {e}")),
        };
        if !self.live_marked {
            if let Some(m) = self.marker.as_mut() {
                match m.mark(&f) {
                    Ok(()) => self.live_marked = true,
                    Err(e) => eprintln!("sentineld: cannot mark {shown} for the file guard: {e}"),
                }
            }
        }
        // The known-good length. A write that fails part-way (or whose sync
        // fails) is cut back to it: a torn line left under the next record
        // would read as tampering to `open` and `verify`.
        if let Some(good) = self.torn_at {
            if let Err(e) = f.set_len(good).and_then(|()| f.sync_all()) {
                return err(format!("cannot cut {shown} back to {good} bytes: {e}"));
            }
            self.torn_at = None;
        }
        let good = match f.metadata() {
            Ok(m) => m.len(),
            Err(e) => return err(format!("cannot stat {shown}: {e}")),
        };
        let bytes = format!("{line}\n").into_bytes();
        if let Err(e) = write_and_sync(&mut f, &bytes) {
            return match f.set_len(good).and_then(|()| f.sync_all()) {
                Ok(()) => err(format!("cannot write {shown}: {e}")),
                Err(cut) => {
                    self.torn_at = Some(good);
                    err(format!(
                        "cannot write {shown}: {e}; cannot cut it back to {good} bytes: {cut}"
                    ))
                }
            };
        }
        self.last = a.hash.clone();
        self.appended = bytes.len() as u64;
        if good + bytes.len() as u64 >= self.rotate_at {
            if let Err(e) = self.rotate() {
                eprintln!("sentineld: alert store: {e} (retried at the next alert)");
            }
        }
        Ok(a.hash)
    }

    /// Rename the live file to the next free `alerts.<n>.jsonl`, `n` one
    /// past the HIGHEST EXISTING rotated file — not the first free slot.
    /// A rotated file can be missing (an admin's cleanup, a partial
    /// restore) without that being tamper evidence; reusing the gap would
    /// make a later `verify` misreport that ordinary deletion as a broken
    /// hash chain instead of just a shorter one. The next record keeps
    /// chaining from `self.last`, so the chain spans the rename.
    fn rotate(&mut self) -> Result<(), StoreError> {
        let next = self
            .rotated()?
            .into_iter()
            .map(|(n, _)| n)
            .max()
            .unwrap_or(0)
            + 1;
        let to = format!("alerts.{next}.jsonl");
        if let Err(e) = self.dir.rename(LIVE, &to) {
            return err(format!(
                "cannot rotate {} to {}: {e}",
                self.dir.display_of(LIVE),
                self.dir.display_of(&to)
            ));
        }
        // The next append makes a new live file.
        self.live_marked = false;
        self.prune()?;
        self.sync_dir()
    }

    /// Remove the oldest rotated files past [`KEEP_ROTATED`] (code scanning
    /// alert #68). The journal holds its own copy of each record (spec §9).
    /// Each one's mark goes with it, and the marker's fd to it (code scanning
    /// alert #106): held open, a removed file kept its blocks until the
    /// daemon exited, and alerts any user can provoke filled the filesystem
    /// all the same. The mark goes after the name, so a file that could not
    /// be removed stays guarded.
    fn prune(&mut self) -> Result<(), StoreError> {
        let rotated = self.rotated()?;
        let excess = rotated.len().saturating_sub(KEEP_ROTATED);
        for (_, name) in &rotated[..excess] {
            let file = self.dir.open_file(name, libc::O_RDONLY, 0);
            if let Err(e) = self.dir.remove(name) {
                return err(format!("cannot prune {}: {e}", self.dir.display_of(name)));
            }
            match (file, self.marker.as_mut()) {
                (Ok(f), Some(m)) => {
                    if let Err(e) = m.release(&f) {
                        eprintln!(
                            "sentineld: cannot release the file guard's hold on pruned {}: {e}",
                            self.dir.display_of(name)
                        );
                    }
                }
                (Err(e), Some(_)) => eprintln!(
                    "sentineld: cannot release the file guard's hold on pruned {}: {e}",
                    self.dir.display_of(name)
                ),
                (_, None) => {}
            }
        }
        Ok(())
    }

    /// Walk the whole chain. Returns the number of records, or an error
    /// naming the index of the first bad one.
    ///
    /// Blind spot: deleting a whole suffix of trailing records (complete
    /// records, including the very last one — not a partial line) leaves
    /// no surviving record to show a broken link, so `verify` reports the
    /// shorter chain as intact. Deleting, inserting, or reordering a
    /// record anywhere else breaks a hash or a `prev_hash` link and is
    /// caught. A hash chain alone cannot close this gap; the mitigation
    /// here is operational, not cryptographic: the journal and TTY mirror
    /// (spec §12) hold an independent copy of each alert as it is raised,
    /// and the store directory is meant to be writable only by `sentineld`
    /// itself, which keeps other writers from truncating it in the first
    /// place.
    pub fn verify(&self) -> Result<usize, StoreError> {
        verify_snapshot(self.snapshot()?)
    }
}

/// The store's files at one moment (see [`Store::snapshot`]): what an
/// append or a rotation does after it is not seen, and nothing needs the
/// daemon lock.
#[derive(Debug)]
pub struct Snapshot {
    files: Vec<(String, std::fs::File, u64)>,
    /// The oldest records were pruned (see [`KEEP_ROTATED`]): the first
    /// record kept chains from one that is gone.
    pub pruned: bool,
}

impl Snapshot {
    /// Every record, oldest first (see [`Snapshot::walk`]).
    pub fn read_all(self) -> Result<Vec<Alert>, StoreError> {
        let mut out = Vec::new();
        self.walk(|a, _| {
            out.push(a);
            std::ops::ControlFlow::Continue(())
        })?;
        Ok(out)
    }

    /// Hand `f` every record and how many bytes it takes, oldest first, one at
    /// a time, until it breaks (code scanning alert #71: a read never needs
    /// the whole store in memory). The last file's final line may be half written -- an append
    /// in flight -- and is left out when it has no newline and does not
    /// parse; anywhere else a bad line is an error.
    pub fn walk(
        self,
        mut f: impl FnMut(Alert, usize) -> std::ops::ControlFlow<()>,
    ) -> Result<(), StoreError> {
        #[cfg(test)]
        if let Some(hook) = READ_HOOK.take() {
            hook();
        }
        let last = self.files.len().saturating_sub(1);
        for (n, (shown, file, len)) in self.files.into_iter().enumerate() {
            let mut r = BufReader::new(file.take(len));
            let mut line = Vec::new();
            for i in 1.. {
                line.clear();
                match r.read_until(b'\n', &mut line) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) => return err(format!("{shown}: line {i}: {e}")),
                }
                if line.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                match serde_json::from_slice::<Alert>(&line) {
                    Ok(a) => {
                        if f(a, line.len()).is_break() {
                            return Ok(());
                        }
                    }
                    Err(_) if n == last && !line.ends_with(b"\n") => break,
                    Err(e) => return err(format!("{shown}: line {i}: {e}")),
                }
            }
        }
        Ok(())
    }
}

/// The chain walk of [`verify_chain`], one record at a time, so a walk over
/// the store ([`Snapshot::walk`]) can check it without holding the records.
pub struct ChainCheck {
    /// The hash the next record must chain from; `None` before the first
    /// record of a pruned store, which chains from a record that is gone.
    prev: Option<String>,
    records: usize,
}

impl ChainCheck {
    /// `pruned`: see [`verify_chain`].
    pub fn new(pruned: bool) -> ChainCheck {
        ChainCheck {
            prev: (!pruned).then(|| GENESIS.to_string()),
            records: 0,
        }
    }

    /// Check the next record. The error names its index.
    pub fn push(&mut self, a: &Alert) -> Result<(), StoreError> {
        let i = self.records;
        let prev = self.prev.as_deref().unwrap_or(&a.prev_hash);
        if a.prev_hash != prev {
            return err(format!(
                "record {i} ({}) chains from {}, expected {prev}",
                a.id, a.prev_hash
            ));
        }
        if a.hash != a.compute_hash() {
            return err(format!("record {i} ({}) hash mismatch", a.id));
        }
        self.prev = Some(a.hash.clone());
        self.records += 1;
        Ok(())
    }

    /// How many records were checked.
    pub fn records(&self) -> usize {
        self.records
    }
}

/// Walk `snap` with a [`ChainCheck`]: the number of records, or the first
/// error, a bad record or a read failure.
pub fn verify_snapshot(snap: Snapshot) -> Result<usize, StoreError> {
    let mut check = ChainCheck::new(snap.pruned);
    let mut bad = None;
    snap.walk(|a, _| match check.push(&a) {
        Ok(()) => std::ops::ControlFlow::Continue(()),
        Err(e) => {
            bad = Some(e);
            std::ops::ControlFlow::Break(())
        }
    })?;
    match bad {
        Some(e) => Err(e),
        None => Ok(check.records()),
    }
}

#[cfg(test)]
thread_local! {
    /// Runs at the start of the next [`Snapshot::read_all`] on this thread,
    /// once: a test looks at the daemon lock while the store is read.
    pub(crate) static READ_HOOK: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
}

/// Walk a chain read in full (see [`Store::verify`]). Returns the number of
/// records, or an error naming the index of the first bad one.
///
/// `pruned`: the store removed its oldest files ([`KEEP_ROTATED`]), so the
/// first record kept chains from a record that is gone, not from
/// [`GENESIS`]; the walk starts from it. Every link after it is checked.
pub fn verify_chain(all: &[Alert], pruned: bool) -> Result<usize, StoreError> {
    let mut check = ChainCheck::new(pruned);
    for a in all {
        check.push(a)?;
    }
    Ok(check.records())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `v` as a stored line: hashed over its canonical form, as any version of the daemon does.
    fn sealed_by_hand(v: &serde_json::Value) -> String {
        let mut h = Sha256::new();
        h.update(canonical(v).as_bytes());
        let hash: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        let mut v = v.clone();
        v["hash"] = hash.into();
        v.to_string()
    }

    /// Spec 2026-12-23 §3.8: a record written before the new fields existed parses, and
    /// hashes to what it was sealed with.
    #[test]
    fn a_record_from_before_the_new_fields_keeps_its_hash() {
        let line = sealed_by_hand(&serde_json::json!({
            "id": "A1", "ts": "2026-11-12T10:00:00.000Z", "rule": "reverse-shell",
            "severity": "high", "action": "freeze", "mode": "enforce", "outcome": "frozen",
            "process": {"pid": 7, "exe": "/usr/bin/bash", "uid": 1000},
            "ancestors": [{"pid": 1, "exe": "/usr/lib/systemd/systemd", "uid": 0}],
            "event": {"on": "exec"}, "context": [{"on": "fork", "child_pid": 8}],
            "prev_hash": GENESIS,
        }));
        let a: Alert = serde_json::from_str(&line).unwrap();
        assert_eq!(a.compute_hash(), a.hash);
        assert!(!a.process.unwrap().system, "not known is no");
    }

    /// Spec §3.8: a later daemon's fields survive parsing here, so a rollback does not report
    /// an untouched record as tampered with. A changed one still fails.
    #[test]
    fn a_record_with_unknown_fields_verifies_and_a_changed_one_does_not() {
        let v = serde_json::json!({
            "id": "A1", "ts": "", "rule": "r", "severity": "low", "action": "alert",
            "mode": "enforce", "outcome": "alerted", "event": {}, "prev_hash": GENESIS,
            "from_the_future": {"n": 1.5, "list": [1, null, "x"]},
            "process": {"pid": 7, "exe": "/x", "uid": 0, "later": true},
        });
        let line = sealed_by_hand(&v);
        let a: Alert = serde_json::from_str(&line).unwrap();
        assert_eq!(a.compute_hash(), a.hash);
        assert_eq!(
            serde_json::to_value(&a).unwrap(),
            serde_json::from_str::<serde_json::Value>(&line).unwrap(),
            "and is written out as it was read"
        );
        for (from, to) in [("1.5", "2.5"), ("\"later\":true", "\"later\":false")] {
            assert!(line.contains(from), "{line}");
            let changed: Alert = serde_json::from_str(&line.replace(from, to)).unwrap();
            assert_ne!(changed.compute_hash(), changed.hash, "{from} -> {to}");
        }
    }

    /// A one-shot replacement for the next `write_and_sync` on this thread.
    type WriteFault = fn(&mut std::fs::File, &[u8]) -> std::io::Result<()>;
    thread_local! {
        pub(super) static WRITE_FAULT: std::cell::Cell<Option<WriteFault>> =
            const { std::cell::Cell::new(None) };
    }

    pub(super) fn sample() -> Alert {
        Alert {
            id: "01JCZZZZZZZZZZZZZZZZZZZZZZ".to_string(),
            ts: "2026-11-12T16:42:51.123Z".to_string(),
            rule: "reverse-shell".to_string(),
            severity: "high".to_string(),
            action: "freeze".to_string(),
            mode: "enforce".to_string(),
            outcome: "frozen".to_string(),
            message: String::new(),
            process: Some(ProcRef {
                pid: 4242,
                exe: "/usr/bin/bash".to_string(),
                argv: "bash -i".to_string(),
                uid: 1000,
                unit: "session-2.scope".to_string(),
                ..ProcRef::default()
            }),
            ancestors: vec![ProcRef {
                pid: 1,
                exe: "/usr/lib/systemd/systemd".to_string(),
                argv: String::new(),
                uid: 0,
                unit: "init.scope".to_string(),
                ..ProcRef::default()
            }],
            event: serde_json::json!({"on": "exec", "stdio_socket": true}),
            prev_hash: GENESIS.to_string(),
            ..Alert::default()
        }
    }

    #[test]
    fn canonical_json_sorts_keys_and_drops_whitespace() {
        let v = serde_json::json!({"b": 1, "a": {"d": 2, "c": [3, 4]}});
        assert_eq!(canonical(&v), r#"{"a":{"c":[3,4],"d":2},"b":1}"#);
    }

    #[test]
    fn genesis_is_sixty_four_zeros() {
        assert_eq!(GENESIS.len(), 64);
        assert!(GENESIS.chars().all(|c| c == '0'));
    }

    #[test]
    fn hash_is_stable_and_excludes_the_hash_field() {
        let mut a = sample();
        let h1 = a.compute_hash();
        // A stale `hash` field must not change the result.
        a.hash = "deadbeef".to_string();
        assert_eq!(a.compute_hash(), h1);
        assert_eq!(h1.len(), 64);
    }

    /// The hash text is pinned, not just stable: a dependency bump that changed its
    /// formatting (sha2 0.11's digest has no `LowerHex`) would break every chain already
    /// on disk.
    #[test]
    fn the_hash_of_the_sample_is_pinned() {
        assert_eq!(
            sample().compute_hash(),
            "a0b5b00eb6e32bbad139d4cf51a2e14f4d76ad48be7087264edc243256b1d391"
        );
    }

    #[test]
    fn hash_changes_when_prev_hash_changes() {
        let a = sample();
        let mut b = sample();
        b.prev_hash = "11".repeat(32);
        assert_ne!(a.compute_hash(), b.compute_hash());
    }

    #[test]
    fn sealing_links_a_chain() {
        let mut a = sample();
        a.seal(GENESIS);
        let mut b = sample();
        b.id = "01JCZZZZZZZZZZZZZZZZZZZZA0".to_string();
        b.seal(&a.hash);
        assert_eq!(b.prev_hash, a.hash);
        assert_eq!(b.hash, b.compute_hash());
    }

    // This is the property `sentinel verify` (Task 4) relies on: a record
    // written to disk, read back, and rehashed must match the hash it was
    // sealed with — even though the omitted-when-empty fields (`message`,
    // `context`) are missing from the JSON on the wire and have to be
    // restored by `#[serde(default)]` on deserialisation.
    #[test]
    fn hash_survives_a_json_round_trip_with_omitted_empty_fields() {
        let mut a = sample();
        a.message = String::new();
        a.context = vec![];
        a.seal(GENESIS);

        let line = serde_json::to_string(&a).expect("Alert serialises");
        // Prove the omission actually happens, so this test cannot pass
        // vacuously if `skip_serializing_if` is later removed.
        assert!(!line.contains("\"message\""), "line: {line}");
        assert!(!line.contains("\"context\""), "line: {line}");

        let restored: Alert = serde_json::from_str(&line).expect("Alert deserialises");
        assert_eq!(restored.message, "");
        assert_eq!(restored.context, Vec::<serde_json::Value>::new());
        assert_eq!(restored.compute_hash(), a.hash);
    }

    // `exe`/`argv`/`message` come straight from observed process data (a
    // reverse shell's argv, for instance), so they can contain quotes,
    // backslashes, newlines and non-ASCII. Nothing but serde_json's own
    // escaping protects the canonical form from breaking on that; this pins
    // that escaping is in fact happening and stays stable across a round
    // trip.
    #[test]
    fn hash_is_stable_across_a_round_trip_of_tricky_characters() {
        let mut a = sample();
        a.message = "quote \" backslash \\ newline \n emoji \u{1F600} end".to_string();
        if let Some(p) = a.process.as_mut() {
            p.argv = "sh -c \"echo \\\"hi\\\"\"\nbash".to_string();
        }
        a.seal(GENESIS);

        // The canonical form must still be valid, parseable JSON.
        let v = serde_json::to_value(&a).expect("Alert serialises");
        let reparsed: serde_json::Value =
            serde_json::from_str(&canonical(&v)).expect("canonical output is valid JSON");
        assert_eq!(
            reparsed["message"],
            serde_json::Value::String(a.message.clone())
        );

        let line = serde_json::to_string(&a).expect("Alert serialises");
        let restored: Alert = serde_json::from_str(&line).expect("Alert deserialises");
        assert_eq!(restored.message, a.message);
        assert_eq!(restored.compute_hash(), a.hash);
    }

    // Detectors put floats in `event` (dns_tunnel's entropy `bits`). Gauntlet
    // run 3 wrote 3.7720552088742005, which serde_json's default float parser
    // reads back one ulp off (3.772055208874201), so `sentinel verify` called
    // the chain broken. That record's value, then a sweep: about one in
    // thirteen values in this range failed before `float_roundtrip`.
    #[test]
    fn hash_survives_a_round_trip_of_any_float_in_event() {
        let mut values = vec![f64::from_bits(0x400e_2d2b_4806_91b2)];
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..10_000 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            values.push((seed >> 11) as f64 / (1u64 << 53) as f64 * 8.0);
        }
        for bits in values {
            let mut a = sample();
            a.event = serde_json::json!({"on": "dns", "detector": "dns_tunnel", "bits": bits});
            a.seal(GENESIS);
            let line = serde_json::to_string(&a).expect("Alert serialises");
            let restored: Alert = serde_json::from_str(&line).expect("Alert deserialises");
            assert_eq!(restored.compute_hash(), a.hash, "bits {bits:?}: {line}");
        }
    }

    fn store_alert(id: &str) -> Alert {
        let mut a = sample();
        a.id = id.to_string();
        a
    }

    /// Code scanning alert #71: the read methods walk the store one record at a time, so
    /// a walk can stop early and the chain is checked without holding every record.
    #[test]
    fn a_walk_hands_over_one_record_at_a_time_and_can_stop() {
        use std::ops::ControlFlow;
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(dir.path()).unwrap();
        for i in 0..5 {
            s.append(store_alert(&format!("a{i}"))).unwrap();
        }
        let mut seen = Vec::new();
        s.snapshot()
            .unwrap()
            .walk(|a, _| {
                seen.push(a.id);
                if seen.len() == 2 {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            })
            .unwrap();
        assert_eq!(seen, ["a0", "a1"]);

        let mut check = ChainCheck::new(false);
        let mut bad = None;
        s.snapshot()
            .unwrap()
            .walk(|a, _| match check.push(&a) {
                Ok(()) => ControlFlow::Continue(()),
                Err(e) => {
                    bad = Some(e);
                    ControlFlow::Break(())
                }
            })
            .unwrap();
        assert!(bad.is_none(), "{bad:?}");
        assert_eq!(check.records(), 5);
    }

    #[test]
    fn append_chains_each_record_to_the_last() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(dir.path()).unwrap();
        let h1 = s.append(store_alert("a1")).unwrap();
        let h2 = s.append(store_alert("a2")).unwrap();
        assert_ne!(h1, h2);
        let read = s.read_all().unwrap();
        assert_eq!(read.len(), 2);
        assert_eq!(read[0].prev_hash, GENESIS);
        assert_eq!(read[1].prev_hash, read[0].hash);
        assert_eq!(read[1].hash, h2);
    }

    #[test]
    fn a_fresh_store_verifies_and_reports_the_count() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(dir.path()).unwrap();
        for i in 0..5 {
            s.append(store_alert(&format!("a{i}"))).unwrap();
        }
        assert_eq!(s.verify().unwrap(), 5);
    }

    #[test]
    fn a_tampered_record_fails_verification_at_its_index() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut s = Store::open(dir.path()).unwrap();
            for i in 0..3 {
                s.append(store_alert(&format!("a{i}"))).unwrap();
            }
        }
        // Rewrite record 1's severity, keeping its stored hash.
        let path = dir.path().join("alerts.jsonl");
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
        lines[1] = lines[1].replace(r#""severity":"high""#, r#""severity":"low""#);
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();

        let s = Store::open(dir.path()).unwrap();
        let err = s.verify().unwrap_err();
        assert!(
            err.to_string().contains("record 1"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rotation_renames_the_live_file_and_keeps_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(dir.path()).unwrap();
        // A tiny limit, so every record rotates.
        s.rotate_at = 1;
        let h1 = s.append(store_alert("a1")).unwrap();
        let h2 = s.append(store_alert("a2")).unwrap();
        assert!(dir.path().join("alerts.1.jsonl").exists());
        let all = s.read_all().unwrap();
        assert_eq!(all.len(), 2, "read_all must span rotated files");
        assert_eq!(all[0].hash, h1);
        assert_eq!(all[1].prev_hash, h1);
        assert_eq!(all[1].hash, h2);
        assert_eq!(s.verify().unwrap(), 2);
    }

    #[test]
    fn reopening_resumes_the_chain_from_the_last_record() {
        let dir = tempfile::tempdir().unwrap();
        let h1 = {
            let mut s = Store::open(dir.path()).unwrap();
            s.append(store_alert("a1")).unwrap()
        };
        let mut s = Store::open(dir.path()).unwrap();
        assert_eq!(s.last_hash(), h1);
        s.append(store_alert("a2")).unwrap();
        assert_eq!(s.verify().unwrap(), 2);
    }

    // Review finding 1: `rotate` must number past the HIGHEST existing
    // rotated file, not just find the first free slot. A missing rotated
    // file (an admin's cleanup, a partial restore) is not tamper evidence;
    // reusing its number would make a later `verify` misreport that
    // ordinary deletion as a broken hash chain.
    #[test]
    fn rotate_numbers_past_the_highest_existing_even_with_a_gap() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(dir.path()).unwrap();
        s.rotate_at = 1;
        // No more than `KEEP_ROTATED`, so none is pruned.
        for i in 0..KEEP_ROTATED {
            s.append(store_alert(&format!("a{i}"))).unwrap();
        }
        for n in 1..=KEEP_ROTATED {
            assert!(dir.path().join(format!("alerts.{n}.jsonl")).exists());
        }

        // Simulate an admin deleting a middle rotated file.
        std::fs::remove_file(dir.path().join("alerts.2.jsonl")).unwrap();

        s.append(store_alert("next")).unwrap();
        assert!(
            dir.path()
                .join(format!("alerts.{}.jsonl", KEEP_ROTATED + 1))
                .exists(),
            "must number past the highest existing file, not reuse the gap left at 2"
        );
        assert!(!dir.path().join("alerts.2.jsonl").exists());
    }

    /// Code scanning alert #68: rotation keeps the newest `KEEP_ROTATED`
    /// files and removes the older ones; the chain over what is kept still
    /// verifies, through the store and through a snapshot (`VerifyChain`).
    #[test]
    fn rotation_keeps_only_the_newest_rotated_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(dir.path()).unwrap();
        s.rotate_at = 1;
        let extra = 3;
        for i in 0..KEEP_ROTATED + extra {
            s.append(store_alert(&format!("a{i}"))).unwrap();
        }
        let mut kept: Vec<usize> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| {
                let n = e.unwrap().file_name().into_string().unwrap();
                n.strip_prefix("alerts.")?
                    .strip_suffix(".jsonl")?
                    .parse()
                    .ok()
            })
            .collect();
        kept.sort();
        assert_eq!(kept, (extra + 1..=KEEP_ROTATED + extra).collect::<Vec<_>>());
        assert_eq!(s.verify().unwrap(), KEEP_ROTATED);
        let snap = s.snapshot().unwrap();
        assert!(snap.pruned);
        let all = snap.read_all().unwrap();
        assert_eq!(verify_chain(&all, true).unwrap(), KEEP_ROTATED);
        // The chain goes on across another rotation and pruning.
        s.append(store_alert("after")).unwrap();
        assert_eq!(s.verify().unwrap(), KEEP_ROTATED);
        assert_eq!(s.read_all().unwrap().last().unwrap().id, "after");
    }

    /// Unpruned, the walk still starts from GENESIS: a store whose first
    /// record chains from elsewhere is broken.
    #[test]
    fn an_unpruned_chain_must_start_from_genesis() {
        let mut a = store_alert("a1");
        a.prev_hash = "ff".repeat(32);
        a.hash = a.compute_hash();
        assert!(verify_chain(std::slice::from_ref(&a), false).is_err());
        assert_eq!(verify_chain(std::slice::from_ref(&a), true).unwrap(), 1);
    }

    // Review finding 2: a crash that tears the live file's final write in
    // half must not wedge `open` — the daemon would otherwise exit, be
    // restarted by systemd, and fail to open again forever.
    #[test]
    fn a_torn_final_line_in_the_live_file_is_recovered_and_flagged() {
        let dir = tempfile::tempdir().unwrap();
        let h1 = {
            let mut s = Store::open(dir.path()).unwrap();
            let h1 = s.append(store_alert("a1")).unwrap();
            s.append(store_alert("a2")).unwrap();
            h1
        };
        // Simulate a crash mid-write: chop the last line's closing bytes.
        let path = dir.path().join("alerts.jsonl");
        let text = std::fs::read_to_string(&path).unwrap();
        let torn_len = text.trim_end_matches('\n').len() - 10;
        std::fs::write(&path, &text.as_bytes()[..torn_len]).unwrap();

        let s = Store::open(dir.path()).unwrap();
        assert!(
            s.recovered_tail.is_some(),
            "a torn final line must be flagged, not silently accepted"
        );
        assert_eq!(
            s.last_hash(),
            h1,
            "the head must fall back to the last COMPLETE record"
        );

        let repaired = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            repaired.lines().count(),
            1,
            "the torn record must actually be dropped from the file on disk"
        );
        assert_eq!(s.verify().unwrap(), 1);
    }

    // Tolerance is for the FINAL line only. A parse failure earlier in the
    // live file is corruption or tampering, not a torn write: the file is
    // put aside, with a critical alert. It must not keep Sentinel from
    // starting, which would keep everybody from logging in.
    #[test]
    fn a_damaged_live_file_is_put_aside_and_the_log_goes_on() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut s = Store::open(dir.path()).unwrap();
            for i in 0..3 {
                s.append(store_alert(&format!("a{i}"))).unwrap();
            }
        }
        let path = dir.path().join("alerts.jsonl");
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
        // Corrupt the middle line only; the third line stays intact.
        let cut = lines[1].len() - 10;
        lines[1].truncate(cut);
        let damaged = lines.join("\n") + "\n";
        std::fs::write(&path, &damaged).unwrap();

        let mut s = Store::open(dir.path()).unwrap();
        let why = s.damaged.clone().unwrap();
        assert!(
            why.contains("line 2") && why.contains("damaged.1.jsonl"),
            "{why}"
        );
        let kept = std::fs::read_to_string(dir.path().join("damaged.1.jsonl")).unwrap();
        assert_eq!(kept, damaged);
        s.append(store_alert("b")).unwrap();
        // It chains from the last record before the damage, which is not in
        // the log any more: verify says so.
        assert_eq!(s.read_all().unwrap().len(), 1);
        assert!(s.verify().is_err());
        drop(s);
        assert_eq!(Store::open(dir.path()).unwrap().damaged, None);
    }

    // A rotated file was only renamed into place after a complete, synced
    // write, so it should never have a torn tail. Even a bad FINAL line there
    // is corruption, not a crash-torn write.
    #[test]
    fn a_damaged_rotated_file_is_put_aside_too() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut s = Store::open(dir.path()).unwrap();
            s.rotate_at = 1;
            s.append(store_alert("a1")).unwrap();
        }
        assert!(dir.path().join("alerts.1.jsonl").exists());
        assert!(!dir.path().join("alerts.jsonl").exists());

        let path = dir.path().join("alerts.1.jsonl");
        let text = std::fs::read_to_string(&path).unwrap();
        let torn_len = text.trim_end_matches('\n').len() - 10;
        std::fs::write(&path, &text.as_bytes()[..torn_len]).unwrap();

        let s = Store::open(dir.path()).unwrap();
        assert!(s.damaged.unwrap().contains("line 1"));
        assert!(!path.exists() && dir.path().join("damaged.1.jsonl").exists());
    }

    // What a full disk can leave: a piece of a record that could not be cut
    // off again. Nothing is written behind it, where it would look like
    // tampering.
    #[test]
    fn a_piece_of_a_record_is_cut_off_before_the_next_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(dir.path()).unwrap();
        s.append(store_alert("a1")).unwrap();
        let path = dir.path().join("alerts.jsonl");
        let good = std::fs::metadata(&path).unwrap().len();
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        std::io::Write::write_all(&mut f, b"{\"id\":\"a2\",\"ts").unwrap();
        s.torn_at = Some(good);
        s.append(store_alert("a3")).unwrap();
        assert_eq!(s.verify().unwrap(), 2);
        assert_eq!(s.torn_at, None);
        assert!(Store::open(dir.path()).unwrap().damaged.is_none());
    }

    // Review finding 4: `open` must recover the head from the newest
    // ROTATED file when the live file does not exist yet — the state right
    // after a rotation and before the next append — without reading the
    // rest of the store's history.
    #[test]
    fn reopening_right_after_a_rotation_recovers_the_head_from_the_rotated_file() {
        let dir = tempfile::tempdir().unwrap();
        let h1 = {
            let mut s = Store::open(dir.path()).unwrap();
            s.rotate_at = 1;
            s.append(store_alert("a1")).unwrap()
        };
        assert!(!dir.path().join("alerts.jsonl").exists());
        assert!(dir.path().join("alerts.1.jsonl").exists());

        let mut s = Store::open(dir.path()).unwrap();
        assert_eq!(s.last_hash(), h1);
        s.append(store_alert("a2")).unwrap();
        assert_eq!(s.verify().unwrap(), 2);
    }

    // Review finding 5(a): the existing tamper test only ever reaches
    // `verify`'s hash-mismatch branch (it edits a field in place). Deleting
    // a whole middle record instead must trip the `prev_hash` chain-link
    // branch, at the index of the record that now chains from the wrong
    // predecessor.
    #[test]
    fn a_deleted_middle_record_fails_verification_on_the_chain_link() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut s = Store::open(dir.path()).unwrap();
            for i in 0..3 {
                s.append(store_alert(&format!("a{i}"))).unwrap();
            }
        }
        let path = dir.path().join("alerts.jsonl");
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
        lines.remove(1); // Delete record 1 (a1) outright, not just a field.
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();

        let s = Store::open(dir.path()).unwrap();
        let err = s.verify().unwrap_err();
        assert!(
            err.to_string().contains("record 1"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string().contains("chains from"),
            "expected the prev_hash chain-link branch, got: {err}"
        );
    }

    // S5 §1.4: the store resolves every name relative to the directory fd it
    // opened once, so swapping the directory under its path — what a mount
    // over the path or an ancestor does — redirects none of its I/O.
    #[test]
    fn the_store_keeps_writing_where_it_was_opened_when_the_path_is_replaced() {
        let parent = tempfile::tempdir().unwrap();
        let path = parent.path().join("alerts");
        let mut s = Store::open(&path).unwrap();
        s.append(store_alert("A1")).unwrap();
        // Swap the directory under the path, as a mount over it would.
        let moved = parent.path().join("moved");
        std::fs::rename(&path, &moved).unwrap();
        std::fs::create_dir(&path).unwrap();
        s.append(store_alert("A2")).unwrap();
        assert!(
            !path.join("alerts.jsonl").exists(),
            "nothing went through the path"
        );
        let text = std::fs::read_to_string(moved.join("alerts.jsonl")).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert_eq!(s.verify().unwrap(), 2);

        // Rotation (listing and rename) stays on the held directory too.
        s.rotate_at = 1;
        s.append(store_alert("A3")).unwrap();
        assert!(moved.join("alerts.1.jsonl").exists());
        assert!(!moved.join("alerts.jsonl").exists());
        assert!(!path.join("alerts.1.jsonl").exists());
        assert_eq!(std::fs::read_dir(&path).unwrap().count(), 0);
        assert_eq!(s.verify().unwrap(), 3);
    }

    #[test]
    fn a_planted_symlink_is_not_followed() {
        let d = tempfile::tempdir().unwrap();
        let store = d.path().join("store");
        std::fs::create_dir(&store).unwrap();
        std::fs::write(d.path().join("outside"), b"").unwrap();
        std::os::unix::fs::symlink(d.path().join("outside"), store.join("alerts.jsonl")).unwrap();
        assert!(
            Store::open(&store).is_err(),
            "the store must not read through a symlink"
        );
    }

    // A symlink planted after `open` must not take the appends either.
    #[test]
    fn an_append_does_not_write_through_a_planted_symlink() {
        let d = tempfile::tempdir().unwrap();
        let store = d.path().join("store");
        let mut s = Store::open(&store).unwrap();
        let outside = d.path().join("outside");
        std::fs::write(&outside, b"").unwrap();
        // `open` created the live file; the symlink replaces it.
        std::fs::remove_file(store.join("alerts.jsonl")).unwrap();
        std::os::unix::fs::symlink(&outside, store.join("alerts.jsonl")).unwrap();
        assert!(s.append(store_alert("a1")).is_err());
        assert_eq!(std::fs::read(&outside).unwrap(), b"");
    }

    /// `Store::open(dir)` on a thread, failing the test if it hangs.
    fn open_within_5s(dir: &Path) -> Result<(), String> {
        let dir = dir.to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(Store::open(&dir).map(|_| ()).map_err(|e| e.0));
        });
        rx.recv_timeout(std::time::Duration::from_secs(5))
            .expect("Store::open hung")
    }

    // A FIFO under a store name would block the open for reading forever,
    // and the daemon with it; it is refused at once, naming the file.
    #[test]
    fn a_planted_fifo_is_refused_without_blocking() {
        for name in ["alerts.jsonl", "alerts.1.jsonl"] {
            let d = tempfile::tempdir().unwrap();
            let p = d.path().join(name);
            let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).unwrap();
            // SAFETY: a NUL-terminated path that outlives the call.
            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
            let e = open_within_5s(d.path()).unwrap_err();
            assert!(e.contains(name) && e.contains("not a regular file"), "{e}");
        }
    }

    #[test]
    fn a_planted_directory_is_refused() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("alerts.jsonl")).unwrap();
        let e = open_within_5s(d.path()).unwrap_err();
        assert!(
            e.contains("alerts.jsonl") && e.contains("not a regular file"),
            "{e}"
        );
    }

    #[derive(Debug, Default, Clone)]
    struct CountingMarker(
        std::sync::Arc<std::sync::Mutex<Vec<u64>>>,
        bool,
        std::sync::Arc<std::sync::Mutex<Vec<u64>>>,
    );

    impl FileMarker for CountingMarker {
        fn mark(&mut self, f: &std::fs::File) -> Result<(), String> {
            use std::os::unix::fs::MetadataExt;
            if self.1 {
                return Err("refused".to_string());
            }
            let ino = f.metadata().map_err(|e| e.to_string())?.ino();
            self.0.lock().unwrap().push(ino);
            Ok(())
        }
        fn release(&mut self, f: &std::fs::File) -> Result<(), String> {
            use std::os::unix::fs::MetadataExt;
            let ino = f.metadata().map_err(|e| e.to_string())?.ino();
            self.2.lock().unwrap().push(ino);
            Ok(())
        }
    }

    // Code scanning alert #106: every file pruned is released -- its mark
    // and the fd held to it -- so the store's files, held or not, never pass
    // the retention limit.
    #[test]
    fn a_pruned_file_is_released() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(dir.path()).unwrap();
        let m = CountingMarker::default();
        s.set_marker(Box::new(m.clone()));
        s.rotate_at = 1;
        for i in 0..3 * KEEP_ROTATED {
            s.append(store_alert(&format!("A{i}"))).unwrap();
        }
        let marked = m.0.lock().unwrap().clone();
        let released = m.2.lock().unwrap().clone();
        assert_eq!(
            marked.len(),
            3 * KEEP_ROTATED,
            "each append made a new file"
        );
        assert_eq!(
            released,
            marked[..marked.len() - KEEP_ROTATED].to_vec(),
            "the oldest, in order"
        );
        assert_eq!(s.rotated().unwrap().len(), KEEP_ROTATED);
    }

    // S5 §1.4: a file the store creates is marked the way the files that
    // existed at start were, so an old hardlink or open_by_handle_at reaches
    // a mark on the inode itself.
    #[test]
    fn the_store_marks_each_live_file_it_creates_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(dir.path()).unwrap();
        let m = CountingMarker::default();
        s.set_marker(Box::new(m.clone()));
        s.append(store_alert("A1")).unwrap();
        s.append(store_alert("A2")).unwrap();
        assert_eq!(m.0.lock().unwrap().len(), 1, "one live file, one mark");
        s.rotate_at = 1;
        s.append(store_alert("A3")).unwrap(); // written, then rotated away
        s.append(store_alert("A4")).unwrap(); // a new live file
        let marked = m.0.lock().unwrap().clone();
        assert_eq!(marked.len(), 2);
        assert_ne!(
            marked[0], marked[1],
            "the second mark is on the new live file"
        );
    }

    // A file the marker cannot mark is still written: the store degrades,
    // it does not stop (spec §12), and it tries again on the next append.
    #[test]
    fn a_file_the_marker_refuses_is_still_written() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(dir.path()).unwrap();
        let m = CountingMarker(Default::default(), true, Default::default());
        s.set_marker(Box::new(m.clone()));
        s.append(store_alert("A1")).unwrap();
        s.append(store_alert("A2")).unwrap();
        assert_eq!(s.verify().unwrap(), 2);
        assert!(m.0.lock().unwrap().is_empty());
    }

    // A device behind a symlink is never reached: O_NOFOLLOW refuses the link.
    #[test]
    fn a_symlink_to_dev_null_is_refused() {
        let d = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("/dev/null", d.path().join("alerts.jsonl")).unwrap();
        let e = open_within_5s(d.path()).unwrap_err();
        assert!(e.contains("alerts.jsonl"), "{e}");
        assert!(
            e.contains(&std::io::Error::from_raw_os_error(libc::ELOOP).to_string()),
            "{e}"
        );
    }

    // The live file exists from `open`, so its name is made durable once
    // (with a directory fsync) rather than on some later append.
    #[test]
    fn open_creates_the_live_file() {
        let d = tempfile::tempdir().unwrap();
        Store::open(d.path()).unwrap();
        assert!(d.path().join("alerts.jsonl").is_file());
        assert_eq!(Store::open(d.path()).unwrap().verify().unwrap(), 0);
    }

    // The unit makes no directory for the store (LogsDirectory= gave it a
    // Requires= on var-log.mount, whose stop at every reboot reached the
    // daemon's unit; S5 §4.5): `open` makes it, owner-only, as the unit did.
    #[test]
    fn open_makes_a_missing_directory_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("aios").join("sentinel");
        Store::open(&dir).unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "mode {mode:o}");
    }

    // A write that fails part-way, or whose sync fails, is cut back to the
    // last complete record: otherwise the next record would sit after a torn
    // line, and `open` and `verify` would read that as tampering.
    #[test]
    fn a_failed_write_leaves_no_torn_record() {
        let faults: [WriteFault; 2] = [
            |f, b| {
                f.write_all(&b[..b.len() / 2])?;
                Err(std::io::Error::other("disk full"))
            },
            |f, b| {
                f.write_all(b)?;
                Err(std::io::Error::other("sync failed"))
            },
        ];
        for fault in faults {
            let d = tempfile::tempdir().unwrap();
            let live = d.path().join("alerts.jsonl");
            let mut s = Store::open(d.path()).unwrap();
            let h1 = s.append(store_alert("a1")).unwrap();
            let good = std::fs::metadata(&live).unwrap().len();
            WRITE_FAULT.set(Some(fault));
            assert!(s.append(store_alert("a2")).is_err());
            assert_eq!(std::fs::metadata(&live).unwrap().len(), good);
            assert_eq!(s.head(), h1, "a failed record is not chained onto");
            s.append(store_alert("a3")).unwrap();
            assert_eq!(s.verify().unwrap(), 2);
            let s = Store::open(d.path()).unwrap();
            assert!(s.recovered_tail.is_none());
            assert_eq!(s.verify().unwrap(), 2);
        }
    }

    // A rotation that fails leaves the record stored and chained, so the
    // append succeeds (the next one retries the rotation).
    #[test]
    fn a_failed_rotation_still_stores_the_record() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: geteuid cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: root writes to a read-only directory");
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let mut s = Store::open(d.path()).unwrap();
        s.append(store_alert("a1")).unwrap();
        s.rotate_at = 1;
        let mode = |m| std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(m));
        mode(0o500).unwrap();
        let h2 = s.append(store_alert("a2"));
        mode(0o700).unwrap();
        let h2 = h2.expect("the record is stored though the rotation failed");
        assert_eq!(s.head(), h2);
        assert!(!d.path().join("alerts.1.jsonl").exists());
        s.append(store_alert("a3")).unwrap();
        assert!(
            d.path().join("alerts.1.jsonl").exists(),
            "rotation is retried"
        );
        assert_eq!(s.verify().unwrap(), 3);
    }

    // A live file with another link (made before the daemon started) is
    // not refused: that would turn a stray link into a denial of the alert
    // store. The file guard refuses writes through the other link (S5 §1.4);
    // `open` warns, naming the count, and the store keeps appending.
    #[test]
    fn a_hardlinked_live_file_opens_warns_and_appends() {
        let d = tempfile::tempdir().unwrap();
        let store = d.path().join("store");
        Store::open(&store).unwrap();
        let other = d.path().join("old-link");
        std::fs::hard_link(store.join("alerts.jsonl"), &other).unwrap();
        let mut s = Store::open(&store).unwrap();
        let w = s.links_warning.clone().expect("a warning");
        assert!(w.contains("alerts.jsonl") && w.contains("2 links"), "{w}");
        s.append(store_alert("a1")).unwrap();
        assert_eq!(s.verify().unwrap(), 1);
        assert_eq!(std::fs::read_to_string(&other).unwrap().lines().count(), 1);
        // One link: no warning.
        std::fs::remove_file(&other).unwrap();
        assert!(Store::open(&store).unwrap().links_warning.is_none());
    }

    #[test]
    fn a_store_directory_others_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(Store::open(d.path()).is_err());
    }

    // S5 §2.6 (review): the read methods take the store's files under the
    // daemon lock and read them after it is released.
    #[test]
    fn a_snapshot_reads_the_store_as_it_was_taken() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(dir.path()).unwrap();
        s.append(store_alert("a1")).unwrap();
        s.append(store_alert("a2")).unwrap();
        let snap = s.snapshot().unwrap();
        // Appends since, and a rotation of the file the snapshot holds.
        s.rotate_at = 1;
        s.append(store_alert("a3")).unwrap();
        s.append(store_alert("a4")).unwrap();
        assert!(dir.path().join("alerts.2.jsonl").exists());
        let ids: Vec<String> = snap.read_all().unwrap().into_iter().map(|a| a.id).collect();
        assert_eq!(ids, ["a1", "a2"]);
        assert_eq!(s.verify().unwrap(), 4);
    }

    #[test]
    fn a_half_written_last_line_is_left_out_of_a_read() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(dir.path()).unwrap();
        s.append(store_alert("a1")).unwrap();
        s.append(store_alert("a2")).unwrap();
        // An append in flight: part of a record, no newline yet.
        let line = serde_json::to_string(&store_alert("a3")).unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(dir.path().join(LIVE))
            .unwrap()
            .write_all(&line.as_bytes()[..line.len() / 2])
            .unwrap();
        let all = s.snapshot().unwrap().read_all().unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(verify_chain(&all, false).unwrap(), 2);
    }
}
