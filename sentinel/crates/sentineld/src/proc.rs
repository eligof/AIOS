//! Reading /proc, behind a trait (spec §7, §17.7).

use std::collections::HashMap;
use std::sync::Mutex;

use sentinel_common::wire::{FileId, FILE_ID_DEV};
use sentinel_sys::{fileid, names};

use crate::errands::{Budget, Errands, PATIENCE};

/// How long programs may keep the daemon waiting that it asks something about.
/// The thread that handles the events does not beat meanwhile, and the
/// lockdown may come after 2 s without a beat. In the worst case this is 0.6 s
/// of it, a look at paths 0.4 s (`loader::in_time`), and a freeze with a
/// connection that cannot be closed 0.7 s.
static WAITING: Mutex<Budget> = Mutex::new(Budget::new(PATIENCE.saturating_mul(3)));
/// Questions that wait for an `execve` of the program to end.
static STATE: Errands = Errands::new(&WAITING);
/// Those that wait for its memory. A program that hangs with the file system it
/// is on may hold that as well, and must not take the threads of the others.
static MEMORY: Errands = Errands::new(&WAITING);
/// Paths that a disk or a server is asked for, or that lead through a process.
static PATHS: Errands = Errands::new(&WAITING);

/// One process as the daemon knows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    pub exe: String,
    pub argv: String,
    pub uid: u32,
    pub unit: String,
    /// `unit` is the system manager's own (`system_unit_from_cgroup`): only then may
    /// `never_act_on` exempt it.
    pub system_unit: bool,
    pub cgroup_id: u64,
    /// A kernel thread: `Kthread` in `/proc/<pid>/status`. Never
    /// acted on (spec §6), and told apart by that flag, never by an empty
    /// `exe` (code scanning alert #94): a user process's `exe` can read
    /// empty too.
    pub kthread: bool,
    /// `exe` is a file of the generation's verified `/usr` (spec 2026-12-23
    /// §3.4). Follows the image: [`ProcSource::runs_usr`] at the start, a
    /// fork's parent, an exec's record. `false` when not known.
    pub system: bool,
    /// Which process this is, in the process table's own count
    /// ([`crate::table::Table::insert`]): a pid is given again, a serial is
    /// not. 0 outside a table.
    pub serial: u64,
}

/// Everything the daemon reads out of `/proc`.
pub trait ProcSource: Send {
    /// A snapshot of one process, or `None` if it is already gone: what the
    /// kernel tells at once, whatever the process does. Not its program
    /// ([`ProcSource::exe_link`]) nor its command line
    /// ([`ProcSource::argv`]), which an exec's record has.
    fn read(&self, pid: u32) -> Option<Proc>;
    /// The command line of `pid`; empty when there is none to be had.
    fn argv(&self, _pid: u32) -> String {
        String::new()
    }
    /// Every pid currently alive (the start-up scan).
    fn pids(&self) -> Vec<u32>;
    /// The parent of `pid`; `None` once it is gone. A freeze asks, of every
    /// process there is, while a user's programs stand still.
    fn ppid(&self, pid: u32) -> Option<u32> {
        self.read(pid).map(|p| p.ppid)
    }
    /// When the process now holding `pid` started, in `CLOCK_BOOTTIME` ns,
    /// rounded down to a clock tick; `None` when that cannot be read: it is
    /// gone, or does not let itself be looked at.
    fn start_boot_ns(&self, _pid: u32) -> Option<u64> {
        None
    }
    /// Does the live process `pid` run a file of the generation's `/usr`
    /// (spec 2026-12-23 §3.4)? For the processes older than the daemon: a
    /// later one's exec record says it.
    fn runs_usr(&self, _pid: u32) -> bool {
        false
    }
    /// The canonical form of an absolute path (symlinks and `..` resolved),
    /// or `None` if it cannot be resolved (gone, unreadable). Exec rules
    /// match on this, so `/bin/sh` and `/usr/bin/../bin/bash` cannot dodge a
    /// rule written for `/usr/bin/bash`.
    fn canonical_path(&self, _path: &str) -> Option<String> {
        None
    }
    /// The name of the image a live process runs (review F3; [`exe_name`]);
    /// `None` once it is gone, or when it does not let itself be looked at.
    /// Callers check it is that image here.
    fn exe_link(&self, _pid: u32) -> Option<String> {
        None
    }
    /// The program of `/usr/bin` that may be the file `id` names, by its inode
    /// alone. No process is asked for it. Callers check it is that file.
    fn program_of(&self, _id: &FileId) -> Option<String> {
        None
    }
    /// Once so many programs do not let themselves be looked at that no other
    /// is looked at either: those that are known.
    fn stuck(&self) -> Option<Vec<u32>> {
        None
    }
    /// Whether `path`, followed here, is the file `id` names: the same
    /// `FileId`, or on overlayfs the same inode -- `statx` reports another
    /// device there than the kernel's (S5 §1 spike row f).
    fn is_file(&self, _path: &str, _id: &sentinel_common::wire::FileId) -> bool {
        false
    }
    /// Whether `path`, followed here, is on the filesystem `fs` -- on
    /// overlayfs any file of one, as `statx` reports another device there.
    /// For a check record, which carries the image's filesystem only.
    fn is_on(&self, _path: &str, _fs: &sentinel_common::wire::FsId) -> bool {
        false
    }
}

/// The cgroup v2 (unified-hierarchy) line out of the full contents of
/// `/proc/<pid>/cgroup` -- the one line starting `0::`. This project is
/// cgroup-v2-only by design (`sentinel-ebpf`'s `guard.rs` keys off
/// `bpf_get_current_cgroup_id()`'s v2 id). On a hybrid host that still has
/// legacy v1 controllers mounted, earlier lines look like
/// `7:memory:/user.slice`: no `::` in them at all. Blindly taking the
/// first line (rather than picking out the `0::` one) would hand a v1
/// line to `rsplit("::")`, which returns the whole line unchanged -- a
/// bogus path that silently resolves to nothing. Returns `""` when there
/// is no `0::` line (not a cgroup v2 host, or the file was empty):
/// callers must treat that as "unknown", not fall back to the root path.
pub fn cgroup_v2_line(contents: &str) -> &str {
    // Not `lines`, which takes a carriage return for a part of the line's end:
    // a cgroup may be called `x\r`.
    contents
        .split('\n')
        .find(|l| l.starts_with("0::"))
        .unwrap_or("")
}

/// The systemd unit is the last unit-like component of the cgroup v2 path,
/// read out of the full contents of `/proc/<pid>/cgroup`.
pub fn unit_from_cgroup(contents: &str) -> String {
    let path = cgroup_v2_line(contents).strip_prefix("0::").unwrap_or("");
    path.rsplit('/')
        .find(|c| unit_like(c))
        .unwrap_or("")
        .to_string()
}

fn unit_like(c: &str) -> bool {
    [".service", ".scope", ".slice", ".socket", ".mount"]
        .iter()
        .any(|s| c.ends_with(s))
}

/// Whether `unit_from_cgroup` names a unit of the system manager (PID 1), and so one
/// `never_act_on` may exempt (code scanning alert #1). PID 1 names the slices and the
/// first unit below them; everything under that unit is the unit's own cgroup tree --
/// delegated to a user's manager under `user@<uid>.service`, or to a container -- and
/// whoever owns it names what is in it, `systemd-evil.service` included. So the unit
/// must be the first non-slice unit on the path, with no unit-like component below it.
pub fn system_unit_from_cgroup(contents: &str) -> bool {
    let Some(path) = cgroup_v2_line(contents).strip_prefix("0::") else {
        return false;
    };
    let units: Vec<&str> = path.split('/').filter(|c| unit_like(c)).collect();
    match units.iter().position(|c| !c.ends_with(".slice")) {
        Some(i) => i == units.len() - 1,
        None => false,
    }
}

/// Field 22 of a `/proc/<pid>/stat` line, `starttime`: clock ticks after boot.
/// The command name (field 2) is any user's choice, parentheses and spaces
/// included, so the fields are counted from the last `)`.
pub fn start_ticks_from_stat(stat: &str) -> Option<u64> {
    let (_, rest) = stat.rsplit_once(')')?;
    // `rest` starts at field 3, `state`.
    rest.split_whitespace().nth(22 - 3)?.parse().ok()
}

/// What `/proc/<pid>/status` says of `field`. The kernel answers this file at
/// once, whatever the process does; `stat` waits for an `execve` of it to end.
pub fn status_field<'a>(status: &'a str, field: &str) -> Option<&'a str> {
    let of = |l: &'a str| l.strip_prefix(field)?.strip_prefix(':');
    status.lines().find_map(of).map(str::trim)
}

fn status_of(pid: u32, tid: u32) -> Option<String> {
    names::read(format!("/proc/{pid}/task/{tid}/status")).ok()
}

/// The process that the thread `tid` is one of.
pub fn process_of(tid: u32) -> Option<u32> {
    let status = names::read(format!("/proc/{tid}/status")).ok()?;
    status_field(&status, "Tgid")?.parse().ok()
}

/// The threads of `pid`, the main one first.
pub fn threads_of(pid: u32) -> Vec<u32> {
    let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return Vec::new();
    };
    let number = |e: std::fs::DirEntry| e.file_name().to_str()?.parse().ok();
    let mut tids: Vec<u32> = dir.flatten().filter_map(number).collect();
    tids.sort_unstable_by_key(|t| (*t != pid, *t));
    tids
}

/// A thread of `pid` that runs: the main one, or another when a program has
/// ended that one and goes on. A main thread that has ended stands for its
/// process in name only: it stays behind in the cgroup it was in, and has no
/// files any more. `None` when the process is gone.
pub fn living_thread(pid: u32) -> Option<u32> {
    let ended = |tid: u32| {
        status_of(pid, tid)
            .as_deref()
            .and_then(|s| status_field(s, "State"))
            .is_none_or(|s| s.starts_with(['Z', 'X']))
    };
    if !ended(pid) {
        return Some(pid);
    }
    threads_of(pid).into_iter().skip(1).find(|t| !ended(*t))
}

/// `/proc/<pid>/cmdline` is NUL-separated; join with spaces.
///
/// Known lossy edge case, left as-is: a NUL or empty `argv[0]` (a known
/// process-identity-spoofing trick) collapses indistinguishably into
/// whatever argv would look like without it, since empty elements are
/// filtered out below. Acceptable here because `argv` is a display and
/// glob-match string, not an identity field -- `Proc.exe` carries that.
pub fn argv_from_cmdline(raw: &[u8]) -> String {
    names::text_of(raw)
        .split('\0')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The libraries an environment asks the dynamic loader to load into the
/// process (S5 §3.2): every entry of `LD_PRELOAD=` (separated by spaces or
/// colons) and of `LD_AUDIT=` (colons), in order. The variable is matched
/// at the start of a NUL-separated entry only. Every occurrence of a
/// variable counts (review F2): ld.so takes the last `LD_PRELOAD` and every
/// `LD_AUDIT`, so reading them all never misses what it loads, and a
/// duplicate is suspicious in itself.
pub fn ld_libraries(env: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for e in env.split(|b| *b == 0) {
        let (val, seps): (&[u8], &[u8]) = if let Some(v) = e.strip_prefix(b"LD_PRELOAD=") {
            (v, b" :")
        } else if let Some(v) = e.strip_prefix(b"LD_AUDIT=") {
            (v, b":")
        } else {
            continue;
        };
        out.extend(
            val.split(|b| seps.contains(b))
                .filter(|l| !l.is_empty())
                .map(names::text_of),
        );
    }
    out
}

/// The directories of every `LD_LIBRARY_PATH` in the environment, in order
/// (review F2: ld.so searches the last one, the first was read); an empty
/// entry is the current directory.
pub fn ld_search_dirs(env: &[u8]) -> Vec<String> {
    env.split(|b| *b == 0)
        .filter_map(|e| e.strip_prefix(b"LD_LIBRARY_PATH="))
        .flat_map(|v| v.split(|b| *b == b':' || *b == b';'))
        .map(names::text_of)
        .collect()
}

/// Is `p` an absolute path under `/usr/` once `.` and `..` are resolved
/// lexically (the generation's read-only `/usr`: nothing can be planted
/// there)? `$ORIGIN` never is: it expands to the program's directory, any
/// number of components (`/` included), so a `..` after it cannot be
/// counted. `$LIB` and `$PLATFORM` are one component each.
fn under_usr(p: &str) -> bool {
    if !p.starts_with('/') || p.contains("$ORIGIN") || p.contains("${ORIGIN}") {
        return false;
    }
    let mut parts: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    parts.len() >= 2 && parts[0] == "usr"
}

/// Does an environment make the dynamic loader load a library from outside
/// `/usr` (S5 §3.2, `env_ld`)? A name with a `/` does unless it is under
/// `/usr/` (a relative or `$ORIGIN` name does); a bare name is searched
/// for, so it does when a directory of any `LD_LIBRARY_PATH` lies outside
/// `/usr`.
/// `LD_LIBRARY_PATH` alone loads nothing. fakeroot, gamemode and MangoHud
/// preload from `/usr`: quiet. The input is any NUL-separated environment
/// block: the exec-commit record's window of `LD_*` entries (S5 §3.2).
pub fn ld_outside_usr(env: &[u8]) -> bool {
    let libs = ld_libraries(env);
    if libs.is_empty() {
        return false;
    }
    let search_outside = ld_search_dirs(env)
        .iter()
        .any(|d| !under_usr(&format!("{d}/x")));
    libs.iter().any(|l| {
        if l.contains('/') {
            !under_usr(l)
        } else {
            search_outside
        }
    })
}

/// The name, here, of the image `pid` runs; `None` once it is gone (code
/// scanning alert #87). `/proc/<pid>/exe` shows the path through the mount
/// the process reached the image by: in a mount namespace of its own, a
/// bind mount gives `/usr/bin/bash` any name, a path here that is another
/// file, a symlink to it, or nothing. That name stands when, canonical
/// here, it is the image; otherwise the image's own name here, found by its
/// file handle (`fileid::own_name`); failing both, the name shown, which a
/// caller that checks the image's identity refuses.
pub fn exe_name(pid: u32) -> Option<String> {
    vouched_exe_name(pid).map(|(name, _)| name)
}

/// [`exe_name`], and whether the name is the image's here (not only shown).
fn vouched_exe_name(pid: u32) -> Option<(String, bool)> {
    use std::os::fd::AsFd;
    let (link, shown) = exe_link_of(pid)?;
    let named = fileid::open_path(std::path::Path::new(&link))
        .ok()
        .and_then(|fd| {
            let vouched = |p: &std::path::Path| {
                let there = fileid::open_named(p).ok()?;
                let name = fileid::path_of(there.as_fd()).ok()?;
                fileid::same_file(fd.as_fd(), &name).then_some(name)
            };
            vouched(&shown).or_else(|| {
                fileid::own_name(fd.as_fd())
                    .ok()
                    .flatten()
                    .and_then(|p| vouched(&p))
            })
        });
    let vouched = named.is_some();
    let name = named.unwrap_or(shown);
    Some((names::text_of(name.as_os_str().as_encoded_bytes()), vouched))
}

/// The filesystem `/usr` is on, read once: the booted generation's does not
/// change while it runs.
fn usr_fs() -> Option<sentinel_common::wire::FsId> {
    static USR: std::sync::OnceLock<Option<sentinel_common::wire::FsId>> =
        std::sync::OnceLock::new();
    *USR.get_or_init(|| {
        sentinel_sys::fileid::of_path(std::path::Path::new("/usr"))
            .ok()
            .map(|id| id.fs())
    })
}

/// The programs of `/usr/bin` by their inode, read once: the booted
/// generation's do not change while it runs. Of two names of one file, the
/// first.
fn usr_programs() -> &'static HashMap<u64, String> {
    static PROGRAMS: std::sync::OnceLock<HashMap<u64, String>> = std::sync::OnceLock::new();
    PROGRAMS.get_or_init(|| programs_in("/usr/bin"))
}

fn programs_in(dir: &str) -> HashMap<u64, String> {
    use std::os::unix::fs::DirEntryExt;
    let mut out = HashMap::new();
    for ent in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if !ent.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let name = names::text_of(ent.path().as_os_str().as_encoded_bytes());
        let kept = out.entry(ent.ino()).or_insert_with(|| name.clone());
        if name < *kept {
            *kept = name;
        }
    }
    out
}

/// The `exe` link of `pid` that reads, and what it shows. Once the thread
/// group leader of a multithreaded process has exited, its
/// `/proc/<pid>/exe` no longer resolves while the other threads run on
/// (code scanning alert #94); every thread shares the image, so the first
/// `/proc/<pid>/task/<tid>/exe` that resolves names it. `None` when no
/// thread's does: a kernel thread, or a process gone.
fn exe_link_of(pid: u32) -> Option<(String, std::path::PathBuf)> {
    let link = format!("/proc/{pid}/exe");
    if let Ok(shown) = std::fs::read_link(&link) {
        return Some((link, shown));
    }
    let mut tids: Vec<u32> = std::fs::read_dir(format!("/proc/{pid}/task"))
        .ok()?
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .filter(|t| *t != pid)
        .collect();
    tids.sort_unstable();
    tids.into_iter().find_map(|t| {
        let link = format!("/proc/{pid}/task/{t}/exe");
        let shown = std::fs::read_link(&link).ok()?;
        Some((link, shown))
    })
}

/// Most bytes of `/proc/<pid>/cmdline` an entry keeps (code scanning alert
/// #76): a page, what the file itself returned before Linux 4.2. A process
/// may rewrite its argument area to megabytes after its exec, and a fork
/// copies its parent's entry, so an unread tail is what keeps the table's
/// entries, tombstones among them, a few KiB each. An exec's own record
/// carries 256 bytes.
pub const MAX_PROC_ARGV: u64 = 4096;

/// The first `cap` bytes of the file at `path`; `None` if it cannot be read.
fn read_capped(path: &std::path::Path, cap: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut buf = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(cap)
        .read_to_end(&mut buf)
        .ok()?;
    Some(buf)
}

/// The kernel's id of this boot; empty when it cannot be read.
pub fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// The real `/proc`.
#[derive(Default)]
pub struct RealProc;

impl ProcSource for RealProc {
    fn start_boot_ns(&self, pid: u32) -> Option<u64> {
        let stat = move || names::read(format!("/proc/{pid}/stat")).ok();
        let ticks = start_ticks_from_stat(&STATE.ask(pid, stat)??)?;
        // SAFETY: sysconf has no preconditions.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        let hz = u64::try_from(hz).ok().filter(|h| *h > 0)?;
        Some(ticks.saturating_mul(1_000_000_000 / hz))
    }
    fn read(&self, pid: u32) -> Option<Proc> {
        use std::os::unix::fs::MetadataExt;
        let status = names::read(format!("/proc/{pid}/status")).ok()?;
        let number = |field: &str| {
            // "Uid:\treal\teffective\tsaved\tfs"
            let first = status_field(&status, field)?.split_whitespace().next()?;
            first.parse::<u32>().ok()
        };
        let ppid = number("PPid").unwrap_or(0);
        let uid = number("Uid").unwrap_or(0);
        let cgroup_file = names::read(format!("/proc/{pid}/cgroup")).unwrap_or_default();
        let unit = unit_from_cgroup(&cgroup_file);
        let system_unit = system_unit_from_cgroup(&cgroup_file);
        // The cgroup id is the inode of the cgroup directory, which is what
        // bpf_get_current_cgroup_id() returns on the kernel side -- but
        // only for the cgroup v2 (unified-hierarchy) line. `cgroup_v2_line`
        // is what finds that line rather than just taking the first one.
        let v2_line = cgroup_v2_line(&cgroup_file);
        let cgroup_id = if v2_line.is_empty() {
            // Not a cgroup v2 host (or /proc/<pid>/cgroup was unreadable):
            // there is no unified-hierarchy path to resolve, and the eBPF
            // side only ever reports a v2 id, so there is nothing to
            // compare against. This 0 is a deliberate "unknown", not an
            // accidental fallback from a bad path string.
            0
        } else {
            let rel = v2_line.strip_prefix("0::").unwrap_or("/");
            std::fs::metadata(names::path_of(&format!("/sys/fs/cgroup{rel}")))
                .map(|m| m.ino())
                .unwrap_or(0)
        };
        Some(Proc {
            pid,
            ppid,
            uid,
            unit,
            system_unit,
            cgroup_id,
            kthread: number("Kthread") == Some(1),
            ..Proc::default()
        })
    }

    fn runs_usr(&self, pid: u32) -> bool {
        // The name is the image's own here, under `/usr`, and on `/usr`'s
        // filesystem: something mounted below `/usr` is not the generation's.
        let name = STATE.ask(pid, move || vouched_exe_name(pid));
        name.flatten().is_some_and(|(exe, vouched)| {
            vouched && exe.starts_with("/usr/") && usr_fs().is_some_and(|fs| self.is_on(&exe, &fs))
        })
    }

    fn pids(&self) -> Vec<u32> {
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir("/proc") {
            for ent in rd.flatten() {
                if let Ok(pid) = ent.file_name().to_string_lossy().parse::<u32>() {
                    out.push(pid);
                }
            }
        }
        out.sort_unstable();
        out
    }

    fn argv(&self, pid: u32) -> String {
        let line = move || {
            let path = format!("/proc/{pid}/cmdline");
            read_capped(path.as_ref(), MAX_PROC_ARGV)
        };
        let line = MEMORY.ask(pid, line).flatten();
        argv_from_cmdline(&line.unwrap_or_default())
    }

    fn ppid(&self, pid: u32) -> Option<u32> {
        let status = names::read(format!("/proc/{pid}/status")).ok()?;
        status_field(&status, "PPid")?.parse().ok()
    }

    fn canonical_path(&self, path: &str) -> Option<String> {
        let path = names::path_of(path);
        match canonical(&path, fileid::open_at_once) {
            Err(e) if takes_time(&e) => PATHS
                .run(PATIENCE, move || canonical(&path, fileid::open_path).ok())
                .flatten(),
            found => found.ok(),
        }
    }

    fn exe_link(&self, pid: u32) -> Option<String> {
        STATE.ask(pid, move || exe_name(pid)).flatten()
    }

    fn program_of(&self, id: &FileId) -> Option<String> {
        usr_programs().get(&id.ino).cloned()
    }

    fn stuck(&self) -> Option<Vec<u32>> {
        STATE.stuck()
    }

    fn is_file(&self, path: &str, id: &sentinel_common::wire::FileId) -> bool {
        let same = |f: &FileId| *f == *id;
        let on_overlay = |f: &FileId| f.ino == id.ino && id.kind == FILE_ID_DEV;
        names_one(path, same, on_overlay)
    }

    fn is_on(&self, path: &str, fs: &sentinel_common::wire::FsId) -> bool {
        let same = |f: &FileId| f.fs() == *fs;
        let on_overlay = |_: &FileId| fs.kind == FILE_ID_DEV;
        names_one(path, same, on_overlay)
    }
}

/// The canonical name of the file at `path`, which `open` opens.
fn canonical(
    path: &std::path::Path,
    open: impl Fn(&std::path::Path) -> std::io::Result<std::os::fd::OwnedFd>,
) -> std::io::Result<String> {
    use std::os::fd::AsFd;
    let name = fileid::path_of(open(path)?.as_fd())?;
    Ok(names::text_of(name.as_os_str().as_encoded_bytes()))
}

/// Whether [`fileid::open_at_once`] failed for want of time: the path leads to
/// what the kernel does not have at hand, or through a process.
fn takes_time(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EAGAIN | libc::ELOOP))
}

/// Whether the file at `path` is the `same`, or on overlayfs, whose identities
/// are not the kernel's, one that may be it. Not when it cannot be looked at
/// in time.
fn names_one(
    path: &str,
    same: impl Fn(&FileId) -> bool,
    on_overlay: impl Fn(&FileId) -> bool,
) -> bool {
    use std::os::fd::{AsFd, OwnedFd};
    let look = |fd: std::io::Result<OwnedFd>| {
        let fd = fd?;
        let id = fileid::of_fd(fd.as_fd())?;
        Ok::<_, std::io::Error>((fd, id))
    };
    let path = names::path_of(path);
    let found = match look(fileid::open_at_once(&path)) {
        Err(e) if takes_time(&e) => {
            let later = move || look(fileid::open_named(&path)).ok();
            PATHS.run(PATIENCE, later).flatten()
        }
        found => found.ok(),
    };
    let Some((fd, id)) = found else {
        return false;
    };
    let overlay = move || fileid::is_overlayfs(fd.as_fd()).unwrap_or(false);
    same(&id) || (on_overlay(&id) && PATHS.run(PATIENCE, overlay) == Some(true))
}

/// A `ProcSource` built from literals, for tests.
#[derive(Default)]
pub struct FakeProc {
    pub procs: HashMap<u32, Proc>,
    /// Spelling -> canonical path, for `canonical_path`.
    pub canonical: HashMap<String, String>,
    /// pid -> what `/proc/<pid>/exe` shows, for `exe_link`.
    pub exes: HashMap<u32, String>,
    /// path -> the file it names, for `is_file`.
    pub files: HashMap<String, sentinel_common::wire::FileId>,
    /// inode -> the program of `/usr/bin` with it, for `program_of`.
    pub programs: HashMap<u64, String>,
    /// For `stuck`.
    pub stuck: Option<Vec<u32>>,
    /// pid -> when it started, for `start_boot_ns`.
    pub starts: HashMap<u32, u64>,
    /// The pids that run a file of `/usr`, for `runs_usr`.
    pub usr: std::collections::HashSet<u32>,
}

impl FakeProc {
    pub fn add(&mut self, p: Proc) {
        self.procs.insert(p.pid, p);
    }
}

impl ProcSource for FakeProc {
    fn read(&self, pid: u32) -> Option<Proc> {
        let p = self.procs.get(&pid)?.clone();
        Some(Proc {
            argv: String::new(),
            ..p
        })
    }
    fn argv(&self, pid: u32) -> String {
        self.procs
            .get(&pid)
            .map_or_else(String::new, |p| p.argv.clone())
    }
    fn pids(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self.procs.keys().copied().collect();
        v.sort_unstable();
        v
    }
    fn canonical_path(&self, path: &str) -> Option<String> {
        self.canonical.get(path).cloned()
    }
    fn exe_link(&self, pid: u32) -> Option<String> {
        self.exes.get(&pid).cloned()
    }
    fn program_of(&self, id: &FileId) -> Option<String> {
        self.programs.get(&id.ino).cloned()
    }
    fn stuck(&self) -> Option<Vec<u32>> {
        self.stuck.clone()
    }
    fn runs_usr(&self, pid: u32) -> bool {
        self.usr.contains(&pid)
    }
    fn is_file(&self, path: &str, id: &sentinel_common::wire::FileId) -> bool {
        self.files.get(path) == Some(id)
    }
    fn is_on(&self, path: &str, fs: &sentinel_common::wire::FsId) -> bool {
        self.files.get(path).map(|f| f.fs()) == Some(*fs)
    }
    fn start_boot_ns(&self, pid: u32) -> Option<u64> {
        self.starts.get(&pid).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_start_time_is_field_22_counted_past_the_command_name() {
        let tail = "S 1 2 2 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 98765 1000 50";
        for comm in [
            "bash",
            "a) b (c",
            "x)",
            ") 7 7 7 7 7 7 7 7 7 7 7 7 7 7 7 7 7 7 7 7 (",
        ] {
            let line = format!("4242 ({comm}) {tail}\n");
            assert_eq!(start_ticks_from_stat(&line), Some(98765), "{line}");
        }
        assert_eq!(start_ticks_from_stat("4242 (bash) S 1 2"), None);
        assert_eq!(start_ticks_from_stat(""), None);
    }

    /// This process started after boot and before now, on the clock the
    /// kernel's events are compared to.
    #[test]
    fn our_own_start_is_read_on_the_boot_clock() {
        let start = RealProc
            .start_boot_ns(std::process::id())
            .expect("our own stat is readable");
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: a valid out-pointer.
        unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
        let now = ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64;
        assert!(start > 0 && start <= now, "start {start}, now {now}");
        assert!(now - start < 3_600_000_000_000, "started within the hour");
    }

    #[test]
    fn unit_is_the_last_unit_like_component() {
        assert_eq!(
            unit_from_cgroup("0::/user.slice/user-1000.slice/session-2.scope"),
            "session-2.scope"
        );
        assert_eq!(
            unit_from_cgroup("0::/system.slice/sshd.service"),
            "sshd.service"
        );
        assert_eq!(
            unit_from_cgroup("0::/system.slice/system-getty.slice/getty@tty1.service"),
            "getty@tty1.service"
        );
        assert_eq!(unit_from_cgroup("0::/"), "");
        assert_eq!(unit_from_cgroup(""), "");
    }

    /// Code scanning alert #1: a unit below a delegated one is named by whoever owns the
    /// delegation -- a user, under `user@<uid>.service` -- so it is no unit of PID 1.
    #[test]
    fn only_a_unit_of_the_system_manager_is_a_system_unit() {
        for (path, want) in [
            ("0::/system.slice/systemd-journald.service", true),
            ("0::/system.slice/system-getty.slice/getty@tty1.service", true),
            ("0::/user.slice/user-1000.slice/session-2.scope", true),
            ("0::/system.slice/docker-abc.scope", true),
            // A delegated unit's own processes, in a cgroup of its own naming.
            ("0::/system.slice/systemd-nspawn@c.service/supervisor", true),
            // Named by the user's manager, or by a container's.
            (
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/systemd-evil.service",
                false,
            ),
            ("0::/user.slice/user-1000.slice/user@1000.service/init.scope", false),
            (
                "0::/system.slice/systemd-nspawn@c.service/payload/system.slice/systemd-logind.service",
                false,
            ),
            // No unit at all.
            ("0::/user.slice", false),
            ("0::/", false),
            ("", false),
            ("12:pids:/system.slice/sshd.service\n", false),
        ] {
            assert_eq!(system_unit_from_cgroup(path), want, "{path}");
        }
    }

    #[test]
    fn a_long_cmdline_is_read_up_to_the_cap() {
        // Code scanning alert #76: what one entry can hold bounds what the
        // table's tombstones can.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cmdline");
        std::fs::write(&path, vec![b'a'; 3 * MAX_PROC_ARGV as usize]).unwrap();
        let got = read_capped(&path, MAX_PROC_ARGV).unwrap();
        assert_eq!(got.len(), MAX_PROC_ARGV as usize);
        std::fs::write(&path, b"bash\0-i\0").unwrap();
        assert_eq!(read_capped(&path, MAX_PROC_ARGV).unwrap(), b"bash\0-i\0");
        assert!(read_capped(&dir.path().join("gone"), MAX_PROC_ARGV).is_none());
    }

    #[test]
    fn argv_joins_nul_separated_cmdline() {
        assert_eq!(argv_from_cmdline(b"bash\0-i\0"), "bash -i");
        assert_eq!(argv_from_cmdline(b"/usr/bin/true\0"), "/usr/bin/true");
        assert_eq!(argv_from_cmdline(b""), "");
    }

    #[test]
    fn a_preload_or_audit_library_outside_usr_is_env_ld() {
        assert!(ld_outside_usr(b"PATH=/usr/bin\0LD_PRELOAD=/tmp/x.so\0"));
        assert!(ld_outside_usr(b"LD_AUDIT=/home/u/a.so\0"));
        assert!(
            ld_outside_usr(b"LD_PRELOAD=/usr/lib/a.so /tmp/b.so\0"),
            "the second"
        );
        assert!(
            ld_outside_usr(b"LD_PRELOAD=/usr/lib/a.so:./b.so\0"),
            "relative"
        );
        assert!(ld_outside_usr(b"LD_PRELOAD=$ORIGIN/x.so\0"));
        assert!(
            ld_outside_usr(b"LD_PRELOAD=/usr/../tmp/x.so\0"),
            "resolved lexically"
        );
        assert!(
            ld_outside_usr(b"LD_LIBRARY_PATH=/tmp/l\0LD_PRELOAD=libx.so\0"),
            "a bare name searched for outside /usr"
        );
    }

    #[test]
    fn what_fakeroot_gamemode_and_mangohud_set_is_quiet() {
        assert!(!ld_outside_usr(
            b"LD_LIBRARY_PATH=/usr/lib/libfakeroot:/usr/lib64/libfakeroot\0LD_PRELOAD=libfakeroot.so\0"
        ));
        assert!(!ld_outside_usr(b"LD_PRELOAD=libgamemodeauto.so.0\0"));
        assert!(!ld_outside_usr(
            b"LD_PRELOAD=/usr/$LIB/mangohud/libMangoHud_shim.so\0"
        ));
        assert!(
            !ld_outside_usr(b"LD_LIBRARY_PATH=/tmp\0"),
            "a search path alone loads nothing"
        );
        assert!(!ld_outside_usr(b"PATH=/usr/bin\0HOME=/root\0"));
        // The variable name, at the start of an entry, never inside a value.
        assert!(!ld_outside_usr(b"NOTE=see LD_PRELOAD=/tmp/x docs\0"));
        assert!(!ld_outside_usr(b"MY_LD_PRELOAD=/tmp/x.so\0"));
    }

    #[test]
    fn the_libraries_are_split_as_the_loader_splits_them() {
        assert_eq!(
            ld_libraries(b"LD_PRELOAD=a.so b.so:c.so\0LD_AUDIT=d.so:e.so\0X=1\0"),
            vec!["a.so", "b.so", "c.so", "d.so", "e.so"]
        );
        assert!(ld_libraries(b"LD_PRELOAD=\0").is_empty());
    }

    // Review F2: ld.so takes the LAST LD_LIBRARY_PATH and LD_PRELOAD (and
    // every LD_AUDIT); the first was read. Every occurrence counts now.
    #[test]
    fn a_duplicate_search_path_counts_whichever_comes_last() {
        assert!(
            ld_outside_usr(
                b"LD_LIBRARY_PATH=/usr/lib\0LD_LIBRARY_PATH=/run/s3p/lib\0LD_PRELOAD=libs3probe.so\0"
            ),
            "the review's repro: ld.so searches the last one"
        );
        assert!(
            ld_outside_usr(
                b"LD_LIBRARY_PATH=/run/s3p/lib\0LD_LIBRARY_PATH=/usr/lib\0LD_PRELOAD=libs3probe.so\0"
            ),
            "the other order: a duplicate counts whichever way round"
        );
        assert!(!ld_outside_usr(
            b"LD_LIBRARY_PATH=/usr/lib\0LD_LIBRARY_PATH=/usr/lib64\0LD_PRELOAD=libx.so\0"
        ));
        assert_eq!(
            ld_search_dirs(b"LD_LIBRARY_PATH=/a:/b\0X=1\0LD_LIBRARY_PATH=/c;/d\0"),
            vec!["/a", "/b", "/c", "/d"]
        );
        assert!(ld_search_dirs(b"PATH=/usr/bin\0").is_empty());
    }

    #[test]
    fn a_duplicate_preload_or_audit_counts_every_occurrence() {
        for env in [
            &b"LD_PRELOAD=/usr/lib/a.so\0LD_PRELOAD=/tmp/b.so\0"[..],
            b"LD_PRELOAD=/tmp/b.so\0LD_PRELOAD=/usr/lib/a.so\0",
            b"LD_AUDIT=/usr/lib/a.so\0LD_AUDIT=/tmp/b.so\0",
            b"LD_AUDIT=/tmp/b.so\0LD_AUDIT=/usr/lib/a.so\0",
        ] {
            assert!(ld_outside_usr(env), "{}", String::from_utf8_lossy(env));
        }
        assert!(!ld_outside_usr(
            b"LD_PRELOAD=/usr/lib/a.so\0LD_PRELOAD=/usr/lib/b.so\0"
        ));
    }

    #[test]
    fn dots_are_resolved_before_a_path_is_judged() {
        for (env, outside) in [
            (&b"LD_PRELOAD=/usr/../tmp/x.so\0"[..], true),
            (b"LD_PRELOAD=/usr/lib/../../tmp/x.so\0", true),
            (b"LD_PRELOAD=/usr/lib/../../usr/lib/x.so\0", false),
            (b"LD_PRELOAD=//usr/./lib//x.so\0", false),
            (b"LD_PRELOAD=/../usr/lib/x.so\0", false),
            (b"LD_PRELOAD=/usr\0", true),
            (
                b"LD_LIBRARY_PATH=/usr/lib/../../tmp\0LD_PRELOAD=libx.so\0",
                true,
            ),
            (
                b"LD_LIBRARY_PATH=/usr/lib/./x/..\0LD_PRELOAD=libx.so\0",
                false,
            ),
        ] {
            assert_eq!(
                ld_outside_usr(env),
                outside,
                "{}",
                String::from_utf8_lossy(env)
            );
        }
    }

    #[test]
    fn an_origin_token_is_never_under_usr() {
        // $ORIGIN expands to the program's directory -- any number of
        // components, "/" included -- so `..` after it cannot be counted.
        for env in [
            &b"LD_PRELOAD=/usr/lib/$ORIGIN/../../tmp/x.so\0"[..],
            b"LD_PRELOAD=/usr/lib/${ORIGIN}/x.so\0",
            b"LD_LIBRARY_PATH=/usr/$ORIGIN\0LD_PRELOAD=libx.so\0",
        ] {
            assert!(ld_outside_usr(env), "{}", String::from_utf8_lossy(env));
        }
        // $LIB and $PLATFORM are one component each: MangoHud stays quiet.
        assert!(!ld_outside_usr(b"LD_PRELOAD=/usr/${LIB}/mangohud/x.so\0"));
        assert!(!ld_outside_usr(b"LD_PRELOAD=/usr/lib/$PLATFORM/x.so\0"));
    }

    #[test]
    fn fake_proc_answers_every_field() {
        let mut p = FakeProc::default();
        p.add(Proc {
            pid: 4242,
            ppid: 4100,
            exe: "/usr/bin/bash".to_string(),
            argv: "bash -i".to_string(),
            uid: 1000,
            unit: "session-2.scope".to_string(),
            system_unit: true,
            cgroup_id: 77,
            ..Proc::default()
        });
        assert_eq!(p.read(4242).unwrap().exe, "/usr/bin/bash");
        assert!(p.read(9999).is_none());
        assert_eq!(p.pids(), vec![4242]);
    }

    /// Spec 2026-12-23 §3.4, for a process older than the daemon.
    #[test]
    fn a_running_program_is_the_systems_by_its_file() {
        let sleep = std::fs::canonicalize("/usr/bin/sleep").expect("coreutils");
        let mut child = std::process::Command::new(&sleep)
            .arg("30")
            .spawn()
            .expect("sleep starts");
        // The kernel lets `spawn` return a moment before it puts the new image
        // in place, and /proc shows this test's until then.
        let begun = std::time::Instant::now();
        while exe_name(child.id()).as_deref() != sleep.to_str()
            && begun.elapsed() < std::time::Duration::from_secs(10)
        {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let system = RealProc.runs_usr(child.id());
        let _ = child.kill();
        let _ = child.wait();
        assert!(system, "{}", sleep.display());
        assert!(
            !RealProc.runs_usr(std::process::id()),
            "this test, built in the workspace"
        );
        assert!(!RealProc.runs_usr(u32::MAX), "no such process");
    }

    #[test]
    fn a_boot_has_an_id() {
        let id = boot_id();
        assert_eq!((id.len(), id.matches('-').count()), (36, 4), "{id:?}");
        assert_eq!(id, boot_id());
    }

    #[test]
    fn real_proc_reads_this_process() {
        let me = std::process::id();
        let p = RealProc.read(me).expect("own /proc entry");
        assert_eq!(p.pid, me);
        assert_eq!(p.ppid, std::os::unix::process::parent_id());
        // SAFETY: no arguments, cannot fail.
        assert_eq!(p.uid, unsafe { libc::getuid() });
        assert!(RealProc.pids().contains(&me));
        // What waits for the process is asked for by itself.
        assert_eq!((p.exe, p.argv), (String::new(), String::new()));
        let exe = std::fs::canonicalize("/proc/self/exe").unwrap();
        assert_eq!(RealProc.exe_link(me).as_deref(), exe.to_str());
        let argv: Vec<String> = std::env::args().collect();
        assert_eq!(RealProc.argv(me), argv.join(" "));
    }

    /// A process calls itself what it likes, and that need not be text: not even a file name in
    /// Hebrew is, which the kernel cuts at 15 bytes. Unread, it was missing from the table and
    /// from a freeze, and its alerts did not say when it started.
    #[test]
    fn a_process_whose_name_is_no_text_is_read_like_any_other() {
        for name in [c"x\xff", c"שלוםעולם"] {
            // SAFETY: the child makes only system calls, and never returns here.
            let child = unsafe { libc::fork() };
            assert!(child >= 0, "fork");
            if child == 0 {
                // SAFETY: a name that ends in a NUL, as PR_SET_NAME wants it.
                unsafe {
                    libc::prctl(libc::PR_SET_NAME, name.as_ptr());
                    libc::sleep(30);
                    libc::_exit(0)
                }
            }
            let pid = child as u32;
            let begun = std::time::Instant::now();
            let odd = loop {
                let stat = std::fs::read(format!("/proc/{pid}/stat")).unwrap();
                if std::str::from_utf8(&stat).is_err() {
                    break true;
                }
                if begun.elapsed() > std::time::Duration::from_secs(10) {
                    break false;
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            };
            let (read, start) = (RealProc.read(pid), RealProc.start_boot_ns(pid));
            let exe = RealProc.exe_link(pid);
            // SAFETY: our own child, killed and reaped.
            unsafe {
                libc::kill(child, libc::SIGKILL);
                libc::waitpid(child, std::ptr::null_mut(), 0);
            }
            assert!(odd, "its name is in there: {name:?}");
            let read = read.expect("its entry");
            assert_eq!(read.ppid, std::process::id());
            assert_eq!(exe, RealProc.exe_link(std::process::id()));
            assert!(
                exe.is_some() && start.is_some(),
                "what it runs, and since when"
            );
        }
    }

    /// The file system says which program an image is, whatever its process does.
    #[test]
    fn the_programs_are_known_by_their_files() {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        std::fs::write(at("m"), b"").unwrap();
        for name in ["z", "b", "x"] {
            std::fs::hard_link(at("m"), at(name)).unwrap();
        }
        std::os::unix::fs::symlink("m", at("a")).unwrap();
        std::fs::create_dir(at("d")).unwrap();
        std::fs::write(at("other"), b"").unwrap();
        let mut found: Vec<String> = programs_in(dir.path().to_str().unwrap())
            .into_values()
            .collect();
        found.sort();
        let text = |name: &str| at(name).to_str().unwrap().to_string();
        assert_eq!(found, [text("b"), text("other")]);
        assert!(programs_in("/nonexistent").is_empty());

        let env = fileid::of_path(std::path::Path::new("/usr/bin/env")).unwrap();
        let name = RealProc.program_of(&env).expect("a program");
        assert!(name.starts_with("/usr/bin/") && RealProc.is_file(&name, &env));
        let nobody = FileId { ino: 1, ..env };
        assert!(!RealProc
            .program_of(&nobody)
            .is_some_and(|p| RealProc.is_file(&p, &env)));
    }

    /// Two names that are no text are two names. Taken for one, a program called `\xff` could
    /// have another file's name put into its alert: that of a link, called as both looked.
    #[test]
    fn a_path_that_is_no_text_names_its_own_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &[u8]| {
            let mut p = dir.path().as_os_str().as_encoded_bytes().to_vec();
            p.push(b'/');
            p.extend_from_slice(name);
            names::text_of(&p)
        };
        let harmless = path(b"harmless");
        std::fs::write(names::path_of(&harmless), "").unwrap();
        for look_alike in ["\u{fffd}", "\u{10f7ff}", "\\xff"] {
            let link = path(look_alike.as_bytes());
            std::os::unix::fs::symlink("harmless", names::path_of(&link)).unwrap();
        }
        let odd = path(b"\xff");
        assert_eq!(RealProc.canonical_path(&odd), None, "it is not there yet");
        std::fs::write(names::path_of(&odd), "").unwrap();
        let canonical = RealProc.canonical_path(&odd).expect("it is there");
        assert!(
            canonical.ends_with(&names::text_of(b"/\xff")),
            "{canonical:?}"
        );
        let id = |p: &str| sentinel_sys::fileid::of_path(&names::path_of(p)).unwrap();
        assert!(RealProc.is_file(&odd, &id(&odd)));
        assert!(!RealProc.is_file(&odd, &id(&harmless)));
        assert!(RealProc.is_on(&odd, &id(&odd).fs()));
        // As a program is told of what was started.
        assert_ne!(argv_from_cmdline(b"\xff\0"), argv_from_cmdline(b"\xfe\0"));
        assert_ne!(
            ld_libraries(b"LD_PRELOAD=/h/\xff.so"),
            ld_libraries(b"LD_PRELOAD=/h/\xfe.so")
        );
    }

    #[test]
    fn a_status_file_is_read_by_its_fields() {
        let status = "Name:\tPPid: 7\nState:\tZ (zombie)\nTgid:\t12\nPPid:\t42\nKthread:\t0\n";
        for (field, want) in [
            ("State", Some("Z (zombie)")),
            ("PPid", Some("42")),
            ("Kthread", Some("0")),
            ("Pid", None),
            ("Tg", None),
        ] {
            assert_eq!(status_field(status, field), want, "{field}");
        }
        let me = std::process::id();
        assert_eq!(RealProc.ppid(me), Some(std::os::unix::process::parent_id()));
        assert_eq!(RealProc.ppid(u32::MAX), None);
    }

    /// Most programs have a main thread that runs. One that ends it goes on in another one.
    #[test]
    fn a_program_without_its_main_thread_still_runs() {
        let me = std::process::id();
        assert_eq!(living_thread(me), Some(me));
        assert_eq!(threads_of(me).first(), Some(&me));
        let other = std::thread::spawn(move || {
            // SAFETY: no arguments, cannot fail.
            let tid = unsafe { libc::gettid() } as u32;
            assert!(tid != me && threads_of(me).contains(&tid));
            assert_eq!(process_of(tid), Some(me));
        });
        other.join().unwrap();
        assert_eq!(living_thread(u32::MAX), None);
        assert_eq!((process_of(u32::MAX), threads_of(u32::MAX)), (None, vec![]));

        let (pid, tid) = headless();
        assert_eq!(living_thread(pid), Some(tid));
        assert_eq!(process_of(tid), Some(pid));
        // SAFETY: a child of this test, not waited for yet.
        unsafe { libc::kill(pid as i32, libc::SIGKILL) };
        while living_thread(pid).is_some() {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert_eq!(threads_of(pid), [pid], "it is dead, and still has a number");
        // SAFETY: as above.
        unsafe { libc::waitpid(pid as i32, std::ptr::null_mut(), 0) };
    }

    /// `kthreadd` is a kernel thread and this process is not (code scanning
    /// alert #94). Skipped where pid 2 is not `kthreadd` (a pid namespace).
    #[test]
    fn real_proc_tells_a_kernel_thread() {
        assert!(
            !RealProc
                .read(std::process::id())
                .expect("own entry")
                .kthread
        );
        let comm = std::fs::read_to_string("/proc/2/comm").unwrap_or_default();
        if comm.trim() == "kthreadd" {
            let k = RealProc.read(2).expect("kthreadd's entry");
            assert!(k.kthread);
            assert_eq!(RealProc.exe_link(2), None, "and it has no image");
        }
    }

    /// A child of this test whose main thread has ended while another one goes on: the two.
    fn headless() -> (u32, u32) {
        extern "C" fn linger(_: *mut libc::c_void) -> *mut libc::c_void {
            // SAFETY: sleep and _exit are async-signal-safe.
            unsafe {
                libc::sleep(30);
                libc::_exit(0)
            }
        }
        // SAFETY: the child calls only pthread_create, which glibc's fork
        // leaves usable, then ends its main thread; it never returns here.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork");
        if child == 0 {
            // SAFETY: a valid out-pointer and a thread entry point.
            unsafe {
                let mut t: libc::pthread_t = 0;
                if libc::pthread_create(&mut t, std::ptr::null(), linger, std::ptr::null_mut()) != 0
                {
                    libc::_exit(1);
                }
                // exit(2) ends this thread only. pthread_exit would unwind
                // through the test's Rust frames, which aborts.
                libc::syscall(libc::SYS_exit, 0);
                libc::_exit(1);
            }
        }
        let pid = child as u32;
        let start = std::time::Instant::now();
        loop {
            match (living_thread(pid), &threads_of(pid)[..]) {
                (Some(lives), [main, other]) if *main == pid && lives == *other => {
                    return (pid, *other)
                }
                _ => assert!(
                    start.elapsed().as_secs() < 10,
                    "it never ended its main thread"
                ),
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// A multithreaded process whose main thread has exited runs on, and
    /// its `/proc/<pid>/exe` no longer resolves; its image is still named,
    /// through a thread that runs (code scanning alert #94).
    #[test]
    fn a_process_whose_leader_exited_is_still_named() {
        let (pid, _) = headless();
        let link = format!("/proc/{pid}/exe");
        let leader_gone = std::fs::read_link(&link).is_err();
        let named = exe_name(pid);
        let read = RealProc.read(pid);
        // SAFETY: our own child, killed and reaped.
        unsafe {
            libc::kill(pid as i32, libc::SIGKILL);
            libc::waitpid(pid as i32, std::ptr::null_mut(), 0);
        }
        assert!(leader_gone, "the leader's exe link went with it");
        let me = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(named.as_deref(), Some(&*me.to_string_lossy()));
        assert!(!read.expect("its entry").kthread);
    }

    // Review finding 2: a hybrid host's legacy v1 cgroup lines
    // (`N:controller:path`) have no "::" at all. Taking the first line
    // blindly would feed one of those to the v2 path logic; selecting the
    // "0::" line explicitly must skip them and find the unified line
    // wherever it sits.
    #[test]
    fn cgroup_v2_line_skips_legacy_v1_lines() {
        let body = "12:pids:/user.slice\n\
                     7:memory:/user.slice/user-1000.slice\n\
                     0::/user.slice/user-1000.slice/session-2.scope\n";
        assert_eq!(
            cgroup_v2_line(body),
            "0::/user.slice/user-1000.slice/session-2.scope"
        );
        assert_eq!(unit_from_cgroup(body), "session-2.scope");
    }

    /// A cgroup's name may end in a carriage return, which `str::lines` drops.
    #[test]
    fn cgroup_v2_line_is_the_whole_line() {
        let body = "7:memory:/\r\n0::/user.slice/x.scope\r\n";
        assert_eq!(cgroup_v2_line(body), "0::/user.slice/x.scope\r");
        assert_eq!(
            unit_from_cgroup(body),
            "user.slice",
            "that is no scope's name"
        );
    }

    #[test]
    fn cgroup_v2_line_is_empty_when_there_is_no_unified_hierarchy_line() {
        assert_eq!(
            cgroup_v2_line("12:pids:/user.slice\n7:memory:/user.slice\n"),
            ""
        );
        assert_eq!(unit_from_cgroup("12:pids:/user.slice\n"), "");
    }

    #[test]
    fn real_proc_canonicalizes_symlinked_and_dotdot_spellings() {
        let dir = std::env::temp_dir().join(format!("sentineld-canon-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("usr/bin")).unwrap();
        std::fs::write(dir.join("usr/bin/bash"), b"").unwrap();
        std::os::unix::fs::symlink("bash", dir.join("usr/bin/sh")).unwrap();
        std::os::unix::fs::symlink("usr/bin", dir.join("bin")).unwrap();
        let real = std::fs::canonicalize(&dir).unwrap();
        let want = real.join("usr/bin/bash").to_string_lossy().into_owned();
        for spelling in ["bin/sh", "bin/bash", "usr/bin/../bin/bash", "usr/bin/sh"] {
            let got = RealProc.canonical_path(&dir.join(spelling).to_string_lossy());
            assert_eq!(got.as_deref(), Some(want.as_str()), "{spelling}");
        }
        assert_eq!(RealProc.canonical_path("/nonexistent/sentineld/x"), None);
        // By way of a process, as a relative path of its is.
        let root = format!("/proc/{}/root{}/bin/sh", std::process::id(), real.display());
        assert_eq!(
            RealProc.canonical_path(&root).as_deref(),
            Some(want.as_str())
        );
        let id = fileid::of_path(&real.join("usr/bin/bash")).unwrap();
        assert!(RealProc.is_file(&want, &id) && RealProc.is_on(&want, &id.fs()));
        assert!(!RealProc.is_file(&root, &id), "a name, not a way there");
        assert!(!RealProc.is_file("/nonexistent/sentineld/x", &id));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
