//! The real [`Kernel`]: loads the embedded object, attaches every program,
//! pins everything under `/sys/fs/bpf/aios-sentinel/` (spec §8.1, §12).

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use crate::kernel::{ActiveSet, Kernel, KernelError, Returned, NHOOKS};
use crate::plan::{apply_tables, ExeOn, TableSink};
use crate::proc::{living_thread, process_of, threads_of};
use sentinel_common::rule::{cidr_slot, fs_key, port_slot, rule_slot, uid_slot, KRule};
use sentinel_common::wire::{CidrEntry, FsId, PortRange};
use sentinel_sys::marks::FileIdKey;
use sentinel_sys::names;

/// Where programs, links and maps are pinned (spec §8.1).
pub const PIN_ROOT: &str = "/sys/fs/bpf/aios-sentinel";

/// Every map the daemon binds, from the S2 ABI and S5 §1.
pub const MAP_NAMES: [&str; 31] = [
    "EVENTS",
    "DROPS",
    "HEARTBEAT",
    "LOCKDOWN_COUNTS",
    "RULES",
    "RULE_COUNT",
    "FILESYSTEMS",
    "CIDRS",
    "PORTS",
    "UID_LITERALS",
    "QUARANTINE",
    "GUARD_IDS",
    "CONFIG",
    "TRUST",
    "SENTINEL_EXE",
    "GUARDED_BPF",
    "GUARDED_MNTPTS",
    "SHUTDOWN_EXE",
    "EXECUTOR_EXE",
    "GUARDED_SYSFILES",
    "BPF_LOADERS",
    "DENY_KFUNCS",
    "ACTIVE_SET",
    "RCU_BARRIER",
    "RCU_INNER",
    "CGROUP_MOVE",
    "LOADER_GEN",
    "HOME_BINDS",
    "COMMITS",
    "DEV_CLASSES",
    "TOLD",
];

/// LSM programs as `(program name, kernel hook name)`. `Lsm::load` takes the
/// **hook** name (§17.7). The trust programs come first: a thread spawned
/// before `task_alloc` is attached would not be the daemon (S5 §1.1). `bpf`
/// is last on purpose: attaching it earlier would make the loader observe
/// its own setup `bpf()` calls; the BPF-object and bpffs guards come just
/// before it (S5 §1.2), and the check of what a `bpf_loaders` executable
/// loads (S5 §1.3).
pub const LSM_PROGRAMS: [(&str, &str); 42] = [
    ("exec_commit", "bprm_committed_creds"),
    ("task_alloc", "task_alloc"),
    ("exec", "bprm_check_security"),
    ("connect", "socket_connect"),
    ("sendmsg", "socket_sendmsg"),
    ("listen", "socket_listen"),
    ("bind", "socket_bind"),
    ("open", "file_open"),
    ("ptrace", "ptrace_access_check"),
    ("module_read", "kernel_read_file"),
    ("module_data", "kernel_load_data"),
    ("module_request", "kernel_module_request"),
    ("signal", "task_kill"),
    ("guard_sigio", "file_send_sigiotask"),
    ("guard_rlimit", "task_setrlimit"),
    ("guard_sched", "task_setscheduler"),
    ("guard_nice", "task_setnice"),
    ("guard_ioprio", "task_setioprio"),
    ("guard_perf", "perf_event_alloc"),
    ("guard_unlink", "inode_unlink"),
    ("guard_rmdir", "inode_rmdir"),
    ("guard_rename", "inode_rename"),
    ("guard_truncate", "path_truncate"),
    ("guard_setattr", "inode_setattr"),
    ("guard_fileattr", "inode_file_setattr"),
    ("guard_setxattr", "inode_setxattr"),
    ("guard_removexattr", "inode_removexattr"),
    ("guard_link", "inode_link"),
    ("guard_mkdir", "inode_mkdir"),
    ("guard_create", "inode_create"),
    ("guard_mknod", "inode_mknod"),
    ("guard_symlink", "inode_symlink"),
    ("guard_bpf_map", "bpf_map"),
    ("guard_bpf_prog", "bpf_prog"),
    ("guard_umount", "sb_umount"),
    ("guard_move_mount", "move_mount"),
    ("guard_sb_mount", "sb_mount"),
    ("guard_prog_load", "bpf_prog_load"),
    ("guard_pivotroot", "sb_pivotroot"),
    ("guard_cgroup_move", "inode_permission"),
    ("guard_cgroup_v1", "sb_set_mnt_opts"),
    ("bpf", "bpf"),
];

/// Programs for hooks that have other parameters on an older kernel, as
/// `(program, the one for the older kernel)`. Only one of the two is loaded: the
/// verifier refuses a program that reads what is no parameter, and one that
/// returns another parameter for the return value so far, as these do on the
/// wrong kernel. It is attached under the name of the first.
pub const OLD_PROGRAMS: [(&str, &str); 6] = [
    // These hooks got the idmap of the mount in 7.4.
    ("guard_cgroup_move", "guard_cgroup_move_old"),
    ("guard_link", "guard_link_old"),
    ("guard_mkdir", "guard_mkdir_old"),
    ("guard_create", "guard_create_old"),
    ("guard_mknod", "guard_mknod_old"),
    ("guard_symlink", "guard_symlink_old"),
];

/// The BTF tracepoints, three programs on each, attached in this order: the
/// kernel can skip the first, and the second then makes the record
/// (`first_to_tell` in the eBPF crate). The third wakes the daemon for it
/// (`emit::wake` there).
const TRACEPOINTS: [([&str; 3], &str); 3] = [
    (["fork", "fork_2", "fork_wake"], "sched_process_fork"),
    (["exit", "exit_2", "exit_wake"], "sched_process_exit"),
    (
        ["process_exec", "process_exec_2", "process_exec_wake"],
        "sched_process_exec",
    ),
];

/// The non-LSM programs: those of `TRACEPOINTS`, the fentry/fexit programs of
/// `TRACING_PROGRAMS`, one tracepoint.
pub const OTHER_PROGRAMS: [&str; 18] = [
    "fork",
    "exit",
    "write_refused",
    "cgroup_move_start",
    "cgroup_move_procs",
    "cgroup_move_threads",
    "cgroup_move_v1_procs",
    "cgroup_move_v1_tasks",
    "memfd",
    "write_refused_open",
    "write_refused_want",
    "process_exec",
    "fork_2",
    "exit_2",
    "process_exec_2",
    "fork_wake",
    "exit_wake",
    "process_exec_wake",
];

/// The fentry/fexit programs as `(program name, kernel function, fexit?)`.
/// `cgroup_move_start` learns which task a write to `cgroup.procs` or
/// `cgroup.threads` moves, for `guard_cgroup_move` to refuse a move of the
/// daemon; the four on the write ops themselves end the move -- on 7.3
/// `cgroup_procs_write_finish` is inlined into cgroup2's (S5 §1.5).
pub const TRACING_PROGRAMS: [(&str, &str, bool); 8] = [
    ("write_refused", "path_openat", true),
    ("cgroup_move_start", "cgroup_procs_write_start", true),
    ("cgroup_move_procs", "cgroup_procs_write", true),
    ("cgroup_move_threads", "cgroup_threads_write", true),
    ("cgroup_move_v1_procs", "cgroup1_procs_write", true),
    ("cgroup_move_v1_tasks", "cgroup1_tasks_write", true),
    // S5 §3.3: a refused write by the refusing mount's identity -- a
    // write-open from vfs_open (do_dentry_open's write access), every other
    // modification from mnt_want_write; the daemon merges a refusal both
    // report. Never mnt_get_write_access: touch_atime asks it on every read
    // of a read-only mount (S5 §4 gauntlet run 1).
    ("write_refused_open", "vfs_open", true),
    ("write_refused_want", "mnt_want_write", true),
];

/// Programs for a kernel that does in another function what a program of
/// `TRACING_PROGRAMS` watches, as `(program, the one in its place, kernel
/// function, fexit?)`. The second is loaded where the kernel has its function,
/// and is attached under the name of the first. Nothing else would tell: the
/// old function is still there, and nothing calls it.
pub const NEW_TRACING_PROGRAMS: [(&str, &str, &str, bool); 1] = [
    // 7.4 opens the file a path leads to with `vfs_open_consume`.
    (
        "write_refused_open",
        "write_refused_consume",
        "vfs_open_consume",
        false,
    ),
];

/// What to load for `(program, kernel function, fexit?)` on a kernel that `has`
/// a function: the same, or what `NEW_TRACING_PROGRAMS` has in its place.
fn tracing_program(
    (name, func, exit): (&'static str, &'static str, bool),
    has: impl Fn(&str) -> bool,
) -> (&'static str, &'static str, bool) {
    NEW_TRACING_PROGRAMS
        .iter()
        .find(|(old, _, func, _)| *old == name && has(func))
        .map_or((name, func, exit), |(_, new, func, exit)| {
            (*new, *func, *exit)
        })
}

/// The programs whose links can be pinned, and so survive a restart.
///
/// `memfd` is missing on purpose: it attaches through a perf event, and aya
/// gives no `FdLink` for a `TracePointLink`, so there is nothing to pin. A
/// restart that reuses the pins therefore re-attaches that one program —
/// cheap, and the alternative is losing memfd events after every restart.
pub const PINNED_LINKS: [&str; 59] = [
    "exec_commit",
    "task_alloc",
    "exec",
    "connect",
    "sendmsg",
    "listen",
    "bind",
    "open",
    "ptrace",
    "module_read",
    "module_data",
    "module_request",
    "signal",
    "guard_sigio",
    "guard_rlimit",
    "guard_sched",
    "guard_nice",
    "guard_ioprio",
    "guard_perf",
    "guard_unlink",
    "guard_rmdir",
    "guard_rename",
    "guard_truncate",
    "guard_setattr",
    "guard_fileattr",
    "guard_setxattr",
    "guard_removexattr",
    "guard_link",
    "guard_mkdir",
    "guard_create",
    "guard_mknod",
    "guard_symlink",
    "guard_bpf_map",
    "guard_bpf_prog",
    "guard_umount",
    "guard_move_mount",
    "guard_sb_mount",
    "guard_prog_load",
    "guard_pivotroot",
    "guard_cgroup_move",
    "guard_cgroup_v1",
    "bpf",
    "fork",
    "exit",
    "process_exec",
    "fork_2",
    "exit_2",
    "process_exec_2",
    "fork_wake",
    "exit_wake",
    "process_exec_wake",
    "write_refused",
    "write_refused_open",
    "write_refused_want",
    "cgroup_move_start",
    "cgroup_move_procs",
    "cgroup_move_threads",
    "cgroup_move_v1_procs",
    "cgroup_move_v1_tasks",
];

pub fn map_pin_path(name: &str) -> PathBuf {
    Path::new(PIN_ROOT).join("maps").join(name)
}

pub fn link_pin_path(program: &str) -> PathBuf {
    Path::new(PIN_ROOT).join("links").join(program)
}

/// The LSM programs of `attached`, and those missing from it, in
/// `LSM_PROGRAMS` order.
pub fn lsm_attached(attached: &[String]) -> (Vec<&'static str>, Vec<&'static str>) {
    LSM_PROGRAMS
        .iter()
        .map(|(p, _)| *p)
        .partition(|p| attached.iter().any(|a| a == p))
}

/// The `degraded` alert's text (spec §12). An LSM program that does not
/// attach stops the attaching there: what it and the ones after it enforce
/// is off, and what the ones before it enforce -- their rule denies, their
/// self-guards, the lockdown in exec and connect -- still holds.
pub fn degraded_message(attached: &[String]) -> String {
    let (on, off) = lsm_attached(attached);
    let list = |v: &[&str]| {
        if v.is_empty() {
            "none".to_string()
        } else {
            v.join(", ")
        }
    };
    format!(
        "LSM programs missing ({}/{}), so what they enforce is off: {}; attached and \
         enforcing ({}): {}",
        off.len(),
        LSM_PROGRAMS.len(),
        list(&off),
        on.len(),
        list(&on)
    )
}

/// Does `root` hold a kernel side a start reuses (spec §8.1, S5 §2 review
/// F2): every map and the anchor link? A previous instance pinned them,
/// whole or degraded -- a degraded one attached, and pinned, the LSM
/// programs up to the one the kernel refused, and a restart drives that,
/// degraded, rather than refuse the live side. Whether the pins are the live
/// side and not a forged set is `settle_kernel_sides`'s call. A set without
/// the anchor (the refusal came before it) is no live side: a first start
/// replaces it.
pub fn pins_reusable(root: &Path) -> bool {
    pins_hold(root, &[ANCHOR_LINK])
}

/// The links pinned under `root`, and those that are not, each in
/// `PINNED_LINKS` order: what a restart drives, and what a degraded previous
/// instance never attached.
pub fn split_pinned_links(root: &Path) -> (Vec<&'static str>, Vec<&'static str>) {
    PINNED_LINKS
        .iter()
        .partition(|p| root.join("links").join(p).exists())
}

/// Are every map and each of `links` pinned under `root`? The mount watch
/// checks an instance's pins against the links it holds: a degraded one
/// attached, and pinned, only some, and asked for every link it would find
/// its own pin set short forever and re-pin it on every pass.
pub fn pins_hold(root: &Path, links: &[&str]) -> bool {
    MAP_NAMES.iter().all(|m| root.join("maps").join(m).exists())
        && links.iter().all(|p| root.join("links").join(p).exists())
}

/// The cgroup v2 path out of a `/proc/<pid>/cgroup` body: its `0::` line
/// (a cgroup v1 hierarchy, when one is mounted, is listed before it).
pub fn cgroup_rel(body: &str) -> String {
    crate::proc::cgroup_v2_line(body)
        .strip_prefix("0::")
        .filter(|s| !s.is_empty())
        .unwrap_or("/")
        .to_string()
}

/// The path of the cgroup `rel`, as `/proc/<pid>/cgroup` names it. A user can
/// nest cgroups until no path leads to them, and past 4095 bytes the kernel
/// cuts `rel` itself. Such a one goes by the nearest above it that can be
/// opened: a freeze then holds that, with all that is below it.
fn cgroup_path(rel: &str) -> String {
    // With the longest file name used in one, and the NUL.
    const LONGEST: usize = libc::PATH_MAX as usize - "/cgroup.freeze".len() - 1;
    let mut path = CGROUP_ROOT.to_string();
    let mut bytes = path.len();
    for name in rel.split('/').filter(|n| !n.is_empty()) {
        bytes += 1 + names::bytes_of(name).len();
        if bytes > LONGEST {
            break;
        }
        path.push('/');
        path.push_str(name);
    }
    path
}

/// The innermost cgroup on the way from `root` to `path`, both included, that
/// nobody but the user `owner` can thaw or move a process out of
/// ([`whole_user`]). Whoever may write a cgroup's `cgroup.procs` may move what
/// is anywhere below it. `None` when one on the way is gone: what is above it
/// holds nothing of `path`.
fn owned_alone(root: &str, path: &str, owner: u32) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let look = |cgroup: &str, file: &str| {
        let m = std::fs::symlink_metadata(cgroup_file(cgroup, file)).ok()?;
        Some(m.uid() == owner && m.mode() & 0o022 == 0)
    };
    let mut at = root.to_string();
    let below = path.strip_prefix(root).unwrap_or("");
    for name in below.split('/').filter(|n| !n.is_empty()) {
        let next = format!("{at}/{name}");
        if !(look(&at, "cgroup.procs")?
            && look(&at, "cgroup.threads")?
            && look(&next, "cgroup.freeze")?)
        {
            break;
        }
        at = next;
    }
    Some(whole_user(root, &at).to_string())
}

/// `cgroup`, or the slice of its user when it is in one. PID 1 moves a user's
/// processes for them (`AttachProcessesToUnit`), from one of their login
/// sessions to what their service manager runs, say.
fn whole_user<'a>(root: &str, cgroup: &'a str) -> &'a str {
    let slices = format!("{root}/user.slice/");
    let Some(rest) = cgroup.strip_prefix(&slices) else {
        return cgroup;
    };
    let slice = rest.split('/').next().unwrap_or("");
    if slice.starts_with("user-") {
        &cgroup[..slices.len() + slice.len()]
    } else {
        cgroup
    }
}

/// Note on the quarantine `q`, as `name`, what is held.
fn note_held(q: &str, name: &std::ffi::CStr, held: &[String]) -> std::io::Result<()> {
    let note = match held {
        [] => Vec::new(),
        held => serde_json::to_vec(held)?,
    };
    sentinel_sys::xattr::set(&names::path_of(q), name, &note)
}

/// How long a freeze may hold what it holds, all of a user's programs most of
/// the time, without getting on.
pub const LONGEST_HOLD: std::time::Duration = std::time::Duration::from_secs(2);
static HOLD: Hold = Hold::new();

/// What a freeze holds now. A thread of its own lets go of it when the freeze
/// hangs, whatever it is waiting for: the thread that handles the events may be
/// stuck in the kernel, and a user's programs must not stand still with it. One
/// that takes a tree of thousands gets on all the while, and is not disturbed:
/// what is let go of could run away.
struct Hold {
    /// When the freeze last got on, and what it holds.
    since: std::sync::Mutex<Option<(std::time::Instant, Vec<String>)>>,
    changed: std::sync::Condvar,
    /// The freeze lost its hold: it was let go of. Until the next one starts.
    lost: std::sync::atomic::AtomicBool,
    /// What was held is being let go of now.
    letting_go: std::sync::atomic::AtomicBool,
}

impl Hold {
    const fn new() -> Hold {
        Hold {
            since: std::sync::Mutex::new(None),
            changed: std::sync::Condvar::new(),
            lost: std::sync::atomic::AtomicBool::new(false),
            letting_go: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// These are held; none, once a freeze has let go. While the thread lets
    /// go of what was held before, this waits: it would thaw what is held anew.
    fn is(&self, held: &[String]) {
        let Ok(mut at) = self.since.lock() else {
            return;
        };
        while self.letting_go.load(Ordering::Relaxed) {
            let Ok(now) = self.changed.wait(at) else {
                return;
            };
            at = now;
        }
        if held.is_empty() {
            self.lost.store(false, Ordering::Relaxed);
        }
        *at = (!held.is_empty()).then(|| (std::time::Instant::now(), held.to_vec()));
        self.changed.notify_all();
    }

    /// The freeze gets on.
    fn gets_on(&self) {
        if let Ok(mut at) = self.since.lock() {
            if let Some((since, _)) = at.as_mut() {
                *since = std::time::Instant::now();
            }
        }
    }

    /// Wait until a freeze that holds something has not got on for `longest`;
    /// it holds nothing any longer, then.
    fn too_long(&self, longest: std::time::Duration) -> Vec<String> {
        let Ok(mut at) = self.since.lock() else {
            return Vec::new();
        };
        loop {
            let left = match at.as_ref() {
                Some((start, _)) => longest.saturating_sub(start.elapsed()),
                // Until there is something.
                None => std::time::Duration::from_secs(3_600),
            };
            if left.is_zero() {
                self.lost.store(true, Ordering::Relaxed);
                self.letting_go.store(true, Ordering::Relaxed);
                return at.take().map(|(_, held)| held).unwrap_or_default();
            }
            let Ok((now, _)) = self.changed.wait_timeout(at, left) else {
                return Vec::new();
            };
            at = now;
        }
    }

    /// All that [`Hold::too_long`] gave is let go of.
    fn let_go(&self) {
        let _at = self.since.lock();
        self.letting_go.store(false, Ordering::Relaxed);
        self.changed.notify_all();
    }
}

/// Start the thread that lets go for a freeze that hangs: that has not got on
/// for `longest`, [`LONGEST_HOLD`].
pub fn watch_hold(longest: std::time::Duration) -> std::io::Result<()> {
    crate::threads::start("let-go", move || loop {
        for cg in HOLD.too_long(longest) {
            match std::fs::write(cgroup_file(&cg, "cgroup.freeze"), "0") {
                Ok(()) => eprintln!("sentineld: let go of {cg:?}: the freeze that held it hangs"),
                Err(e) => eprintln!("sentineld: {cg:?} stays frozen, the freeze hangs: {e}"),
            }
        }
        HOLD.let_go();
    })
    .map(|_| ())
}

/// Thaw what an instance that died in the middle of a freeze held: most of the
/// time all of a user's programs. Before anything that can fail: a daemon that
/// cannot start must not leave them so.
pub fn let_go_of_held() {
    let_go_below(crate::action::QUARANTINE_SLICE, HELD);
}

fn let_go_below(slice: &str, name: &std::ffi::CStr) {
    // None yet, most of the time.
    for q in child_dirs(Path::new(slice)).unwrap_or_default() {
        let q = format!("{slice}/{q}");
        let noted = sentinel_sys::xattr::get(&names::path_of(&q), name).unwrap_or_default();
        if noted.is_empty() {
            continue;
        }
        let mut held: Vec<String> = serde_json::from_slice(&noted).unwrap_or_default();
        held.retain(
            |cg| match std::fs::write(cgroup_file(cg, "cgroup.freeze"), "0") {
                Ok(()) => {
                    eprintln!("sentineld: let go of {cg:?}, which {q} held");
                    false
                }
                // Nothing is left to thaw.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(e) => {
                    eprintln!("sentineld: {cg:?}, which {q} held, stays frozen: {e}");
                    true
                }
            },
        );
        if let Err(e) = note_held(&q, name, &held) {
            eprintln!("sentineld: {q}: {e}");
        }
    }
}

/// The daemon's own cgroup v2 path, from its `/proc/self/cgroup` body;
/// `None` in the root cgroup, which the cgroup guard does not mark (S5
/// §1.5): it has no `cgroup.kill` or `cgroup.freeze`, and every service
/// writes its other files.
pub fn own_cgroup_of(body: &str) -> Option<String> {
    let rel = cgroup_rel(body);
    (rel != "/").then_some(rel)
}

/// The daemon's own cgroup (`own_cgroup_of`), read now: a restart may run
/// in a new cgroup of the same unit.
fn own_cgroup() -> Option<String> {
    own_cgroup_of(&names::read("/proc/self/cgroup").unwrap_or_default())
}

/// `CLOCK_BOOTTIME` now, in ns.
pub fn boottime_ns_now() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is a valid out-pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// The file `name` of the cgroup `path`. Users name the cgroups below their
/// own, not always in text: a path is as [`names::text_of`] has it.
fn cgroup_file(path: &str, name: &str) -> PathBuf {
    names::path_of(path).join(name)
}

/// The subdirectories of `dir`, sorted: a cgroup's child cgroups.
pub fn child_dirs(dir: &Path) -> std::io::Result<Vec<String>> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        if e.file_type()?.is_dir() {
            v.push(names::text_of(e.file_name().as_encoded_bytes()));
        }
    }
    v.sort();
    Ok(v)
}

/// The cgroup of the thread `tid` of `pid`.
fn thread_cgroup(pid: u32, tid: u32) -> Option<String> {
    let body = names::read(format!("/proc/{pid}/task/{tid}/cgroup")).ok()?;
    Some(cgroup_path(&cgroup_rel(&body)))
}

/// Whether `pid` runs in the cgroup `path`. A main thread that has ended stays
/// behind in the cgroup it was in, so any thread will do.
fn is_inside(pid: u32, path: &str) -> bool {
    let inside = |tid: u32| thread_cgroup(pid, tid).is_some_and(|c| c == path);
    inside(pid) || threads_of(pid).into_iter().any(inside)
}

/// The processes in the cgroup `path`. `cgroup.procs` has only those whose main
/// thread is in there, and one that has ended does not come along when its
/// process is moved in. A program without one could neither be frozen for good
/// nor released.
fn members(path: &str) -> std::io::Result<Vec<u32>> {
    let read = |file: &str| {
        let body = std::fs::read_to_string(cgroup_file(path, file))?;
        Ok::<_, std::io::Error>(parse_procs(&body))
    };
    let mut pids = read("cgroup.procs")?;
    let mut known: std::collections::HashSet<u32> =
        pids.iter().flat_map(|pid| threads_of(*pid)).collect();
    for tid in read("cgroup.threads")? {
        if known.contains(&tid) {
            continue;
        }
        if let Some(pid) = process_of(tid) {
            pids.push(pid);
            known.extend(threads_of(pid));
        }
    }
    Ok(pids)
}

/// Kill all that is in the cgroup `path`. The `cgroup.kill` of an older kernel,
/// the LTS one's 6.18, goes by the processes whose main thread is in there, and
/// so spares one that has ended that (`members`). What is left is killed one by
/// one.
pub fn kill_all_in(path: &str) -> std::io::Result<()> {
    use sentinel_sys::bpfsys::{pidfd_kill, pidfd_open};
    std::fs::write(cgroup_file(path, "cgroup.kill"), "1")?;
    for pid in members(path).unwrap_or_default() {
        // Asked once the pidfd is there: the number may have gone to another
        // process, and that one is not in here.
        if let Ok(fd) = pidfd_open(pid) {
            if is_inside(pid, path) {
                pidfd_kill(&fd)?;
            }
        }
    }
    Ok(())
}

/// The pids of a `cgroup.procs` body, one per line.
pub fn parse_procs(body: &str) -> Vec<u32> {
    body.lines().filter_map(|l| l.trim().parse().ok()).collect()
}

/// The cgroup2 mount the cgroup guard marks under (S5 §1.5).
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// What a freeze holds while it takes its tree, noted on its quarantine: a
/// JSON list of cgroups.
const HELD: &std::ffi::CStr = c"trusted.aios-sentinel.held";

fn ke<T>(msg: impl Into<String>) -> Result<T, KernelError> {
    Err(KernelError(msg.into()))
}

/// An error and its causes on one line: aya's `SyscallError` keeps the errno
/// ("Operation not permitted") in its source, which `Display` alone drops.
fn chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        s.push_str(": ");
        s.push_str(&c.to_string());
        cur = c.source();
    }
    s
}

/// Local newtypes, because `aya::Pod` is a foreign trait and the wire types
/// are foreign too (the same workaround `ebpf-loadtest` uses).
#[derive(Clone, Copy)]
#[repr(transparent)]
struct PodConfig(sentinel_common::wire::KConfig);
// SAFETY: KConfig is repr(C), Copy, fully initialised plain data.
unsafe impl aya::Pod for PodConfig {}

#[derive(Clone, Copy)]
#[repr(transparent)]
struct PodRule(sentinel_common::rule::KRule);
// SAFETY: KRule is repr(C), Copy, fully initialised plain data.
unsafe impl aya::Pod for PodRule {}

#[derive(Clone, Copy)]
#[repr(transparent)]
struct PodCidr(sentinel_common::wire::CidrEntry);
// SAFETY: CidrEntry is repr(C), Copy, plain data with no padding.
unsafe impl aya::Pod for PodCidr {}

#[derive(Clone, Copy)]
#[repr(transparent)]
struct PodPort(sentinel_common::wire::PortRange);
// SAFETY: PortRange is repr(C), Copy, with an explicit padding field.
unsafe impl aya::Pod for PodPort {}

#[derive(Clone, Copy)]
#[repr(transparent)]
struct PodFileId(sentinel_common::wire::FileId);
// SAFETY: FileId is repr(C), Copy, with an explicit pad that is always 0.
unsafe impl aya::Pod for PodFileId {}

/// A `FILESYSTEMS` key (S5 §3.1).
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct PodFsKey(pub sentinel_common::wire::FsKey);
// SAFETY: FsKey is repr(C), Copy, with an explicit pad that is always 0.
unsafe impl aya::Pod for PodFsKey {}

/// Mark this process as the daemon in `TRUST`, through a pidfd-keyed update
/// (S5 §1.1). Only the main thread is marked, so this runs while it is the
/// only thread; every thread spawned later inherits the mark at `task_alloc`.
fn mark_self(trust: &aya::maps::MapData) -> Result<(), KernelError> {
    use std::os::fd::AsFd;
    sentinel_sys::bpfsys::task_storage_set(
        trust.fd().as_fd(),
        std::process::id(),
        sentinel_common::wire::MARK_DAEMON,
    )
    .map_err(|e| KernelError(format!("cannot mark sentineld trusted: {e}")))
}

/// Whether a restart on the pins has to mark itself (S5 §1.1). `exec_commit`
/// marks the recorded executable at exec, and withholds the mark from an
/// exec someone else can drive: traced, sharing its fs_struct, or under
/// seccomp. Marking itself then would hand that someone a trusted process,
/// so an unmarked restart is refused — except from overlayfs, where the
/// kernel's identity of the file never matches (spike row f) and the self-mark
/// is the only way to be trusted (a dev and VM limit; production `/usr` is
/// btrfs).
fn restart_needs_self_mark(marked_at_exec: bool, on_overlayfs: bool) -> Result<bool, KernelError> {
    if marked_at_exec {
        return Ok(false);
    }
    if on_overlayfs {
        return Ok(true);
    }
    ke(
        "this sentineld was not marked at exec: it is traced, shares its fs_struct, or runs \
        under seccomp, and a process someone else can drive does not take the kernel side",
    )
}

/// The `CONFIG` a restart writes (S5 §2.4 (A)): what it was told, never
/// looser than what the pinned kernel side holds -- a set `CFG_SELFGUARD` or
/// `CFG_ENFORCE` stays set, `lockdown_after_ns` never rises. Its own tgid,
/// `/usr` mount and namespace are taken as they are now. The snapshot says
/// the same as the pin; this is what holds when the snapshot was lost.
pub fn restart_config(
    pinned: &sentinel_common::wire::KConfig,
    wanted: &sentinel_common::wire::KConfig,
) -> sentinel_common::wire::KConfig {
    use sentinel_common::wire::{CFG_ENFORCE, CFG_SELFGUARD};
    let keep = pinned.flags & (CFG_ENFORCE | CFG_SELFGUARD);
    let after = if pinned.lockdown_after_ns != 0 {
        wanted.lockdown_after_ns.min(pinned.lockdown_after_ns)
    } else {
        wanted.lockdown_after_ns
    };
    sentinel_common::wire::KConfig {
        flags: wanted.flags | keep,
        lockdown_after_ns: after,
        ..*wanted
    }
}

/// What the lockdown's `/usr` check compares (S5 §3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsrCheck {
    /// `/usr`'s filesystem, or `FsId::NONE` to keep the mount-id check.
    pub fs: FsId,
    /// The mount `/usr` is reached through.
    pub mnt_id: u32,
    /// Why `/usr`'s filesystem is not trusted: a critical `usr-identity`.
    pub alert: Option<String>,
    /// A line for the log when there was nothing to cross-check.
    pub note: Option<String>,
}

/// Decide the `/usr` check (S5 §3.1) from what was read: `usr` is
/// `fs_root` of `usr_dir`, `init` the path of PID 1's executable and
/// `init_dir` the identity of the directory holding it. `/usr`'s filesystem
/// is trusted when it is a filesystem root and PID 1's executable, under
/// it, is on it; a PID 1 outside it vouches for nothing (the VM's
/// virtme-ng-init). Anything else keeps the mount-id check, with the reason.
pub fn usr_check(
    usr_dir: &Path,
    usr: Result<Option<FsId>, String>,
    init: Option<&Path>,
    init_dir: Result<FsId, String>,
    mnt_id: u32,
) -> UsrCheck {
    let keep = |why: String| UsrCheck {
        fs: FsId::NONE,
        mnt_id,
        alert: Some(why),
        note: None,
    };
    let fs = match usr {
        Ok(Some(fs)) => fs,
        Ok(None) => {
            return keep(format!(
                "{} is not the root of a filesystem",
                usr_dir.display()
            ))
        }
        Err(e) => return keep(format!("cannot identify {}: {e}", usr_dir.display())),
    };
    let Some(init) = init else {
        return keep("PID 1's executable cannot be read".to_string());
    };
    if !init.starts_with(usr_dir) {
        return UsrCheck {
            fs,
            mnt_id,
            alert: None,
            note: Some(format!(
                "PID 1 runs {}, outside {}: nothing to cross-check /usr's filesystem with",
                init.display(),
                usr_dir.display()
            )),
        };
    }
    match init_dir {
        Ok(d) if d == fs => UsrCheck {
            fs,
            mnt_id,
            alert: None,
            note: None,
        },
        Ok(d) => keep(format!(
            "{} is filesystem {}:{}:{}, but PID 1's {} is on {}:{}:{}",
            usr_dir.display(),
            fs.kind,
            fs.dev,
            fs.id,
            init.display(),
            d.kind,
            d.dev,
            d.id
        )),
        Err(e) => keep(format!(
            "cannot identify the directory of PID 1's {}: {e}",
            init.display()
        )),
    }
}

/// `usr_check` from the system: `fs_root` of `usr_dir`, and the identity
/// of the directory holding PID 1's executable -- a directory, whose
/// `statx` identity is the kernel's even on overlayfs (§1 spike row f).
pub fn read_usr_check(usr_dir: &Path) -> Result<UsrCheck, KernelError> {
    let mnt_id = usr_mnt_id(usr_dir)?;
    let usr = sentinel_sys::fileid::fs_root(usr_dir).map_err(|e| e.to_string());
    let init = std::fs::read_link("/proc/1/exe").ok();
    let init_dir = match init.as_deref().and_then(Path::parent) {
        Some(d) => sentinel_sys::fileid::of_path(d)
            .map(|id| id.fs())
            .map_err(|e| e.to_string()),
        None => Err("it has no directory".to_string()),
    };
    Ok(usr_check(usr_dir, usr, init.as_deref(), init_dir, mnt_id))
}

/// The start-up warning for an executable on overlayfs (S5 §1 spike row f).
pub fn trust_warning(on_overlayfs: bool) -> Option<String> {
    on_overlayfs.then(|| {
        "sentineld runs from overlayfs: the kernel's identity of a file there is not the one \
         statx reports, so no exec of it earns the trust mark; a restart is trusted only once \
         it marks itself, and a traced or seccomp-confined restart is not refused"
            .to_string()
    })
}

/// Only one sentineld drives the kernel side (S5 §1.1): an exclusive `flock`
/// on the pin directory, taken before this instance writes any shared map and
/// held for its lifetime. The kernel drops it when the process dies, so a
/// restart after a crash takes it again; a second instance of the trusted
/// binary fails here instead of rewriting `CONFIG` under the running one.
/// The fd is `O_CLOEXEC` (std's default).
fn instance_lock(root: &Path) -> Result<std::os::fd::OwnedFd, KernelError> {
    use std::os::fd::AsRawFd;
    let dir = std::fs::File::open(root)
        .map_err(|e| KernelError(format!("open {}: {e}", root.display())))?;
    // SAFETY: flock on a valid fd we own.
    if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return ke(format!(
            "another sentineld already holds the kernel side (flock on {}): {}",
            root.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(std::os::fd::OwnedFd::from(dir))
}

/// Whether the LSM half attached (spec §12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Full,
    /// Tracing works, LSM does not: no deny, no self-guard, no lockdown.
    Degraded,
}

pub struct RealKernel {
    bpf: aya::Ebpf,
    pub mode: Mode,
    pub attached: Vec<String>,
    /// Taken out of `bpf` so the drain thread can own it.
    pub ring: Option<aya::maps::RingBuf<aya::maps::MapData>>,
    /// The exec-commit ring (S5 §3.2), until the drain takes it.
    pub commits_ring: Option<aya::maps::RingBuf<aya::maps::MapData>>,
    /// True when this instance re-used a previous instance's pins and so did
    /// not attach anything itself (spec §8.1: a restart leaves no gap). Its
    /// object is loaded onto the pinned maps (S5 §1.2), so `bpf` holds the
    /// live maps either way.
    pub reused_pins: bool,
    /// Where `load` put the boot rules (S5 §1.6), for the daemon to name
    /// the rule of a kernel hit by.
    pub rules_at: ActiveSet,
    /// Set when this executable cannot earn its exec-time trust mark
    /// (overlayfs); shown at start and in Status.
    pub trust_warning: Option<String>,
    /// `GUARDED_BPF`-shaped maps that hold objects but that no loaded LSM
    /// program uses, seen at start: decoys left to block a start (S5 §1.2).
    pub decoys: Vec<u32>,
    /// The `FileId` of systemd-shutdown, when it was found: PID 1 running it
    /// may signal the daemon (S5 §1.2).
    pub shutdown_exe: Option<sentinel_common::wire::FileId>,
    /// Why `/usr`'s filesystem is not trusted at this start (S5 §3.1), for
    /// a critical `usr-identity`.
    pub usr_alert: Option<String>,
    /// The `/usr` directory and the check `CONFIG` holds, for the
    /// re-resolve on a mount-table change (S5 §3.1).
    usr_dir: PathBuf,
    usr: UsrCheck,
    /// For an `exe_on` path that cannot be looked at.
    exe_on_seen: std::cell::RefCell<ExeOnSeen>,
    binds_seen: BindsSeen,
    /// The single-instance lock on the pin directory, held for the
    /// daemon's lifetime (taken again when the pins move to a new bpffs).
    _instance_lock: std::os::fd::OwnedFd,
    /// Every link, by program, held for the daemon's lifetime: if a pin is
    /// removed or bpffs goes away, the programs stay attached while the
    /// daemon runs, and can be pinned again (S5 §1.2).
    links: Vec<(&'static str, aya::programs::links::FdLink)>,
    /// The second program of each of `TRACEPOINTS` (`skipped`).
    seconds: [std::sync::OnceLock<std::os::fd::OwnedFd>; TRACEPOINTS.len()],
    /// A second handle on EVENTS, whose first the drain thread owns: what a
    /// re-pin pins.
    events: aya::maps::MapData,
    /// The same for COMMITS (S5 §3.2).
    commits: aya::maps::MapData,
    /// An fd per inode the file guard marks (S5 §1.4): a `FileId` names the
    /// inode only while it lives, and these keep every marked one alive.
    held: sentinel_sys::marks::HeldMarks,
    /// The directories whose own mounts are guarded (`own_mounts`).
    system_dirs: Vec<PathBuf>,
    /// The mounts the pins hang on, as last guarded: the bpffs mount first.
    mounts: Vec<sentinel_sys::mounts::MountFacts>,
}

impl RealKernel {
    /// Load, configure, attach and pin. `enforce` and `selfguard` set the
    /// `CONFIG` flags; `guarded` are the directories the file guard marks
    /// (spec §8.2, S5 §1.4); `loaders` fills `BPF_LOADERS` (S5 §1.3).
    pub fn load(
        lockdown_after_ns: u64,
        enforce: bool,
        selfguard: bool,
        tables: &sentinel_rules::compile::Tables,
        guarded: &[PathBuf],
        loaders: &[PathBuf],
        system: &SystemPaths<'_>,
    ) -> Result<RealKernel, KernelError> {
        let (shutdown_exe, etc_dir, run_dir, root_dir) = (
            system.shutdown_exe,
            system.etc_dir,
            system.run_dir,
            system.root_dir,
        );
        // A thread from before the mark is not the daemon's (S5 §1.1), and
        // whoever takes control of that has the daemon.
        if threads_of(std::process::id()).len() != 1 {
            return ke("a thread was started before the daemon marked itself");
        }
        // The bpffs guard keeps the mounts the pins hang on in the system's
        // mount table; in a private mount namespace it would keep a copy,
        // or a fresh bpffs that holds none of them (S5 §1.2).
        let mnt_ns_inum = sentinel_sys::mounts::system_mount_ns().map_err(|e| {
            KernelError(format!(
                "sentineld runs only in PID 1's mount and pid namespaces: {e}"
            ))
        })?;

        // The identity the kernel side trusts (S5 §1.1): this executable's
        // filesystem FileId, the same in every mount namespace.
        let exe = sentinel_sys::fileid::of_path(Path::new("/proc/self/exe"))
            .map_err(|e| KernelError(format!("cannot identify /proc/self/exe: {e}")))?;
        let on_overlayfs = sentinel_sys::fileid::on_overlayfs(Path::new("/proc/self/exe"))
            .map_err(|e| KernelError(format!("cannot statfs /proc/self/exe: {e}")))?;

        // systemd-shutdown: PID 1 running it ends every process, the daemon
        // included; PID 1 as the manager may not signal the daemon (S5 §1.2).
        // Absent (no systemd), PID 1 never may.
        let shutdown = match sentinel_sys::fileid::of_path(shutdown_exe) {
            Ok(id) => Some(id),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return ke(format!("cannot identify {}: {e}", shutdown_exe.display())),
        };
        // systemd-executor (S5 §4 gauntlet, P1): it attaches a restarted
        // daemon to the unit's cgroup, which this instance's marks guard
        // once it is gone. Absent (no systemd 255 or later), nothing may.
        let executor = match sentinel_sys::fileid::of_path(system.executor_exe) {
            Ok(id) => id,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                sentinel_common::wire::FileId::NONE
            }
            Err(e) => {
                return ke(format!(
                    "cannot identify {}: {e}",
                    system.executor_exe.display()
                ))
            }
        };
        // S5 §3.1: the lockdown compares /usr's filesystem, cross-checked
        // with PID 1's executable; failing that, its mount, as before.
        let usr = read_usr_check(system.usr_dir)?;
        if let Some(n) = &usr.note {
            eprintln!("sentineld: {n}");
        }
        if let Some(a) = &usr.alert {
            eprintln!("sentineld: /usr: {a}; the lockdown keeps the mount-id check");
        }
        // Code scanning alert #99: the file tree an exec's `LD_*` library
        // names are read in is the system's only under PID 1's root.
        let root_mnt_id = match sentinel_sys::mounts::root_mount_id(1) {
            Ok(Some(id)) => id,
            Ok(None) => {
                eprintln!(
                    "sentineld: warning: PID 1's root is no mount's root; every exec's /usr \
                     library names count as outside /usr"
                );
                0
            }
            Err(e) => {
                eprintln!(
                    "sentineld: warning: PID 1's root mount: {e}; every exec's /usr library \
                     names count as outside /usr"
                );
                0
            }
        };
        let cfg = sentinel_common::wire::KConfig {
            lockdown_after_ns,
            daemon_tgid: std::process::id(),
            flags: (if enforce {
                sentinel_common::wire::CFG_ENFORCE
            } else {
                0
            }) | (if selfguard {
                sentinel_common::wire::CFG_SELFGUARD
            } else {
                0
            }),
            usr_mnt_id: usr.mnt_id,
            mnt_ns_inum,
            usr_fs: usr.fs,
            root_mnt_id,
        };

        for sub in ["maps", "links"] {
            if let Err(e) = std::fs::create_dir_all(Path::new(PIN_ROOT).join(sub)) {
                // The usual cause is no bpffs at all: a pin directory cannot
                // be created anywhere else, and the error alone does not say
                // so (spec §12 wants the reason, not just the errno).
                let hint = if std::fs::metadata("/sys/fs/bpf").is_err() {
                    " (is bpffs mounted on /sys/fs/bpf?)"
                } else {
                    ""
                };
                return ke(format!("cannot create {PIN_ROOT}/{sub}: {e}{hint}"));
            }
        }

        // The guarded files (S5 §1.4): this executable, systemd-shutdown,
        // the ELF interpreter and PID 1's code.
        let files = guarded_files(
            Path::new("/proc/self/exe"),
            shutdown_exe,
            Path::new(ELF_INTERP),
            Path::new(INIT_PROC),
        );
        for l in &files.log {
            eprintln!("sentineld: {l}");
        }

        let data = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/sentinel-ebpf"));
        let start = Start {
            cfg,
            usr,
            usr_dir: system.usr_dir.to_path_buf(),
            shutdown: shutdown.unwrap_or(sentinel_common::wire::FileId::NONE),
            executor,
            sysfiles: guarded_sysfiles(root_dir, etc_dir, run_dir)?,
            system_dirs: vec![
                PathBuf::from(USR_DIR),
                etc_dir.to_path_buf(),
                run_dir.to_path_buf(),
            ],
            exe,
            on_overlayfs,
            tables,
            guarded,
            files: files.files,
            loaders,
            skip_attach: system.skip_attach,
        };
        // Pins with the anchor mean the previous instance is still attached,
        // whole or degraded. Re-open its maps rather than attaching again, so
        // a restart leaves no window in which nothing is observing (spec
        // §8.1), and never unpins a live side (S5 §2 review F2).
        if pins_reusable(Path::new(PIN_ROOT)) {
            Self::restart(data, start)
        } else {
            Self::first_start(data, start)
        }
    }

    /// The restart: drive the pinned kernel side. Only `memfd` is attached
    /// here, because a perf-event link cannot be pinned.
    fn restart(data: &[u8], st: Start<'_>) -> Result<RealKernel, KernelError> {
        eprintln!("sentineld: reusing the pinned kernel side under {PIN_ROOT}");
        // The pins must be the live kernel side, not a forged set (S5 §1.2).
        // The first BPF_OBJ_GET: an untrusted process is refused it here.
        let pinned_guard = aya::maps::MapInfo::from_pin(map_pin_path("GUARDED_BPF"))
            .map_err(|e| KernelError(format!("pinned GUARDED_BPF: {}", chain(&e))))?
            .id();
        // A pin there that is no link (a forgery) anchors nothing.
        let anchor = aya::programs::links::PinnedLink::from_pin(link_pin_path(ANCHOR_LINK))
            .map(aya::programs::links::FdLink::from)
            .and_then(|l| l.info())
            .ok()
            .map(|i| i.program_id());
        let sides = settle_kernel_sides(Some(Pinned {
            guard: pinned_guard,
            anchor_prog: anchor,
        }))?;
        // Only the executable the first start recorded is trusted; a
        // different binary is locked out of the pins, so say why plainly.
        let pinned_exe = pinned_array::<PodFileId>("SENTINEL_EXE")?
            .get(&0, 0)
            .map_err(|e| KernelError(format!("pinned SENTINEL_EXE: {e}")))?
            .0;
        if pinned_exe != st.exe {
            return ke(format!(
                "this sentineld ({:?}) is not the executable the pinned kernel side trusts \
                 ({pinned_exe:?}); a new sentineld takes effect after a reboot",
                st.exe
            ));
        }
        // Before anything else touches a shared map, this process's own
        // mark included: a second instance stops here.
        let lock = instance_lock(Path::new(PIN_ROOT))?;
        // Exec commit marked this process, unless the exec was one
        // someone else can drive (or overlayfs hides its identity).
        let trust = aya::maps::MapData::from_pin(map_pin_path("TRUST"))
            .map_err(|e| KernelError(format!("pinned TRUST: {}", chain(&e))))?;
        let marked_at_exec = {
            use std::os::fd::AsFd;
            sentinel_sys::bpfsys::task_storage_get(trust.fd().as_fd(), std::process::id())
                .map_err(|e| KernelError(format!("pinned TRUST: {e}")))?
                .is_some_and(|m| m & sentinel_common::wire::MARK_DAEMON != 0)
        };
        if restart_needs_self_mark(marked_at_exec, st.on_overlayfs)? {
            mark_self(&trust)?;
        }
        // The object is loaded onto the pinned maps: the memfd program this
        // restart attaches writes to the live EVENTS and reads the live
        // rules, and no unpinned copy of a map exists (S5 §1.2).
        let paths: Vec<(&str, PathBuf)> = MAP_NAMES.iter().map(|n| (*n, map_pin_path(n))).collect();
        let mut loader = aya::EbpfLoader::new();
        loader.allow_unsupported_maps();
        for (name, path) in &paths {
            loader.map_pin_path(name, path.as_path());
        }
        let mut bpf = loader.load(data).map_err(|e| {
            KernelError(format!(
                "cannot load the eBPF object onto the pins: {}",
                chain(&e)
            ))
        })?;
        // A degraded previous instance pinned only the links it held (S5 §2
        // review F2): drive those, degraded, as it ran.
        let (pinned, missing) = split_pinned_links(Path::new(PIN_ROOT));
        let mut links = Vec::with_capacity(pinned.len());
        for name in pinned {
            let l = aya::programs::links::PinnedLink::from_pin(link_pin_path(name))
                .map_err(|e| KernelError(format!("pinned link {name}: {}", chain(&e))))?;
            links.push((name, aya::programs::links::FdLink::from(l)));
        }
        let mode = if missing.is_empty() {
            Mode::Full
        } else {
            eprintln!(
                "sentineld: restart: the pinned kernel side is degraded: {} {} not pinned",
                missing.join(", "),
                if missing.len() == 1 { "is" } else { "are" }
            );
            Mode::Degraded
        };
        let attached = links.iter().map(|(n, _)| (*n).to_string()).collect();
        let (ring, events) = take_ring_map(&mut bpf, "EVENTS")?;
        let (commits_ring, commits) = take_ring_map(&mut bpf, "COMMITS")?;
        let mut k = RealKernel {
            bpf,
            mode,
            attached,
            ring: Some(ring),
            commits_ring: Some(commits_ring),
            reused_pins: true,
            // Set by the swap below, before anything reads it.
            rules_at: ActiveSet {
                set: 0,
                since_ns: 0,
            },
            shutdown_exe: st.shutdown.is_set().then_some(st.shutdown),
            usr_alert: st.usr.alert.clone(),
            usr_dir: st.usr_dir.clone(),
            usr: st.usr.clone(),
            exe_on_seen: std::cell::RefCell::default(),
            binds_seen: BindsSeen::default(),
            trust_warning: trust_warning(st.on_overlayfs),
            decoys: sides.decoys,
            _instance_lock: lock,
            links,
            seconds: Default::default(),
            events,
            commits,
            held: sentinel_sys::marks::HeldMarks::default(),
            system_dirs: st.system_dirs.clone(),
            mounts: Vec::new(),
        };
        // S5 §2.4 (A): never looser than the pinned kernel side.
        let pinned = array::<PodConfig>(&mut k.bpf, "CONFIG")?
            .get(&0, 0)
            .map_err(|e| KernelError(format!("pinned CONFIG: {e}")))?
            .0;
        let cfg = restart_config(&pinned, &st.cfg);
        if cfg.flags != st.cfg.flags || cfg.lockdown_after_ns != st.cfg.lockdown_after_ns {
            eprintln!("sentineld: restart: CONFIG kept no looser than the pinned kernel side");
        }
        k.config(cfg)?;
        set_array(&mut k.bpf, "SHUTDOWN_EXE", 0, PodFileId(st.shutdown))?;
        set_array(&mut k.bpf, "EXECUTOR_EXE", 0, PodFileId(st.executor))?;
        reseed_sysfiles(&mut k.bpf, &st.sysfiles)?;
        k.rules_at = k.swap_rules(st.tables)?;
        // The file guard, read afresh: OR-ed into what the previous
        // instance marked, which stays (S5 §1.4). The cgroup guard marks
        // this instance's cgroup -- a restart may run in a new one -- and
        // takes the previous one's marks off (S5 §1.5).
        {
            let mut ids = hash_map::<FileIdKey, u32>(&mut k.bpf, "GUARD_IDS")?;
            mark_guarded(&mut ids, st.guarded, st.files, &mut k.held)?;
            mark_cgroup(&mut ids, own_cgroup().as_deref(), &mut k.held);
        }
        reseed_loaders(&mut k.bpf, st.loaders)?;
        let btf = aya::Btf::from_sys_fs()
            .map_err(|e| eprintln!("sentineld: warning: cannot read the kernel's BTF: {e}"))
            .ok();
        reseed_deny_kfuncs(&mut k.bpf, btf.as_ref())?;
        reseed_dev_classes(&mut k.bpf, &sentinel_sys::devclass::scan(Path::new("/sys")))?;
        k.attach_memfd()?;
        k.guard_own_objects()?;
        Ok(k)
    }

    /// The first start: load, configure and attach; guard every object the
    /// moment it exists, and pin only once the guard is up (S5 §1.2).
    fn first_start(data: &[u8], st: Start<'_>) -> Result<RealKernel, KernelError> {
        use aya::programs::{BtfTracePoint, FEntry, FExit};

        // A trusted exec whose bpffs does not hold the live pins must not
        // load a second kernel side next to the live one (S5 §1.2).
        let sides = settle_kernel_sides(None)?;
        let btf = match aya::Btf::from_sys_fs() {
            Ok(b) => b,
            Err(e) => return ke(format!("BTF is unavailable: {e}")),
        };

        // 0. Trust (S5 §1.1): take the single-instance lock, record this
        //    executable, and mark this process -- still single-threaded -- so
        //    the guards attached below treat it, and every thread it spawns,
        //    as the daemon. A partial pin set is what a first start that died
        //    left; it is replaced.
        let lock = instance_lock(Path::new(PIN_ROOT))?;
        clear_pins(Path::new(PIN_ROOT))?;
        // aya 0.16 refuses a task-storage map (TRUST) unless asked to keep
        // it as `Map::Unsupported` (S5 §1 spike, toolchain finding 1).
        let mut bpf = match aya::EbpfLoader::new().allow_unsupported_maps().load(data) {
            Ok(b) => b,
            Err(e) => return ke(format!("cannot load the eBPF object: {e}")),
        };
        set_array(&mut bpf, "SENTINEL_EXE", 0, PodFileId(st.exe))?;
        match bpf.map("TRUST") {
            Some(aya::maps::Map::Unsupported(m)) => mark_self(m)?,
            _ => return ke("TRUST is missing or not a task-storage map"),
        }

        // 1. CONFIG, before attaching anything.
        set_array(&mut bpf, "CONFIG", 0, PodConfig(st.cfg))?;
        set_array(&mut bpf, "SHUTDOWN_EXE", 0, PodFileId(st.shutdown))?;
        set_array(&mut bpf, "EXECUTOR_EXE", 0, PodFileId(st.executor))?;
        reseed_sysfiles(&mut bpf, &st.sysfiles)?;

        // 2. Rules and lookup tables: ACTIVE_SET is 0 in a fresh object, so
        //    they land in set 1, which the flip makes live -- before anything
        //    is attached, so the swap's waits find no hook to wait for.
        let exe_on_seen = std::cell::RefCell::default();
        let rules_at = write_tables(&mut bpf, st.tables, &exe_on_seen)?;

        // 3. The file guard (S5 §1.4), before anything is attached: the
        //    alert store and the pin directory, and the guarded files; and
        //    the cgroup guard, the daemon's cgroup (S5 §1.5).
        let mut held = sentinel_sys::marks::HeldMarks::default();
        {
            let mut ids = hash_map::<FileIdKey, u32>(&mut bpf, "GUARD_IDS")?;
            mark_guarded(&mut ids, st.guarded, st.files, &mut held)?;
            mark_cgroup(&mut ids, own_cgroup().as_deref(), &mut held);
        }

        // 3b. bpf_loaders (S5 §1.3), before exec_commit attaches, and the
        //     kfuncs no program may call (plan amendment 15).
        reseed_loaders(&mut bpf, st.loaders)?;
        reseed_deny_kfuncs(&mut bpf, Some(&btf))?;
        // The char devices' classes by number, before the open hook attaches
        // (code scanning alert #105).
        reseed_dev_classes(&mut bpf, &sentinel_sys::devclass::scan(Path::new("/sys")))?;

        // 4. GUARDED_BPF: this object's maps (by its own ids, not by what a
        //    stale pin names) and the mounts the pins will hang on, before
        //    the guard's hook attaches -- so the guard is complete the
        //    moment it is live. Programs and links follow as they attach.
        let mut maps = Vec::with_capacity(MAP_NAMES.len());
        for name in MAP_NAMES {
            maps.push(map_id(&bpf, name)?);
        }
        let mounts = guarded_chain()?;
        let own = own_mounts(&st.system_dirs)?;
        guard_insert(
            &mut bpf,
            &guard_keys(&maps, &[], &[], &with_own(&mounts, &own))?,
        )?;
        let mut mountpoints = guarded_mountpoints(&mounts)?;
        for pair in &own {
            mountpoints.extend(mountpoints_of(pair)?);
        }
        reseed_mountpoints(&mut bpf, &mountpoints)?;

        // 5. Attach. The tracing programs first: if LSM fails we still observe.
        let mut attached = Vec::new();
        let mut links: Vec<(&'static str, aya::programs::links::FdLink)> = Vec::new();
        for (name, tp) in TRACEPOINTS
            .iter()
            .flat_map(|(names, tp)| names.map(|name| (name, *tp)))
        {
            let prog: &mut BtfTracePoint =
                match bpf.program_mut(name).and_then(|p| p.try_into().ok()) {
                    Some(p) => p,
                    None => return ke(format!("program {name} missing")),
                };
            prog.load(tp, &btf)
                .map_err(|e| KernelError(format!("{name}: {e}")))?;
            let id = prog
                .attach()
                .map_err(|e| KernelError(format!("{name}: {e}")))?;
            let link = prog
                .take_link(id)
                .map_err(|e| KernelError(format!("{name}: {e}")))?;
            let link = aya::programs::links::FdLink::from(link);
            guard_link(&mut bpf, &link)?;
            links.push((name, link));
            attached.push(name.to_string());
        }
        for (name, func, exit) in TRACING_PROGRAMS {
            let (program, func, exit) =
                tracing_program((name, func, exit), |f| btf_func_id(&btf, f).is_some());
            let err = |e: &dyn std::fmt::Display| KernelError(format!("{program} ({func}): {e}"));
            let link: aya::programs::links::FdLink = if exit {
                let prog: &mut FExit =
                    match bpf.program_mut(program).and_then(|p| p.try_into().ok()) {
                        Some(p) => p,
                        None => return ke(format!("program {program} missing")),
                    };
                prog.load(func, &btf).map_err(|e| err(&e))?;
                let id = prog.attach().map_err(|e| err(&e))?;
                prog.take_link(id).map_err(|e| err(&e))?.into()
            } else {
                let prog: &mut FEntry =
                    match bpf.program_mut(program).and_then(|p| p.try_into().ok()) {
                        Some(p) => p,
                        None => return ke(format!("program {program} missing")),
                    };
                prog.load(func, &btf).map_err(|e| err(&e))?;
                let id = prog.attach().map_err(|e| err(&e))?;
                prog.take_link(id).map_err(|e| err(&e))?.into()
            };
            guard_link(&mut bpf, &link)?;
            links.push((name, link));
            attached.push(name.to_string());
        }
        attach_memfd_on(&mut bpf)?;
        guard_memfd(&mut bpf)?;
        attached.push("memfd".to_string());

        // The ring is taken before the bpf self-guard attaches, exactly as the
        // reference loader does.
        let (ring, events) = take_ring_map(&mut bpf, "EVENTS")?;
        let (commits_ring, commits) = take_ring_map(&mut bpf, "COMMITS")?;

        let mut mode = Mode::Full;
        for (name, hook) in LSM_PROGRAMS {
            let one = if st.skip_attach == Some(name) {
                Err("skipped (--test-skip-attach)".to_string())
            } else {
                attach_lsm(&mut bpf, &btf, name, hook)?
            };
            match one {
                Ok(link) => {
                    guard_link(&mut bpf, &link)?;
                    links.push((name, link));
                    attached.push(name.to_string());
                }
                Err(e) => {
                    // Spec §12: tracing works, LSM does not — observe only.
                    eprintln!("sentineld: LSM {name} ({hook}) did not attach: {e}");
                    mode = Mode::Degraded;
                    break;
                }
            }
        }

        // 6. Pin, now that the guard is up: from the moment a pin exists,
        //    BPF_OBJ_GET of it is refused to everyone but PID 1 and the daemon.
        let mut k = RealKernel {
            bpf,
            mode,
            attached,
            ring: Some(ring),
            commits_ring: Some(commits_ring),
            reused_pins: false,
            rules_at,
            shutdown_exe: st.shutdown.is_set().then_some(st.shutdown),
            usr_alert: st.usr.alert.clone(),
            usr_dir: st.usr_dir.clone(),
            usr: st.usr.clone(),
            exe_on_seen,
            binds_seen: BindsSeen::default(),
            trust_warning: trust_warning(st.on_overlayfs),
            decoys: sides.decoys,
            _instance_lock: lock,
            links,
            seconds: Default::default(),
            events,
            commits,
            held,
            system_dirs: st.system_dirs.clone(),
            mounts,
        };
        k.pin_all()?;
        // The pins exist only now: mark each, so a mount on one is refused
        // as a mount on any guarded inode is (S5 §1.4).
        k.mark_pins()?;
        k.guard_own_objects()?;
        Ok(k)
    }

    /// Attach `memfd`, the one program whose link cannot be pinned.
    fn attach_memfd(&mut self) -> Result<(), KernelError> {
        attach_memfd_on(&mut self.bpf)
    }

    /// Write `CONFIG`: a restart may run with other flags than the instance
    /// whose pins it reuses.
    fn config(&mut self, cfg: sentinel_common::wire::KConfig) -> Result<(), KernelError> {
        set_array(&mut self.bpf, "CONFIG", 0, PodConfig(cfg))
    }

    /// Mark the pin directory and every pin in it: a first start pins
    /// only after marking, and a re-pin makes them anew on a fresh bpffs.
    fn mark_pins(&mut self) -> Result<(), KernelError> {
        let mut ids = hash_map::<FileIdKey, u32>(&mut self.bpf, "GUARD_IDS")?;
        mark_guarded(
            &mut ids,
            &[PathBuf::from(PIN_ROOT)],
            Vec::new(),
            &mut self.held,
        )
    }

    /// A marker for the alert store (S5 §1.4), on its own handle to this
    /// instance's `GUARD_IDS`: every file the store creates is marked. It
    /// takes over the fds the file guard holds to the files already in the
    /// store directory `store`, so it can let go of every store file the
    /// store deletes (code scanning alert #106).
    pub fn store_marker(
        &mut self,
        store: &Path,
    ) -> Result<Box<dyn crate::alert::FileMarker>, KernelError> {
        use std::os::fd::AsFd;
        let data = match self.bpf.map("GUARD_IDS") {
            Some(aya::maps::Map::HashMap(d)) => d,
            _ => return ke("GUARD_IDS is missing or not a hash map"),
        };
        let dup = data
            .fd()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|e| KernelError(format!("GUARD_IDS: {e}")))?;
        let data = aya::maps::MapData::from_fd(dup)
            .map_err(|e| KernelError(format!("GUARD_IDS: {}", chain(&e))))?;
        let ids = aya::maps::HashMap::try_from(aya::maps::Map::HashMap(data))
            .map_err(|e| KernelError(format!("GUARD_IDS: {e}")))?;
        Ok(Box::new(StoreMarker {
            ids,
            held: self.held.take_in(store),
        }))
    }

    /// The `CONFIG` the kernel holds now: after a restart, what
    /// `restart_config` made of this start's (S5 §2.4).
    pub fn kconfig(&mut self) -> Result<sentinel_common::wire::KConfig, KernelError> {
        array::<PodConfig>(&mut self.bpf, "CONFIG")?
            .get(&0, 0)
            .map(|c| c.0)
            .map_err(|e| KernelError(format!("CONFIG: {e}")))
    }

    /// A handle on `HEARTBEAT` for the heartbeat thread, taken before this
    /// becomes the shared `Kernel` (S5 §2.6).
    pub fn heartbeat_writer(&self) -> Result<HeartbeatWriter, KernelError> {
        use std::os::fd::AsFd;
        let data = match self.bpf.map("HEARTBEAT") {
            Some(aya::maps::Map::Array(d)) => d,
            _ => return ke("HEARTBEAT is missing or not an array"),
        };
        let dup = data
            .fd()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|e| KernelError(format!("HEARTBEAT: {e}")))?;
        let data = aya::maps::MapData::from_fd(dup)
            .map_err(|e| KernelError(format!("HEARTBEAT: {}", chain(&e))))?;
        aya::maps::Array::try_from(aya::maps::Map::Array(data))
            .map(HeartbeatWriter)
            .map_err(|e| KernelError(format!("HEARTBEAT: {e}")))
    }

    /// Take the ring buffer for the drain thread.
    pub fn take_ring(&mut self) -> Option<aya::maps::RingBuf<aya::maps::MapData>> {
        self.ring.take()
    }

    /// The exec-commit ring, for the drain (S5 §3.2).
    pub fn take_commits(&mut self) -> Option<aya::maps::RingBuf<aya::maps::MapData>> {
        self.commits_ring.take()
    }

    /// The records a full ring lost, summed over the CPUs: slot 0 `EVENTS`,
    /// slot 1 `COMMITS` (S5 §3.2).
    fn drop_count(&self, slot: u32) -> Result<u64, KernelError> {
        let m = self
            .bpf
            .map("DROPS")
            .ok_or_else(|| KernelError("DROPS missing".to_string()))?;
        let a = aya::maps::PerCpuArray::<_, u64>::try_from(m)
            .map_err(|e| KernelError(format!("DROPS: {e}")))?;
        let per_cpu = a
            .get(&slot, 0)
            .map_err(|e| KernelError(format!("DROPS: {e}")))?;
        Ok(per_cpu.iter().sum())
    }

    /// How many events of `TRACEPOINTS[slot]` the kernel may have kept from both
    /// of its programs: as lost as those the ring had no room for. It is how
    /// often the second was skipped, mostly with the record made by the first:
    /// never too low, and it never falls.
    fn skipped(&self, slot: usize) -> Result<u64, KernelError> {
        use std::os::fd::AsFd;
        let ([_, second, _], _) = TRACEPOINTS[slot];
        let of = |e: &dyn std::fmt::Display| KernelError(format!("program {second}: {e}"));
        if self.seconds[slot].get().is_none() {
            let Some((_, link)) = self.links.iter().find(|(n, _)| *n == second) else {
                return Err(of(&"not attached"));
            };
            let id = link.info().map_err(|e| of(&chain(&e)))?.program_id();
            let fd = sentinel_sys::bpfsys::prog_fd_by_id(id).map_err(|e| of(&e))?;
            let _ = self.seconds[slot].set(fd);
        }
        let Some(fd) = self.seconds[slot].get() else {
            return Err(of(&"no descriptor"));
        };
        sentinel_sys::bpfsys::prog_misses(fd.as_fd()).map_err(|e| of(&e))
    }

    /// Pin every map and link under `PIN_ROOT`; an existing pin is left in
    /// place.
    fn pin_all(&self) -> Result<(), KernelError> {
        pin_maps(&self.bpf)?;
        for (name, data) in [("EVENTS", &self.events), ("COMMITS", &self.commits)] {
            let path = map_pin_path(name);
            if !path.exists() {
                data.pin(&path)
                    .map_err(|e| KernelError(format!("cannot pin map {name}: {}", chain(&e))))?;
            }
        }
        for (name, link) in &self.links {
            let path = link_pin_path(name);
            if path.exists() {
                continue;
            }
            let id = link
                .info()
                .map_err(|e| KernelError(format!("link {name}: {}", chain(&e))))?
                .id();
            let fd = sentinel_sys::bpfsys::link_fd_by_id(id)
                .map_err(|e| KernelError(format!("link {name}: {e}")))?;
            use std::os::fd::AsFd;
            sentinel_sys::bpfsys::obj_pin(fd.as_fd(), &path)
                .map_err(|e| KernelError(format!("cannot pin link {name}: {e}")))?;
        }
        Ok(())
    }

    /// Fill `GUARDED_BPF` with this instance's maps, the links it holds and
    /// their programs, the memfd program, and the mounts its pins hang on
    /// (S5 §1.2) -- by the ids of what this process holds, not of what a pin
    /// names. What a previous instance left is dropped, after the new set is
    /// in. The ids are printed, so an operator (and the VM scenarios) can
    /// see what is guarded.
    fn guard_own_objects(&mut self) -> Result<(), KernelError> {
        let mut maps = Vec::with_capacity(MAP_NAMES.len());
        for name in MAP_NAMES {
            let held = match name {
                "EVENTS" => Some(&self.events),
                "COMMITS" => Some(&self.commits),
                _ => None,
            };
            maps.push(match held {
                Some(d) => d
                    .info()
                    .map_err(|e| KernelError(format!("map {name}: {}", chain(&e))))?
                    .id(),
                None => map_id(&self.bpf, name)?,
            });
        }
        let (mut progs, mut links) = (Vec::new(), Vec::new());
        for (name, l) in &self.links {
            let info = l
                .info()
                .map_err(|e| KernelError(format!("link {name}: {}", chain(&e))))?;
            links.push(info.id());
            progs.push(info.program_id());
        }
        // memfd attaches through a perf event: no FdLink, but a program.
        if let Some(Ok(info)) = self.bpf.program("memfd").map(|p| p.info()) {
            progs.push(info.id());
        }
        let mounts = guarded_chain()?;
        let own = own_mounts(&self.system_dirs)?;
        let mut mountpoints = guarded_mountpoints(&mounts)?;
        for pair in &own {
            mountpoints.extend(mountpoints_of(pair)?);
        }
        let keys = guard_keys(&maps, &progs, &links, &with_own(&mounts, &own))?;
        reseed_bpf(
            &mut hash_map::<u64, u8>(&mut self.bpf, "GUARDED_BPF")?,
            &keys,
        )?;
        reseed_mountpoints(&mut self.bpf, &mountpoints)?;
        let list = |v: &[u32]| v.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
        eprintln!(
            "sentineld: guarding BPF objects: maps {} programs {} links {} mounts {} \
             mountpoints {}",
            list(&maps),
            list(&progs),
            list(&links),
            describe_mounts(&mounts),
            mountpoints
                .iter()
                .map(|m| format!("{}:{}:{}", m.dev, m.id, m.ino))
                .collect::<Vec<_>>()
                .join(",")
        );
        self.mounts = mounts;
        Ok(())
    }

    /// The pins' mount watch (S5 §1.2), run whenever the daemon's mount
    /// table changes: the pins must still be this kernel side's, on the
    /// mount guarded at start, and the mounts they hang on as guarded.
    /// `mount_setattr(2)` reaches no LSM hook on 7.3, and the guard cannot
    /// see every unmount that propagates; what slips past it is caught
    /// here. Pins taken away are made again from the fds this process
    /// holds, on a fresh bpffs when the one on /sys/fs/bpf is not usable;
    /// mounts whose propagation changed are guarded as they are now.
    /// `Some(what happened)` for a critical alert.
    fn watch_pins(&mut self) -> Result<Option<String>, KernelError> {
        let own = map_id(&self.bpf, "GUARDED_BPF")?;
        let bpffs = self.mounts.first().map(|m| m.id).unwrap_or(0);
        let at = sentinel_sys::mounts::mount_id_of(Path::new(PIN_ROOT)).ok();
        // The pins' bpffs is still in this namespace, but a mount over the
        // pin directory hides it: take that mount away.
        if at != Some(bpffs) && sentinel_sys::mounts::statmount(bpffs).is_ok() {
            let n =
                uncover(Path::new("/sys/fs/bpf"), bpffs)? + uncover(Path::new(PIN_ROOT), bpffs)?;
            return Ok(Some(format!(
                "{n} mount(s) over Sentinel's pin directory hid the pins of mount {bpffs}; \
                 they are unmounted"
            )));
        }
        let pinned = at == Some(bpffs)
            && aya::maps::MapInfo::from_pin(map_pin_path("GUARDED_BPF"))
                .map(|i| i.id())
                .ok()
                == Some(own)
            && pins_hold(
                Path::new(PIN_ROOT),
                &self.links.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
            );
        if !pinned {
            return self.repin().map(Some);
        }
        let now = guarded_chain()?;
        if now == self.mounts {
            return Ok(None);
        }
        let was = describe_mounts(&self.mounts);
        self.guard_own_objects()?;
        Ok(Some(format!(
            "the mounts Sentinel's pins hang on changed ({was} -> {}) through a call no LSM \
             hook sees (mount_setattr); they are guarded as they are now",
            describe_mounts(&self.mounts)
        )))
    }

    /// Pin every map and link again, from the fds this process holds, after
    /// the bpffs holding them was taken from the daemon's mount namespace.
    fn repin(&mut self) -> Result<String, KernelError> {
        let was = self.mounts.first().map(|m| m.id).unwrap_or(0);
        // Always a fresh bpffs of this process's own: one found on
        // /sys/fs/bpf, if any, was not made for the pins.
        mount_bpffs(Path::new("/sys/fs/bpf"))?;
        for sub in ["maps", "links"] {
            std::fs::create_dir_all(Path::new(PIN_ROOT).join(sub))
                .map_err(|e| KernelError(format!("cannot create {PIN_ROOT}/{sub}: {e}")))?;
        }
        self._instance_lock = instance_lock(Path::new(PIN_ROOT))?;
        self.pin_all()?;
        self.mark_pins()?;
        self.guard_own_objects()?;
        Ok(format!(
            "the bpffs holding Sentinel's pins (mount {was}) was taken from the daemon's mount \
             namespace; every map and link is pinned again on mount {}",
            self.mounts.first().map(|m| m.id).unwrap_or(0)
        ))
    }
}

/// Lazily unmount what is mounted over `path` until the mount with unique
/// id `want` is what `path` resolves on again; how many went.
fn uncover(path: &Path, want: u64) -> Result<usize, KernelError> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| KernelError(format!("{}: path contains NUL", path.display())))?;
    for n in 0..16 {
        match sentinel_sys::mounts::mount_id_of(path) {
            Ok(id) if id == want => return Ok(n),
            // Not on the pins' bpffs (the bpffs's own root covered, or a
            // path that does not exist there): nothing of the pins to uncover.
            Err(_) if n == 0 => return Ok(0),
            _ => {}
        }
        // SAFETY: a NUL-terminated path that outlives the call.
        if unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH) } != 0 {
            return ke(format!(
                "cannot unmount what covers {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
    }
    ke(format!("more than 16 mounts cover {}", path.display()))
}

/// Whether PID 1 now runs `shutdown`, the executable recorded at start: its
/// SIGTERM is the end of a shutdown, which the daemon obeys (S5 §1.2).
pub fn pid1_is_shutdown(shutdown: Option<sentinel_common::wire::FileId>) -> bool {
    shutdown_matches(
        sentinel_sys::fileid::of_path(Path::new("/proc/1/exe")).ok(),
        shutdown,
    )
}

/// PID 1's executable is the recorded systemd-shutdown (both known).
pub fn shutdown_matches(
    pid1: Option<sentinel_common::wire::FileId>,
    shutdown: Option<sentinel_common::wire::FileId>,
) -> bool {
    matches!((pid1, shutdown), (Some(a), Some(b)) if a.is_set() && a == b)
}

/// The kernel interfaces that kill processes outside task_kill (S5 §1.2):
/// SysRq's every-process signals and the memory-failure page offliners.
pub const KILL_SWITCHES: [&str; 3] = [
    "/proc/sysrq-trigger",
    "/sys/devices/system/memory/hard_offline_page",
    "/sys/devices/system/memory/soft_offline_page",
];

/// `/usr`: what PID 1 runs when it starts again -- systemd, its libraries,
/// systemd-shutdown -- lives here, so nothing is mounted on or under it
/// where PID 1 would see it (S5 §1.2).
pub const USR_DIR: &str = "/usr";

/// The loader files of PID 1 (S5 §1.2): a dynamic systemd, started again,
/// loads what `ld.so.preload` names, and where `ld.so.cache` says its
/// libraries are.
pub const LOADER_FILES: [&str; 2] = ["ld.so.preload", "ld.so.cache"];

/// `GUARDED_SYSFILES` entries (S5 §1.2), each `FileId` with its `SYSFILE_*`
/// bits: every kill switch present; `/usr`; `root_dir`, whose entries PID
/// 1's next exec goes through (guarded by name); `etc_dir` and `run_dir`; the loader
/// files in `etc_dir`; `systemd` in each, its `system.conf`, its
/// `system.conf.d` and every entry there -- a drop-in can set
/// `ManagerEnvironment=LD_PRELOAD=`, which systemd puts in its own
/// environment and carries into its next start. What does not exist yet is
/// guarded by its name in the directory that would hold it.
fn guarded_sysfiles(
    root_dir: &Path,
    etc_dir: &Path,
    run_dir: &Path,
) -> Result<Vec<(sentinel_common::wire::FileId, u32)>, KernelError> {
    use sentinel_common::wire::{
        FileId, MAX_GUARDED_SYSFILES, SYSFILE_CONFD, SYSFILE_ETC, SYSFILE_KEEP,
        SYSFILE_KILL_SWITCH, SYSFILE_LOADER, SYSFILE_ROOT, SYSFILE_RUN, SYSFILE_SYSTEMD,
        SYSFILE_USR,
    };
    let id = |p: &Path| match sentinel_sys::fileid::of_path(p) {
        Ok(id) => Ok(Some(id)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => ke(format!("cannot identify {}: {e}", p.display())),
    };
    let mut out: Vec<(FileId, u32)> = Vec::new();
    let mut add = |f: FileId, b: u32| match out.iter_mut().find(|(g, _)| *g == f) {
        Some((_, bits)) => *bits |= b,
        None => out.push((f, b)),
    };
    for k in KILL_SWITCHES {
        if let Some(f) = id(Path::new(k))? {
            add(f, SYSFILE_KILL_SWITCH);
        }
    }
    match id(Path::new(USR_DIR))? {
        Some(f) => add(f, SYSFILE_USR),
        None => return ke(format!("{USR_DIR} is missing")),
    }
    match id(root_dir)? {
        Some(f) => add(f, SYSFILE_ROOT),
        None => return ke(format!("{} is missing", root_dir.display())),
    }
    for (dir, own) in [(etc_dir, SYSFILE_ETC), (run_dir, SYSFILE_RUN)] {
        match id(dir)? {
            Some(f) => add(f, own | SYSFILE_KEEP),
            None => return ke(format!("{} is missing", dir.display())),
        }
        let systemd = dir.join("systemd");
        let Some(f) = id(&systemd)? else { continue };
        add(f, SYSFILE_SYSTEMD | SYSFILE_KEEP);
        if let Some(f) = id(&systemd.join("system.conf"))? {
            add(f, SYSFILE_LOADER);
        }
        let confd = systemd.join("system.conf.d");
        let Some(f) = id(&confd)? else { continue };
        add(f, SYSFILE_CONFD | SYSFILE_KEEP);
        let entries = std::fs::read_dir(&confd)
            .map_err(|e| KernelError(format!("{}: {e}", confd.display())))?;
        for e in entries.flatten() {
            if let Some(f) = id(&e.path())? {
                add(f, SYSFILE_LOADER);
            }
        }
    }
    for name in LOADER_FILES {
        if let Some(f) = id(&etc_dir.join(name))? {
            add(f, SYSFILE_LOADER);
        }
    }
    if out.len() > MAX_GUARDED_SYSFILES {
        return ke(format!(
            "{} files to guard exceed GUARDED_SYSFILES's {MAX_GUARDED_SYSFILES}",
            out.len()
        ));
    }
    Ok(out)
}

/// Make the contents of `GUARDED_SYSFILES` exactly `entries`, new first.
fn reseed_sysfiles(
    bpf: &mut aya::Ebpf,
    entries: &[(sentinel_common::wire::FileId, u32)],
) -> Result<(), KernelError> {
    let mut m = hash_map::<PodFileId, u32>(bpf, "GUARDED_SYSFILES")?;
    for (id, bits) in entries {
        m.insert(&PodFileId(*id), bits, 0)
            .map_err(|e| KernelError(format!("GUARDED_SYSFILES: {}", chain(&e))))?;
    }
    let stale: Vec<PodFileId> = m
        .keys()
        .filter_map(Result::ok)
        .filter(|k| !entries.iter().any(|(id, _)| *id == k.0))
        .collect();
    for k in stale {
        m.remove(&k)
            .map_err(|e| KernelError(format!("GUARDED_SYSFILES: clear: {}", chain(&e))))?;
    }
    Ok(())
}

/// Where PID 1's files are (S5 §1.2): the defaults, or the VM scenarios'
/// stand-ins.
pub struct SystemPaths<'a> {
    /// systemd-shutdown: PID 1 running it may signal the daemon.
    pub shutdown_exe: &'a Path,
    /// systemd-executor: what places a restarted daemon in its unit's
    /// cgroup (S5 §4 gauntlet, P1).
    pub executor_exe: &'a Path,
    /// The directory of `ld.so.preload`, `ld.so.cache` and `systemd/`.
    pub etc_dir: &'a Path,
    /// The directory of `systemd/system.conf.d`.
    pub run_dir: &'a Path,
    /// The directory of `lib64`, `lib`, `bin`, `sbin`, `usr`, `etc`, `run`.
    pub root_dir: &'a Path,
    /// The directory whose filesystem is `/usr`'s generation subvolume for
    /// the lockdown and the module source check (S5 §3.1, §3.5). `/usr`,
    /// except for a debug build's `--usr-dir`.
    pub usr_dir: &'a Path,
    /// Debug builds only (`--test-skip-attach`): this LSM program is not
    /// attached, as if the kernel had refused it -- a degraded start for the
    /// VM scenarios. A release build always passes `None`.
    pub skip_attach: Option<&'a str>,
}

/// What both start paths need.
struct Start<'a> {
    cfg: sentinel_common::wire::KConfig,
    /// The `/usr` check `cfg` holds (S5 §3.1), and the directory it read.
    usr: UsrCheck,
    usr_dir: PathBuf,
    shutdown: sentinel_common::wire::FileId,
    sysfiles: Vec<(sentinel_common::wire::FileId, u32)>,
    executor: sentinel_common::wire::FileId,
    exe: sentinel_common::wire::FileId,
    on_overlayfs: bool,
    tables: &'a sentinel_rules::compile::Tables,
    guarded: &'a [PathBuf],
    files: Vec<GuardedFile>,
    loaders: &'a [PathBuf],
    system_dirs: Vec<PathBuf>,
    skip_attach: Option<&'a str>,
}

/// The pinned link a restart anchors the kernel side on: an LSM program of
/// it uses the pinned `GUARDED_BPF`, which no forgery can arrange while the
/// guard refuses untrusted LSM loads (S5 §1.2).
const ANCHOR_LINK: &str = "guard_umount";

/// Mount a fresh bpffs on `path`.
fn mount_bpffs(path: &Path) -> Result<(), KernelError> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| KernelError(format!("{}: path contains NUL", path.display())))?;
    // SAFETY: every pointer is a NUL-terminated string that outlives the call.
    let rc = unsafe {
        libc::mount(
            c"bpf".as_ptr(),
            c.as_ptr(),
            c"bpf".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC | libc::MS_RELATIME,
            c"mode=700".as_ptr().cast(),
        )
    };
    if rc != 0 {
        return ke(format!(
            "cannot mount a bpffs on {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Remove every pin under `root`'s `maps/` and `links/`: a first start
/// replaces what an earlier, unfinished one left.
fn clear_pins(root: &Path) -> Result<(), KernelError> {
    for sub in ["maps", "links"] {
        let dir = root.join(sub);
        let entries =
            std::fs::read_dir(&dir).map_err(|e| KernelError(format!("{}: {e}", dir.display())))?;
        for e in entries.flatten() {
            std::fs::remove_file(e.path())
                .map_err(|err| KernelError(format!("stale pin {}: {err}", e.path().display())))?;
        }
    }
    Ok(())
}

/// The ring map `name` for the drain thread, and a second handle on it to
/// pin and guard (`EVENTS`; `COMMITS`, S5 §3.2).
fn take_ring_map(
    bpf: &mut aya::Ebpf,
    name: &str,
) -> Result<(aya::maps::RingBuf<aya::maps::MapData>, aya::maps::MapData), KernelError> {
    use std::os::fd::AsFd;
    let map = bpf
        .take_map(name)
        .ok_or_else(|| KernelError(format!("{name} missing")))?;
    let dup = match &map {
        aya::maps::Map::RingBuf(d) => d
            .fd()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|e| KernelError(format!("{name}: {e}")))?,
        _ => return ke(format!("{name} is not a ring buffer")),
    };
    let handle = aya::maps::MapData::from_fd(dup)
        .map_err(|e| KernelError(format!("{name}: {}", chain(&e))))?;
    let ring =
        aya::maps::RingBuf::try_from(map).map_err(|e| KernelError(format!("{name}: {e}")))?;
    Ok((ring, handle))
}

/// The kernel id of the map `name` of the loaded object.
fn map_id(bpf: &aya::Ebpf, name: &str) -> Result<u32, KernelError> {
    use aya::maps::Map;
    let data = match bpf.map(name) {
        Some(
            Map::Array(d)
            | Map::ArrayOfMaps(d)
            | Map::HashMap(d)
            | Map::PerCpuArray(d)
            | Map::RingBuf(d)
            | Map::Unsupported(d),
        ) => d,
        Some(_) => return ke(format!("{name}: an unexpected map type")),
        None => return ke(format!("{name} missing")),
    };
    data.info()
        .map(|i| i.id())
        .map_err(|e| KernelError(format!("map {name}: {}", chain(&e))))
}

/// Add `keys` to `GUARDED_BPF`.
fn guard_insert(bpf: &mut aya::Ebpf, keys: &[u64]) -> Result<(), KernelError> {
    let mut m = hash_map::<u64, u8>(bpf, "GUARDED_BPF")?;
    for k in keys {
        m.insert(k, &1u8, 0)
            .map_err(|e| KernelError(format!("GUARDED_BPF: {}", chain(&e))))?;
    }
    Ok(())
}

/// Attach the LSM program `name` to `hook`, or its `OLD_PROGRAMS` one when the
/// kernel refuses it: the link, or why there is none.
fn attach_lsm(
    bpf: &mut aya::Ebpf,
    btf: &aya::Btf,
    name: &str,
    hook: &str,
) -> Result<Result<aya::programs::links::FdLink, String>, KernelError> {
    let old = OLD_PROGRAMS.iter().find(|(new, _)| *new == name);
    let mut refused = Vec::new();
    for name in std::iter::once(name).chain(old.map(|(_, old)| *old)) {
        let Some(prog) = bpf.program_mut(name) else {
            return ke(format!("program {name} missing"));
        };
        let prog: &mut aya::programs::Lsm = match prog.try_into() {
            Ok(p) => p,
            Err(e) => return ke(format!("{name} is not an LSM program: {e}")),
        };
        let link = prog
            .load(hook, btf)
            .and_then(|()| prog.attach())
            .and_then(|id| prog.take_link(id));
        match link {
            Ok(link) => return Ok(Ok(link.into())),
            Err(e) => refused.push(e.to_string()),
        }
    }
    Ok(Err(refused.join("\nand the one for an older kernel: ")))
}

/// Guard a link and its program the moment it is attached.
fn guard_link(bpf: &mut aya::Ebpf, link: &aya::programs::links::FdLink) -> Result<(), KernelError> {
    let info = link
        .info()
        .map_err(|e| KernelError(format!("link info: {}", chain(&e))))?;
    guard_insert(
        bpf,
        &guard_keys(&[], &[info.program_id()], &[info.id()], &[])?,
    )
}

/// Guard the memfd program, whose perf-event link has no id of its own.
fn guard_memfd(bpf: &mut aya::Ebpf) -> Result<(), KernelError> {
    let id = bpf
        .program("memfd")
        .ok_or_else(|| KernelError("program memfd missing".to_string()))?
        .info()
        .map_err(|e| KernelError(format!("memfd: {}", chain(&e))))?
        .id();
    guard_insert(bpf, &guard_keys(&[], &[id], &[], &[])?)
}

/// Pin every map so the kernel side outlives this process (spec §8.1).
/// Already-pinned paths are left alone.
fn pin_maps(bpf: &aya::Ebpf) -> Result<(), KernelError> {
    for name in MAP_NAMES {
        let path = map_pin_path(name);
        if path.exists() {
            continue;
        }
        if let Some(m) = bpf.map(name) {
            if let Err(e) = m.pin(&path) {
                return ke(format!("cannot pin map {name}: {e}"));
            }
        }
    }
    Ok(())
}

/// Load and attach the memfd tracepoint. Its link is a perf event, which has
/// no `FdLink`, so there is nothing to pin and a restart re-attaches it.
fn attach_memfd_on(bpf: &mut aya::Ebpf) -> Result<(), KernelError> {
    let prog: &mut aya::programs::TracePoint =
        match bpf.program_mut("memfd").and_then(|p| p.try_into().ok()) {
            Some(p) => p,
            None => return ke("program memfd missing"),
        };
    prog.load()
        .map_err(|e| KernelError(format!("memfd: {e}")))?;
    prog.attach("syscalls", "sys_enter_memfd_create")
        .map(|_| ())
        .map_err(|e| KernelError(format!("memfd: {e}")))
}

fn array<'a, T: aya::Pod>(
    bpf: &'a mut aya::Ebpf,
    name: &'static str,
) -> Result<aya::maps::Array<&'a mut aya::maps::MapData, T>, KernelError> {
    let m = bpf
        .map_mut(name)
        .ok_or_else(|| KernelError(format!("{name} missing")))?;
    aya::maps::Array::try_from(m).map_err(|e| KernelError(format!("{name}: {e}")))
}

/// One map re-opened from its pin. `Map::from_map_data` is aya's documented
/// route from a `MapData` obtained with `from_pin` to a typed handle.
fn pinned_map(name: &str) -> Result<aya::maps::Map, KernelError> {
    let data = aya::maps::MapData::from_pin(map_pin_path(name))
        .map_err(|e| KernelError(format!("pinned {name}: {}", chain(&e))))?;
    aya::maps::Map::from_map_data(data)
        .map_err(|e| KernelError(format!("pinned {name}: {}", chain(&e))))
}

/// An array map re-opened from its pin, for the restart path.
fn pinned_array<T: aya::Pod>(
    name: &'static str,
) -> Result<aya::maps::Array<aya::maps::MapData, T>, KernelError> {
    aya::maps::Array::try_from(pinned_map(name)?)
        .map_err(|e| KernelError(format!("pinned {name}: {e}")))
}

fn hash_map<'a, K: aya::Pod, V: aya::Pod>(
    bpf: &'a mut aya::Ebpf,
    name: &'static str,
) -> Result<aya::maps::HashMap<&'a mut aya::maps::MapData, K, V>, KernelError> {
    let m = bpf
        .map_mut(name)
        .ok_or_else(|| KernelError(format!("{name} missing")))?;
    aya::maps::HashMap::try_from(m).map_err(|e| KernelError(format!("{name}: {e}")))
}

fn set_array<T: aya::Pod>(
    bpf: &mut aya::Ebpf,
    name: &'static str,
    index: u32,
    value: T,
) -> Result<(), KernelError> {
    let mut a = array::<T>(bpf, name)?;
    a.set(index, &value, 0)
        .map_err(|e| KernelError(format!("{name}[{index}]: {e}")))
}

/// PID 1's ELF interpreter: a dynamic systemd's next exec goes through it
/// (S5 §1.2), so it is a guarded file whether or not PID 1 maps it now.
pub const ELF_INTERP: &str = "/lib64/ld-linux-x86-64.so.2";

/// Where PID 1's mappings are read.
pub const INIT_PROC: &str = "/proc/1";

/// `kind:dev:id:ino` -- a `FileId` as the logs show it, every field.
pub fn show_file_id(id: &sentinel_common::wire::FileId) -> String {
    format!("{}:{}:{}:{}", id.kind, id.dev, id.id, id.ino)
}

/// A file the file guard marks `GM_GUARD` by its own identity (S5 §1.4).
#[derive(Debug)]
pub struct GuardedFile {
    pub path: PathBuf,
    pub id: sentinel_common::wire::FileId,
    pub fd: std::os::fd::OwnedFd,
}

/// The guarded files, how many of them PID 1 maps, and what to log.
#[derive(Debug, Default)]
pub struct GuardedFiles {
    pub files: Vec<GuardedFile>,
    /// How many distinct regular files PID 1 maps.
    pub pid1: usize,
    /// One line each, `warning:` first for what could not be read.
    pub log: Vec<String>,
}

impl GuardedFiles {
    fn push(&mut self, path: PathBuf, id: sentinel_common::wire::FileId, fd: std::os::fd::OwnedFd) {
        if !self.files.iter().any(|f| f.id == id) {
            self.files.push(GuardedFile { path, id, fd });
        }
    }
}

/// The files the file guard marks as guarded files (S5 §1.4), each once:
/// sentineld's own executable (plan amendment 9), systemd-shutdown, the ELF
/// interpreter -- each resolved -- and every regular file PID 1 maps (read
/// from `init`, its /proc directory): its binary and libraries. With `/usr`
/// remounted read-write or its btrfs read-only property flipped, none of
/// them can be rewritten in place, removed, renamed over, linked, truncated
/// or chmod'ed. A file that is not there is skipped; PID 1's mappings that
/// cannot be read are a warning, not an error.
pub fn guarded_files(exe: &Path, shutdown: &Path, interp: &Path, init: &Path) -> GuardedFiles {
    use std::os::fd::AsFd;
    let mut g = GuardedFiles::default();
    for p in [exe, shutdown, interp] {
        let identify = sentinel_sys::fileid::open_path(p)
            .and_then(|fd| Ok((sentinel_sys::fileid::of_fd(fd.as_fd())?, fd)));
        match identify {
            Ok((id, fd)) => {
                let shown = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
                g.log.push(format!(
                    "file guard: {} is a guarded file ({})",
                    shown.display(),
                    show_file_id(&id)
                ));
                g.push(shown, id, fd);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => g.log.push(format!(
                "warning: file guard: cannot identify {}: {e}",
                p.display()
            )),
        }
    }
    match sentinel_sys::marks::mapped_files(init) {
        Ok(files) if files.is_empty() => g.log.push(format!(
            "warning: file guard: no file PID 1 maps could be read from {}",
            init.display()
        )),
        Ok(files) => {
            let n = files.len();
            let ids: Vec<String> = files.iter().map(|(_, id, _)| show_file_id(id)).collect();
            g.log.push(format!(
                "file guard: {n} {} PID 1 maps {} guarded: {}",
                if n == 1 { "file" } else { "files" },
                if n == 1 { "is" } else { "are" },
                ids.join(",")
            ));
            g.pid1 = n;
            for (path, id, fd) in files {
                g.push(path, id, fd);
            }
        }
        Err(e) => g.log.push(format!(
            "warning: file guard: cannot read the files PID 1 maps from {}: {e}",
            init.display()
        )),
    }
    g
}

/// The file guard (S5 §1.4): mark the guarded directories, everything up to
/// two levels below them and their ancestors, and the guarded files, each
/// OR-ed into what it carries -- a restart takes no mark off a file a
/// previous instance marked -- and hold an fd to each. A target that cannot
/// be marked is a warning.
fn mark_guarded(
    sink: &mut dyn sentinel_sys::marks::MarkSink,
    dirs: &[PathBuf],
    files: Vec<GuardedFile>,
    held: &mut sentinel_sys::marks::HeldMarks,
) -> Result<(), KernelError> {
    let targets = sentinel_sys::marks::guard_targets(dirs)
        .map_err(|e| KernelError(format!("file guard: {e}")))?;
    for w in sentinel_sys::marks::apply(sink, &targets, held) {
        eprintln!("sentineld: warning: file guard: {w}");
    }
    // A directory above that is a mount point has a second one under it, which
    // its path does not show: renamed or removed from a private mount
    // namespace, it takes the mount with it.
    for dir in dirs {
        let hidden = sentinel_sys::mounts::mount_id_of(dir)
            .and_then(sentinel_sys::mounts::chain)
            .map_err(|e| KernelError(format!("the mounts above it: {e}")))
            .and_then(|chain| under_mounts(&chain));
        let marked = hidden.and_then(|all| {
            all.into_iter().try_for_each(|(at, fd)| {
                sentinel_sys::marks::mark_held(
                    sink,
                    at,
                    fd,
                    sentinel_common::wire::GM_ANCESTOR,
                    held,
                )
                .map_err(|e| KernelError(e.to_string()))
            })
        });
        if let Err(e) = marked {
            eprintln!(
                "sentineld: warning: file guard: what {} hangs on can be moved away: {e}",
                dir.display()
            );
        }
    }
    for f in files {
        let shown = f.path.display().to_string();
        let r = sentinel_sys::marks::mark_held(
            sink,
            f.path,
            f.fd,
            sentinel_common::wire::GM_GUARD,
            held,
        );
        if let Err(e) = r {
            eprintln!("sentineld: warning: file guard: cannot mark {shown}: {e}");
        }
    }
    eprintln!("sentineld: file guard holds {} marked inodes", held.len());
    Ok(())
}

/// The cgroup guard (S5 §1.5): mark the daemon's cgroup `rel` and every
/// file in it, its parents and their `cgroup.kill` and `cgroup.freeze`,
/// holding an fd to each, then take the guard's bits off every other inode
/// that carries them -- what a previous instance's cgroup left, gone with
/// it. `None` (the root cgroup) marks nothing. A cgroup whose files cannot
/// be listed, or a mark that cannot be made or taken off, is a warning:
/// the directory's mark still covers every name under it.
fn mark_cgroup(
    ids: &mut aya::maps::HashMap<&mut aya::maps::MapData, FileIdKey, u32>,
    rel: Option<&str>,
    held: &mut sentinel_sys::marks::HeldMarks,
) {
    use sentinel_sys::marks::{apply, cgroup_files, cgroup_targets, stale_cgroup_marks};
    let dirs = rel.map_or_else(Vec::new, |r| cgroup_targets(Path::new(CGROUP_ROOT), r));
    let files = cgroup_files(&dirs).unwrap_or_else(|e| {
        eprintln!("sentineld: warning: cgroup guard: cannot list sentineld's cgroup: {e}");
        Vec::new()
    });
    let targets: Vec<(PathBuf, u32)> = dirs.iter().chain(files.iter()).cloned().collect();
    for w in apply(ids, &targets, held) {
        eprintln!("sentineld: warning: cgroup guard: {w}");
    }
    let keep: Vec<sentinel_common::wire::FileId> = targets
        .iter()
        .filter_map(|(p, _)| sentinel_sys::fileid::of_path(p).ok())
        .collect();
    let entries: Vec<(sentinel_common::wire::FileId, u32)> = ids
        .iter()
        .filter_map(Result::ok)
        .map(|(k, v)| (k.0, v))
        .collect();
    for (id, m) in stale_cgroup_marks(&entries, &keep) {
        let r = if m == 0 {
            ids.remove(&FileIdKey(id))
        } else {
            ids.insert(&FileIdKey(id), &m, 0)
        };
        if let Err(e) = r {
            eprintln!(
                "sentineld: warning: cgroup guard: cannot unmark {}: {e}",
                show_file_id(&id)
            );
        }
    }
    match (rel, dirs.first()) {
        (Some(r), Some((own, _))) => {
            let n = files
                .iter()
                .filter(|(p, _)| p.parent() == Some(own.as_path()))
                .count();
            // The daemon's own slice, guarded whole (S5 §1.5).
            let whole = match dirs.get(1) {
                Some((p, b)) if b & sentinel_common::wire::GM_CG_SELF != 0 => {
                    format!(", {} guarded whole", p.display())
                }
                _ => String::new(),
            };
            eprintln!(
                "sentineld: cgroup guard: {r} ({n} files) and {} parents{whole}",
                dirs.len() - 1
            );
        }
        (Some(r), None) => {
            eprintln!("sentineld: warning: cgroup guard: {r} is not under {CGROUP_ROOT}; nothing is marked")
        }
        (None, _) => eprintln!(
            "sentineld: cgroup guard: sentineld runs in the root cgroup; nothing is marked"
        ),
    }
}

/// The alert store's marker (S5 §1.4): marks a file the store creates
/// `GM_GUARD` in `GUARD_IDS`, and holds an fd to it, until the store deletes
/// the file (code scanning alert #106).
pub struct StoreMarker {
    ids: aya::maps::HashMap<aya::maps::MapData, FileIdKey, u32>,
    held: sentinel_sys::marks::HeldMarks,
}

impl std::fmt::Debug for StoreMarker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreMarker")
            .field("held", &self.held.len())
            .finish()
    }
}

impl crate::alert::FileMarker for StoreMarker {
    fn mark(&mut self, f: &std::fs::File) -> Result<(), String> {
        let fd = f.try_clone().map_err(|e| e.to_string())?.into();
        sentinel_sys::marks::mark_held(
            &mut self.ids,
            PathBuf::new(),
            fd,
            sentinel_common::wire::GM_GUARD,
            &mut self.held,
        )
        .map_err(|e| e.to_string())
    }

    fn release(&mut self, f: &std::fs::File) -> Result<(), String> {
        use std::os::fd::AsFd;
        sentinel_sys::marks::release_held(
            &mut self.ids,
            f.as_fd(),
            sentinel_common::wire::GM_GUARD,
            &mut self.held,
        )
        .map(drop)
        .map_err(|e| e.to_string())
    }
}

/// The heartbeat thread's own handle on `HEARTBEAT` (S5 §2.6): a dup of
/// this instance's map fd, so it needs no `BPF_OBJ_GET`, no lock, and
/// outlives a re-pin onto a fresh bpffs.
pub struct HeartbeatWriter(aya::maps::Array<aya::maps::MapData, u64>);

impl crate::heartbeat::Beat for HeartbeatWriter {
    fn beat(&mut self, ns: u64) -> Result<(), KernelError> {
        self.0
            .set(0, &ns, 0)
            .map_err(|e| KernelError(format!("HEARTBEAT: {e}")))
    }
}

/// Make `DEV_CLASSES` hold `classes` (code scanning alert #105): take out
/// the keys it no longer has -- devices that are gone, so nothing present
/// loses its class -- then insert every entry, which a full map of stale
/// keys would otherwise refuse.
fn reseed_dev_classes(
    bpf: &mut aya::Ebpf,
    classes: &std::collections::BTreeMap<u32, u8>,
) -> Result<(), KernelError> {
    let mut m = hash_map::<u32, u8>(bpf, "DEV_CLASSES")?;
    let stale: Vec<u32> = m
        .keys()
        .filter_map(Result::ok)
        .filter(|k| !classes.contains_key(k))
        .collect();
    for k in stale {
        m.remove(&k)
            .map_err(|e| KernelError(format!("DEV_CLASSES: clear: {}", chain(&e))))?;
    }
    for (key, class) in classes {
        m.insert(key, class, 0)
            .map_err(|e| map_err("DEV_CLASSES", format!("{key:#x}"), chain(&e)))?;
    }
    Ok(())
}

/// Make `BPF_LOADERS` the `FileId`s of `[sentinel] bpf_loaders` (S5 §1.3).
/// A path that cannot be identified -- not there (yet) -- is skipped with a
/// warning, and so is a file on overlayfs, whose identity no exec matches
/// (S5 §1 spike row f). What the config no longer lists goes first, so a
/// restart drops it and the map never holds more than the list; an entry
/// both lists hold stays in throughout. A start that drops an entry bumps
/// LOADER_GEN (S5 §2.4).
fn reseed_loaders(bpf: &mut aya::Ebpf, loaders: &[PathBuf]) -> Result<(), KernelError> {
    let mut ids = Vec::with_capacity(loaders.len());
    for p in loaders {
        match sentinel_sys::fileid::of_path(p) {
            Ok(id) => {
                if sentinel_sys::fileid::on_overlayfs(p).unwrap_or(false) {
                    eprintln!(
                        "sentineld: warning: bpf loader {} is on overlayfs: no exec of it earns \
                         the loader mark",
                        p.display()
                    );
                }
                eprintln!("sentineld: bpf loader {} ({id:?})", p.display());
                ids.push(id);
            }
            Err(e) => eprintln!("sentineld: bpf loader {} skipped: {e}", p.display()),
        }
    }
    let removed = remove_loaders_not_in(bpf, &ids)?;
    {
        let mut m = hash_map::<PodFileId, u8>(bpf, "BPF_LOADERS")?;
        for id in &ids {
            m.insert(&PodFileId(*id), &1u8, 0)
                .map_err(|e| KernelError(format!("BPF_LOADERS: {}", chain(&e))))?;
        }
    }
    if removed > 0 {
        let gen = bump_loader_gen(bpf)?;
        eprintln!("sentineld: {removed} bpf loader(s) dropped; LOADER_GEN {gen}");
    }
    Ok(())
}

/// Remove every `BPF_LOADERS` entry whose identity is not in `keep`;
/// returns how many went. First of the two steps of a revocation (S5 §2.4).
fn remove_loaders_not_in(
    bpf: &mut aya::Ebpf,
    keep: &[sentinel_common::wire::FileId],
) -> Result<usize, KernelError> {
    let mut m = hash_map::<PodFileId, u8>(bpf, "BPF_LOADERS")?;
    let stale: Vec<PodFileId> = m
        .keys()
        .filter_map(Result::ok)
        .filter(|k| !keep.contains(&k.0))
        .collect();
    for k in &stale {
        m.remove(k)
            .map_err(|e| KernelError(format!("BPF_LOADERS: clear: {}", chain(&e))))?;
    }
    Ok(stale.len())
}

/// Bump `LOADER_GEN`, the second step (S5 §2.4): every loader mark made
/// before stops counting. Returns the new generation.
fn bump_loader_gen(bpf: &mut aya::Ebpf) -> Result<u32, KernelError> {
    let mut a = array::<u32>(bpf, "LOADER_GEN")?;
    let cur = a
        .get(&0, 0)
        .map_err(|e| KernelError(format!("LOADER_GEN: {e}")))?;
    let next = sentinel_common::wire::next_loader_gen(cur);
    a.set(0, &next, 0)
        .map_err(|e| KernelError(format!("LOADER_GEN: {e}")))?;
    Ok(next)
}

/// The vmlinux BTF id of the function `name`, if the kernel has one.
fn btf_func_id(btf: &aya::Btf, name: &str) -> Option<u32> {
    btf.id_by_type_name_kind(name, aya_obj::btf::BtfKind::Func)
        .ok()
}

/// The vmlinux BTF id of the struct `name`, if the kernel has one.
fn btf_struct_id(btf: &aya::Btf, name: &str) -> Option<u32> {
    btf.id_by_type_name_kind(name, aya_obj::btf::BtfKind::Struct)
        .ok()
}

/// `DENY_KFUNC_NAMES` resolved through `lookup` (plan amendment 15): the
/// `(name, BTF id)` of each the kernel has, and the names it lacks.
fn deny_kfunc_ids(
    lookup: impl Fn(&str) -> Option<u32>,
) -> (Vec<(&'static str, u32)>, Vec<&'static str>) {
    resolve_names(&sentinel_common::wire::DENY_KFUNC_NAMES, lookup)
}

/// `DENY_STRUCT_OPS_NAMES` resolved through `lookup` (amendment 15b).
fn deny_struct_ops_ids(
    lookup: impl Fn(&str) -> Option<u32>,
) -> (Vec<(&'static str, u32)>, Vec<&'static str>) {
    resolve_names(&sentinel_common::wire::DENY_STRUCT_OPS_NAMES, lookup)
}

fn resolve_names(
    names: &[&'static str],
    lookup: impl Fn(&str) -> Option<u32>,
) -> (Vec<(&'static str, u32)>, Vec<&'static str>) {
    let (mut found, mut missing) = (Vec::new(), Vec::new());
    for &name in names {
        match lookup(name) {
            Some(id) => found.push((name, id)),
            None => missing.push(name),
        }
    }
    (found, missing)
}

/// Make `DENY_KFUNCS` the BTF ids of `DENY_KFUNC_NAMES` (functions) and
/// `DENY_STRUCT_OPS_NAMES` (structs, amendment 15b) in `btf`, the
/// kernel's, and mark the set resolved (plan amendment 15). A name the
/// kernel lacks is skipped: nothing can use it. Without the kernel's BTF
/// the set is left unresolved -- the marker goes first -- and the guard
/// refuses every kfunc call to all but the daemon and PID 1, and every
/// struct_ops load to all but the daemon.
fn reseed_deny_kfuncs(bpf: &mut aya::Ebpf, btf: Option<&aya::Btf>) -> Result<(), KernelError> {
    use sentinel_common::wire::DENY_KFUNCS_RESOLVED as RESOLVED;
    let ids: Option<Vec<u32>> = btf.map(|btf| {
        let (found, missing) = deny_kfunc_ids(|n| btf_func_id(btf, n));
        for (name, id) in &found {
            eprintln!("sentineld: kfunc {name} refused to every program (btf id {id})");
        }
        for name in &missing {
            eprintln!("sentineld: kfunc {name} is not in the kernel's BTF: nothing to refuse");
        }
        // No sched_ext scheduler while the guard is on: one can starve the
        // daemon under the watchdog, and AIOS ships none.
        let (ops, ops_missing) = deny_struct_ops_ids(|n| btf_struct_id(btf, n));
        for (name, id) in &ops {
            eprintln!(
                "sentineld: struct_ops {name} refused to every program (btf id {id}): no \
                 sched_ext scheduler while the guard is on"
            );
        }
        for name in &ops_missing {
            eprintln!("sentineld: struct_ops {name} is not in the kernel's BTF: nothing to refuse");
        }
        found.into_iter().chain(ops).map(|(_, id)| id).collect()
    });
    let mut m = hash_map::<u32, u8>(bpf, "DENY_KFUNCS")?;
    let keys: Vec<u32> = m.keys().filter_map(Result::ok).collect();
    if ids.is_none() {
        eprintln!(
            "sentineld: warning: the kfunc deny set is unknown: every kfunc call is refused \
             but the daemon's and PID 1's, and every struct_ops load but the daemon's"
        );
        if keys.contains(&RESOLVED) {
            m.remove(&RESOLVED)
                .map_err(|e| KernelError(format!("DENY_KFUNCS: clear: {}", chain(&e))))?;
        }
    }
    let keep = ids.clone().unwrap_or_default();
    for k in keys {
        if k != RESOLVED && !keep.contains(&k) {
            m.remove(&k)
                .map_err(|e| KernelError(format!("DENY_KFUNCS: clear: {}", chain(&e))))?;
        }
    }
    for id in keep {
        m.insert(&id, &1u8, 0)
            .map_err(|e| KernelError(format!("DENY_KFUNCS: {}", chain(&e))))?;
    }
    if ids.is_some() {
        m.insert(&RESOLVED, &1u8, 0)
            .map_err(|e| KernelError(format!("DENY_KFUNCS: {}", chain(&e))))?;
    }
    Ok(())
}

/// `GUARDED_BPF` keys for Sentinel's maps, programs and links and the mounts
/// its pins hang on (S5 §1.2), sorted and without duplicates; an error when
/// they would not fit. `mounts` is the pins' bpffs mount and every mount
/// above it, bpffs first, each by its unique id.
pub fn guard_keys(
    maps: &[u32],
    progs: &[u32],
    links: &[u32],
    mounts: &[sentinel_sys::mounts::MountFacts],
) -> Result<Vec<u64>, KernelError> {
    use sentinel_common::wire::{
        bpf_guard_key, BPF_KIND_LINK, BPF_KIND_MAP, BPF_KIND_MOUNT, BPF_KIND_PROG, MAX_GUARDED_BPF,
    };
    let mut keys: Vec<u64> = maps
        .iter()
        .map(|&i| bpf_guard_key(BPF_KIND_MAP, i as u64))
        .chain(
            progs
                .iter()
                .map(|&i| bpf_guard_key(BPF_KIND_PROG, i as u64)),
        )
        .chain(
            links
                .iter()
                .map(|&i| bpf_guard_key(BPF_KIND_LINK, i as u64)),
        )
        .chain(mounts.iter().map(|m| bpf_guard_key(BPF_KIND_MOUNT, m.id)))
        .collect();
    keys.sort_unstable();
    keys.dedup();
    if keys.len() > MAX_GUARDED_BPF {
        return ke(format!(
            "{} BPF objects to guard exceed GUARDED_BPF's {MAX_GUARDED_BPF}",
            keys.len()
        ));
    }
    Ok(keys)
}

/// The keys of `existing` that `keys` (sorted) no longer holds.
fn stale_keys(existing: &[u64], keys: &[u64]) -> Vec<u64> {
    existing
        .iter()
        .copied()
        .filter(|k| keys.binary_search(k).is_err())
        .collect()
}

/// Make the contents of `GUARDED_BPF` exactly `keys`: the new keys go in
/// first and the stale ones come out after, so an object both sets guard is
/// never unguarded in between.
fn reseed_bpf<T: std::borrow::BorrowMut<aya::maps::MapData>>(
    m: &mut aya::maps::HashMap<T, u64, u8>,
    keys: &[u64],
) -> Result<(), KernelError> {
    for k in keys {
        m.insert(k, &1u8, 0)
            .map_err(|e| KernelError(format!("GUARDED_BPF: {}", chain(&e))))?;
    }
    let existing: Vec<u64> = m.keys().filter_map(Result::ok).collect();
    for k in stale_keys(&existing, keys) {
        m.remove(&k)
            .map_err(|e| KernelError(format!("GUARDED_BPF: clear: {}", chain(&e))))?;
    }
    Ok(())
}

/// The mounts whose unmount or move would take the pins with them (S5
/// §1.2): the bpffs mount `PIN_ROOT` is on and every mount above it, in
/// this process's mount namespace -- PID 1's.
fn guarded_chain() -> Result<Vec<sentinel_sys::mounts::MountFacts>, KernelError> {
    let id = sentinel_sys::mounts::mount_id_of(Path::new(PIN_ROOT))
        .map_err(|e| KernelError(format!("statx {PIN_ROOT}: {e}")))?;
    sentinel_sys::mounts::chain(id).map_err(|e| KernelError(format!("statmount {id}: {e}")))
}

/// The inodes the guarded mounts are mounted on (S5 §1.2): for each mount
/// of `chain` whose parent this process sees in its mount table, the
/// directory under it -- the bpffs's in sysfs, sysfs's in the root
/// filesystem. The kernel refuses an unmount that would take a copy of one
/// of them from a shared parent, whatever the copy's ids.
fn guarded_mountpoints(
    chain: &[sentinel_sys::mounts::MountFacts],
) -> Result<Vec<sentinel_common::wire::FileId>, KernelError> {
    let out = mountpoints_of(chain)?;
    if out.is_empty() {
        return ke("no mountpoint of the mounts the pins hang on is visible");
    }
    Ok(out)
}

/// Of the directories PID 1's next start reads or runs from (S5 §1.2) --
/// `/usr` (on AIOS the generation's read-only snapshot), `/etc` (the live
/// `@etc-live` subvolume) and `/run` -- those that are mounts of their own,
/// each with the mount it hangs on. Unmounted, each would bare the
/// directory beneath for anyone to fill: with PID 1's next binary, an
/// `ld.so.preload`, a `system.conf.d` drop-in or a `nextroot`. So each is
/// guarded like the mounts the pins hang on: by unique id, and its
/// mountpoint against a peer's unmount; systemd-shutdown may still unmount
/// it, as PID 1 or from the fork it unmounts in, `(sd-umount)`. A directory
/// of its parent's mount adds none.
fn own_mounts(dirs: &[PathBuf]) -> Result<Vec<[sentinel_sys::mounts::MountFacts; 2]>, KernelError> {
    let id = |p: &Path| {
        sentinel_sys::mounts::mount_id_of(p)
            .map_err(|e| KernelError(format!("statx {}: {e}", p.display())))
    };
    let stat = |m: u64| {
        sentinel_sys::mounts::statmount(m).map_err(|e| KernelError(format!("statmount {m}: {e}")))
    };
    let mut out: Vec<[sentinel_sys::mounts::MountFacts; 2]> = Vec::new();
    for dir in dirs {
        let (m, parent) = (id(dir)?, id(dir.parent().unwrap_or(dir))?);
        if !separate_mount(m, parent) || out.iter().any(|[o, _]| o.id == m) {
            continue;
        }
        let facts = stat(m)?;
        out.push([facts, stat(facts.parent)?]);
    }
    Ok(out)
}

/// A directory is a mount of its own: the mount it resolves on is not its
/// parent directory's.
pub fn separate_mount(dir: u64, parent: u64) -> bool {
    dir != parent
}

/// `chain` and the system directories' own mounts, for `GUARDED_BPF`.
fn with_own(
    chain: &[sentinel_sys::mounts::MountFacts],
    own: &[[sentinel_sys::mounts::MountFacts; 2]],
) -> Vec<sentinel_sys::mounts::MountFacts> {
    chain
        .iter()
        .copied()
        .chain(own.iter().map(|[m, _]| *m))
        .collect()
}

/// The inodes the mounts of `chain` are mounted on, each over the next
/// (see `guarded_mountpoints`); those whose parent this process does not
/// see are left out.
fn mountpoints_of(
    chain: &[sentinel_sys::mounts::MountFacts],
) -> Result<Vec<sentinel_common::wire::FileId>, KernelError> {
    under_mounts(chain)?
        .iter()
        .map(|(at, fd)| {
            sentinel_sys::fileid::of_fd(std::os::fd::AsFd::as_fd(fd))
                .map_err(|e| KernelError(format!("the mountpoint of {}: {e}", at.display())))
        })
        .collect()
}

/// The directories themselves, each with its mount's path and an fd to it.
fn under_mounts(
    chain: &[sentinel_sys::mounts::MountFacts],
) -> Result<Vec<(PathBuf, std::os::fd::OwnedFd)>, KernelError> {
    let info =
        names::read("/proc/self/mountinfo").map_err(|e| KernelError(format!("mountinfo: {e}")))?;
    let points = mount_points(&info);
    let mut out = Vec::new();
    for w in chain.windows(2) {
        let (child, parent) = (&w[0], &w[1]);
        let (Some(cp), Some(pp)) = (points.get(&child.old_id), points.get(&parent.old_id)) else {
            continue;
        };
        let Some(rel) = relative_to(cp, pp) else {
            return ke(format!("mount point {cp} is not under {pp}"));
        };
        let fd = sentinel_sys::mounts::mountpoint_fd(Path::new(pp), parent.id, Path::new(&rel))
            .map_err(|e| KernelError(format!("the mountpoint of {cp}: {e}")))?;
        out.push((PathBuf::from(cp), fd));
    }
    Ok(out)
}

/// `rel` such that `parent/rel` is `child`, for absolute mount points.
pub fn relative_to(child: &str, parent: &str) -> Option<String> {
    if parent == "/" {
        return child.strip_prefix('/').map(str::to_string);
    }
    let rest = child.strip_prefix(parent)?;
    if rest.is_empty() {
        return Some(String::new());
    }
    rest.strip_prefix('/').map(str::to_string)
}

/// Undo mountinfo's octal escapes (`\040` for a space, ...).
fn unescape_mountinfo(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let octal = b
            .get(i + 1..i + 4)
            .filter(|d| d.iter().all(|c| (b'0'..=b'7').contains(c)));
        match (b[i], octal) {
            (b'\\', Some(d)) => {
                out.push((d[0] - b'0') * 64 + (d[1] - b'0') * 8 + (d[2] - b'0'));
                i += 4;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Mount point of every mount in a mountinfo body, by its (old) id.
pub fn mount_points(mountinfo: &str) -> std::collections::HashMap<u32, String> {
    mountinfo
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            Some((f.first()?.parse().ok()?, unescape_mountinfo(f.get(4)?)))
        })
        .collect()
}

/// Make the contents of `GUARDED_MNTPTS` exactly `ids`, new ones first.
fn reseed_mountpoints(
    bpf: &mut aya::Ebpf,
    ids: &[sentinel_common::wire::FileId],
) -> Result<(), KernelError> {
    let mut m = hash_map::<PodFileId, u8>(bpf, "GUARDED_MNTPTS")?;
    for id in ids {
        m.insert(&PodFileId(*id), &1u8, 0)
            .map_err(|e| KernelError(format!("GUARDED_MNTPTS: {}", chain(&e))))?;
    }
    let stale: Vec<PodFileId> = m
        .keys()
        .filter_map(Result::ok)
        .filter(|k| !ids.contains(&k.0))
        .collect();
    for k in stale {
        m.remove(&k)
            .map_err(|e| KernelError(format!("GUARDED_MNTPTS: clear: {}", chain(&e))))?;
    }
    Ok(())
}

/// `id(group)` for each mount, for the log.
fn describe_mounts(mounts: &[sentinel_sys::mounts::MountFacts]) -> String {
    mounts
        .iter()
        .map(|m| format!("{}({})", m.id, m.peer_group))
        .collect::<Vec<_>>()
        .join(",")
}

/// A restart's view of its pins: the pinned `GUARDED_BPF`, and the program
/// of the pinned anchor link.
#[derive(Debug, Clone, Copy)]
pub struct Pinned {
    pub guard: u32,
    pub anchor_prog: Option<u32>,
}

/// The `GUARDED_BPF`-shaped maps on the host, split by whether a loaded LSM
/// program uses them (S5 §1.2). Only a live kernel side has those: while
/// the guard is up, no untrusted process loads an LSM program. A shaped map
/// that none uses is a decoy -- any root process can make one, so it never
/// blocks a start, but one that holds objects is worth an alert.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Sides {
    pub live: Vec<u32>,
    pub decoys: Vec<u32>,
}

/// Split `guard_maps` (`(id, holds objects)` of every `GUARDED_BPF`-shaped
/// map) by `lsm_maps`, the maps loaded LSM programs use.
pub fn split_guard_maps(
    guard_maps: &[(u32, bool)],
    lsm_maps: &std::collections::HashSet<u32>,
) -> Sides {
    let mut s = Sides::default();
    for &(id, full) in guard_maps {
        if lsm_maps.contains(&id) {
            s.live.push(id);
        } else if full {
            s.decoys.push(id);
        }
    }
    s
}

/// Whether this start may go on (S5 §1.2), given the live kernel sides and,
/// on a restart, its pins: the pinned `GUARDED_BPF` and whether the pinned
/// anchor link's LSM program uses it (`anchored`). A first start needs none
/// live: the trusted binary exec'd over a fresh bpffs would otherwise load a
/// second kernel side next to the live one. A restart needs its pins to be
/// the live side: a forged pin set would otherwise feed a trusted process
/// its maps.
pub fn check_kernel_sides(live: &[u32], pinned: Option<(u32, bool)>) -> Result<(), KernelError> {
    let list = |v: &[u32]| v.iter().map(u32::to_string).collect::<Vec<_>>().join(", ");
    match pinned {
        None if live.is_empty() => Ok(()),
        None => ke(format!(
            "a Sentinel kernel side is already loaded (GUARDED_BPF map {}), and {PIN_ROOT} \
             does not hold its pins (a bpffs mounted over the live one, or the pins were \
             removed): refusing to load a second one",
            list(live)
        )),
        Some((p, true)) if live.iter().all(|&l| l == p) => Ok(()),
        Some((p, anchored)) => {
            let others: Vec<u32> = live.iter().copied().filter(|&l| l != p).collect();
            let why = if anchored {
                format!("another is live: GUARDED_BPF map {}", list(&others))
            } else {
                format!("the program of its {ANCHOR_LINK} link does not use it")
            };
            ke(format!(
                "the pin set under {PIN_ROOT} (GUARDED_BPF map {p}) is not the live kernel \
                 side ({why}): refusing to drive it"
            ))
        }
    }
}

/// The maps each loaded LSM program uses, by program id.
type LsmMaps = std::collections::HashMap<u32, Vec<u32>>;

/// Every `GUARDED_BPF`-shaped map on the host, with whether it holds
/// objects, and the maps and programs of every loaded LSM program. An
/// object this process may not open (the guard refuses an untrusted
/// caller) is skipped; such a process cannot load or drive a kernel side
/// anyway.
fn scan_kernel_sides() -> (Vec<(u32, bool)>, LsmMaps) {
    use sentinel_common::wire::MAX_GUARDED_BPF;
    const BPF_PROG_TYPE_LSM: u32 = 29;
    let mut lsm = std::collections::HashMap::new();
    for p in aya::programs::loaded_programs().flatten() {
        // Only Sentinel's anchor program: another LSM program (systemd's
        // restrict-fs, loaded at every boot) can have a decoy bound to it
        // with BPF_PROG_BIND_MAP; binding to Sentinel's own needs an fd the
        // guard refuses, and while it is up no untrusted LSM program loads.
        if p.program_type() as u32 == BPF_PROG_TYPE_LSM && p.name_as_str() == Some(ANCHOR_LINK) {
            if let Ok(Some(ids)) = p.map_ids() {
                lsm.insert(p.id(), ids);
            }
        }
    }
    let mut guard_maps = Vec::new();
    for info in aya::maps::loaded_maps().flatten() {
        if info.name_as_str() != Some("GUARDED_BPF")
            || !matches!(info.map_type(), Ok(aya::maps::MapType::Hash))
            || info.key_size() != 8
            || info.value_size() != 1
            || info.max_entries() as usize != MAX_GUARDED_BPF
        {
            continue;
        }
        let full = aya::maps::MapData::from_id(info.id())
            .ok()
            .and_then(|d| aya::maps::Map::from_map_data(d).ok())
            .and_then(|m| aya::maps::HashMap::<_, u64, u8>::try_from(m).ok())
            .is_some_and(|m| m.keys().any(|k| k.is_ok()));
        guard_maps.push((info.id(), full));
    }
    (guard_maps, lsm)
}

/// `check_kernel_sides` against the host, for up to two seconds: a kernel
/// side whose daemon died and whose pins are gone is freed only after an RCU
/// grace period and a workqueue pass. The sides last seen, for the decoys.
fn settle_kernel_sides(pinned: Option<Pinned>) -> Result<Sides, KernelError> {
    const TRIES: u32 = 20;
    let mut attempt = 0;
    loop {
        attempt += 1;
        let (guard_maps, lsm) = scan_kernel_sides();
        let used: std::collections::HashSet<u32> = lsm.values().flatten().copied().collect();
        let sides = split_guard_maps(&guard_maps, &used);
        let pinned = pinned.map(|p| {
            let anchored = p
                .anchor_prog
                .and_then(|id| lsm.get(&id))
                .is_some_and(|maps| maps.contains(&p.guard));
            (p.guard, anchored)
        });
        match check_kernel_sides(&sides.live, pinned) {
            Ok(()) => return Ok(sides),
            Err(e) if attempt >= TRIES => return Err(e),
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(100)),
        }
    }
}

/// mnt_id of the mount holding `<usr_dir>/bin` (longest matching mount
/// point): the lockdown's check when `/usr`'s filesystem is not trusted.
fn usr_mnt_id(usr_dir: &Path) -> Result<u32, KernelError> {
    let info =
        names::read("/proc/self/mountinfo").map_err(|e| KernelError(format!("mountinfo: {e}")))?;
    let target = usr_dir.join("bin");
    let target = target.to_string_lossy();
    let target: &str = &target;
    let mut best: Option<(usize, u32)> = None;
    for line in info.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        if f.len() < 5 {
            continue;
        }
        let mp = f[4];
        let is_prefix = mp == "/"
            || target == mp
            || (target.starts_with(mp) && target.as_bytes().get(mp.len()) == Some(&b'/'));
        if is_prefix && best.is_none_or(|(l, _)| mp.len() >= l) {
            if let Ok(id) = f[0].parse() {
                best = Some((mp.len(), id));
            }
        }
    }
    best.map(|(_, id)| id)
        .ok_or_else(|| KernelError(format!("no mount found for {}", usr_dir.display())))
}

/// The swap's map writes against the loaded object -- on a restart, the
/// object loaded onto the pins, so these are the live maps either way.
struct BpfSink<'a>(&'a mut aya::Ebpf);

fn map_err(name: &str, i: impl std::fmt::Display, e: impl std::fmt::Display) -> KernelError {
    KernelError(format!("{name}[{i}]: {e}"))
}

impl TableSink for BpfSink<'_> {
    fn monotonic_ns(&mut self) -> u64 {
        crate::heartbeat::monotonic_ns()
    }
    fn active_set(&mut self) -> Result<u32, KernelError> {
        array::<u32>(self.0, "ACTIVE_SET")?
            .get(&0, 0)
            .map_err(|e| map_err("ACTIVE_SET", 0, e))
    }
    fn set_active(&mut self, set: u32) -> Result<(), KernelError> {
        set_array(self.0, "ACTIVE_SET", 0, set)
    }
    fn rcu_barrier(&mut self) -> Result<(), KernelError> {
        rcu_barrier(self.0)
    }
    fn set_rule_count(&mut self, set: u32, n: u32) -> Result<(), KernelError> {
        set_array(self.0, "RULE_COUNT", set, n)
    }
    fn set_rule(&mut self, set: u32, i: u32, r: &KRule) -> Result<(), KernelError> {
        set_array(self.0, "RULES", rule_slot(set, i), PodRule(*r))
    }
    fn fs_ids(&mut self, set: u32) -> Result<Vec<FsId>, KernelError> {
        // Every key is read, or none is used: a stale one left behind would
        // keep its slot bits in the new set.
        let keys = hash_map::<PodFsKey, u32>(self.0, "FILESYSTEMS")?
            .keys()
            .collect::<Result<Vec<PodFsKey>, _>>()
            .map_err(|e| KernelError(format!("FILESYSTEMS: {}", chain(&e))))?;
        Ok(keys
            .into_iter()
            .filter(|k| k.0.set == set)
            .map(|k| k.0.fs)
            .collect())
    }
    fn fs_set(&mut self, set: u32, fs: FsId, bits: u32) -> Result<(), KernelError> {
        let mut m = hash_map::<PodFsKey, u32>(self.0, "FILESYSTEMS")?;
        m.insert(&PodFsKey(fs_key(set, fs)), &bits, 0)
            .map_err(|e| map_err("FILESYSTEMS", format!("{set}/{fs:?}"), e))
    }
    fn fs_del(&mut self, set: u32, fs: FsId) -> Result<(), KernelError> {
        let mut m = hash_map::<PodFsKey, u32>(self.0, "FILESYSTEMS")?;
        m.remove(&PodFsKey(fs_key(set, fs)))
            .map_err(|e| map_err("FILESYSTEMS", format!("{set}/{fs:?}"), e))
    }
    fn set_cidr(&mut self, set: u32, i: u32, e: &CidrEntry) -> Result<(), KernelError> {
        set_array(self.0, "CIDRS", cidr_slot(set, i), PodCidr(*e))
    }
    fn set_port(&mut self, set: u32, i: u32, p: &PortRange) -> Result<(), KernelError> {
        set_array(self.0, "PORTS", port_slot(set, i), PodPort(*p))
    }
    fn set_uid(&mut self, set: u32, i: u32, v: u32) -> Result<(), KernelError> {
        set_array(self.0, "UID_LITERALS", uid_slot(set, i), v)
    }
}

/// The fd of the map `name` of the loaded object.
fn map_fd<'a>(bpf: &'a aya::Ebpf, name: &str) -> Result<std::os::fd::BorrowedFd<'a>, KernelError> {
    use aya::maps::Map;
    use std::os::fd::AsFd;
    match bpf.map(name) {
        Some(Map::Array(d) | Map::ArrayOfMaps(d)) => Ok(d.fd().as_fd()),
        Some(_) => ke(format!("{name}: an unexpected map type")),
        None => ke(format!("{name} missing")),
    }
}

/// Wait out an RCU grace period through the object's own `RCU_BARRIER`
/// (S5 §1.6): pinned, guarded and reopened like every other map.
fn rcu_barrier(bpf: &aya::Ebpf) -> Result<(), KernelError> {
    sentinel_sys::bpfsys::RcuBarrier::check(map_fd(bpf, "RCU_BARRIER")?, map_fd(bpf, "RCU_INNER")?)
        .and_then(|b| b.wait())
        .map_err(|e| KernelError(format!("RCU_BARRIER: {e}")))
}

/// What `look` finds at `path`, `TimedOut` when that takes too long. These
/// looks are made under the daemon's lock, and a part of the path may be a
/// user's: a symlink there can lead to a disk or a server that never answers.
fn in_time<T: Send + 'static>(
    path: &str,
    look: fn(&Path) -> std::io::Result<T>,
) -> std::io::Result<T> {
    use crate::errands::{Budget, Errands, PATIENCE};
    static TIME: std::sync::Mutex<Budget> =
        std::sync::Mutex::new(Budget::new(PATIENCE.saturating_mul(2)));
    static LOOKS: Errands<String> = Errands::new(&TIME);
    let at = PathBuf::from(path);
    LOOKS
        .ask(path.to_string(), move || look(&at))
        .unwrap_or_else(|| Err(std::io::ErrorKind::TimedOut.into()))
}

/// What an `exe_on` path names now (S5 §3.1): the root of a filesystem
/// identity, a directory inside one, or nothing. An error when that cannot be
/// told.
pub fn resolve_exe_on_path(path: &str) -> std::io::Result<ExeOn> {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    match in_time(path, sentinel_sys::fileid::fs_root) {
        Ok(Some(fs)) => Ok(ExeOn::Fs(fs)),
        Ok(None) => Ok(ExeOn::NotRoot),
        Err(e) if matches!(e.kind(), NotFound | NotADirectory) => Ok(ExeOn::Missing),
        Err(e) => Err(e),
    }
}

/// What each `exe_on` path named when that could last be told. An error takes
/// no rule away: the path stands for what it named before.
#[derive(Default)]
struct ExeOnSeen {
    last: std::collections::HashMap<String, ExeOn>,
    /// And what it stands for in the tables in force.
    in_force: std::collections::HashMap<String, ExeOn>,
}

impl ExeOnSeen {
    /// What `path` stands for, `now` being the answer of
    /// [`resolve_exe_on_path`].
    fn look(&mut self, path: &str, now: std::io::Result<ExeOn>) -> ExeOn {
        match now {
            Ok(r) => {
                self.last.insert(path.to_string(), r);
                r
            }
            Err(e) => {
                let last = self.last.get(path).copied().unwrap_or(ExeOn::Missing);
                eprintln!(
                    "sentineld: exe_on path {path} cannot be looked at ({e}): taken for what it \
                     was, {last:?}"
                );
                last
            }
        }
    }
}

/// Which identity the bind at each home target had when that could last be
/// told.
#[derive(Default)]
struct BindsSeen(std::collections::HashMap<String, sentinel_common::wire::FileId>);

impl BindsSeen {
    /// The identity of the bind at `target`, `now` being the answer of
    /// `fileid::bind_root`; `None` when there is none. No answer in time is no
    /// answer: its user can cause that, and what the bind refuses would be
    /// nobody's.
    fn look(
        &mut self,
        target: &str,
        now: std::io::Result<Option<sentinel_common::wire::FileId>>,
    ) -> Option<sentinel_common::wire::FileId> {
        use std::io::ErrorKind::{NotFound, TimedOut};
        match now {
            Ok(Some(id)) => {
                self.0.insert(target.to_string(), id);
            }
            Err(e) if e.kind() == TimedOut => {
                eprintln!("sentineld: home bind {target}: {e}: taken for what it was");
            }
            Ok(None) => {
                self.0.remove(target);
            }
            Err(e) => {
                if e.kind() != NotFound {
                    eprintln!("sentineld: home bind {target}: {e}");
                }
                self.0.remove(target);
            }
        }
        self.0.get(target).copied()
    }
}

/// [`ExeOnSeen::look`], saying so when a path matches nothing.
fn resolve_exe_on_logged(path: &str, seen: &std::cell::RefCell<ExeOnSeen>) -> ExeOn {
    let r = seen.borrow_mut().look(path, resolve_exe_on_path(path));
    match r {
        ExeOn::Fs(_) => {}
        ExeOn::NotRoot => eprintln!(
            "sentineld: exe_on path {path} is not the root of a filesystem; rules on it match nothing"
        ),
        ExeOn::Missing => eprintln!(
            "sentineld: exe_on path {path} does not exist; rules on it match nothing until it does"
        ),
    }
    r
}

fn write_tables(
    bpf: &mut aya::Ebpf,
    t: &sentinel_rules::compile::Tables,
    seen: &std::cell::RefCell<ExeOnSeen>,
) -> Result<ActiveSet, KernelError> {
    let looked = std::cell::RefCell::new(std::collections::HashMap::new());
    let at = apply_tables(&mut BpfSink(bpf), t, |p| {
        let r = resolve_exe_on_logged(p, seen);
        looked.borrow_mut().insert(p.to_string(), r);
        r
    })?;
    seen.borrow_mut().in_force = looked.into_inner();
    Ok(at)
}

impl Kernel for RealKernel {
    fn monotonic_ns(&self) -> u64 {
        crate::heartbeat::monotonic_ns()
    }

    fn resolve_exe_on(&self, path: &str) -> ExeOn {
        let now = resolve_exe_on_path(path);
        self.exe_on_seen.borrow_mut().look(path, now)
    }

    fn exe_on_in_force(&self, path: &str) -> ExeOn {
        let seen = self.exe_on_seen.borrow();
        seen.in_force.get(path).copied().unwrap_or(ExeOn::Missing)
    }

    fn refresh_usr(&mut self) -> Result<Option<String>, KernelError> {
        let now = read_usr_check(&self.usr_dir)?;
        if (now.fs, now.mnt_id) == (self.usr.fs, self.usr.mnt_id) {
            return Ok(None);
        }
        // A read-modify-write, as set_lockdown_after's: nothing else writes
        // CONFIG while this instance holds the single-instance lock.
        let mut a = array::<PodConfig>(&mut self.bpf, "CONFIG")?;
        let mut cfg = a
            .get(&0, 0)
            .map_err(|e| KernelError(format!("CONFIG: {e}")))?;
        cfg.0.usr_fs = now.fs;
        cfg.0.usr_mnt_id = now.mnt_id;
        a.set(0, &cfg, 0)
            .map_err(|e| KernelError(format!("CONFIG: {e}")))?;
        eprintln!(
            "sentineld: /usr re-resolved: filesystem {}:{}:{}, mount {}",
            now.fs.kind, now.fs.dev, now.fs.id, now.mnt_id
        );
        let newly = now.alert.clone().filter(|_| self.usr.alert.is_none());
        self.usr = now;
        Ok(newly)
    }

    fn set_dev_classes(
        &mut self,
        classes: &std::collections::BTreeMap<u32, u8>,
    ) -> Result<(), KernelError> {
        reseed_dev_classes(&mut self.bpf, classes)
    }

    fn refresh_home_binds(
        &mut self,
        targets: &[String],
    ) -> Result<Vec<(String, sentinel_common::wire::FileId)>, KernelError> {
        use sentinel_common::wire::MAX_HOME_BINDS;
        let mut found = Vec::new();
        for t in targets {
            let now = in_time(t, sentinel_sys::fileid::bind_root);
            found.extend(self.binds_seen.look(t, now).map(|id| (t.clone(), id)));
        }
        if found.len() > MAX_HOME_BINDS {
            eprintln!(
                "sentineld: {} home binds in place; the first {MAX_HOME_BINDS} are watched by identity",
                found.len()
            );
            found.truncate(MAX_HOME_BINDS);
        }
        // As the BPF_LOADERS reseed: insert, then clear what is gone.
        let mut m = hash_map::<PodFileId, u8>(&mut self.bpf, "HOME_BINDS")?;
        for (_, id) in &found {
            m.insert(&PodFileId(*id), &1u8, 0)
                .map_err(|e| map_err("HOME_BINDS", show_file_id(id), chain(&e)))?;
        }
        let stale: Vec<PodFileId> = m
            .keys()
            .filter_map(Result::ok)
            .filter(|k| !found.iter().any(|(_, id)| *id == k.0))
            .collect();
        for k in stale {
            m.remove(&k)
                .map_err(|e| KernelError(format!("HOME_BINDS: clear: {}", chain(&e))))?;
        }
        Ok(found)
    }

    fn wall_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    fn boottime_ns(&self) -> u64 {
        boottime_ns_now()
    }

    fn heartbeat(&mut self, ns: u64) -> Result<(), KernelError> {
        set_array(&mut self.bpf, "HEARTBEAT", 0, ns)
    }

    fn heartbeat_value(&self) -> Result<u64, KernelError> {
        let m = self
            .bpf
            .map("HEARTBEAT")
            .ok_or_else(|| KernelError("HEARTBEAT missing".to_string()))?;
        let a = aya::maps::Array::<_, u64>::try_from(m)
            .map_err(|e| KernelError(format!("HEARTBEAT: {e}")))?;
        a.get(&0, 0)
            .map_err(|e| KernelError(format!("HEARTBEAT: {e}")))
    }

    fn drops(&self) -> Result<u64, KernelError> {
        Ok(self.drop_count(0)? + self.skipped(0)?)
    }

    fn commit_drops(&self) -> Result<u64, KernelError> {
        Ok(self.drop_count(1)? + self.skipped(2)?)
    }

    fn lockdown_counts(&self) -> Result<[u64; NHOOKS], KernelError> {
        let mut out = [0u64; NHOOKS];
        let m = self
            .bpf
            .map("LOCKDOWN_COUNTS")
            .ok_or_else(|| KernelError("LOCKDOWN_COUNTS missing".to_string()))?;
        let a = aya::maps::Array::<_, u64>::try_from(m)
            .map_err(|e| KernelError(format!("LOCKDOWN_COUNTS: {e}")))?;
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = a.get(&(i as u32), 0).unwrap_or(0);
        }
        Ok(out)
    }

    fn swap_rules(
        &mut self,
        tables: &sentinel_rules::compile::Tables,
    ) -> Result<ActiveSet, KernelError> {
        write_tables(&mut self.bpf, tables, &self.exe_on_seen)
    }

    fn revoke_loaders(&mut self, keep: &[PathBuf]) -> Result<(), KernelError> {
        // Identified now; a path that no longer identifies counts as removed.
        let ids: Vec<sentinel_common::wire::FileId> = keep
            .iter()
            .filter_map(|p| sentinel_sys::fileid::of_path(p).ok())
            .collect();
        let removed = remove_loaders_not_in(&mut self.bpf, &ids)?;
        let gen = bump_loader_gen(&mut self.bpf)?;
        eprintln!("sentineld: bpf loaders now {keep:?} ({removed} removed); LOADER_GEN {gen}");
        Ok(())
    }

    fn set_lockdown_after(&mut self, ns: u64) -> Result<(), KernelError> {
        // A read-modify-write: nothing else writes CONFIG while this
        // instance holds the single-instance lock (S5 §1.1).
        let mut a = array::<PodConfig>(&mut self.bpf, "CONFIG")?;
        let mut cfg = a
            .get(&0, 0)
            .map_err(|e| KernelError(format!("CONFIG: {e}")))?;
        cfg.0.lockdown_after_ns = ns.max(crate::kernel::MIN_LOCKDOWN_AFTER_NS);
        a.set(0, &cfg, 0)
            .map_err(|e| KernelError(format!("CONFIG: {e}")))
    }

    fn quarantine_add(&mut self, cgroup_id: u64) -> Result<(), KernelError> {
        let mut m = hash_map::<u64, u8>(&mut self.bpf, "QUARANTINE")?;
        m.insert(&cgroup_id, &1u8, 0)
            .map_err(|e| KernelError(format!("QUARANTINE insert: {e}")))
    }

    fn quarantine_remove(&mut self, cgroup_id: u64) -> Result<(), KernelError> {
        let mut m = hash_map::<u64, u8>(&mut self.bpf, "QUARANTINE")?;
        m.remove(&cgroup_id)
            .map_err(|e| KernelError(format!("QUARANTINE remove: {e}")))
    }

    fn cgroup_create(&mut self, path: &str) -> Result<u64, KernelError> {
        use std::os::unix::fs::MetadataExt;
        if let Err(e) = std::fs::create_dir_all(path) {
            return ke(format!("cgroup_create {path}: {e}"));
        }
        std::fs::metadata(path)
            .map(|m| m.ino())
            .map_err(|e| KernelError(format!("cgroup_create {path}: {e}")))
    }

    fn cgroup_remove(&mut self, path: &str) -> Result<(), KernelError> {
        std::fs::remove_dir(path).map_err(|e| KernelError(format!("cgroup_remove {path}: {e}")))
    }

    fn cgroup_attach(&mut self, path: &str, pid: u32) -> Result<bool, KernelError> {
        let wrote = std::fs::write(cgroup_file(path, "cgroup.procs"), pid.to_string());
        HOLD.gets_on();
        match wrote {
            Ok(()) => Ok(true),
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Ok(false),
            Err(e) => Err(KernelError(format!("cgroup_attach {path} {pid}: {e}"))),
        }
    }

    fn cgroup_return(&mut self, from: &str, to: &str, pid: u32) -> Result<Returned, KernelError> {
        use sentinel_sys::bpfsys::{pidfd_exists, pidfd_open};
        let failed = |e: std::io::Error| KernelError(format!("cgroup_return {to} {pid}: {e}"));
        let fd = match pidfd_open(pid) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => return Ok(Returned::Gone),
            Err(e) => return Err(failed(e)),
        };
        // A process keeps its number until it is reaped, and a pidfd's process
        // exists until then: whatever is asked of the number before the pidfd
        // still answers was asked of that process.
        let here = is_inside(pid, from);
        if !pidfd_exists(&fd).map_err(failed)? || !here {
            return Ok(Returned::Gone);
        }
        let wrote = std::fs::write(cgroup_file(to, "cgroup.procs"), pid.to_string());
        // Unanswered counts as not proven.
        let exists = pidfd_exists(&fd).unwrap_or(false);
        match wrote {
            Ok(()) if exists => Ok(Returned::Moved),
            Ok(()) => Ok(Returned::Unproven),
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Ok(Returned::Gone),
            Err(e) => Err(failed(e)),
        }
    }

    fn cgroup_freeze(&mut self, path: &str, on: bool) -> Result<(), KernelError> {
        let value = if on { "1" } else { "0" };
        std::fs::write(cgroup_file(path, "cgroup.freeze"), value)
            .map_err(|e| KernelError(format!("cgroup_freeze {path}: {e}")))
    }

    fn cgroup_frozen(&self, path: &str) -> Result<bool, KernelError> {
        std::fs::read_to_string(cgroup_file(path, "cgroup.freeze"))
            .map(|v| v.trim() == "1")
            .map_err(|e| KernelError(format!("cgroup_frozen {path}: {e}")))
    }

    fn cgroup_settle(&self, path: &str, limit: std::time::Duration) -> bool {
        let start = std::time::Instant::now();
        loop {
            match std::fs::read_to_string(cgroup_file(path, "cgroup.events")) {
                Ok(ev) if ev.lines().any(|l| l.trim() == "frozen 1") => return true,
                Ok(_) => {}
                Err(_) => return false,
            }
            if start.elapsed() >= limit {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    fn cgroup_kill(&mut self, path: &str) -> Result<(), KernelError> {
        kill_all_in(path).map_err(|e| KernelError(format!("cgroup_kill {path}: {e}")))
    }

    fn cgroup_of(&self, pid: u32) -> Result<String, KernelError> {
        let found = living_thread(pid).and_then(|tid| thread_cgroup(pid, tid));
        HOLD.gets_on();
        found.ok_or_else(|| KernelError(format!("cgroup_of {pid}: it is gone")))
    }

    fn cgroup_by_id(&self, id: u64) -> Option<String> {
        use sentinel_sys::fileid::{open_cgroup, path_above};
        let dir = open_cgroup(Path::new(CGROUP_ROOT), id).ok()?;
        let path = path_above(dir).ok()?;
        Some(names::text_of(path.as_os_str().as_encoded_bytes()))
    }

    fn cgroup_of_root(&self, path: &str) -> Option<String> {
        owned_alone(CGROUP_ROOT, path, 0)
    }

    fn cgroup_note_held(&mut self, q: &str, held: &[String]) -> Result<(), KernelError> {
        HOLD.is(held);
        note_held(q, HELD, held).map_err(|e| KernelError(format!("cgroup_note_held {q}: {e}")))
    }

    fn hold_anew(&mut self) {
        HOLD.is(&[]);
    }

    fn gets_on(&self) {
        HOLD.gets_on();
    }

    fn still_held(&self) -> bool {
        // Under the lock: the thread takes what is held and says so in one.
        let _at = HOLD.since.lock();
        !HOLD.lost.load(Ordering::Relaxed)
    }

    fn cgroup_children(&self, path: &str) -> Result<Vec<String>, KernelError> {
        child_dirs(&names::path_of(path))
            .map_err(|e| KernelError(format!("cgroup_children {path}: {e}")))
    }

    fn cgroup_threads(&self, path: &str) -> Vec<u32> {
        let all = std::fs::read_to_string(cgroup_file(path, "cgroup.threads"));
        HOLD.gets_on();
        all.map(|body| parse_procs(&body)).unwrap_or_default()
    }
    fn cgroup_procs(&self, path: &str) -> Result<Vec<u32>, KernelError> {
        members(path).map_err(|e| KernelError(format!("cgroup_procs {path}: {e}")))
    }

    fn cgroup_id(&self, path: &str) -> Result<u64, KernelError> {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(names::path_of(path))
            .map(|m| m.ino())
            .map_err(|e| KernelError(format!("cgroup_id {path}: {e}")))
    }

    fn destroy_sockets(&mut self, pids: &[u32]) -> Result<usize, KernelError> {
        use crate::errands::{Budget, Errands, PATIENCE};
        use crate::sockdestroy::{destroy_for_pids, PASS_DEADLINE};
        /// No more than a freeze takes: there are few of those.
        static TIME: std::sync::Mutex<Budget> =
            std::sync::Mutex::new(Budget::new(std::time::Duration::from_secs(3_600)));
        static CLOSING: Errands = Errands::new(&TIME);
        let pids = pids.to_vec();
        // The pass ends in time by itself, unless the kernel waits for a call
        // of the program on one of them to end.
        let pass = move || destroy_for_pids(&pids);
        CLOSING
            .run(PASS_DEADLINE + PATIENCE, pass)
            .unwrap_or_else(|| ke("closing them takes too long"))
    }

    fn check_pins(&mut self) -> Result<Option<String>, KernelError> {
        self.watch_pins()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_paths_live_under_the_sentinel_directory() {
        assert_eq!(
            map_pin_path("EVENTS"),
            std::path::Path::new("/sys/fs/bpf/aios-sentinel/maps/EVENTS")
        );
        assert_eq!(
            link_pin_path("exec"),
            std::path::Path::new("/sys/fs/bpf/aios-sentinel/links/exec")
        );
    }

    #[test]
    fn a_pin_set_is_reused_with_every_map_and_the_anchor_link() {
        let dir = tempfile::tempdir().unwrap();
        let links = dir.path().join("links");
        std::fs::create_dir_all(dir.path().join("maps")).unwrap();
        std::fs::create_dir_all(&links).unwrap();
        assert!(
            !pins_reusable(dir.path()),
            "an empty directory is not a pin set"
        );
        for m in MAP_NAMES {
            std::fs::write(dir.path().join("maps").join(m), b"").unwrap();
        }
        assert!(!pins_reusable(dir.path()), "maps alone are not enough");
        // S5 §2 review F2: a degraded instance -- `bpf`, the last LSM
        // program, refused -- pinned every link but that one, the anchor
        // among them. A restart drives it, degraded; it used to take it for
        // a first start and refuse to load a second kernel side.
        for p in PINNED_LINKS.iter().filter(|p| **p != "bpf") {
            std::fs::write(links.join(p), b"").unwrap();
        }
        assert!(pins_reusable(dir.path()), "a degraded live side is reused");
        let (pinned, missing) = split_pinned_links(dir.path());
        assert_eq!(missing, vec!["bpf"]);
        assert_eq!(pinned.len(), PINNED_LINKS.len() - 1);
        assert!(pinned.contains(&"guard_umount") && !pinned.contains(&"bpf"));
        std::fs::write(links.join("bpf"), b"").unwrap();
        let (pinned, missing) = split_pinned_links(dir.path());
        assert!(
            missing.is_empty(),
            "a whole set misses nothing: {missing:?}"
        );
        assert_eq!(pinned, PINNED_LINKS.to_vec());
        std::fs::remove_file(links.join("guard_umount")).unwrap();
        assert!(
            !pins_reusable(dir.path()),
            "without the anchor there is no kernel side to reuse"
        );
    }

    #[test]
    fn a_degraded_instance_checks_its_pins_against_the_links_it_holds() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("maps")).unwrap();
        std::fs::create_dir_all(dir.path().join("links")).unwrap();
        // `bind` did not attach: the LSM programs before it and the tracing
        // ones did, and are what it pinned.
        let held = [
            "fork",
            "exit",
            "exec_commit",
            "task_alloc",
            "exec",
            "connect",
            "sendmsg",
            "listen",
        ];
        for p in held {
            std::fs::write(dir.path().join("links").join(p), b"").unwrap();
        }
        assert!(!pins_hold(dir.path(), &held), "the maps are not pinned");
        for m in MAP_NAMES {
            std::fs::write(dir.path().join("maps").join(m), b"").unwrap();
        }
        assert!(pins_hold(dir.path(), &held), "its own pin set is whole");
        assert!(
            !pins_reusable(dir.path()),
            "`bind` comes before the anchor: a start after it finds no live side, and \
             replaces the set"
        );
        std::fs::remove_file(dir.path().join("links").join("exec")).unwrap();
        assert!(!pins_hold(dir.path(), &held), "a taken pin is still seen");
    }

    #[test]
    fn the_file_guard_is_keyed_by_file_id_and_the_mount_and_setattr_guards_are_attached() {
        let by_prog: std::collections::HashMap<&str, &str> = LSM_PROGRAMS.iter().copied().collect();
        assert_eq!(by_prog["guard_sb_mount"], "sb_mount");
        assert_eq!(by_prog["guard_move_mount"], "move_mount");
        assert_eq!(by_prog["guard_setattr"], "inode_setattr");
        assert_eq!(by_prog["guard_fileattr"], "inode_file_setattr");
        assert_eq!(by_prog["guard_setxattr"], "inode_setxattr");
        assert_eq!(by_prog["guard_removexattr"], "inode_removexattr");
        for p in [
            "guard_setattr",
            "guard_fileattr",
            "guard_setxattr",
            "guard_removexattr",
        ] {
            assert!(PINNED_LINKS.contains(&p), "{p} is pinned");
        }
        assert!(MAP_NAMES.contains(&"GUARD_IDS"));
        assert!(!MAP_NAMES.contains(&"GUARDED_DIRS"));
    }

    #[test]
    fn a_file_id_is_shown_with_all_four_fields() {
        use sentinel_common::wire::FileId;
        assert_eq!(show_file_id(&FileId::btrfs(0, 45, 256, 9)), "1:45:256:9");
        assert_eq!(
            show_file_id(&FileId::dev(0, 26, 77)),
            "2:26:26:77",
            "kind, dev, id, ino"
        );
    }

    #[test]
    fn the_guarded_files_are_the_daemon_shutdown_the_interpreter_and_what_pid_1_maps() {
        let d = tempfile::tempdir().unwrap();
        let shutdown = d.path().join("systemd-shutdown");
        std::fs::write(&shutdown, b"").unwrap();
        let exe = std::env::current_exe().unwrap();
        let interp = d.path().join("ld.so");
        std::fs::write(&interp, b"").unwrap();
        // This test process stands in for PID 1: it maps its own executable.
        let g = guarded_files(&exe, &shutdown, &interp, Path::new("/proc/self"));
        let of = |p: &Path| sentinel_sys::fileid::of_path(p).unwrap();
        let ids: Vec<_> = g.files.iter().map(|f| f.id).collect();
        for p in [&exe, &shutdown, &interp] {
            assert!(ids.contains(&of(p)), "{} is guarded", p.display());
            let line = format!(
                "{} is a guarded file ({})",
                p.display(),
                show_file_id(&of(p))
            );
            assert!(
                g.log.iter().any(|l| l.contains(&line)),
                "{line}: {:?}",
                g.log
            );
        }
        let mut uniq = ids.clone();
        uniq.sort_by_key(|i| (i.kind, i.dev, i.id, i.ino));
        uniq.dedup();
        assert_eq!(
            uniq.len(),
            ids.len(),
            "each file once, though PID 1 maps the executable too"
        );
        assert!(g.pid1 >= 1, "the stand-in maps at least its executable");
        let n = g.pid1;
        let summary = format!(
            "{n} {} PID 1 maps {} guarded",
            if n == 1 { "file" } else { "files" },
            if n == 1 { "is" } else { "are" }
        );
        let line = g
            .log
            .iter()
            .find(|l| l.contains(&summary))
            .expect("a count of PID 1's files");
        assert!(line.contains(&show_file_id(&of(&exe))), "{line}");
        for f in &g.files {
            assert_eq!(
                sentinel_sys::fileid::of_fd(std::os::fd::AsFd::as_fd(&f.fd)).unwrap(),
                f.id
            );
        }
    }

    #[test]
    fn a_missing_shutdown_or_an_unreadable_pid_1_is_a_warning() {
        let exe = std::env::current_exe().unwrap();
        let nowhere = Path::new("/nonexistent/sentinel-guarded");
        let g = guarded_files(
            &exe,
            nowhere,
            nowhere,
            Path::new("/proc/nonexistent-sentinel"),
        );
        assert_eq!(g.files.len(), 1, "only the executable");
        assert_eq!(g.pid1, 0);
        assert!(
            g.log
                .iter()
                .any(|l| l.starts_with("warning:") && l.contains("PID 1")),
            "{:?}",
            g.log
        );
    }

    #[test]
    fn every_lsm_program_names_its_kernel_hook() {
        // The hook name, not the program name, is what Lsm::load takes (§17.7).
        let by_prog: std::collections::HashMap<&str, &str> = LSM_PROGRAMS.iter().copied().collect();
        assert_eq!(by_prog["exec_commit"], "bprm_committed_creds");
        assert_eq!(by_prog["task_alloc"], "task_alloc");
        assert_eq!(by_prog["exec"], "bprm_check_security");
        assert_eq!(by_prog["connect"], "socket_connect");
        assert_eq!(by_prog["signal"], "task_kill");
        assert_eq!(by_prog["guard_truncate"], "path_truncate");
        assert_eq!(by_prog["guard_unlink"], "inode_unlink");
        assert_eq!(by_prog["guard_rename"], "inode_rename");
        assert_eq!(by_prog["bpf"], "bpf");
        assert_eq!(by_prog["guard_sigio"], "file_send_sigiotask");
        assert_eq!(by_prog["guard_rlimit"], "task_setrlimit");
        assert_eq!(by_prog["guard_pivotroot"], "sb_pivotroot");
        assert_eq!(by_prog["module_request"], "kernel_module_request");
        assert_eq!(by_prog["bind"], "socket_bind");
        assert_eq!(by_prog["guard_create"], "inode_create");
        assert_eq!(LSM_PROGRAMS.len(), 42);
        assert_eq!(by_prog["guard_perf"], "perf_event_alloc");
    }

    #[test]
    fn the_trust_programs_attach_before_anything_else() {
        // A thread spawned before task_alloc is attached is not the daemon.
        assert_eq!(LSM_PROGRAMS[0], ("exec_commit", "bprm_committed_creds"));
        assert_eq!(LSM_PROGRAMS[1], ("task_alloc", "task_alloc"));
    }

    /// The kernel can skip one program of a tracepoint: each has a second.
    #[test]
    fn every_tracepoint_has_two_programs_and_one_that_wakes() {
        for (names, hook) in TRACEPOINTS {
            assert_ne!(names[0], names[1], "{hook}");
            assert!(names[2].ends_with("_wake"), "{hook}");
            for p in names {
                assert!(OTHER_PROGRAMS.contains(&p), "{p}");
                assert!(PINNED_LINKS.contains(&p), "{p}");
            }
        }
    }

    #[test]
    fn the_trust_maps_and_links_are_pinned() {
        assert!(MAP_NAMES.contains(&"TRUST"));
        assert!(MAP_NAMES.contains(&"SENTINEL_EXE"));
        assert!(PINNED_LINKS.contains(&"exec_commit"));
        assert!(PINNED_LINKS.contains(&"task_alloc"));
        assert!(PINNED_LINKS.contains(&"guard_sigio"));
        assert!(PINNED_LINKS.contains(&"guard_rlimit"));
        assert!(MAP_NAMES.contains(&"LOADER_GEN"));
        assert_eq!(MAP_NAMES.len(), 31);
        assert!(MAP_NAMES.contains(&"TOLD"));
        assert!(MAP_NAMES.contains(&"DEV_CLASSES"));
        assert!(MAP_NAMES.contains(&"EXECUTOR_EXE"));
        assert!(MAP_NAMES.contains(&"FILESYSTEMS"));
        assert!(!MAP_NAMES.contains(&"MOUNTS"));
        assert!(MAP_NAMES.contains(&"ACTIVE_SET"));
        assert!(PINNED_LINKS.contains(&"guard_pivotroot"));
        assert_eq!(PINNED_LINKS.len(), 59);
    }

    /// A kernel that opens files through another function has that one watched.
    #[test]
    fn a_function_that_moved_is_watched_where_it_is() {
        for one in TRACING_PROGRAMS {
            assert_eq!(tracing_program(one, |_| false), one);
        }
        for (name, new, func, exit) in NEW_TRACING_PROGRAMS {
            let old = TRACING_PROGRAMS.iter().find(|(p, _, _)| *p == name);
            let old = *old.expect("one of the list");
            assert_eq!(tracing_program(old, |f| f == func), (new, func, exit));
            assert_eq!(tracing_program(old, |f| f == old.1), old);
            assert!(PINNED_LINKS.contains(&name) && !PINNED_LINKS.contains(&new));
            for other in TRACING_PROGRAMS.iter().filter(|p| p.0 != name) {
                assert_eq!(tracing_program(*other, |f| f == func), *other);
            }
        }
    }

    /// What an older kernel needs is loaded in place of a program of the list, and goes by that
    /// one's name everywhere else.
    #[test]
    fn a_program_for_an_older_kernel_stands_in_for_one_of_the_list() {
        for (name, old) in OLD_PROGRAMS {
            assert!(LSM_PROGRAMS.iter().any(|(p, _)| *p == name), "{name}");
            assert!(LSM_PROGRAMS.iter().all(|(p, _)| *p != old), "{old}");
            assert!(PINNED_LINKS.contains(&name) && !PINNED_LINKS.contains(&old));
        }
    }

    #[test]
    fn a_refused_write_is_reported_from_both_write_access_checks() {
        assert!(TRACING_PROGRAMS.contains(&("write_refused_open", "vfs_open", true)));
        assert!(TRACING_PROGRAMS.contains(&("write_refused_want", "mnt_want_write", true)));
        for p in ["write_refused_open", "write_refused_want"] {
            assert!(
                OTHER_PROGRAMS.contains(&p) && PINNED_LINKS.contains(&p),
                "{p}"
            );
        }
        assert!(MAP_NAMES.contains(&"HOME_BINDS"));
        // S5 §4 gauntlet run 1: touch_atime asks mnt_get_write_access for
        // every read of a read-only mount, and drops the -EROFS; an fexit on
        // it called every login's reads of the home binds writes.
        assert!(!TRACING_PROGRAMS
            .iter()
            .any(|(_, f, _)| *f == "mnt_get_write_access" || *f == "touch_atime"));
    }

    #[test]
    fn the_swap_barrier_is_pinned_like_every_map() {
        // In the object, not made at run time: pinned, guarded and reopened
        // by a restart with the rest (S5 §1.6).
        assert!(MAP_NAMES.contains(&"RCU_BARRIER"));
        assert!(MAP_NAMES.contains(&"RCU_INNER"));
    }

    #[test]
    fn the_loader_list_is_a_pinned_map() {
        assert!(MAP_NAMES.contains(&"BPF_LOADERS"));
    }

    #[test]
    fn the_kfunc_deny_set_is_a_pinned_map() {
        assert!(MAP_NAMES.contains(&"DENY_KFUNCS"));
    }

    #[test]
    fn a_denied_kfunc_the_kernel_lacks_is_skipped() {
        let (found, missing) = deny_kfunc_ids(|n| (n == "bpf_send_signal_task").then_some(80767));
        assert_eq!(found, vec![("bpf_send_signal_task", 80767)]);
        assert_eq!(
            missing.len(),
            sentinel_common::wire::DENY_KFUNC_NAMES.len() - 1
        );
        assert!(!missing.contains(&"bpf_send_signal_task"));
    }

    #[test]
    fn a_denied_struct_ops_type_the_kernel_lacks_is_skipped() {
        let (found, missing) = deny_struct_ops_ids(|n| (n == "sched_ext_ops").then_some(125828));
        assert_eq!(found, vec![("sched_ext_ops", 125828)]);
        assert_eq!(missing, vec!["sched_ext_ops_cid"]);
    }

    #[test]
    fn the_running_kernel_names_struct_sched_ext_ops() {
        // Skip where the BTF is unreadable or the kernel has no sched_ext.
        let Ok(btf) = aya::Btf::from_sys_fs() else {
            return;
        };
        let Some(id) = btf_struct_id(&btf, "sched_ext_ops") else {
            return;
        };
        assert_ne!(id, sentinel_common::wire::DENY_KFUNCS_RESOLVED);
        // By kind: no function bears the struct's name.
        assert_eq!(btf_func_id(&btf, "sched_ext_ops"), None);
        assert_eq!(btf_struct_id(&btf, "bpf_send_signal_task"), None);
    }

    #[test]
    fn the_running_kernel_names_bpf_send_signal_task() {
        // The host runs the kernel the VM boots; skip where its BTF is
        // unreadable. The VM scenario checks the id against bpftool's.
        let Ok(btf) = aya::Btf::from_sys_fs() else {
            return;
        };
        let (found, _) = deny_kfunc_ids(|n| btf_func_id(&btf, n));
        let id = found
            .iter()
            .find(|(n, _)| *n == "bpf_send_signal_task")
            .map(|(_, id)| *id)
            .expect("bpf_send_signal_task is a function in the running kernel's BTF");
        assert_ne!(id, sentinel_common::wire::DENY_KFUNCS_RESOLVED);
        assert_eq!(btf_func_id(&btf, "no_such_kfunc_in_any_kernel"), None);
    }

    #[test]
    fn the_loader_program_check_is_pinned_before_the_bpf_hook() {
        // S5 §1.3, plan amendment 15: a loader's program is checked in
        // bpf_prog_load, after its instructions are in and before the
        // verifier rewrites them.
        let by_prog: std::collections::HashMap<&str, &str> = LSM_PROGRAMS.iter().copied().collect();
        assert_eq!(by_prog["guard_prog_load"], "bpf_prog_load");
        assert!(PINNED_LINKS.contains(&"guard_prog_load"));
    }

    #[test]
    fn the_bpf_object_guards_are_attached_before_the_bpf_hook() {
        let by_prog: std::collections::HashMap<&str, &str> = LSM_PROGRAMS.iter().copied().collect();
        assert_eq!(by_prog["guard_bpf_map"], "bpf_map");
        assert_eq!(by_prog["guard_bpf_prog"], "bpf_prog");
        assert_eq!(by_prog["guard_umount"], "sb_umount");
        assert_eq!(by_prog["guard_move_mount"], "move_mount");
        assert_eq!(by_prog["guard_sb_mount"], "sb_mount");
        assert!(MAP_NAMES.contains(&"GUARDED_BPF"));
        for p in [
            "guard_bpf_map",
            "guard_bpf_prog",
            "guard_umount",
            "guard_move_mount",
            "guard_sb_mount",
            ANCHOR_LINK,
        ] {
            assert!(PINNED_LINKS.contains(&p), "{p} is pinned");
        }
    }

    fn mount(id: u64, parent: u64, peer_group: u64, dev: u32) -> sentinel_sys::mounts::MountFacts {
        sentinel_sys::mounts::MountFacts {
            id,
            parent,
            peer_group,
            dev,
            fs_magic: 0,
            old_id: 0,
        }
    }

    #[test]
    fn guarded_bpf_keys_cover_every_object_once() {
        let k = guard_keys(&[3, 4], &[10, 10], &[3], &[mount(3, 3, 0, 1)]).unwrap();
        // prog 10 once; map 3, link 3 and mount 3 are different objects.
        assert_eq!(k.len(), 5);
        assert!(k.windows(2).all(|w| w[0] < w[1]), "sorted, no duplicates");
    }

    #[test]
    fn more_objects_than_guarded_bpf_holds_is_an_error() {
        let maps: Vec<u32> = (0..300).collect();
        assert!(guard_keys(&maps, &[], &[], &[]).is_err());
    }

    #[test]
    fn a_reseed_drops_only_what_is_no_longer_guarded() {
        // New keys go in before stale ones come out: an object guarded by
        // both the old and the new set is never unguarded in between.
        assert_eq!(stale_keys(&[1, 2, 3], &[2, 3, 4]), vec![1]);
        assert!(stale_keys(&[], &[1]).is_empty());
        assert_eq!(stale_keys(&[5], &[]), vec![5]);
    }

    #[test]
    fn the_guarded_mounts_are_keyed_by_their_unique_ids_only() {
        use sentinel_common::wire::{bpf_guard_key, BPF_KIND_MOUNT};
        // bpffs (group 9) on /sys (group 3) on / (group 1) on rootfs.
        let chain = [
            mount(1 << 31 | 76, 1 << 31 | 29, 9, 63),
            mount(1 << 31 | 29, 1 << 31 | 28, 3, 27),
            mount(1 << 31 | 28, 1 << 31 | 1, 1, 26),
            mount(1 << 31 | 1, 1 << 31 | 1, 0, 2),
        ];
        let k = guard_keys(&[], &[], &[], &chain).unwrap();
        assert_eq!(k.len(), 4, "no peer-group or device keys");
        for m in &chain {
            assert!(k.contains(&bpf_guard_key(BPF_KIND_MOUNT, m.id)));
        }
    }

    #[test]
    fn a_mountpoint_is_named_relative_to_its_parent() {
        assert_eq!(relative_to("/sys", "/").as_deref(), Some("sys"));
        assert_eq!(
            relative_to("/sys/fs/bpf", "/sys").as_deref(),
            Some("fs/bpf")
        );
        assert_eq!(relative_to("/sys", "/sys").as_deref(), Some(""));
        assert_eq!(relative_to("/sysfoo/x", "/sys"), None);
        assert_eq!(relative_to("/tmp/x", "/sys"), None);
    }

    #[test]
    fn mountinfo_mount_points_are_unescaped() {
        let info = "47 45 0:27 / /sys rw - sysfs sysfs rw\n\
                    52 47 0:34 / /sys/fs/bpf rw - bpf bpf rw\n\
                    60 45 0:40 / /mnt/a\\040b rw - tmpfs t rw\n";
        let p = mount_points(info);
        assert_eq!(p[&47], "/sys");
        assert_eq!(p[&52], "/sys/fs/bpf");
        assert_eq!(p[&60], "/mnt/a b");
        assert_eq!(unescape_mountinfo("a\\134b\\0"), "a\\b\\0");
    }

    #[test]
    fn the_sysfiles_are_the_kill_switches_and_what_pid_1_reads_when_started_again() {
        use sentinel_common::wire::{
            SYSFILE_CONFD, SYSFILE_ETC, SYSFILE_KEEP, SYSFILE_LOADER, SYSFILE_ROOT, SYSFILE_RUN,
            SYSFILE_SYSTEMD,
        };
        let root = tempfile::tempdir().unwrap();
        let (etc, run) = (root.path().join("etc"), root.path().join("run"));
        std::fs::create_dir_all(etc.join("systemd/system.conf.d")).unwrap();
        std::fs::create_dir_all(run.join("systemd")).unwrap();
        std::fs::write(etc.join("ld.so.cache"), b"x").unwrap();
        std::fs::write(etc.join("systemd/system.conf"), b"[Manager]").unwrap();
        std::fs::write(etc.join("systemd/system.conf.d/10-a.conf"), b"[Manager]").unwrap();
        let s = guarded_sysfiles(root.path(), &etc, &run).unwrap();
        let of = |p: &Path| sentinel_sys::fileid::of_path(p).unwrap();
        let has = |p: &Path, b: u32| s.contains(&(of(p), b));
        assert!(has(root.path(), SYSFILE_ROOT));
        assert!(has(&etc, SYSFILE_ETC | SYSFILE_KEEP));
        assert!(has(&run, SYSFILE_RUN | SYSFILE_KEEP));
        assert!(has(&etc.join("systemd"), SYSFILE_SYSTEMD | SYSFILE_KEEP));
        assert!(has(&run.join("systemd"), SYSFILE_SYSTEMD | SYSFILE_KEEP));
        assert!(has(
            &etc.join("systemd/system.conf.d"),
            SYSFILE_CONFD | SYSFILE_KEEP
        ));
        assert!(has(&etc.join("ld.so.cache"), SYSFILE_LOADER));
        assert!(has(&etc.join("systemd/system.conf"), SYSFILE_LOADER));
        assert!(has(
            &etc.join("systemd/system.conf.d/10-a.conf"),
            SYSFILE_LOADER
        ));
        // No ld.so.preload and no run/systemd/system.conf.d yet: guarded by
        // name, under their directories.
        let switches = KILL_SWITCHES
            .iter()
            .filter(|k| Path::new(k).exists())
            .count();
        let usr = of(Path::new(USR_DIR));
        assert!(s.contains(&(usr, sentinel_common::wire::SYSFILE_USR)));
        assert_eq!(s.len(), 10 + switches);
        let nowhere = |n: &str| PathBuf::from(format!("/nonexistent/sentinel-{n}"));
        assert!(guarded_sysfiles(&nowhere("root"), &etc, &run).is_err());
        assert!(guarded_sysfiles(root.path(), &nowhere("etc"), &run).is_err());
        assert!(guarded_sysfiles(root.path(), &etc, &nowhere("run")).is_err());
    }

    #[test]
    fn a_system_directory_is_guarded_as_a_mount_only_when_it_is_one() {
        assert!(separate_mount(1 << 31 | 40, 1 << 31 | 28));
        assert!(!separate_mount(1 << 31 | 28, 1 << 31 | 28));
        // Here, as everywhere: each one's own mount and its parent, or
        // nothing; a directory of its parent's mount (a fresh tempdir) adds
        // none, and a mount listed twice is guarded once.
        let tmp = tempfile::tempdir().unwrap();
        let dirs = [
            PathBuf::from(USR_DIR),
            PathBuf::from("/etc"),
            PathBuf::from("/run"),
            PathBuf::from("/run"),
            tmp.path().to_path_buf(),
        ];
        let own = own_mounts(&dirs).unwrap();
        assert!(own.len() <= 3);
        for [m, parent] in &own {
            assert_eq!(m.parent, parent.id);
        }
        let ids: std::collections::HashSet<u64> = own.iter().map(|[m, _]| m.id).collect();
        assert_eq!(ids.len(), own.len());
    }

    #[test]
    fn only_systemd_shutdown_as_pid_1_may_end_the_daemon() {
        use sentinel_common::wire::FileId;
        let shutdown = FileId::btrfs(0, 40, 256, 900);
        let systemd = FileId::btrfs(0, 40, 256, 901);
        assert!(shutdown_matches(Some(shutdown), Some(shutdown)));
        assert!(!shutdown_matches(Some(systemd), Some(shutdown)));
        // No systemd-shutdown on this system: nothing matches.
        assert!(!shutdown_matches(Some(systemd), None));
        assert!(!shutdown_matches(None, Some(shutdown)));
        assert!(!shutdown_matches(Some(FileId::NONE), Some(FileId::NONE)));
        // This test is not PID 1.
        assert!(!pid1_is_shutdown(None));
    }

    #[test]
    fn a_shaped_map_no_lsm_program_uses_is_a_decoy_and_never_live() {
        let used: std::collections::HashSet<u32> = [7, 40].into_iter().collect();
        let s = split_guard_maps(&[(7, true), (8, true), (9, false)], &used);
        assert_eq!(s.live, vec![7]);
        // An empty, unused one is no threat worth an alert.
        assert_eq!(s.decoys, vec![8]);
    }

    #[test]
    fn a_first_start_is_refused_while_a_kernel_side_is_live() {
        assert!(check_kernel_sides(&[], None).is_ok());
        let err = check_kernel_sides(&[7], None).unwrap_err();
        assert!(err.0.contains("is already loaded"), "{}", err.0);
    }

    #[test]
    fn a_restart_drives_only_the_live_kernel_side() {
        assert!(check_kernel_sides(&[7], Some((7, true))).is_ok());
        // Forged pins: no Sentinel LSM program uses the pinned GUARDED_BPF.
        let err = check_kernel_sides(&[7], Some((9, false))).unwrap_err();
        assert!(err.0.contains("is not the live kernel side"), "{}", err.0);
        assert!(err.0.contains("does not use it"), "{}", err.0);
        // The pinned side, and a second one live next to it.
        let err = check_kernel_sides(&[7, 9], Some((9, true))).unwrap_err();
        assert!(err.0.contains("another is live"), "{}", err.0);
    }

    #[test]
    fn an_error_names_its_causes() {
        let e = std::io::Error::other("outer");
        assert_eq!(chain(&e), "outer");
        let aya_like = aya::maps::MapError::SyscallError(aya::sys::SyscallError {
            call: "BPF_OBJ_GET",
            io_error: std::io::Error::from_raw_os_error(libc::EPERM),
        });
        let s = chain(&aya_like);
        assert!(s.contains("Operation not permitted"), "{s}");
    }

    #[test]
    fn a_restart_is_trusted_only_by_its_exec_mark() {
        // Marked at exec: nothing to add.
        assert!(!restart_needs_self_mark(true, false).unwrap());
        assert!(!restart_needs_self_mark(true, true).unwrap());
        // Unmarked on overlayfs: the documented limit, it marks itself.
        assert!(restart_needs_self_mark(false, true).unwrap());
        // Unmarked anywhere else: the exec was traced, shared its fs_struct
        // or ran under seccomp, and marking itself would undo the refusal.
        let err = restart_needs_self_mark(false, false).unwrap_err();
        assert!(err.0.contains("not marked at exec"), "{}", err.0);
    }

    #[test]
    fn only_an_overlayfs_executable_gets_a_trust_warning() {
        assert!(trust_warning(false).is_none());
        let w = trust_warning(true).unwrap();
        assert!(w.contains("overlayfs"), "{w}");
    }

    #[test]
    fn a_second_instance_cannot_take_the_kernel_side() {
        let d = tempfile::tempdir().unwrap();
        let first = instance_lock(d.path()).unwrap();
        let err = instance_lock(d.path()).unwrap_err();
        assert!(err.0.contains("another sentineld"), "{}", err.0);
        drop(first);
        assert!(
            instance_lock(d.path()).is_ok(),
            "the lock goes with its holder"
        );
    }

    #[test]
    fn the_bpf_self_guard_is_attached_last() {
        assert_eq!(
            LSM_PROGRAMS.last().map(|(p, _)| *p),
            Some("bpf"),
            "attaching it earlier would make the loader observe its own setup calls"
        );
    }

    #[test]
    fn the_cgroup_path_of_a_pid_is_read_from_proc_cgroup() {
        assert_eq!(
            cgroup_rel("0::/user.slice/user-1000.slice/session-2.scope\n"),
            "/user.slice/user-1000.slice/session-2.scope"
        );
        assert_eq!(cgroup_rel("0::/\n"), "/");
        assert_eq!(cgroup_rel(""), "/");
        // A cgroup v1 hierarchy is listed first; the v2 line is the one.
        assert_eq!(
            cgroup_rel("1:freezer:/x\n0::/a.slice/b.service\n"),
            "/a.slice/b.service"
        );
        assert_eq!(cgroup_rel("1:freezer:/x\n"), "/");
    }

    #[test]
    fn the_cgroup_guard_marks_the_daemon_s_own_cgroup_unless_it_is_the_root() {
        assert_eq!(
            own_cgroup_of("0::/aios_sentinel.slice/aios-sentinel.service\n"),
            Some("/aios_sentinel.slice/aios-sentinel.service".to_string())
        );
        assert_eq!(own_cgroup_of("0::/\n"), None);
        assert_eq!(own_cgroup_of(""), None);
    }

    #[test]
    fn the_cgroup_and_scheduling_guards_are_attached_and_pinned() {
        let by_prog: std::collections::HashMap<&str, &str> = LSM_PROGRAMS.iter().copied().collect();
        // Plan amendment 12: the daemon's scheduling, as its rlimits.
        assert_eq!(by_prog["guard_sched"], "task_setscheduler");
        assert_eq!(by_prog["guard_nice"], "task_setnice");
        assert_eq!(by_prog["guard_ioprio"], "task_setioprio");
        // S5 §1.5: the permission check of a migration and of
        // clone3(CLONE_INTO_CGROUP).
        assert_eq!(by_prog["guard_cgroup_move"], "inode_permission");
        // Every superblock a mount gets, by mount(2) or fsconfig(2).
        assert_eq!(by_prog["guard_cgroup_v1"], "sb_set_mnt_opts");
        assert!(PINNED_LINKS.contains(&"guard_cgroup_v1"));
        // The task a cgroup.procs write names, from the kernel's own parse.
        let tracing: std::collections::HashMap<&str, (&str, bool)> = TRACING_PROGRAMS
            .iter()
            .map(|(p, f, exit)| (*p, (*f, *exit)))
            .collect();
        assert_eq!(
            tracing["cgroup_move_start"],
            ("cgroup_procs_write_start", true)
        );
        assert_eq!(tracing["cgroup_move_procs"], ("cgroup_procs_write", true));
        assert_eq!(
            tracing["cgroup_move_threads"],
            ("cgroup_threads_write", true)
        );
        assert_eq!(
            tracing["cgroup_move_v1_procs"],
            ("cgroup1_procs_write", true)
        );
        assert_eq!(
            tracing["cgroup_move_v1_tasks"],
            ("cgroup1_tasks_write", true)
        );
        // Not cgroup_procs_write_finish: inlined into cgroup2's write on 7.3.
        assert!(!tracing
            .values()
            .any(|(f, _)| *f == "cgroup_procs_write_finish"));
        assert_eq!(tracing["write_refused"], ("path_openat", true));
        for p in [
            "guard_sched",
            "guard_nice",
            "guard_ioprio",
            "guard_cgroup_move",
        ] {
            assert!(PINNED_LINKS.contains(&p), "{p}");
        }
        for (p, _, _) in TRACING_PROGRAMS {
            assert!(PINNED_LINKS.contains(&p), "{p}");
            assert!(OTHER_PROGRAMS.contains(&p), "{p}");
        }
        assert!(MAP_NAMES.contains(&"CGROUP_MOVE"));
        assert_eq!(
            PINNED_LINKS.len(),
            LSM_PROGRAMS.len() + OTHER_PROGRAMS.len() - 1,
            "every program's link but memfd's"
        );
    }

    #[test]
    fn the_degraded_alert_names_what_attached_and_what_did_not() {
        let attached: Vec<String> = [
            "fork",
            "exit",
            "exec_commit",
            "task_alloc",
            "exec",
            "connect",
            "sendmsg",
            "listen",
            "memfd",
        ]
        .map(String::from)
        .to_vec();
        let (on, off) = lsm_attached(&attached);
        assert_eq!(
            on,
            [
                "exec_commit",
                "task_alloc",
                "exec",
                "connect",
                "sendmsg",
                "listen"
            ]
        );
        assert_eq!(&off[..2], ["bind", "open"]);
        assert_eq!(on.len() + off.len(), LSM_PROGRAMS.len());
        let m = degraded_message(&attached);
        let head = format!(
            "LSM programs missing ({}/{}), so what they enforce is off: bind, open, ",
            off.len(),
            LSM_PROGRAMS.len()
        );
        assert!(m.starts_with(&head), "{m}");
        assert!(
            m.ends_with(
                "; attached and enforcing (6): exec_commit, task_alloc, exec, connect, \
                 sendmsg, listen"
            ),
            "{m}"
        );
        let m = degraded_message(&[]);
        assert!(m.ends_with("attached and enforcing (0): none"), "{m}");
    }

    #[test]
    fn the_heartbeat_handle_is_a_beat() {
        fn is_beat<T: crate::heartbeat::Beat>() {}
        is_beat::<HeartbeatWriter>();
    }

    /// A user names the control groups below their own as they like. One called `x\xff` hid what
    /// was in it from every freeze.
    #[test]
    fn a_control_group_whose_name_is_no_text_is_found_again() {
        let body = names::text_of(b"12:pids:/\n0::/user.slice/x\xff/y z\n");
        let cgroup = format!("{CGROUP_ROOT}{}", cgroup_rel(&body));
        assert_eq!(
            names::bytes_of(&cgroup),
            b"/sys/fs/cgroup/user.slice/x\xff/y z"
        );
        // The very directory, through each step a freeze and a release take.
        let d = tempfile::tempdir().unwrap();
        let odd = d.path().join(names::path_of(&names::text_of(b"x\xff")));
        std::fs::create_dir(&odd).unwrap();
        std::fs::write(odd.join("cgroup.freeze"), "0\n").unwrap();
        let path = names::text_of(odd.as_os_str().as_encoded_bytes());
        assert_eq!(
            cgroup_file(&path, "cgroup.freeze"),
            odd.join("cgroup.freeze")
        );
        assert_eq!(child_dirs(d.path()).unwrap(), [names::text_of(b"x\xff")]);
    }

    /// A cgroup nested so deep that its path is too long to open, and that the kernel cuts, was
    /// not held while the processes in it were frozen: they could fork away.
    #[test]
    fn a_control_group_nested_too_deep_goes_by_one_above_it() {
        assert_eq!(cgroup_path("/"), "/sys/fs/cgroup");
        assert_eq!(cgroup_path("/a.slice/x\r"), "/sys/fs/cgroup/a.slice/x\r");
        assert_eq!(cgroup_rel("0::/a.slice/x\r\n"), "/a.slice/x\r");
        let deep = format!("/{}", vec!["n".repeat(255); 20].join("/"));
        for rel in [&deep[..], &deep[..4_095], &deep[..4_068], &deep[..4_067]] {
            let path = cgroup_path(rel);
            assert!(cgroup_file(&path, "cgroup.freeze").as_os_str().len() < 4_096);
            let left_out = rel.len() + CGROUP_ROOT.len() - path.len();
            assert!(
                left_out <= rel.len() - 4_067 + 256,
                "{left_out} of {}",
                rel.len()
            );
            assert!(format!("{CGROUP_ROOT}{rel}/").starts_with(&format!("{path}/")));
        }
        // Counted in bytes, not in the characters that stand for them.
        let odd = names::text_of(format!("/{}", vec!["n".repeat(255); 15].join("/")).as_bytes());
        let odd = names::text_of(&[odd.as_bytes(), b"/", &[0xff; 200]].concat());
        assert_eq!(cgroup_path(&odd), format!("{CGROUP_ROOT}{odd}"));
    }

    /// What systemd gives a user: the directory and the files to move processes with, not the
    /// one to freeze with. What the user makes below it is all theirs.
    #[test]
    fn a_users_cgroups_are_held_by_the_one_around_them_that_is_not_theirs() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        let me = dir.path().metadata().unwrap().uid();
        // Mode 0664 stands for a file that somebody else may write too.
        let make = |path: &str, theirs: &[&str]| {
            std::fs::create_dir_all(format!("{root}{path}")).unwrap();
            for file in ["cgroup.procs", "cgroup.threads", "cgroup.freeze"] {
                let at = format!("{root}{path}/{file}");
                std::fs::write(&at, "").unwrap();
                let mode = if theirs.contains(&file) { 0o664 } else { 0o644 };
                std::fs::set_permissions(&at, std::fs::Permissions::from_mode(mode)).unwrap();
            }
        };
        make("", &[]);
        make("/system.slice", &[]);
        make("/system.slice/a.service", &[]);
        make("/user.slice", &[]);
        make("/user.slice/x.slice", &[]);
        make("/user.slice/x.slice/a", &[]);
        make("/user.slice/user-1.slice", &[]);
        make("/user.slice/user-1.slice/session-2.scope", &[]);
        make("/system.slice/user-1.slice", &[]);
        make("/system.slice/user-1.slice/a", &[]);
        make(
            "/user.slice/user@1.service",
            &["cgroup.procs", "cgroup.threads"],
        );
        let all = ["cgroup.procs", "cgroup.threads", "cgroup.freeze"];
        make("/user.slice/user@1.service/init.scope", &all);
        make("/user.slice/user@1.service/app.slice", &all);
        make("/user.slice/user@1.service/app.slice/x\r", &all);
        // Made by root in there: its processes can be moved all the same.
        make("/user.slice/user@1.service/roots", &[]);
        for one in ["cgroup.procs", "cgroup.threads"] {
            make(&format!("/{one}s"), &[one]);
            make(&format!("/{one}s/a"), &[]);
        }
        make("/theirs", &all);
        for (path, held) in [
            ("/system.slice/a.service", "/system.slice/a.service"),
            // PID 1 moves processes from one session of a user's to another.
            (
                "/user.slice/user-1.slice/session-2.scope",
                "/user.slice/user-1.slice",
            ),
            ("/user.slice/user-1.slice", "/user.slice/user-1.slice"),
            ("/user.slice/x.slice/a", "/user.slice/x.slice/a"),
            (
                "/system.slice/user-1.slice/a",
                "/system.slice/user-1.slice/a",
            ),
            ("/user.slice/user@1.service", "/user.slice/user@1.service"),
            (
                "/user.slice/user@1.service/init.scope",
                "/user.slice/user@1.service",
            ),
            (
                "/user.slice/user@1.service/app.slice/x\r",
                "/user.slice/user@1.service",
            ),
            (
                "/user.slice/user@1.service/roots",
                "/user.slice/user@1.service",
            ),
            ("/cgroup.procss/a", "/cgroup.procss"),
            ("/cgroup.threadss/a", "/cgroup.threadss"),
            ("/theirs", ""),
            // Whatever is below, or was: it is theirs.
            (
                "/user.slice/user@1.service/gone",
                "/user.slice/user@1.service",
            ),
            ("", ""),
        ] {
            let got = owned_alone(root, &format!("{root}{path}"), me);
            assert_eq!(got, Some(format!("{root}{held}")), "{path}");
        }
        // Gone since: what is above it is everybody's.
        for gone in ["/system.slice/gone.service", "/gone.slice/x"] {
            assert_eq!(owned_alone(root, &format!("{root}{gone}"), me), None);
        }
        // Another's are not mine.
        let a = format!("{root}/system.slice/a.service");
        assert_eq!(owned_alone(root, &a, me + 1).as_deref(), Some(root));
        assert_eq!(owned_alone(root, "/elsewhere", me).as_deref(), Some(root));
    }

    /// A freeze that hangs holds nobody for longer than that. One that gets on has the time it
    /// needs, and one that is done holds nothing.
    #[test]
    fn a_hold_ends_when_the_freeze_hangs() {
        let ms = std::time::Duration::from_millis;
        let hold: &'static Hold = Box::leak(Box::new(Hold::new()));
        let (a, b) = ("/a".to_string(), "/b".to_string());
        hold.gets_on();
        let watch = std::thread::spawn(move || {
            let held = hold.too_long(std::time::Duration::from_millis(500));
            (held, std::time::Instant::now())
        });
        let start = std::time::Instant::now();
        hold.is(std::slice::from_ref(&a));
        hold.is(&[a.clone(), b.clone()]);
        // It gets on for longer than it may hang.
        let mut last = start;
        while start.elapsed() < ms(1_000) {
            std::thread::sleep(ms(50));
            last = std::time::Instant::now();
            hold.gets_on();
        }
        let (held, at) = watch.join().unwrap();
        assert_eq!(held, [a.clone(), b]);
        assert!(at.duration_since(last) >= ms(500), "since it hangs");
        assert!(hold.lost.load(Ordering::Relaxed), "the freeze can tell");
        // Nothing is held anew before all of that is let go of.
        let next = std::thread::spawn(move || hold.is(&[]));
        std::thread::sleep(ms(100));
        assert!(!next.is_finished());
        hold.let_go();
        next.join().unwrap();
        assert!(!hold.lost.load(Ordering::Relaxed));
        assert!(at.duration_since(last) < ms(5_000));

        // One that has let go hangs no more, however long that is ago, and the next one has all of
        // its time.
        let watch = std::thread::spawn(move || {
            let held = hold.too_long(std::time::Duration::from_millis(200));
            (held, std::time::Instant::now())
        });
        hold.is(std::slice::from_ref(&a));
        hold.is(&[]);
        hold.gets_on();
        std::thread::sleep(ms(500));
        assert!(!watch.is_finished());
        let start = std::time::Instant::now();
        hold.is(std::slice::from_ref(&a));
        let (held, at) = watch.join().unwrap();
        assert_eq!(held, [a]);
        assert!(at.duration_since(start) >= ms(200));
    }

    /// A user can have the way to a bind of theirs lead to a disk that never answers. The bind is
    /// where it was, and what it refuses is still its own.
    #[test]
    fn a_bind_that_cannot_be_looked_at_in_time_is_where_it_was() {
        use sentinel_common::wire::FileId;
        let (a, b) = (FileId::dev(0, 30, 7), FileId::dev(0, 30, 8));
        let error = |kind: std::io::ErrorKind| Err(std::io::Error::from(kind));
        let late = || error(std::io::ErrorKind::TimedOut);
        let mut seen = BindsSeen::default();
        assert_eq!(seen.look("/home/u/.a", late()), None, "never seen");
        assert_eq!(seen.look("/home/u/.a", Ok(Some(a))), Some(a));
        assert_eq!(seen.look("/home/u/.a", late()), Some(a));
        assert_eq!(seen.look("/home/u/.b", late()), None);
        assert_eq!(seen.look("/home/u/.a", Ok(Some(b))), Some(b));
        for gone in [
            Ok(None),
            error(std::io::ErrorKind::NotFound),
            error(std::io::ErrorKind::PermissionDenied),
        ] {
            assert_eq!(seen.look("/home/u/.a", Ok(Some(a))), Some(a));
            assert_eq!(seen.look("/home/u/.a", gone), None);
            assert_eq!(seen.look("/home/u/.a", late()), None, "it was gone");
        }
    }

    /// Nobody waits for a look at a path that never comes back, nor looks there again meanwhile.
    #[test]
    fn a_look_at_a_path_has_only_so_long() {
        fn never(_: &Path) -> std::io::Result<()> {
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3_600));
            }
        }
        let start = std::time::Instant::now();
        for _ in 0..100 {
            let e = in_time("/a-look-that-hangs", never).unwrap_err();
            assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
        }
        assert!(start.elapsed() < 5 * crate::errands::PATIENCE);
        assert_eq!(
            in_time("/another", |p| Ok(p.to_path_buf())).unwrap(),
            Path::new("/another")
        );
    }

    /// The daemon died with all of a user's programs standing still. The next one lets go of
    /// them first of all, and of what it could not thaw at its next start.
    #[test]
    fn what_a_daemon_held_when_it_died_is_let_go_of() {
        let note = c"user.aios-sentinel.held";
        // Where user attributes are kept: a tmpfs has them since Linux 6.6.
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let root = dir.path().to_str().unwrap();
        let cgroup = |name: &str| {
            let cgroup = format!("{root}/{name}");
            std::fs::create_dir_all(&cgroup).unwrap();
            std::fs::write(format!("{cgroup}/cgroup.freeze"), "1").unwrap();
            cgroup
        };
        let frozen = |cgroup: &str| {
            std::fs::read_to_string(format!("{cgroup}/cgroup.freeze")).unwrap() == "1"
        };
        let (user, stuck) = (cgroup("user.slice"), format!("{root}/stuck"));
        std::fs::create_dir_all(format!("{stuck}/cgroup.freeze")).unwrap();
        let slice = format!("{root}/quarantines");
        let (q, other) = (cgroup("quarantines/q-A"), cgroup("quarantines/q-B"));
        let held = [user.clone(), format!("{root}/gone"), stuck.clone()];
        note_held(&q, note, &held).unwrap();
        let_go_below(&slice, note);
        assert!(!frozen(&user));
        assert!(frozen(&q) && frozen(&other), "a quarantine stays");
        let left = sentinel_sys::xattr::get(Path::new(&q), note).unwrap();
        let left: Vec<String> = serde_json::from_slice(&left).unwrap();
        assert_eq!(left, [stuck.as_str()], "to be tried again");
        // Thawed once, and not again when somebody else freezes it.
        std::fs::write(format!("{user}/cgroup.freeze"), "1").unwrap();
        std::fs::remove_dir(format!("{stuck}/cgroup.freeze")).unwrap();
        let_go_below(&slice, note);
        assert!(frozen(&user));
        assert_eq!(sentinel_sys::xattr::get(Path::new(&q), note).unwrap(), b"");
        // A first start has no quarantines.
        let_go_below("/nonexistent", note);
    }

    /// An error is not an answer: with a mount whose name was no text, every rule on /dev/shm
    /// and /tmp was taken out of the kernel.
    #[test]
    fn an_exe_on_path_that_cannot_be_looked_at_keeps_what_it_named() {
        let fs = |dev| {
            ExeOn::Fs(FsId {
                kind: sentinel_common::wire::FILE_ID_DEV,
                dev,
                id: dev.into(),
            })
        };
        let error = || Err(std::io::Error::other("the mount table cannot be read"));
        let mut seen = ExeOnSeen::default();
        assert_eq!(seen.look("/dev/shm", error()), ExeOn::Missing, "never seen");
        assert_eq!(seen.look("/dev/shm", Ok(fs(10))), fs(10));
        assert_eq!(seen.look("/dev/shm", error()), fs(10));
        assert_eq!(seen.look("/tmp", error()), ExeOn::Missing);
        // What can be told is told: another filesystem, none, or nothing at all.
        for now in [fs(11), ExeOn::NotRoot, ExeOn::Missing] {
            assert_eq!(seen.look("/dev/shm", Ok(now)), now);
            assert_eq!(seen.look("/dev/shm", error()), now);
        }
        // A path that is not there is an answer, any other failure is not.
        assert_eq!(
            resolve_exe_on_path("/nonexistent/exe-on").unwrap(),
            ExeOn::Missing
        );
        assert_eq!(
            resolve_exe_on_path("/etc/passwd/x").unwrap(),
            ExeOn::Missing
        );
        let long = format!("/{}", "x".repeat(300));
        assert!(resolve_exe_on_path(&long).is_err());
        // Nor is one that leads through a process, which may take its time.
        assert!(resolve_exe_on_path("/proc/self/root/tmp").is_err());
    }

    #[test]
    fn child_dirs_lists_only_directories_sorted() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("q-B")).unwrap();
        std::fs::create_dir(d.path().join("q-A")).unwrap();
        std::fs::write(d.path().join("cgroup.procs"), "").unwrap();
        assert_eq!(child_dirs(d.path()).unwrap(), vec!["q-A", "q-B"]);
        assert!(child_dirs(&d.path().join("missing")).is_err());
    }

    /// A program may end its main thread and go on in another one. The kernel then leaves that
    /// main thread in the cgroup the program was moved out of, and lists no process where it is.
    #[test]
    fn a_program_is_where_a_thread_of_it_runs() {
        // SAFETY: no arguments, cannot fail.
        let tid = || unsafe { libc::gettid() } as u32;
        let (tell, told) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let other = std::thread::spawn(move || {
            tell.send(tid()).unwrap();
            let _ = wait.recv();
        });
        let (me, here, there) = (std::process::id(), tid(), told.recv().unwrap());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_str().unwrap();
        for (procs, threads, want) in [
            (vec![], vec![], vec![]),
            (vec![me], vec![me, here, there], vec![me]),
            (vec![], vec![there], vec![me]),
            (vec![], vec![here, there], vec![me]),
            (vec![1], vec![1, there], vec![1, me]),
            (vec![], vec![u32::MAX], vec![]),
        ] {
            for (file, ids) in [("cgroup.procs", &procs), ("cgroup.threads", &threads)] {
                let body: String = ids.iter().map(|id| format!("{id}\n")).collect();
                std::fs::write(dir.path().join(file), body).unwrap();
            }
            assert_eq!(members(path).unwrap(), want, "{procs:?} {threads:?}");
        }
        assert!(members("/nonexistent").is_err());

        let own = thread_cgroup(me, there).unwrap();
        assert!(is_inside(me, &own));
        assert!(!is_inside(me, &format!("{own}/below")));
        assert!(!is_inside(u32::MAX, &own));
        drop(go);
        other.join().unwrap();
    }

    /// Only what is in there is killed, whatever number the list has.
    #[test]
    fn a_kill_spares_what_is_elsewhere() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        for file in ["cgroup.procs", "cgroup.threads"] {
            std::fs::write(dir.path().join(file), child.id().to_string()).unwrap();
        }
        kill_all_in(dir.path().to_str().unwrap()).unwrap();
        let written = std::fs::read_to_string(dir.path().join("cgroup.kill")).unwrap();
        assert_eq!(written, "1");
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(child.try_wait().unwrap().is_none(), "it is not in there");
        let fd = sentinel_sys::bpfsys::pidfd_open(child.id()).unwrap();
        assert!(sentinel_sys::bpfsys::pidfd_kill(&fd).unwrap());
        child.wait().unwrap();
        assert!(!sentinel_sys::bpfsys::pidfd_kill(&fd).unwrap(), "gone");
        assert!(kill_all_in("/nonexistent").is_err());
    }

    #[test]
    fn parse_procs_reads_one_pid_per_line() {
        assert_eq!(parse_procs("12\n345\n"), vec![12, 345]);
        assert!(parse_procs("").is_empty());
    }

    #[test]
    fn the_boot_clock_is_not_behind_the_monotonic_one() {
        // Read the monotonic clock first: boottime is monotonic plus the
        // time spent suspended, so it can only be ahead.
        let mono = crate::heartbeat::monotonic_ns();
        assert!(boottime_ns_now() >= mono);
    }

    #[test]
    fn a_restart_never_writes_a_looser_config_than_the_pinned_one() {
        use sentinel_common::wire::{KConfig, CFG_ENFORCE, CFG_SELFGUARD};
        let cfg = |flags, after| KConfig {
            lockdown_after_ns: after,
            daemon_tgid: 7,
            flags,
            usr_mnt_id: 3,
            mnt_ns_inum: 4,
            usr_fs: sentinel_common::wire::FsId::NONE,
            root_mnt_id: 5,
        };
        let pinned = cfg(CFG_ENFORCE | CFG_SELFGUARD, 5_000_000_000);
        let wanted = KConfig {
            daemon_tgid: 8,
            ..cfg(0, 30_000_000_000)
        };
        let got = restart_config(&pinned, &wanted);
        assert_eq!(got.flags, CFG_ENFORCE | CFG_SELFGUARD);
        assert_eq!(got.lockdown_after_ns, 5_000_000_000);
        assert_eq!(got.daemon_tgid, 8, "this instance's own tgid");
        let tighter = cfg(CFG_ENFORCE | CFG_SELFGUARD, 2_000_000_000);
        assert_eq!(
            restart_config(&pinned, &tighter).lockdown_after_ns,
            2_000_000_000
        );
        let never_written = cfg(0, 0);
        assert_eq!(
            restart_config(&never_written, &wanted).lockdown_after_ns,
            30_000_000_000
        );
    }

    fn usr_fs(dev: u32, id: u64) -> FsId {
        FsId {
            kind: sentinel_common::wire::FILE_ID_BTRFS,
            dev,
            id,
        }
    }

    #[test]
    fn usr_is_trusted_when_pid_1s_directory_is_on_it() {
        let usr = usr_fs(45, 256);
        let c = usr_check(
            Path::new("/usr"),
            Ok(Some(usr)),
            Some(Path::new("/usr/lib/systemd/systemd")),
            Ok(usr),
            7,
        );
        assert_eq!(
            c,
            UsrCheck {
                fs: usr,
                mnt_id: 7,
                alert: None,
                note: None
            }
        );
    }

    #[test]
    fn a_mismatch_keeps_the_mount_id_check_and_says_why() {
        let c = usr_check(
            Path::new("/usr"),
            Ok(Some(usr_fs(45, 256))),
            Some(Path::new("/usr/lib/systemd/systemd")),
            Ok(usr_fs(46, 256)),
            7,
        );
        assert_eq!((c.fs, c.mnt_id), (FsId::NONE, 7));
        assert!(c.alert.as_deref().unwrap().contains("PID 1's"), "{c:?}");
    }

    #[test]
    fn a_usr_that_is_no_filesystem_root_keeps_the_mount_id_check() {
        let c = usr_check(
            Path::new("/usr"),
            Ok(None),
            Some(Path::new("/usr/lib/systemd/systemd")),
            Ok(usr_fs(45, 256)),
            7,
        );
        assert_eq!(c.fs, FsId::NONE);
        assert!(c.alert.unwrap().contains("not the root of a filesystem"));
        let c = usr_check(
            Path::new("/usr"),
            Err("EIO".into()),
            None,
            Err("x".into()),
            7,
        );
        assert_eq!(c.fs, FsId::NONE);
        assert!(c.alert.unwrap().contains("EIO"));
    }

    #[test]
    fn a_pid_1_outside_usr_vouches_for_nothing() {
        // The VM: PID 1 is virtme-ng-init, from the root filesystem.
        let usr = usr_fs(45, 256);
        let c = usr_check(
            Path::new("/usr"),
            Ok(Some(usr)),
            Some(Path::new("/home/u/.local/bin/virtme-ng-init")),
            Ok(usr_fs(30, 5)),
            7,
        );
        assert_eq!((c.fs, c.alert), (usr, None));
        assert!(c.note.unwrap().contains("nothing to cross-check"));
        // A sibling path is no child: /usrx is not under /usr.
        let c = usr_check(
            Path::new("/usr"),
            Ok(Some(usr)),
            Some(Path::new("/usrx/init")),
            Ok(usr_fs(30, 5)),
            7,
        );
        assert!(c.note.is_some());
    }

    /// S5 §3.6: the object the daemon embeds names no path of the machine
    /// that built it -- not the repository, the build user's home, nor
    /// cargo's or rustup's directories -- so two builds of one commit differ
    /// in nothing a build host put there.
    #[test]
    fn the_embedded_object_names_no_build_host_path() {
        let obj: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/sentinel-ebpf"));
        let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../..")
            .canonicalize()
            .unwrap();
        let mut needles = vec![
            repo.to_string_lossy().into_owned(),
            env!("OUT_DIR").to_string(),
        ];
        needles.extend(
            [
                option_env!("HOME"),
                option_env!("CARGO_HOME"),
                option_env!("RUSTUP_HOME"),
            ]
            .into_iter()
            .flatten()
            .map(str::to_string),
        );
        // Too short a needle ("/root") would match unrelated bytes.
        for n in needles.iter().filter(|n| n.len() >= 6) {
            assert!(
                !obj.windows(n.len()).any(|w| w == n.as_bytes()),
                "the eBPF object names the build host's {n}"
            );
        }
    }

    #[test]
    fn the_exec_commit_event_has_its_own_program_and_ring() {
        assert!(OTHER_PROGRAMS.contains(&"process_exec"));
        assert!(PINNED_LINKS.contains(&"process_exec"));
        assert!(MAP_NAMES.contains(&"COMMITS"));
        // Not §1's trust-mark program, which keeps its hook.
        assert!(LSM_PROGRAMS
            .iter()
            .any(|(p, h)| *p == "exec_commit" && *h == "bprm_committed_creds"));
    }
}
