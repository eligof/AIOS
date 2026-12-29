//! The self-guard (spec §8.2, S5 §1): who is exempt, the refusal path every
//! guard shares, the trust-mark programs, and the hooks that keep other
//! processes off Sentinel's files.
//!
//! Trust is a mark in task storage (`TRUST`), set at exec commit when the new
//! image is the recorded `SENTINEL_EXE` and copied to every child (S5 §1.1).
//! A tgid is never trusted: it outlives the process that owned it.

use crate::maps::{
    BPF_LOADERS, CGROUP_MOVE, CONFIG, DENY_KFUNCS, EXECUTOR_EXE, GUARDED_BPF, GUARDED_MNTPTS,
    GUARDED_SYSFILES, HEARTBEAT, LOADER_GEN, SENTINEL_EXE, SHUTDOWN_EXE, TRUST,
};
use crate::{emit, facts_kern, shim};
use aya_ebpf::bindings::task_struct;
use aya_ebpf::helpers::{bpf_get_current_pid_tgid, bpf_get_current_uid_gid};
use aya_ebpf::helpers::generated::bpf_get_current_task_btf;
use aya_ebpf::{
    macros::{fexit, lsm},
    programs::{FExitContext, LsmContext},
};
use core::ffi::c_void;
use sentinel_common::event::EventKind;
use sentinel_common::wire::{
    all_kfuncs_refused, bpf_guard_key, cgroup_move_refused, cgroup_v1_superblock, ctx_write_refused, is_err_ptr,
    loader_mark, loader_mark_counts,
    loader_prog_type, prog_insn_refused, struct_ops_refused, write_check_without_open, FileId,
    GuardReason, KVerdict, RawEvent, BPF_CMD_MAP_FD_HOOK, BPF_CMD_PROG_FD_HOOK,
    BPF_CMD_PROG_LOAD_HOOK, BPF_KIND_LINK, BPF_KIND_MAP, BPF_KIND_MOUNT, BPF_KIND_PROG,
    BPF_PROG_TYPE_STRUCT_OPS, CFG_SELFGUARD, DENY_KFUNCS_RESOLVED, GM_ANCESTOR, GM_CG_CTL,
    GM_GUARD, MARK_DAEMON, MARK_SHUTDOWN, SYSFILE_KEEP, SYSFILE_KILL_SWITCH, SYSFILE_LOADER,
    SYSFILE_USR,
};

pub fn selfguard_on() -> bool {
    CONFIG
        .get(0)
        .map(|c| c.flags & CFG_SELFGUARD != 0)
        .unwrap_or(false)
}

/// The TRUST marks `task` carries; 0 when it has none.
#[inline(always)]
pub fn marks_of(task: *mut task_struct) -> u32 {
    let p = TRUST.get(task);
    if p.is_null() {
        0
    } else {
        unsafe { *p }
    }
}

/// The current task's TRUST marks.
#[inline(always)]
pub fn current_marks() -> u32 {
    marks_of(unsafe { bpf_get_current_task_btf() })
}

/// Is `task` the daemon: one of its threads, or a child that has not exec'd
/// anything else?
#[inline(always)]
pub fn is_daemon(task: *mut task_struct) -> bool {
    marks_of(task) & MARK_DAEMON != 0
}

#[inline(always)]
pub fn current_is_daemon() -> bool {
    current_marks() & MARK_DAEMON != 0
}

/// The current task's tgid (its user-space pid).
#[inline(always)]
pub fn current_tgid() -> u32 {
    (bpf_get_current_pid_tgid() >> 32) as u32
}

/// Only the daemon may do what the self-guard refuses everyone else: code
/// running in PID 1 -- injected with ptrace or through the dynamic loader on
/// a re-exec -- would inherit any exemption PID 1 had (S5 §1.2). PID 1 keeps
/// only what the manager needs: opening pins (`BPFProgram=`, in
/// `bpf_refusal`; the backstops still refuse it Sentinel's maps and
/// programs), the cgroup writes its realize makes (`cgroup_write_refused`),
/// kfunc calls while the deny set is unresolved (`all_kfuncs_refused`); and,
/// as systemd-shutdown, signals (`shutdown_exempt`) and unmounts, which its
/// forks make too (`shutdown_code`). It loads
/// no program of a hostile type once the guard is up.
#[inline(always)]
pub fn exempt() -> bool {
    current_is_daemon()
}

/// Is the current task PID 1 running systemd-shutdown -- the end of a
/// shutdown, which ends every process (S5 §1.2)? The manager itself, PID 1
/// before it execs that, is not: `systemctl kill` goes through it.
#[inline(always)]
pub fn pid1_shutting_down() -> bool {
    if current_tgid() != 1 {
        return false;
    }
    match SHUTDOWN_EXE.get(0) {
        Some(want) if want.is_set() => (unsafe { shim::current_exe_file_id() }) == Some(*want),
        _ => false,
    }
}

/// Is the current task systemd-shutdown's own code: PID 1 running it, or a
/// fork PID 1 made as systemd-shutdown that has exec'd nothing since
/// (`MARK_SHUTDOWN`, set in `task_alloc`)? systemd 262 makes every unmount
/// of its final shutdown in such a fork, `(sd-umount)`, so that a hung
/// unmount cannot hang the shutdown.
#[inline(always)]
pub fn shutdown_code() -> bool {
    pid1_shutting_down() || current_marks() & MARK_SHUTDOWN != 0
}

/// Who may signal the daemon and take its bpffs away: itself, and PID 1 as
/// systemd-shutdown, at the end of a shutdown.
#[inline(always)]
pub fn shutdown_exempt() -> bool {
    current_is_daemon() || pid1_shutting_down()
}

/// The `SYSFILE_*` bits of a file identity; 0 for every other file.
#[inline(always)]
pub fn sysfile_bits(id: &FileId) -> u32 {
    unsafe { GUARDED_SYSFILES.get(id).copied().unwrap_or(0) }
}

/// Is `dentry`, a name in the directory `dir` (a dentry), a file PID 1
/// reads on a re-exec (S5 §1.2) -- `ld.so.preload` or `ld.so.cache` in
/// `/etc`, `system.conf` or `system.conf.d` in `/etc/systemd` or
/// `/run/systemd`, any entry of a `system.conf.d`, a `systemd` or
/// `nextroot` in `/etc` or `/run`, or one of the entries of `/` its next
/// exec goes through (`lib64`, `lib`, `bin`, `sbin`, `usr`, `etc`, `run`)?
/// `None` when that cannot be read where it matters.
pub unsafe fn loader_name_in(dir: *const c_void, dentry: *const c_void) -> Option<bool> {
    let class = shim::dentry_name_class(dentry);
    let bits = match shim::dentry_file_id(dir) {
        Some(id) => sysfile_bits(&id),
        // An unknown directory: fail closed only for a guarded name.
        None => return if class == Some(0) { Some(false) } else { None },
    };
    if bits == 0 {
        return Some(false);
    }
    Some(sentinel_common::wire::guarded_name(bits, class?))
}

/// Is `dentry` a file PID 1 reads on a re-exec, or a directory that holds
/// them? Checked by its own identity and by its name in its parent. `None`
/// when unreadable.
pub unsafe fn loader_target(dentry: *const c_void) -> Option<bool> {
    if let Some(id) = shim::dentry_file_id(dentry) {
        if sysfile_bits(&id) & (SYSFILE_KEEP | SYSFILE_LOADER) != 0 {
            return Some(true);
        }
    }
    let (_, parent) = shim::dentry_step(dentry)?;
    if parent.is_null() {
        return Some(false);
    }
    loader_name_in(parent, dentry)
}

/// A write-open of a kernel kill switch or of a loader file of PID 1: the
/// reason to refuse it, if any. Unreadable identities are let through:
/// this runs for every write-open on the system.
pub unsafe fn sysfile_write_refusal(file: *const c_void, dentry: *const c_void) -> Option<GuardReason> {
    // By name, in every mount there is; the identities below know the daemon's own only.
    if shim::kill_switch(file) {
        return Some(GuardReason::KillSwitch);
    }
    if let Some(id) = shim::file_id(file) {
        let bits = sysfile_bits(&id);
        if bits & SYSFILE_KILL_SWITCH != 0 {
            return Some(GuardReason::KillSwitch);
        }
        if bits & SYSFILE_LOADER != 0 {
            return Some(GuardReason::Loader);
        }
    }
    match shim::dentry_step(dentry) {
        Some((_, parent)) if !parent.is_null() => match loader_name_in(parent, dentry) {
            Some(false) => None,
            _ => Some(GuardReason::Loader),
        },
        _ => None,
    }
}

/// How many directory levels the walk up from a mount target climbs before
/// it gives up (and the guard refuses).
const MAX_DENTRY_WALK: u32 = 64;

struct UsrWalkCtx {
    /// The `struct dentry *` to examine next.
    d: u64,
    /// 0 walking, 1 not under /usr, 2 under /usr, 3 unreadable.
    verdict: u32,
}

/// `bpf_loop` callback: one directory level on the way up.
unsafe extern "C" fn usr_walk_one(_i: u64, ctx: *mut c_void) -> i64 {
    let c = &mut *(ctx as *mut UsrWalkCtx);
    let d = c.d as *const c_void;
    match shim::dentry_file_id(d) {
        Some(id) if sysfile_bits(&id) & SYSFILE_USR != 0 => {
            c.verdict = 2;
            return 1;
        }
        Some(_) => {}
        None => {
            c.verdict = 3;
            return 1;
        }
    }
    match shim::dentry_step(d) {
        Some((_, parent)) if !parent.is_null() => {
            c.d = parent as u64;
            0
        }
        Some(_) => {
            c.verdict = 1;
            1
        }
        None => {
            c.verdict = 3;
            1
        }
    }
}

/// Is `dentry` `/usr`, or anywhere under it (S5 §1.2)? Decided by walking
/// the dentries up to the filesystem's root and comparing each identity
/// with `/usr`'s -- `/usr` need not be a mount of its own, and a bind of
/// part of it elsewhere still leads up to it. `None` when unreadable or
/// deeper than the walk.
pub unsafe fn under_usr(dentry: *const c_void) -> Option<bool> {
    let mut c = UsrWalkCtx {
        d: dentry as u64,
        verdict: 0,
    };
    aya_ebpf::helpers::bpf_loop(
        MAX_DENTRY_WALK,
        usr_walk_one as *mut c_void,
        &mut c as *mut UsrWalkCtx as *mut c_void,
        0,
    );
    match c.verdict {
        1 => Some(false),
        2 => Some(true),
        _ => None,
    }
}

/// Would a mount on the mount `mnt` reach PID 1: in its (the daemon's)
/// mount namespace, or on a shared mount whose peer would carry it there?
/// `None` when unreadable.
unsafe fn reaches_pid1(mnt: *const c_void) -> Option<bool> {
    let want = CONFIG.get(0).map(|c| c.mnt_ns_inum).unwrap_or(0);
    let here = want != 0 && shim::current_mnt_ns_inum() == Some(want);
    Some(here || shim::mount_group(mnt)? != 0)
}

/// A mount placed over `path` (a `struct path*`) that would put something
/// else in front of what PID 1 reads or runs when it starts again: another
/// `/etc`, `/run/systemd` or loader file, or anything on or under `/usr`
/// (its own binary, libraries and systemd-shutdown). Refused where it would
/// reach PID 1. `None` when unreadable.
pub unsafe fn mount_over_loader(path: *const c_void) -> Option<bool> {
    let (mnt, dentry) = shim::path_parts(path)?;
    if !reaches_pid1(mnt)? {
        return Some(false);
    }
    Some(loader_target(dentry)? || under_usr(dentry)?)
}

/// The daemon's tgid (`CONFIG.daemon_tgid`), for protection only; 0 unset.
#[inline(always)]
pub fn daemon_tgid() -> u32 {
    CONFIG.get(0).map(|c| c.daemon_tgid).unwrap_or(0)
}

/// perf_event_alloc(event, ret@1): a per-task perf event aimed at one of
/// the daemon's threads -- a `sigtrap` event's SIGTRAP is
/// force_sig_perf(), which never passes task_kill, and with CAP_PERFMON and
/// CAP_KILL perf_event_open makes no ptrace check -- is refused to everyone
/// but the daemon (S5 §1.2). Fails closed.
#[lsm(hook = "perf_event_alloc")]
pub fn guard_perf(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(1);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() || current_is_daemon() {
            return 0;
        }
        let want = daemon_tgid();
        if want == 0 {
            return 0;
        }
        match shim::perf_target_tgid(ctx.arg(0)) {
            Some(None) => 0,
            Some(Some(t)) if t != want => 0,
            _ => refuse(GuardReason::Perf),
        }
    }
}

/// Mark an event being built as a self-guard refusal.
pub unsafe fn mark_refused(p: *mut RawEvent, reason: GuardReason) {
    (*p).hdr.kverdict = KVerdict::Denied as u8;
    (*p).hdr.guard = reason as u8;
}

/// Report a self-guard event as an Open event with an empty payload.
/// `refused` marks it Denied; otherwise (a mount, S5 §1.4) it carries only
/// the reason. Best-effort: a full ring loses the report, never the verdict.
pub unsafe fn report(reason: GuardReason, refused: bool) {
    let Some(mut e) = emit::reserve() else {
        return;
    };
    let p = e.as_mut_ptr();
    let Some(core) = facts_kern::fill_header(p, EventKind::Open as u8) else {
        e.discard(0);
        return;
    };
    facts_kern::set_uid_facts(p, core.uid);
    (*p).payload.open.dev_class = 0;
    (*p).payload.open._pad = 0;
    (*p).payload.open.mode = 0;
    (*p).payload.open.path_len = 0;
    (*p).payload.open.mount_root = sentinel_common::wire::FileId::NONE;
    if refused {
        mark_refused(p, reason);
    } else {
        (*p).hdr.guard = reason as u8;
    }
    e.submit(crate::emit::WAKES);
}

/// Refuse with -EPERM, and report it.
pub unsafe fn refuse(reason: GuardReason) -> i32 {
    report(reason, true);
    -1 // -EPERM
}

/// The generation loader marks are made under (S5 §2.4).
#[inline(always)]
pub fn loader_gen() -> u32 {
    LOADER_GEN.get(0).copied().unwrap_or(0)
}

/// The current task holds a loader mark that still counts: made under the
/// `LOADER_GEN` in force (S5 §1.3, §2.4).
#[inline(always)]
pub fn current_is_loader() -> bool {
    loader_mark_counts(current_marks(), loader_gen())
}

/// The TRUST marks an executable earns: `MARK_DAEMON` for the recorded
/// `SENTINEL_EXE` (S5 §1.1), a loader mark for a `bpf_loaders` entry (§1.3)
/// carrying the `LOADER_GEN` it was made under (§2.4). `exec_commit` asks
/// only for an exec nobody else drives, so the loader mark is withheld from
/// a traced, fs-sharing or seccomp'd exec exactly as the daemon's is (plan
/// amendment 7). The generation is read before the list: the daemon removes
/// a loader and then bumps the generation, so a mark made from a list that
/// still held a removed loader carries the generation the bump invalidates.
///
/// `MARK_DAEMON` needs a real uid of 0 as well (code scanning alert #66):
/// the daemon runs as root, and an unprivileged user's run of the binary --
/// held at a FIFO for a config -- would otherwise be a process no one may
/// signal.
fn marks_for(id: &FileId, root: bool) -> u32 {
    let gen = loader_gen();
    let mut m = 0;
    if let Some(exe) = SENTINEL_EXE.get(0) {
        if root && exe.is_set() && exe == id {
            m |= MARK_DAEMON;
        }
    }
    if unsafe { BPF_LOADERS.get(id) }.is_some() {
        m |= loader_mark(gen);
    }
    m
}

/// bprm_committed_creds(bprm), void: the exec is past the point of no
/// return, so a failed exec leaves no mark. Give the new image the marks its
/// identity earns and take away every other one: a restarted daemon is
/// trusted from its first instruction, a helper that execs anything else is
/// not (S5 §1.1). An exec someone else can drive earns nothing, whatever the
/// image: a traced one (its tracer would inject what it likes into a trusted
/// process), one sharing its fs_struct, and one under seccomp.
#[lsm(hook = "bprm_committed_creds")]
pub fn exec_commit(ctx: LsmContext) -> i32 {
    unsafe {
        let bprm: *const c_void = ctx.arg(0);
        let marks = if shim::exec_untrusted(bprm) {
            0
        } else {
            // The creds are the new image's by now; the uid is init_user_ns's.
            let root = bpf_get_current_uid_gid() as u32 == 0;
            match shim::exec_file_id(bprm) {
                Some(id) => marks_for(&id, root),
                None => 0,
            }
        };
        let task = bpf_get_current_task_btf();
        if marks != 0 {
            let mut init = marks;
            let p = TRUST.get_or_insert(task, &mut init);
            if !p.is_null() {
                *p = marks;
            }
        } else {
            let p = TRUST.get(task);
            if !p.is_null() {
                *p = 0;
            }
        }
    }
    0
}

/// task_alloc(task, clone_flags, ret@2): a new process or thread inherits
/// its creator's marks, so every thread the daemon spawns is the daemon; a
/// fork PID 1 makes as systemd-shutdown gets `MARK_SHUTDOWN`. A task whose
/// child cannot carry the daemon's or a loader's mark does not get the
/// child (-ENOMEM): an unmarked daemon thread would be refused its own
/// files. A child that cannot carry `MARK_SHUTDOWN` alone is made without
/// it: its unmounts are refused, as anyone's are.
#[lsm(hook = "task_alloc")]
pub fn task_alloc(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(2);
        if ret != 0 {
            return ret as i32;
        }
        let mut marks = current_marks();
        if pid1_shutting_down() {
            marks |= MARK_SHUTDOWN;
        }
        if marks == 0 {
            return 0;
        }
        let child: *mut task_struct = ctx.arg(0);
        let mut init = marks;
        let p = TRUST.get_or_insert(child, &mut init);
        if p.is_null() {
            // -ENOMEM
            return if marks & !MARK_SHUTDOWN != 0 { -12 } else { 0 };
        }
        *p = marks;
        0
    }
}

/// `SIGIO`: what `F_SETOWN` sends when no `F_SETSIG` chose a signal.
const SIGIO: u32 = 29;

/// file_send_sigiotask(tsk, fown, sig, ret@3): `F_SETOWN`/`F_SETSIG` let
/// anyone who can make an fd readable send any signal, `SIGKILL` included,
/// to the task that owns it — without passing task_kill. The daemon never
/// asks for SIGIO or SIGURG, so none reaches it. This can run in interrupt
/// context, where the current task is whoever happened to be running: the
/// target alone decides, and the report names it (plan amendment 13).
#[lsm(hook = "file_send_sigiotask")]
pub fn guard_sigio(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(3);
        if ret != 0 {
            return ret as i32;
        }
        let tsk: *mut task_struct = ctx.arg(0);
        if selfguard_on() && is_daemon(tsk) {
            // `fown->signum`: 0 is plain SIGIO.
            let sig: u32 = ctx.arg(2);
            return refuse_signal_to(tsk, if sig == 0 { SIGIO } else { sig });
        }
        0
    }
}

/// Refuse a signal the kernel raises for `target` outside task_kill, and
/// report it as a Signal event about the target -- header and
/// `target_pid` alike -- never about the current task, which in interrupt
/// context is a bystander (plan amendment 13). Decided already: a full ring
/// loses the report, never the refusal.
unsafe fn refuse_signal_to(target: *mut task_struct, sig: u32) -> i32 {
    if let Some(mut e) = emit::reserve() {
        let p = e.as_mut_ptr();
        match facts_kern::fill_header_for(p, EventKind::Signal as u8, target as *const c_void) {
            Some(core) => {
                facts_kern::set_uid_facts(p, core.uid);
                (*p).payload.signal.target_pid = core.pid;
                (*p).payload.signal.sig = sig;
                mark_refused(p, GuardReason::Signal);
                e.submit(crate::emit::WAKES);
            }
            None => e.discard(0),
        }
    }
    -1 // -EPERM
}

/// task_setrlimit(p, resource, new_rlim, ret@3): a lowered `RLIMIT_CPU` is a
/// kernel SIGKILL that never passes task_kill, and `RLIMIT_NOFILE` or
/// `RLIMIT_AS` starve the daemon. Only the daemon changes its own limits.
#[lsm(hook = "task_setrlimit")]
pub fn guard_rlimit(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(3);
        if ret != 0 {
            return ret as i32;
        }
        let p: *mut task_struct = ctx.arg(0);
        if selfguard_on() && is_daemon(p) && !current_is_daemon() {
            return refuse(GuardReason::Rlimit);
        }
        0
    }
}

/// The daemon's scheduling (plan amendment 12): only the daemon changes
/// it. `SCHED_IDLE`, one CPU, the highest nice value or the idle I/O class
/// starve the daemon as surely as a signal stops it, and none of them
/// passes task_kill. Decided before anything is reported, as `guard_rlimit`.
unsafe fn sched_refusal(p: *mut task_struct) -> i32 {
    if selfguard_on() && is_daemon(p) && !current_is_daemon() {
        refuse(GuardReason::Sched)
    } else {
        0
    }
}

/// task_setscheduler(p, ret@1): `sched_setscheduler(2)`, `sched_setattr(2)`,
/// `sched_setparam(2)` and `sched_setaffinity(2)` of one of the daemon's
/// threads.
#[lsm(hook = "task_setscheduler")]
pub fn guard_sched(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(1);
        if ret != 0 {
            return ret as i32;
        }
        sched_refusal(ctx.arg(0))
    }
}

/// task_setnice(p, nice, ret@2): `setpriority(2)` of one of the daemon's
/// threads.
#[lsm(hook = "task_setnice")]
pub fn guard_nice(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(2);
        if ret != 0 {
            return ret as i32;
        }
        sched_refusal(ctx.arg(0))
    }
}

/// task_setioprio(p, ioprio, ret@2): `ioprio_set(2)` of one of the daemon's
/// threads.
#[lsm(hook = "task_setioprio")]
pub fn guard_ioprio(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(2);
        if ret != 0 {
            return ret as i32;
        }
        sched_refusal(ctx.arg(0))
    }
}

/// The cgroup guard (S5 §1.5) on a write-open or mkdir that met the marks
/// `m` (`shim::open_marks`): anything in the daemon's cgroup or its slice,
/// and `cgroup.kill` or `cgroup.freeze` of a parent, is refused to everyone
/// but the daemon -- let through before this is asked. PID 1 keeps what its
/// cgroup realize and daemon-reload write (limits, `cgroup.procs`, the unit's
/// cgroup itself), but not `cgroup.kill` or `cgroup.freeze` (`GM_CG_CTL`)
/// unless it runs systemd-shutdown: systemd 262 writes those only when asked
/// (`systemctl kill -s KILL`, `systemctl freeze`), the same request task_kill
/// already refuses it.
#[inline(always)]
pub fn cgroup_write_refused(m: u32) -> bool {
    let pid1 = current_tgid() == 1;
    let ending = pid1 && m & GM_CG_CTL != 0 && pid1_shutting_down();
    sentinel_common::wire::cgroup_write_refused(m, pid1, ending)
}

/// Is the current task systemd's executor attaching itself at a restart of
/// the daemon (S5 §4 gauntlet, P1): a direct child of PID 1 running
/// `systemd-executor`, while no daemon beats? Asked only of a write the
/// cgroup guard would refuse.
#[inline(always)]
pub fn executor_attaching() -> bool {
    let want = match EXECUTOR_EXE.get(0) {
        Some(w) if w.is_set() => *w,
        _ => return false,
    };
    let Some(core) = (unsafe { shim::current_core() }) else {
        return false;
    };
    let hb = HEARTBEAT.get(0).copied().unwrap_or(0);
    let now = unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() };
    sentinel_common::wire::executor_attach(
        core.ppid,
        unsafe { shim::current_exe_file_id() } == Some(want),
        sentinel_common::wire::daemon_beating(hb, now),
    )
}

/// The cgroup guard on a write-open of `dentry`, which met the marks `m`
/// (`cgroup_write_refused`), with the executor's attach of the daemon's
/// unit at a restart let through (S5 §4 gauntlet, P1).
#[inline(always)]
pub fn cgroup_open_refused(m: u32, dentry: *const c_void) -> bool {
    if !cgroup_write_refused(m) {
        return false;
    }
    // The names first: no map lookup or task read for any other write.
    let service_procs = m & GM_CG_CTL == 0 && unsafe { shim::cg_service_procs(dentry) };
    let attach = service_procs && executor_attaching();
    !sentinel_common::wire::executor_may_attach(m, attach, service_procs)
}

/// sb_set_mnt_opts(sb, mnt_opts, kern_flags, set_kern_flags, ret@4): every
/// superblock a mount gets, by `mount(2)` or `fsconfig(FSCONFIG_CMD_CREATE)`
/// alike -- `vfs_get_tree` asks before the tree is returned (S5 §1.5). A
/// cgroup v1 hierarchy is refused to everyone but the daemon, PID 1
/// included and in every mount namespace (a private one still sees the
/// init namespace's pids): its `cgroup.procs` and `tasks` writes pass no
/// hook, so the daemon could be moved into a v1 freezer and frozen. The
/// accepted cost: no cgroup v1 hierarchy while the guard is up, so a
/// container that needs one does not run (systemd 262 mounts only cgroup2).
/// A superblock whose magic cannot be read is let through: this runs for
/// every mount on the system.
#[lsm(hook = "sb_set_mnt_opts")]
pub fn guard_cgroup_v1(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(4);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() || exempt() {
            return 0;
        }
        match shim::sb_magic(ctx.arg(0)) {
            Some(m) if cgroup_v1_superblock(m) => refuse(GuardReason::CgroupV1Mount),
            _ => 0,
        }
    }
}

/// fexit cgroup_procs_write_start(buf, threadgroup, lock_mode) -> task@3:
/// the task a write to `cgroup.procs` or `cgroup.threads` names, as the
/// kernel resolved it -- from its own copy of the buffer, in the writer's
/// pid namespace -- with `cgroup_mutex` held and before its permission
/// check (S5 §1.5). When that is one of the daemon's tasks, or a
/// quarantined one, and the writer is not the daemon -- PID 1 included:
/// systemd places a new process with clone3(CLONE_INTO_CGROUP) or attaches
/// it before it execs, and moves a running one only when asked
/// (`AttachProcessesToUnit`), which would make it the deputy -- the writer
/// is recorded in `CGROUP_MOVE` for `guard_cgroup_move` to refuse the check;
/// any other write clears the slot. The destination's files are nobody's:
/// the move itself is judged.
#[fexit(function = "cgroup_procs_write_start")]
pub fn cgroup_move_start(ctx: FExitContext) -> i32 {
    unsafe {
        let task: *mut task_struct = ctx.arg(3);
        let named = !task.is_null() && !is_err_ptr(task as u64);
        let refused = cgroup_move_refused(
            named && selfguard_on() && is_daemon(task),
            named && in_quarantine(task as *const c_void),
            current_is_daemon(),
        );
        if let (Some(slot), Some(why)) = (CGROUP_MOVE.get_ptr_mut(0), CGROUP_MOVE.get_ptr_mut(1)) {
            *slot = match refused {
                Some(reason) => {
                    *why = reason as u64;
                    bpf_get_current_pid_tgid()
                }
                None => 0,
            };
        }
    }
    0
}

/// inode_permission(idmap, inode, mask, ret@3), for the write check the kernel
/// makes without an open -- `cgroup_may_write`, of a migration's common
/// ancestor and of the destination of clone3(`CLONE_INTO_CGROUP`) (S5
/// §1.5). Refused: the check of a write `cgroup_move_start` found to name
/// one of the daemon's tasks -- a move of the daemon or of one of its
/// threads, to any cgroup -- or a quarantined one, and, for everyone but the
/// daemon and PID 1, spawning into the daemon's cgroup, whose `cgroup.procs`
/// carries `GM_CG_SELF` itself. Every other check returns at the mask test.
#[lsm(hook = "inode_permission")]
pub fn guard_cgroup_move(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(3);
        if ret != 0 {
            return ret as i32;
        }
        judge_cgroup_move(ctx.arg(1), ctx.arg(2))
    }
}

/// [`guard_cgroup_move`] before Linux 7.4, where the hook has no `idmap`:
/// inode_permission(inode, mask, ret@2). The loader takes the one of the two
/// that the verifier accepts. The other reads its `ret` where there is no such
/// argument, or another one, which it must not return.
#[lsm(hook = "inode_permission")]
pub fn guard_cgroup_move_old(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(2);
        if ret != 0 {
            return ret as i32;
        }
        judge_cgroup_move(ctx.arg(0), ctx.arg(1))
    }
}

#[inline(always)]
unsafe fn judge_cgroup_move(inode: *const c_void, mask: u32) -> i32 {
    if !write_check_without_open(mask) {
        return 0;
    }
    if let Some(slot) = CGROUP_MOVE.get_ptr_mut(0) {
        if *slot != 0 && *slot == bpf_get_current_pid_tgid() {
            *slot = 0;
            return refuse(match CGROUP_MOVE.get(1) {
                Some(why) if *why == GuardReason::Quarantine as u64 => GuardReason::Quarantine,
                _ => GuardReason::Cgroup,
            });
        }
    }
    if !selfguard_on() || current_is_daemon() || current_tgid() == 1 {
        return 0;
    }
    // The executor's own attach checks the cgroup it is in -- where PID
    // 1's CLONE_INTO_CGROUP put it -- as the move's common ancestor (S5
    // §4 gauntlet, P1); its write-open was judged by name already.
    if shim::inode_cg_self(inode) && !executor_attaching() {
        return refuse(GuardReason::Cgroup);
    }
    0
}

/// The end of a `cgroup.procs`, `cgroup.threads` or v1 `tasks` write: take
/// back a slot `cgroup_move_start` set for this thread and nothing took
/// (S5 §1.5). Left set, it would refuse this thread's next write check
/// without an open -- a mkdir -- as a move of the daemon. Only the thread's
/// own slot is cleared: by now `cgroup_mutex` is released and another
/// write's slot may be live. On cgroup2 such a slot is a move some other
/// check refused first (DAC, for an unprivileged writer); on a v1 hierarchy
/// it is a move no hook could refuse -- v1 writes make no permission check
/// -- and it is reported. `guard_cgroup_v1` leaves only a hierarchy mounted
/// before the guard was up (S5 §1.8).
unsafe fn end_move(v1: bool) {
    if let Some(slot) = CGROUP_MOVE.get_ptr_mut(0) {
        if *slot != 0 && *slot == bpf_get_current_pid_tgid() {
            *slot = 0;
            if v1 {
                report(GuardReason::CgroupV1, false);
            }
        }
    }
}

/// fexit cgroup_procs_write(of, buf, nbytes, off, ret@4): cgroup2's
/// `cgroup.procs` (a kernfs write op, so never inlined; on 7.3
/// cgroup_procs_write_finish is inlined into it).
#[fexit(function = "cgroup_procs_write")]
pub fn cgroup_move_procs(_ctx: FExitContext) -> i32 {
    unsafe { end_move(false) };
    0
}

/// fexit cgroup_threads_write(of, buf, nbytes, off, ret@4): cgroup2's
/// `cgroup.threads`.
#[fexit(function = "cgroup_threads_write")]
pub fn cgroup_move_threads(_ctx: FExitContext) -> i32 {
    unsafe { end_move(false) };
    0
}

/// fexit cgroup1_procs_write(of, buf, nbytes, off, ret@4): a v1
/// hierarchy's `cgroup.procs`.
#[fexit(function = "cgroup1_procs_write")]
pub fn cgroup_move_v1_procs(_ctx: FExitContext) -> i32 {
    unsafe { end_move(true) };
    0
}

/// fexit cgroup1_tasks_write(of, buf, nbytes, off, ret@4): a v1
/// hierarchy's `tasks`.
#[fexit(function = "cgroup1_tasks_write")]
pub fn cgroup_move_v1_tasks(_ctx: FExitContext) -> i32 {
    unsafe { end_move(true) };
    0
}

/// Is `dentry` a name that PID 1 would read or go through on a re-exec (S5
/// §1.2)? Made, removed, renamed or replaced, it would change what PID 1
/// runs. Fails closed where it matters.
unsafe fn loader_name(dentry: *const c_void) -> bool {
    match shim::dentry_step(dentry) {
        Some((_, dir)) if !dir.is_null() => loader_name_in(dir, dentry) != Some(false),
        _ => shim::dentry_name_class(dentry) != Some(0),
    }
}

/// Refuse making, or removing, a name `loader_name` guards, for everyone but
/// the daemon.
unsafe fn refuse_loader_name(dentry: *const c_void) -> Option<i32> {
    if selfguard_on() && !exempt() && loader_name(dentry) {
        Some(refuse(GuardReason::Loader))
    } else {
        None
    }
}

/// The file guard (S5 §1.4): refuse when `marks` -- the OR of the
/// `GUARD_IDS` marks on a target and up to seven of its ancestors -- carry
/// `GM_GUARD`, unless the caller is the daemon. The marks are keyed by each
/// inode's filesystem identity, so every bind mount, mount namespace and
/// hardlink reaches the same ones.
unsafe fn file_guard(marks: u32) -> i32 {
    if marks & GM_GUARD != 0 && !exempt() {
        refuse(GuardReason::File)
    } else {
        0
    }
}

/// A directory above a guarded one (`GM_ANCESTOR` on its own inode): moved,
/// replaced or removed, it would take the store or the pins with it, and
/// the daemon, which goes on with what it holds open, would show nothing.
unsafe fn refuse_ancestor(own_marks: u32) -> Option<i32> {
    if own_marks & GM_ANCESTOR != 0 && !exempt() {
        Some(refuse(GuardReason::File))
    } else {
        None
    }
}

// The guards on names sit on the inode hooks, not on the path hooks: every
// change of a name passes them, also one that a file system makes in another.
// overlayfs unlinks and renames the files of its upper layer that way, and an
// overlay is root's to mount over any directory.

/// inode_unlink(struct inode *dir, struct dentry *dentry, ret@2): a guarded
/// file, through any of its names, or anything under a guarded directory.
#[lsm(hook = "inode_unlink")]
pub fn guard_unlink(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(2);
        if ret != 0 {
            return ret as i32;
        }
        if let Some(r) = refuse_loader_name(ctx.arg(1)) {
            return r;
        }
        if !selfguard_on() {
            return 0;
        }
        file_guard(shim::dentry_marks(ctx.arg(1)))
    }
}

/// inode_rmdir(dir, dentry, ret@2): also refuses removing a guarded
/// directory, and one above it. That one is empty where it lies under a
/// mount and a private mount namespace has taken the mount off its own copy;
/// removing it there detaches the mount in every namespace.
#[lsm(hook = "inode_rmdir")]
pub fn guard_rmdir(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(2);
        if ret != 0 {
            return ret as i32;
        }
        if let Some(r) = refuse_loader_name(ctx.arg(1)) {
            return r;
        }
        if !selfguard_on() {
            return 0;
        }
        if let Some(r) = refuse_ancestor(shim::dentry_own_marks(ctx.arg(1))) {
            return r;
        }
        file_guard(shim::dentry_marks(ctx.arg(1)))
    }
}

/// inode_rename(old_dir, old_dentry, new_dir, new_dentry, ret@4): either
/// name -- so a guarded entry can be neither moved out nor replaced, and
/// nothing is moved into a guarded directory. Nor is a directory above a
/// guarded one moved or replaced. For an exchange the hook runs twice, the
/// second time with the names swapped.
#[lsm(hook = "inode_rename")]
pub fn guard_rename(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(4);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() {
            return 0;
        }
        let (old_d, new_d) = (ctx.arg::<*const c_void>(1), ctx.arg::<*const c_void>(3));
        // S5 §1.2: no loader file of PID 1 is renamed into /etc, and /etc
        // itself is neither moved nor replaced; no guarded name (an entry
        // of / PID 1's next exec goes through, a drop-in) moves out.
        if !exempt() {
            let moves_etc = |d: *const c_void| match shim::dentry_file_id(d) {
                Some(id) => sysfile_bits(&id) & (SYSFILE_KEEP | SYSFILE_LOADER) != 0,
                None => false,
            };
            if loader_name(new_d)
                || loader_name(old_d)
                || moves_etc(old_d)
                || moves_etc(new_d)
            {
                return refuse(GuardReason::Loader);
            }
        }
        let own = shim::dentry_own_marks(old_d) | shim::dentry_own_marks(new_d);
        if let Some(r) = refuse_ancestor(own) {
            return r;
        }
        file_guard(shim::dentry_marks(old_d) | shim::dentry_marks(new_d))
    }
}

/// path_truncate(const struct path *path, ret@1): truncate(2) of a guarded
/// file, through any of its names.
#[lsm(hook = "path_truncate")]
pub fn guard_truncate(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(1);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() {
            return 0;
        }
        file_guard(shim::path_marks(ctx.arg(0)))
    }
}

/// inode_setattr(idmap, dentry, attr, ret@3): every change to a guarded
/// inode's attributes -- mode, owner, times and size. A truncate that
/// path_truncate never sees comes this way: `ftruncate(2)` of an fd opened
/// before the guard was up, and `open(O_RDONLY | O_TRUNC)`, whose open is
/// not a write-open and which truncates afterwards (plan amendment 9:
/// sentineld's executable cannot be chmod'ed or truncated).
#[lsm(hook = "inode_setattr")]
pub fn guard_setattr(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(3);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() {
            return 0;
        }
        file_guard(shim::dentry_marks(ctx.arg(1)))
    }
}

/// inode_file_setattr(dentry, fa, ret@2): the flags `chattr` sets -- through
/// `FS_IOC_SETFLAGS`, `FS_IOC_FSSETXATTR` and `file_setattr(2)`, which all go
/// through `vfs_fileattr_set` and never through inode_setattr. Its target
/// is opened read-only, so the write-open guard never sees it either. An
/// immutable or append-only flag on the store's files or directory stops
/// the store; on sentineld's executable or PID 1's code, it blocks updates.
#[lsm(hook = "inode_file_setattr")]
pub fn guard_fileattr(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(2);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() {
            return 0;
        }
        file_guard(shim::dentry_marks(ctx.arg(0)))
    }
}

/// inode_setxattr(idmap, dentry, name, value, size, flags, ret@6): an
/// extended attribute of a guarded inode -- `security.capability` on
/// sentineld's executable or PID 1's code among them.
#[lsm(hook = "inode_setxattr")]
pub fn guard_setxattr(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(6);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() {
            return 0;
        }
        file_guard(shim::dentry_marks(ctx.arg(1)))
    }
}

/// inode_removexattr(idmap, dentry, name, ret@3): the same, removed.
#[lsm(hook = "inode_removexattr")]
pub fn guard_removexattr(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(3);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() {
            return 0;
        }
        file_guard(shim::dentry_marks(ctx.arg(1)))
    }
}

// Since Linux 7.4 the hooks that make a name are given the idmap of the mount
// first, as inode_permission is. Each has two programs, of which the kernel
// takes one: the other reads its `ret` where there is no such argument, or
// another one, which it must not return (`OLD_PROGRAMS` in the loader).

/// The refusal so far, or what `judge` says.
#[inline(always)]
unsafe fn after(ret: i64, judge: impl FnOnce() -> i32) -> i32 {
    if ret != 0 {
        ret as i32
    } else {
        judge()
    }
}

/// A new name `dentry`: none that PID 1 reads or goes through, and none in a
/// guarded directory.
#[inline(always)]
unsafe fn judge_new_name(dentry: *const c_void) -> i32 {
    if let Some(r) = refuse_loader_name(dentry) {
        return r;
    }
    if !selfguard_on() {
        return 0;
    }
    file_guard(shim::dentry_marks(dentry))
}

/// The source as well as the destination, so no new name for a guarded file
/// appears anywhere, and none appears in a guarded directory.
#[inline(always)]
unsafe fn judge_link(old: *const c_void, new: *const c_void) -> i32 {
    if let Some(r) = refuse_loader_name(new) {
        return r;
    }
    if !selfguard_on() {
        return 0;
    }
    file_guard(shim::dentry_marks(old) | shim::dentry_marks(new))
}

/// Also a child cgroup under the daemon's (S5 §1.5), for everyone but the
/// daemon and PID 1: clone3(`CLONE_INTO_CGROUP`) into one would spawn
/// processes charged to the daemon's limits through no file the guard marked.
#[inline(always)]
unsafe fn judge_mkdir(dentry: *const c_void) -> i32 {
    if let Some(r) = refuse_loader_name(dentry) {
        return r;
    }
    if !selfguard_on() {
        return 0;
    }
    let m = shim::dentry_marks(dentry);
    if !exempt() && cgroup_write_refused(m) {
        return refuse(GuardReason::Cgroup);
    }
    file_guard(m)
}

/// inode_link(idmap, old_dentry, struct inode *dir, new_dentry, ret@4).
#[lsm(hook = "inode_link")]
pub fn guard_link(ctx: LsmContext) -> i32 {
    unsafe { after(ctx.arg(4), || judge_link(ctx.arg(1), ctx.arg(3))) }
}

/// inode_link(old_dentry, dir, new_dentry, ret@3), before 7.4.
#[lsm(hook = "inode_link")]
pub fn guard_link_old(ctx: LsmContext) -> i32 {
    unsafe { after(ctx.arg(3), || judge_link(ctx.arg(0), ctx.arg(2))) }
}

/// inode_mkdir(idmap, dir, dentry, mode, ret@4).
#[lsm(hook = "inode_mkdir")]
pub fn guard_mkdir(ctx: LsmContext) -> i32 {
    unsafe { after(ctx.arg(4), || judge_mkdir(ctx.arg(2))) }
}

/// inode_mkdir(dir, dentry, mode, ret@3), before 7.4.
#[lsm(hook = "inode_mkdir")]
pub fn guard_mkdir_old(ctx: LsmContext) -> i32 {
    unsafe { after(ctx.arg(3), || judge_mkdir(ctx.arg(1))) }
}

/// inode_create(idmap, dir, dentry, mode, ret@4): a new regular file, as
/// `open(O_CREAT)` makes it.
#[lsm(hook = "inode_create")]
pub fn guard_create(ctx: LsmContext) -> i32 {
    unsafe { after(ctx.arg(4), || judge_new_name(ctx.arg(2))) }
}

/// inode_create(dir, dentry, mode, ret@3), before 7.4.
#[lsm(hook = "inode_create")]
pub fn guard_create_old(ctx: LsmContext) -> i32 {
    unsafe { after(ctx.arg(3), || judge_new_name(ctx.arg(1))) }
}

/// inode_mknod(idmap, dir, dentry, mode, dev, ret@5): a device node, a FIFO
/// or a socket.
#[lsm(hook = "inode_mknod")]
pub fn guard_mknod(ctx: LsmContext) -> i32 {
    unsafe { after(ctx.arg(5), || judge_new_name(ctx.arg(2))) }
}

/// inode_mknod(dir, dentry, mode, dev, ret@4), before 7.4.
#[lsm(hook = "inode_mknod")]
pub fn guard_mknod_old(ctx: LsmContext) -> i32 {
    unsafe { after(ctx.arg(4), || judge_new_name(ctx.arg(1))) }
}

/// inode_symlink(idmap, dir, dentry, old_name, ret@4).
#[lsm(hook = "inode_symlink")]
pub fn guard_symlink(ctx: LsmContext) -> i32 {
    unsafe { after(ctx.arg(4), || judge_new_name(ctx.arg(2))) }
}

/// inode_symlink(dir, dentry, old_name, ret@3), before 7.4.
#[lsm(hook = "inode_symlink")]
pub fn guard_symlink_old(ctx: LsmContext) -> i32 {
    unsafe { after(ctx.arg(3), || judge_new_name(ctx.arg(1))) }
}

/// The file guard's mount rule (S5 §1.4), for a mount placed on `path`
/// where it reaches the daemon's mount namespace -- made there, or on a
/// shared mount whose peer carries it there. One directly on a guarded
/// inode (`GM_GUARD` on the target itself: the store or pin directory, an
/// entry of one, sentineld's executable, PID 1's code) is refused: a
/// restart resolving the store's path would find the overmount. One on
/// anything else under a guarded directory (`GM_GUARD` on an ancestor), or
/// on an ancestor of one (`GM_ANCESTOR` on the target itself), is reported,
/// not refused: the daemon writes through the fds it holds, so it
/// redirects nothing, and mounts over `/var` or `/var/log` have legitimate
/// uses. A mount in any other namespace (every sandboxed service's) cannot
/// reach the daemon. Called after every refusal the mount hooks already
/// make, so the daemon and PID 1 as systemd-shutdown never get here.
/// Decided before any event is built; a target whose marks cannot be read
/// is refused where it may reach the daemon.
unsafe fn mount_guard(path: *const c_void) -> i32 {
    let reach = match shim::path_parts(path) {
        Some((mnt, _)) => reaches_pid1(mnt),
        None => None,
    };
    if reach == Some(false) {
        return 0;
    }
    match shim::path_own_marks(path) {
        Some(own) if own & GM_GUARD == 0 => {
            if (shim::path_marks(path) & GM_GUARD) | (own & GM_ANCESTOR) != 0 {
                report(GuardReason::Mount, false);
            }
            0
        }
        _ => refuse(GuardReason::Mount),
    }
}

/// True when the current task's cgroup v2 id is in QUARANTINE.
pub fn quarantined() -> bool {
    let cg = unsafe { aya_ebpf::helpers::bpf_get_current_cgroup_id() };
    unsafe { crate::maps::QUARANTINE.get(&cg).is_some() }
}

/// True when `target` is quarantined and the current user is not root, so
/// may not signal it (code scanning alert #113): a fatal signal ends a frozen
/// process, and its user could time that to have a release move whoever gets
/// its pid next. Root, and Sentinel's own `cgroup.kill`, still end it; so do
/// signals the kernel raises itself (a hangup, a pid namespace's end), which
/// `release` checks each move for.
pub unsafe fn quarantined_from(target: *const c_void) -> bool {
    bpf_get_current_uid_gid() as u32 != 0 && in_quarantine(target)
}

/// True when what runs of `task`'s process is in a cgroup that is in
/// QUARANTINE, and when that cannot be told: only a process that ended its
/// main thread and keeps hundreds of others from being reaped is like that.
unsafe fn in_quarantine(task: *const c_void) -> bool {
    match crate::shim::live_cgroup_id(task) {
        Ok(Some(cg)) => crate::maps::QUARANTINE.get(&cg).is_some(),
        Ok(None) => false,
        Err(()) => true,
    }
}

/// Count the denial and emit a Connect event with kverdict=Denied (zeroed
/// destination). Always yields -EPERM; emission is best-effort.
pub unsafe fn deny_quarantined(hook: u32) -> i32 {
    crate::engine::count_lockdown(hook);
    if let Some(mut e) = emit::reserve() {
        let p = e.as_mut_ptr();
        if let Some(core) = facts_kern::fill_header(p, EventKind::Connect as u8) {
            facts_kern::set_uid_facts(p, core.uid);
            (*p).payload.net.family = 0;
            (*p).payload.net.proto = 0;
            (*p).payload.net.addr = [0; 16];
            (*p).payload.net.port = 0;
            (*p).payload.net._pad = 0;
            (*p).hdr.kverdict = sentinel_common::wire::KVerdict::Denied as u8;
            e.submit(crate::emit::WAKES);
        } else {
            e.discard(0);
        }
    }
    -1 // -EPERM
}

/// socket_sendmsg(sock, msg, size, ret@3): quarantined cgroups cannot send
/// (closes connectionless UDP during the SOCK_DESTROY race), and a send that
/// names its destination is judged as a connect to it (S5 §2 review, F1).
#[lsm(hook = "socket_sendmsg")]
pub fn sendmsg(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(3);
        if ret != 0 {
            return ret as i32;
        }
        if quarantined() {
            return deny_quarantined(2);
        }
        let msg: *const c_void = ctx.arg(1);
        crate::observe::judge_send(msg)
    }
}

// ---- the BPF self-guard ----

/// `enum bpf_cmd` values the self-guard reads.
pub const BPF_PROG_LOAD: u32 = 5;
pub const BPF_OBJ_GET: u32 = 7;
pub const BPF_PROG_GET_FD_BY_ID: u32 = 13;
pub const BPF_MAP_GET_FD_BY_ID: u32 = 14;
pub const BPF_LINK_GET_FD_BY_ID: u32 = 30;

/// Program types able to observe or blind the system: kprobe, tracepoint,
/// perf event, raw tracepoint (+writable), tracing (fentry/fexit/iter),
/// extension, LSM.
pub fn is_hostile_prog_type(t: u32) -> bool {
    matches!(t, 2 | 5 | 7 | 17 | 24 | 26 | 28 | 29)
}

/// Is this one of Sentinel's objects, or a mount its pins hang on (S5 §1.2)?
#[inline(always)]
pub fn bpf_guarded(kind: u32, id: u64) -> bool {
    unsafe { GUARDED_BPF.get(&bpf_guard_key(kind, id)).is_some() }
}

/// Whether the self-guard refuses this `bpf()` command, and why. `id` is the
/// object a `*_GET_FD_BY_ID` asks for, `None` when it could not be read:
/// then the command is refused (fail closed). `insn_cnt` is a
/// `BPF_PROG_LOAD`'s (`u32::MAX` when unreadable): a refused load that can
/// only be a feature probe is refused as `BpfProbe`, a low alert (S5 §4
/// gauntlet, P3). Decided before any event is built, so a full ring cannot
/// turn it into an allow.
pub fn bpf_refusal(cmd: u32, prog_type: u32, insn_cnt: u32, id: Option<u32>) -> Option<GuardReason> {
    if !selfguard_on() || exempt() {
        return None;
    }
    // PID 1 opens pins for BPFProgram= (S5 §1.2). It loads no program of a
    // hostile type once the guard is up: code run as PID 1 could kill the
    // daemon with bpf_send_signal. The per-unit programs systemd (262)
    // loads at runtime are cgroup ones -- cgroup_skb (IPAddress*=,
    // RestrictNetworkInterfaces=), cgroup_device (DeviceAllow=), cgroup_sock
    // and cgroup_sock_addr (SocketBind*=) -- none hostile; its LSM programs
    // load at boot, before the guard. RestrictFileSystemAccess= hands its
    // links across a re-exec. The accepted cost: after a manual
    // daemon-reexec, RestrictFileSystems='s LSM program cannot load again
    // (nor libbpf's tracepoint/kprobe feature probes, each a refusal).
    let pid1 = current_tgid() == 1;
    let by_id = |kind: u32| match id {
        Some(id) if !bpf_guarded(kind, id as u64) => None,
        _ => Some(GuardReason::BpfFd),
    };
    match cmd {
        // A bpf_loaders executable may load what it is listed for (S5
        // §1.3); guard_prog_load then checks what the program calls. It is
        // not the daemon, so every refusal below applies to it unchanged.
        BPF_PROG_LOAD
            if is_hostile_prog_type(prog_type)
                && !(current_is_loader() && loader_prog_type(prog_type)) =>
        {
            Some(if sentinel_common::wire::bpf_feature_probe(prog_type, insn_cnt) {
                GuardReason::BpfProbe
            } else {
                GuardReason::BpfLoad
            })
        }
        // Nothing but PID 1 and the daemon needs to open a pin, and a pinned
        // link reaches no LSM hook of its own: refuse every BPF_OBJ_GET.
        BPF_OBJ_GET if !pid1 => Some(GuardReason::BpfFd),
        BPF_MAP_GET_FD_BY_ID => by_id(BPF_KIND_MAP),
        BPF_PROG_GET_FD_BY_ID => by_id(BPF_KIND_PROG),
        BPF_LINK_GET_FD_BY_ID => by_id(BPF_KIND_LINK),
        _ => None,
    }
}

/// Refuse an fd to one of Sentinel's objects from a backstop hook, reported
/// as a Bpf event naming the object. The verdict is already made: a full
/// ring loses the report, never the refusal.
pub unsafe fn refuse_bpf(cmd: u32, id: u32) -> i32 {
    refuse_bpf_as(cmd, 0, id, GuardReason::BpfFd)
}

/// Refuse a `bpf()` operation for `reason`, reported as a Bpf event with
/// `cmd`, `prog_type` and `id`. Best-effort, as `refuse_bpf`.
unsafe fn refuse_bpf_as(cmd: u32, prog_type: u32, id: u32, reason: GuardReason) -> i32 {
    if let Some(mut e) = emit::reserve() {
        let p = e.as_mut_ptr();
        match facts_kern::fill_header(p, EventKind::Bpf as u8) {
            Some(core) => {
                facts_kern::set_uid_facts(p, core.uid);
                (*p).payload.bpf.cmd = cmd;
                (*p).payload.bpf.prog_type = prog_type;
                (*p).payload.bpf.id = id;
                (*p).payload.bpf._pad = 0;
                mark_refused(p, reason);
                e.submit(crate::emit::WAKES);
            }
            None => e.discard(0),
        }
    }
    -1 // -EPERM
}

/// The most instructions the walk over a program being loaded visits:
/// `bpf_loop`'s own limit (`BPF_MAX_LOOPS`), above the 1M instructions a
/// privileged load may have. A longer program is refused.
const MAX_INSN_WALK: u32 = 8 * 1024 * 1024;

/// What the walk's callback sees. Nothing in it changes while the walk
/// goes on clean -- no counter: the verifier checks a `bpf_loop` callback
/// until its entry state repeats, and `bpf_loop`'s return value counts
/// the instructions.
struct InsnWalkCtx {
    /// The `struct bpf_prog *` being loaded.
    prog: u64,
    /// 0 walking, 1 a refused instruction, 2 unreadable.
    verdict: u32,
    /// Nonzero: every kfunc call is refused, not only the deny set's.
    all_kfuncs: u32,
}

/// Is `id` the vmlinux BTF id of a kfunc in the deny set?
#[inline(always)]
fn kfunc_denied(id: u32) -> bool {
    unsafe { DENY_KFUNCS.get(&id) }.is_some()
}

/// `bpf_loop` callback: instruction `i` of the program being loaded.
unsafe extern "C" fn insn_one(i: u64, ctx: *mut c_void) -> i64 {
    let c = &mut *(ctx as *mut InsnWalkCtx);
    match shim::prog_insn(c.prog as *const c_void, i as u32) {
        Some(raw) if !prog_insn_refused(raw, c.all_kfuncs != 0, kfunc_denied) => 0,
        Some(_) => {
            c.verdict = 1;
            1
        }
        None => {
            c.verdict = 2;
            1
        }
    }
}

/// Does `prog` hold an instruction it may not (`prog_insn_refused`, with
/// every kfunc refused when `all_kfuncs`)? `Some(index)` of the first
/// instruction not found clean. Every instruction is read from the
/// kernel's copy; one that cannot be read, or a walk that does not reach
/// the last, refuses as well: fails closed.
unsafe fn prog_insns_refusal(prog: *const c_void, all_kfuncs: bool) -> Option<u32> {
    let Some(len) = shim::prog_len(prog) else {
        return Some(0);
    };
    if len > MAX_INSN_WALK {
        return Some(0);
    }
    let mut c = InsnWalkCtx {
        prog: prog as u64,
        verdict: 0,
        all_kfuncs: all_kfuncs as u32,
    };
    let n = aya_ebpf::helpers::bpf_loop(
        len,
        insn_one as *mut c_void,
        &mut c as *mut InsnWalkCtx as *mut c_void,
        0,
    );
    // bpf_loop returns how many times the callback ran -- the instruction
    // that stopped the walk was the last -- or a negative error.
    if c.verdict == 0 && n == len as i64 {
        None
    } else {
        Some(if n > 0 { (n - 1) as u32 } else { 0 })
    }
}

/// bpf_prog_load(prog, attr, token, kernel, ret@4): the program's
/// instructions are in the kernel's copy, and the verifier -- which
/// rewrites every call's immediate -- has not run (S5 §1.3, plan amendment
/// 15). Every load but the daemon's, of every type, is walked: no program
/// may call a helper that kills, fails or blinds the daemon past task_kill
/// (`bpf_send_signal`, `bpf_send_signal_thread`, `bpf_override_return`,
/// `bpf_probe_write_user`) or a kfunc of the deny set
/// (`bpf_send_signal_task` signals any task) -- a root SYSCALL program run
/// through BPF_PROG_TEST_RUN would otherwise kill the daemon. A loader
/// loading one of its own types may call no kfunc at all, and while the
/// deny set is not known no one but PID 1 may. No struct_ops program is
/// loaded for a sched_ext scheduler (amendment 15b: one starves the
/// daemon under the watchdog), and none at all while the deny set is not
/// known: no sched_ext scheduler runs while the guard is on, AIOS ships
/// none. A struct_ops map can register no BPF code but such programs'.
/// Decided before any event is built; fails closed.
#[lsm(hook = "bpf_prog_load")]
pub fn guard_prog_load(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(4);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() || exempt() {
            return 0;
        }
        // attr is the kernel's copy, the one the bpf hook read.
        let attr: *const c_void = ctx.arg(1);
        let Some(prog_type) = shim::bpf_prog_type(attr) else {
            return refuse_bpf_as(BPF_PROG_LOAD, 0, 0, GuardReason::BpfLoad);
        };
        let known = kfunc_denied(DENY_KFUNCS_RESOLVED);
        if prog_type == BPF_PROG_TYPE_STRUCT_OPS {
            // Reported as the load it is, naming the struct it attaches to.
            match shim::bpf_attach_btf_id(attr) {
                Some(id) if !struct_ops_refused(prog_type, id, known, kfunc_denied) => {}
                id => {
                    return refuse_bpf_as(
                        BPF_PROG_LOAD,
                        prog_type,
                        id.unwrap_or(0),
                        GuardReason::BpfLoad,
                    )
                }
            }
        }
        let all = all_kfuncs_refused(
            current_is_loader() && loader_prog_type(prog_type),
            known,
            current_tgid() == 1,
        );
        match prog_insns_refusal(ctx.arg(0), all) {
            Some(at) => refuse_bpf_as(BPF_CMD_PROG_LOAD_HOOK, prog_type, at, GuardReason::BpfLoad),
            None => 0,
        }
    }
}

/// bpf_map(map, fmode, ret@2): every new fd to a map passes here, whatever
/// made it -- a backstop behind security_bpf's refusals (S5 §1.2). A map
/// whose id cannot be read is refused.
#[lsm(hook = "bpf_map")]
pub fn guard_bpf_map(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(2);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() || exempt() {
            return 0;
        }
        match shim::bpf_map_id(ctx.arg(0)) {
            Some(id) if !bpf_guarded(BPF_KIND_MAP, id as u64) => 0,
            id => refuse_bpf(BPF_CMD_MAP_FD_HOOK, id.unwrap_or(0)),
        }
    }
}

/// bpf_prog(prog, ret@1): the same for every new fd to a program.
#[lsm(hook = "bpf_prog")]
pub fn guard_bpf_prog(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(1);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() || exempt() {
            return 0;
        }
        // Amendment 15b: the verifier has run, so a program that writes its
        // context (a uprobe zeroing pt_regs' ip) is known by now.
        let prog: *const c_void = ctx.arg(0);
        let loader = current_is_loader();
        if ctx_write_refused(shim::prog_writes_ctx(prog), loader) {
            let id = shim::bpf_prog_id(prog).unwrap_or(0);
            return refuse_bpf_as(BPF_CMD_PROG_FD_HOOK, 0, id, GuardReason::BpfLoad);
        }
        match shim::bpf_prog_id(prog) {
            Some(id) if !bpf_guarded(BPF_KIND_PROG, id as u64) => 0,
            id => refuse_bpf(BPF_CMD_PROG_FD_HOOK, id.unwrap_or(0)),
        }
    }
}

/// How many mounts a subtree walk examines before it gives up (and the
/// guard refuses).
const MAX_MOUNT_WALK: u32 = 512;

struct MountWalkCtx {
    w: shim::MountWalk,
    /// 0 walking, 1 done and clear, 2 a mount on a guarded mountpoint under
    /// a shared parent, 3 unreadable.
    verdict: u32,
}

/// `bpf_loop` callback: one mount of the subtree.
unsafe extern "C" fn mount_walk_one(_i: u64, ctx: *mut c_void) -> i64 {
    let c = &mut *(ctx as *mut MountWalkCtx);
    if !shim::mount_walk_step(&mut c.w) {
        c.verdict = 3;
        return 1;
    }
    if c.w.parent_shared != 0 && GUARDED_MNTPTS.get(&c.w.mp).is_some() {
        c.verdict = 2;
        return 1;
    }
    if c.w.cur == 0 {
        c.verdict = 1;
        return 1;
    }
    0
}

/// Would taking the mount behind `vfsmnt` away -- unmounting or moving it --
/// take the bpffs holding Sentinel's pins with it (S5 §1.2)? True for the
/// bpffs mount and every mount it hangs under in the daemon's namespace (by
/// unique id), and for any mount whose subtree holds a mount sitting on one
/// of their mountpoints (`GUARDED_MNTPTS`) under a shared parent: that is a
/// peer's copy -- in another namespace, or one a bind made -- and unmounting
/// it propagates through the parent's peer group to the daemon's. Decided
/// by the pinned programs alone, so it holds while no daemon runs. `None`
/// when a mount cannot be read or the subtree is larger than the walk.
unsafe fn holds_pins(vfsmnt: *const c_void) -> Option<bool> {
    if bpf_guarded(BPF_KIND_MOUNT, shim::mount_unique_id(vfsmnt)?) {
        return Some(true);
    }
    let mut c = MountWalkCtx {
        w: shim::mount_walk_start(vfsmnt),
        verdict: 0,
    };
    aya_ebpf::helpers::bpf_loop(
        MAX_MOUNT_WALK,
        mount_walk_one as *mut c_void,
        &mut c as *mut MountWalkCtx as *mut c_void,
        0,
    );
    match c.verdict {
        1 => Some(false),
        2 => Some(true),
        _ => None,
    }
}

/// sb_pivotroot(old_path, new_path, ret@2) (S5 §1.2). pivot_root(2)
/// re-roots every task whose root is the old `/` -- PID 1 and the daemon
/// among them -- onto a tree its caller built: another `/etc/ld.so.preload`,
/// `lib64` or `nextroot`, whatever the guards on the real ones. Refused in
/// PID 1's mount namespace for all but the daemon and PID 1 as
/// systemd-shutdown (its final pivot to `/run/initramfs`); a pivot in any
/// other mount namespace (a container, `unshare -m`) re-roots only that
/// namespace's tasks. Fails closed when the namespace cannot be read.
#[lsm(hook = "sb_pivotroot")]
pub fn guard_pivotroot(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(2);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() || shutdown_exempt() {
            return 0;
        }
        let pid1_ns = CONFIG.get(0).map(|c| c.mnt_ns_inum).unwrap_or(0);
        match shim::current_mnt_ns_inum() {
            Some(ns) if pid1_ns != 0 && ns != pid1_ns => 0,
            _ => refuse(GuardReason::PivotRoot),
        }
    }
}

/// sb_umount(mnt, flags, ret@2): the pins' bpffs stays mounted for everyone
/// but systemd-shutdown -- PID 1 running it, or a fork it made, as its
/// `(sd-umount)` (`shutdown_code`). Unmounting it drops every pin, and with
/// them every link the daemon does not hold; a lazy unmount of `/sys`
/// detaches it without this hook ever seeing the bpffs; and an unmount
/// propagates from a peer's copy -- in a namespace `unshare -m
/// --propagation unchanged` made, or under a mount a recursive bind made --
/// to the daemon's. A copy under a parent that propagates nowhere stays its
/// owner's: systemd's PrivateNetwork= unmounts /sys and all under it in
/// every such service's own (slave) namespace. Fails closed.
#[lsm(hook = "sb_umount")]
pub fn guard_umount(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(2);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() || shutdown_code() {
            return 0;
        }
        match holds_pins(ctx.arg(0)) {
            Some(false) => 0,
            _ => refuse(GuardReason::Umount),
        }
    }
}

/// move_mount(from_path, to_path, ret@2): `move_mount(2)` -- the new mount
/// API (util-linux 2.39 and later places every mount with it), `mount
/// --move`, and `MOVE_MOUNT_SET_GROUP`. Moving a mount that holds the pins
/// out from under its guarded parents lets an unmount of the new parent take
/// them; making a guarded mount a peer of another (set-group), or mounting
/// over one -- hiding the pins -- is refused as well. A mount placed on a
/// directory inside a guarded mount is not, unless the file guard's mount
/// rule (`mount_guard`) refuses or reports it. PID 1 and the daemon (which
/// mounts a fresh bpffs to pin again) are exempt. Fails closed.
#[lsm(hook = "move_mount")]
pub fn guard_move_mount(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(2);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() || shutdown_exempt() {
            return 0;
        }
        if mount_over_loader(ctx.arg(1)) != Some(false) {
            return refuse(GuardReason::Loader);
        }
        let from = match shim::path_mount_root(ctx.arg(0)) {
            Some((mnt, _)) => holds_pins(mnt),
            None => None,
        };
        let to = match shim::path_mount_root(ctx.arg(1)) {
            Some((mnt, true)) => holds_pins(mnt),
            Some((_, false)) => Some(false),
            None => None,
        };
        match (from, to) {
            // The file guard's mount rule (S5 §1.4).
            (Some(false), Some(false)) => mount_guard(ctx.arg(1)),
            _ => refuse(GuardReason::Umount),
        }
    }
}

/// `mount(2)` flags the bpffs guard reads.
const MS_REMOUNT: u64 = 1 << 5;
const MS_MOVE: u64 = 1 << 13;
const MS_PROPAGATION: u64 = (1 << 17) | (1 << 18) | (1 << 19) | (1 << 20);

/// Is `path` the root of one of the daemon's guarded mounts -- the mount
/// itself, as a propagation change names it? `None` when unreadable.
unsafe fn names_guarded_mount(path: *const c_void) -> Option<bool> {
    match shim::path_mount_root(path)? {
        (mnt, true) => Some(bpf_guarded(BPF_KIND_MOUNT, shim::mount_unique_id(mnt)?)),
        (_, false) => Some(false),
    }
}

/// Is `path` the root of a mount that holds the pins (`holds_pins`) -- the
/// target of a mount or bind over it? `None` when unreadable.
unsafe fn over_pins(path: *const c_void) -> Option<bool> {
    match shim::path_mount_root(path)? {
        (mnt, true) => holds_pins(mnt),
        (_, false) => Some(false),
    }
}

/// sb_mount(dev_name, path, type, flags, data, ret@5): `mount(2)`.
/// `MS_MOVE` reaches no move_mount hook and names its source only as a
/// string this hook cannot resolve: in the daemon's mount namespace (PID
/// 1's) it is refused. A propagation change (shared, slave, private,
/// unbindable) of one of the daemon's guarded mounts is refused -- it would
/// let a peer elsewhere, or none, decide what unmounts it -- and so is a new
/// mount or a bind over one, which would hide the pins. A remount is not.
/// The file guard's mount rule (`mount_guard`) follows every refusal.
/// PID 1 and the daemon are exempt. Fails closed. (`mount_setattr(2)`
/// reaches no LSM hook on 7.3: the daemon's mount watch answers that one.)
#[lsm(hook = "sb_mount")]
pub fn guard_sb_mount(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(5);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() || shutdown_exempt() {
            return 0;
        }
        let flags: u64 = ctx.arg(3);
        if flags & MS_MOVE != 0 {
            // 0: no daemon namespace recorded (the loadtest stand-in).
            let want = CONFIG.get(0).map(|c| c.mnt_ns_inum).unwrap_or(0);
            let elsewhere = want == 0
                || matches!(shim::current_mnt_ns_inum(), Some(n) if n != want);
            if !elsewhere {
                return refuse(GuardReason::Umount);
            }
        }
        // A propagation change of one of the daemon's guarded mounts (by
        // id only: systemd makes / a slave in every new service namespace,
        // whose copies of the guarded mounts are no business of this).
        if flags & MS_PROPAGATION != 0 && names_guarded_mount(ctx.arg(1)) != Some(false) {
            return refuse(GuardReason::Umount);
        }
        // A new mount or a bind -- not a remount or a move -- over a mount
        // that holds the pins: in a peer namespace it propagates over the
        // daemon's.
        if flags & (MS_PROPAGATION | MS_REMOUNT | MS_MOVE) == 0
            && over_pins(ctx.arg(1)) != Some(false)
        {
            return refuse(GuardReason::Umount);
        }
        // A new mount or a bind (or a move) over /etc or a loader file of
        // PID 1, where it would reach PID 1.
        if flags & (MS_PROPAGATION | MS_REMOUNT) == 0 && mount_over_loader(ctx.arg(1)) != Some(false) {
            return refuse(GuardReason::Loader);
        }
        // A new mount or a bind on Sentinel's files (refused) or over an
        // ancestor of them (reported) (S5 §1.4). A move in the daemon's
        // namespace was refused above; one elsewhere lands there only
        // through a shared parent, which `mount_guard` reads.
        if flags & (MS_PROPAGATION | MS_REMOUNT) == 0 {
            return mount_guard(ctx.arg(1));
        }
        0
    }
}
