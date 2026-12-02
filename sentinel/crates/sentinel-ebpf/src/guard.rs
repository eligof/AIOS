//! The self-guard (spec §8.2, S5 §1): who is exempt, the refusal path every
//! guard shares, the trust-mark programs, and the hooks that keep other
//! processes off Sentinel's files.
//!
//! Trust is a mark in task storage (`TRUST`), set at exec commit when the new
//! image is the recorded `SENTINEL_EXE` and copied to every child (S5 §1.1).
//! A tgid is never trusted: it outlives the process that owned it.

use crate::maps::{CONFIG, SENTINEL_EXE, TRUST};
use crate::{emit, facts_kern, shim};
use aya_ebpf::bindings::task_struct;
use aya_ebpf::helpers::bpf_get_current_pid_tgid;
use aya_ebpf::helpers::generated::bpf_get_current_task_btf;
use aya_ebpf::{macros::lsm, programs::LsmContext};
use core::ffi::c_void;
use sentinel_common::event::EventKind;
use sentinel_common::wire::{
    FileId, GuardKey, GuardReason, KVerdict, RawEvent, CFG_SELFGUARD, MARK_DAEMON,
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

/// PID 1 and the daemon may do what the self-guard refuses everyone else.
#[inline(always)]
pub fn exempt() -> bool {
    current_tgid() == 1 || current_is_daemon()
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
    if refused {
        mark_refused(p, reason);
    } else {
        (*p).hdr.guard = reason as u8;
    }
    e.submit(0);
}

/// Refuse with -EPERM, and report it.
pub unsafe fn refuse(reason: GuardReason) -> i32 {
    report(reason, true);
    -1 // -EPERM
}

/// The TRUST marks an executable earns (S5 §1.1; Task 8 adds `MARK_LOADER`).
fn marks_for(id: &FileId) -> u32 {
    let mut m = 0;
    if let Some(exe) = SENTINEL_EXE.get(0) {
        if exe.is_set() && exe == id {
            m |= MARK_DAEMON;
        }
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
            match shim::exec_file_id(bprm) {
                Some(id) => marks_for(&id),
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
/// its creator's marks, so every thread the daemon spawns is the daemon. A
/// marked task whose child cannot carry the mark does not get the child
/// (-ENOMEM): an unmarked daemon thread would be refused its own files.
#[lsm(hook = "task_alloc")]
pub fn task_alloc(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(2);
        if ret != 0 {
            return ret as i32;
        }
        let marks = current_marks();
        if marks == 0 {
            return 0;
        }
        let child: *mut task_struct = ctx.arg(0);
        let mut init = marks;
        let p = TRUST.get_or_insert(child, &mut init);
        if p.is_null() {
            return -12; // -ENOMEM
        }
        *p = marks;
        0
    }
}

/// file_send_sigiotask(tsk, fown, sig, ret@3): `F_SETOWN`/`F_SETSIG` let
/// anyone who can make an fd readable send any signal, `SIGKILL` included,
/// to the task that owns it — without passing task_kill. The daemon never
/// asks for SIGIO or SIGURG, so none reaches it. This can run in interrupt
/// context, where the current task is whoever happened to be running: the
/// target alone decides.
#[lsm(hook = "file_send_sigiotask")]
pub fn guard_sigio(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(3);
        if ret != 0 {
            return ret as i32;
        }
        let tsk: *mut task_struct = ctx.arg(0);
        if selfguard_on() && is_daemon(tsk) {
            return refuse(GuardReason::Signal);
        }
        0
    }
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

/// How many directory levels above a target are checked. Bounded for the
/// verifier; nothing is nested deeper than this under a guarded directory.
const MAX_WALK: usize = 8;

/// True when `dentry` itself, or one of its ancestors on the same mount (up to
/// `MAX_WALK` levels), is a guarded directory. `mnt` is the `vfsmount*` the
/// dentry was reached through. The identity is `(mount id, inode number)`:
/// an inode number alone also names files on every other filesystem and every
/// other btrfs subvolume.
unsafe fn under_guard(mnt: *const c_void, dentry: *const c_void) -> bool {
    let Some(mnt_id) = shim::mount_id(mnt) else {
        return false;
    };
    let mut d = dentry;
    for _ in 0..MAX_WALK {
        if d.is_null() {
            return false;
        }
        let Some((ino, parent)) = shim::dentry_step(d) else {
            return false;
        };
        let key = GuardKey::new(mnt_id, ino);
        if crate::maps::GUARDED_DIRS.get(&key).is_some() {
            return true;
        }
        d = parent;
    }
    false
}

/// True when `dentry` (reached through `mnt`) is itself a guarded directory.
unsafe fn is_guarded_dir(mnt: *const c_void, dentry: *const c_void) -> bool {
    let (Some(mnt_id), Some((ino, _))) = (shim::mount_id(mnt), shim::dentry_step(dentry)) else {
        return false;
    };
    crate::maps::GUARDED_DIRS
        .get(&GuardKey::new(mnt_id, ino))
        .is_some()
}

/// True when `dentry`'s parent directory is, or is under, a guarded directory:
/// i.e. `dentry` is something "under" the guarded tree.
pub unsafe fn parent_under_guard(mnt: *const c_void, dentry: *const c_void) -> bool {
    match shim::dentry_step(dentry) {
        Some((_, parent)) => under_guard(mnt, parent),
        None => false,
    }
}

/// `struct path *` whose directory (or one of its ancestors) is guarded.
unsafe fn path_in_guard(path: *const c_void) -> bool {
    match shim::path_parts(path) {
        Some((mnt, dentry)) => under_guard(mnt, dentry),
        None => false,
    }
}

unsafe fn finish(hit: bool) -> i32 {
    if hit && !exempt() {
        refuse(GuardReason::File)
    } else {
        0
    }
}

/// path_unlink(const struct path *dir, struct dentry *dentry, ret@2).
#[lsm(hook = "path_unlink")]
pub fn guard_unlink(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(2);
        if ret != 0 {
            return ret as i32;
        }
        finish(selfguard_on() && path_in_guard(ctx.arg::<*const c_void>(0)))
    }
}

/// path_rmdir(dir, dentry, ret@2): also refuses removing a guarded directory.
#[lsm(hook = "path_rmdir")]
pub fn guard_rmdir(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(2);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() {
            return 0;
        }
        let dir: *const c_void = ctx.arg(0);
        let hit = match shim::path_parts(dir) {
            Some((mnt, d)) => {
                under_guard(mnt, d) || is_guarded_dir(mnt, ctx.arg::<*const c_void>(1))
            }
            None => false,
        };
        finish(hit)
    }
}

/// path_rename(old_dir, old_dentry, new_dir, new_dentry, flags, ret@5): either
/// side under guard, or a guarded directory itself being moved or replaced.
#[lsm(hook = "path_rename")]
pub fn guard_rename(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(5);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() {
            return 0;
        }
        let mut hit = false;
        if let Some((mnt, d)) = shim::path_parts(ctx.arg::<*const c_void>(0)) {
            hit = under_guard(mnt, d) || is_guarded_dir(mnt, ctx.arg::<*const c_void>(1));
        }
        if !hit {
            if let Some((mnt, d)) = shim::path_parts(ctx.arg::<*const c_void>(2)) {
                hit = under_guard(mnt, d) || is_guarded_dir(mnt, ctx.arg::<*const c_void>(3));
            }
        }
        finish(hit)
    }
}

/// path_truncate(const struct path *path, ret@1): the file lives under guard.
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
        let hit = match shim::path_parts(ctx.arg::<*const c_void>(0)) {
            Some((mnt, d)) => parent_under_guard(mnt, d),
            None => false,
        };
        finish(hit)
    }
}

/// path_link(old_dentry, const struct path *new_dir, new_dentry, ret@3):
/// no new name may appear in a guarded directory.
#[lsm(hook = "path_link")]
pub fn guard_link(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(3);
        if ret != 0 {
            return ret as i32;
        }
        finish(selfguard_on() && path_in_guard(ctx.arg::<*const c_void>(1)))
    }
}

/// path_mkdir(dir, dentry, mode, ret@3).
#[lsm(hook = "path_mkdir")]
pub fn guard_mkdir(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(3);
        if ret != 0 {
            return ret as i32;
        }
        finish(selfguard_on() && path_in_guard(ctx.arg::<*const c_void>(0)))
    }
}

/// path_mknod(dir, dentry, mode, dev, ret@4): also what `open(O_CREAT)` hits.
#[lsm(hook = "path_mknod")]
pub fn guard_mknod(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(4);
        if ret != 0 {
            return ret as i32;
        }
        finish(selfguard_on() && path_in_guard(ctx.arg::<*const c_void>(0)))
    }
}

/// path_symlink(dir, dentry, old_name, ret@3).
#[lsm(hook = "path_symlink")]
pub fn guard_symlink(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(3);
        if ret != 0 {
            return ret as i32;
        }
        finish(selfguard_on() && path_in_guard(ctx.arg::<*const c_void>(0)))
    }
}

/// True when the current task's cgroup v2 id is in QUARANTINE.
pub fn quarantined() -> bool {
    let cg = unsafe { aya_ebpf::helpers::bpf_get_current_cgroup_id() };
    unsafe { crate::maps::QUARANTINE.get(&cg).is_some() }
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
            e.submit(0);
        } else {
            e.discard(0);
        }
    }
    -1 // -EPERM
}

/// socket_sendmsg(sock, msg, size, ret@3): quarantined cgroups cannot send
/// (closes connectionless UDP during the SOCK_DESTROY race).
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
        0
    }
}

// ---- the BPF self-guard ----

/// `enum bpf_cmd`: BPF_PROG_LOAD.
pub const BPF_PROG_LOAD: u32 = 5;

/// Program types able to observe or blind the system: kprobe, tracepoint,
/// perf event, raw tracepoint (+writable), tracing (fentry/fexit/iter),
/// extension, LSM.
pub fn is_hostile_prog_type(t: u32) -> bool {
    matches!(t, 2 | 5 | 7 | 17 | 24 | 26 | 28 | 29)
}

/// Whether the self-guard refuses this `bpf()` command, and why. Decided
/// before any event is built, so a full ring cannot turn it into an allow.
pub fn bpf_refusal(cmd: u32, prog_type: u32) -> Option<GuardReason> {
    if !selfguard_on() || exempt() {
        return None;
    }
    if cmd == BPF_PROG_LOAD && is_hostile_prog_type(prog_type) {
        return Some(GuardReason::BpfLoad);
    }
    None
}
