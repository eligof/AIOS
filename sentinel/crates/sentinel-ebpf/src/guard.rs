use crate::maps::CONFIG;
use sentinel_common::wire::CFG_SELFGUARD;

pub fn selfguard_on() -> bool {
    CONFIG
        .get(0)
        .map(|c| c.flags & CFG_SELFGUARD != 0)
        .unwrap_or(false)
}

pub fn daemon_tgid() -> u32 {
    CONFIG.get(0).map(|c| c.sentineld_tgid).unwrap_or(0)
}

use crate::{emit, facts_kern, shim};
use aya_ebpf::{macros::lsm, programs::LsmContext};
use core::ffi::c_void;
use sentinel_common::event::EventKind;
use sentinel_common::wire::GuardKey;

/// Emit an Open event with kverdict=Denied and return `Some(-EPERM)` unless the
/// caller is the daemon (or PID 1). Used by every guarded-file hook.
pub unsafe fn deny_guarded() -> Option<i32> {
    let mut e = emit::reserve()?;
    let p = e.as_mut_ptr();
    let Some(core) = facts_kern::fill_header(p, EventKind::Open as u8) else {
        e.discard(0);
        return None;
    };
    let d = daemon_tgid();
    if core.pid == d || core.pid == 1 {
        e.discard(0);
        return None;
    }
    facts_kern::set_uid_facts(p, core.uid);
    (*p).payload.open.dev_class = 0;
    (*p).payload.open._pad = 0;
    (*p).payload.open.mode = 0;
    (*p).payload.open.path_len = 0;
    (*p).hdr.kverdict = sentinel_common::wire::KVerdict::Denied as u8;
    e.submit(0);
    Some(-1) // -EPERM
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

unsafe fn finish(deny: bool) -> i32 {
    if deny {
        deny_guarded().unwrap_or(0)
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
