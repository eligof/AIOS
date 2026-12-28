//! Mounts and mount namespaces (S5 §1.2): which mounts keep Sentinel's pins
//! attached, by the 64-bit unique ids the kernel never reuses, and whether
//! this process sees the system's mount table at all.

use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

use crate::fileid::{cpath, statx_at, FileId};

/// `statx` mask bit for `stx_mnt_id` as the unique, never reused mount id
/// (kernel 6.8; not in libc 0.2.191).
const STATX_MNT_ID_UNIQUE: u32 = 0x4000;
/// `statmount(2)` (kernel 6.8; not in libc 0.2.191 for x86_64): the generic
/// syscall number, the same on every architecture.
const SYS_STATMOUNT: libc::c_long = 457;
const STATMOUNT_SB_BASIC: u64 = 0x1;
const STATMOUNT_MNT_BASIC: u64 = 0x2;
/// `MNT_ID_REQ_SIZE_VER0`.
const MNT_ID_REQ_SIZE: u32 = 24;

/// The init namespaces' fixed nsfs inode numbers (`include/linux/proc_ns.h`).
pub const PROC_PID_INIT_INO: u64 = 0xEFFF_FFFC;
/// `PIDFD_GET_MNT_NAMESPACE` / `PIDFD_GET_PID_NAMESPACE`: `_IO(0xFF, 3)` and
/// `_IO(0xFF, 5)` (kernel 6.11).
const PIDFD_GET_MNT_NAMESPACE: libc::c_ulong = 0xFF03;
const PIDFD_GET_PID_NAMESPACE: libc::c_ulong = 0xFF05;

/// The unique id of the mount `path` (followed) resolves on: the one on
/// top, when several are stacked on one mount point. What the kernel
/// programs read as `mount.mnt_id_unique`.
pub fn mount_id_of(path: &Path) -> io::Result<u64> {
    let c = cpath(path)?;
    let sx = statx_at(libc::AT_FDCWD, &c, 0, STATX_MNT_ID_UNIQUE)?;
    if sx.stx_mask & STATX_MNT_ID_UNIQUE == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "statx {}: no unique mount id (kernel older than 6.8?)",
                path.display()
            ),
        ));
    }
    Ok(sx.stx_mnt_id)
}

/// The unique id of the mount `pid`'s root directory is, when that directory
/// is the mount's root: what a process that sees the same file tree as `pid`
/// has for its root (code scanning alert #99). `Ok(None)` when the root is a
/// directory below a mount's root (a chroot).
pub fn root_mount_id(pid: u32) -> io::Result<Option<u64>> {
    let path = format!("/proc/{pid}/root");
    let c = cpath(Path::new(&path))?;
    let sx = statx_at(libc::AT_FDCWD, &c, 0, STATX_MNT_ID_UNIQUE)?;
    if sx.stx_mask & STATX_MNT_ID_UNIQUE == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("statx {path}: no unique mount id (kernel older than 6.8?)"),
        ));
    }
    let attr = libc::STATX_ATTR_MOUNT_ROOT as u64;
    let is_root = sx.stx_attributes_mask & attr != 0 && sx.stx_attributes & attr != 0;
    Ok(is_root.then_some(sx.stx_mnt_id))
}

#[repr(C)]
struct MntIdReq {
    size: u32,
    spare: u32,
    mnt_id: u64,
    param: u64,
}

/// The head of `struct statmount` this module reads (UAPI layout).
#[repr(C)]
#[derive(Clone, Copy)]
struct StatmountHead {
    size: u32,
    mnt_opts: u32,
    mask: u64,
    sb_dev_major: u32,
    sb_dev_minor: u32,
    sb_magic: u64,
    sb_flags: u32,
    fs_type: u32,
    mnt_id: u64,
    mnt_parent_id: u64,
    mnt_id_old: u32,
    mnt_parent_id_old: u32,
    mnt_attr: u64,
    mnt_propagation: u64,
    mnt_peer_group: u64,
    mnt_master: u64,
}

/// What the umount guard needs to know of one mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountFacts {
    /// Unique id (`mount.mnt_id_unique`).
    pub id: u64,
    /// Unique id of the mount it hangs on; its own id at a namespace root.
    pub parent: u64,
    /// Shared peer group (`mount.mnt_group_id`); 0 when not shared.
    pub peer_group: u64,
    /// Superblock device in the kernel encoding (`MKDEV(major, minor)`).
    pub dev: u32,
    /// `super_block.s_magic`.
    pub fs_magic: u64,
    /// The reused id `/proc/self/mountinfo` lists it by.
    pub old_id: u32,
}

/// `statmount(2)` of the mount with unique id `id` in this process's mount
/// namespace (`ENOENT` for one outside it).
pub fn statmount(id: u64) -> io::Result<MountFacts> {
    let req = MntIdReq {
        size: MNT_ID_REQ_SIZE,
        spare: 0,
        mnt_id: id,
        param: STATMOUNT_SB_BASIC | STATMOUNT_MNT_BASIC,
    };
    // 8-aligned room for the struct and the (unrequested) strings.
    let mut buf = vec![0u64; 512];
    let bytes = buf.len() * 8;
    // SAFETY: statmount reads `req` and writes at most `bytes` into `buf`.
    let rc = unsafe {
        libc::syscall(
            SYS_STATMOUNT,
            &req as *const MntIdReq,
            buf.as_mut_ptr(),
            bytes,
            0u32,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the buffer is 8-aligned, larger than the head, and the kernel
    // wrote the head (every field is plain data).
    let h: StatmountHead = unsafe { std::ptr::read(buf.as_ptr() as *const StatmountHead) };
    let want = STATMOUNT_SB_BASIC | STATMOUNT_MNT_BASIC;
    if h.mask & want != want {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("statmount {id}: mask {:#x} lacks the basic fields", h.mask),
        ));
    }
    Ok(MountFacts {
        id: h.mnt_id,
        parent: h.mnt_parent_id,
        peer_group: h.mnt_peer_group,
        dev: sentinel_common::wire::FileId::kernel_dev(h.sb_dev_major, h.sb_dev_minor) as u32,
        fs_magic: h.sb_magic,
        old_id: h.mnt_id_old,
    })
}

/// The mount with unique id `id` and every mount above it, up to the root
/// of this process's mount namespace -- or to the last one it may see (the
/// mount `/` hangs on is above an unprivileged process's root).
pub fn chain(id: u64) -> io::Result<Vec<MountFacts>> {
    let mut out = vec![statmount(id)?];
    while out.len() < 64 {
        let last = out[out.len() - 1];
        if last.parent == last.id || out.iter().any(|o| o.id == last.parent) {
            break;
        }
        match statmount(last.parent) {
            Ok(m) => out.push(m),
            Err(e) if matches!(e.raw_os_error(), Some(libc::EPERM | libc::ENOENT)) => break,
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

/// `open_tree(2)` (kernel 5.2; not in libc 0.2.191 for x86_64).
const SYS_OPEN_TREE: libc::c_long = 428;
const OPEN_TREE_CLONE: libc::c_uint = 1;

/// The `FileId` of the inode a mount is mounted on: `rel` (relative) below
/// the root of its parent, the mount with unique id `parent` that
/// `parent_point` names. That inode is hidden under the mount, so it is
/// looked up in a detached, non-recursive clone of the parent, which has no
/// mounts on it; the clone goes away with its fd.
pub fn mountpoint_id(parent_point: &Path, parent: u64, rel: &Path) -> io::Result<FileId> {
    crate::fileid::of_fd(mountpoint_fd(parent_point, parent, rel)?.as_fd())
}

/// An fd (O_PATH) to that inode, which no path leads to while something is
/// mounted on it.
pub fn mountpoint_fd(parent_point: &Path, parent: u64, rel: &Path) -> io::Result<OwnedFd> {
    if mount_id_of(parent_point)? != parent {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{} is not mount {parent}", parent_point.display()),
        ));
    }
    let c = cpath(parent_point)?;
    // SAFETY: open_tree reads a NUL-terminated path and returns a new fd or -1.
    let fd = unsafe {
        libc::syscall(
            SYS_OPEN_TREE,
            libc::AT_FDCWD,
            c.as_ptr(),
            OPEN_TREE_CLONE | libc::O_CLOEXEC as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel just returned this fd; nothing else owns it.
    let clone = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    if rel.as_os_str().is_empty() {
        return Ok(clone);
    }
    let r = cpath(rel)?;
    // SAFETY: openat reads a NUL-terminated relative path under a live fd.
    let at = unsafe {
        libc::openat(
            clone.as_raw_fd(),
            r.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if at < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: as above.
    Ok(unsafe { OwnedFd::from_raw_fd(at) })
}

fn ns_ino(pidfd: &OwnedFd, req: libc::c_ulong) -> io::Result<u64> {
    // SAFETY: the pidfd namespace ioctls take no argument and return a new
    // nsfs fd or -1.
    let fd = unsafe { libc::ioctl(pidfd.as_raw_fd(), req as _, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel just returned this fd; nothing else owns it.
    let ns = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: fstat writes only into `st`, a zeroed plain C struct.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `ns` is a live fd and `st` a valid out-pointer.
    if unsafe { libc::fstat(ns.as_fd().as_raw_fd(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st.st_ino)
}

/// This process's mount namespace inode, when it is PID 1's (S5 §1.2): the
/// daemon guards the mounts its pins hang on in the system's mount table,
/// and a private one would guard a copy -- or a fresh bpffs that holds no
/// pins. Asked of pidfds, not of /proc paths a private mount namespace can
/// cover: this process's pid namespace must be the initial one (its PID 1
/// is the system's), and PID 1's mount namespace this one.
pub fn system_mount_ns() -> io::Result<u32> {
    let me = crate::bpfsys::pidfd_open(std::process::id())?;
    let pid_ns = ns_ino(&me, PIDFD_GET_PID_NAMESPACE)?;
    if pid_ns != PROC_PID_INIT_INO {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("runs in pid namespace {pid_ns}, not the initial one"),
        ));
    }
    let mine = ns_ino(&me, PIDFD_GET_MNT_NAMESPACE)?;
    let init = ns_ino(&crate::bpfsys::pidfd_open(1)?, PIDFD_GET_MNT_NAMESPACE)?;
    if mine != init {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("runs in mount namespace {mine}, not PID 1's ({init})"),
        ));
    }
    u32::try_from(mine).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("mount namespace inode {mine} is wider than 32 bits"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mount_of_a_path_is_its_own_statmount() {
        let id = mount_id_of(Path::new("/proc")).unwrap();
        let m = statmount(id).unwrap();
        assert_eq!(m.id, id);
        assert_eq!(m.fs_magic, 0x9fa0, "PROC_SUPER_MAGIC");
        assert_ne!(id, mount_id_of(Path::new("/")).unwrap());
        assert!(mount_id_of(Path::new("/nonexistent/sentinel-mounts")).is_err());
    }

    #[test]
    fn a_chain_climbs_to_the_namespace_root() {
        let c = chain(mount_id_of(Path::new("/proc")).unwrap()).unwrap();
        assert!(c.len() >= 2, "/proc hangs on another mount");
        let root = mount_id_of(Path::new("/")).unwrap();
        assert!(c.iter().any(|m| m.id == root), "the chain reaches /");
        for w in c.windows(2) {
            assert_eq!(w[0].parent, w[1].id);
        }
    }

    #[test]
    fn a_mountpoint_is_the_inode_under_the_mount() {
        // /proc hangs on /, on the root filesystem's /proc directory.
        let proc = statmount(mount_id_of(Path::new("/proc")).unwrap()).unwrap();
        let root = statmount(proc.parent).unwrap();
        match mountpoint_id(Path::new("/"), root.id, Path::new("proc")) {
            Ok(id) => {
                let over = crate::fileid::of_path(Path::new("/proc")).unwrap();
                assert_ne!(id, over, "the procfs root is not its mountpoint");
                assert_ne!(id.dev, over.dev);
            }
            // open_tree(OPEN_TREE_CLONE) wants CAP_SYS_ADMIN.
            Err(e) => assert_eq!(e.raw_os_error(), Some(libc::EPERM), "{e}"),
        }
        assert!(mountpoint_id(Path::new("/"), proc.id, Path::new("proc")).is_err());
    }

    #[test]
    fn an_unknown_mount_id_is_an_error() {
        assert!(statmount(u64::MAX).is_err());
    }
}
