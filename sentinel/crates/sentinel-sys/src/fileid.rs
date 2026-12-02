//! The user-space half of `FileId` (S5 §1.1).

use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub use sentinel_common::wire::FileId;

const _: () = {
    assert!(sentinel_common::wire::STATX_INO == libc::STATX_INO);
    assert!(sentinel_common::wire::STATX_SUBVOL == libc::STATX_SUBVOL);
    assert!(sentinel_common::wire::BTRFS_SUPER_MAGIC == libc::BTRFS_SUPER_MAGIC as u64);
};

pub(crate) fn cpath(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{}: path contains NUL", p.display()),
        )
    })
}

pub(crate) fn statx_at(
    dirfd: libc::c_int,
    path: &CStr,
    flags: libc::c_int,
    mask: libc::c_uint,
) -> io::Result<libc::statx> {
    // SAFETY: statx writes only into `sx`, a zeroed plain C struct.
    let mut sx: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is NUL-terminated and outlives the call; `sx` is a valid out-pointer.
    let rc = unsafe { libc::statx(dirfd, path.as_ptr(), flags, mask, &mut sx) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sx)
}

fn fs_magic(fd: BorrowedFd<'_>) -> io::Result<u64> {
    // SAFETY: fstatfs writes only into `sf`, a zeroed plain C struct.
    let mut sf: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is a live fd and `sf` a valid out-pointer.
    if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut sf) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sf.f_type as u64 & 0xffff_ffff)
}

/// An `O_PATH` fd to `path`, following symlinks: enough for `fstatfs`,
/// `statx` and fd-keyed map updates, with no side effect on what it names.
pub fn open_path(path: &Path) -> io::Result<OwnedFd> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
        .open(path)?;
    Ok(f.into())
}

/// The `FileId` of what `fd` refers to: what the kernel's `shim_file_id`
/// computes from the same inode.
///
/// Caveat: on overlayfs regular files the user-space `FileId` does NOT match
/// the kernel's (S5 §1 spike row f), so identities of files that must match
/// the kernel's must live on btrfs, tmpfs or another non-overlay fs.
pub fn of_fd(fd: BorrowedFd<'_>) -> io::Result<FileId> {
    let magic = fs_magic(fd)?;
    let sx = statx_at(
        fd.as_raw_fd(),
        c"",
        libc::AT_EMPTY_PATH,
        libc::STATX_INO | libc::STATX_SUBVOL,
    )?;
    FileId::from_statx(
        magic,
        sx.stx_mask,
        sx.stx_subvol,
        sx.stx_dev_major,
        sx.stx_dev_minor,
        sx.stx_ino,
    )
    .ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "statx reported no inode number, or no subvolume id for a btrfs file (kernel older than 6.10?)",
        )
    })
}

/// `statfs.f_type` of overlayfs.
const OVERLAYFS_SUPER_MAGIC: u64 = 0x794c_7630;

/// Whether `path` (followed) lives on overlayfs, where the kernel's `FileId`
/// of a regular file is not the one `statx` reports (S5 §1 spike row f): an
/// executable there never earns its exec-time trust mark.
pub fn on_overlayfs(path: &Path) -> io::Result<bool> {
    Ok(fs_magic(open_path(path)?.as_fd())? == OVERLAYFS_SUPER_MAGIC)
}

/// The `FileId` of `path`, following symlinks — so `/proc/self/exe` names
/// the running executable.
pub fn of_path(path: &Path) -> io::Result<FileId> {
    of_fd(open_path(path)?.as_fd())
}

/// The id of the mount `path` (followed) resolves on -- the first field of
/// `/proc/self/mountinfo`, and what `sb_umount` sees as the mount's
/// `mnt_id` (S5 §1.2). The id of the mount on top, when several are
/// stacked on one mount point.
pub fn mount_id_of(path: &Path) -> io::Result<u32> {
    let c = cpath(path)?;
    let sx = statx_at(libc::AT_FDCWD, &c, 0, libc::STATX_MNT_ID)?;
    if sx.stx_mask & libc::STATX_MNT_ID == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("statx {}: no mount id (kernel too old?)", path.display()),
        ));
    }
    u32::try_from(sx.stx_mnt_id).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "statx {}: mount id {} is not a mountinfo id",
                path.display(),
                sx.stx_mnt_id
            ),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_common::wire::{BTRFS_SUPER_MAGIC, FILE_ID_BTRFS, FILE_ID_DEV};
    use std::os::unix::fs::MetadataExt;

    fn on_btrfs(p: &Path) -> bool {
        fs_magic(open_path(p).unwrap().as_fd()).unwrap() == BTRFS_SUPER_MAGIC
    }

    #[test]
    fn a_hardlink_shares_the_identity_and_a_copy_does_not() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a");
        std::fs::write(&a, b"x").unwrap();
        let b = d.path().join("b");
        std::fs::hard_link(&a, &b).unwrap();
        let c = d.path().join("c");
        std::fs::copy(&a, &c).unwrap();
        assert_eq!(of_path(&a).unwrap(), of_path(&b).unwrap());
        assert_ne!(of_path(&a).unwrap(), of_path(&c).unwrap());
    }

    #[test]
    fn the_identity_follows_the_filesystem_kind() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("f");
        std::fs::write(&f, b"x").unwrap();
        let id = of_path(&f).unwrap();
        let m = std::fs::metadata(&f).unwrap();
        assert_eq!(id.ino, m.ino());
        // On btrfs too: st_dev is the subvolume's anonymous device.
        assert_eq!(
            id.dev as u64,
            FileId::kernel_dev(libc::major(m.dev()), libc::minor(m.dev()))
        );
        if on_btrfs(&f) {
            assert_eq!(id.kind, FILE_ID_BTRFS);
            assert_ne!(id.id, 0, "a btrfs subvolume id is never 0");
        } else {
            assert_eq!(id.kind, FILE_ID_DEV);
            assert_eq!(
                id.id,
                FileId::kernel_dev(libc::major(m.dev()), libc::minor(m.dev()))
            );
        }
    }

    #[test]
    fn two_files_in_one_btrfs_directory_share_the_subvolume() {
        let d = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let (a, b) = (d.path().join("a"), d.path().join("b"));
        std::fs::write(&a, b"x").unwrap();
        std::fs::write(&b, b"y").unwrap();
        if !on_btrfs(&a) {
            eprintln!("skipped: the target directory is not on btrfs");
            return;
        }
        let (ia, ib) = (of_path(&a).unwrap(), of_path(&b).unwrap());
        assert_eq!(ia.kind, FILE_ID_BTRFS);
        assert_eq!(ia.dev, ib.dev);
        assert_ne!(ia.dev, 0, "a btrfs subvolume always has a device");
        assert_eq!(ia.id, ib.id);
        assert_ne!(ia.ino, ib.ino);
    }

    #[test]
    fn a_tmpfs_or_btrfs_file_is_not_on_overlayfs() {
        let d = tempfile::tempdir().unwrap();
        assert!(!on_overlayfs(d.path()).unwrap());
        assert!(on_overlayfs(Path::new("/nonexistent/sentinel-fileid")).is_err());
    }

    #[test]
    fn the_running_executable_has_the_identity_of_its_file() {
        let id = of_path(Path::new("/proc/self/exe")).unwrap();
        assert!(id.is_set());
        assert_eq!(id, of_path(&std::env::current_exe().unwrap()).unwrap());
    }

    #[test]
    fn a_missing_path_is_an_error() {
        assert!(of_path(Path::new("/nonexistent/sentinel-fileid")).is_err());
    }

    #[test]
    fn the_mount_id_of_a_path_is_the_one_mountinfo_lists_for_its_mount() {
        let info = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        let listed = |id: u32| {
            info.lines().any(|l| {
                let f: Vec<&str> = l.split(' ').collect();
                f.first() == Some(&id.to_string().as_str()) && f.get(4) == Some(&"/proc")
            })
        };
        let proc = mount_id_of(Path::new("/proc")).unwrap();
        assert!(listed(proc), "mount {proc} is not /proc in mountinfo");
        assert_ne!(proc, mount_id_of(Path::new("/")).unwrap());
        assert!(mount_id_of(Path::new("/nonexistent/sentinel-fileid")).is_err());
    }
}
