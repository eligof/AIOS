//! The user-space half of `FileId` (S5 §1.1).

use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub use sentinel_common::wire::{FileId, FsId};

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

/// The inode of every btrfs subvolume's root directory
/// (`BTRFS_FIRST_FREE_OBJECTID`).
pub const BTRFS_SUBVOL_ROOT_INO: u64 = 256;

/// A `/proc/self/mountinfo` field with its octal escapes undone (`\040`
/// space, `\011` tab, `\012` newline, `\134` backslash).
fn unescape_mountinfo(field: &str) -> String {
    let mut out = String::with_capacity(field.len());
    let mut rest = field;
    while let Some(i) = rest.find('\\') {
        out.push_str(&rest[..i]);
        match rest
            .get(i + 1..i + 4)
            .and_then(|c| u8::from_str_radix(c, 8).ok())
        {
            Some(b) => {
                out.push(b as char);
                rest = &rest[i + 4..];
            }
            None => {
                out.push('\\');
                rest = &rest[i + 1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The root of its filesystem a mount shows: field 4 of its line in
/// `mountinfo` (the text of `/proc/self/mountinfo`), by the mount id field
/// 1 lists (what `statx`'s `STATX_MNT_ID` reports). `None` when no line has
/// that id.
pub fn mountinfo_root(mountinfo: &str, mount_id: u64) -> Option<String> {
    mountinfo.lines().find_map(|l| {
        let mut f = l.split(' ');
        let id: u64 = f.next()?.parse().ok()?;
        if id != mount_id {
            return None;
        }
        f.nth(2).map(unescape_mountinfo)
    })
}

/// Is a directory the root of its filesystem identity (S5 §3.1)? On btrfs:
/// a subvolume root (inode 256), mounted or nested — a nested subvolume has
/// an identity of its own. Elsewhere: the root of a mount
/// (`STATX_ATTR_MOUNT_ROOT`) that shows its superblock's root (`/`). A bind
/// of a subdirectory is a mount root of a part of a filesystem: an `exe_on`
/// naming it would cover the whole filesystem, so it is not one.
pub fn is_root_of_identity(
    fs_magic: u64,
    stx_ino: u64,
    mount_root_attr: bool,
    mount_shows: Option<&str>,
) -> bool {
    if fs_magic == sentinel_common::wire::BTRFS_SUPER_MAGIC {
        return stx_ino == BTRFS_SUBVOL_ROOT_INO;
    }
    mount_root_attr && mount_shows == Some("/")
}

/// The filesystem identity `path` (followed) is the root of (S5 §3.1):
/// `Ok(Some(fs))` when it is one, `Ok(None)` when it is a directory inside
/// a filesystem or a bind of one, `Err` when it cannot be read. What the
/// kernel computes for every file below it, overlayfs included: `statx` of
/// a directory reports the overlay superblock's device (§1 spike row f).
pub fn fs_root(path: &Path) -> io::Result<Option<FsId>> {
    let fd = open_path(path)?;
    let magic = fs_magic(fd.as_fd())?;
    let sx = statx_at(
        fd.as_raw_fd(),
        c"",
        libc::AT_EMPTY_PATH,
        libc::STATX_INO | libc::STATX_SUBVOL | libc::STATX_MNT_ID,
    )?;
    let id = FileId::from_statx(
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
            format!("{}: statx reported no inode or subvolume", path.display()),
        )
    })?;
    let attr = libc::STATX_ATTR_MOUNT_ROOT as u64;
    let is_mount_root = sx.stx_attributes_mask & attr != 0 && sx.stx_attributes & attr != 0;
    let shows = if magic == sentinel_common::wire::BTRFS_SUPER_MAGIC || !is_mount_root {
        None
    } else {
        mountinfo_root(
            &std::fs::read_to_string("/proc/self/mountinfo")?,
            sx.stx_mnt_id,
        )
    };
    Ok(is_root_of_identity(magic, sx.stx_ino, is_mount_root, shows.as_deref()).then(|| id.fs()))
}

/// The `FileId` a home-bind target has while its bind is in place (S5
/// §3.3): `path` itself, not followed, must be the root of a mount -- then
/// its identity is the bind's source, which the kernel reads from the
/// refusing mount's root in every namespace's copy. `Ok(None)` when it is
/// no mount root: not mounted (yet), or a planted symlink.
pub fn bind_root(path: &Path) -> io::Result<Option<FileId>> {
    let c = cpath(path)?;
    let sx = statx_at(
        libc::AT_FDCWD,
        &c,
        libc::AT_SYMLINK_NOFOLLOW,
        libc::STATX_INO,
    )?;
    let attr = libc::STATX_ATTR_MOUNT_ROOT as u64;
    if sx.stx_attributes_mask & attr == 0 || sx.stx_attributes & attr == 0 {
        return Ok(None);
    }
    // A mount root is never a symlink: following it opens the same inode.
    of_path(path).map(Some)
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

    /// `statfs(2)`'s `f_type` of `p`, read by path rather than through
    /// `open_path` and `fs_magic`, which the test below checks.
    fn statfs_type(p: &Path) -> u64 {
        let c = cpath(p).unwrap();
        // SAFETY: statfs writes only into `sf`, a zeroed plain C struct.
        let mut sf: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c` is NUL-terminated and outlives the call.
        assert_eq!(unsafe { libc::statfs(c.as_ptr(), &mut sf) }, 0);
        sf.f_type as u64 & 0xffff_ffff
    }

    #[test]
    fn a_tmpfs_or_btrfs_file_is_not_on_overlayfs() {
        let d = tempfile::tempdir().unwrap();
        // The VM scenarios' /tmp, and a container's, is overlayfs.
        if statfs_type(d.path()) == OVERLAYFS_SUPER_MAGIC {
            eprintln!("skipped: TMPDIR is on overlayfs");
            return;
        }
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
    fn a_subvolume_root_and_a_mount_of_a_superblock_root_are_roots() {
        let btrfs = sentinel_common::wire::BTRFS_SUPER_MAGIC;
        let tmpfs = 0x0102_1994;
        assert!(is_root_of_identity(
            btrfs,
            BTRFS_SUBVOL_ROOT_INO,
            false,
            None
        ));
        assert!(!is_root_of_identity(btrfs, 257, true, Some("/")));
        assert!(is_root_of_identity(tmpfs, 1, true, Some("/")));
        // A bind of a subdirectory is a mount root of part of a filesystem.
        assert!(!is_root_of_identity(tmpfs, 2, true, Some("/dl")));
        // A directory inside one is no mount root at all.
        assert!(!is_root_of_identity(tmpfs, 2, false, None));
    }

    #[test]
    fn the_root_a_mount_shows_is_read_from_mountinfo_unescaped() {
        let info = "22 1 0:21 / /proc rw,nosuid - proc proc rw\n\
                    40 22 0:40 /my\\040dir /mnt/x rw - tmpfs tmpfs rw\n";
        assert_eq!(mountinfo_root(info, 22).as_deref(), Some("/"));
        assert_eq!(mountinfo_root(info, 40).as_deref(), Some("/my dir"));
        assert_eq!(mountinfo_root(info, 41), None);
    }

    #[test]
    fn proc_is_the_root_of_its_filesystem_and_a_directory_in_tmp_is_not() {
        let fs = fs_root(Path::new("/proc"))
            .unwrap()
            .expect("/proc is a mount of procfs's root");
        assert_eq!(fs, of_path(Path::new("/proc")).unwrap().fs());
        let d = tempfile::tempdir().unwrap();
        assert_eq!(fs_root(d.path()).unwrap(), None);
        assert!(fs_root(Path::new("/nonexistent/sentinel-exe-on")).is_err());
    }

    #[test]
    fn a_bind_root_is_a_mount_root_and_never_a_symlink_to_one() {
        assert!(bind_root(Path::new("/proc")).unwrap().is_some());
        let d = tempfile::tempdir().unwrap();
        assert_eq!(bind_root(d.path()).unwrap(), None);
        let l = d.path().join("l");
        std::os::unix::fs::symlink("/proc", &l).unwrap();
        assert_eq!(bind_root(&l).unwrap(), None, "a planted symlink is no bind");
        assert!(bind_root(&d.path().join("missing")).is_err());
    }
}
