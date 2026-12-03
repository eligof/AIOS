//! A directory held open by fd, and file operations relative to it.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// A directory held open. Every operation resolves its name relative to the
/// fd, so a mount over the directory's path, or over any ancestor, cannot
/// redirect it (S5 §1.4). Names are plain file names; symlinks are not
/// followed.
#[derive(Debug)]
pub struct Dir {
    fd: OwnedFd,
    path: PathBuf,
}

/// A name directly in the directory: not empty, no `/`, not `.` or `..`.
fn plain_name(name: &str) -> io::Result<CString> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name:?} is not a plain file name"),
        ));
    }
    CString::new(name).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name:?} contains NUL"),
        )
    })
}

/// A new fd from a raw syscall return value, or the error it set.
fn owned(fd: libc::c_int) -> io::Result<OwnedFd> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel just returned this fd; nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

impl Dir {
    /// Create `path` if missing, and open it. This is the only time `path`
    /// is resolved; a symlink there is followed, once.
    pub fn open(path: &Path) -> io::Result<Dir> {
        std::fs::create_dir_all(path)?;
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(path)?;
        Ok(Dir {
            fd: f.into(),
            path: path.to_path_buf(),
        })
    }

    /// The path the directory was opened at, for messages only: nothing is
    /// resolved through it.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `path/name`, for messages.
    pub fn display_of(&self, name: &str) -> String {
        self.path.join(name).display().to_string()
    }

    /// `openat` a regular file in the directory, with `O_CLOEXEC |
    /// O_NOFOLLOW` added: a symlink in the final component fails with
    /// `ELOOP`. The open is non-blocking, so a FIFO planted under `name`
    /// cannot hang it, and anything but a regular file (a FIFO, a device, a
    /// directory) is refused with `InvalidData`. The returned file blocks
    /// unless the caller asked for `O_NONBLOCK`.
    pub fn open_file(
        &self,
        name: &str,
        flags: libc::c_int,
        mode: libc::mode_t,
    ) -> io::Result<File> {
        let c = plain_name(name)?;
        // SAFETY: a live dirfd and a NUL-terminated name that outlives the
        // call; `mode` is passed as the variadic `unsigned int` openat reads.
        let fd = owned(unsafe {
            libc::openat(
                self.fd.as_raw_fd(),
                c.as_ptr(),
                flags | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
                mode as libc::c_uint,
            )
        })?;
        let f = File::from(fd);
        if !f.metadata()?.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} is not a regular file", self.display_of(name)),
            ));
        }
        if flags & libc::O_NONBLOCK == 0 {
            // SAFETY: F_GETFL/F_SETFL on a live fd we own.
            let fl = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETFL) };
            if fl < 0
                || unsafe { libc::fcntl(f.as_raw_fd(), libc::F_SETFL, fl & !libc::O_NONBLOCK) } < 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(f)
    }

    /// Whether `name` exists in the directory (a symlink counts as itself).
    /// Like `Path::exists`, an error reads as "no".
    pub fn exists(&self, name: &str) -> bool {
        let Ok(c) = plain_name(name) else {
            return false;
        };
        crate::fileid::statx_at(
            self.fd.as_raw_fd(),
            &c,
            libc::AT_SYMLINK_NOFOLLOW,
            libc::STATX_TYPE,
        )
        .is_ok()
    }

    /// `renameat` within the directory.
    pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let (f, t) = (plain_name(from)?, plain_name(to)?);
        let dfd = self.fd.as_raw_fd();
        // SAFETY: a live dirfd and NUL-terminated names that outlive the call.
        if unsafe { libc::renameat(dfd, f.as_ptr(), dfd, t.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The names in the directory, without `.` and `..` (lossily decoded:
    /// a name that is not UTF-8 is listed, but not by its exact bytes).
    pub fn names(&self) -> io::Result<Vec<String>> {
        // A fresh open file description of the same directory, so the
        // listing has its own offset (a `dup` would share the held fd's).
        // "." from the fd never crosses a mount: it is the held directory.
        // SAFETY: a live dirfd and a NUL-terminated name; returns a new fd or -1.
        let fd = owned(unsafe {
            libc::openat(
                self.fd.as_raw_fd(),
                c".".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        })?;
        // SAFETY: `fd` is an open directory fd; on success the DIR owns it.
        let dir = unsafe { libc::fdopendir(fd.as_raw_fd()) };
        if dir.is_null() {
            return Err(io::Error::last_os_error()); // `fd` closes on drop
        }
        let _ = fd.into_raw_fd(); // `dir` owns it from here on
        let mut out = Vec::new();
        let result = loop {
            // readdir returns NULL both at the end and on error; only errno
            // tells them apart, so clear it first.
            // SAFETY: errno is thread-local.
            unsafe { *libc::__errno_location() = 0 };
            // SAFETY: `dir` is a live DIR stream.
            let ent = unsafe { libc::readdir(dir) };
            if ent.is_null() {
                let e = io::Error::last_os_error();
                break match e.raw_os_error() {
                    Some(0) | None => Ok(()),
                    Some(_) => Err(e),
                };
            }
            // SAFETY: `ent` is valid until the next readdir on `dir`, and
            // `d_name` is NUL-terminated within it.
            let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
            let name = name.to_string_lossy();
            if name != "." && name != ".." {
                out.push(name.into_owned());
            }
        };
        // SAFETY: `dir` is live and closed exactly once; it closes `fd`.
        unsafe { libc::closedir(dir) };
        result.map(|()| out)
    }
}

impl AsFd for Dir {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn files_are_created_listed_and_renamed_relative_to_the_fd() {
        let d = tempfile::tempdir().unwrap();
        let dir = Dir::open(&d.path().join("store")).unwrap();
        let mut f = dir
            .open_file("a", libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND, 0o644)
            .unwrap();
        writeln!(f, "x").unwrap();
        assert!(dir.exists("a"));
        assert!(!dir.exists("b"));
        dir.rename("a", "b").unwrap();
        let mut names = dir.names().unwrap();
        names.sort();
        assert_eq!(names, vec!["b".to_string()]);
        // twice: names() must not depend on a shared directory offset
        assert_eq!(dir.names().unwrap().len(), 1);
    }

    #[test]
    fn the_fd_keeps_the_directory_when_its_path_is_replaced() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("store");
        let dir = Dir::open(&path).unwrap();
        std::fs::rename(&path, d.path().join("moved")).unwrap();
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("decoy"), b"").unwrap();
        dir.open_file("x", libc::O_WRONLY | libc::O_CREAT, 0o644)
            .unwrap();
        assert!(d.path().join("moved/x").exists());
        assert!(!path.join("x").exists());
        // Listing, lookups and renames all stay on the held directory.
        assert_eq!(dir.names().unwrap(), vec!["x".to_string()]);
        assert!(!dir.exists("decoy"));
        dir.rename("x", "y").unwrap();
        assert!(d.path().join("moved/y").exists());
        assert!(!path.join("y").exists());
    }

    /// The same with a real mount, where the host lets an unprivileged user
    /// make one: the test re-runs itself under `unshare -rm`, mounts a tmpfs
    /// over the held directory's path and works through the fd. Skipped
    /// when `unshare` is missing or user namespaces are off.
    #[test]
    fn a_mount_over_the_path_redirects_nothing() {
        const NAME: &str = "dirfd::tests::a_mount_over_the_path_redirects_nothing";
        const CHILD: &str = "SENTINEL_DIRFD_MOUNT_CHILD";
        if let Some(p) = std::env::var_os(CHILD) {
            let path = Path::new(&p);
            let dir = Dir::open(path).unwrap();
            let c = crate::fileid::cpath(path).unwrap();
            // SAFETY: NUL-terminated strings that outlive the call; no data.
            let rc = unsafe {
                libc::mount(
                    c"none".as_ptr(),
                    c.as_ptr(),
                    c"tmpfs".as_ptr(),
                    0,
                    std::ptr::null(),
                )
            };
            assert_eq!(rc, 0, "mount: {}", io::Error::last_os_error());
            std::fs::write(path.join("over"), b"").unwrap();
            dir.open_file("x", libc::O_WRONLY | libc::O_CREAT, 0o644)
                .unwrap();
            assert!(!path.join("x").exists());
            assert!(!dir.exists("over"));
            assert_eq!(dir.names().unwrap(), vec!["x".to_string()]);
            dir.rename("x", "y").unwrap();
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("store");
        std::fs::create_dir(&path).unwrap();
        let out = std::process::Command::new("unshare")
            .args(["-rm", "--"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(CHILD, &path)
            .output();
        let out = match out {
            Ok(o) => o,
            Err(e) => {
                eprintln!("skipped: cannot run unshare: {e}");
                return;
            }
        };
        let log = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        // 101 is a failed test; anything else non-zero is unshare refusing.
        assert_ne!(out.status.code(), Some(101), "{log}");
        if !out.status.success() {
            eprintln!("skipped: unshare -rm failed: {log}");
            return;
        }
        // The child's mount is gone with its namespace; what it wrote
        // through the fd is in the directory it held.
        assert!(path.join("y").exists(), "the child did not run: {log}");
        assert!(!path.join("over").exists());
    }

    #[test]
    fn a_symlink_is_not_followed() {
        let d = tempfile::tempdir().unwrap();
        let dir = Dir::open(&d.path().join("store")).unwrap();
        std::fs::write(d.path().join("outside"), b"").unwrap();
        std::os::unix::fs::symlink(d.path().join("outside"), d.path().join("store/l")).unwrap();
        let e = dir.open_file("l", libc::O_RDONLY, 0).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ELOOP));
        let e = dir
            .open_file("l", libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND, 0o644)
            .unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ELOOP));
        // The link counts as itself.
        assert!(dir.exists("l"));
    }

    fn mkfifo(p: &Path) {
        let c = crate::fileid::cpath(p).unwrap();
        // SAFETY: a NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
    }

    /// `open_file` on `name`, on a thread, failing the test if it blocks.
    fn open_within_5s(dir: &Path, name: &str, flags: libc::c_int) -> io::Result<File> {
        let (dir, name) = (dir.to_path_buf(), name.to_string());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(Dir::open(&dir).and_then(|d| d.open_file(&name, flags, 0o644)));
        });
        rx.recv_timeout(std::time::Duration::from_secs(5))
            .expect("open_file blocked")
    }

    #[test]
    fn only_a_regular_file_is_opened() {
        let d = tempfile::tempdir().unwrap();
        mkfifo(&d.path().join("fifo"));
        std::fs::create_dir(d.path().join("sub")).unwrap();
        for (name, flags) in [
            ("fifo", libc::O_RDONLY),
            ("sub", libc::O_RDONLY),
            ("fifo", libc::O_WRONLY | libc::O_APPEND | libc::O_CREAT),
            ("sub", libc::O_WRONLY | libc::O_APPEND | libc::O_CREAT),
        ] {
            assert!(open_within_5s(d.path(), name, flags).is_err(), "{name}");
        }
        // With a reader present a FIFO opens for writing; the type check
        // still refuses it.
        let reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(d.path().join("fifo"))
            .unwrap();
        let e = open_within_5s(d.path(), "fifo", libc::O_WRONLY | libc::O_APPEND).unwrap_err();
        drop(reader);
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
        assert!(e.to_string().contains("fifo"), "names the file: {e}");
        let e = open_within_5s(d.path(), "sub", libc::O_RDONLY).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
        assert!(e.to_string().contains("sub"), "names the file: {e}");
    }

    #[test]
    fn a_regular_file_is_opened_blocking() {
        let d = tempfile::tempdir().unwrap();
        let dir = Dir::open(d.path()).unwrap();
        let f = dir
            .open_file("f", libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND, 0o644)
            .unwrap();
        // SAFETY: F_GETFL on a live fd.
        let fl = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETFL) };
        assert!(fl >= 0);
        assert_eq!(fl & libc::O_NONBLOCK, 0, "O_NONBLOCK is cleared");
        assert_ne!(fl & libc::O_APPEND, 0, "the caller's flags are kept");
    }

    #[test]
    fn only_plain_names_are_accepted() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("sub")).unwrap();
        std::fs::write(d.path().join("sub/f"), b"").unwrap();
        let dir = Dir::open(d.path()).unwrap();
        for bad in ["", ".", "..", "a/b", "sub/f", "/etc/passwd", "a\0b"] {
            let e = dir.open_file(bad, libc::O_RDONLY, 0).unwrap_err();
            assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{bad:?}");
            assert!(!dir.exists(bad), "{bad:?}");
            assert!(dir.rename(bad, "ok").is_err(), "{bad:?}");
            assert!(dir.rename("sub", bad).is_err(), "{bad:?}");
        }
        assert!(dir.exists("sub"), "a rename with a bad name must not run");
    }
}
