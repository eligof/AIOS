//! A directory held open by fd, and file operations relative to it.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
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
    /// Create `path` if missing (mode 0750), and open it. This is the only
    /// time `path` is resolved; a symlink there is followed, once. The
    /// directory must be the caller's (its euid) and writable by no one else,
    /// or anyone in its group or beyond could plant, swap or remove the
    /// files in it: `PermissionDenied` otherwise.
    pub fn open(path: &Path) -> io::Result<Dir> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o750)
            .create(path)?;
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(path)?;
        let m = f.metadata()?;
        // SAFETY: geteuid cannot fail.
        let euid = unsafe { libc::geteuid() };
        if !m.is_dir() || m.uid() != euid || m.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{}: must be a directory of uid {euid} that no one else can write \
                     (it has uid {}, mode {:o})",
                    path.display(),
                    m.uid(),
                    m.mode() & 0o7777
                ),
            ));
        }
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

    /// Does the path the directory was opened at still lead to it? No, when a
    /// file system above it was unmounted or mounted over, or a directory
    /// above it was moved: all is well with what is held open, but whoever
    /// opens the path next finds something else, or nothing.
    pub fn in_place(&self) -> bool {
        match (
            crate::fileid::of_path(&self.path),
            crate::fileid::of_fd(self.fd.as_fd()),
        ) {
            (Ok(there), Ok(held)) => there == held,
            // Its own fd it can always ask; the path may be gone.
            _ => false,
        }
    }

    /// `path/name`, for messages.
    pub fn display_of(&self, name: &str) -> String {
        self.path.join(name).display().to_string()
    }

    /// `openat` a regular file in the directory, with `O_CLOEXEC |
    /// O_NOFOLLOW` added: a symlink in the final component fails with
    /// `ELOOP`. Anything but a regular file (a FIFO, a device, a directory)
    /// is refused with `InvalidData`, by type before the open and again on
    /// the opened fd. Links are not policed here (the file guard refuses
    /// writes through any other link). The open cannot block on a FIFO or
    /// take a tty as the controlling terminal; the returned file blocks
    /// unless the caller asked for `O_NONBLOCK`.
    pub fn open_file(
        &self,
        name: &str,
        flags: libc::c_int,
        mode: libc::mode_t,
    ) -> io::Result<File> {
        let c = plain_name(name)?;
        let refuse = |what: String| {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} {what}", self.display_of(name)),
            ))
        };
        // A cheap filter so a planted device is never opened at all. A
        // symlink goes on to the open, which refuses it with ELOOP; a
        // missing name to the open, which creates it or reports ENOENT.
        match crate::fileid::statx_at(
            self.fd.as_raw_fd(),
            &c,
            libc::AT_SYMLINK_NOFOLLOW,
            libc::STATX_TYPE,
        ) {
            Ok(sx) => {
                let t = libc::mode_t::from(sx.stx_mode) & libc::S_IFMT;
                if t != libc::S_IFREG && t != libc::S_IFLNK {
                    return refuse("is not a regular file".to_string());
                }
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
            Err(e) => return Err(e),
        }
        let f = File::from(self.open_raw(&c, flags, mode)?);
        let m = f.metadata()?;
        if !m.file_type().is_file() {
            return refuse("is not a regular file".to_string());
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

    /// The `openat` itself: non-blocking, so a FIFO cannot hang it, and with
    /// `O_NOCTTY`, so a tty cannot become the caller's controlling terminal
    /// (whose hangup would signal it from inside the kernel).
    fn open_raw(&self, c: &CStr, flags: libc::c_int, mode: libc::mode_t) -> io::Result<OwnedFd> {
        // SAFETY: a live dirfd and a NUL-terminated name that outlives the
        // call; `mode` is passed as the variadic `unsigned int` openat reads.
        owned(unsafe {
            libc::openat(
                self.fd.as_raw_fd(),
                c.as_ptr(),
                flags | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY,
                mode as libc::c_uint,
            )
        })
    }

    /// `fsync` the directory: an `fsync` of a file does not persist its
    /// name, so entries created or renamed here need this to survive a crash.
    pub fn sync(&self) -> io::Result<()> {
        // SAFETY: fsync on a live fd.
        if unsafe { libc::fsync(self.fd.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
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

    /// `renameat2(RENAME_NOREPLACE)` within the directory: an existing `to`
    /// is never replaced (`EEXIST`).
    pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let (f, t) = (plain_name(from)?, plain_name(to)?);
        let dfd = self.fd.as_raw_fd();
        // SAFETY: a live dirfd and NUL-terminated names that outlive the call.
        let rc =
            unsafe { libc::renameat2(dfd, f.as_ptr(), dfd, t.as_ptr(), libc::RENAME_NOREPLACE) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// `renameat` within the directory, replacing `to` if it exists: the
    /// second half of [`Dir::write_atomic`].
    pub fn replace(&self, from: &str, to: &str) -> io::Result<()> {
        let (f, t) = (plain_name(from)?, plain_name(to)?);
        let dfd = self.fd.as_raw_fd();
        // SAFETY: a live dirfd and NUL-terminated names that outlive the call.
        if unsafe { libc::renameat(dfd, f.as_ptr(), dfd, t.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// `unlinkat` a file in the directory. A name that is not there is not
    /// an error: the caller wanted it gone.
    pub fn remove(&self, name: &str) -> io::Result<()> {
        let c = plain_name(name)?;
        // SAFETY: a live dirfd and a NUL-terminated name.
        if unsafe { libc::unlinkat(self.fd.as_raw_fd(), c.as_ptr(), 0) } != 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::NotFound {
                return Err(e);
            }
        }
        Ok(())
    }

    /// Replace `name` with `bytes` in one step: write `.name.tmp`, flush it
    /// and rename it over `name`. A reader, or a restart after a crash, sees
    /// the old file or the new one, never a torn one.
    pub fn write_atomic(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        use std::io::Write;
        plain_name(name)?;
        let tmp = format!(".{name}.tmp");
        let mut f = self.open_file(&tmp, libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC, 0o600)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        self.replace(&tmp, name)
    }

    /// The whole of `name`, as text.
    pub fn read_to_string(&self, name: &str) -> io::Result<String> {
        use std::io::Read;
        let mut s = String::new();
        self.open_file(name, libc::O_RDONLY, 0)?
            .read_to_string(&mut s)?;
        Ok(s)
    }

    /// Create the directory `name` in this one if missing (mode 0750) and
    /// hold it open -- relative to this fd, never through a path, never
    /// through a symlink -- under the ownership rule of [`Dir::open`].
    pub fn subdir(&self, name: &str) -> io::Result<Dir> {
        let c = plain_name(name)?;
        // SAFETY: a live dirfd and a NUL-terminated name.
        if unsafe { libc::mkdirat(self.fd.as_raw_fd(), c.as_ptr(), 0o750) } != 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::AlreadyExists {
                return Err(e);
            }
        }
        // SAFETY: as above; O_NOFOLLOW refuses a symlink planted there.
        let fd = owned(unsafe {
            libc::openat(
                self.fd.as_raw_fd(),
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?;
        let f = File::from(fd);
        let m = f.metadata()?;
        // SAFETY: geteuid cannot fail.
        let euid = unsafe { libc::geteuid() };
        if !m.is_dir() || m.uid() != euid || m.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{}: must be a directory of uid {euid} that no one else can write",
                    self.display_of(name)
                ),
            ));
        }
        Ok(Dir {
            fd: f.into(),
            path: self.path.join(name),
        })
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
        dir.sync().unwrap();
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

    /// Set in a child the test binary runs of itself (see `rerun`).
    const CHILD: &str = "SENTINEL_DIRFD_CHILD";

    /// Re-run test `name` alone in a child process, under the command prefix
    /// `wrap` (empty: none), with `CHILD` set to `arg`. A failed child fails
    /// the test; `false` means the wrapper is missing or refused (a skip).
    fn rerun(name: &str, wrap: &[&str], arg: &Path) -> bool {
        let exe = std::env::current_exe().unwrap();
        let mut cmd = match wrap.split_first() {
            Some((w, rest)) => {
                let mut c = std::process::Command::new(w);
                c.args(rest).arg(&exe);
                c
            }
            None => std::process::Command::new(&exe),
        };
        let out = cmd
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env(CHILD, arg)
            .output();
        let out = match out {
            Ok(o) => o,
            Err(e) => {
                eprintln!("skipped: cannot run {wrap:?}: {e}");
                return false;
            }
        };
        let log = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        // 101 is a failed test; anything else non-zero is the wrapper refusing.
        assert!(wrap.is_empty() || out.status.code() != Some(101), "{log}");
        assert!(!wrap.is_empty() || out.status.success(), "{log}");
        if !out.status.success() {
            eprintln!("skipped: {wrap:?} failed: {log}");
        }
        out.status.success()
    }

    /// The same with a real mount, where the host lets an unprivileged user
    /// make one: the test re-runs itself under `unshare -rm`, mounts a tmpfs
    /// over the held directory's path and works through the fd. Skipped
    /// when `unshare` is missing or user namespaces are off.
    #[test]
    fn a_mount_over_the_path_redirects_nothing() {
        const NAME: &str = "dirfd::tests::a_mount_over_the_path_redirects_nothing";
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
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        if !rerun(NAME, &["unshare", "-rm", "--"], &path) {
            return;
        }
        // The child's mount is gone with its namespace; what it wrote
        // through the fd is in the directory it held.
        assert!(path.join("y").exists(), "the child did not run");
        assert!(!path.join("over").exists());
    }

    /// A tty planted under a name is refused, and even the open itself
    /// never makes it the controlling terminal: the child is a session
    /// leader with none, the case where an open without `O_NOCTTY` would.
    #[test]
    fn a_planted_tty_is_refused_and_never_becomes_the_controlling_terminal() {
        const NAME: &str =
            "dirfd::tests::a_planted_tty_is_refused_and_never_becomes_the_controlling_terminal";
        if let Some(p) = std::env::var_os(CHILD) {
            // SAFETY: plain libc calls on fds this test owns; `buf` is a
            // valid out-buffer of the length passed.
            unsafe {
                assert!(
                    libc::setsid() >= 0,
                    "setsid: {}",
                    io::Error::last_os_error()
                );
                let m = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
                if m < 0 || libc::grantpt(m) != 0 || libc::unlockpt(m) != 0 {
                    eprintln!("skipped: no pty: {}", io::Error::last_os_error());
                    return;
                }
                let mut buf = [0 as libc::c_char; 64];
                assert_eq!(libc::ptsname_r(m, buf.as_mut_ptr(), buf.len()), 0);
                let pts = CStr::from_ptr(buf.as_ptr()).to_str().unwrap().to_string();
                let (parent, name) = pts.rsplit_once('/').unwrap();
                // /dev/pts is not ours: hold it without Dir::open's checks.
                let dir = Dir {
                    fd: std::fs::File::open(parent).unwrap().into(),
                    path: parent.into(),
                };
                let e = dir.open_file(name, libc::O_RDWR, 0).unwrap_err();
                assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
                // Past the type filter, the open itself takes no terminal.
                let _held = dir
                    .open_raw(&CString::new(name).unwrap(), libc::O_RDWR, 0)
                    .unwrap();
                let tty = libc::open(c"/dev/tty".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
                assert!(tty < 0, "the planted tty became the controlling terminal");
            }
            std::fs::write(Path::new(&p).join("ran"), b"").unwrap();
            return;
        }
        let d = tempfile::tempdir().unwrap();
        assert!(rerun(NAME, &[], d.path()));
        if !d.path().join("ran").exists() {
            eprintln!("skipped: the child found no pty");
        }
    }

    // Links are not Dir's to police: a file with another link opens for
    // writing (the file guard refuses writes through the other link).
    #[test]
    fn a_hardlinked_file_opens_for_writing() {
        let d = tempfile::tempdir().unwrap();
        let dir = Dir::open(d.path()).unwrap();
        std::fs::write(d.path().join("target"), b"").unwrap();
        std::fs::hard_link(d.path().join("target"), d.path().join("live")).unwrap();
        for flags in [libc::O_WRONLY | libc::O_APPEND, libc::O_RDWR] {
            dir.open_file("live", flags, 0).unwrap();
        }
    }

    #[test]
    fn a_rename_never_replaces() {
        let d = tempfile::tempdir().unwrap();
        let dir = Dir::open(d.path()).unwrap();
        std::fs::write(d.path().join("a"), b"a").unwrap();
        std::fs::write(d.path().join("b"), b"b").unwrap();
        let e = dir.rename("a", "b").unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::EEXIST));
        assert_eq!(std::fs::read(d.path().join("a")).unwrap(), b"a");
        assert_eq!(std::fs::read(d.path().join("b")).unwrap(), b"b");
    }

    /// The store directory must be a directory of the caller's own that no
    /// one else can write: a group member or a stranger could otherwise
    /// plant, swap or remove its files.
    #[test]
    fn the_directory_must_be_the_callers_and_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        for (mode, ok) in [
            (0o700, true),
            (0o750, true),
            (0o755, true),
            (0o770, false),
            (0o702, false),
            (0o1777, false),
        ] {
            std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(mode)).unwrap();
            let r = Dir::open(d.path());
            assert_eq!(r.is_ok(), ok, "{mode:o}: {r:?}");
            if let Err(e) = r {
                assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
                assert!(
                    e.to_string().contains(&d.path().display().to_string()),
                    "{e}"
                );
            }
        }
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        // SAFETY: geteuid cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            let e = Dir::open(Path::new("/")).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
        }
        // A directory Dir::open creates is private even under a lax umask.
        let made = d.path().join("made/store");
        Dir::open(&made).unwrap();
        assert_eq!(
            std::fs::metadata(&made).unwrap().permissions().mode() & 0o022,
            0
        );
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
            let e = open_within_5s(d.path(), name, flags).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{name}: {e}");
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

    #[test]
    fn write_atomic_replaces_whole_and_remove_forgets() {
        let d = tempfile::tempdir().unwrap();
        let dir = Dir::open(&d.path().join("run")).unwrap();
        dir.write_atomic("r.json", b"one").unwrap();
        dir.write_atomic("r.json", b"two").unwrap();
        assert_eq!(dir.read_to_string("r.json").unwrap(), "two");
        assert_eq!(
            dir.names().unwrap(),
            vec!["r.json".to_string()],
            "no temporary file is left"
        );
        dir.remove("r.json").unwrap();
        assert!(!dir.exists("r.json"));
        dir.remove("r.json")
            .expect("removing what is gone is not an error");
        assert!(dir.remove("../escape").is_err());
        assert!(dir.read_to_string("missing").is_err());
    }

    #[test]
    fn a_subdirectory_is_held_through_its_parent() {
        let d = tempfile::tempdir().unwrap();
        let dir = Dir::open(&d.path().join("run")).unwrap();
        let q = dir.subdir("quarantine").unwrap();
        q.write_atomic("a.json", b"x").unwrap();
        assert!(d.path().join("run/quarantine/a.json").is_file());
        assert_eq!(q.path(), d.path().join("run/quarantine"));
        let again = dir.subdir("quarantine").expect("an existing one is opened");
        assert_eq!(again.read_to_string("a.json").unwrap(), "x");
        std::os::unix::fs::symlink(d.path(), d.path().join("run/link")).unwrap();
        assert!(dir.subdir("link").is_err(), "a symlink is not followed");
        assert!(dir.subdir("../x").is_err());
    }

    #[test]
    fn replace_renames_over_an_existing_name() {
        let d = tempfile::tempdir().unwrap();
        let dir = Dir::open(&d.path().join("run")).unwrap();
        dir.write_atomic("a", b"a").unwrap();
        dir.write_atomic("b", b"b").unwrap();
        assert!(dir.rename("a", "b").is_err(), "rename never replaces");
        dir.replace("a", "b").unwrap();
        assert_eq!(dir.read_to_string("b").unwrap(), "a");
        assert!(!dir.exists("a"));
    }
}
