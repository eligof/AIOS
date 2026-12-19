//! `aios home bind`: the managed home paths' read-only binds, made at every boot by
//! `aios-home.service` before any login (base ISO spec §4.4, code scanning alert #56).
//!
//! Every step works on a file descriptor reached with `openat2(RESOLVE_BENEATH |
//! RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`, never on a path that could be swapped
//! under it. Whatever stands where a directory or a target should be, but is not one (a
//! symlink, a file, a FIFO), is renamed aside as `<name>.aios-displaced-<n>` (a random
//! suffix once every `<n>` is taken), kept as evidence and reported, and the path is made
//! again. Each directory between the home and
//! a target is pinned (bound onto itself, private) so it can be neither renamed nor
//! removed while the system runs (code scanning alert #4); each target gets a read-only
//! bind of its source, read-only before it is visible.

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{self, AtFlags, FileType, Gid, Mode, OFlags, RenameFlags, ResolveFlags, Uid, CWD};
use rustix::io::Errno;
use std::io;
use std::path::PathBuf;

/// Where the targets are read from: Sentinel's list of them, which `aios apply` renders in
/// every generation (§4.4).
pub use aios_render::HOME_BINDS as TARGETS_FILE;

/// Copies of one name a directory may already hold before displacing gives up.
const MAX_DISPLACED: u32 = 99;
/// Random names tried once the numbered ones are taken: a collision of 128 random bits
/// means something is wrong, not bad luck.
const RANDOM_TRIES: u32 = 4;

/// The lookups every path below the home is resolved with.
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

/// One managed home path: `/home/<user>/<rel>`, bound from `/etc/aios/home/<user>/<rel>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub user: String,
    /// Relative to the home, no trailing `/`.
    pub rel: String,
    pub is_dir: bool,
}

/// Where the homes and the sources live.
#[derive(Debug, Clone)]
pub struct Roots {
    /// `/home`.
    pub home: PathBuf,
    /// `/etc/aios/home`.
    pub sources: PathBuf,
}

impl Roots {
    pub fn system() -> Roots {
        Roots {
            home: PathBuf::from("/home"),
            sources: PathBuf::from("/etc/aios/home"),
        }
    }
}

/// What one run did.
#[derive(Debug, Default)]
pub struct Report {
    /// Made, pinned or bound, one line each.
    pub done: Vec<String>,
    /// Each object renamed aside, with what it was and where it went.
    pub displaced: Vec<String>,
    /// Each target left unbound, with why.
    pub failed: Vec<(String, String)>,
}

/// The mount operations, behind a trait so the walk is tested without root.
pub trait Mounter {
    /// `fd` is the root of a mount.
    fn is_mount_root(&self, fd: BorrowedFd<'_>) -> io::Result<bool>;
    /// Bind the directory `parent/name` onto itself and make it private (a pin).
    fn pin(&self, parent: BorrowedFd<'_>, name: &str) -> io::Result<()>;
    /// `target` is a read-only mount of `src` already.
    fn is_bound(&self, src: BorrowedFd<'_>, target: BorrowedFd<'_>) -> io::Result<bool>;
    /// Bind `src` onto `target`, read-only, nosuid and nodev before it is visible.
    fn bind_ro(&self, src: BorrowedFd<'_>, target: BorrowedFd<'_>) -> io::Result<()>;
}

/// The kernel's mounts: `open_tree`, `mount_setattr` and `move_mount` (Linux 5.12).
pub struct RealMounter;

impl Mounter for RealMounter {
    fn is_mount_root(&self, fd: BorrowedFd<'_>) -> io::Result<bool> {
        let x = fs::statx(fd, "", AtFlags::EMPTY_PATH, fs::StatxFlags::BASIC_STATS)?;
        if !x
            .stx_attributes_mask
            .contains(fs::StatxAttributes::MOUNT_ROOT)
        {
            return Err(io::Error::other("the kernel does not report mount roots"));
        }
        Ok(x.stx_attributes.contains(fs::StatxAttributes::MOUNT_ROOT))
    }

    fn pin(&self, parent: BorrowedFd<'_>, name: &str) -> io::Result<()> {
        let dir = open_path(parent, name)?;
        move_onto(clone_tree(dir.as_fd())?, dir.as_fd())?;
        // Attached under /home, which is shared, the pin joined its peer group: every bind
        // made under it would be copied onto /home's peers too. Private, it is not.
        let root = open_path(parent, name)?;
        mount_setattr(root.as_fd(), 0, MS_PRIVATE)
    }

    fn is_bound(&self, src: BorrowedFd<'_>, target: BorrowedFd<'_>) -> io::Result<bool> {
        if !self.is_mount_root(target)? {
            return Ok(false);
        }
        let (s, t) = (fs::fstat(src)?, fs::fstat(target)?);
        let ro = fs::fstatvfs(target)?
            .f_flag
            .contains(fs::StatVfsMountFlags::RDONLY);
        Ok(s.st_dev == t.st_dev && s.st_ino == t.st_ino && ro)
    }

    fn bind_ro(&self, src: BorrowedFd<'_>, target: BorrowedFd<'_>) -> io::Result<()> {
        let tree = clone_tree(src)?;
        // Read-only while still detached: it is never visible writable.
        let attrs = libc::MOUNT_ATTR_RDONLY | libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NODEV;
        mount_setattr(tree.as_fd(), attrs, 0)?;
        move_onto(tree, target)
    }
}

/// `mount_attr.propagation` values (`<linux/mount.h>`), as the u64 the struct holds.
const MS_PRIVATE: u64 = 1 << 18;
#[cfg(test)]
const MS_SHARED: u64 = 1 << 20;

/// A detached bind of what `fd` names (`open_tree(OPEN_TREE_CLONE)`), not recursive.
fn clone_tree(fd: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    use rustix::mount::{open_tree, OpenTreeFlags};
    let flags = OpenTreeFlags::OPEN_TREE_CLONE
        | OpenTreeFlags::OPEN_TREE_CLOEXEC
        | OpenTreeFlags::AT_EMPTY_PATH;
    Ok(open_tree(fd, "", flags)?)
}

/// Attach the detached `tree` onto what `target` names.
fn move_onto(tree: OwnedFd, target: BorrowedFd<'_>) -> io::Result<()> {
    use rustix::mount::{move_mount, MoveMountFlags};
    let flags = MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH;
    Ok(move_mount(&tree, "", target, "", flags)?)
}

/// `mount_setattr(2)` on the mount `fd` is the root of: set `attrs`, and the
/// `propagation` (`MS_PRIVATE`, ..., or 0 to leave it). rustix has no wrapper.
fn mount_setattr(fd: BorrowedFd<'_>, attrs: u64, propagation: u64) -> io::Result<()> {
    use rustix::fd::AsRawFd;
    let attr = libc::mount_attr {
        attr_set: attrs,
        attr_clr: 0,
        propagation,
        userns_fd: 0,
    };
    // SAFETY: a live fd, a NUL-terminated empty path, and a mount_attr of the size given.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            fd.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            &attr as *const libc::mount_attr,
            std::mem::size_of::<libc::mount_attr>(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Parse the targets file: a `#` header, then one absolute target per line,
/// `/home/<user>/<rel>`, a directory with a trailing `/`.
pub fn parse_targets(text: &str) -> Result<Vec<Target>, String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = || {
            format!(
                "{TARGETS_FILE}: line {}: {line:?} is not /home/<user>/<path>",
                i + 1
            )
        };
        let rest = line.strip_prefix("/home/").ok_or_else(bad)?;
        let (rest, is_dir) = match rest.strip_suffix('/') {
            Some(r) => (r, true),
            None => (rest, false),
        };
        let (user, rel) = rest.split_once('/').ok_or_else(bad)?;
        if user.is_empty() || rel.split('/').any(|c| matches!(c, "" | "." | "..")) {
            return Err(bad());
        }
        out.push(Target {
            user: user.to_string(),
            rel: rel.to_string(),
            is_dir,
        });
    }
    Ok(out)
}

/// Make every target's read-only bind, each on its own: one that fails is reported and
/// the rest still run.
pub fn bind_all(roots: &Roots, targets: &[Target], m: &dyn Mounter) -> Report {
    let mut r = Report::default();
    for t in sorted(targets) {
        if let Err(e) = bind_one(roots, t, m, &mut r) {
            r.failed.push((shown(roots, t), e.to_string()));
        }
    }
    r
}

/// By user, then path: a parent comes before what is under it.
fn sorted(targets: &[Target]) -> Vec<&Target> {
    let mut v: Vec<&Target> = targets.iter().collect();
    v.sort_by(|a, b| (&a.user, &a.rel).cmp(&(&b.user, &b.rel)));
    v
}

fn shown(roots: &Roots, t: &Target) -> String {
    format!("{}/{}/{}", roots.home.display(), t.user, t.rel)
}

/// A directory below `parent`, for reading (and `fchown`/`fchmod`): no symlink anywhere.
fn open_dir(parent: impl AsFd, name: &str) -> io::Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    Ok(fs::openat2(parent, name, flags, Mode::empty(), RESOLVE)?)
}

/// Anything below `parent`, as an `O_PATH` handle: opening a FIFO this way never blocks.
fn open_path(parent: impl AsFd, name: &str) -> io::Result<OwnedFd> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    Ok(fs::openat2(parent, name, flags, Mode::empty(), RESOLVE)?)
}

/// A root-owned top directory (`/home`, `/etc/aios/home`), with no symlink on the way.
fn open_root(path: &std::path::Path) -> io::Result<OwnedFd> {
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let resolve = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    Ok(fs::openat2(CWD, path, flags, Mode::empty(), resolve)?)
}

fn bind_one(roots: &Roots, t: &Target, m: &dyn Mounter, r: &mut Report) -> io::Result<()> {
    let mut dir = open_dir(open_root(&roots.home)?, &t.user)?;
    // The home's owner owns what is made below it (tmpfiles.d made the home).
    let st = fs::fstat(&dir)?;
    let (uid, gid) = (Uid::from_raw(st.st_uid), Gid::from_raw(st.st_gid));
    let mut at = format!("{}/{}", roots.home.display(), t.user);
    let parts: Vec<&str> = t.rel.split('/').collect();
    let Some((last, parents)) = parts.split_last() else {
        return Err(io::Error::other("an empty path"));
    };
    let mode = if parts[0] == ".ssh" { 0o700 } else { 0o755 };
    for name in parents {
        at = format!("{at}/{name}");
        let made = ensure_dir(&dir, name, &at, r)?;
        let d = open_dir(&dir, name)?;
        fs::fchown(&d, Some(uid), Some(gid))?;
        // A directory made here gets `mode`; one the user already has keeps its own,
        // only narrowed to it, never opened up (code scanning alert #86).
        let have = fs::fstat(&d)?.st_mode & 0o7777;
        let want = if made { mode } else { have & mode };
        if want != have {
            fs::fchmod(&d, Mode::from_raw_mode(want))?;
        }
        if !m.is_mount_root(d.as_fd())? {
            m.pin(dir.as_fd(), name)?;
            r.done.push(format!("pinned {at}"));
        }
        // On the pin now, not the directory under it.
        dir = open_dir(&dir, name)?;
    }
    at = format!("{at}/{last}");
    ensure_target(&dir, last, t.is_dir, (uid, gid), &at, r)?;
    let target = open_path(&dir, last)?;
    let src = open_path(open_root(&roots.sources)?, &format!("{}/{}", t.user, t.rel))?;
    let src_dir = FileType::from_raw_mode(fs::fstat(&src)?.st_mode) == FileType::Directory;
    if src_dir != t.is_dir {
        return Err(io::Error::other(format!(
            "its source is {}a directory",
            if src_dir { "" } else { "not " }
        )));
    }
    if m.is_bound(src.as_fd(), target.as_fd())? {
        return Ok(());
    }
    m.bind_ro(src.as_fd(), target.as_fd())?;
    r.done.push(format!("bound {at}"));
    Ok(())
}

/// `parent/name` is a directory: made when missing, and whatever else stands there
/// displaced first. True when it was made here.
fn ensure_dir(parent: &OwnedFd, name: &str, at: &str, r: &mut Report) -> io::Result<bool> {
    match fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Directory => return Ok(false),
        Ok(st) => displace(parent, name, at, FileType::from_raw_mode(st.st_mode), r)?,
        Err(Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    // 0700 until the caller sets its owner and mode.
    match fs::mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) => {}
        // Made by someone else since the stat: theirs, not ours.
        Err(Errno::EXIST) => return Ok(false),
        Err(e) => return Err(e.into()),
    }
    r.done.push(format!("made {at}/"));
    Ok(true)
}

/// `parent/name` is a directory or a regular file, as the target wants: one that already
/// is stays as it is, under the bind; one of another type is displaced; a missing one is
/// made, empty, owned by the home's owner.
fn ensure_target(
    parent: &OwnedFd,
    name: &str,
    is_dir: bool,
    (uid, gid): (Uid, Gid),
    at: &str,
    r: &mut Report,
) -> io::Result<()> {
    let want = if is_dir {
        FileType::Directory
    } else {
        FileType::RegularFile
    };
    match fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) == want => return Ok(()),
        Ok(st) => displace(parent, name, at, FileType::from_raw_mode(st.st_mode), r)?,
        Err(Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    let made = if is_dir {
        fs::mkdirat(parent, name, Mode::from_raw_mode(0o755))?;
        open_dir(parent, name)?
    } else {
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        fs::openat(parent, name, flags, Mode::from_raw_mode(0o644))?
    };
    fs::fchown(&made, Some(uid), Some(gid))?;
    r.done
        .push(format!("made {at}{}", if is_dir { "/" } else { "" }));
    Ok(())
}

/// Rename `parent/name` aside to the first free `<name>.aios-displaced-<n>`, never over
/// anything (`RENAME_NOREPLACE`), and report it. Once every numbered name is taken, which
/// only someone blocking the displacement does, the name gets 128 random bits instead
/// (`<name>.aios-displaced-<32 hex digits>`): the user owns the directory, but can't
/// create a name nobody knows yet, so a planted path can't stay in place (code scanning
/// alert #80).
fn displace(
    parent: &OwnedFd,
    name: &str,
    at: &str,
    was: FileType,
    r: &mut Report,
) -> io::Result<()> {
    let numbered = (1..=MAX_DISPLACED).map(|n| Ok(format!("{name}.aios-displaced-{n}")));
    let random =
        (0..RANDOM_TRIES).map(|_| random_suffix().map(|x| format!("{name}.aios-displaced-{x}")));
    for to in numbered.chain(random) {
        let to = to?;
        match fs::renameat_with(parent, name, parent, &to, RenameFlags::NOREPLACE) {
            Ok(()) => {
                r.displaced
                    .push(format!("{at} ({}) moved to {to}", kind(was)));
                return Ok(());
            }
            Err(Errno::EXIST) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(io::Error::other(format!(
        "{MAX_DISPLACED} numbered and {RANDOM_TRIES} random displaced names are all taken"
    )))
}

/// 128 bits from the kernel's random pool, as 32 lowercase hex digits.
fn random_suffix() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    let mut filled = 0;
    while filled < bytes.len() {
        match rustix::rand::getrandom(&mut bytes[filled..], rustix::rand::GetRandomFlags::empty()) {
            Ok(n) => filled += n,
            Err(Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn kind(t: FileType) -> &'static str {
    match t {
        FileType::Symlink => "a symlink",
        FileType::RegularFile => "a file",
        FileType::Directory => "a directory",
        FileType::Fifo => "a FIFO",
        FileType::Socket => "a socket",
        FileType::CharacterDevice | FileType::BlockDevice => "a device",
        _ => "something else",
    }
}

/// Each target that is not a read-only bind of its source, with why (`aios status`).
/// Changes nothing.
pub fn check_all(roots: &Roots, targets: &[Target], m: &dyn Mounter) -> Vec<(String, String)> {
    sorted(targets)
        .into_iter()
        .filter_map(|t| match check_one(roots, t, m) {
            Ok(true) => None,
            Ok(false) => Some((shown(roots, t), "not bound".to_string())),
            Err(e) => Some((shown(roots, t), e.to_string())),
        })
        .collect()
}

/// The `home` lines of `aios status`: each target `check_all` found not bound, or why
/// none could be checked. Every path is escaped: a file name can't forge a line.
pub fn render_check(check: &Result<Vec<(String, String)>, String>) -> String {
    use crate::runner::escape_unprintable as esc;
    match check {
        Ok(problems) if problems.is_empty() => {
            "home:    every managed path is bound read-only\n".to_string()
        }
        Ok(problems) => {
            let mut out = String::from("home (see journalctl -u aios-home):\n");
            for (target, why) in problems {
                out.push_str(&format!("  ! {}: {}\n", esc(target), esc(why)));
            }
            out
        }
        Err(e) => format!("home:    unknown ({})\n", esc(e)),
    }
}

fn check_one(roots: &Roots, t: &Target, m: &dyn Mounter) -> io::Result<bool> {
    let home = open_dir(open_root(&roots.home)?, &t.user)?;
    let target = open_path(&home, &t.rel)?;
    let src = open_path(open_root(&roots.sources)?, &format!("{}/{}", t.user, t.rel))?;
    m.is_bound(src.as_fd(), target.as_fd())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::{HashMap, HashSet};
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::path::Path;

    type Id = (u64, u64);

    fn id(fd: BorrowedFd<'_>) -> Id {
        let st = fs::fstat(fd).unwrap();
        (st.st_dev, st.st_ino)
    }

    /// Mounts as a record keyed by inode: a pinned directory and a bound target are
    /// "mount roots"; a target is bound when it maps to its source's inode.
    #[derive(Default)]
    struct Fake {
        pins: RefCell<HashSet<Id>>,
        binds: RefCell<HashMap<Id, Id>>,
        calls: RefCell<usize>,
        refuse: bool,
    }

    impl Mounter for Fake {
        fn is_mount_root(&self, fd: BorrowedFd<'_>) -> io::Result<bool> {
            let i = id(fd);
            Ok(self.pins.borrow().contains(&i) || self.binds.borrow().contains_key(&i))
        }
        fn pin(&self, parent: BorrowedFd<'_>, name: &str) -> io::Result<()> {
            let d = fs::openat2(parent, name, OFlags::PATH, Mode::empty(), RESOLVE)?;
            *self.calls.borrow_mut() += 1;
            self.pins.borrow_mut().insert(id(d.as_fd()));
            Ok(())
        }
        fn is_bound(&self, src: BorrowedFd<'_>, target: BorrowedFd<'_>) -> io::Result<bool> {
            Ok(self.binds.borrow().get(&id(target)) == Some(&id(src)))
        }
        fn bind_ro(&self, src: BorrowedFd<'_>, target: BorrowedFd<'_>) -> io::Result<()> {
            if self.refuse {
                return Err(Errno::PERM.into());
            }
            *self.calls.borrow_mut() += 1;
            self.binds.borrow_mut().insert(id(target), id(src));
            Ok(())
        }
    }

    const LIST: &str = "# Written by aios. Do not edit.\n\
        /home/u/.config/autostart/\n\
        /home/u/.ssh/authorized_keys\n\
        /home/u/.zshrc\n";

    /// A home `u` with nothing in it, the three sources, and a file outside both.
    fn tree() -> (tempfile::TempDir, Roots) {
        let d = tempfile::tempdir().unwrap();
        let roots = Roots {
            home: d.path().join("home"),
            sources: d.path().join("etc-aios-home"),
        };
        std::fs::create_dir_all(roots.home.join("u")).unwrap();
        let src = roots.sources.join("u");
        std::fs::create_dir_all(src.join(".config/autostart")).unwrap();
        std::fs::create_dir_all(src.join(".ssh")).unwrap();
        std::fs::write(src.join(".ssh/authorized_keys"), "").unwrap();
        std::fs::write(src.join(".zshrc"), "# managed\n").unwrap();
        std::fs::create_dir_all(d.path().join("elsewhere")).unwrap();
        std::fs::write(d.path().join("elsewhere/victim"), "victim\n").unwrap();
        (d, roots)
    }

    fn targets() -> Vec<Target> {
        parse_targets(LIST).unwrap()
    }

    fn home(roots: &Roots) -> PathBuf {
        roots.home.join("u")
    }

    fn mode(p: &Path) -> u32 {
        std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
    }

    fn path_id(p: &Path) -> Id {
        let m = std::fs::symlink_metadata(p).unwrap();
        (m.dev(), m.ino())
    }

    #[test]
    fn targets_are_read_from_sentinels_home_binds_list() {
        let t = |rel: &str, is_dir| Target {
            user: "u".into(),
            rel: rel.into(),
            is_dir,
        };
        assert_eq!(
            targets(),
            vec![
                t(".config/autostart", true),
                t(".ssh/authorized_keys", false),
                t(".zshrc", false)
            ]
        );
        for bad in [
            "/etc/x\n",
            "/home/u\n",
            "/home/u/\n",
            "/home/u/../x\n",
            "/home/u/a//b\n",
            "/home//x\n",
            "/home/u/x//\n",
        ] {
            assert!(parse_targets(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn missing_targets_and_parents_are_made_owned_by_the_home_owner_and_bound() {
        let (_d, roots) = tree();
        let m = Fake::default();
        let r = bind_all(&roots, &targets(), &m);
        assert!(r.failed.is_empty(), "{:?}", r.failed);
        assert!(r.displaced.is_empty(), "{:?}", r.displaced);
        let h = home(&roots);
        assert_eq!(mode(&h.join(".ssh")), 0o700);
        assert_eq!(mode(&h.join(".config")), 0o755);
        assert!(h.join(".config/autostart").is_dir());
        assert_eq!(std::fs::read(h.join(".ssh/authorized_keys")).unwrap(), b"");
        assert!(h.join(".zshrc").is_file());
        let owner = std::fs::metadata(&h).unwrap().uid();
        assert_eq!(
            std::fs::metadata(h.join(".ssh/authorized_keys"))
                .unwrap()
                .uid(),
            owner
        );
        let pins = m.pins.borrow();
        assert!(pins.contains(&path_id(&h.join(".ssh"))));
        assert!(pins.contains(&path_id(&h.join(".config"))));
        assert_eq!(pins.len(), 2, "the home and the targets are not pinned");
        let binds = m.binds.borrow();
        for rel in [".config/autostart", ".ssh/authorized_keys", ".zshrc"] {
            assert_eq!(
                binds.get(&path_id(&h.join(rel))),
                Some(&path_id(&roots.sources.join("u").join(rel))),
                "{rel}"
            );
        }
    }

    #[test]
    fn a_symlink_planted_at_a_target_is_displaced_not_followed() {
        let (d, roots) = tree();
        let h = home(&roots);
        std::fs::create_dir(h.join(".ssh")).unwrap();
        let victim = d.path().join("elsewhere/victim");
        std::os::unix::fs::symlink(&victim, h.join(".ssh/authorized_keys")).unwrap();
        let m = Fake::default();
        let r = bind_all(&roots, &targets(), &m);
        assert!(r.failed.is_empty(), "{:?}", r.failed);
        assert_eq!(r.displaced.len(), 1, "{:?}", r.displaced);
        let aside = h.join(".ssh/authorized_keys.aios-displaced-1");
        assert_eq!(
            std::fs::read_link(&aside).unwrap(),
            victim,
            "kept as evidence"
        );
        assert!(std::fs::symlink_metadata(h.join(".ssh/authorized_keys"))
            .unwrap()
            .is_file());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim\n");
        assert!(
            !m.binds.borrow().contains_key(&path_id(&victim)),
            "nothing bound where it pointed"
        );
    }

    #[test]
    fn a_symlink_planted_at_a_parent_is_displaced_and_the_directory_made() {
        let (d, roots) = tree();
        let h = home(&roots);
        let away = d.path().join("elsewhere");
        std::os::unix::fs::symlink(&away, h.join(".ssh")).unwrap();
        let m = Fake::default();
        let r = bind_all(&roots, &targets(), &m);
        assert!(r.failed.is_empty(), "{:?}", r.failed);
        assert_eq!(
            std::fs::read_link(h.join(".ssh.aios-displaced-1")).unwrap(),
            away
        );
        assert!(std::fs::symlink_metadata(h.join(".ssh")).unwrap().is_dir());
        assert!(
            !away.join("authorized_keys").exists(),
            "nothing made where it pointed"
        );
        assert!(m.pins.borrow().contains(&path_id(&h.join(".ssh"))));
    }

    #[test]
    fn a_fifo_or_an_object_of_the_wrong_type_is_displaced_without_blocking() {
        let (_d, roots) = tree();
        let h = home(&roots);
        fs::mknodat(
            CWD,
            h.join(".zshrc"),
            FileType::Fifo,
            Mode::from_raw_mode(0o644),
            0,
        )
        .unwrap();
        std::fs::create_dir(h.join(".config")).unwrap();
        std::fs::write(h.join(".config/autostart"), "not a dir").unwrap();
        let r = bind_all(&roots, &targets(), &Fake::default());
        assert!(r.failed.is_empty(), "{:?}", r.failed);
        assert_eq!(r.displaced.len(), 2, "{:?}", r.displaced);
        assert!(std::fs::symlink_metadata(h.join(".zshrc.aios-displaced-1"))
            .unwrap()
            .file_type()
            .is_fifo());
        assert!(h.join(".zshrc").is_file());
        assert!(h.join(".config/autostart").is_dir());
    }

    #[test]
    fn a_taken_displaced_name_is_skipped_not_overwritten() {
        let (d, roots) = tree();
        let h = home(&roots);
        std::fs::write(h.join(".zshrc.aios-displaced-1"), "old").unwrap();
        std::os::unix::fs::symlink(d.path().join("elsewhere/victim"), h.join(".zshrc")).unwrap();
        let r = bind_all(&roots, &targets(), &Fake::default());
        assert!(r.failed.is_empty(), "{:?}", r.failed);
        assert_eq!(
            std::fs::read_to_string(h.join(".zshrc.aios-displaced-1")).unwrap(),
            "old"
        );
        assert!(std::fs::read_link(h.join(".zshrc.aios-displaced-2")).is_ok());
    }

    /// Code scanning alert #80: a user who pre-creates every numbered name can't keep a
    /// planted symlink at a target. It goes to an unguessable name instead, and the bind
    /// is made.
    #[test]
    fn every_numbered_name_taken_still_displaces_and_binds() {
        let (d, roots) = tree();
        let h = home(&roots);
        for n in 1..=MAX_DISPLACED {
            std::fs::write(h.join(format!(".zshrc.aios-displaced-{n}")), "taken").unwrap();
        }
        std::os::unix::fs::symlink(d.path().join("elsewhere/victim"), h.join(".zshrc")).unwrap();
        let m = Fake::default();
        let r = bind_all(&roots, &targets(), &m);
        assert!(r.failed.is_empty(), "{:?}", r.failed);
        assert!(
            h.join(".zshrc").is_file(),
            "the target is a plain file again"
        );
        assert!(m.binds.borrow().contains_key(&path_id(&h.join(".zshrc"))));
        let random: Vec<_> = std::fs::read_dir(&h)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| {
                n.strip_prefix(".zshrc.aios-displaced-")
                    .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            })
            .collect();
        assert_eq!(random.len(), 1, "{random:?}");
        assert!(
            std::fs::read_link(h.join(&random[0])).is_ok(),
            "the symlink, kept"
        );
        for n in 1..=MAX_DISPLACED {
            let taken = h.join(format!(".zshrc.aios-displaced-{n}"));
            assert_eq!(std::fs::read_to_string(taken).unwrap(), "taken");
        }
    }

    #[test]
    fn a_users_own_file_at_a_target_is_kept_under_the_bind() {
        let (_d, roots) = tree();
        let h = home(&roots);
        std::fs::write(h.join(".zshrc"), "mine").unwrap();
        let m = Fake::default();
        let r = bind_all(&roots, &targets(), &m);
        assert!(r.displaced.is_empty(), "{:?}", r.displaced);
        assert_eq!(std::fs::read_to_string(h.join(".zshrc")).unwrap(), "mine");
        assert!(m.binds.borrow().contains_key(&path_id(&h.join(".zshrc"))));
    }

    #[test]
    fn a_second_run_changes_nothing() {
        let (_d, roots) = tree();
        let m = Fake::default();
        let first = bind_all(&roots, &targets(), &m);
        assert!(!first.done.is_empty());
        let calls = *m.calls.borrow();
        let second = bind_all(&roots, &targets(), &m);
        assert!(second.done.is_empty(), "{:?}", second.done);
        assert!(second.displaced.is_empty() && second.failed.is_empty());
        assert_eq!(*m.calls.borrow(), calls, "no mount made twice");
    }

    /// A parent the user already has keeps its mode, only ever narrowed to `0755`
    /// (`0700` under `~/.ssh`): a private `.config` is not opened up at every boot
    /// (code scanning alert #86).
    #[test]
    fn an_existing_parent_is_never_opened_up() {
        let (_d, roots) = tree();
        let h = home(&roots);
        let set = |rel: &str, m: u32| {
            std::fs::create_dir_all(h.join(rel)).unwrap();
            std::fs::set_permissions(h.join(rel), std::fs::Permissions::from_mode(m)).unwrap();
        };
        set(".config", 0o700);
        set(".ssh", 0o775);
        let r = bind_all(&roots, &targets(), &Fake::default());
        assert!(r.failed.is_empty(), "{:?}", r.failed);
        assert_eq!(mode(&h.join(".config")), 0o700, "kept private");
        assert_eq!(mode(&h.join(".ssh")), 0o700, "narrowed, never widened");
        set(".config", 0o777);
        let r = bind_all(&roots, &targets(), &Fake::default());
        assert!(r.failed.is_empty(), "{:?}", r.failed);
        assert_eq!(mode(&h.join(".config")), 0o755, "no write for others");
    }

    #[test]
    fn a_failed_bind_is_reported_and_the_rest_still_run() {
        let (_d, roots) = tree();
        let m = Fake {
            refuse: true,
            ..Fake::default()
        };
        let r = bind_all(&roots, &targets(), &m);
        let failed: Vec<&str> = r.failed.iter().map(|(t, _)| t.as_str()).collect();
        assert_eq!(failed.len(), 3, "{failed:?}");
        assert!(failed[2].ends_with("/u/.zshrc"), "{failed:?}");
        assert!(
            home(&roots).join(".zshrc").is_file(),
            "the last target was still walked"
        );
    }

    const REAL_CHILD: &str = "AIOS_HOME_REAL_MOUNTS_CHILD";

    /// The kernel's mounts, in a user and mount namespace of the test's own (`unshare
    /// -Urm`, so nothing reaches the host): each target is a read-only bind of its
    /// source, a pinned parent cannot be renamed, a planted symlink is displaced and
    /// nothing is mounted where it pointed, and a second run makes no mount. Skipped where
    /// unprivileged user namespaces are not allowed.
    #[test]
    fn real_mounts_bind_read_only_and_pin() {
        if std::env::var_os(REAL_CHILD).is_some() {
            return real_mounts_child();
        }
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new("unshare")
            .args(["-Urm", "--propagation", "private"])
            .arg(exe)
            .args([
                "--exact",
                "home::tests::real_mounts_bind_read_only_and_pin",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(REAL_CHILD, "1")
            .output();
        let Ok(out) = out else {
            eprintln!("skipped: no unshare(1)");
            return;
        };
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if text.starts_with("unshare: ") {
            eprintln!("skipped: {text}");
            return;
        }
        assert!(out.status.success(), "{text}");
        assert!(text.contains("REAL MOUNTS OK"), "{text}");
    }

    fn real_mounts_child() {
        let (d, roots) = tree();
        // /home is shared on a booted system: a pin made under it must still be private.
        let top = open_root(d.path()).unwrap();
        move_onto(clone_tree(top.as_fd()).unwrap(), top.as_fd()).unwrap();
        let top = open_root(d.path()).unwrap();
        mount_setattr(top.as_fd(), 0, MS_SHARED).unwrap();
        let h = home(&roots);
        std::fs::create_dir(h.join(".ssh")).unwrap();
        let victim = d.path().join("elsewhere/victim");
        std::os::unix::fs::symlink(&victim, h.join(".ssh/authorized_keys")).unwrap();
        let m = RealMounter;
        let r = bind_all(&roots, &targets(), &m);
        assert!(r.failed.is_empty(), "{:?}", r.failed);
        assert_eq!(r.displaced.len(), 1, "{:?}", r.displaced);
        assert_eq!(check_all(&roots, &targets(), &m), vec![]);
        let erofs = |e: std::io::Error| e.raw_os_error() == Some(Errno::ROFS.raw_os_error());
        assert!(erofs(std::fs::write(h.join(".zshrc"), "x").unwrap_err()));
        assert_eq!(
            std::fs::read_to_string(h.join(".zshrc")).unwrap(),
            "# managed\n"
        );
        assert!(erofs(
            std::fs::write(h.join(".config/autostart/x.desktop"), "").unwrap_err()
        ));
        assert!(erofs(
            std::fs::write(h.join(".ssh/authorized_keys"), "key").unwrap_err()
        ));
        let busy = std::fs::rename(h.join(".ssh"), h.join(".ssh-moved")).unwrap_err();
        assert_eq!(
            busy.raw_os_error(),
            Some(Errno::BUSY.raw_os_error()),
            "{busy}"
        );
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim\n");
        let mounts = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        let victim_s = victim.to_str().unwrap();
        assert!(
            !mounts.contains(victim_s),
            "a mount on {victim_s}:\n{mounts}"
        );
        // Each target and pin is mounted once, the pins private (no `shared:` tag).
        for rel in [
            ".ssh",
            ".config",
            ".ssh/authorized_keys",
            ".zshrc",
            ".config/autostart",
        ] {
            let p = h.join(rel);
            let p = p.to_str().unwrap();
            let lines: Vec<&str> = mounts
                .lines()
                .filter(|l| l.split(' ').nth(4) == Some(p))
                .collect();
            assert_eq!(lines.len(), 1, "{p}: {lines:?}");
            if matches!(rel, ".ssh" | ".config") {
                assert!(!lines[0].contains(" shared:"), "a shared pin: {}", lines[0]);
            }
        }
        let again = bind_all(&roots, &targets(), &m);
        assert!(
            again.done.is_empty() && again.displaced.is_empty() && again.failed.is_empty(),
            "{again:?}"
        );
        println!("REAL MOUNTS OK");
    }

    #[test]
    fn status_shows_each_target_not_bound_escaped() {
        assert_eq!(
            render_check(&Ok(vec![])),
            "home:    every managed path is bound read-only\n"
        );
        assert_eq!(
            render_check(&Ok(vec![(
                "/home/u/.zshrc\x1b[2J".to_string(),
                "not bound".to_string()
            )])),
            "home (see journalctl -u aios-home):\n  ! /home/u/.zshrc\\u{1b}[2J: not bound\n"
        );
        assert_eq!(
            render_check(&Err("cannot read x".to_string())),
            "home:    unknown (cannot read x)\n"
        );
    }

    #[test]
    fn check_lists_each_target_that_is_not_bound() {
        let (_d, roots) = tree();
        let m = Fake::default();
        assert_eq!(check_all(&roots, &targets(), &m).len(), 3);
        bind_all(&roots, &targets(), &m);
        assert_eq!(check_all(&roots, &targets(), &m), vec![]);
    }
}
