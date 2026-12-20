//! The inodes the file guard marks (S5 §1.4), by filesystem identity.
//!
//! The 7.3 verifier refuses `bpf_inode_storage_get` on the dentries a path
//! walk reaches (S5 §1 spike row c), so the marks live in `GUARD_IDS`, a
//! hash keyed by each inode's `FileId`, which the kernel's walk computes at
//! every level with plain CO-RE reads. Every hardlink, bind mount and mount
//! namespace reaches the same inode, and so the same entry. A `FileId`
//! names an inode only while the inode lives -- a freed inode number goes
//! to the next new file -- so every marked inode is held open (`HeldMarks`)
//! for as long as the daemon runs. The cgroup guard (S5 §1.5) marks the
//! daemon's cgroup the same way.

use std::collections::BTreeMap;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use sentinel_common::wire::{
    DAEMON_SLICE, GM_ANCESTOR, GM_CG, GM_CG_ANCESTOR, GM_CG_CTL, GM_CG_SELF, GM_GUARD,
};

pub use sentinel_common::wire::FileId;

/// How deep below a guarded directory entries are marked one by one. The
/// pin directory is two levels deep (`maps/X`, `links/X`). Deeper entries
/// are still guarded through their ancestors; only an old hardlink to one
/// of them would go unseen.
pub const MARK_DEPTH: usize = 2;

/// Every inode the file guard marks for these directories: each directory
/// and every entry up to `MARK_DEPTH` below it get `GM_GUARD` (files are
/// marked themselves, so an old hardlink elsewhere still reaches a mark);
/// each ancestor up to `/` gets `GM_ANCESTOR` (a mount over it alerts).
/// Symlinks are skipped; missing directories are created. One entry per
/// path, its bits OR-ed.
pub fn guard_targets(dirs: &[PathBuf]) -> io::Result<Vec<(PathBuf, u32)>> {
    let mut out: BTreeMap<PathBuf, u32> = BTreeMap::new();
    for d in dirs {
        std::fs::create_dir_all(d)?;
        let d = std::fs::canonicalize(d)?;
        collect(&d, 0, &mut out)?;
        let mut a = d.parent();
        while let Some(p) = a {
            *out.entry(p.to_path_buf()).or_insert(0) |= GM_ANCESTOR;
            a = p.parent();
        }
    }
    Ok(out.into_iter().collect())
}

fn collect(p: &Path, depth: usize, out: &mut BTreeMap<PathBuf, u32>) -> io::Result<()> {
    *out.entry(p.to_path_buf()).or_insert(0) |= GM_GUARD;
    if depth == MARK_DEPTH {
        return Ok(());
    }
    for ent in std::fs::read_dir(p)? {
        let ent = ent?;
        let ft = ent.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            collect(&ent.path(), depth + 1, out)?;
        } else {
            *out.entry(ent.path()).or_insert(0) |= GM_GUARD;
        }
    }
    Ok(())
}

/// The cgroup directories the cgroup guard marks (S5 §1.5): the daemon's
/// own (`rel`, its cgroup v2 path as `/proc/self/cgroup` gives it) gets
/// `GM_CG_SELF`, and so does its parent when that is `DAEMON_SLICE`, the
/// slice production runs it in alone; every other ancestor up to and
/// including `root` (the cgroup2 mount) gets `GM_CG_ANCESTOR`. Empty in the
/// root cgroup, whose files every service writes, and for a path that is
/// not plainly below the root (a cgroup namespace shows a cgroup outside it
/// as `/../x`): joined to the root it would name a directory that is no
/// cgroup at all.
pub fn cgroup_targets(root: &Path, rel: &str) -> Vec<(PathBuf, u32)> {
    let rel = rel.trim_matches('/');
    if rel.is_empty()
        || rel
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return Vec::new();
    }
    let own = root.join(rel);
    let mut out = vec![(own.clone(), GM_CG_SELF)];
    let mut cur = own.parent();
    while let Some(p) = cur {
        let slice = out.len() == 1 && p != root && p.file_name() == Some(DAEMON_SLICE.as_ref());
        out.push((
            p.to_path_buf(),
            if slice { GM_CG_SELF } else { GM_CG_ANCESTOR },
        ));
        if p == root {
            break;
        }
        cur = p.parent();
    }
    out
}

/// The files the cgroup guard marks by their own identity (S5 §1.5), for
/// the directories `cgroup_targets` gave: every file in a `GM_CG_SELF` one
/// (the daemon's cgroup, its slice), and `cgroup.kill` and `cgroup.freeze`
/// of each other ancestor that has them, each `GM_CG_SELF`, and those two
/// `GM_CG_CTL` as well. Reached by a handle, a file is no name under a
/// marked directory; and clone3(`CLONE_INTO_CGROUP`)'s permission check
/// names a `cgroup.procs` by its inode alone. Child cgroups are left to
/// their directory's mark. An error when a `GM_CG_SELF` cgroup cannot be
/// listed.
pub fn cgroup_files(dirs: &[(PathBuf, u32)]) -> io::Result<Vec<(PathBuf, u32)>> {
    let marked = |p: PathBuf| {
        let ctl = matches!(
            p.file_name().and_then(|n| n.to_str()),
            Some("cgroup.kill" | "cgroup.freeze")
        );
        (p, GM_CG_SELF | if ctl { GM_CG_CTL } else { 0 })
    };
    let mut out = Vec::new();
    for (dir, bits) in dirs {
        if bits & GM_CG_SELF != 0 {
            let mut files = Vec::new();
            for ent in std::fs::read_dir(dir)? {
                let ent = ent?;
                if ent.file_type()?.is_file() {
                    files.push(ent.path());
                }
            }
            files.sort();
            out.extend(files.into_iter().map(marked));
        } else if bits & GM_CG_ANCESTOR != 0 {
            for name in ["cgroup.kill", "cgroup.freeze"] {
                let p = dir.join(name);
                if p.is_file() {
                    out.push(marked(p));
                }
            }
        }
    }
    Ok(out)
}

/// The `GUARD_IDS` updates that take the cgroup guard's bits off every
/// inode no longer among `keep` (S5 §1.5): a restarted daemon's cgroup is a
/// new directory with new files, and the previous one's entries would fill
/// the map. Each such entry keeps its other bits; `0` means remove it.
pub fn stale_cgroup_marks(entries: &[(FileId, u32)], keep: &[FileId]) -> Vec<(FileId, u32)> {
    entries
        .iter()
        .filter(|(id, m)| m & GM_CG != 0 && !keep.contains(id))
        .map(|(id, m)| (*id, m & !GM_CG))
        .collect()
}

/// Where marks go, keyed by an fd to the inode.
pub trait MarkSink {
    /// The marks the inode carries now (0 for none).
    fn marks(&mut self, fd: BorrowedFd<'_>) -> io::Result<u32>;
    fn set_marks(&mut self, fd: BorrowedFd<'_>, marks: u32) -> io::Result<()>;
    /// Take the inode's entry away (none there is no error).
    fn clear_marks(&mut self, fd: BorrowedFd<'_>) -> io::Result<()>;
}

/// A `GUARD_IDS` key: aya's `Pod` is a foreign trait, and so is `FileId`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub struct FileIdKey(pub FileId);
// SAFETY: FileId is repr(C), Copy and has no padding (u32, u32, u64, u64):
// the kernel hashes and compares the key byte for byte.
unsafe impl aya::Pod for FileIdKey {}

/// `GUARD_IDS` itself: the key of an fd is the `FileId` of its inode, as
/// the kernel computes it from the same inode (not on overlayfs: S5 §1
/// spike row f).
impl<T: std::borrow::BorrowMut<aya::maps::MapData>> MarkSink
    for aya::maps::HashMap<T, FileIdKey, u32>
{
    fn marks(&mut self, fd: BorrowedFd<'_>) -> io::Result<u32> {
        let key = FileIdKey(crate::fileid::of_fd(fd)?);
        match self.get(&key, 0) {
            Ok(v) => Ok(v),
            Err(aya::maps::MapError::KeyNotFound) => Ok(0),
            Err(e) => Err(io::Error::other(e.to_string())),
        }
    }
    fn set_marks(&mut self, fd: BorrowedFd<'_>, marks: u32) -> io::Result<()> {
        let key = FileIdKey(crate::fileid::of_fd(fd)?);
        self.insert(&key, &marks, 0)
            .map_err(|e| io::Error::other(format!("GUARD_IDS: {e}")))
    }
    fn clear_marks(&mut self, fd: BorrowedFd<'_>) -> io::Result<()> {
        let key = FileIdKey(crate::fileid::of_fd(fd)?);
        match self.remove(&key) {
            Ok(()) | Err(aya::maps::MapError::KeyNotFound) => Ok(()),
            Err(e) => Err(io::Error::other(format!("GUARD_IDS: {e}"))),
        }
    }
}

/// An fd per marked inode. A `FileId` keeps naming the inode only while the
/// inode exists; these fds keep every marked inode -- and so its number,
/// which would otherwise go to the next file made there -- alive with the
/// daemon.
#[derive(Debug, Default)]
pub struct HeldMarks {
    held: Vec<(PathBuf, OwnedFd)>,
}

impl HeldMarks {
    pub fn len(&self) -> usize {
        self.held.len()
    }
    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// Move out the fds held for entries directly in `dir`, which is
    /// recognised by its identity, not by how its path is spelled: the alert
    /// store's files, which the store's marker lets go of when the store
    /// deletes them (code scanning alert #106).
    pub fn take_in(&mut self, dir: &Path) -> HeldMarks {
        let Ok(want) = crate::fileid::of_path(dir) else {
            return HeldMarks::default();
        };
        let in_dir = |p: &Path| {
            p.parent()
                .is_some_and(|d| crate::fileid::of_path(d).is_ok_and(|id| id == want))
        };
        let (taken, kept) = std::mem::take(&mut self.held)
            .into_iter()
            .partition(|(p, _)| in_dir(p));
        self.held = kept;
        HeldMarks { held: taken }
    }
}

/// An O_PATH fd to `path` itself (a symlink is not followed).
pub fn open_marked(path: &Path) -> io::Result<OwnedFd> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    Ok(f.into())
}

/// OR `bits` into the marks of the inode `fd` refers to, and hold `fd`.
pub fn mark_held(
    sink: &mut dyn MarkSink,
    path: PathBuf,
    fd: OwnedFd,
    bits: u32,
    held: &mut HeldMarks,
) -> io::Result<()> {
    let m = sink.marks(fd.as_fd())?;
    sink.set_marks(fd.as_fd(), m | bits)?;
    held.held.push((path, fd));
    Ok(())
}

/// Take `bits` off the inode `fd` refers to and, once no mark is left, its
/// entry and every fd `held` holds to it; returns how many fds (code scanning
/// alert #106). An inode a held fd keeps alive stays allocated after its last
/// name is gone, until the daemon exits, and so does its entry. An inode that
/// keeps other marks keeps its fds: they keep its `FileId` from naming the
/// next file made there.
pub fn release_held(
    sink: &mut dyn MarkSink,
    fd: BorrowedFd<'_>,
    bits: u32,
    held: &mut HeldMarks,
) -> io::Result<usize> {
    let id = crate::fileid::of_fd(fd)?;
    let left = sink.marks(fd)? & !bits;
    if left != 0 {
        sink.set_marks(fd, left)?;
        return Ok(0);
    }
    sink.clear_marks(fd)?;
    let before = held.held.len();
    held.held
        .retain(|(_, h)| crate::fileid::of_fd(h.as_fd()).map_or(true, |hid| hid != id));
    Ok(before - held.held.len())
}

/// Mark every target, OR-ing into what it carries, and hold an fd to each.
/// A target that cannot be opened or marked is a warning, not an error: one
/// unguardable file must not cost the rest.
pub fn apply(
    sink: &mut dyn MarkSink,
    targets: &[(PathBuf, u32)],
    held: &mut HeldMarks,
) -> Vec<String> {
    let mut warnings = Vec::new();
    for (path, bits) in targets {
        let fd = match open_marked(path) {
            Ok(fd) => fd,
            Err(e) => {
                warnings.push(format!("{}: {e}", path.display()));
                continue;
            }
        };
        if let Err(e) = mark_held(sink, path.clone(), fd, *bits, held) {
            warnings.push(format!("cannot mark {}: {e}", path.display()));
        }
    }
    warnings
}

/// Whether a mapping's name in `/proc/<pid>/maps` (or the target of its
/// `map_files` link) is a file that is still there: an absolute path, not a
/// memfd and not `(deleted)`. Anonymous mappings (`[heap]`, none at all)
/// and `anon_inode:` ones have no path.
pub fn mapped_name_is_file(name: &str) -> bool {
    name.starts_with('/') && !name.starts_with("/memfd:") && !name.ends_with(" (deleted)")
}

/// The paths of the mappings of a `/proc/<pid>/maps` body that are files
/// (`mapped_name_is_file`), each once, in order.
pub fn maps_paths(maps: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for line in maps.lines() {
        // address perms offset dev inode, then the name (which may hold
        // spaces) after the padding.
        let mut rest = line;
        for _ in 0..5 {
            rest = rest.trim_start();
            rest = rest.find(' ').map_or("", |i| &rest[i..]);
        }
        let name = rest.trim_start();
        if mapped_name_is_file(name) {
            let p = PathBuf::from(name);
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

/// Every regular file the process whose `/proc` directory is `proc` maps,
/// each once by `FileId`, with an O_PATH fd to it. Read through
/// `map_files`: its links open the very file mapped -- on overlayfs the
/// file underneath, which is the one whose identity the kernel sees when
/// it is opened (S5 §1 spike row f). A link that cannot be opened (no
/// CAP_SYS_ADMIN) falls back to the path `maps` names. Memfds, deleted
/// files and anything but a regular file are skipped.
pub fn mapped_files(proc: &Path) -> io::Result<Vec<(PathBuf, FileId, OwnedFd)>> {
    let mut candidates: Vec<(PathBuf, io::Result<OwnedFd>)> = Vec::new();
    match std::fs::read_dir(proc.join("map_files")) {
        Ok(entries) => {
            for e in entries {
                let link = e?.path();
                let Ok(target) = std::fs::read_link(&link) else {
                    continue;
                };
                if !mapped_name_is_file(&target.to_string_lossy()) {
                    continue;
                }
                let fd =
                    crate::fileid::open_path(&link).or_else(|_| crate::fileid::open_path(&target));
                candidates.push((target, fd));
            }
        }
        Err(_) => {
            let maps = std::fs::read_to_string(proc.join("maps"))?;
            for p in maps_paths(&maps) {
                let fd = crate::fileid::open_path(&p);
                candidates.push((p, fd));
            }
        }
    }
    let mut out: Vec<(PathBuf, FileId, OwnedFd)> = Vec::new();
    for (path, fd) in candidates {
        let Ok(fd) = fd else { continue };
        // SAFETY: fstat writes only into `st`, a zeroed plain C struct.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: a live fd and a valid out-pointer.
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0
            || st.st_mode & libc::S_IFMT != libc::S_IFREG
        {
            continue;
        }
        let Ok(id) = crate::fileid::of_fd(fd.as_fd()) else {
            continue;
        };
        if !out.iter().any(|(_, o, _)| *o == id) {
            out.push((path, id, fd));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn key(fd: BorrowedFd<'_>) -> io::Result<(u64, u64)> {
        use std::os::fd::AsRawFd;
        // SAFETY: fstat writes only into `st`, a zeroed plain C struct.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: a live fd and a valid out-pointer.
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((st.st_dev, st.st_ino))
    }

    #[derive(Default)]
    struct FakeSink {
        marks: HashMap<(u64, u64), u32>,
        refuse: bool,
    }

    impl MarkSink for FakeSink {
        fn marks(&mut self, fd: BorrowedFd<'_>) -> io::Result<u32> {
            Ok(*self.marks.get(&key(fd)?).unwrap_or(&0))
        }
        fn set_marks(&mut self, fd: BorrowedFd<'_>, marks: u32) -> io::Result<()> {
            if self.refuse {
                return Err(io::Error::other("refused"));
            }
            self.marks.insert(key(fd)?, marks);
            Ok(())
        }
        fn clear_marks(&mut self, fd: BorrowedFd<'_>) -> io::Result<()> {
            self.marks.remove(&key(fd)?);
            Ok(())
        }
    }

    /// Code scanning alert #106: a released inode loses the bits, its entry
    /// once none is left, and every fd held to it; other inodes keep theirs.
    #[test]
    fn release_takes_the_bits_and_the_held_fds_off_one_inode() {
        let d = tempfile::tempdir().unwrap();
        let (f, g) = (d.path().join("f"), d.path().join("g"));
        std::fs::write(&f, b"").unwrap();
        std::fs::write(&g, b"").unwrap();
        let mut sink = FakeSink::default();
        let mut held = HeldMarks::default();
        let targets = [
            (f.clone(), GM_GUARD),
            (g.clone(), GM_GUARD),
            (f.clone(), GM_GUARD),
        ];
        assert!(apply(&mut sink, &targets, &mut held).is_empty());
        assert_eq!(held.len(), 3);
        let file = open_marked(&f).unwrap();
        assert_eq!(
            release_held(&mut sink, file.as_fd(), GM_GUARD, &mut held).unwrap(),
            2
        );
        assert_eq!(held.len(), 1, "g's fd stays");
        assert_eq!(sink.marks.len(), 1, "f's entry is gone");
        assert_eq!(sink.marks(file.as_fd()).unwrap(), 0);
        // Another bit on the inode keeps its entry, and its fds.
        assert!(apply(&mut sink, &[(g.clone(), GM_ANCESTOR)], &mut held).is_empty());
        let gf = open_marked(&g).unwrap();
        assert_eq!(
            release_held(&mut sink, gf.as_fd(), GM_GUARD, &mut held).unwrap(),
            0
        );
        assert_eq!(sink.marks(gf.as_fd()).unwrap(), GM_ANCESTOR);
        assert_eq!(held.len(), 2, "still marked, still held");
    }

    #[test]
    fn take_in_moves_the_fds_of_one_directorys_entries() {
        let d = tempfile::tempdir().unwrap();
        let store = d.path().join("store");
        std::fs::create_dir(&store).unwrap();
        std::fs::write(store.join("a"), b"").unwrap();
        std::fs::write(d.path().join("b"), b"").unwrap();
        let mut sink = FakeSink::default();
        let mut held = HeldMarks::default();
        let targets = [
            (store.clone(), GM_GUARD),
            (store.join("a"), GM_GUARD),
            (d.path().join("b"), GM_GUARD),
        ];
        assert!(apply(&mut sink, &targets, &mut held).is_empty());
        // Spelled another way, the same directory.
        let taken = held.take_in(&d.path().join("store/../store"));
        assert_eq!((taken.len(), held.len()), (1, 2));
    }

    #[test]
    fn a_guarded_dir_its_entries_two_deep_and_its_ancestors_are_targets() {
        let d = tempfile::tempdir().unwrap();
        let g = d.path().join("g");
        std::fs::create_dir_all(g.join("sub/deeper")).unwrap();
        std::fs::write(g.join("f"), b"").unwrap();
        std::fs::write(g.join("sub/f2"), b"").unwrap();
        std::fs::write(g.join("sub/deeper/f3"), b"").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", g.join("l")).unwrap();
        let t: std::collections::BTreeMap<PathBuf, u32> = guard_targets(std::slice::from_ref(&g))
            .unwrap()
            .into_iter()
            .collect();
        let g = std::fs::canonicalize(&g).unwrap();
        assert_eq!(t[&g], GM_GUARD);
        assert_eq!(t[&g.join("f")], GM_GUARD);
        assert_eq!(t[&g.join("sub")], GM_GUARD);
        assert_eq!(t[&g.join("sub/f2")], GM_GUARD);
        assert_eq!(t[&g.join("sub/deeper")], GM_GUARD);
        assert!(
            !t.contains_key(&g.join("sub/deeper/f3")),
            "deeper than MARK_DEPTH"
        );
        assert!(!t.contains_key(&g.join("l")), "symlinks are not marked");
        assert_eq!(t[g.parent().unwrap()], GM_ANCESTOR);
        assert_eq!(t[Path::new("/")], GM_ANCESTOR);
    }

    #[test]
    fn a_missing_guarded_dir_is_created() {
        let d = tempfile::tempdir().unwrap();
        let g = d.path().join("a/b");
        let t = guard_targets(std::slice::from_ref(&g)).unwrap();
        assert!(g.is_dir());
        assert!(t.contains(&(std::fs::canonicalize(&g).unwrap(), GM_GUARD)));
    }

    #[test]
    fn a_guarded_dir_inside_another_keeps_both_marks() {
        let d = tempfile::tempdir().unwrap();
        let outer = d.path().join("outer");
        let inner = outer.join("inner");
        std::fs::create_dir_all(&inner).unwrap();
        let t: std::collections::BTreeMap<PathBuf, u32> = guard_targets(&[outer.clone(), inner])
            .unwrap()
            .into_iter()
            .collect();
        let outer = std::fs::canonicalize(&outer).unwrap();
        assert_eq!(t[&outer], GM_GUARD | GM_ANCESTOR);
    }

    #[test]
    fn apply_ors_into_existing_marks_and_holds_an_fd_per_target() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("f");
        std::fs::write(&f, b"").unwrap();
        let mut sink = FakeSink::default();
        let mut held = HeldMarks::default();
        let w = apply(
            &mut sink,
            &[(f.clone(), GM_GUARD), (d.path().join("missing"), GM_GUARD)],
            &mut held,
        );
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("missing"), "{w:?}");
        assert_eq!(held.len(), 1);
        assert!(apply(&mut sink, &[(f.clone(), GM_ANCESTOR)], &mut held).is_empty());
        assert_eq!(
            sink.marks.values().copied().collect::<Vec<_>>(),
            vec![GM_GUARD | GM_ANCESTOR]
        );
        assert_eq!(held.len(), 2);
    }

    #[test]
    fn a_target_the_sink_refuses_is_a_warning_and_is_not_held() {
        let d = tempfile::tempdir().unwrap();
        let mut sink = FakeSink {
            refuse: true,
            ..FakeSink::default()
        };
        let mut held = HeldMarks::default();
        let w = apply(&mut sink, &[(d.path().to_path_buf(), GM_GUARD)], &mut held);
        assert_eq!(w.len(), 1);
        assert!(held.is_empty());
    }

    #[test]
    fn a_symlink_target_marks_the_link_itself_never_what_it_names() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("f");
        std::fs::write(&f, b"").unwrap();
        let l = d.path().join("l");
        std::os::unix::fs::symlink(&f, &l).unwrap();
        let mut sink = FakeSink::default();
        let mut held = HeldMarks::default();
        assert!(apply(&mut sink, &[(l, GM_GUARD)], &mut held).is_empty());
        let file = std::fs::File::open(&f).unwrap();
        use std::os::fd::AsFd;
        assert_eq!(sink.marks(file.as_fd()).unwrap(), 0);
    }

    #[test]
    fn the_paths_of_a_maps_body_are_its_regular_mappings() {
        let maps = "\
55d0c0a00000-55d0c0a28000 r--p 00000000 00:1a 2345   /usr/lib/systemd/systemd
55d0c0a28000-55d0c0b00000 r-xp 00028000 00:1a 2345   /usr/lib/systemd/systemd
7f1e00000000-7f1e00021000 rw-p 00000000 00:00 0
7f1e10000000-7f1e10200000 r--p 00000000 00:1a 99     /usr/lib/locale/C.utf8/LC_CTYPE
7f1e20000000-7f1e20001000 rw-s 00000000 00:01 7      /memfd:data (deleted)
7f1e30000000-7f1e30001000 r--p 00000000 00:1a 98     /usr/lib/libgone.so (deleted)
7f1e40000000-7f1e40001000 r--p 00000000 00:1a 97     /usr/lib/a file with spaces.so
7f1e50000000-7f1e50001000 rw-s 00000000 00:0e 12     anon_inode:[bpf-map]
7ffd00000000-7ffd00021000 rw-p 00000000 00:00 0      [stack]
ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0  [vsyscall]
";
        assert_eq!(
            maps_paths(maps),
            vec![
                PathBuf::from("/usr/lib/systemd/systemd"),
                PathBuf::from("/usr/lib/locale/C.utf8/LC_CTYPE"),
                PathBuf::from("/usr/lib/a file with spaces.so"),
            ]
        );
    }

    #[test]
    fn a_mapping_name_is_a_file_only_when_it_is_a_live_path() {
        assert!(mapped_name_is_file("/usr/lib/libc.so.6"));
        assert!(!mapped_name_is_file("/memfd:x (deleted)"));
        assert!(!mapped_name_is_file("/memfd:x"));
        assert!(!mapped_name_is_file("/usr/lib/libc.so.6 (deleted)"));
        assert!(!mapped_name_is_file("anon_inode:[bpf-map]"));
        assert!(!mapped_name_is_file("[heap]"));
        assert!(!mapped_name_is_file(""));
    }

    #[test]
    fn this_process_maps_its_own_executable_once() {
        let files = mapped_files(Path::new("/proc/self")).unwrap();
        let exe = crate::fileid::of_path(Path::new("/proc/self/exe")).unwrap();
        let ids: Vec<FileId> = files.iter().map(|(_, id, _)| *id).collect();
        assert!(ids.contains(&exe), "{files:?}");
        let mut uniq = ids.clone();
        uniq.sort_by_key(|i| (i.kind, i.dev, i.id, i.ino));
        uniq.dedup();
        assert_eq!(uniq.len(), ids.len(), "each file once");
        for (_, id, fd) in &files {
            assert_eq!(crate::fileid::of_fd(fd.as_fd()).unwrap(), *id);
        }
    }

    #[test]
    fn a_process_that_is_not_there_maps_nothing() {
        assert!(mapped_files(Path::new("/proc/nonexistent-sentinel")).is_err());
    }

    #[test]
    fn the_daemon_cgroup_is_self_and_every_ancestor_up_to_the_root_is_an_ancestor() {
        use sentinel_common::wire::{GM_CG_ANCESTOR, GM_CG_SELF};
        let root = Path::new("/sys/fs/cgroup");
        assert_eq!(
            cgroup_targets(root, "/system.slice/aios-sentinel.service"),
            vec![
                (root.join("system.slice/aios-sentinel.service"), GM_CG_SELF),
                (root.join("system.slice"), GM_CG_ANCESTOR),
                (root.to_path_buf(), GM_CG_ANCESTOR),
            ]
        );
    }

    #[test]
    fn the_daemon_s_own_slice_is_guarded_whole_and_only_its_own_parent() {
        use sentinel_common::wire::{DAEMON_SLICE, GM_CG_ANCESTOR, GM_CG_SELF};
        let root = Path::new("/sys/fs/cgroup");
        assert_eq!(DAEMON_SLICE, "aios_sentinel.slice");
        assert_eq!(
            cgroup_targets(root, "/aios_sentinel.slice/aios-sentinel.service"),
            vec![
                (
                    root.join("aios_sentinel.slice/aios-sentinel.service"),
                    GM_CG_SELF
                ),
                (root.join("aios_sentinel.slice"), GM_CG_SELF),
                (root.to_path_buf(), GM_CG_ANCESTOR),
            ]
        );
        // Further up, or not the daemon's parent, it is an ancestor like any.
        assert_eq!(
            cgroup_targets(root, "/aios_sentinel.slice/x.slice/aios-sentinel.service")[2],
            (root.join("aios_sentinel.slice"), GM_CG_ANCESTOR)
        );
        // The name must be exact.
        assert_eq!(
            cgroup_targets(root, "/aios_sentinel.slice.d/aios-sentinel.service")[1],
            (root.join("aios_sentinel.slice.d"), GM_CG_ANCESTOR)
        );
    }

    #[test]
    fn the_root_cgroup_is_not_guarded() {
        let root = Path::new("/sys/fs/cgroup");
        assert!(cgroup_targets(root, "/").is_empty());
        assert!(cgroup_targets(root, "").is_empty());
    }

    #[test]
    fn a_cgroup_path_that_leaves_the_root_marks_nothing() {
        // A cgroup namespace shows a cgroup outside it as "/../x": joined to
        // the root it would name a directory that is no cgroup at all.
        let root = Path::new("/sys/fs/cgroup");
        assert!(cgroup_targets(root, "/../../x.service").is_empty());
        assert!(cgroup_targets(root, "/a.slice/../b.service").is_empty());
        assert!(cgroup_targets(root, "/a.slice/./b.service").is_empty());
    }

    #[test]
    fn every_file_of_the_daemon_cgroup_and_kill_and_freeze_of_each_ancestor_are_marked() {
        use sentinel_common::wire::{GM_CG_CTL, GM_CG_SELF};
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let slice = root.join("a.slice");
        let svc = slice.join("b.service");
        std::fs::create_dir_all(svc.join("child")).unwrap();
        for f in ["cgroup.procs", "cgroup.kill", "cgroup.freeze", "memory.max"] {
            std::fs::write(svc.join(f), b"").unwrap();
            std::fs::write(slice.join(f), b"").unwrap();
        }
        // The root cgroup has neither cgroup.kill nor cgroup.freeze.
        std::fs::write(root.join("cgroup.procs"), b"").unwrap();
        let dirs = cgroup_targets(root, "/a.slice/b.service");
        let files: BTreeMap<PathBuf, u32> = cgroup_files(&dirs).unwrap().into_iter().collect();
        let ctl = GM_CG_SELF | GM_CG_CTL;
        let want: BTreeMap<PathBuf, u32> = [
            (svc.join("cgroup.freeze"), ctl),
            (svc.join("cgroup.kill"), ctl),
            (svc.join("cgroup.procs"), GM_CG_SELF),
            (svc.join("memory.max"), GM_CG_SELF),
            (slice.join("cgroup.freeze"), ctl),
            (slice.join("cgroup.kill"), ctl),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            files, want,
            "no child cgroup, no other file of an ancestor, nothing of the root"
        );
    }

    #[test]
    fn every_file_of_the_daemon_s_own_slice_is_marked_but_no_other_cgroup_in_it() {
        use sentinel_common::wire::{GM_CG_CTL, GM_CG_SELF};
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let slice = root.join("aios_sentinel.slice");
        let svc = slice.join("aios-sentinel.service");
        std::fs::create_dir_all(&svc).unwrap();
        for f in ["cgroup.kill", "memory.max", "cpu.max"] {
            std::fs::write(slice.join(f), b"").unwrap();
        }
        std::fs::write(svc.join("cgroup.procs"), b"").unwrap();
        let dirs = cgroup_targets(root, "/aios_sentinel.slice/aios-sentinel.service");
        let files: BTreeMap<PathBuf, u32> = cgroup_files(&dirs).unwrap().into_iter().collect();
        assert_eq!(files[&slice.join("cgroup.kill")], GM_CG_SELF | GM_CG_CTL);
        assert_eq!(files[&slice.join("memory.max")], GM_CG_SELF);
        assert_eq!(files[&slice.join("cpu.max")], GM_CG_SELF);
        assert_eq!(files[&svc.join("cgroup.procs")], GM_CG_SELF);
        assert!(
            !files.contains_key(&svc),
            "the service is a directory, marked as one"
        );
        assert_eq!(files.len(), 4);
    }

    #[test]
    fn a_daemon_cgroup_that_cannot_be_read_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let dirs = cgroup_targets(d.path(), "/gone.service");
        assert!(cgroup_files(&dirs).is_err());
    }

    #[test]
    fn a_previous_cgroup_loses_its_marks_and_nothing_else_does() {
        use sentinel_common::wire::{GM_CG_ANCESTOR, GM_CG_CTL, GM_CG_SELF};
        let id = |ino| FileId::dev(0, 40, ino);
        let entries = [
            (id(1), GM_CG_SELF),                   // a previous daemon's cgroup
            (id(2), GM_CG_ANCESTOR),               // a parent, still marked
            (id(3), GM_GUARD),                     // the file guard's
            (id(4), GM_GUARD | GM_CG_SELF),        // both: the file guard's stays
            (id(5), GM_CG_SELF),                   // this daemon's cgroup
            (id(6), GM_ANCESTOR | GM_CG_ANCESTOR), // a previous parent
            (id(7), GM_CG_SELF | GM_CG_CTL),       // a previous cgroup.kill
        ];
        assert_eq!(
            stale_cgroup_marks(&entries, &[id(2), id(5)]),
            vec![
                (id(1), 0),
                (id(4), GM_GUARD),
                (id(6), GM_ANCESTOR),
                (id(7), 0)
            ]
        );
    }
}
