use super::{Mode, Run};
use crate::runner::escape_unprintable;
use crate::{etcfs, generation_etc, read_etc_entry, skeleton, ExecError};
use aios_plan::{EtcEntry, PKGDIRS_CONF};
use aios_render::{parse_pkgdirs_tmpfiles, pkgdirs_tmpfiles, PackagePath};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, Metadata};
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

/// Trees the next boot has without its root skeleton: the generation (`/usr`, `/etc`), the
/// persistent subvolumes (`/persist`, `/home`, and `/var/log`, which the candidate binds
/// while packages install, so what they write there stays), `/boot` (read only while the
/// UKIs are built), and the API file systems and tmpfs mounts that start out empty on any
/// system.
const KEPT_TREES: [&str; 12] = [
    "/usr", "/etc", "/boot", "/persist", "/home", "/var/log", "/proc", "/sys", "/dev", "/run",
    "/tmp", "/efi",
];

/// Where a path leads below a root, never following a symlink.
enum Found {
    Missing,
    /// A parent is a symlink: the path lives wherever that points.
    BelowLink,
    Here(Metadata),
}

impl Run<'_> {
    /// Spec §4.3 step 5: every boot starts from a copy of the root skeleton in the
    /// generation's image, `/usr/lib/aios/skeleton` (verified boot spec 2026-12-18 §4.1), so
    /// a package's directories and symlinks outside the generation and the persistent trees
    /// would be gone. `zz-aios-pkgdirs.conf` recreates them at boot, with the mode, owner and
    /// target they have in the candidate. A package's regular file there can't be recreated:
    /// each becomes a warning. Paths the skeleton provides (or leads elsewhere through its
    /// links) and declared persistent files are left out. The skeleton is the candidate's,
    /// the one the next boot starts from; aios-base ships it, so it must exist.
    ///
    /// apply's candidate root is a fresh copy of the booted skeleton, holding only what this
    /// transaction installed. A path some package still owns but the candidate lacks keeps
    /// the booted generation's line, read from its verified image (its package was installed
    /// by an earlier generation); one below a symlink in the candidate lives wherever that
    /// points now, and is dropped.
    pub(super) fn write_pkgdirs(&mut self, etc: &Path) -> Result<(), ExecError> {
        let skeleton = skeleton(&self.ctx.layout.cand.join("usr"));
        match fs::symlink_metadata(&skeleton) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                return Err(ExecError(format!(
                    "{} is not a directory",
                    skeleton.display()
                )))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(ExecError(format!("{} is missing", skeleton.display())))
            }
            Err(e) => return Err(ExecError::io(&skeleton, e)),
        }
        let listed = self.chroot(&["pacman", "-Qlq"], &[])?.stdout;
        let previous = self.previous_pkgdirs()?;
        let persisted = &self.ctx.manifest.persist.files;
        let outside = |path: &str| !KEPT_TREES.iter().any(|tree| at_or_under(path, tree));
        let mut paths = Vec::new();
        let mut unique = BTreeSet::new();
        for line in listed.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            match std::str::from_utf8(line) {
                Ok(path) => {
                    unique.insert(path.trim_end_matches('/'));
                }
                Err(_) => {
                    let lossy = String::from_utf8_lossy(line);
                    let path = lossy.trim_end_matches('/');
                    if outside(path) {
                        self.notices.push(format!(
                            "package file {} has a name that isn't UTF-8 and is lost at every \
                             boot",
                            escape_unprintable(path)
                        ));
                    }
                }
            }
        }
        for path in unique {
            let Some(rel) = relative(path) else { continue };
            if !outside(path)
                || persisted.iter().any(|file| file == path)
                || !matches!(find(&skeleton, rel)?, Found::Missing)
            {
                continue;
            }
            let cand = &self.ctx.layout.cand;
            let meta = match find(cand, rel)? {
                Found::Here(meta) => meta,
                Found::Missing => {
                    paths.extend(previous.get(path).cloned());
                    continue;
                }
                Found::BelowLink => continue,
            };
            // tmpfiles reads an argument of `-` as none at all.
            let target = if meta.file_type().is_symlink() {
                let full = cand.join(rel);
                let target = fs::read_link(&full).map_err(|e| ExecError::io(&full, e))?;
                target.to_str().filter(|t| *t != "-").map(str::to_string)
            } else {
                None
            };
            let path = path.to_string();
            if meta.is_dir() {
                paths.push(PackagePath::Dir {
                    path,
                    mode: meta.permissions().mode() & 0o7777,
                    uid: meta.uid(),
                    gid: meta.gid(),
                });
            } else if let Some(target) = target {
                paths.push(PackagePath::Symlink { path, target });
            } else {
                // A regular file, or a symlink whose target tmpfiles can't write.
                self.notices.push(format!(
                    "package file {} lives outside /usr and /etc and is lost at every boot",
                    escape_unprintable(&path)
                ));
            }
        }
        let entry = EtcEntry::File {
            content: pkgdirs_tmpfiles(&paths).into_bytes(),
            mode: 0o644,
        };
        etcfs::write(etc, PKGDIRS_CONF, &entry)
    }

    /// The booted generation's `zz-aios-pkgdirs.conf`, by path, from the `/etc` in its
    /// verified image (apply only; none if absent).
    fn previous_pkgdirs(&self) -> Result<BTreeMap<String, PackagePath>, ExecError> {
        let Mode::Apply { .. } = self.ctx.mode else {
            return Ok(BTreeMap::new());
        };
        let booted_etc = generation_etc(&self.ctx.layout.usr);
        Ok(
            match read_etc_entry(&booted_etc, PKGDIRS_CONF).map_err(|e| ExecError(e.0))? {
                Some(EtcEntry::File { content, .. }) => {
                    parse_pkgdirs_tmpfiles(&String::from_utf8_lossy(&content))
                }
                _ => BTreeMap::new(),
            },
        )
    }
}

/// `/a/b` -> `a/b`; `None` for the root itself, a relative path or one with an empty, `.`
/// or `..` component.
fn relative(path: &str) -> Option<&str> {
    path.strip_prefix('/')
        .filter(|rel| rel.split('/').all(|c| !matches!(c, "" | "." | "..")))
}

/// `path` is `tree` or lies below it.
fn at_or_under(path: &str, tree: &str) -> bool {
    path.strip_prefix(tree)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Look up `rel` below `root` one component at a time, so no symlink is ever followed.
fn find(root: &Path, rel: &str) -> Result<Found, ExecError> {
    let parts: Vec<&str> = rel.split('/').collect();
    let mut full = root.to_path_buf();
    for (i, part) in parts.iter().enumerate() {
        full.push(part);
        let meta = match fs::symlink_metadata(&full) {
            Ok(meta) => meta,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                return Ok(Found::Missing)
            }
            Err(e) => return Err(ExecError::io(&full, e)),
        };
        if i + 1 == parts.len() {
            return Ok(Found::Here(meta));
        }
        if meta.file_type().is_symlink() {
            return Ok(Found::BelowLink);
        }
        if !meta.is_dir() {
            return Ok(Found::Missing);
        }
    }
    Ok(Found::Missing)
}
