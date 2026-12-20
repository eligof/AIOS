use crate::{ExecError, Layout};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// The manifest repo and the secrets directory decide what runs as root, so they must be
/// owned by `uid` (0 in production) and not group- or world-writable. So must the repo's
/// `.git` directory and `.git/config`, if present, and that config may set nothing but
/// what `git init` writes (see [`check_git_dir`]): git, run as root, reads no other config
/// (spec §4.3 step 1), so nothing can define a filter or diff driver for it. So must every
/// file and directory of the repo's work tree ([`check_work_tree`]). Checked before the
/// manifest is read, so nobody else can swap a file between validation and use.
pub fn check_trusted_dirs(layout: &Layout, uid: u32) -> Result<(), ExecError> {
    check_dir(&layout.config, "manifest repo", uid)?;
    check_git_dir(&layout.config, uid)?;
    check_dir(&layout.secrets, "secrets directory", uid)
}

/// The only keys the manifest repo's `.git/config` may set: what `git init` writes on
/// Linux (git 2.56; the installer makes the repo that way). None of them makes git run
/// anything.
const GIT_INIT_KEYS: [&str; 4] = [
    "core.repositoryformatversion",
    "core.filemode",
    "core.bare",
    "core.logallrefupdates",
];

/// `<repo>/.git` is a directory (not a symlink, nor a `gitdir:` file pointing elsewhere)
/// and `<repo>/.git/config` a regular file, both owned by `uid` and not group- or
/// world-writable. Either may be missing.
///
/// Root ownership alone proves nothing: runtime root owns that config too, and may leave
/// behind a `filter.<x>.clean` (or a diff or merge driver, an include, an alias, ...)
/// that the next apply's `git add` would run as root once the signing keys are unlocked
/// (code scanning alert #93). So the config may set only [`GIT_INIT_KEYS`], read here
/// without running anything; `config.worktree` (more config) and `commondir` (config,
/// objects and refs elsewhere) may not exist; `info/attributes`, the one attributes file
/// git still reads (`git` in apply/prepare.rs), must be missing or empty, so git reads no
/// attributes at all; and no other repository may sit in the work tree, since git runs
/// one it finds there with that repository's own config (see [`check_work_tree`]).
fn check_git_dir(repo: &Path, uid: u32) -> Result<(), ExecError> {
    let git = repo.join(".git");
    if check(&git, "manifest git directory", Kind::Dir, uid, true)? {
        let config = git.join("config");
        if check(&config, "manifest git config", Kind::File, uid, true)? {
            check_git_config(&config)?;
        }
        for name in ["config.worktree", "commondir"] {
            if exists(&git.join(name))? {
                return Err(ExecError(format!(
                    "manifest git directory {} may not hold {name}",
                    git.display()
                )));
            }
        }
        let attributes = git.join("info/attributes");
        match fs::symlink_metadata(&attributes) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(ExecError::io(&attributes, e)),
            Ok(meta) if meta.is_file() && meta.len() == 0 => {}
            Ok(_) => {
                return Err(ExecError(format!(
                    "manifest git attributes {} must be missing or an empty regular file",
                    attributes.display()
                )))
            }
        }
    }
    check_work_tree(repo, uid)
}

/// `path` sets only [`GIT_INIT_KEYS`], each to a plain word. It is read in a subset of
/// git's config syntax, and anything outside that subset is refused, so git can never
/// read a key from the file that this check did not see: only printable ASCII, tabs and
/// newlines; whole-line `#` or `;` comments; a header alone on its line, `[name]` or
/// `[name "sub"]` with no quote or backslash in `sub`; and `key = word` lines, where a
/// word is letters and digits (no quotes, escapes, continuations or trailing comments).
/// The error names the line, and the key where there is one.
fn check_git_config(path: &Path) -> Result<(), ExecError> {
    let text = fs::read(path).map_err(|e| ExecError::io(path, e))?;
    let refuse = |line: usize, why: String| {
        Err(ExecError(format!(
            "manifest git config {} line {line}: {why}",
            path.display()
        )))
    };
    let plain = |b: &u8| matches!(b, b' '..=b'~' | b'\t' | b'\n');
    if let Some(at) = text.iter().position(|b| !plain(b)) {
        let line = 1 + text[..at].iter().filter(|&&b| b == b'\n').count();
        return refuse(
            line,
            "only printable ASCII, tabs and newlines may appear".into(),
        );
    }
    // Only plain bytes are left, so this is ASCII.
    let text = String::from_utf8_lossy(&text);
    let mut section = None;
    for (i, line) in text.split('\n').enumerate() {
        let n = i + 1;
        let line = line.trim_matches([' ', '\t']);
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if line.starts_with('[') {
            section = Some(match section_name(line) {
                Some(name) => name,
                None => return refuse(n, format!("`{line}` is not a plain section header")),
            });
            continue;
        }
        let (name, value) = match line.split_once('=') {
            Some((name, value)) => (name.trim_end_matches([' ', '\t']), value),
            None => (line, ""),
        };
        let name_ok = name.starts_with(|c: char| c.is_ascii_alphabetic())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !name_ok {
            return refuse(n, format!("`{line}` is not a plain key = value"));
        }
        let key = match &section {
            Some(section) => format!("{section}.{name}"),
            None => name.to_string(),
        };
        if !GIT_INIT_KEYS.iter().any(|k| k.eq_ignore_ascii_case(&key)) {
            return refuse(n, format!("{key} is not one of the keys git init writes"));
        }
        let value = value.trim_start_matches([' ', '\t']);
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return refuse(n, format!("{key} must be a plain word, not `{value}`"));
        }
    }
    Ok(())
}

/// The section a header line names, as its keys' prefix: `[name]` is `name`,
/// `[name "sub"]` is `name.sub`. `None` for any other form.
fn section_name(line: &str) -> Option<String> {
    let inner = line.strip_prefix('[')?.strip_suffix(']')?;
    let (name, sub) = match inner.split_once(' ') {
        None => (inner, None),
        Some((name, sub)) => (name, Some(sub.strip_prefix('"')?.strip_suffix('"')?)),
    };
    let name_ok = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    if !name_ok {
        return None;
    }
    match sub {
        Some(sub) if sub.contains(['"', '\\']) => None,
        Some(sub) => Some(format!("{name}.{sub}")),
        None => Some(name.to_string()),
    }
}

/// Every file and directory below `repo` (its own `.git` aside) is owned by `uid` and not
/// group- or world-writable, and no `.git` (directory, `gitdir:` file or symlink) is
/// anywhere below it but its own.
///
/// Validation reads `[files]` sources (pacman.conf, mkinitcpio.conf), and the build reads
/// them again later, with the signing keys unlocked. The repo directory alone being
/// root's proved nothing about what is in it: a source in a subdirectory, or a file, that
/// another user could write was checked, then swapped before the build read it (code
/// scanning alert #98). A symlink's own owner and mode change nothing (only its directory
/// decides who can replace it), so a symlink is not checked; what it points to is, where
/// that is in the repo, and validation refuses a source that resolves outside it.
///
/// git, checking whether a nested repository (a gitlink in the index) is dirty, runs
/// `git status` inside it, and that reads the nested repository's own config and
/// attributes, which nothing here checks: a clean filter there runs just as one in
/// `.git/config` would (code scanning alert #93). The walk doesn't follow symlinks, nor
/// does git, which refuses a symlinked submodule path.
fn check_work_tree(repo: &Path, uid: u32) -> Result<(), ExecError> {
    let mut dirs = vec![repo.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).map_err(|e| ExecError::io(&dir, e))? {
            let entry = entry.map_err(|e| ExecError::io(&dir, e))?;
            let path = entry.path();
            if entry.file_name() == ".git" {
                if dir == repo {
                    continue;
                }
                return Err(ExecError(format!(
                    "manifest repo {} may not hold another git repository ({})",
                    repo.display(),
                    path.display()
                )));
            }
            let meta = fs::symlink_metadata(&path).map_err(|e| ExecError::io(&path, e))?;
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.uid() != uid || meta.mode() & 0o022 != 0 {
                return Err(ExecError(format!(
                    "manifest repo entry {} must be root-owned and not group/world-writable",
                    path.display()
                )));
            }
            if meta.is_dir() {
                dirs.push(path);
            }
        }
    }
    Ok(())
}

/// Whether anything (even a dangling symlink) is at `path`.
fn exists(path: &Path) -> Result<bool, ExecError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(ExecError::io(path, e)),
    }
}

/// `path` is a directory itself (not a symlink to one), owned by `uid` and not group- or
/// world-writable. `what` names it in the error.
pub(crate) fn check_dir(path: &Path, what: &str, uid: u32) -> Result<(), ExecError> {
    check(path, what, Kind::Dir, uid, false).map(drop)
}

#[derive(Debug, Clone, Copy)]
enum Kind {
    Dir,
    File,
}

/// `path` is a `kind` itself (never a symlink), owned by `uid` and not group- or
/// world-writable. `Ok(false)` when it is missing and `optional`.
fn check(path: &Path, what: &str, kind: Kind, uid: u32, optional: bool) -> Result<bool, ExecError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if optional && e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(ExecError::io(path, e)),
    };
    let (is_kind, noun) = match kind {
        Kind::Dir => (meta.is_dir(), "a real directory"),
        Kind::File => (meta.is_file(), "a regular file"),
    };
    if meta.file_type().is_symlink() {
        return Err(ExecError(format!(
            "{what} {} must be {noun}, not a symlink",
            path.display()
        )));
    }
    if !is_kind {
        return Err(ExecError(format!(
            "{what} {} must be {noun}",
            path.display()
        )));
    }
    if meta.uid() != uid || meta.mode() & 0o022 != 0 {
        return Err(ExecError(format!(
            "{what} {} must be root-owned and not group/world-writable",
            path.display()
        )));
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::{check, check_git_dir, check_work_tree, Kind};
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;

    /// Tests can't chown, so the owner check is shown with a uid that isn't the owner.
    #[test]
    fn a_git_directory_owned_by_another_uid_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let git = dir.path().join(".git");
        fs::create_dir(&git).unwrap();
        fs::write(git.join("config"), "").unwrap();
        let owner = fs::metadata(&git).unwrap().uid();
        check_git_dir(dir.path(), owner).unwrap();
        let err = check_git_dir(dir.path(), owner.wrapping_add(1)).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "manifest git directory {} must be root-owned and not group/world-writable",
                git.display()
            )
        );
    }

    /// Code scanning alert #98: a file or a directory anywhere in the work tree that
    /// another user could write is refused, not only the repo directory itself; a
    /// symlink's own mode is not looked at.
    #[test]
    fn a_writable_entry_anywhere_in_the_work_tree_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let files = root.join("files");
        fs::create_dir_all(files.join("deep")).unwrap();
        for d in [root, &files, &files.join("deep")] {
            fs::set_permissions(d, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let conf = files.join("deep/mkinitcpio.conf");
        fs::write(&conf, "HOOKS=(base)\n").unwrap();
        fs::set_permissions(&conf, fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink("deep/mkinitcpio.conf", files.join("link")).unwrap();
        let uid = fs::metadata(root).unwrap().uid();
        check_work_tree(root, uid).unwrap();

        for (path, mode) in [
            (&conf, 0o664),
            (&conf, 0o646),
            (&files, 0o775),
            (&files, 0o757),
        ] {
            let was = fs::metadata(path).unwrap().mode() & 0o777;
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
            let err = check_work_tree(root, uid).unwrap_err();
            assert_eq!(
                err.to_string(),
                format!(
                    "manifest repo entry {} must be root-owned and not group/world-writable",
                    path.display()
                ),
                "{mode:o}"
            );
            fs::set_permissions(path, fs::Permissions::from_mode(was)).unwrap();
        }
        // Tests can't chown: another owner is shown with a uid that isn't the owner.
        assert!(check_work_tree(root, uid.wrapping_add(1)).is_err());
    }

    /// The config `git init` writes (git 2.56 on Linux).
    const INIT_CONFIG: &str = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\
                               \tbare = false\n\tlogallrefupdates = true\n";

    /// A repo at `dir` whose `.git/config` holds `config`. Returns the owner's uid, the
    /// one `check_git_dir` must be given (tests can't chown).
    fn repo(dir: &Path, config: &str) -> u32 {
        let git = dir.join(".git");
        fs::create_dir_all(git.join("info")).unwrap();
        fs::write(git.join("config"), config).unwrap();
        fs::set_permissions(&git, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(git.join("config"), fs::Permissions::from_mode(0o644)).unwrap();
        fs::metadata(&git).unwrap().uid()
    }

    #[test]
    fn the_config_git_init_writes_passes() {
        for config in [
            INIT_CONFIG,
            "",
            // Comments, blank lines, any case for the names, as git reads them.
            "# made by git init\n\n[Core]\n  FileMode=false  \n;x\n\tBARE = false\n",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let uid = repo(dir.path(), config);
            check_git_dir(dir.path(), uid).unwrap_or_else(|e| panic!("{config:?}: {e}"));
        }
    }

    /// Each of these can make git run a program (or read config from elsewhere), or is
    /// just something `git init` never writes; the error names the key.
    #[test]
    fn any_other_config_key_is_refused() {
        for (config, line, key) in [
            (
                "[filter \"pwn\"]\n\tclean = cp -r /keys /tmp\n",
                2,
                "filter.pwn.clean",
            ),
            (
                "[filter \"pwn\"]\n\tprocess = sh\n",
                2,
                "filter.pwn.process",
            ),
            ("[diff \"x\"]\n\ttextconv = sh\n", 2, "diff.x.textconv"),
            ("[merge \"x\"]\n\tdriver = sh\n", 2, "merge.x.driver"),
            ("[include]\n\tpath = /home/eli/evil\n", 2, "include.path"),
            (
                "[includeIf \"gitdir:/\"]\n\tpath = /home/eli/evil\n",
                2,
                "includeIf.gitdir:/.path",
            ),
            ("[alias]\n\tst = !sh\n", 2, "alias.st"),
            ("[core]\n\tsshCommand = sh\n", 2, "core.sshCommand"),
            ("[core]\n\tpager = sh\n", 2, "core.pager"),
            ("[core]\n\teditor = sh\n", 2, "core.editor"),
            ("[core]\n\tfsmonitor = sh\n", 2, "core.fsmonitor"),
            ("[core]\n\thooksPath = /home/eli\n", 2, "core.hooksPath"),
            ("[core]\n\tworktree = /home/eli\n", 2, "core.worktree"),
            ("[credential]\n\thelper = !sh\n", 2, "credential.helper"),
            (
                "[extensions]\n\tworktreeConfig = true\n",
                2,
                "extensions.worktreeConfig",
            ),
            ("[user]\n\tname = eli\n", 2, "user.name"),
            // A subsection of core is another section.
            ("[core \"x\"]\n\tbare = false\n", 2, "core.x.bare"),
            ("[core.x]\n\tbare = false\n", 2, "core.x.bare"),
            // Further down, after the allowed keys; a key with no value (boolean true).
            (&format!("{INIT_CONFIG}[alias]\n\tst\n"), 7, "alias.st"),
            // A key before any section (git itself refuses it).
            ("bare = false\n", 1, "bare"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let uid = repo(dir.path(), config);
            let err = check_git_dir(dir.path(), uid).unwrap_err();
            let path = dir.path().join(".git/config");
            assert_eq!(
                err.to_string(),
                format!(
                    "manifest git config {} line {line}: {key} is not one of the keys \
                     git init writes",
                    path.display()
                ),
                "{config:?}"
            );
        }
    }

    /// Anything git might read differently from this check is refused outright: a
    /// header and key on one line, quotes, escapes and line continuations, comments
    /// after a value, CR, tabs inside values, non-ASCII bytes.
    #[test]
    fn a_config_line_this_check_cannot_read_plainly_is_refused() {
        for (config, line, why) in [
            (
                "[core] bare = false\n",
                1,
                "`[core] bare = false` is not a plain section header",
            ),
            (
                "[filter \"a\\\"\"]\n",
                1,
                "`[filter \"a\\\"\"]` is not a plain section header",
            ),
            ("[ core ]\n", 1, "`[ core ]` is not a plain section header"),
            (
                "[core]\n\tfilter.x.clean = sh\n",
                2,
                "`filter.x.clean = sh` is not a plain key = value",
            ),
            (
                "[core]\n\tbare = \"false\"\n",
                2,
                "core.bare must be a plain word, not `\"false\"`",
            ),
            (
                "[core]\n\tbare = fal\\\n",
                2,
                "core.bare must be a plain word, not `fal\\`",
            ),
            (
                "[core]\n\tbare = false # x\n",
                2,
                "core.bare must be a plain word, not `false # x`",
            ),
            (
                "[core]\n\tbare =\n",
                2,
                "core.bare must be a plain word, not ``",
            ),
            (
                "[core]\n\tbare\n",
                2,
                "core.bare must be a plain word, not ``",
            ),
            (
                "[core]\r\n\tbare = false\n",
                1,
                "only printable ASCII, tabs and newlines may appear",
            ),
            (
                "[core]\n\tbare = f\talse\n",
                2,
                "core.bare must be a plain word, not `f\talse`",
            ),
            (
                "\u{feff}[core]\n",
                1,
                "only printable ASCII, tabs and newlines may appear",
            ),
            (
                "[core]\n#\u{1b}[2J\n",
                2,
                "only printable ASCII, tabs and newlines may appear",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let uid = repo(dir.path(), config);
            let err = check_git_dir(dir.path(), uid).unwrap_err();
            let path = dir.path().join(".git/config");
            assert_eq!(
                err.to_string(),
                format!("manifest git config {} line {line}: {why}", path.display()),
                "{config:?}"
            );
        }
    }

    /// `config.worktree` is read as config (with `extensions.worktreeConfig`), and
    /// `commondir` moves config, objects and refs to another directory.
    #[test]
    fn a_worktree_config_or_commondir_is_refused() {
        for name in ["config.worktree", "commondir"] {
            let dir = tempfile::tempdir().unwrap();
            let uid = repo(dir.path(), INIT_CONFIG);
            let path = dir.path().join(".git").join(name);
            fs::write(&path, "").unwrap();
            let err = check_git_dir(dir.path(), uid).unwrap_err();
            assert_eq!(
                err.to_string(),
                format!(
                    "manifest git directory {} may not hold {name}",
                    dir.path().join(".git").display()
                )
            );
        }
    }

    /// With no config naming a driver, attributes run nothing; refusing them anyway
    /// means git reads no attributes at all.
    #[test]
    fn only_an_empty_info_attributes_passes() {
        let dir = tempfile::tempdir().unwrap();
        let uid = repo(dir.path(), INIT_CONFIG);
        let attributes = dir.path().join(".git/info/attributes");
        fs::write(&attributes, "").unwrap();
        check_git_dir(dir.path(), uid).unwrap();
        fs::write(&attributes, "* filter=pwn\n").unwrap();
        let err = check_git_dir(dir.path(), uid).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "manifest git attributes {} must be missing or an empty regular file",
                attributes.display()
            )
        );
    }

    /// git recurses into a nested repository (a gitlink) to see whether it is dirty,
    /// running that repository's own config; so the manifest repo may hold none, as a
    /// `.git` directory, file or symlink, at any depth.
    #[test]
    fn a_nested_git_repository_is_refused() {
        for rel in ["evil/.git", "a/b/.git"] {
            for kind in ["dir", "file", "symlink"] {
                let dir = tempfile::tempdir().unwrap();
                let uid = repo(dir.path(), INIT_CONFIG);
                let nested = dir.path().join(rel);
                fs::create_dir_all(nested.parent().unwrap()).unwrap();
                match kind {
                    "dir" => fs::create_dir(&nested).unwrap(),
                    "file" => fs::write(&nested, "gitdir: /home/eli/evil.git\n").unwrap(),
                    _ => std::os::unix::fs::symlink("/home/eli/evil.git", &nested).unwrap(),
                }
                let err = check_git_dir(dir.path(), uid).unwrap_err();
                assert_eq!(
                    err.to_string(),
                    format!(
                        "manifest repo {} may not hold another git repository ({})",
                        dir.path().display(),
                        nested.display()
                    ),
                    "{rel} {kind}"
                );
            }
        }
    }

    /// The walk for nested repositories doesn't follow symlinks (nor does git), and a
    /// file or directory merely named like git's is fine.
    #[test]
    fn symlinked_directories_and_lookalike_names_pass() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        fs::create_dir(elsewhere.path().join(".git")).unwrap();
        let uid = repo(dir.path(), INIT_CONFIG);
        std::os::unix::fs::symlink(elsewhere.path(), dir.path().join("link")).unwrap();
        fs::create_dir_all(dir.path().join("files/.gitx")).unwrap();
        fs::write(dir.path().join("files/.gitignore"), "x\n").unwrap();
        check_git_dir(dir.path(), uid).unwrap();
    }

    #[test]
    fn a_file_owned_by_another_uid_is_refused() {
        let passwd = Path::new("/etc/passwd");
        let owner = fs::metadata(passwd).unwrap().uid();
        assert!(check(passwd, "x", Kind::File, owner, false).unwrap());
        assert!(check(passwd, "x", Kind::File, owner.wrapping_add(1), false).is_err());
    }

    #[test]
    fn only_an_optional_entry_may_be_missing() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        assert!(!check(&missing, "x", Kind::File, 0, true).unwrap());
        assert!(check(&missing, "x", Kind::File, 0, false).is_err());
    }
}
