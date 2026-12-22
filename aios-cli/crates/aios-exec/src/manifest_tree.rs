//! The manifest repo as one fixed git tree. `aios apply` plans, validates, builds and
//! commits from the same tree, so an edit made while it runs (or waits for its answer)
//! can't make the build differ from the plan shown (base ISO spec §4.3 step 1).

use crate::{run_ok, status_error, Cmd, CommandRunner, ExecError, Layout};
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

/// The empty tree of a SHA-1 repository (what `git init` makes), which git knows without
/// reading the object store.
const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/// Who `aios` commits as.
const IDENTITY: [&str; 4] = ["-c", "user.name=aios", "-c", "user.email=aios@localhost"];

/// `git -C <repo>`, as aios runs it as root (spec §4.3 step 1). Neither the system nor
/// the global config is read (`GIT_CONFIG_NOSYSTEM`, `GIT_CONFIG_GLOBAL`), and no repo
/// above `repo` is ever used (`GIT_CEILING_DIRECTORIES`): without `<repo>/.git`, git fails
/// instead of finding one whose config `check_trusted_dirs` never saw. Attributes come
/// from neither the work tree's `.gitattributes` (`--attr-source` names the empty tree)
/// nor a system or global attributes file. The only config left is the repo's
/// `.git/config`, plus the `-c` options: hooks point at `/dev/null` (there are none), and
/// neither an fsmonitor nor a signing program runs. Runtime root owns that config as
/// much as root does, so `check_trusted_dirs` (run before any of this) lets it set only
/// what `git init` writes, none of which runs a program; it also refuses a
/// `config.worktree` or `commondir`, a non-empty `.git/info/attributes`, and any
/// repository nested in the work tree, whose own config git would use. So no filter, diff
/// or merge driver, include, alias or other program is defined anywhere git looks (code
/// scanning alert #93).
fn git(repo: &Path) -> Cmd {
    let ceiling = repo.parent().unwrap_or(Path::new("/"));
    Cmd::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_CEILING_DIRECTORIES", ceiling.display().to_string())
        .arg("-C")
        .arg_path(repo)
        .arg(format!("--attr-source={EMPTY_TREE}"))
        .args([
            "-c",
            "core.attributesFile=/dev/null",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "commit.gpgsign=false",
        ])
}

/// The work tree of the manifest repo at one moment, checked out where nothing else
/// writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestTree {
    /// The checked-out files: every manifest source is read from here.
    pub dir: PathBuf,
    /// Its git tree id.
    pub id: String,
    /// The commit `HEAD` named then, with its tree id. `None`: the repo had no commit.
    pub head: Option<(String, String)>,
}

/// Record the work tree of `layout.config` (new files included, ignored ones not) as a git
/// tree and check it out into a fresh tmpfs at `layout.manifest_tree`, which only this
/// command's private mount namespace has. Neither the repo's index nor a ref changes, so an
/// apply that is declined leaves only unreferenced objects. `check_trusted_dirs` must have
/// passed.
pub fn freeze_manifest(
    runner: &dyn CommandRunner,
    layout: &Layout,
) -> Result<ManifestTree, ExecError> {
    let dir = &layout.manifest_tree;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| ExecError::io(dir, e))?;
    let tmpfs = Cmd::new("mount")
        .args([
            "-t",
            "tmpfs",
            "-o",
            "mode=0700,nosuid,nodev,noexec",
            "tmpfs",
        ])
        .arg_path(dir);
    run_ok(runner, &tmpfs)?;
    freeze_into(runner, &layout.config, dir)
}

/// [`freeze_manifest`] into the empty directory `dir`: the files in `dir/tree`, next to the
/// index that made them.
fn freeze_into(
    runner: &dyn CommandRunner,
    repo: &Path,
    dir: &Path,
) -> Result<ManifestTree, ExecError> {
    let git = || git(repo).env("GIT_INDEX_FILE", dir.join("index").display().to_string());
    let rev = |rev: &str| git().args(["rev-parse", "--verify", "--quiet", rev]);
    let head = runner.run(&rev("HEAD"))?;
    // 1 is what `--verify --quiet` exits with when the branch has no commit yet.
    if !matches!(head.status, 0 | 1) {
        return Err(status_error(&rev("HEAD"), &head));
    }
    let head = if head.status == 1 {
        None
    } else {
        let commit = one_id(&head.stdout_text(), "git rev-parse HEAD")?;
        let tree = run_ok(runner, &rev(&format!("{commit}^{{tree}}")))?;
        let tree = one_id(&tree.stdout_text(), "git rev-parse HEAD^{tree}")?;
        // From HEAD, not from nothing: a tracked file that .gitignore names stays in.
        run_ok(runner, &git().args(["read-tree", &commit]))?;
        Some((commit, tree))
    };
    run_ok(runner, &git().args(["add", "-A"]))?;
    let id = run_ok(runner, &git().arg("write-tree"))?;
    let id = one_id(&id.stdout_text(), "git write-tree")?;
    let tree = dir.join("tree");
    fs::create_dir(&tree).map_err(|e| ExecError::io(&tree, e))?;
    let prefix = format!("--prefix={}/", tree.display());
    run_ok(runner, &git().args(["checkout-index", "--all", &prefix]))?;
    Ok(ManifestTree {
        dir: tree,
        id,
        head,
    })
}

/// Make `tree` the repo's newest commit, unless `HEAD` already held it, and return the
/// abbreviated commit id. `HEAD` moves only if it still names what it did when the tree was
/// recorded: a commit someone made since then is never buried under older files. Edits
/// made since stay in the work tree, uncommitted.
pub(crate) fn commit_manifest_tree(
    runner: &dyn CommandRunner,
    repo: &Path,
    tree: &ManifestTree,
    message: &str,
) -> Result<String, ExecError> {
    let git = || git(repo);
    let commit = match &tree.head {
        Some((commit, id)) if *id == tree.id => commit.clone(),
        head => {
            let parent = head.as_ref().map(|(commit, _)| commit.as_str());
            let mut cmd = git().args(IDENTITY).args(["commit-tree", "-m", message]);
            if let Some(parent) = parent {
                cmd = cmd.args(["-p", parent]);
            }
            let made = run_ok(runner, &cmd.arg(&tree.id))?;
            let commit = one_id(&made.stdout_text(), "git commit-tree")?;
            // An empty old value means that the branch must not exist yet.
            let update =
                git()
                    .args(IDENTITY)
                    .args(["update-ref", "HEAD", &commit, parent.unwrap_or("")]);
            run_ok(runner, &update).map_err(|e| {
                ExecError(format!(
                    "cannot commit the manifest (if the repo got a commit since the plan was \
                     made, run the command again): {e}"
                ))
            })?;
            // An index left as it was would hold the reverse of this commit, and the next
            // `git commit` someone runs would undo it. So without a new index there is no
            // commit either.
            if let Err(e) = run_ok(runner, &git().args(["read-tree", &commit])) {
                let undo = git().args(IDENTITY).arg("update-ref");
                let undo = match parent {
                    Some(parent) => undo.args(["HEAD", parent, &commit]),
                    None => undo.args(["-d", "HEAD", &commit]),
                };
                return Err(match run_ok(runner, &undo) {
                    Ok(_) => e,
                    Err(undo) => ExecError(format!("{e}; HEAD stays at {commit}: {undo}")),
                });
            }
            commit
        }
    };
    let short = run_ok(runner, &git().args(["rev-parse", "--short", &commit]))?;
    one_id(&short.stdout_text(), "git rev-parse --short")
}

/// The one object id `what` printed.
fn one_id(stdout: &str, what: &str) -> Result<String, ExecError> {
    let id = stdout.trim();
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ExecError(format!("{what} printed no object id")));
    }
    Ok(id.to_string())
}

/// Against real git, in a repo made as the installer makes it.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::RealRunner;
    use tempfile::TempDir;

    struct Repo {
        root: TempDir,
    }

    impl Repo {
        fn new() -> Repo {
            let r = Repo {
                root: TempDir::new().unwrap(),
            };
            fs::create_dir(r.path()).unwrap();
            r.git(&["init", "-q", "-b", "main"]);
            r
        }

        fn committed() -> Repo {
            let r = Repo::new();
            r.write("manifest.toml", "one\n");
            r.git(&["add", "-A"]);
            r.commit("first");
            r
        }

        fn path(&self) -> PathBuf {
            self.root.path().join("config")
        }

        fn write(&self, rel: &str, text: &str) {
            let path = self.path().join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }

        fn git(&self, args: &[&str]) -> String {
            let cmd = git(&self.path()).args(IDENTITY).args(args.iter().copied());
            let out = run_ok(&RealRunner, &cmd).unwrap();
            out.stdout_text().trim().to_string()
        }

        fn commit(&self, message: &str) {
            self.git(&["commit", "-q", "--no-verify", "-m", message]);
        }

        fn freeze(&self, name: &str) -> ManifestTree {
            let dir = self.root.path().join(name);
            fs::create_dir(&dir).unwrap();
            freeze_into(&RealRunner, &self.path(), &dir).unwrap()
        }

        fn commit_tree(&self, tree: &ManifestTree) -> Result<String, ExecError> {
            commit_manifest_tree(
                &RealRunner,
                &self.path(),
                tree,
                "aios: manifest for gen-0008",
            )
        }
    }

    fn read(tree: &ManifestTree, rel: &str) -> String {
        fs::read_to_string(tree.dir.join(rel)).unwrap()
    }

    #[test]
    fn a_clean_repo_keeps_its_commit() {
        let r = Repo::committed();
        let head = r.git(&["rev-parse", "HEAD"]);
        let tree = r.freeze("t");
        assert_eq!(read(&tree, "manifest.toml"), "one\n");
        assert!(head.starts_with(&r.commit_tree(&tree).unwrap()));
        assert_eq!(r.git(&["rev-parse", "HEAD"]), head);
    }

    /// An edit after the freeze is neither built nor committed, and is not lost.
    #[test]
    fn what_was_frozen_is_what_is_committed() {
        let r = Repo::committed();
        r.write("manifest.toml", "two\n");
        r.write("files/new.conf", "new\n");
        let tree = r.freeze("t");
        r.write("manifest.toml", "three\n");
        assert_eq!(read(&tree, "manifest.toml"), "two\n");
        assert_eq!(read(&tree, "files/new.conf"), "new\n");
        r.commit_tree(&tree).unwrap();
        assert_eq!(r.git(&["show", "HEAD:manifest.toml"]), "two");
        assert_eq!(r.git(&["show", "HEAD:files/new.conf"]), "new");
        assert_eq!(
            r.git(&["log", "--format=%an %s", "-1"]),
            "aios aios: manifest for gen-0008"
        );
        assert_eq!(r.git(&["status", "--porcelain"]), "M manifest.toml");
        assert_eq!(
            fs::read_to_string(r.path().join("manifest.toml")).unwrap(),
            "three\n"
        );
    }

    #[test]
    fn freezing_alone_changes_neither_the_index_nor_a_ref() {
        let r = Repo::committed();
        r.write("manifest.toml", "two\n");
        r.write("new", "new\n");
        let before = (
            r.git(&["rev-parse", "HEAD"]),
            r.git(&["status", "--porcelain"]),
        );
        r.freeze("t");
        let after = (
            r.git(&["rev-parse", "HEAD"]),
            r.git(&["status", "--porcelain"]),
        );
        assert_eq!(before, after);
    }

    #[test]
    fn a_repo_without_a_commit_gets_its_first() {
        let r = Repo::new();
        r.write("manifest.toml", "one\n");
        let tree = r.freeze("t");
        assert_eq!(tree.head, None);
        r.commit_tree(&tree).unwrap();
        assert_eq!(r.git(&["show", "HEAD:manifest.toml"]), "one");
        assert_eq!(r.git(&["rev-list", "--count", "HEAD"]), "1");
    }

    #[test]
    fn a_commit_made_since_is_not_buried() {
        let r = Repo::committed();
        r.write("manifest.toml", "two\n");
        let tree = r.freeze("t");
        r.write("manifest.toml", "three\n");
        r.git(&["add", "-A"]);
        r.commit("someone else's");
        let head = r.git(&["rev-parse", "HEAD"]);
        let err = r.commit_tree(&tree).unwrap_err();
        assert!(err.0.contains("run the command again"), "{err}");
        assert_eq!(r.git(&["rev-parse", "HEAD"]), head);
    }

    /// An editor holds the index: no commit is left behind that the old index would undo.
    #[test]
    fn a_locked_index_leaves_head_where_it_was() {
        for r in [Repo::committed(), Repo::new()] {
            let refs = || r.git(&["for-each-ref"]);
            let before = refs();
            r.write("manifest.toml", "two\n");
            let tree = r.freeze("t");
            fs::write(r.path().join(".git/index.lock"), "").unwrap();
            let err = r.commit_tree(&tree).unwrap_err();
            assert!(err.0.contains("index.lock"), "{err}");
            assert_eq!(refs(), before);
        }
    }

    #[test]
    fn a_repo_git_cannot_read_is_not_taken_for_an_empty_one() {
        let r = Repo::committed();
        fs::write(r.path().join(".git/HEAD"), "junk\n").unwrap();
        let dir = r.root.path().join("t");
        fs::create_dir(&dir).unwrap();
        assert!(freeze_into(&RealRunner, &r.path(), &dir).is_err());
        assert!(!dir.join("tree").exists());
    }

    #[test]
    fn a_tracked_file_stays_in_even_if_ignored_and_a_deleted_one_goes() {
        let r = Repo::committed();
        r.write("kept.log", "kept\n");
        r.write("gone", "gone\n");
        r.git(&["add", "-A"]);
        r.commit("both");
        r.write(".gitignore", "*.log\n");
        r.write("ignored.log", "x\n");
        fs::remove_file(r.path().join("gone")).unwrap();
        let tree = r.freeze("t");
        assert_eq!(read(&tree, "kept.log"), "kept\n");
        assert!(!tree.dir.join("ignored.log").exists());
        assert!(!tree.dir.join("gone").exists());
    }

    /// `.gitattributes` in the repo could otherwise rewrite the files on their way out.
    #[test]
    fn attributes_in_the_repo_change_nothing() {
        let r = Repo::committed();
        r.write(".gitattributes", "* text eol=crlf ident\n");
        r.write("files/a.conf", "$Id$\nx\n");
        let tree = r.freeze("t");
        assert_eq!(read(&tree, "files/a.conf"), "$Id$\nx\n");
    }
}
