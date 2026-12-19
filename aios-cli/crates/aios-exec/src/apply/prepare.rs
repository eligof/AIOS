use super::{copy_tree, mkdir, Mode, Run, CANDIDATES, ETC_CAND, ROOT_CAND, USR_CAND};
use crate::{btrfs, check_trusted_dirs, generation_etc, gens_fs, run_ok, skeleton, Cmd, ExecError};
use aios_gen::{next_id, GenId};
use std::path::Path;

/// The empty tree of a SHA-1 repository (what `git init` makes), which git knows without
/// reading the object store.
const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/// `git -C <repo>`, as aios runs it as root (spec §4.3 step 1). Neither the system nor
/// the global config is read (`GIT_CONFIG_NOSYSTEM`, `GIT_CONFIG_GLOBAL`), and no repo
/// above `repo` is ever used (`GIT_CEILING_DIRECTORIES`): without `<repo>/.git`, git fails
/// instead of finding one whose config `check_trusted_dirs` never saw. Attributes come
/// from neither the work tree's `.gitattributes` (`--attr-source` names the empty tree)
/// nor a system or global attributes file. The only config left is the repo's
/// `.git/config`, plus the `-c` options: hooks point at `/dev/null` (there are none), and
/// neither an fsmonitor nor a signing program runs. Runtime root owns that config as
/// much as root does, so `check_trusted_dirs` (run by `validate`, before any of this)
/// lets it set only what `git init` writes, none of which runs a program; it also
/// refuses a `config.worktree` or `commondir`, a non-empty `.git/info/attributes`, and
/// any repository nested in the work tree, whose own config git would use. So no filter,
/// diff or merge driver, include, alias or other program is defined anywhere git looks
/// (code scanning alert #93).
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

impl Run<'_> {
    /// Mount the top level (apply only; bootstrap gets it mounted) and pick the generation
    /// id: the highest `@gens/NNNN`, complete or not, + 1, or gen-1 on an empty bootstrap
    /// target (verified boot spec 2026-12-18 §4.2). Then make the top level private
    /// (`mount --make-rprivate`), since the candidate tree is bound from it. A bootstrap
    /// target that already holds generations is refused before anything is run on it.
    pub(super) fn mount_top(&mut self) -> Result<(), ExecError> {
        let l = self.ctx.layout;
        if let Mode::Apply { .. } = self.ctx.mode {
            btrfs::mount_top(self.ctx.runner, &l.device, &l.top, false)?;
            self.top_mounted = true;
        }
        let ids = gens_fs::list_gen_names(l)?;
        self.gen = match self.ctx.mode {
            Mode::Bootstrap if !ids.is_empty() => {
                return Err(ExecError(format!(
                    "{} already holds generations",
                    l.top.display()
                )))
            }
            Mode::Bootstrap => GenId(1),
            Mode::Apply { .. } => next_id(&ids)
                .ok_or_else(|| ExecError::new("no generation ids left (gen-9999 exists)"))?,
        };
        btrfs::make_rprivate(self.ctx.runner, &l.top)
    }

    /// The manifest repo and secrets are trusted (`check_trusted_dirs`) and the machine
    /// facts render safely (`RenderCtx::new`).
    pub(super) fn validate(&mut self) -> Result<(), ExecError> {
        check_trusted_dirs(self.ctx.layout, self.ctx.trusted_uid)?;
        self.ctx.facts.render_ctx(self.gen).map(drop)
    }

    /// Commit a dirty manifest repo (new files included) and record `HEAD`. git runs as
    /// root here, after the signing keys are unlocked, so no config gets a say in running
    /// programs (see [`git`]; spec §4.3 step 1).
    pub(super) fn commit_manifest(&mut self) -> Result<(), ExecError> {
        let runner = self.ctx.runner;
        let git = || git(&self.ctx.layout.config);
        let status = run_ok(runner, &git().args(["status", "--porcelain"]))?;
        if !status.stdout_text().trim().is_empty() {
            run_ok(runner, &git().args(["add", "-A"]))?;
            let identity = ["-c", "user.name=aios", "-c", "user.email=aios@localhost"];
            let commit = git().args(identity).args(["commit", "--no-verify", "-m"]);
            run_ok(
                runner,
                &commit.arg(format!("aios: manifest for gen-{}", self.gen)),
            )?;
        }
        let head = run_ok(runner, &git().args(["rev-parse", "--short", "HEAD"]))?;
        self.manifest_commit = head.stdout_text().trim().to_string();
        if self.manifest_commit.is_empty() {
            return Err(ExecError::new("git rev-parse printed no commit"));
        }
        Ok(())
    }

    /// Delete the images an earlier apply left half-built (`@gens/.NNNN.tmp`; apply only),
    /// unmount a candidate tree left mounted by a run that crashed earlier in this boot,
    /// delete stale candidates, then create fresh ones (verified boot spec 2026-12-18 §4.2).
    /// apply fills each new, empty subvolume from the booted, verified `/usr`
    /// (`layout.usr`), never from anything runtime root can write: `@usr-cand` with `/usr`,
    /// `@etc-cand` with the generation's `/etc` in it, `@root-cand` with the root skeleton.
    /// All three sources must exist before anything is created. bootstrap's stay empty
    /// (pacstrap can't install over the skeleton's symlinks; see `pacstrap`). From the
    /// stale candidates on, a failure deletes the candidates.
    pub(super) fn prepare_candidate(&mut self) -> Result<(), ExecError> {
        let (runner, l) = (self.ctx.runner, self.ctx.layout);
        if let Mode::Apply { .. } = self.ctx.mode {
            for gen in gens_fs::list_image_tmps(l)? {
                btrfs::delete_recursive(runner, &l.image_tmp(gen))?;
            }
        }
        self.candidates = true;
        // Counted as mounted until known otherwise, so a check that fails makes the
        // cleanup unmount before it deletes anything.
        self.cand_mounted = true;
        if btrfs::is_mountpoint(runner, &l.cand)? {
            btrfs::umount_recursive(runner, &l.cand)?;
        }
        self.cand_mounted = false;
        for name in CANDIDATES {
            btrfs::delete_recursive(runner, &l.subvol(name))?;
        }
        match self.ctx.mode {
            Mode::Apply { .. } => {
                let sources = [
                    (l.usr.clone(), USR_CAND),
                    (generation_etc(&l.usr), ETC_CAND),
                    (skeleton(&l.usr), ROOT_CAND),
                ];
                if let Some((missing, _)) = sources.iter().find(|(s, _)| !s.is_dir()) {
                    return Err(ExecError(format!("{} is missing", missing.display())));
                }
                for (source, name) in &sources {
                    let cand = l.subvol(name);
                    btrfs::create(runner, &cand)?;
                    copy_tree(runner, source, &cand)?;
                }
                Ok(())
            }
            Mode::Bootstrap => {
                for name in CANDIDATES {
                    btrfs::create(runner, &l.subvol(name))?;
                }
                Ok(())
            }
        }
    }

    /// Mount the candidate tree at `layout.cand`: `@root-cand`, with `@usr-cand` on `usr`,
    /// `@etc-cand` on `etc`, and binds of the pacman cache, `/var/log` and the local repo.
    pub(super) fn assemble(&mut self) -> Result<(), ExecError> {
        let (runner, l) = (self.ctx.runner, self.ctx.layout);
        mkdir(&l.cand)?;
        btrfs::bind(runner, &l.subvol(ROOT_CAND), &l.cand)?;
        self.cand_mounted = true;
        let binds = [
            (l.subvol(USR_CAND), "usr"),
            (l.subvol(ETC_CAND), "etc"),
            (l.pkg_cache(), "var/cache/pacman/pkg"),
            (l.log.clone(), "var/log"),
            (l.repo(), "persist/aios/repo"),
        ];
        for (source, rel) in binds {
            let target = l.cand.join(rel);
            mkdir(&source)?;
            mkdir(&target)?;
            btrfs::bind(runner, &source, &target)?;
        }
        Ok(())
    }
}
