mod common;

use aios_exec::{check_trusted_dirs, generation_etc, skeleton, Output, Step};
use common::{mkdir, Fixture, CLEANUP_MOUNTED};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[test]
fn mounts_the_top_level_and_records_head_of_a_clean_repo() {
    let fx = Fixture::booted();
    let outcome = fx.run().unwrap();
    assert_eq!(outcome.manifest_commit, "3f9c2a1");
    assert_eq!(
        fx.calls()[..3],
        fx.expand(
            "
            mount -t btrfs -o subvolid=5 /dev/mapper/aios {top}
            mount --make-rprivate {top}
            {git} rev-parse --short 3f9c2a1b5d7e9f00112233445566778899aabbcc
            "
        )
    );
    assert!(!fx.calls().iter().any(|c| c.contains("commit-tree")));
    assert_eq!(
        fx.runner.calls()[2],
        format!(
            "GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1 \
             GIT_CEILING_DIRECTORIES={} git -C {} \
             --attr-source=4b825dc642cb6eb9a060e54bf8d69288fbee4904 \
             -c core.attributesFile=/dev/null -c core.hooksPath=/dev/null \
             -c core.fsmonitor=false -c commit.gpgsign=false rev-parse --short {}",
            fx.dir.path().display(),
            fx.layout.config.display(),
            common::HEAD
        )
    );
}

/// No system or global config, no system attributes, no repo found above the manifest
/// repo (env), no work tree or global attributes file (options): only the repo's
/// root-owned `.git/config` and the `-c` options can name a filter, diff or merge driver.
/// Every git call, the commit included.
#[test]
fn every_git_call_ignores_outside_config_and_work_tree_attributes() {
    let mut fx = Fixture::booted();
    dirty(&mut fx);
    fx.run().unwrap();
    let ceiling = fx.dir.path().display().to_string();
    let env: Vec<(String, String)> = [
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_ATTR_NOSYSTEM", "1"),
        ("GIT_CEILING_DIRECTORIES", ceiling.as_str()),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    let gits: Vec<_> = fx
        .runner
        .commands()
        .into_iter()
        .filter(|c| c.program == "git")
        .collect();
    let subcommands: Vec<&str> = gits
        .iter()
        .map(|c| {
            c.args
                .iter()
                .find(|a| {
                    ["commit-tree", "update-ref", "read-tree", "rev-parse"].contains(&a.as_str())
                })
                .unwrap()
                .as_str()
        })
        .collect();
    assert_eq!(
        subcommands,
        ["commit-tree", "update-ref", "read-tree", "rev-parse"]
    );
    for git in &gits {
        assert_eq!(git.env, env, "{git}");
        assert_eq!(git.args[2..11], common::GIT_OPTIONS, "{git}");
    }
}

/// The tree apply builds from is not the one `HEAD` holds.
fn dirty(fx: &mut Fixture) {
    fx.tree.id = NEW_TREE.to_string();
    fx.runner.respond(
        &common::git(
            &fx.layout.config,
            &[
                "-c",
                "user.name=aios",
                "-c",
                "user.email=aios@localhost",
                "commit-tree",
            ],
        ),
        Output::ok(format!("{NEW_COMMIT}\n")),
    );
}

const NEW_TREE: &str = "beefbeefbeefbeefbeefbeefbeefbeefbeefbeef";
const NEW_COMMIT: &str = "c0ffeec0ffeec0ffeec0ffeec0ffeec0ffeec0ff";

#[test]
fn a_dirty_repo_is_committed_for_the_new_generation() {
    let mut fx = Fixture::booted();
    dirty(&mut fx);
    fx.run().unwrap();
    let identity = "-c user.name=aios -c user.email=aios@localhost";
    let head = common::HEAD;
    assert_eq!(
        fx.calls()[2..6],
        fx.expand(&format!(
            "
            {{git}} {identity} commit-tree -m 'aios: manifest for gen-0008' -p {head} {NEW_TREE}
            {{git}} {identity} update-ref HEAD {NEW_COMMIT} {head}
            {{git}} read-tree {NEW_COMMIT}
            {{git}} rev-parse --short {NEW_COMMIT}
            "
        ))
    );
}

/// Someone committed while the plan waited for its answer.
#[test]
fn a_moved_head_fails_before_anything_is_built() {
    let mut fx = Fixture::booted();
    dirty(&mut fx);
    fx.runner.fail_on(&common::git(
        &fx.layout.config,
        &[
            "-c",
            "user.name=aios",
            "-c",
            "user.email=aios@localhost",
            "update-ref",
        ],
    ));
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::CommitManifest);
    assert!(
        err.detail.contains("run the command again"),
        "{}",
        err.detail
    );
    assert!(!fx.calls().iter().any(|c| c.starts_with("btrfs")));
}

/// Complete or not: an image left half-built (`.NNNN.tmp`) is no generation.
#[test]
fn the_new_id_follows_every_generation_in_gens() {
    let mut fx = Fixture::booted();
    mkdir(&fx.layout.gens().join("0011"));
    mkdir(&fx.layout.gens().join(".0013.tmp"));
    dirty(&mut fx);
    // The fixture's prebuilt UKIs are named for gen-0008, so this run fails later on;
    // only the commit message matters here.
    let _ = fx.run();
    assert!(fx
        .calls()
        .iter()
        .any(|c| c.contains("commit-tree -m 'aios: manifest for gen-0012'")));
}

/// Verified boot spec 2026-12-18 §4.2: each candidate is a new subvolume filled from the
/// booted, verified `/usr`, never from what runtime root can write.
#[test]
fn copies_the_booted_image_into_fresh_candidates() {
    let fx = Fixture::booted();
    fx.run().unwrap();
    assert_eq!(
        fx.calls()[4..10],
        fx.expand(
            "
            btrfs subvolume create {top}/@usr-cand
            cp -a -T {usr} {top}/@usr-cand
            btrfs subvolume create {top}/@etc-cand
            cp -a -T {usr}/lib/aios/generation/etc {top}/@etc-cand
            btrfs subvolume create {top}/@root-cand
            cp -a -T {usr}/lib/aios/skeleton {top}/@root-cand
            "
        )
    );
}

#[test]
fn bootstrap_creates_empty_candidates() {
    let fx = Fixture::fresh();
    fx.run().unwrap();
    assert_eq!(
        fx.calls()[3..7],
        fx.expand(
            "
            btrfs subvolume create {top}/@usr-cand
            btrfs subvolume create {top}/@etc-cand
            btrfs subvolume create {top}/@root-cand
            mount --bind {top}/@root-cand {cand}
            "
        )
    );
}

#[test]
fn stale_images_are_deleted_before_anything_else() {
    let fx = Fixture::booted();
    for stale in [".0005.tmp", ".0008.tmp"] {
        mkdir(&fx.layout.gens().join(stale).join("x"));
    }
    fx.run().unwrap();
    assert_eq!(
        fx.calls()[3..8],
        fx.expand(
            "
            btrfs subvolume show {top}/@gens/.0005.tmp
            btrfs subvolume delete --recursive {top}/@gens/.0005.tmp
            btrfs subvolume show {top}/@gens/.0008.tmp
            btrfs subvolume delete --recursive {top}/@gens/.0008.tmp
            mountpoint -q {cand}
            "
        )
    );
    assert!(!fx.layout.gens().join(".0005.tmp").exists());
}

/// btrfs-progs would follow the link and delete its target.
#[test]
fn a_symlinked_stale_image_fails_before_any_candidate_is_touched() {
    let fx = Fixture::booted();
    std::os::unix::fs::symlink(&fx.layout.home, fx.layout.gens().join(".0005.tmp")).unwrap();
    mkdir(&fx.layout.subvol("@root-cand"));
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::PrepareCandidate);
    assert_eq!(
        err.detail,
        format!(
            "{} is a symlink, not a subvolume",
            fx.layout.gens().join(".0005.tmp").display()
        )
    );
    assert_eq!(fx.calls()[3..], fx.expand("umount {top}"));
    assert!(fx.layout.subvol("@root-cand").is_dir());
    assert!(fx.layout.home.is_dir());
}

#[test]
fn stale_candidates_are_deleted_first() {
    let fx = Fixture::booted();
    mkdir(&fx.layout.subvol("@usr-cand/var"));
    mkdir(&fx.layout.subvol("@root-cand"));
    fx.run().unwrap();
    assert_eq!(
        fx.calls()[3..9],
        fx.expand(
            "
            mountpoint -q {cand}
            btrfs subvolume show {top}/@usr-cand
            btrfs subvolume delete --recursive {top}/@usr-cand
            btrfs subvolume show {top}/@root-cand
            btrfs subvolume delete --recursive {top}/@root-cand
            btrfs subvolume create {top}/@usr-cand
            "
        )
    );
}

#[test]
fn assembles_the_candidate_root() {
    let fx = Fixture::booted();
    fx.run().unwrap();
    assert_eq!(
        fx.calls()[10..16],
        fx.expand(
            "
            mount --bind {top}/@root-cand {cand}
            mount --bind {top}/@usr-cand {cand}/usr
            mount --bind {top}/@etc-cand {cand}/etc
            mount --bind {persist}/var/cache/pacman/pkg {cand}/var/cache/pacman/pkg
            mount --bind {log} {cand}/var/log
            mount --bind {persist}/aios/repo {cand}/persist/aios/repo
            "
        )
    );
    let l = &fx.layout;
    for dir in [l.pkg_cache(), l.repo(), l.cand.join("persist/aios/repo")] {
        assert!(dir.is_dir(), "{} not created", dir.display());
    }
}

#[test]
fn a_failed_mount_needs_no_cleanup() {
    let mut fx = Fixture::booted();
    fx.runner.fail_on(&["mount", "-t", "btrfs"]);
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::MountTop);
    assert_eq!(
        err.to_string(),
        format!(
            "aios: step mount-top failed: `mount -t btrfs -o subvolid=5 /dev/mapper/aios {}` \
             exited with status 1: injected failure",
            fx.layout.top.display()
        )
    );
    assert_eq!(fx.calls().len(), 1);
}

#[test]
fn a_failed_make_rprivate_unmounts_the_top_level() {
    let mut fx = Fixture::booted();
    fx.runner.fail_on(&["mount", "--make-rprivate"]);
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::MountTop);
    assert_eq!(
        fx.calls_after("mount --make-rprivate"),
        fx.expand("umount {top}")
    );
}

#[test]
fn a_candidate_root_left_mounted_is_unmounted_before_anything_is_deleted() {
    let mut fx = Fixture::booted();
    mkdir(&fx.layout.subvol("@root-cand"));
    fx.runner.respond(&["mountpoint"], Output::ok(""));
    fx.run().unwrap();
    assert_eq!(
        fx.calls_after("{git}")[..4],
        fx.expand(
            "
            mountpoint -q {cand}
            umount -R {cand}
            btrfs subvolume show {top}/@root-cand
            btrfs subvolume delete --recursive {top}/@root-cand
            "
        )
    );
}

#[test]
fn a_candidate_root_that_stays_mounted_keeps_the_stale_candidates() {
    let mut fx = Fixture::booted();
    mkdir(&fx.layout.subvol("@root-cand"));
    fx.runner
        .respond(&["mountpoint"], Output::ok(""))
        .fail_on(&["umount", "-R"]);
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::PrepareCandidate);
    assert_eq!(
        fx.calls_after("mountpoint"),
        fx.expand("umount -R {cand}\numount -R {cand}\numount {top}")
    );
    assert!(fx.layout.subvol("@root-cand").is_dir());
}

#[test]
fn a_mountpoint_check_that_cannot_tell_fails() {
    let mut fx = Fixture::booted();
    fx.runner
        .respond(&["mountpoint"], Output::failed(1, "permission denied"));
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::PrepareCandidate);
    assert_eq!(
        err.detail,
        format!(
            "`mountpoint -q {}` exited with status 1: permission denied",
            fx.layout.cand.display()
        )
    );
}

#[test]
fn after_a_mountpoint_check_that_cannot_tell_cleanup_unmounts_before_deleting() {
    let mut fx = Fixture::booted();
    mkdir(&fx.layout.subvol("@root-cand"));
    fx.runner
        .respond(&["mountpoint"], Output::failed(1, "permission denied"))
        .fail_on(&["umount", "-R"]);
    fx.run().unwrap_err();
    assert_eq!(
        fx.calls_after("mountpoint"),
        fx.expand("umount -R {cand}\numount {top}")
    );
    assert!(
        fx.layout.subvol("@root-cand").is_dir(),
        "maybe still mounted"
    );
}

#[test]
fn no_candidate_root_directory_means_nothing_is_mounted_there() {
    let fx = Fixture::fresh();
    fs::remove_dir_all(&fx.layout.cand).unwrap();
    // The build stops later on (the candidate tree holds nothing), but no mountpoint
    // check ran: with no directory, nothing can be mounted there.
    let _ = fx.run();
    assert!(!fx.calls().iter().any(|c| c.starts_with("mountpoint")));
}

#[test]
fn invalid_machine_facts_fail_validation() {
    let mut fx = Fixture::booted();
    fx.facts.luks_uuid = "not-a-uuid".to_string();
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::Validate);
    assert_eq!(err.detail, "invalid LUKS UUID \"not-a-uuid\"");
    assert_eq!(fx.calls()[2..], fx.expand("umount {top}"));
}

#[test]
fn a_group_writable_manifest_repo_fails_validation() {
    let fx = Fixture::booted();
    fs::set_permissions(&fx.layout.config, fs::Permissions::from_mode(0o775)).unwrap();
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::Validate);
    assert_eq!(
        err.to_string(),
        format!(
            "aios: step validate failed: manifest repo {} must be root-owned and not \
             group/world-writable",
            fx.layout.config.display()
        )
    );
    assert_eq!(fx.calls()[2..], fx.expand("umount {top}"));
}

/// Code scanning alert #93: runtime root defines a clean filter in the manifest repo's
/// root-owned `.git/config` and selects it in `.git/info/attributes`, for the next
/// apply's `git add` to run once the signing keys are unlocked. Apply stops at validate,
/// before any git command.
#[test]
fn a_filter_planted_in_the_git_config_fails_validation_before_git_runs() {
    let fx = Fixture::booted();
    let git = fx.layout.config.join(".git");
    mkdir(&git);
    fs::set_permissions(&git, fs::Permissions::from_mode(0o755)).unwrap();
    let config = "[core]\n\tbare = false\n[filter \"x\"]\n\tclean = cp -r /keys /tmp; cat\n";
    common::write(&git.join("config"), config, 0o644);
    common::write(&git.join("info/attributes"), "* filter=x\n", 0o644);
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::Validate);
    assert_eq!(
        err.detail,
        format!(
            "manifest git config {} line 4: filter.x.clean is not one of the keys git \
             init writes",
            git.join("config").display()
        )
    );
    assert_eq!(fx.calls()[2..], fx.expand("umount {top}"));
}

#[test]
fn trusted_dirs_need_the_right_owner_and_private_secrets() {
    let fx = Fixture::booted();
    assert!(check_trusted_dirs(&fx.layout, fx.trusted_uid).is_ok());
    let err = check_trusted_dirs(&fx.layout, fx.trusted_uid + 1).unwrap_err();
    assert!(err.to_string().starts_with("manifest repo "), "{err}");
    fs::set_permissions(&fx.layout.secrets, fs::Permissions::from_mode(0o707)).unwrap();
    let err = check_trusted_dirs(&fx.layout, fx.trusted_uid).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!(
            "secrets directory {} must be root-owned and not group/world-writable",
            fx.layout.secrets.display()
        )
    );
}

#[test]
fn a_failed_commit_unmounts_the_top_level() {
    let mut fx = Fixture::booted();
    fx.runner
        .fail_on(&common::git(&fx.layout.config, &["rev-parse"]));
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::CommitManifest);
    assert_eq!(fx.calls_after("{git}"), fx.expand("umount {top}"));
}

#[test]
fn a_missing_source_fails_before_any_candidate_is_created() {
    let sources: [fn(&Path) -> PathBuf; 3] = [skeleton, generation_etc, Path::to_path_buf];
    for source in sources {
        let fx = Fixture::booted();
        let missing = source(&fx.layout.usr);
        fs::remove_dir_all(&missing).unwrap();
        let err = fx.run().unwrap_err();
        assert_eq!(err.step, Step::PrepareCandidate);
        assert_eq!(err.detail, format!("{} is missing", missing.display()));
        assert!(!fx.calls().iter().any(|c| c.contains("subvolume create")));
    }
}

#[test]
fn a_missing_gens_subvolume_fails_mount_top() {
    for fx in [Fixture::booted(), Fixture::fresh()] {
        fs::remove_dir_all(fx.layout.gens()).unwrap();
        let err = fx.run().unwrap_err();
        assert_eq!(err.step, Step::MountTop);
        assert_eq!(
            err.detail,
            format!("{} is missing", fx.layout.gens().display())
        );
    }
}

#[test]
fn a_failed_copy_deletes_the_candidates_made_so_far() {
    let mut fx = Fixture::booted();
    let etc = generation_etc(&fx.layout.usr).display().to_string();
    fx.runner.fail_on(&["cp", "-a", "-T", &etc]);
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::PrepareCandidate);
    assert_eq!(
        fx.calls_after("cp -a -T {usr}/lib/aios/generation/etc"),
        fx.expand(
            "
            btrfs subvolume show {top}/@usr-cand
            btrfs subvolume delete --recursive {top}/@usr-cand
            btrfs subvolume show {top}/@etc-cand
            btrfs subvolume delete --recursive {top}/@etc-cand
            umount {top}
            "
        )
    );
    fx.assert_no_candidates();
}

#[test]
fn a_failed_bind_unmounts_and_deletes_everything() {
    let mut fx = Fixture::booted();
    let etc = fx.layout.cand.join("etc").display().to_string();
    let source = fx.layout.subvol("@etc-cand").display().to_string();
    fx.runner.fail_on(&["mount", "--bind", &source, &etc]);
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::Assemble);
    assert_eq!(
        fx.calls_after("mount --bind {top}/@etc-cand"),
        fx.expand(CLEANUP_MOUNTED)
    );
    fx.assert_no_candidates();
}

/// The repo changed after the plan was made: the build still takes the planned files.
#[test]
fn sources_come_from_the_frozen_tree_not_the_repo() {
    let mut fx = Fixture::booted();
    let frozen = fx.dir.path().join("frozen");
    let copied = std::process::Command::new("cp")
        .arg("-a")
        .args([&fx.layout.config, &frozen])
        .status()
        .unwrap();
    assert!(copied.success());
    fx.tree.dir = frozen;
    common::write(
        &fx.layout.config.join("files/nftables.conf"),
        "edited later\n",
        0o644,
    );
    fx.run().unwrap();
    let built = fs::read_to_string(fx.layout.cand.join("etc/nftables.conf")).unwrap();
    assert_eq!(built, "flush ruleset\n");
}
