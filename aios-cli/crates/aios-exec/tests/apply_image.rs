mod common;

use aios_exec::{generation_etc, Output, Step};
use aios_gen::GenId;
use aios_render::cmdline;
use common::{mkdir, write, Fixture, CLEANUP_IMAGE, CLEANUP_MOUNTED, USRHASH};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

/// Verified boot spec 2026-12-18 §4.2: after `services`, before `uki`.
#[test]
fn the_image_is_built_after_services_and_before_the_ukis() {
    let fx = Fixture::booted();
    fx.run().unwrap();
    let calls = fx.calls_after("systemctl --root={cand} mask");
    assert_eq!(
        calls[..5],
        fx.expand(
            "
            btrfs subvolume create {top}/@gens/.0008.tmp
            cp -a -T {cand}/etc {cand}/usr/lib/aios/generation/etc
            mkfs.erofs -zzstd {top}/@gens/.0008.tmp/usr.erofs {cand}/usr
            veritysetup format {top}/@gens/.0008.tmp/usr.erofs {top}/@gens/.0008.tmp/usr.verity
            arch-chroot {cand} unshare --mount --propagation private sh -c 'mkdir -p /var/tmp/aios/etc && mount -t tmpfs -o nosuid,nodev,noexec,mode=0755 aios-etc /var/tmp/aios/etc && cd /etc && cp -a mkinitcpio.conf modprobe.d vconsole.conf passwd group nsswitch.conf ld.so.cache os-release /var/tmp/aios/etc && mount -o remount,bind,ro /var/tmp/aios/etc && mount --bind /var/tmp/aios/etc /etc && cd / && exec mkinitcpio \"$@\"' mkinitcpio -k 7.3.0-4-cachyos -g /var/tmp/aios/initramfs-cachyos.img
            "
        )
    );
}

/// At `mkfs.erofs -zzstd IMAGE USR`: the generation's `/etc` directory in USR is private
/// (the copy holds `shadow`), the previous generation's copy is gone, and IMAGE's directory
/// holds the candidate's `generation.toml`.
fn at_mkfs(argv: &[&str]) {
    let (image, usr) = (Path::new(argv[2]), Path::new(argv[3]));
    let dir = usr.join("lib/aios/generation");
    let meta = fs::symlink_metadata(&dir).unwrap();
    assert!(meta.is_dir(), "{} is not a directory", dir.display());
    assert_eq!(meta.permissions().mode() & 0o7777, 0o700);
    assert_eq!(
        fs::read_dir(&dir).unwrap().count(),
        0,
        "the old copy is gone"
    );
    let meta = image.with_file_name("generation.toml");
    let etc = usr.with_file_name("etc");
    assert_eq!(
        fs::read_to_string(meta).unwrap(),
        fs::read_to_string(etc.join("aios/generation.toml")).unwrap()
    );
}

#[test]
fn the_generation_s_etc_replaces_the_old_copy_in_its_usr() {
    let mut fx = Fixture::booted();
    // What the copy of the booted /usr brought along.
    let old = generation_etc(&fx.layout.cand.join("usr"));
    write(&old.join("shadow"), "root:old:1::::::\n", 0o600);
    fs::set_permissions(old.parent().unwrap(), fs::Permissions::from_mode(0o755)).unwrap();
    fx.runner.on_success(&["mkfs.erofs"], at_mkfs);
    fx.run().unwrap();
    assert!(!old.exists());
    assert_eq!(mode(old.parent().unwrap()), 0o700);
}

/// The link goes, never its target.
#[test]
fn a_symlink_where_the_generation_s_etc_goes_is_replaced() {
    let mut fx = Fixture::booted();
    let target = fx.dir.path().join("elsewhere");
    mkdir(&target.join("etc"));
    let dir = fx.layout.cand.join("usr/lib/aios/generation");
    symlink(&target, &dir).unwrap();
    fx.runner.on_success(&["mkfs.erofs"], at_mkfs);
    fx.run().unwrap();
    assert!(target.join("etc").is_dir());
    assert_eq!(mode(&dir), 0o700);
}

#[test]
fn bootstrap_builds_its_image_too() {
    let mut fx = Fixture::fresh();
    fx.runner.on_success(&["mkfs.erofs"], at_mkfs);
    fx.run().unwrap();
    let calls = fx.calls_after("systemctl --root={cand} mask");
    assert_eq!(
        calls[..4],
        fx.expand(
            "
            btrfs subvolume create {top}/@gens/.0001.tmp
            cp -a -T {cand}/etc {cand}/usr/lib/aios/generation/etc
            mkfs.erofs -zzstd {top}/@gens/.0001.tmp/usr.erofs {cand}/usr
            veritysetup format {top}/@gens/.0001.tmp/usr.erofs {top}/@gens/.0001.tmp/usr.verity
            "
        )
    );
}

/// Verified boot spec 2026-12-18 §4.2: the hash goes on the cmdline the UKI is built with;
/// the rendered `/etc/kernel/cmdline` sits inside the hashed image, so it can't carry it.
#[test]
fn the_ukis_carry_the_root_hash_on_their_cmdline() {
    let fx = Fixture::booted();
    fx.run().unwrap();
    let ctx = fx.facts.render_ctx(GenId(8)).unwrap();
    let rendered = cmdline(&fx.manifest, &ctx);
    assert_eq!(
        fs::read_to_string(fx.layout.cand.join("etc/kernel/cmdline")).unwrap(),
        rendered,
        "the rendered file stays as it is"
    );
    assert_eq!(
        fs::read_to_string(fx.layout.cand.join("var/tmp/aios/cmdline")).unwrap(),
        format!("{} aios.usrhash={USRHASH}\n", rendered.trim_end())
    );
    let ukify: Vec<String> = fx
        .calls()
        .into_iter()
        .filter(|c| c.starts_with("arch-chroot {cand} ukify"))
        .collect();
    assert_eq!(ukify.len(), 2);
    for call in ukify {
        assert!(
            call.contains(" --cmdline=@/var/tmp/aios/cmdline "),
            "{call}"
        );
    }
}

#[test]
fn a_failed_veritysetup_deletes_the_image() {
    let mut fx = Fixture::booted();
    fx.runner.fail_on(&["veritysetup", "format"]);
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::Image);
    assert_eq!(fx.calls_after("veritysetup"), fx.expand(CLEANUP_IMAGE));
    assert!(!fx.layout.image_tmp(GenId(8)).exists());
    fx.assert_no_candidates();
}

#[test]
fn a_root_hash_that_is_not_one_fails_the_image_step() {
    let mut fx = Fixture::booted();
    fx.runner.respond(
        &["veritysetup", "format"],
        Output::ok(common::verity_format(&USRHASH.to_uppercase())),
    );
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::Image);
    assert_eq!(
        err.detail,
        format!(
            "veritysetup printed the root hash {:?}, not 64 lowercase hex digits",
            USRHASH.to_uppercase()
        )
    );
    assert_eq!(fx.calls_after("veritysetup"), fx.expand(CLEANUP_IMAGE));
}

#[test]
fn an_image_that_cannot_be_created_is_not_deleted() {
    let mut fx = Fixture::booted();
    let tmp = fx.layout.image_tmp(GenId(8)).display().to_string();
    fx.runner
        .fail_on(&["btrfs", "subvolume", "create", tmp.as_str()]);
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::Image);
    assert_eq!(
        fx.calls_after("btrfs subvolume create {top}/@gens/.0008.tmp"),
        fx.expand(CLEANUP_MOUNTED)
    );
}

#[test]
fn a_failed_mkfs_deletes_the_image() {
    let mut fx = Fixture::booted();
    fx.runner.fail_on(&["mkfs.erofs"]);
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::Image);
    assert_eq!(fx.calls_after("mkfs.erofs"), fx.expand(CLEANUP_IMAGE));
    assert!(!fx.layout.image_tmp(GenId(8)).exists());
}
