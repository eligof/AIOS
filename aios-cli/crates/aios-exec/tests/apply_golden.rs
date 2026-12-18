mod common;

use aios_exec::{Output, Step};
use common::{mkdir, write, Fixture, CLEANUP_IMAGE, MANIFEST};
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

const APPLY: &str = "
mount -t btrfs -o subvolid=5 /dev/mapper/aios {top}
mount --make-rprivate {top}
{git} status --porcelain
{git} rev-parse --short HEAD
mountpoint -q {cand}
btrfs subvolume create {top}/@usr-cand
cp -a -T {usr} {top}/@usr-cand
btrfs subvolume create {top}/@etc-cand
cp -a -T {usr}/lib/aios/generation/etc {top}/@etc-cand
btrfs subvolume create {top}/@root-cand
cp -a -T {usr}/lib/aios/skeleton {top}/@root-cand
mount --bind {top}/@root-cand {cand}
mount --bind {top}/@usr-cand {cand}/usr
mount --bind {top}/@etc-cand {cand}/etc
mount --bind {persist}/var/cache/pacman/pkg {cand}/var/cache/pacman/pkg
mount --bind {log} {cand}/var/log
mount --bind {persist}/aios/repo {cand}/persist/aios/repo
arch-chroot {cand} rm -rf -- /etc/pacman.d/gnupg
arch-chroot {cand} pacman-key --init
arch-chroot {cand} pacman-key --populate
arch-chroot {cand} pacman -Syu --needed --noconfirm -- {set}
arch-chroot {cand} pacman -Qqe
arch-chroot {cand} pacman -Rns --noconfirm -- nano
arch-chroot {cand} pacman -D --asexplicit -- {set}
arch-chroot {cand} pacman -Qdtq
arch-chroot {cand} pacman -Rns --noconfirm -- libnano
arch-chroot {cand} pacman -Q -- linux-cachyos linux-cachyos-lts
arch-chroot {cand} pacman -Qq
arch-chroot {cand} pacman -Qlq
arch-chroot {cand} locale-gen
arch-chroot {cand} chown -h -- root:wheel /etc/usbguard/usbguard-daemon.conf
systemctl --root={cand} enable -- NetworkManager.service aios-health.service aios-home.service aios-sentinel.service fwupd-refresh.timer
systemctl --root={cand} disable -- bluetooth.service
systemctl --root={cand} mask -- sshd.socket
btrfs subvolume create {top}/@gens/.0008.tmp
cp -a -T {cand}/etc {cand}/usr/lib/aios/generation/etc
mkfs.erofs -zzstd {top}/@gens/.0008.tmp/usr.erofs {cand}/usr
veritysetup format {top}/@gens/.0008.tmp/usr.erofs {top}/@gens/.0008.tmp/usr.verity
mount --bind {keys}/pcr {cand}/var/tmp/aios/keys
mount -o remount,bind,ro {cand}/var/tmp/aios/keys
arch-chroot {cand} mkinitcpio -k 7.3.0-4-cachyos -g /var/tmp/aios/initramfs-cachyos.img
arch-chroot {cand} ukify build --linux=/usr/lib/modules/7.3.0-4-cachyos/vmlinuz --initrd=/var/tmp/aios/initramfs-cachyos.img --cmdline=@/var/tmp/aios/cmdline --os-release=@/usr/lib/os-release --pcr-private-key=/var/tmp/aios/keys/tpm2-pcr-private-key.pem --pcr-public-key=/var/tmp/aios/keys/tpm2-pcr-public-key.pem --phases=enter-initrd --output=/var/tmp/aios/aios-gen-0008-cachyos.efi
arch-chroot {cand} mkinitcpio -k 6.18.55-2-cachyos-lts -g /var/tmp/aios/initramfs-lts.img
arch-chroot {cand} ukify build --linux=/usr/lib/modules/6.18.55-2-cachyos-lts/vmlinuz --initrd=/var/tmp/aios/initramfs-lts.img --cmdline=@/var/tmp/aios/cmdline --os-release=@/usr/lib/os-release --pcr-private-key=/var/tmp/aios/keys/tpm2-pcr-private-key.pem --pcr-public-key=/var/tmp/aios/keys/tpm2-pcr-public-key.pem --phases=enter-initrd --output=/var/tmp/aios/aios-gen-0008-lts.efi
umount {cand}/var/tmp/aios/keys
mount --bind {keys}/sbctl {sbctl}
sbctl sign {cand}/var/tmp/aios/aios-gen-0008-cachyos.efi
sbctl sign {cand}/var/tmp/aios/aios-gen-0008-lts.efi
umount {sbctl}
df --output=avail -B1 {esp}
umount -R {cand}
btrfs property set -ts {top}/@usr-cand ro true
btrfs property set -ts {top}/@etc-cand ro true
btrfs filesystem sync {top}
fsync {esp}/EFI/Linux
bootctl set-default ''
btrfs subvolume show {top}/@root-cand
btrfs subvolume delete --recursive {top}/@root-cand
umount {top}
";

const BOOTSTRAP: &str = "
mount --make-rprivate {top}
{git} status --porcelain
{git} rev-parse --short HEAD
mountpoint -q {cand}
btrfs subvolume create {top}/@usr-cand
btrfs subvolume create {top}/@etc-cand
btrfs subvolume create {top}/@root-cand
mount --bind {top}/@root-cand {cand}
mount --bind {top}/@usr-cand {cand}/usr
mount --bind {top}/@etc-cand {cand}/etc
mount --bind {persist}/var/cache/pacman/pkg {cand}/var/cache/pacman/pkg
mount --bind {log} {cand}/var/log
mount --bind {persist}/aios/repo {cand}/persist/aios/repo
pacstrap -C {run}/aios-pacstrap.conf {cand} --dbpath={cand}/usr/lib/pacman/ {set}
arch-chroot {cand} rm -rf -- /etc/pacman.d/gnupg
arch-chroot {cand} pacman-key --init
arch-chroot {cand} pacman-key --populate
arch-chroot {cand} pacman -Q -- linux-cachyos linux-cachyos-lts
arch-chroot {cand} pacman -Qq
arch-chroot {cand} pacman -Qlq
arch-chroot {cand} locale-gen
arch-chroot {cand} chown -h -- root:wheel /etc/usbguard/usbguard-daemon.conf
chown -- 1000:1000 {home}/eli
systemctl --root={cand} enable -- NetworkManager.service aios-health.service aios-home.service aios-sentinel.service fwupd-refresh.timer
systemctl --root={cand} disable -- bluetooth.service
systemctl --root={cand} mask -- sshd.socket
btrfs subvolume create {top}/@gens/.0001.tmp
cp -a -T {cand}/etc {cand}/usr/lib/aios/generation/etc
mkfs.erofs -zzstd {top}/@gens/.0001.tmp/usr.erofs {cand}/usr
veritysetup format {top}/@gens/.0001.tmp/usr.erofs {top}/@gens/.0001.tmp/usr.verity
mount --bind {keys}/pcr {cand}/var/tmp/aios/keys
mount -o remount,bind,ro {cand}/var/tmp/aios/keys
arch-chroot {cand} mkinitcpio -k 7.3.0-4-cachyos -g /var/tmp/aios/initramfs-cachyos.img
arch-chroot {cand} ukify build --linux=/usr/lib/modules/7.3.0-4-cachyos/vmlinuz --initrd=/var/tmp/aios/initramfs-cachyos.img --cmdline=@/var/tmp/aios/cmdline --os-release=@/usr/lib/os-release --pcr-private-key=/var/tmp/aios/keys/tpm2-pcr-private-key.pem --pcr-public-key=/var/tmp/aios/keys/tpm2-pcr-public-key.pem --phases=enter-initrd --output=/var/tmp/aios/aios-gen-0001-cachyos.efi
arch-chroot {cand} mkinitcpio -k 6.18.55-2-cachyos-lts -g /var/tmp/aios/initramfs-lts.img
arch-chroot {cand} ukify build --linux=/usr/lib/modules/6.18.55-2-cachyos-lts/vmlinuz --initrd=/var/tmp/aios/initramfs-lts.img --cmdline=@/var/tmp/aios/cmdline --os-release=@/usr/lib/os-release --pcr-private-key=/var/tmp/aios/keys/tpm2-pcr-private-key.pem --pcr-public-key=/var/tmp/aios/keys/tpm2-pcr-public-key.pem --phases=enter-initrd --output=/var/tmp/aios/aios-gen-0001-lts.efi
umount {cand}/var/tmp/aios/keys
mount --bind {keys}/sbctl {sbctl}
sbctl sign {cand}/var/tmp/aios/aios-gen-0001-cachyos.efi
sbctl sign {cand}/var/tmp/aios/aios-gen-0001-lts.efi
umount {sbctl}
df --output=avail -B1 {esp}
umount -R {cand}
btrfs property set -ts {top}/@usr-cand ro true
btrfs property set -ts {top}/@etc-cand ro true
btrfs filesystem sync {top}
fsync {esp}/EFI/Linux
btrfs subvolume show {top}/@root-cand
btrfs subvolume delete --recursive {top}/@root-cand
";

fn esp(fx: &Fixture) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(fx.layout.uki_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn golden_apply() {
    let fx = Fixture::booted();
    let outcome = fx.run().unwrap();
    assert_eq!(fx.calls(), fx.expand(APPLY));
    assert_eq!(outcome.gen, aios_gen::GenId(8));
    assert_eq!(
        outcome.ukis,
        ["aios-gen-0008-cachyos+3.efi", "aios-gen-0008-lts+3.efi"]
    );
}

#[test]
fn golden_bootstrap() {
    let fx = Fixture::fresh();
    let outcome = fx.run().unwrap();
    assert_eq!(fx.calls(), fx.expand(BOOTSTRAP));
    assert_eq!(outcome.gen, aios_gen::GenId(1));
}

/// Names in `dir`, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// At `btrfs filesystem sync TOP`: the subvolumes have their generation names, and the
/// UKIs are still `.tmp` copies.
fn at_btrfs_sync(argv: &[&str]) {
    let top = Path::new(argv[3]);
    assert!(top.join("@usr-gen-0008").is_dir() && top.join("@etc-gen-0008").is_dir());
    let esp = names(&top.with_file_name("esp/EFI/Linux"));
    assert!(
        esp.contains(&"aios-gen-0008-cachyos+3.efi.tmp".to_string()),
        "{esp:?}"
    );
    assert!(
        !esp.contains(&"aios-gen-0008-cachyos+3.efi".to_string()),
        "{esp:?}"
    );
}

/// At the ESP fsync: both UKIs have their real names.
fn at_esp_fsync(argv: &[&str]) {
    let esp = names(Path::new(argv[1]));
    for uki in ["aios-gen-0008-cachyos+3.efi", "aios-gen-0008-lts+3.efi"] {
        assert!(esp.contains(&uki.to_string()), "{esp:?}");
    }
    assert!(!esp.iter().any(|n| n.ends_with(".tmp")), "{esp:?}");
}

#[test]
fn subvolumes_are_synced_before_ukis_get_their_names_and_those_before_bootctl() {
    let mut fx = Fixture::booted();
    fx.runner
        .on_success(&["btrfs", "filesystem", "sync"], at_btrfs_sync)
        .on_success(&["fsync"], at_esp_fsync);
    fx.run().unwrap();
    let tail: Vec<String> = fx
        .calls_after("btrfs property set -ts {top}/@etc-cand")
        .into_iter()
        .take(3)
        .collect();
    assert_eq!(
        tail,
        fx.expand(
            "
            btrfs filesystem sync {top}
            fsync {esp}/EFI/Linux
            bootctl set-default ''
            "
        )
    );
}

#[test]
fn a_failed_btrfs_sync_installs_no_uki() {
    let mut fx = Fixture::booted();
    fx.runner.fail_on(&["btrfs", "filesystem", "sync"]);
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::Finalize);
    assert_eq!(
        esp(&fx),
        ["aios-gen-0006-cachyos.efi", "aios-gen-0007-cachyos.efi"]
    );
}

#[test]
fn the_new_generation_lands_on_disk_and_on_the_esp() {
    let fx = Fixture::booted();
    fx.run().unwrap();
    let l = &fx.layout;
    assert!(l.subvol("@usr-gen-0008").is_dir());
    assert!(l.subvol("@etc-gen-0008").is_dir());
    fx.assert_no_candidates();
    assert_eq!(
        esp(&fx),
        [
            "aios-gen-0006-cachyos.efi",
            "aios-gen-0007-cachyos.efi",
            "aios-gen-0008-cachyos+3.efi",
            "aios-gen-0008-lts+3.efi",
        ]
    );
    let uki = fs::read_to_string(l.uki_dir().join("aios-gen-0008-lts+3.efi")).unwrap();
    assert_eq!(uki, "UKI lts");
}

#[test]
fn bootstrap_on_a_target_with_generations_is_refused_and_left_alone() {
    // Someone's installed system, maybe in the middle of its own apply.
    let fx = Fixture::fresh();
    for name in ["@gens/0001", "@usr-cand", "@etc-cand", "@root-cand"] {
        mkdir(&fx.layout.subvol(name));
    }
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::MountTop);
    assert_eq!(
        err.detail,
        format!("{} already holds generations", fx.layout.top.display())
    );
    assert!(fx.calls().is_empty());
    for name in ["@usr-cand", "@etc-cand", "@root-cand"] {
        assert!(fx.layout.subvol(name).is_dir(), "{name} deleted");
    }
}

#[test]
fn without_a_fallback_kernel_one_uki_is_built() {
    let mut fx = Fixture::booted();
    fx.set_manifest(&MANIFEST.replace("fallback = \"linux-cachyos-lts\"\n", ""));
    let outcome = fx.run().unwrap();
    assert_eq!(outcome.ukis, ["aios-gen-0008-cachyos+3.efi"]);
    assert!(fx
        .calls()
        .contains(&"arch-chroot {cand} pacman -Q -- linux-cachyos".to_string()));
    let ukify = "arch-chroot {cand} ukify";
    assert_eq!(
        fx.calls().iter().filter(|c| c.starts_with(ukify)).count(),
        1
    );
}

#[test]
fn stale_ukis_of_the_new_generation_are_replaced() {
    // Left by a gen-8 whose subvolumes are gone: one shares the new main UKI's entry id.
    let fx = Fixture::booted();
    for stale in ["aios-gen-0008-cachyos+1-2.efi", "aios-gen-0008-lts.efi"] {
        write(&fx.layout.uki_dir().join(stale), "stale", 0o644);
    }
    fx.run().unwrap();
    assert_eq!(
        esp(&fx),
        [
            "aios-gen-0006-cachyos.efi",
            "aios-gen-0007-cachyos.efi",
            "aios-gen-0008-cachyos+3.efi",
            "aios-gen-0008-lts+3.efi",
        ]
    );
}

#[test]
fn stale_esp_copies_are_removed() {
    let fx = Fixture::booted();
    write(
        &fx.layout.uki_dir().join("aios-gen-0005-cachyos+3.efi.tmp"),
        "x",
        0o644,
    );
    fx.run().unwrap();
    assert!(!esp(&fx).iter().any(|name| name.ends_with(".tmp")));
}

#[test]
fn a_kernel_without_modules_fails_the_uki_step() {
    let fx = Fixture::booted();
    fs::remove_file(
        fx.layout
            .cand
            .join("usr/lib/modules/6.18.55-2-cachyos-lts/pkgbase"),
    )
    .unwrap();
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::Uki);
    assert_eq!(
        err.detail,
        "no /usr/lib/modules/*/pkgbase names linux-cachyos-lts"
    );
}

#[test]
fn a_failed_initramfs_cleans_up() {
    let mut fx = Fixture::booted();
    let cand = fx.layout.cand.display().to_string();
    fx.runner.fail_on(&["arch-chroot", &cand, "mkinitcpio"]);
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::Uki);
    // The PCR key's bind goes first, so the key is out of reach before anything else.
    assert_eq!(
        fx.calls_after("arch-chroot {cand} mkinitcpio"),
        fx.expand(&format!("umount {{cand}}/var/tmp/aios/keys{CLEANUP_IMAGE}"))
    );
    fx.assert_no_candidates();
}

#[test]
fn a_failed_signature_cleans_up_and_leaves_the_esp_alone() {
    let mut fx = Fixture::booted();
    fx.runner.fail_on(&["sbctl"]);
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::Sign);
    assert_eq!(
        fx.calls_after("sbctl"),
        fx.expand(&format!("umount {{sbctl}}{CLEANUP_IMAGE}"))
    );
    assert_eq!(
        esp(&fx),
        ["aios-gen-0006-cachyos.efi", "aios-gen-0007-cachyos.efi"]
    );
}

fn panic_now(_: &[&str]) {
    panic!("injected panic");
}

#[test]
fn a_panicking_step_still_cleans_up() {
    let mut fx = Fixture::booted();
    fx.runner.on_success(&["sbctl"], panic_now);
    let caught = catch_unwind(AssertUnwindSafe(|| fx.run()));
    assert!(caught.is_err());
    // The Secure Boot keys are unbound first, even after a panic.
    assert_eq!(
        fx.calls_after("sbctl"),
        fx.expand(&format!("umount {{sbctl}}{CLEANUP_IMAGE}"))
    );
    fx.assert_no_candidates();
}

#[test]
fn a_candidate_tree_that_will_not_unmount_keeps_its_subvolumes() {
    let mut fx = Fixture::booted();
    fx.runner.fail_on(&["sbctl"]).fail_on(&["umount", "-R"]);
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::Sign);
    assert_eq!(
        fx.calls_after("sbctl"),
        fx.expand(
            "
            umount {sbctl}
            umount -R {cand}
            btrfs subvolume show {top}/@gens/.0008.tmp
            btrfs subvolume delete --recursive {top}/@gens/.0008.tmp
            umount {top}
            "
        ),
        "no subvolume is deleted while it is mounted; the image never is"
    );
    for name in ["@usr-cand", "@etc-cand", "@root-cand"] {
        assert!(fx.layout.subvol(name).is_dir(), "{name}");
    }
    assert!(!fx.layout.image_tmp(aios_gen::GenId(8)).exists());
}

#[test]
fn a_full_esp_runs_gc_then_fails() {
    let mut fx = Fixture::booted();
    fx.runner.respond(&["df"], Output::ok("Avail\n10\n"));
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::EspSpace);
    assert_eq!(
        err.detail,
        format!(
            "{} has 10 bytes free, the new UKIs need 22",
            fx.layout.esp.display()
        )
    );
    let mut expected = fx.expand("df --output=avail -B1 {esp}");
    expected.extend(fx.expand(CLEANUP_IMAGE));
    assert_eq!(
        fx.calls_after("df"),
        expected,
        "gc found nothing old enough to delete"
    );
}

/// Nothing is booted from a bootstrap target, and its ESP-space gc runs anyway.
#[test]
fn a_full_esp_in_bootstrap_runs_gc_without_a_booted_generation() {
    let mut fx = Fixture::fresh();
    fx.runner.respond(&["df"], Output::ok("Avail\n10\n"));
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::EspSpace);
    assert_eq!(
        err.detail,
        format!(
            "{} has 10 bytes free, the new UKIs need 22",
            fx.layout.esp.display()
        )
    );
}

#[test]
fn a_clean_apply_has_no_warnings() {
    let fx = Fixture::booted();
    let _daemon = fx.sentinel_daemon(common::SENTINEL_OK);
    assert_eq!(fx.run().unwrap().warnings, Vec::<String>::new());
}

#[test]
fn failures_after_the_main_uki_is_installed_are_warnings() {
    let mut fx = Fixture::booted();
    let top = fx.layout.top.display().to_string();
    fx.runner
        .fail_on(&["bootctl"])
        .fail_on(&["btrfs", "subvolume", "delete"])
        .fail_on(&["umount", &top]);
    let _daemon = fx.sentinel_daemon(common::SENTINEL_OK);
    let outcome = fx.run().unwrap();
    let root_cand = fx.layout.subvol("@root-cand");
    assert_eq!(
        outcome.warnings,
        [
            "`bootctl set-default ''` exited with status 1: injected failure; \
             `bootctl set-default ''` makes gen-0008 the default"
                .to_string(),
            format!(
                "`btrfs subvolume delete --recursive {}` exited with status 1: injected \
                 failure; the next boot deletes @root-cand",
                root_cand.display()
            ),
            format!("`umount {top}` exited with status 1: injected failure"),
        ]
    );
    assert_eq!(
        fx.calls_after("fsync"),
        fx.expand(
            "
            bootctl set-default ''
            btrfs subvolume show {top}/@root-cand
            btrfs subvolume delete --recursive {top}/@root-cand
            umount {top}
            "
        ),
        "no cleanup: gen-8 is installed"
    );
    assert!(fx.layout.subvol("@usr-gen-0008").is_dir());
    assert!(esp(&fx).contains(&"aios-gen-0008-cachyos+3.efi".to_string()));
}

#[test]
fn a_failed_esp_fsync_leaves_the_boot_default_alone() {
    let mut fx = Fixture::booted();
    fx.runner.fail_on(&["fsync"]);
    let _daemon = fx.sentinel_daemon(common::SENTINEL_OK);
    let outcome = fx.run().unwrap();
    assert_eq!(
        outcome.warnings,
        [format!(
            "{}: fsync: injected failure; the boot default is unchanged",
            fx.layout.uki_dir().display()
        )]
    );
    assert!(!fx.calls().iter().any(|c| c.starts_with("bootctl")));
}

/// At `btrfs filesystem sync TOP`, put a directory where the fallback UKI goes.
fn block_the_fallback_uki(argv: &[&str]) {
    let esp = Path::new(argv[3]).with_file_name("esp/EFI/Linux");
    fs::create_dir_all(esp.join("aios-gen-0008-lts+3.efi/x")).unwrap();
}

/// At `btrfs filesystem sync TOP`, put a directory where the main UKI goes.
fn block_the_main_uki(argv: &[&str]) {
    let esp = Path::new(argv[3]).with_file_name("esp/EFI/Linux");
    fs::create_dir_all(esp.join("aios-gen-0008-cachyos+3.efi/x")).unwrap();
}

#[test]
fn a_fallback_uki_that_cannot_be_installed_is_a_warning() {
    let mut fx = Fixture::booted();
    fx.runner
        .on_success(&["btrfs", "filesystem", "sync"], block_the_fallback_uki);
    let _daemon = fx.sentinel_daemon(common::SENTINEL_OK);
    let outcome = fx.run().unwrap();
    assert_eq!(outcome.warnings.len(), 1, "{:?}", outcome.warnings);
    assert!(
        outcome.warnings[0].ends_with("; gen-0008 is installed without this UKI"),
        "{:?}",
        outcome.warnings
    );
    assert_eq!(
        outcome.ukis,
        ["aios-gen-0008-cachyos+3.efi"],
        "what is on the ESP"
    );
    assert!(
        !esp(&fx).iter().any(|name| name.ends_with(".tmp")),
        "{:?}",
        esp(&fx)
    );
    assert!(fx.calls().contains(&"bootctl set-default ''".to_string()));
    assert!(esp(&fx).contains(&"aios-gen-0008-cachyos+3.efi".to_string()));
}

#[test]
fn a_main_uki_that_cannot_be_installed_fails_finalize() {
    let mut fx = Fixture::booted();
    fx.runner
        .on_success(&["btrfs", "filesystem", "sync"], block_the_main_uki);
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::Finalize);
    assert!(err.detail.starts_with("rename "), "{}", err.detail);
    assert!(!esp(&fx).iter().any(|name| name.ends_with(".tmp")));
    assert!(!fx.calls().iter().any(|c| c.starts_with("bootctl")));
}

#[test]
fn a_failed_finalize_deletes_the_candidates_and_esp_copies() {
    let mut fx = Fixture::booted();
    fx.runner.fail_on(&["btrfs", "property"]);
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::Finalize);
    let mut expected = fx.expand(CLEANUP_IMAGE);
    expected.remove(0);
    assert_eq!(fx.calls_after("btrfs property"), expected);
    fx.assert_no_candidates();
    assert_eq!(
        esp(&fx),
        ["aios-gen-0006-cachyos.efi", "aios-gen-0007-cachyos.efi"]
    );
    assert!(!fx.layout.subvol("@usr-gen-0008").exists());
}
