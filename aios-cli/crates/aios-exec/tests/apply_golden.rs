mod common;

use aios_exec::{Output, Step};
use common::{mkdir, write, Fixture, CLEANUP_IMAGE, MANIFEST};
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

const APPLY: &str = "
mount -t btrfs -o subvolid=5 /dev/mapper/aios {top}
mount --make-rprivate {top}
{git} rev-parse --short 3f9c2a1b5d7e9f00112233445566778899aabbcc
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
arch-chroot {cand} pacman-key --init --gpgdir /etc/pacman.d/gnupg
arch-chroot {cand} pacman-key --populate --gpgdir /etc/pacman.d/gnupg
arch-chroot {cand} pacman -Syu --needed --noconfirm --gpgdir /etc/pacman.d/gnupg -- {set}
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
arch-chroot {cand} unshare --mount --propagation private sh -c 'mkdir -p /var/tmp/aios/etc && mount -t tmpfs -o nosuid,nodev,noexec,mode=0755 aios-etc /var/tmp/aios/etc && cd /etc && cp -a mkinitcpio.conf modprobe.d vconsole.conf passwd group nsswitch.conf ld.so.cache os-release /var/tmp/aios/etc && mount -o remount,bind,ro /var/tmp/aios/etc && mount --bind /var/tmp/aios/etc /etc && cd / && exec mkinitcpio \"$@\"' mkinitcpio -k 7.3.0-4-cachyos -g /var/tmp/aios/initramfs-cachyos.img
arch-chroot {cand} unshare --mount --propagation private sh -c 'mkdir -p /var/tmp/aios/etc && mount -t tmpfs -o nosuid,nodev,noexec,mode=0755 aios-etc /var/tmp/aios/etc && cd /etc && cp -a mkinitcpio.conf modprobe.d vconsole.conf passwd group nsswitch.conf ld.so.cache os-release /var/tmp/aios/etc && mount -o remount,bind,ro /var/tmp/aios/etc && mount --bind /var/tmp/aios/etc /etc && cd / && exec mkinitcpio \"$@\"' mkinitcpio -k 6.18.55-2-cachyos-lts -g /var/tmp/aios/initramfs-lts.img
mount --bind {keys}/pcr {cand}/var/tmp/aios/keys
mount -o remount,bind,ro {cand}/var/tmp/aios/keys
arch-chroot {cand} ukify build --linux=/usr/lib/modules/7.3.0-4-cachyos/vmlinuz --initrd=/var/tmp/aios/initramfs-cachyos.img --cmdline=@/var/tmp/aios/cmdline --os-release=@/usr/lib/os-release --pcr-private-key=/var/tmp/aios/keys/tpm2-pcr-private-key.pem --pcr-public-key=/var/tmp/aios/keys/tpm2-pcr-public-key.pem --phases=enter-initrd --output=/var/tmp/aios/aios-gen-0008-cachyos.efi
arch-chroot {cand} ukify build --linux=/usr/lib/modules/6.18.55-2-cachyos-lts/vmlinuz --initrd=/var/tmp/aios/initramfs-lts.img --cmdline=@/var/tmp/aios/cmdline --os-release=@/usr/lib/os-release --pcr-private-key=/var/tmp/aios/keys/tpm2-pcr-private-key.pem --pcr-public-key=/var/tmp/aios/keys/tpm2-pcr-public-key.pem --phases=enter-initrd --output=/var/tmp/aios/aios-gen-0008-lts.efi
umount {cand}/var/tmp/aios/keys
mount --bind {keys}/sbctl {sbctl}
sbctl sign {cand}/var/tmp/aios/aios-gen-0008-cachyos.efi
sbctl --disable-landlock verify --json {cand}/var/tmp/aios/aios-gen-0008-cachyos.efi
sbctl sign {cand}/var/tmp/aios/aios-gen-0008-lts.efi
sbctl --disable-landlock verify --json {cand}/var/tmp/aios/aios-gen-0008-lts.efi
sbctl --disable-landlock verify --json {esp}/EFI/BOOT/BOOTX64.EFI
sbctl --disable-landlock verify --json {esp}/EFI/systemd/systemd-bootx64.efi
umount {sbctl}
df --output=avail -B1 {esp}
umount -R {cand}
btrfs property set -ts {top}/@gens/.0008.tmp ro true
btrfs filesystem sync {top}
fsync {esp}/EFI/Linux
bootctl set-default ''
btrfs subvolume show {top}/@usr-cand
btrfs subvolume delete --recursive {top}/@usr-cand
btrfs subvolume show {top}/@etc-cand
btrfs subvolume delete --recursive {top}/@etc-cand
btrfs subvolume show {top}/@root-cand
btrfs subvolume delete --recursive {top}/@root-cand
umount {top}
";

const BOOTSTRAP: &str = "
mount --make-rprivate {top}
{git} rev-parse --short 3f9c2a1b5d7e9f00112233445566778899aabbcc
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
pacstrap -C {run}/aios-pacstrap.conf {cand} --dbpath={cand}/usr/lib/pacman/ --gpgdir=/etc/pacman.d/gnupg {set}
arch-chroot {cand} rm -rf -- /etc/pacman.d/gnupg
arch-chroot {cand} pacman-key --init --gpgdir /etc/pacman.d/gnupg
arch-chroot {cand} pacman-key --populate --gpgdir /etc/pacman.d/gnupg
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
arch-chroot {cand} unshare --mount --propagation private sh -c 'mkdir -p /var/tmp/aios/etc && mount -t tmpfs -o nosuid,nodev,noexec,mode=0755 aios-etc /var/tmp/aios/etc && cd /etc && cp -a mkinitcpio.conf modprobe.d vconsole.conf passwd group nsswitch.conf ld.so.cache os-release /var/tmp/aios/etc && mount -o remount,bind,ro /var/tmp/aios/etc && mount --bind /var/tmp/aios/etc /etc && cd / && exec mkinitcpio \"$@\"' mkinitcpio -k 7.3.0-4-cachyos -g /var/tmp/aios/initramfs-cachyos.img
arch-chroot {cand} unshare --mount --propagation private sh -c 'mkdir -p /var/tmp/aios/etc && mount -t tmpfs -o nosuid,nodev,noexec,mode=0755 aios-etc /var/tmp/aios/etc && cd /etc && cp -a mkinitcpio.conf modprobe.d vconsole.conf passwd group nsswitch.conf ld.so.cache os-release /var/tmp/aios/etc && mount -o remount,bind,ro /var/tmp/aios/etc && mount --bind /var/tmp/aios/etc /etc && cd / && exec mkinitcpio \"$@\"' mkinitcpio -k 6.18.55-2-cachyos-lts -g /var/tmp/aios/initramfs-lts.img
mount --bind {keys}/pcr {cand}/var/tmp/aios/keys
mount -o remount,bind,ro {cand}/var/tmp/aios/keys
arch-chroot {cand} ukify build --linux=/usr/lib/modules/7.3.0-4-cachyos/vmlinuz --initrd=/var/tmp/aios/initramfs-cachyos.img --cmdline=@/var/tmp/aios/cmdline --os-release=@/usr/lib/os-release --pcr-private-key=/var/tmp/aios/keys/tpm2-pcr-private-key.pem --pcr-public-key=/var/tmp/aios/keys/tpm2-pcr-public-key.pem --phases=enter-initrd --output=/var/tmp/aios/aios-gen-0001-cachyos.efi
arch-chroot {cand} ukify build --linux=/usr/lib/modules/6.18.55-2-cachyos-lts/vmlinuz --initrd=/var/tmp/aios/initramfs-lts.img --cmdline=@/var/tmp/aios/cmdline --os-release=@/usr/lib/os-release --pcr-private-key=/var/tmp/aios/keys/tpm2-pcr-private-key.pem --pcr-public-key=/var/tmp/aios/keys/tpm2-pcr-public-key.pem --phases=enter-initrd --output=/var/tmp/aios/aios-gen-0001-lts.efi
umount {cand}/var/tmp/aios/keys
mount --bind {keys}/sbctl {sbctl}
sbctl sign {cand}/var/tmp/aios/aios-gen-0001-cachyos.efi
sbctl --disable-landlock verify --json {cand}/var/tmp/aios/aios-gen-0001-cachyos.efi
sbctl sign {cand}/var/tmp/aios/aios-gen-0001-lts.efi
sbctl --disable-landlock verify --json {cand}/var/tmp/aios/aios-gen-0001-lts.efi
umount {sbctl}
df --output=avail -B1 {esp}
umount -R {cand}
btrfs property set -ts {top}/@gens/.0001.tmp ro true
btrfs filesystem sync {top}
fsync {esp}/EFI/Linux
btrfs subvolume show {top}/@usr-cand
btrfs subvolume delete --recursive {top}/@usr-cand
btrfs subvolume show {top}/@etc-cand
btrfs subvolume delete --recursive {top}/@etc-cand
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

/// At `btrfs property set -ts {top}/@gens/.0008.tmp ro true`: the image is still under its
/// `.tmp` name, so it is read-only before it is a generation.
fn at_set_readonly(argv: &[&str]) {
    let tmp = Path::new(argv[4]);
    assert!(tmp.ends_with("@gens/.0008.tmp"), "{argv:?}");
    assert!(tmp.is_dir());
    assert!(!tmp.with_file_name("0008").exists());
}

/// At `btrfs filesystem sync TOP`: the image has its generation name, and the UKIs are
/// still `.tmp` copies.
fn at_btrfs_sync(argv: &[&str]) {
    let top = Path::new(argv[3]);
    assert!(top.join("@gens/0008/generation.toml").is_file());
    assert!(!top.join("@gens/.0008.tmp").exists());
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
fn the_generation_is_synced_before_ukis_get_their_names_and_those_before_bootctl() {
    let mut fx = Fixture::booted();
    fx.runner
        .on_success(&["btrfs", "property", "set"], at_set_readonly)
        .on_success(&["btrfs", "filesystem", "sync"], at_btrfs_sync)
        .on_success(&["fsync"], at_esp_fsync);
    fx.run().unwrap();
    let tail: Vec<String> = fx
        .calls_after("umount -R {cand}")
        .into_iter()
        .take(4)
        .collect();
    assert_eq!(
        tail,
        fx.expand(
            "
            btrfs property set -ts {top}/@gens/.0008.tmp ro true
            btrfs filesystem sync {top}
            fsync {esp}/EFI/Linux
            bootctl set-default ''
            "
        )
    );
}

/// What cleanup does once finalize renamed the image to `@gens/0008` but before the main
/// UKI is installed: that generation would never boot, so it goes with the candidates.
const CLEANUP_RENAMED: &str = "
btrfs subvolume show {top}/@usr-cand
btrfs subvolume delete --recursive {top}/@usr-cand
btrfs subvolume show {top}/@etc-cand
btrfs subvolume delete --recursive {top}/@etc-cand
btrfs subvolume show {top}/@root-cand
btrfs subvolume delete --recursive {top}/@root-cand
btrfs subvolume show {top}/@gens/0008
btrfs subvolume delete --recursive {top}/@gens/0008
umount {top}
";

#[test]
fn a_failed_btrfs_sync_installs_no_uki_and_deletes_the_generation() {
    let mut fx = Fixture::booted();
    fx.runner.fail_on(&["btrfs", "filesystem", "sync"]);
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::Finalize);
    assert_eq!(
        fx.calls_after("btrfs filesystem sync"),
        fx.expand(CLEANUP_RENAMED)
    );
    assert_eq!(
        esp(&fx),
        ["aios-gen-0006-cachyos.efi", "aios-gen-0007-cachyos.efi"]
    );
    let l = &fx.layout;
    assert!(!l.gen_dir(aios_gen::GenId(8)).exists());
    assert!(!l.image_tmp(aios_gen::GenId(8)).exists());
    assert!(l.gen_dir(aios_gen::GenId(7)).is_dir());
    fx.assert_no_candidates();
}

/// At `btrfs property set`, put a non-empty directory where the generation goes.
fn take_the_generation_name(argv: &[&str]) {
    let tmp = Path::new(argv[4]);
    fs::create_dir_all(tmp.with_file_name("0008/x")).unwrap();
}

/// A rename that fails leaves the image under its `.tmp` name, and what is at `@gens/0008`
/// was never this apply's.
#[test]
fn an_image_that_cannot_be_renamed_is_deleted_and_the_name_is_left_alone() {
    let mut fx = Fixture::booted();
    fx.runner
        .on_success(&["btrfs", "property", "set"], take_the_generation_name);
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::Finalize);
    assert!(err.detail.starts_with("rename "), "{}", err.detail);
    let mut expected = fx.expand(CLEANUP_IMAGE);
    expected.remove(0);
    assert_eq!(fx.calls_after("btrfs property set"), expected);
    let l = &fx.layout;
    assert!(!l.image_tmp(aios_gen::GenId(8)).exists());
    assert!(l.gen_dir(aios_gen::GenId(8)).join("x").is_dir());
    assert!(!fx.calls().iter().any(|c| c.starts_with("btrfs filesystem")));
}

#[test]
fn the_new_generation_lands_on_disk_and_on_the_esp() {
    let fx = Fixture::booted();
    fx.run().unwrap();
    let l = &fx.layout;
    let gen = aios_gen::GenId(8);
    assert!(l.gen_dir(gen).join("generation.toml").is_file());
    assert!(!l.image_tmp(gen).exists());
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

/// Code scanning alert #92: mkinitcpio sources its configuration and hooks as shell, so the
/// PCR key is bound only after every initramfs is built, and only ukify runs while it is.
#[test]
fn the_pcr_key_is_bound_only_while_ukify_runs() {
    let fx = Fixture::booted();
    fx.run().unwrap();
    let calls = fx.calls();
    let at = |line: &str| {
        calls
            .iter()
            .position(|c| c == line)
            .unwrap_or_else(|| panic!("no call {line:?} in {calls:#?}"))
    };
    let (bind, unbind) = (
        at("mount --bind {keys}/pcr {cand}/var/tmp/aios/keys"),
        at("umount {cand}/var/tmp/aios/keys"),
    );
    assert_eq!(
        calls[bind + 1..unbind]
            .iter()
            .map(|c| c.split(" --").next().unwrap())
            .collect::<Vec<_>>(),
        [
            "mount -o remount,bind,ro {cand}/var/tmp/aios/keys",
            "arch-chroot {cand} ukify build",
            "arch-chroot {cand} ukify build",
        ]
    );
    let mkinitcpio: Vec<usize> = (0..calls.len())
        .filter(|&i| calls[i].starts_with("arch-chroot {cand} unshare"))
        .collect();
    assert_eq!(mkinitcpio.len(), 2);
    assert!(mkinitcpio.iter().all(|&i| i < bind), "{calls:#?}");
}

#[test]
fn a_failed_initramfs_cleans_up() {
    let mut fx = Fixture::booted();
    let cand = fx.layout.cand.display().to_string();
    fx.runner.fail_on(&["arch-chroot", &cand, "unshare"]);
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::Uki);
    // The PCR key was never bound, so there is nothing to unbind (code scanning alert #92).
    assert_eq!(
        fx.calls_after("arch-chroot {cand} unshare"),
        fx.expand(CLEANUP_IMAGE)
    );
    assert!(!fx.calls().iter().any(|c| c.contains("/var/tmp/aios/keys")));
    fx.assert_no_candidates();
}

#[test]
fn a_failed_ukify_unbinds_the_pcr_key_first() {
    let mut fx = Fixture::booted();
    let cand = fx.layout.cand.display().to_string();
    fx.runner.fail_on(&["arch-chroot", &cand, "ukify"]);
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::Uki);
    // The PCR key's bind goes first, so the key is out of reach before anything else.
    assert_eq!(
        fx.calls_after("arch-chroot {cand} ukify"),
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
    let mut expected = vec![
        "`bootctl set-default ''` exited with status 1: injected failure; \
             `bootctl set-default ''` makes gen-0008 the default"
            .to_string(),
    ];
    for name in ["@usr-cand", "@etc-cand", "@root-cand"] {
        expected.push(format!(
            "`btrfs subvolume delete --recursive {}` exited with status 1: injected \
             failure; the next boot deletes {name}",
            fx.layout.subvol(name).display()
        ));
    }
    expected.push(format!(
        "`umount {top}` exited with status 1: injected failure"
    ));
    assert_eq!(outcome.warnings, expected);
    assert_eq!(
        fx.calls_after("fsync"),
        fx.expand(
            "
            bootctl set-default ''
            btrfs subvolume show {top}/@usr-cand
            btrfs subvolume delete --recursive {top}/@usr-cand
            btrfs subvolume show {top}/@etc-cand
            btrfs subvolume delete --recursive {top}/@etc-cand
            btrfs subvolume show {top}/@root-cand
            btrfs subvolume delete --recursive {top}/@root-cand
            umount {top}
            "
        ),
        "no cleanup: gen-8 is installed"
    );
    assert!(fx.layout.gen_dir(aios_gen::GenId(8)).is_dir());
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
    assert_eq!(
        fx.calls_after("btrfs filesystem sync"),
        fx.expand(CLEANUP_RENAMED),
        "gen-8 has no main UKI, so it would never boot"
    );
    assert!(!fx.layout.gen_dir(aios_gen::GenId(8)).exists());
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
    let l = &fx.layout;
    assert!(!l.image_tmp(aios_gen::GenId(8)).exists());
    assert!(!l.gen_dir(aios_gen::GenId(8)).exists());
}
