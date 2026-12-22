//! systemd-boot on the ESP follows the candidate's systemd package, every signature is
//! checked, and the hardening cmdline is the candidate's own (base ISO spec §4.3).

mod common;

use aios_exec::{hardening_cmdline, Output, Step};
use common::{loader, write, Fixture, LOADERS, LOADER_VERSION, UNSIGNED};
use std::fs;
use std::path::Path;

const OLD: &str = "262.1-1-arch";
const VERIFY: [&str; 4] = ["sbctl", "--disable-landlock", "verify", "--json"];

fn on_esp(fx: &Fixture, path: &str) -> String {
    fs::read_to_string(fx.layout.esp.join(path)).unwrap()
}

fn outdated() -> Fixture {
    let fx = Fixture::booted();
    for path in LOADERS {
        write(&fx.layout.esp.join(path), &loader(OLD), 0o644);
    }
    fx
}

/// The answer to `sbctl verify` for the file `path` only.
fn verify_says(fx: &mut Fixture, path: &Path, out: Output) {
    let mut argv = VERIFY.to_vec();
    argv.push(path.to_str().unwrap());
    fx.runner.respond(&argv, out);
}

fn assert_no_tmp(fx: &Fixture) {
    for path in LOADERS {
        assert!(!fx.layout.esp.join(format!("{path}.tmp")).exists());
    }
}

#[test]
fn a_current_signed_loader_is_left_alone() {
    let fx = Fixture::booted();
    let outcome = fx.run().unwrap();
    let signed = fx
        .calls()
        .iter()
        .filter(|c| c.starts_with("sbctl sign"))
        .count();
    assert_eq!(signed, 2, "the UKIs only");
    assert!(outcome.notices.iter().all(|n| !n.contains("boot loader")));
}

/// Signed in the candidate, installed one at a time, both before the main UKI's rename.
#[test]
fn an_older_loader_is_replaced_by_the_candidates() {
    let mut fx = outdated();
    fx.runner.on_success(&["fsync"], |argv| {
        if argv[1].ends_with("EFI/BOOT") {
            let esp = Path::new(argv[1]).parent().unwrap();
            let main = fs::read_to_string(esp.join("systemd/systemd-bootx64.efi")).unwrap();
            assert_eq!(main, loader(OLD));
            assert!(!esp.join("Linux/aios-gen-0008-cachyos+3.efi").exists());
        }
    });
    fx.run().unwrap();
    for path in LOADERS {
        assert_eq!(on_esp(&fx, path), loader(LOADER_VERSION));
    }
    assert_no_tmp(&fx);
    let calls = fx.calls();
    let built = "{cand}/var/tmp/aios/systemd-bootx64.efi";
    let sign = calls
        .iter()
        .position(|c| *c == format!("sbctl sign {built}"))
        .unwrap();
    assert_eq!(
        calls[sign + 1],
        format!("sbctl --disable-landlock verify --json {built}")
    );
    assert_eq!(calls[sign + 2], "umount {sbctl}");
    assert_eq!(
        fx.calls_after("btrfs filesystem sync")[..3],
        fx.expand("fsync {esp}/EFI/BOOT\nfsync {esp}/EFI/systemd\nfsync {esp}/EFI/Linux")
    );
}

/// Of the right version, but not signed with our key, or damaged (sbctl then exits 1).
#[test]
fn a_loader_without_our_signature_is_replaced() {
    for path in LOADERS {
        for answer in [Output::ok(UNSIGNED), Output::failed(1, "incorrect digest")] {
            let mut fx = Fixture::booted();
            let bad = fx.layout.esp.join(path);
            write(&bad, &format!("{} bad", loader(LOADER_VERSION)), 0o644);
            verify_says(&mut fx, &bad, answer);
            fx.run().unwrap();
            assert_eq!(on_esp(&fx, path), loader(LOADER_VERSION));
            let synced = fx.calls().iter().filter(|c| c.starts_with("fsync")).count();
            assert_eq!(synced, 2, "this loader's directory and EFI/Linux");
        }
    }
}

#[test]
fn another_systems_fallback_loader_is_left_alone() {
    let fx = outdated();
    write(&fx.layout.esp.join(LOADERS[0]), "MZ grub", 0o644);
    fx.run().unwrap();
    assert_eq!(on_esp(&fx, LOADERS[0]), "MZ grub");
    assert_eq!(on_esp(&fx, LOADERS[1]), loader(LOADER_VERSION));
}

/// The firmware's boot entry names the main copy.
#[test]
fn a_missing_main_loader_is_put_back_and_a_missing_fallback_is_not() {
    let fx = Fixture::booted();
    fs::remove_dir_all(fx.layout.esp.join("EFI/systemd")).unwrap();
    fs::remove_file(fx.layout.esp.join(LOADERS[0])).unwrap();
    fx.run().unwrap();
    assert_eq!(on_esp(&fx, LOADERS[1]), loader(LOADER_VERSION));
    assert!(!fx.layout.esp.join(LOADERS[0]).exists());
}

#[test]
fn a_main_loader_that_is_not_systemd_boot_is_a_notice() {
    let fx = Fixture::booted();
    write(&fx.layout.esp.join(LOADERS[1]), "MZ other", 0o644);
    let outcome = fx.run().unwrap();
    assert!(outcome
        .notices
        .iter()
        .any(|n| n.contains("is not systemd-boot")));
    assert_eq!(on_esp(&fx, LOADERS[1]), "MZ other");
}

/// The fallback is replaced, then the ESP fails: the main copy is still the old, whole one,
/// and gen-8 is not installed.
#[test]
fn a_failure_between_the_two_renames_leaves_both_loaders_whole() {
    let mut fx = outdated();
    let dir = fx.layout.esp.join("EFI/BOOT").display().to_string();
    fx.runner.fail_on(&["fsync", &dir]);
    assert_eq!(fx.run().unwrap_err().step, Step::Finalize);
    assert_eq!(on_esp(&fx, LOADERS[0]), loader(LOADER_VERSION));
    assert_eq!(on_esp(&fx, LOADERS[1]), loader(OLD));
    assert_no_tmp(&fx);
    assert!(!fx
        .layout
        .uki_dir()
        .join("aios-gen-0008-cachyos+3.efi")
        .exists());
}

/// `sbctl sign` said nothing was wrong; nothing may reach the ESP all the same.
#[test]
fn a_file_left_unsigned_fails_the_step() {
    for name in [
        "aios-gen-0008-cachyos.efi",
        "aios-gen-0008-lts.efi",
        "systemd-bootx64.efi",
    ] {
        let mut fx = outdated();
        let built = fx.layout.cand.join("var/tmp/aios").join(name);
        verify_says(&mut fx, &built, Output::ok(UNSIGNED));
        let err = fx.run().unwrap_err();
        assert_eq!(err.step, Step::Sign, "{name}");
        assert!(err.detail.contains(name) && err.detail.contains("not signed"));
        assert!(fx.calls().contains(&"umount {sbctl}".to_string()));
        assert_eq!(on_esp(&fx, LOADERS[1]), loader(OLD));
        assert!(!fx
            .layout
            .uki_dir()
            .join("aios-gen-0008-cachyos+3.efi")
            .exists());
        assert_no_tmp(&fx);
    }
}

#[test]
fn a_failure_before_the_renames_leaves_the_loader_and_no_copies() {
    let mut fx = outdated();
    fx.runner.fail_on(&["btrfs", "filesystem", "sync"]);
    assert_eq!(fx.run().unwrap_err().step, Step::Finalize);
    for path in LOADERS {
        assert_eq!(on_esp(&fx, path), loader(OLD));
    }
    assert_no_tmp(&fx);
}

#[test]
fn bootstrap_leaves_the_loader_to_the_installer() {
    let fx = Fixture::fresh();
    let outcome = fx.run().unwrap();
    assert!(!fx.layout.esp.join(LOADERS[1]).exists());
    assert!(outcome.notices.iter().all(|n| !n.contains("boot loader")));
}

/// At the image step: what the new generation's rendered cmdline holds.
fn cmdline_has_the_new_token(argv: &[&str]) {
    let line = fs::read_to_string(Path::new(argv[3]).join("kernel/cmdline")).unwrap();
    assert!(line.contains("new_token=1"), "{line}");
    assert!(!line.contains("init_on_alloc=1"), "{line}");
}

/// The generation that installs a new aios-base boots with that aios-base's hardening.
#[test]
fn the_hardening_cmdline_is_the_candidates() {
    let mut fx = Fixture::booted();
    let path = hardening_cmdline(&fx.layout.cand.join("usr"));
    write(&path, "new_token=1\n", 0o644);
    let etc = fx.layout.cand.join("etc").display().to_string();
    fx.runner
        .on_success(&["cp", "-a", "-T", &etc], cmdline_has_the_new_token);
    fx.run().unwrap();
    let uki = fs::read_to_string(fx.layout.cand.join("var/tmp/aios/cmdline")).unwrap();
    assert!(uki.contains("new_token=1"), "{uki}");
}

#[test]
fn a_candidate_without_the_hardening_cmdline_is_refused() {
    let fx = Fixture::booted();
    fs::remove_file(hardening_cmdline(&fx.layout.cand.join("usr"))).unwrap();
    let err = fx.run().unwrap_err();
    assert_eq!(err.step, Step::RenderEtc);
    assert!(err.detail.contains("cmdline-hardening"));
}
