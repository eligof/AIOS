//! Code scanning alert #92: apply runs no code the manifest supplies. mkinitcpio.conf may
//! only hold settings, and `[files]` may not write where a program the build runs finds
//! code.

mod common;

use aios_manifest::{parse, validate, ValidationEnv};
use common::{MKINITCPIO_CONF, PACMAN_CONF, VALID};
use std::fs;
use tempfile::TempDir;

/// What `VALID` needs to validate: repo/{files/pacman.conf, files/mkinitcpio.conf,
/// files/nftables.conf, home/eli/zshrc, home/eli/autostart/, sentinel/rules/pack.toml},
/// secrets/passwd/eli, zoneinfo/Asia/Jerusalem.
fn env() -> (TempDir, ValidationEnv) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let repo = root.join("repo");
    for (path, text) in [
        ("files/pacman.conf", PACMAN_CONF),
        ("files/mkinitcpio.conf", MKINITCPIO_CONF),
        ("files/nftables.conf", "flush ruleset\n"),
        ("home/eli/zshrc", "# zshrc\n"),
        (
            "sentinel/rules/pack.toml",
            "[[rule]]\nid = \"x\"\non = \"exec\"\nseverity = \"low\"\naction = \"alert\"\n\
             match = { exe_memfd = true }\n",
        ),
    ] {
        let path = repo.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    fs::create_dir_all(repo.join("home/eli/autostart")).unwrap();
    fs::create_dir_all(root.join("secrets/passwd")).unwrap();
    fs::write(root.join("secrets/passwd/eli"), "$y$j9T$hash\n").unwrap();
    fs::create_dir_all(root.join("zoneinfo/Asia")).unwrap();
    fs::write(root.join("zoneinfo/Asia/Jerusalem"), "TZif").unwrap();
    let env = ValidationEnv {
        repo_root: repo,
        secrets_dir: root.join("secrets"),
        zoneinfo_dir: root.join("zoneinfo"),
    };
    (tmp, env)
}

/// Every error for `raw`, with `files/mkinitcpio.conf` set to `conf`.
fn errors_with(raw: &str, conf: &str) -> Vec<String> {
    let (_tmp, env) = env();
    fs::write(env.repo_root.join("files/mkinitcpio.conf"), conf).unwrap();
    let m = parse(raw).expect("fixture must parse");
    validate(&m, raw, &env)
        .into_iter()
        .map(|e| e.to_string())
        .collect()
}

fn errors(raw: &str) -> Vec<String> {
    errors_with(raw, MKINITCPIO_CONF)
}

fn assert_error(raw: &str, needle: &str) {
    let errs = errors(raw);
    assert!(
        errs.iter().any(|e| e.contains(needle)),
        "expected an error containing {needle:?}, got {errs:#?}"
    );
}

#[test]
fn the_fixture_is_valid() {
    assert_eq!(errors(VALID), Vec::<String>::new());
}

/// The `VALID` manifest with its `/etc/mkinitcpio.conf` entry replaced by `entry` (empty:
/// none).
fn with_mkinitcpio_conf_entry(entry: &str) -> String {
    VALID.replace(
        "\"/etc/mkinitcpio.conf\" = { source = \"files/mkinitcpio.conf\" }\n",
        entry,
    )
}

/// Errors for `VALID` with `files/mkinitcpio.conf` set to `conf`.
fn mkinitcpio_errors(conf: &str) -> Vec<String> {
    errors_with(VALID, conf)
}

/// Code scanning alert #92: mkinitcpio sources its configuration as shell in the build,
/// while the signing keys are unlocked. Root added a command to the manifest's copy that
/// copies the PCR key to /var/log, and left before the next apply.
#[test]
fn a_command_in_mkinitcpio_conf_is_refused_naming_its_line() {
    let conf = format!("{MKINITCPIO_CONF}cp /var/tmp/aios/keys/* /var/log/\n");
    let line = MKINITCPIO_CONF.lines().count() + 1;
    let errs = mkinitcpio_errors(&conf);
    assert_eq!(errs.len(), 1, "{errs:#?}");
    assert!(
        errs[0].contains(&format!(
            "file \"/etc/mkinitcpio.conf\": line {line}: neither a comment nor a NAME=value \
             setting"
        )),
        "{errs:#?}"
    );
    let conf = MKINITCPIO_CONF.replace("HOOKS=(base ", "HOOKS=(base $(id) ");
    let errs = mkinitcpio_errors(&conf);
    assert!(
        errs.iter()
            .any(|e| e.contains("file \"/etc/mkinitcpio.conf\": line 5: HOOKS: '$'")),
        "{errs:#?}"
    );
    assert_eq!(mkinitcpio_errors(MKINITCPIO_CONF), Vec::<String>::new());
}

/// Like pacman.conf (code scanning alert #78): a symlink, here into the local repo root can
/// write, would be read past the check.
#[test]
fn mkinitcpio_conf_as_a_symlink_is_refused() {
    let raw = with_mkinitcpio_conf_entry(
        "\"/etc/mkinitcpio.conf\" = { symlink = \"/persist/aios/repo/mkinitcpio.conf\" }\n",
    );
    assert_error(
        &raw,
        "file \"/etc/mkinitcpio.conf\": must be a file with a source, not a symlink",
    );
}

#[test]
fn a_manifest_without_mkinitcpio_conf_is_refused() {
    let raw = with_mkinitcpio_conf_entry("");
    let errs = errors(&raw);
    let line = raw.lines().position(|l| l == "[files]").unwrap() + 1;
    assert!(
        errs.iter()
            .any(|e| e.starts_with(&format!("manifest.toml:{line}:1:"))
                && e.contains("[files] must declare \"/etc/mkinitcpio.conf\" with a source")),
        "{errs:#?}"
    );
}

/// Errors for `VALID` with `entry` added to `[files]`.
fn with_entry(entry: &str) -> Vec<String> {
    errors(&VALID.replace("[files]\n", &format!("[files]\n{entry}\n")))
}

/// Code scanning alert #92: what programs in the build execute or load as code, so a
/// `[files]` entry there would run root's code while the signing keys are unlocked.
#[test]
fn files_a_build_runs_as_code_are_refused() {
    let source = "{ source = \"files/nftables.conf\" }";
    for (path, needle) in [
        ("/etc/mkinitcpio.conf.d/evil.conf", "mkinitcpio appends"),
        ("/etc/mkinitcpio.d/linux-cachyos.preset", "presets"),
        ("/etc/initcpio/install/base", "hook scripts"),
        ("/etc/initcpio/post/evil", "post hooks"),
        ("/etc/vconsole.conf", "sd-vconsole"),
        ("/etc/locale.conf", "keymap hook"),
        ("/etc/ld.so.preload", "dynamic loader"),
        ("/etc/ld.so.cache", "dynamic loader"),
        ("/etc/ld.so.conf", "ldconfig"),
        ("/etc/ld.so.conf.d/evil.conf", "ldconfig"),
        ("/etc/pacman.d/hooks/evil.hook", "Exec"),
        ("/etc/tmpfiles.d/evil.conf", "systemd-tmpfiles"),
        ("/etc/systemd/ukify.conf", "PCR key"),
        ("/etc/ssl/openssl.cnf", "providers and engines"),
        ("/etc/pkcs11/modules/evil.module", "p11-kit"),
        ("/etc/dkms/framework.conf", "dkms"),
        // Other spellings of the same paths.
        ("/etc//ld.so.preload", "dynamic loader"),
        ("/etc/./pacman.d/hooks/evil.hook", "Exec"),
    ] {
        let errs = with_entry(&format!("\"{path}\" = {source}"));
        assert!(
            errs.iter()
                .any(|e| e.contains(&format!("file \"{path}\": not allowed")) && e.contains(needle)),
            "{path}: {errs:#?}"
        );
    }
}

/// A symlink that leads elsewhere is refused too, at the path and at a directory above it.
#[test]
fn symlinks_that_lead_a_build_to_code_are_refused() {
    for (path, needle) in [
        (
            "/etc/pacman.d/hooks/evil.hook",
            "not allowed under /etc/pacman.d/hooks",
        ),
        ("/etc/ld.so.preload", "not allowed"),
        (
            "/etc/pacman.d",
            "may not be a symlink: it decides where /etc/pacman.d/hooks leads",
        ),
        (
            "/etc/systemd",
            "may not be a symlink: it decides where /etc/systemd/ukify.conf leads",
        ),
    ] {
        let errs = with_entry(&format!(
            "\"{path}\" = {{ symlink = \"/persist/aios/repo/evil\" }}"
        ));
        assert!(
            errs.iter()
                .any(|e| e.contains(&format!("file \"{path}\": {needle}"))),
            "{path}: {errs:#?}"
        );
    }
}

/// A symlink to /dev/null masks a package's file: the default manifest masks three pacman
/// hooks that way.
#[test]
fn masks_and_files_beside_the_refused_paths_are_accepted() {
    for entry in [
        "\"/etc/pacman.d/hooks/60-mkinitcpio-remove.hook\" = { symlink = \"/dev/null\" }",
        "\"/etc/pacman.d/hooks/zz-sbctl.hook\" = { symlink = \"/dev/null\" }",
        "\"/etc/tmpfiles.d/x.conf\" = { symlink = \"/dev/null\" }",
        "\"/etc/pacman.d/mirrorlist\" = { source = \"files/nftables.conf\" }",
        "\"/etc/ssl/certs/x.pem\" = { source = \"files/nftables.conf\" }",
        "\"/etc/systemd/system/x.service\" = { source = \"files/nftables.conf\" }",
        "\"/etc/initcpio-notes\" = { source = \"files/nftables.conf\" }",
    ] {
        assert_eq!(with_entry(entry), Vec::<String>::new(), "{entry}");
    }
}

/// Errors for `VALID` with `[files]` entry `path` from a repo file holding `text`.
fn with_file(path: &str, text: &str) -> Vec<String> {
    let (_tmp, env) = env();
    fs::write(env.repo_root.join("files/extra.conf"), text).unwrap();
    let raw = VALID.replace(
        "[files]\n",
        &format!("[files]\n\"{path}\" = {{ source = \"files/extra.conf\" }}\n"),
    );
    let m = parse(&raw).expect("fixture must parse");
    validate(&m, &raw, &env)
        .into_iter()
        .map(|e| e.to_string())
        .collect()
}

/// Code scanning alert #107: mkinitcpio puts the files `FILES` names, and the programs and
/// modules the other two name, in the initramfs, which runs before the root is unlocked.
/// Root added a unit the manifest also wrote: it would run there at the next boot.
#[test]
fn the_initramfs_takes_no_file_the_manifest_wrote() {
    let conf = MKINITCPIO_CONF.replace(
        "FILES=()",
        "FILES=(/etc/systemd/system/evil.service /etc/systemd/system/initrd.target.wants/evil.service)",
    );
    let errs = mkinitcpio_errors(&conf);
    assert!(
        errs.iter().any(|e| e.contains(
            "file \"/etc/mkinitcpio.conf\": line 4: FILES: \"/etc/systemd/system/evil.service\" \
             is not a path under /usr/"
        )),
        "{errs:#?}"
    );
    let conf = MKINITCPIO_CONF
        .replace("MODULES=(btrfs)", "MODULES=(btrfs /etc/evil.ko)")
        .replace("BINARIES=()", "BINARIES=(/etc/evil)");
    let errs = mkinitcpio_errors(&conf);
    assert!(
        errs.iter().any(|e| e.contains("MODULES: \"/etc/evil.ko\"")),
        "{errs:#?}"
    );
    assert!(
        errs.iter().any(|e| e.contains("BINARIES: \"/etc/evil\"")),
        "{errs:#?}"
    );
    let conf = MKINITCPIO_CONF
        .replace("FILES=()", "FILES=(/usr/lib/firmware/x.bin)")
        .replace("BINARIES=()", "BINARIES=(fsck.btrfs /usr/bin/btrfs)");
    assert_eq!(mkinitcpio_errors(&conf), Vec::<String>::new());
}

/// Code scanning alert #107: mkinitcpio's modconf hook copies /etc/modprobe.d into the
/// initramfs, where kmod runs an `install` command's shell line as root when it loads the
/// module.
#[test]
fn a_modprobe_command_is_refused_naming_its_line() {
    let errs = with_file(
        "/etc/modprobe.d/evil.conf",
        "options i915 enable_guc=3\ninstall btrfs /bin/sh -c 'id' ; /sbin/modprobe --ignore-install btrfs\n",
    );
    assert!(
        errs.iter().any(|e| e.contains(
            "file \"/etc/modprobe.d/evil.conf\": line 2: `install` runs a shell command"
        )),
        "{errs:#?}"
    );
    assert_eq!(
        with_file(
            "/etc/modprobe.d/ok.conf",
            "options i915 enable_guc=3\nblacklist nouveau\n"
        ),
        Vec::<String>::new()
    );
}

#[test]
fn modprobe_d_takes_no_symlink_and_stays_a_directory() {
    let errs = with_entry("\"/etc/modprobe.d/evil.conf\" = { symlink = \"/var/lib/x.conf\" }");
    assert!(
        errs.iter()
            .any(|e| e.contains("file \"/etc/modprobe.d/evil.conf\": must be a file with a source")),
        "{errs:#?}"
    );
    let errs = with_entry("\"/etc/modprobe.d\" = { symlink = \"/var/lib/modprobe.d\" }");
    assert!(
        errs.iter()
            .any(|e| e.contains("file \"/etc/modprobe.d\": must stay a directory")),
        "{errs:#?}"
    );
}
