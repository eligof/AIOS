mod common;

use aios_manifest::{load, parse, validate, ValidationEnv};
use common::{MKINITCPIO_CONF, PACMAN_CONF, VALID};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

/// One rule that passes `sentinel-rules` validation.
const GOOD_RULE: &str = "[[rule]]\nid = \"x\"\non = \"exec\"\nseverity = \"low\"\n\
                         action = \"alert\"\nmatch = { exe_memfd = true }\n";

/// Temp layout: repo/sentinel/rules/pack.toml (the default rule directory),
/// repo/{files/pacman.conf, files/mkinitcpio.conf, files/nftables.conf, home/eli/zshrc,
/// home/eli/autostart/}, secrets/passwd/eli, zoneinfo/Asia/Jerusalem.
fn env() -> (TempDir, ValidationEnv) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let repo = root.join("repo");
    fs::create_dir_all(repo.join("files")).unwrap();
    fs::write(repo.join("files/pacman.conf"), PACMAN_CONF).unwrap();
    fs::write(repo.join("files/mkinitcpio.conf"), MKINITCPIO_CONF).unwrap();
    fs::write(repo.join("files/nftables.conf"), "flush ruleset\n").unwrap();
    fs::create_dir_all(repo.join("home/eli/autostart")).unwrap();
    fs::write(repo.join("home/eli/zshrc"), "# zshrc\n").unwrap();
    fs::create_dir_all(repo.join("sentinel/rules")).unwrap();
    fs::write(repo.join("sentinel/rules/pack.toml"), GOOD_RULE).unwrap();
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

fn errors(raw: &str) -> Vec<String> {
    let (_tmp, env) = env();
    let m = parse(raw).expect("fixture must parse");
    validate(&m, raw, &env)
        .into_iter()
        .map(|e| e.to_string())
        .collect()
}

fn assert_error(raw: &str, needle: &str) {
    let errs = errors(raw);
    assert!(
        errs.iter().any(|e| e.contains(needle)),
        "expected an error containing {needle:?}, got {errs:#?}"
    );
}

#[test]
fn valid_manifest_has_no_errors() {
    assert_eq!(errors(VALID), Vec::<String>::new());
}

#[test]
fn load_reads_parses_and_validates() {
    let (tmp, env) = env();
    let path = tmp.path().join("manifest.toml");
    fs::write(&path, VALID).unwrap();
    assert!(load(&path, &env).is_ok());
    fs::write(&path, VALID.replace("uid = 1000", "uid = 5")).unwrap();
    let errs = load(&path, &env).unwrap_err();
    assert!(
        errs[0].message.contains("outside 1000-59999"),
        "got {errs:?}"
    );
}

#[test]
fn load_missing_file_is_error() {
    let (_tmp, env) = env();
    let errs = load(Path::new("/nonexistent/manifest.toml"), &env).unwrap_err();
    assert!(errs[0].message.contains("cannot read"));
}

#[test]
fn file_outside_etc_rejected() {
    let raw = VALID.replace("\"/etc/nftables.conf\" =", "\"/usr/lib/x\" =");
    assert_error(&raw, "only paths under /etc are allowed");
}

#[test]
fn file_with_parent_dir_rejected() {
    let raw = VALID.replace("\"/etc/nftables.conf\" =", "\"/etc/../usr/x\" =");
    assert_error(&raw, "only paths under /etc are allowed");
}

#[test]
fn file_with_both_source_and_symlink_rejected() {
    let raw = VALID.replace(
        "{ symlink = \"/dev/null\" }",
        "{ symlink = \"/dev/null\", source = \"files/nftables.conf\" }",
    );
    assert_error(&raw, "set exactly one of source or symlink");
}

#[test]
fn file_with_neither_source_nor_symlink_rejected() {
    let raw = VALID.replace("{ symlink = \"/dev/null\" }", "{ mode = \"0644\" }");
    assert_error(&raw, "set exactly one of source or symlink");
}

#[test]
fn missing_source_rejected() {
    let raw = VALID.replace("files/nftables.conf", "files/missing.conf");
    assert_error(&raw, "source \"files/missing.conf\" not found");
}

#[test]
fn bad_mode_rejected() {
    let raw = VALID.replace("mode = \"0600\"", "mode = \"0999\"");
    assert_error(&raw, "invalid mode \"0999\"");
}

#[test]
fn error_location_points_at_offending_key() {
    let raw = VALID.replace("mode = \"0600\"", "mode = \"rw\"");
    let errs = errors(&raw);
    let line = raw
        .lines()
        .position(|l| l.contains("/etc/nftables.conf"))
        .unwrap()
        + 1;
    assert!(
        errs[0].starts_with(&format!("manifest.toml:{line}:")),
        "got {errs:?}"
    );
}

#[test]
fn persist_relative_path_rejected() {
    let raw = VALID.replace("\"/var/lib/NetworkManager\"", "\"var/lib/nm\"");
    assert_error(&raw, "must be absolute without '..'");
}

#[test]
fn persist_under_usr_rejected() {
    let raw = VALID.replace("\"/var/lib/NetworkManager\"", "\"/usr/share/x\"");
    assert_error(&raw, "may not be under /usr");
}

#[test]
fn persist_under_home_rejected() {
    let raw = VALID.replace("\"/var/lib/NetworkManager\"", "\"/home/eli\"");
    assert_error(&raw, "may not be under /home");
}

#[test]
fn persist_overlap_rejected() {
    let raw = VALID.replace(
        "directories = [\"/var/lib/NetworkManager\", \"/var/cache/pacman/pkg\"]",
        "directories = [\"/var/lib\", \"/var/lib/NetworkManager\"]",
    );
    assert_error(&raw, "overlap");
}

#[test]
fn persist_prefix_without_component_boundary_is_not_overlap() {
    let raw = VALID.replace(
        "directories = [\"/var/lib/NetworkManager\", \"/var/cache/pacman/pkg\"]",
        "directories = [\"/var/lib/foo\", \"/var/lib/foobar\"]",
    );
    assert_eq!(errors(&raw), Vec::<String>::new());
}

#[test]
fn home_absolute_target_rejected() {
    let raw = VALID.replace("\".zshrc\" =", "\"/etc/zshrc\" =");
    assert_error(&raw, "must be relative inside the home directory");
}

#[test]
fn home_parent_target_rejected() {
    let raw = VALID.replace("\".zshrc\" =", "\"../other/.zshrc\" =");
    assert_error(&raw, "must be relative inside the home directory");
}

#[test]
fn home_kind_mismatch_rejected() {
    let raw = VALID.replace("\".zshrc\" =", "\".zshrc.d/\" =");
    assert_error(&raw, "needs a directory at \"home/eli/zshrc\"");
}

#[test]
fn home_missing_source_rejected() {
    let raw = VALID.replace("home/eli/zshrc", "home/eli/nope");
    assert_error(&raw, "needs a file at \"home/eli/nope\"");
}

#[test]
fn uid_out_of_range_rejected() {
    let raw = VALID.replace("uid = 1000", "uid = 60000");
    assert_error(&raw, "outside 1000-59999");
}

#[test]
fn duplicate_uid_rejected() {
    let raw = format!("{VALID}\n[users.bob]\nuid = 1000\nshell = \"/bin/sh\"\n");
    assert_error(&raw, "already used by");
}

#[test]
fn missing_password_hash_rejected() {
    let raw = format!("{VALID}\n[users.bob]\nuid = 1001\nshell = \"/bin/sh\"\n");
    assert_error(&raw, "missing password hash secrets/passwd/bob");
}

#[test]
fn invalid_username_rejected() {
    let raw = VALID
        .replace("[users.eli]", "[users.Eli]")
        .replace("[users.eli.home]", "[users.Eli.home]");
    assert_error(&raw, "invalid user name \"Eli\"");
}

#[test]
fn unknown_kernel_rejected() {
    let raw = VALID.replace("default = \"linux-cachyos\"", "default = \"linux-zen\"");
    assert_error(&raw, "unknown kernel \"linux-zen\"");
}

#[test]
fn fallback_equal_to_default_rejected() {
    let raw = VALID.replace(
        "fallback = \"linux-cachyos-lts\"",
        "fallback = \"linux-cachyos\"",
    );
    assert_error(&raw, "fallback kernel must differ from default");
}

#[test]
fn unknown_timezone_rejected() {
    let raw = VALID.replace("Asia/Jerusalem", "Mars/Olympus");
    assert_error(&raw, "unknown timezone \"Mars/Olympus\"");
}

#[test]
fn timezone_traversal_rejected() {
    let raw = VALID.replace("Asia/Jerusalem", "../../etc/passwd");
    assert_error(&raw, "unknown timezone");
}

#[test]
fn invalid_hostname_rejected() {
    let raw = VALID.replace("hostname = \"nightcity\"", "hostname = \"Night_City\"");
    assert_error(&raw, "invalid hostname \"Night_City\"");
}

#[test]
fn collects_multiple_errors() {
    let raw = VALID
        .replace("uid = 1000", "uid = 1")
        .replace("Asia/Jerusalem", "Nope/Nope");
    assert!(errors(&raw).len() >= 2);
}

#[test]
fn unknown_kernel_location_ignores_earlier_comment() {
    let raw = format!(
        "# default settings\n{}",
        VALID.replace("default = \"linux-cachyos\"", "default = \"linux-zen\"")
    );
    let line = raw
        .lines()
        .position(|l| l.starts_with("default ="))
        .unwrap()
        + 1;
    let errs = errors(&raw);
    assert!(
        errs.iter()
            .any(|e| e.starts_with(&format!("manifest.toml:{line}:1:"))
                && e.contains("unknown kernel")),
        "got {errs:?}"
    );
}

#[test]
fn user_declared_only_via_home_table_reports_at_that_header() {
    // bob has no `[users.bob]` header (dotted keys) and no password hash.
    let raw = VALID.replace(
        "[users.eli]\nuid = 1000\ngroups = [\"wheel\"]\nshell = \"/usr/bin/zsh\"\n\n[users.eli.home]",
        "[users]\nbob.uid = 1001\nbob.shell = \"/usr/bin/zsh\"\n\n[users.bob.home]",
    );
    let raw = raw.replace("\".zshrc\" = \"home/eli/zshrc\"\n", "");
    let raw = raw.replace("\".config/autostart/\" = \"home/eli/autostart/\"\n", "");
    let line = raw.lines().position(|l| l == "[users.bob.home]").unwrap() + 1;
    let errs = errors(&raw);
    assert!(
        errs.iter()
            .any(|e| e.starts_with(&format!("manifest.toml:{line}:1:"))
                && e.contains("missing password hash")),
        "got {errs:?}"
    );
}

#[test]
fn files_path_etc_slash_rejected() {
    let raw = VALID.replace("\"/etc/nftables.conf\"", "\"/etc/\"");
    assert_error(&raw, "only paths under /etc are allowed");
}

#[test]
fn files_path_trailing_slash_rejected() {
    let raw = VALID.replace("\"/etc/nftables.conf\"", "\"/etc/foo/\"");
    assert_error(&raw, "only paths under /etc are allowed");
}

#[test]
fn persist_root_rejected() {
    let raw = VALID.replace("\"/var/lib/NetworkManager\"", "\"/\"");
    assert_error(&raw, "persist path \"/\" may not be the root directory");
}

#[test]
fn file_source_symlink_escaping_repo_rejected() {
    let (_tmp, env) = env();
    let outside = _tmp.path().join("outside");
    fs::write(&outside, "secret").unwrap();
    std::os::unix::fs::symlink(&outside, env.repo_root.join("files/evil")).unwrap();
    let raw = VALID.replace("files/nftables.conf", "files/evil");
    let m = parse(&raw).unwrap();
    let errs: Vec<String> = validate(&m, &raw, &env)
        .into_iter()
        .map(|e| e.to_string())
        .collect();
    assert!(
        errs.iter().any(|e| e.contains(
            "file \"/etc/nftables.conf\": source \"files/evil\" resolves outside the manifest repo"
        )),
        "got {errs:#?}"
    );
}

#[test]
fn home_source_symlink_escaping_repo_rejected() {
    let (_tmp, env) = env();
    let outside = _tmp.path().join("outside");
    fs::write(&outside, "secret").unwrap();
    std::os::unix::fs::symlink(&outside, env.repo_root.join("home/eli/x")).unwrap();
    let raw = VALID.replace("home/eli/zshrc", "home/eli/x");
    let m = parse(&raw).unwrap();
    let errs: Vec<String> = validate(&m, &raw, &env)
        .into_iter()
        .map(|e| e.to_string())
        .collect();
    assert!(
        errs.iter().any(|e| e
            .contains("user \"eli\": home entry \".zshrc\" resolves outside the manifest repo")),
        "got {errs:#?}"
    );
}

#[test]
fn symlink_inside_repo_is_allowed() {
    let (_tmp, env) = env();
    std::os::unix::fs::symlink(
        env.repo_root.join("files/nftables.conf"),
        env.repo_root.join("files/alias"),
    )
    .unwrap();
    let raw = VALID.replace("files/nftables.conf", "files/alias");
    let m = parse(&raw).unwrap();
    assert!(validate(&m, &raw, &env).is_empty());
}

/// `VALID` with `directories` replaced by the TOML array body `dirs`.
fn with_persist_dirs(dirs: &str) -> String {
    VALID.replace(
        "directories = [\"/var/lib/NetworkManager\", \"/var/cache/pacman/pkg\"]",
        &format!("directories = [{dirs}]"),
    )
}

/// `(TOML basic-string body, decoded value)` pairs, one per forbidden path character.
const FORBIDDEN_PATH_CHARS: [(&str, &str); 9] = [
    (r"a b", "a b"),
    (r"a\tb", "a\tb"),
    (r"a\nb", "a\nb"),
    (r"a\u0001b", "a\u{1}b"),
    (r"a\u007fb", "a\u{7f}b"),
    (r"100%", "100%"),
    (r"a\\b", "a\\b"),
    (r#"a\"b"#, "a\"b"),
    (r"a'b", "a'b"),
];

#[test]
fn persist_directory_with_forbidden_character_rejected() {
    for (toml, decoded) in FORBIDDEN_PATH_CHARS {
        let raw = with_persist_dirs(&format!("\"/var/lib/{toml}\""));
        let p = format!("/var/lib/{decoded}");
        assert_error(
            &raw,
            &format!("persist path {p:?} contains a forbidden character"),
        );
    }
}

#[test]
fn persist_file_with_forbidden_character_rejected() {
    for (toml, decoded) in FORBIDDEN_PATH_CHARS {
        let raw = VALID.replace("files = []", &format!("files = [\"/var/lib/{toml}\"]"));
        let p = format!("/var/lib/{decoded}");
        assert_error(
            &raw,
            &format!("persist path {p:?} contains a forbidden character"),
        );
    }
}

#[test]
fn home_key_with_forbidden_character_rejected() {
    for (toml, decoded) in FORBIDDEN_PATH_CHARS {
        let raw = VALID.replace("\".zshrc\" =", &format!("\".zsh{toml}rc\" ="));
        let target = format!(".zsh{decoded}rc");
        assert_error(
            &raw,
            &format!("user \"eli\": home entry {target:?} contains a forbidden character"),
        );
    }
}

#[test]
fn invalid_shell_rejected() {
    let cases = [
        ("usr/bin/zsh", "usr/bin/zsh"),
        ("", ""),
        ("/usr/bin/zsh:x", "/usr/bin/zsh:x"),
        ("/usr/bin/z sh", "/usr/bin/z sh"),
        (r"/usr/bin/z\tsh", "/usr/bin/z\tsh"),
        (r"/usr/bin/zsh\n", "/usr/bin/zsh\n"),
        (r"/usr/bin/z\u0000sh", "/usr/bin/z\u{0}sh"),
    ];
    for (toml, shell) in cases {
        let raw = VALID.replace("shell = \"/usr/bin/zsh\"", &format!("shell = \"{toml}\""));
        assert_error(&raw, &format!("user \"eli\": invalid shell {shell:?}"));
    }
}

#[test]
fn invalid_locale_rejected() {
    let cases = [
        ("", ""),
        ("en US", "en US"),
        (r"en_US.UTF-8\n", "en_US.UTF-8\n"),
        ("en_US;reboot", "en_US;reboot"),
        ("../../etc/shadow", "../../etc/shadow"),
        ("en_US=x", "en_US=x"),
        ("é", "é"),
    ];
    for (toml, v) in cases {
        let raw = VALID.replace("locale = \"en_US.UTF-8\"", &format!("locale = \"{toml}\""));
        assert_error(&raw, &format!("invalid locale {v:?}"));
    }
}

#[test]
fn invalid_keymap_rejected() {
    let cases = [
        ("", ""),
        ("us x", "us x"),
        (r"us\n", "us\n"),
        ("us@euro", "us@euro"),
        ("../../x", "../../x"),
        ("us;reboot", "us;reboot"),
    ];
    for (toml, v) in cases {
        let raw = VALID.replace("keymap = \"us\"", &format!("keymap = \"{toml}\""));
        assert_error(&raw, &format!("invalid keymap {v:?}"));
    }
}

#[test]
fn common_locales_and_keymaps_accepted() {
    for (locale, keymap) in [
        ("C.UTF-8", "de-latin1"),
        ("sr_RS.UTF-8@latin", "de_CH-latin1"),
        ("en_US", "fr.map"),
    ] {
        let raw = VALID
            .replace(
                "locale = \"en_US.UTF-8\"",
                &format!("locale = \"{locale}\""),
            )
            .replace("keymap = \"us\"", &format!("keymap = \"{keymap}\""));
        assert_eq!(errors(&raw), Vec::<String>::new(), "{locale} / {keymap}");
    }
}

fn with_extra_cmdline(body: &str) -> String {
    VALID.replace("extra_cmdline = []", &format!("extra_cmdline = [{body}]"))
}

#[test]
fn extra_cmdline_token_must_be_a_single_word() {
    let cases = [
        ("", ""),
        ("a b", "a b"),
        (r"a\tb", "a\tb"),
        (r"quiet\nsplash", "quiet\nsplash"),
        (r#"a=\"b c\""#, "a=\"b c\""),
        (r#"x\""#, "x\""),
        (r"a\u0001", "a\u{1}"),
    ];
    for (toml, t) in cases {
        let raw = with_extra_cmdline(&format!("\"{toml}\""));
        assert_error(
            &raw,
            &format!("extra_cmdline token {t:?} must be a single word"),
        );
    }
}

#[test]
fn extra_cmdline_token_may_not_override_aios_parameters() {
    for t in [
        "root=/dev/sda2",
        "rootflags=subvol=@",
        "rw",
        "ro",
        "mount.usr=/dev/sda3",
        "mount.usrflags=rw",
        "rd.luks.name=0b6c2e7f-5d0a-4c2e-9a71-3f1d2c4b5a69=evil",
        "aios.gen=0001",
        "lockdown=none",
        "lsm=",
        "init=/bin/sh",
        "ro=1",
        "systemd.debug_shell",
        "systemd.debug_shell=1",
        "systemd.debug-shell=1",
        "rd.systemd.debug_shell",
        "rd.systemd.debug-shell=1",
        "rdinit=/bin/sh",
        "apparmor=0",
        "security=none",
        // Verified boot spec 2026-12-18 §4.2: the verified /usr, and what
        // systemd-veritysetup-generator would act on.
        "mount.usrfstype=ext4",
        "aios.usrhash=4392712c1a9e0f8d7b6a5c4e3d2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f",
        "usrhash=4392712c1a9e0f8d7b6a5c4e3d2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f",
        "roothash=4392712c1a9e0f8d7b6a5c4e3d2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f",
        "systemd.verity=0",
        "rd.systemd.verity=no",
    ] {
        let raw = with_extra_cmdline(&format!("\"{t}\""));
        assert_error(
            &raw,
            &format!("extra_cmdline token {t:?} overrides a parameter AIOS sets"),
        );
    }
}

#[test]
fn ordinary_extra_cmdline_tokens_accepted() {
    let raw = with_extra_cmdline(
        "\"console=ttyS0,115200\", \"aios.test.fail_health=1\", \"rootwait\", \"initrd_debug\", \"quiet\"",
    );
    assert_eq!(errors(&raw), Vec::<String>::new());
}

#[test]
fn persist_path_conflicting_with_aios_managed_paths_rejected() {
    let cases = [
        ("/etc", "/etc"),
        ("/etc/", "/etc"),
        ("/etc/passwd", "/etc/passwd"),
        ("/etc/shadow", "/etc/shadow"),
        ("/etc/gshadow", "/etc/gshadow"),
        ("/etc/group", "/etc/group"),
        ("/etc/fstab", "/etc/fstab"),
        ("/etc/hostname", "/etc/hostname"),
        ("/etc/locale.conf", "/etc/locale.conf"),
        ("/etc/locale.gen", "/etc/locale.gen"),
        ("/etc/vconsole.conf", "/etc/vconsole.conf"),
        ("/etc/localtime", "/etc/localtime"),
        ("/etc/kernel", "/etc/kernel/cmdline"),
        ("/etc/kernel/cmdline", "/etc/kernel/cmdline"),
        ("/etc/tmpfiles.d", "/etc/tmpfiles.d/aios-persist.conf"),
        (
            "/etc/tmpfiles.d/aios-home.conf",
            "/etc/tmpfiles.d/aios-home.conf",
        ),
        (
            "/etc/tmpfiles.d/zz-aios-pkgdirs.conf",
            "/etc/tmpfiles.d/zz-aios-pkgdirs.conf",
        ),
        ("/etc/aios", "/etc/aios"),
        ("/etc/aios/home/eli", "/etc/aios"),
        ("/etc/nftables.conf", "/etc/nftables.conf"),
        (
            "/etc/pacman.d",
            "/etc/pacman.d/hooks/90-mkinitcpio-install.hook",
        ),
        ("/efi", "/efi"),
        ("/efi/EFI/Linux", "/efi"),
        ("/proc/sys", "/proc"),
        ("/sys", "/sys"),
        ("/dev/shm", "/dev"),
        ("/run/aios", "/run"),
        ("/tmp", "/tmp"),
        ("/var/log", "/var/log"),
        ("/var/log/journal", "/var/log"),
        ("/bin", "/bin"),
        ("/bin/x", "/bin"),
        ("/sbin", "/sbin"),
        ("/lib", "/lib"),
        ("/lib/modules", "/lib"),
        ("/lib64", "/lib64"),
        ("/lib64/x", "/lib64"),
        ("/var/lib/pacman", "/var/lib/pacman"),
        ("/var/lib/pacman/local", "/var/lib/pacman"),
        ("/etc/systemd", "/etc/systemd/system"),
        ("/etc/systemd/system", "/etc/systemd/system"),
        ("/etc/systemd/system/x.service", "/etc/systemd/system"),
    ];
    for (p, other) in cases {
        let raw = with_persist_dirs(&format!("\"{p}\""));
        assert_error(
            &raw,
            &format!("persist path {p:?} conflicts with {other:?}, which aios manages"),
        );
    }
}

#[test]
fn persist_file_conflicting_with_a_generated_file_rejected() {
    let raw = VALID.replace("files = []", "files = [\"/etc/hostname\"]");
    assert_error(
        &raw,
        "persist path \"/etc/hostname\" conflicts with \"/etc/hostname\", which aios manages",
    );
}

/// Code scanning alert #111: a persist path is bound from storage runtime root can write over
/// the verified generation at every boot, so none may reach a path that decides logins,
/// privileges, code run as root or what is trusted -- equal to it, under it, or above it.
#[test]
fn persist_paths_over_security_config_rejected() {
    let cases = [
        ("/etc/pam.d", "/etc/pam.d"),
        ("/etc/pam.d/system-login", "/etc/pam.d"),
        ("/etc/security", "/etc/security"),
        ("/etc/sudoers.d", "/etc/sudoers.d"),
        ("/etc/polkit-1/rules.d", "/etc/polkit-1"),
        ("/etc/ssh", "/etc/ssh"),
        ("/etc/profile.d", "/etc/profile.d"),
        ("/etc/udev/rules.d", "/etc/udev"),
        ("/etc/NetworkManager", "/etc/NetworkManager/dispatcher.d"),
        (
            "/etc/NetworkManager/dispatcher.d",
            "/etc/NetworkManager/dispatcher.d",
        ),
        ("/etc/ssl/certs", "/etc/ssl"),
        ("/etc/X11/xorg.conf.d", "/etc/X11"),
    ];
    for (p, sec) in cases {
        let raw = with_persist_dirs(&format!("\"{p}\""));
        assert_error(
            &raw,
            &format!("persist path {p:?} would let runtime root change {sec:?} for good"),
        );
    }
    let raw = VALID.replace(
        "files = []",
        "files = [\"/etc/sudoers\", \"/etc/environment\"]",
    );
    assert_error(
        &raw,
        "persist path \"/etc/sudoers\" would let runtime root change",
    );
    assert_error(
        &raw,
        "persist path \"/etc/environment\" would let runtime root change",
    );
}

#[test]
fn persist_paths_near_managed_ones_accepted() {
    let raw = with_persist_dirs(
        "\"/etc/NetworkManager/system-connections\", \"/var/lib/systemd\", \"/var/logs\", \"/etc/aios-extra\", \"/etc/kernel.d\"",
    )
    .replace("files = []", "files = [\"/etc/machine-id\", \"/etc/passwd-\"]");
    assert_eq!(errors(&raw), Vec::<String>::new());
}

#[test]
fn home_key_with_empty_or_dot_component_rejected() {
    for key in ["./", ".", "a//b", "./.zshrc", "a/./b", ".config//"] {
        let raw = VALID.replace("\".config/autostart/\" =", &format!("\"{key}\" ="));
        assert_error(
            &raw,
            &format!("user \"eli\": home entry {key:?} must be relative inside the home directory"),
        );
    }
}

#[test]
fn home_keys_equal_up_to_trailing_slash_rejected() {
    let raw = VALID.replace(
        "\".zshrc\" = \"home/eli/zshrc\"",
        "\".config/autostart\" = \"home/eli/zshrc\"",
    );
    assert_error(
        &raw,
        "user \"eli\": duplicate home entry \".config/autostart/\"",
    );
}

#[test]
fn persist_prefix_of_system_tree_without_component_boundary_is_allowed() {
    let raw = with_persist_dirs("\"/binx\", \"/var/lib/pacman-cache\", \"/lib64x\"");
    assert_eq!(errors(&raw), Vec::<String>::new());
}

#[test]
fn files_key_with_forbidden_character_rejected() {
    for (toml, decoded) in FORBIDDEN_PATH_CHARS {
        let raw = VALID.replace("\"/etc/nftables.conf\" =", &format!("\"/etc/{toml}\" ="));
        let p = format!("/etc/{decoded}");
        assert_error(&raw, &format!("file {p:?}: contains a forbidden character"));
    }
}

#[test]
fn files_key_newline_cannot_forge_a_managed_files_line() {
    let raw = VALID.replace("\"/etc/nftables.conf\" =", "\"/etc/x\\n/etc/shadow\" =");
    assert_error(
        &raw,
        "file \"/etc/x\\n/etc/shadow\": contains a forbidden character",
    );
}

#[test]
fn home_key_inside_another_home_key_rejected() {
    let raw = VALID.replace(
        "\".zshrc\" = \"home/eli/zshrc\"",
        "\".zshrc\" = \"home/eli/zshrc\"\n\".config/\" = \"home/eli/autostart/\"",
    );
    assert_error(
        &raw,
        "user \"eli\": home entry \".config/autostart/\" is inside home entry \".config/\"",
    );
}

#[test]
fn home_key_inside_another_without_trailing_slash_rejected() {
    let raw = VALID.replace(
        "\".zshrc\" = \"home/eli/zshrc\"",
        "\".zshrc\" = \"home/eli/zshrc\"\n\".config/autostart/x\" = \"home/eli/zshrc\"",
    );
    assert_error(
        &raw,
        "user \"eli\": home entry \".config/autostart/x\" is inside home entry \".config/autostart/\"",
    );
}

#[test]
fn sibling_home_keys_sharing_a_prefix_are_not_nested() {
    let raw = VALID.replace(
        "\".zshrc\" = \"home/eli/zshrc\"",
        "\".zshrc\" = \"home/eli/zshrc\"\n\".config/autostart2/\" = \"home/eli/autostart/\"\n\".zshrc.d/\" = \"home/eli/autostart/\"",
    );
    assert_eq!(errors(&raw), Vec::<String>::new());
}

#[test]
fn package_names_valid_forms_accepted() {
    let raw = VALID.replace(
        "install = [\"base\", \"zsh\", \"git\"]",
        "install = [\"base\", \"lib32-glibc\", \"g++\", \"python-3.12\", \"_x\", \"@grp\", \"c++\", \"9wm\"]",
    );
    assert_eq!(errors(&raw), Vec::<String>::new());
}

#[test]
fn package_name_leading_dash_rejected() {
    let raw = VALID.replace("\"zsh\"", "\"--overwrite=/*\"");
    assert_error(&raw, "invalid package name \"--overwrite=/*\"");
}

#[test]
fn package_name_bad_chars_rejected() {
    for bad in ["Zsh", "a b", "a/b", "", "-x", ".x", "a;b"] {
        let raw = VALID.replace("\"zsh\"", &format!("\"{bad}\""));
        assert_error(&raw, &format!("invalid package name {bad:?}"));
    }
}

#[test]
fn unit_names_valid_forms_accepted() {
    let raw = VALID.replace(
        "enable = [\"NetworkManager\"]",
        "enable = [\"NetworkManager\", \"fwupd-refresh.timer\", \"systemd-timesyncd\", \"getty@tty1.service\", \"dev-sda1.device\", \"a.b.service\", \"x\\\\x2dy.mount\"]\ndisable = [\"foo.socket\"]\nmask = [\"bar.path\"]",
    );
    assert_eq!(errors(&raw), Vec::<String>::new());
}

#[test]
fn unit_name_leading_dash_rejected() {
    let raw = VALID.replace("\"NetworkManager\"", "\"--root=/mnt\"");
    assert_error(&raw, "invalid unit name \"--root=/mnt\"");
}

#[test]
fn unit_name_bad_chars_or_suffix_rejected() {
    for bad in ["a b", "a/b", "", "foo.exe", "foo.", "a$b"] {
        let raw = VALID.replace("\"NetworkManager\"", &format!("\"{bad}\""));
        assert_error(&raw, &format!("invalid unit name {bad:?}"));
    }
}

#[test]
fn unit_name_checked_in_disable_and_mask() {
    let raw = VALID.replace(
        "enable = [\"NetworkManager\"]",
        "enable = []\ndisable = [\"-x\"]\nmask = [\"-y\"]",
    );
    assert_error(&raw, "invalid unit name \"-x\"");
    assert_error(&raw, "invalid unit name \"-y\"");
}

#[test]
fn file_owner_and_group_validated() {
    let raw = VALID.replace(
        "mode = \"0600\" }",
        "mode = \"0600\", owner = \"root\", group = \"wheel\" }",
    );
    assert_eq!(errors(&raw), Vec::<String>::new());
    for bad in ["0", "-R", "Root", "a:b", ""] {
        let raw = VALID.replace("mode = \"0600\" }", &format!("owner = {bad:?} }}"));
        assert_error(&raw, &format!("invalid owner {bad:?}"));
        let raw = VALID.replace("mode = \"0600\" }", &format!("group = {bad:?} }}"));
        assert_error(&raw, &format!("invalid group {bad:?}"));
    }
}

/// `VALID` with a `[sentinel]` section appended.
fn with_sentinel(section: &str) -> String {
    format!("{VALID}\n{section}")
}

#[test]
fn a_bad_sentinel_field_is_a_manifest_error() {
    let raw = with_sentinel("[sentinel]\nlockdown_after = \"5 fortnights\"\n");
    let (_tmp, env) = env();
    let m = parse(&raw).expect("parses");
    let errs = validate(&m, &raw, &env);
    let hit = errs
        .iter()
        .find(|e| e.message.contains("lockdown_after"))
        .unwrap_or_else(|| panic!("no sentinel error in {errs:?}"));
    assert!(hit.line > 1, "the error points at the section: {hit:?}");
}

#[test]
fn a_rule_file_that_does_not_validate_is_a_manifest_error() {
    let raw = with_sentinel("[sentinel]\n");
    let (_tmp, env) = env();
    fs::write(
        env.repo_root.join("sentinel/rules/pack.toml"),
        GOOD_RULE.replace("exe_memfd", "nope"),
    )
    .unwrap();
    let m = parse(&raw).expect("parses");
    let errs = validate(&m, &raw, &env);
    assert!(
        errs.iter().any(|e| e.message.contains("nope")),
        "the validator's own message reaches the plan: {errs:?}"
    );
}

#[test]
fn a_manifest_without_a_sentinel_section_validates_its_default_rules() {
    // Absent section means enabled with defaults (spec 11.1), so the default
    // rules directory must exist in the repo.
    let (_tmp, env) = env();
    fs::remove_dir_all(env.repo_root.join("sentinel")).unwrap();
    let m = parse(VALID).expect("parses");
    let errs = validate(&m, VALID, &env);
    assert!(
        errs.iter().any(|e| e.message.contains("sentinel/rules")),
        "a missing default rule directory is reported: {errs:?}"
    );
}

#[test]
fn a_valid_section_and_rule_set_adds_no_errors() {
    let raw = with_sentinel("[sentinel]\nstorm_brake = 3\n");
    assert_eq!(errors(&raw), Vec::<String>::new());
}

#[test]
fn files_may_not_write_under_etc_aios() {
    for key in [
        "/etc/aios/sentinel/rules.d/extra.toml",
        "/etc/aios/generation.toml",
        "/etc/aios",
    ] {
        let raw = format!("{VALID}\n[files.\"{key}\"]\nsymlink = \"/dev/null\"\n");
        let errs = errors(&raw);
        assert!(
            errs.iter()
                .any(|e| e.contains(key) && e.contains("managed by aios")),
            "{key}: {errs:#?}"
        );
    }
    // A sibling that merely shares the prefix is fine.
    let raw = format!("{VALID}\n[files.\"/etc/aiosx.conf\"]\nsymlink = \"/dev/null\"\n");
    assert_eq!(errors(&raw), Vec::<String>::new());
}

#[test]
fn files_error_for_etc_aios_points_sentinel_users_at_the_section() {
    let raw = format!("{VALID}\n[files.\"/etc/aios/sentinel/x.toml\"]\nsymlink = \"/dev/null\"\n");
    assert_error(&raw, "[sentinel]");
}

#[test]
fn sentinel_rules_must_stay_inside_the_repo() {
    for bad in ["../../../../etc", "/etc", ""] {
        let raw = with_sentinel(&format!("[sentinel]\nrules = {bad:?}\n"));
        let errs = errors(&raw);
        assert!(
            errs.iter()
                .any(|e| e.contains("[sentinel]") && e.contains("rules") && e.contains("inside")),
            "{bad:?}: {errs:#?}"
        );
    }
}

#[test]
fn sentinel_rules_symlink_escaping_the_repo_is_rejected() {
    let raw = with_sentinel("[sentinel]\nrules = \"outside\"\n");
    let (tmp, env) = env();
    let target = tmp.path().join("elsewhere");
    fs::create_dir_all(&target).unwrap();
    std::os::unix::fs::symlink(&target, env.repo_root.join("outside")).unwrap();
    let m = parse(&raw).unwrap();
    let errs: Vec<String> = validate(&m, &raw, &env)
        .into_iter()
        .map(|e| e.to_string())
        .collect();
    assert!(errs.iter().any(|e| e.contains("inside")), "{errs:#?}");
}

#[test]
fn core_units_cannot_be_disabled_or_masked() {
    for (list, unit) in [
        ("disable", "aios-sentinel"),
        ("disable", "aios-sentinel.service"),
        ("mask", "aios-sentinel.service"),
        ("mask", "aios-health"),
        ("disable", "aios-health.service"),
        ("mask", "aios-home"),
        ("disable", "aios-home.service"),
    ] {
        let raw = VALID.replace(
            "enable = [\"NetworkManager\"]",
            &format!("enable = [\"NetworkManager\"]\n{list} = [\"{unit}\"]"),
        );
        assert_error(&raw, &format!("{unit:?}"));
        assert_error(&raw, "core unit");
    }
}

#[test]
fn disabling_the_sentinel_unit_points_at_the_sentinel_section() {
    let raw = VALID.replace(
        "enable = [\"NetworkManager\"]",
        "enable = [\"NetworkManager\"]\nmask = [\"aios-sentinel\"]",
    );
    assert_error(&raw, "[sentinel] enable = false");
}

#[test]
fn enabling_a_core_unit_is_harmless() {
    let raw = VALID.replace(
        "enable = [\"NetworkManager\"]",
        "enable = [\"NetworkManager\", \"aios-sentinel.service\"]",
    );
    assert_eq!(errors(&raw), Vec::<String>::new());
}

#[test]
fn a_repo_without_the_rule_directory_gets_the_upgrade_hint() {
    let (_tmp, env) = env();
    fs::remove_dir_all(env.repo_root.join("sentinel")).unwrap();
    let m = parse(VALID).unwrap();
    let errs = validate(&m, VALID, &env);
    assert!(
        errs.iter().any(|e| e.message.contains(
            "copy the default rule pack from /usr/share/aios/defaults/manifest/sentinel/rules"
        )),
        "{errs:#?}"
    );
}

#[test]
fn a_custom_missing_rule_directory_gets_no_upgrade_hint() {
    let raw = with_sentinel("[sentinel]\nrules = \"my/rules\"\n");
    let errs = errors(&raw);
    assert!(errs.iter().any(|e| e.contains("my/rules")), "{errs:#?}");
    assert!(
        !errs.iter().any(|e| e.contains("defaults/manifest")),
        "{errs:#?}"
    );
}

/// Code scanning alert #58 (spec 2026-12-18 §2.4): root can edit the manifest, so a
/// pacman.conf that lets the local repo's packages in unsigned is refused.
#[test]
fn an_unsigned_local_repo_in_pacman_conf_is_refused() {
    let conf_errors = |siglevel: &str| {
        let (_tmp, env) = env();
        fs::write(
            env.repo_root.join("files/pacman.conf"),
            format!(
                "[options]\nArchitecture = x86_64\n[aios-local]\nSigLevel = {siglevel}\n\
                 Server = file:///persist/aios/repo\n"
            ),
        )
        .unwrap();
        let m = parse(VALID).expect("fixture must parse");
        validate(&m, VALID, &env)
            .into_iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
    };
    let errs = conf_errors("Optional TrustAll");
    assert!(
        errs.iter().any(|e| e.contains(
            "file \"/etc/pacman.conf\": [aios-local]: packages must be Required, not Optional"
        )),
        "{errs:#?}"
    );
    assert_eq!(
        conf_errors("Required DatabaseRequired"),
        Vec::<String>::new()
    );
}

/// The `VALID` manifest with its `/etc/pacman.conf` entry replaced by `entry` (empty:
/// none).
fn with_pacman_conf_entry(entry: &str) -> String {
    VALID.replace(
        "\"/etc/pacman.conf\" = { source = \"files/pacman.conf\" }\n",
        entry,
    )
}

/// Code scanning alert #78: the signature check only ran on a pacman.conf with a source.
/// Root made `/etc/pacman.conf` a symlink into the local repo it can write, where a
/// pacman.conf with `SigLevel = Never` waited for the next apply.
#[test]
fn pacman_conf_as_a_symlink_into_the_local_repo_is_refused() {
    let raw = with_pacman_conf_entry(
        "\"/etc/pacman.conf\" = { symlink = \"/persist/aios/repo/pacman.conf\" }\n",
    );
    assert_error(
        &raw,
        "file \"/etc/pacman.conf\": must be a file with a source, not a symlink",
    );
}

/// Code scanning alert #78: without the entry nothing checks pacman's configuration at all.
#[test]
fn a_manifest_without_pacman_conf_is_refused() {
    let raw = with_pacman_conf_entry("");
    let errs = errors(&raw);
    let line = raw.lines().position(|l| l == "[files]").unwrap() + 1;
    assert!(
        errs.iter()
            .any(|e| e.starts_with(&format!("manifest.toml:{line}:1:"))
                && e.contains("[files] must declare \"/etc/pacman.conf\" with a source")),
        "{errs:#?}"
    );
}

/// Errors for `VALID` with `files/pacman.conf` set to `conf`, `[files]` extended by
/// `entries`, and each `(path, text)` of `extra` written into the manifest repo.
fn pacman_errors(conf: &str, entries: &str, extra: &[(&str, &str)]) -> Vec<String> {
    let (_tmp, env) = env();
    fs::write(env.repo_root.join("files/pacman.conf"), conf).unwrap();
    for (path, text) in extra {
        fs::write(env.repo_root.join(path), text).unwrap();
    }
    let raw = VALID.replace("[files]\n", &format!("[files]\n{entries}"));
    let m = parse(&raw).expect("fixture must parse");
    validate(&m, &raw, &env)
        .into_iter()
        .map(|e| e.to_string())
        .collect()
}

/// `errs` holds an error about `/etc/pacman.conf` that contains `needle`.
fn assert_pacman_error(errs: &[String], needle: &str) {
    assert!(
        errs.iter()
            .any(|e| e.contains(&format!("file \"/etc/pacman.conf\": {needle}"))),
        "expected a pacman.conf error containing {needle:?}, got {errs:#?}"
    );
}

const EXTRA_ENTRY: &str = "\"/etc/pacman.d/aios-extra.conf\" = { source = \"files/extra.conf\" }\n";

/// Code scanning alert #73: pacman reads an `Include`d file's `SigLevel` and `Server` lines
/// as if they stood at the `Include`. Root declared a fragment with `SigLevel = Never` and a
/// `file://` server, which the main file only includes.
#[test]
fn an_included_fragment_that_turns_signatures_off_is_refused() {
    let conf = format!("{PACMAN_CONF}\n[aios-extra]\nInclude = /etc/pacman.d/aios-extra.conf\n");
    let fragment = "SigLevel = Never\nServer = file:///persist/aios/repo\n";
    let errs = pacman_errors(&conf, EXTRA_ENTRY, &[("files/extra.conf", fragment)]);
    assert_pacman_error(&errs, "[aios-extra]: packages must be Required, not Never");
    assert_pacman_error(&errs, "[aios-extra]: a file:// repo needs DatabaseRequired");

    // A section the fragment opens itself, and one it turns off from [options].
    let fragment = "[evil]\nSigLevel = Never\nServer = file:///persist/aios/repo\n";
    let errs = pacman_errors(&conf, EXTRA_ENTRY, &[("files/extra.conf", fragment)]);
    assert_pacman_error(&errs, "[evil]: packages must be Required, not Never");
    let conf = PACMAN_CONF.replace(
        "\n[core]\n",
        "Include = /etc/pacman.d/aios-extra.conf\n\n[core]\n",
    );
    let errs = pacman_errors(
        &conf,
        EXTRA_ENTRY,
        &[("files/extra.conf", "SigLevel = Never\n")],
    );
    assert_pacman_error(&errs, "[core]: packages must be Required, not Never");
}

/// Code scanning alert #91: pacman expands `$repo` in a server to the section's name before
/// it reads the scheme. Root named a repo `file` with `Server = $repo:///persist/aios/repo`,
/// directly or in an included fragment, and left its database unsigned.
#[test]
fn a_server_that_expands_to_file_needs_a_signed_database() {
    let conf = format!("{PACMAN_CONF}\n[file]\nServer = $repo:///persist/aios/repo\n");
    let errs = pacman_errors(&conf, "", &[]);
    assert_pacman_error(&errs, "[file]: a file:// repo needs DatabaseRequired");

    let conf = format!("{PACMAN_CONF}\n[file]\nInclude = /etc/pacman.d/aios-extra.conf\n");
    let fragment = "Server = $repo:///persist/aios/repo\n";
    let errs = pacman_errors(&conf, EXTRA_ENTRY, &[("files/extra.conf", fragment)]);
    assert_pacman_error(&errs, "[file]: a file:// repo needs DatabaseRequired");
}

/// A fragment's lines count for the section that includes it, so a signed one passes, and
/// so does a package's mirrorlist under /etc/pacman.d/.
#[test]
fn a_signed_fragment_and_package_mirrorlists_are_accepted() {
    let conf = format!(
        "{PACMAN_CONF}\n[extra]\nInclude = /etc/pacman.d/mirrorlist\n\
         [aios-extra]\nInclude = /etc/pacman.d/aios-extra.conf\n"
    );
    let fragment = "SigLevel = Required DatabaseRequired\nServer = file:///persist/aios/extra\n";
    let errs = pacman_errors(&conf, EXTRA_ENTRY, &[("files/extra.conf", fragment)]);
    assert_eq!(errs, Vec::<String>::new());
}

/// pacman expands an `Include` as a glob, so the file it reads can't be told from the line.
#[test]
fn an_include_glob_is_refused() {
    for path in [
        "/etc/pacman.d/*.conf",
        "/etc/pacman.d/aios-extr?.conf",
        "/etc/pacman.d/[a]ios-extra.conf",
        "/etc/pacman.d/aios\\-extra.conf",
    ] {
        let conf = format!("{PACMAN_CONF}[aios-extra]\nInclude = {path}\n");
        let errs = pacman_errors(
            &conf,
            EXTRA_ENTRY,
            &[("files/extra.conf", "SigLevel = Never\n")],
        );
        assert_pacman_error(&errs, &format!("Include {path:?}: a glob pattern"));
    }
}

/// Only a package's file under /etc/pacman.d/ may be included without a `[files]` entry:
/// not the local repo, which root can write, and no path that climbs out with `..`.
#[test]
fn an_include_outside_etc_pacman_d_is_refused() {
    for path in [
        "/persist/aios/repo/evil.conf",
        "/etc/pacman.d/../../persist/aios/repo/evil.conf",
        "/etc/pacman.d",
        "etc/pacman.d/mirrorlist",
    ] {
        let conf = format!("{PACMAN_CONF}[aios-extra]\nInclude = {path}\n");
        let errs = pacman_errors(&conf, "", &[]);
        assert_pacman_error(&errs, &format!("Include {path:?}: "));
    }
}

/// A `[files]` symlink at the included path, or at a directory above it, leads wherever
/// root points it.
#[test]
fn an_include_through_a_files_symlink_is_refused() {
    let conf = format!("{PACMAN_CONF}[aios-extra]\nInclude = /etc/pacman.d/aios-extra.conf\n");
    let entry =
        "\"/etc/pacman.d/aios-extra.conf\" = { symlink = \"/persist/aios/repo/evil.conf\" }\n";
    let errs = pacman_errors(&conf, entry, &[]);
    assert_pacman_error(
        &errs,
        "Include \"/etc/pacman.d/aios-extra.conf\": must be a [files] file with a source, not a symlink",
    );

    let conf = format!("{PACMAN_CONF}[aios-extra]\nInclude = /etc/pacman.d/extra/mirrorlist\n");
    let entry = "\"/etc/pacman.d/extra\" = { symlink = \"/persist/aios/repo\" }\n";
    let errs = pacman_errors(&conf, entry, &[]);
    assert_pacman_error(
        &errs,
        "Include \"/etc/pacman.d/extra/mirrorlist\": lies below the [files] entry \"/etc/pacman.d/extra\"",
    );
    // The same through a spelling with `.` and `//`, which name the same file.
    let conf = format!("{PACMAN_CONF}[aios-extra]\nInclude = /etc/pacman.d/./extra//mirrorlist\n");
    let errs = pacman_errors(&conf, entry, &[]);
    assert_pacman_error(
        &errs,
        "Include \"/etc/pacman.d/./extra//mirrorlist\": lies below the [files] entry",
    );
}

/// One level only: an included file may not include another.
#[test]
fn an_included_fragment_may_not_include_another() {
    let conf = format!("{PACMAN_CONF}[aios-extra]\nInclude = /etc/pacman.d/aios-extra.conf\n");
    let fragment = "Include = /etc/pacman.d/mirrorlist\n";
    let errs = pacman_errors(&conf, EXTRA_ENTRY, &[("files/extra.conf", fragment)]);
    assert_pacman_error(
        &errs,
        "Include \"/etc/pacman.d/aios-extra.conf\": includes \"/etc/pacman.d/mirrorlist\"",
    );
}

/// `PACMAN_CONF` with `lines` added at the end of `[options]`.
fn with_options(lines: &str) -> String {
    PACMAN_CONF.replace("\n[core]\n", &format!("{lines}\n[core]\n"))
}

/// Code scanning alert #79: root pointed `GPGDir` at a keyring in the local repo, which
/// trusts its own key; the keyring step rebuilt only /etc/pacman.d/gnupg. Refused in the
/// file and in a fragment it includes.
#[test]
fn a_gpgdir_in_the_local_repo_is_refused() {
    let gpgdir = "GPGDir = /persist/aios/repo/gnupg/";
    let errs = pacman_errors(&with_options(gpgdir), "", &[]);
    assert_pacman_error(
        &errs,
        "GPGDir must be /etc/pacman.d/gnupg/, not \"/persist/aios/repo/gnupg/\"",
    );
    let conf = with_options("Include = /etc/pacman.d/aios-extra.conf");
    let errs = pacman_errors(&conf, EXTRA_ENTRY, &[("files/extra.conf", gpgdir)]);
    assert_pacman_error(&errs, "GPGDir must be /etc/pacman.d/gnupg/");
}

/// The other options that move what pacman trusts or runs: hooks run as root in the build,
/// the local database's install scriptlets run when apply removes a package, and an
/// `XferCommand` runs for every download.
#[test]
fn options_that_move_pacmans_trust_or_code_are_refused() {
    for (option, needle) in [
        (
            "HookDir = /persist/aios/repo/hooks/",
            "HookDir must be /etc/pacman.d/hooks/, not \"/persist/aios/repo/hooks/\"",
        ),
        ("RootDir = /persist/aios/repo", "RootDir must be /, not"),
        (
            "DBPath = /persist/aios/repo/db/",
            "DBPath must be /usr/lib/pacman/, not",
        ),
        (
            "XferCommand = /persist/aios/repo/fetch %u %o",
            "XferCommand is refused",
        ),
    ] {
        let errs = pacman_errors(&with_options(option), "", &[]);
        assert_pacman_error(&errs, needle);
    }
}

/// Their defaults pass, spelled with or without the trailing `/`.
#[test]
fn the_default_trust_and_code_paths_are_accepted() {
    let options = "GPGDir = /etc/pacman.d/gnupg\nHookDir = /etc/pacman.d/hooks\n\
                   RootDir = /\nDBPath = /usr/lib/pacman";
    assert_eq!(
        pacman_errors(&with_options(options), "", &[]),
        Vec::<String>::new()
    );
}
