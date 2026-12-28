//! The `aios` binary end to end, with `AIOS_FAKE_RUNNER` and every path in a tempdir.
//! Needs the `test-hooks` feature (the binary reads no `AIOS_*` variable without it).

use aios_exec::{
    days_since_epoch, etcfs, generation_etc, read_hashes, DirProbe, FakeRunner, Layout,
    MachineFacts,
};
use aios_gen::{GenId, GenerationMeta};
use aios_plan::{desired_etc, Inputs};
use rustix::fs::{flock, FlockOperation};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::SystemTime;
use tempfile::TempDir;

const LUKS_UUID: &str = "0b6c2e7f-5d0a-4c2e-9a71-3f1d2c4b5a69";
/// The root hash `veritysetup format` prints for a build's image.
const USRHASH: &str = "4392712c1a9e0f8d7b6a5c4e3d2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f";

const MANIFEST: &str = r#"[system]
hostname = "nightcity"
timezone = "Asia/Jerusalem"
locale = "en_US.UTF-8"
keymap = "us"

[kernel]
default = "linux-cachyos"
lockdown = "integrity"

[packages]
install = ["zsh"]

[services]
enable = ["NetworkManager"]

[files]
"/etc/pacman.conf" = { source = "files/pacman.conf" }
"/etc/mkinitcpio.conf" = { source = "files/mkinitcpio.conf" }
"/etc/nftables.conf" = { source = "files/nftables.conf", mode = "0600" }

[persist]
directories = ["/var/lib/NetworkManager"]

[users.eli]
uid = 1000
groups = ["wheel"]
shell = "/usr/bin/zsh"

[users.eli.home]
".zshrc" = "home/eli/zshrc"
"#;

/// The manifest's `files/pacman.conf`: every repo signed, the local one's database too.
const PACMAN_CONF: &str = "[options]\nDBPath = /usr/lib/pacman/\n\
                           [aios-local]\nSigLevel = Required DatabaseRequired\n\
                           Server = file:///persist/aios/repo\n";

/// The manifest's `files/mkinitcpio.conf`: settings only, which validation requires.
const MKINITCPIO_CONF: &str = "HOOKS=(base systemd autodetect block sd-encrypt filesystems aios)\n";

/// Answers for the commands `aios plan` and `aios passwd` run.
const RESPOND: &str = r#"[
    {"argv": ["findmnt"], "stdout": "7A1B-2C3D\n"},
    {"argv": ["pacman", "-Qqe"], "stdout": "zsh\n"},
    {"argv": ["systemctl", "is-enabled"], "stdout": "enabled\n"},
    {"argv": ["mkpasswd"], "stdout": "$y$j9T$abc$def\n"}
]"#;

/// A booted gen-1 machine in a tempdir.
struct Machine {
    dir: TempDir,
}

impl Machine {
    fn new() -> Machine {
        let m = Machine {
            dir: TempDir::new().unwrap(),
        };
        m.write("config/manifest.toml", MANIFEST, 0o644);
        // Sentinel is on by default, and the manifest then needs its rule directory.
        fs::create_dir_all(m.path("config/sentinel/rules")).unwrap();
        m.write("config/files/pacman.conf", PACMAN_CONF, 0o644);
        m.write("config/files/mkinitcpio.conf", MKINITCPIO_CONF, 0o644);
        m.write("config/files/nftables.conf", "flush ruleset\n", 0o644);
        m.write("config/home/eli/zshrc", "# zshrc\n", 0o644);
        m.write("secrets/passwd/eli", "$y$j9T$salt$hash\n", 0o600);
        fs::set_permissions(m.path("config"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(m.path("secrets"), fs::Permissions::from_mode(0o700)).unwrap();
        m.write("zoneinfo/Asia/Jerusalem", "TZif", 0o644);
        m.write("cmdline-hardening", "quiet\n", 0o644);
        let cmdline =
            format!("rd.luks.name={LUKS_UUID}=aios root=/dev/mapper/aios aios.gen=0001\n");
        m.write("cmdline", &cmdline, 0o644);
        // gen-1's verified /usr, holding its /etc (verified boot spec 2026-12-18 §4.1).
        m.write(
            "usr/lib/aios/generation/etc/passwd",
            "root:x:0:0::/root:/usr/bin/bash\n",
            0o644,
        );
        m.write(
            "usr/lib/aios/generation/etc/group",
            "root:x:0:root\nwheel:x:998:\n",
            0o644,
        );
        fs::create_dir_all(m.path("top/@gens")).unwrap();
        fs::create_dir_all(m.path("esp/EFI/Linux")).unwrap();
        // What an unlocked keystore holds: the fake tar extracts nothing.
        for key in [
            "sbctl/keys/db/db.key",
            "sbctl/keys/db/db.pem",
            "pcr/tpm2-pcr-private-key.pem",
            "pcr/tpm2-pcr-public-key.pem",
        ] {
            m.write(&format!("keys/{key}"), "key\n", 0o600);
        }
        m.script(RESPOND, "[]");
        m
    }

    /// Write the fake runner's script: these `respond` and `fail_on` lists, the top level
    /// emulated wherever a reader mounts it, and its directories counted as subvolumes.
    fn script(&self, respond: &str, fail_on: &str) {
        let top = self.path("top");
        let respond = respond
            .trim_start()
            .replacen('[', &format!("[{},", self.git_answers()), 1);
        let script = format!(
            r#"{{"respond": {respond}, "fail_on": {fail_on}, "emulate_top": "{}",
                "emulate_subvolumes": true}}"#,
            top.display()
        );
        self.write("fake.json", &script, 0o644);
    }

    /// Script entries for a manifest repo (the installed one, or bootstrap's) with nothing
    /// to commit.
    fn git_answers(&self) -> String {
        let mut entries = Vec::new();
        for repo in ["config", "target/@persist/aios/config"] {
            for (sub, id) in [("rev-parse", "3f9c2a1"), ("write-tree", "3f9c2a1")] {
                entries.push(format!(
                    r#"{{"argv": ["git", "-C", "{}",
                        "--attr-source=4b825dc642cb6eb9a060e54bf8d69288fbee4904",
                        "-c", "core.attributesFile=/dev/null", "-c", "core.hooksPath=/dev/null",
                        "-c", "core.fsmonitor=false", "-c", "commit.gpgsign=false",
                        "{sub}"], "stdout": "{id}\n"}}"#,
                    self.path(repo).display()
                ));
            }
        }
        entries.join(",")
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn write(&self, rel: &str, content: &str, mode: u32) {
        let path = self.path(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn aios(&self, args: &[&str]) -> Output {
        self.aios_with_stdin(args, "").0
    }

    /// Run `aios ARGS` with `stdin` as its standard input. Returns its pid too.
    fn aios_with_stdin(&self, args: &[&str], stdin: &str) -> (Output, u32) {
        self.spawn(self.command(args), stdin)
    }

    /// `aios ARGS` with every path pointed into the tempdir.
    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_aios"));
        cmd.args(args)
            .env("AIOS_FAKE_RUNNER", self.path("fake.json"))
            .env("AIOS_ZONEINFO", self.path("zoneinfo"))
            .env(
                "AIOS_HARDENING_CMDLINE_FILE",
                self.path("cmdline-hardening"),
            )
            .env("AIOS_CMDLINE", self.path("cmdline"))
            .env("AIOS_DEVICE", "/dev/mapper/aios")
            .env_remove("AIOS_TEST_PASSWORD");
        for (var, rel) in [
            ("AIOS_TOP", "top"),
            ("AIOS_CAND", "cand"),
            ("AIOS_ESP", "esp"),
            ("AIOS_CONFIG", "config"),
            ("AIOS_SECRETS", "secrets"),
            ("AIOS_PERSIST", "persist"),
            ("AIOS_HOME", "home"),
            ("AIOS_LOG", "log"),
            ("AIOS_LIVE_ETC", "live-etc"),
            ("AIOS_USR", "usr"),
            ("AIOS_EFIVARS", "efivars"),
            ("AIOS_LOCK", "aios.lock"),
            ("AIOS_SENTINEL_SOCKET", "sentinel.sock"),
            ("AIOS_KEYSTORE", "persist/aios/keys/signing.luks"),
            ("AIOS_KEYS", "keys"),
            ("AIOS_SBCTL", "sbctl"),
            ("AIOS_TPM", "tpmrm0"),
            ("AIOS_MANIFEST_TREE", "manifest-tree"),
            ("AIOS_MODEL_SOCKET", "model.sock"),
            ("AIOS_GUARD_SOCKET", "guard.sock"),
            ("AIOS_GUARD_LOG", "repairs.log"),
        ] {
            cmd.env(var, self.path(rel));
        }
        cmd
    }

    /// Run `cmd` with `stdin` as its standard input. Returns its pid too.
    fn spawn(&self, mut cmd: Command, stdin: &str) -> (Output, u32) {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        let written = child.stdin.take().unwrap().write_all(stdin.as_bytes());
        // A command that never reads its input may exit first.
        if let Err(e) = written {
            assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
        }
        (child.wait_with_output().unwrap(), pid)
    }

    fn calls(&self) -> String {
        fs::read_to_string(self.path("fake.json.calls")).unwrap_or_default()
    }

    /// Make gen-1's `/etc` (in its verified `/usr`) what the manifest renders for gen-1 and
    /// the running system's packages and units match it, so `aios plan` shows no changes.
    /// `fail_on` as in `script`.
    fn sync(&self, fail_on: &str) {
        let layout = Layout::under(self.dir.path());
        let manifest = aios_manifest::parse(MANIFEST).unwrap();
        let facts = MachineFacts {
            hardening_cmdline: "quiet\n".to_string(),
            luks_uuid: LUKS_UUID.to_string(),
            esp_uuid: "7A1B-2C3D".to_string(),
        };
        let ctx = facts.render_ctx(GenId(1)).unwrap();
        let hashes = read_hashes(&layout, &manifest).unwrap();
        let inputs = Inputs {
            manifest: &manifest,
            repo_root: &layout.config,
            ctx: &ctx,
            hashes: &hashes,
            today_days: days_since_epoch(SystemTime::now()),
        };
        let snapshot = generation_etc(&layout.usr);
        let quiet = FakeRunner::new();
        let probe = DirProbe::new(&snapshot, &quiet, None);
        for (path, entry) in desired_etc(&inputs, &probe).unwrap() {
            etcfs::write(&snapshot, &path, &entry).unwrap();
        }
        let respond = format!(
            r#"[
                {{"argv": ["findmnt"], "stdout": "7A1B-2C3D\n"}},
                {{"argv": ["pacman", "-Qqe"], "stdout": "{}\n"}},
                {{"argv": ["systemctl", "is-enabled"], "stdout": "enabled\n"}}
            ]"#,
            manifest.package_set().join("\\n")
        );
        self.script(&respond, fail_on);
    }

    /// Make a full build possible: gen-1 in `@gens` and its verified `/usr` (the generation's
    /// `/etc` and the root skeleton), the candidate tree the package manager would leave
    /// (accounts, kernel modules, the skeleton, the UKI ukify builds for gen-2), and a script
    /// that emulates subvolumes and answers the build's queries, with `fail_on` as in
    /// `script`.
    fn buildable(&self, fail_on: &str) {
        for file in ["usr.erofs", "usr.verity"] {
            self.write(&format!("top/@gens/0001/{file}"), "image", 0o644);
        }
        for dir in [
            "usr/lib/aios/generation/etc",
            "usr/lib/aios/skeleton",
            "cand/usr/lib/aios/skeleton",
        ] {
            fs::create_dir_all(self.path(dir)).unwrap();
        }
        self.write(
            "cand/etc/passwd",
            "root:x:0:0::/root:/usr/bin/bash\n",
            0o644,
        );
        self.write("cand/etc/group", "root:x:0:root\nwheel:x:998:\n", 0o644);
        self.write("cand/etc/shadow", "root:*:20000::::::\n", 0o600);
        self.write("cand/etc/gshadow", "root:::root\nwheel:!*::\n", 0o600);
        self.write(
            "cand/usr/lib/modules/7.3.0-4-cachyos/pkgbase",
            "linux-cachyos\n",
            0o644,
        );
        self.write("cand/var/tmp/aios/aios-gen-0002-cachyos.efi", "UKI", 0o644);
        self.write("cand/usr/lib/aios/cmdline-hardening", "quiet\n", 0o644);
        for loader in [
            "cand/usr/lib/systemd/boot/efi/systemd-bootx64.efi",
            "esp/EFI/systemd/systemd-bootx64.efi",
        ] {
            let binary = "MZ #### LoaderInfo: systemd-boot 262.3-1-arch ####";
            self.write(loader, binary, 0o644);
        }
        let git = self.git_answers();
        let script = format!(
            r#"{{"respond": [
                    {{"argv": ["findmnt"], "stdout": "7A1B-2C3D\n"}},
                    {{"argv": ["pacman", "-Qqe"], "stdout": "zsh\n"}},
                    {{"argv": ["systemctl", "is-enabled"], "stdout": "enabled\n"}},
                    {git},
                    {{"argv": ["sbctl", "--disable-landlock", "verify"],
                      "stdout": "[{{\"is_signed\":1}}]"}},
                    {{"argv": ["mountpoint"], "status": 32}},
                    {{"argv": ["veritysetup", "format"], "stdout": "Root hash: {USRHASH}\n"}},
                    {{"argv": ["df"], "stdout": "Avail\n2000000000\n"}}
                ],
                "fail_on": {fail_on},
                "emulate_top": "{}",
                "emulate_subvolumes": true}}"#,
            self.path("top").display()
        );
        self.write("fake.json", &script, 0o644);
    }

    /// Hold the lock the way another aios command would. Released on drop.
    fn hold_lock(&self, operation: FlockOperation) -> fs::File {
        let held = fs::File::create(self.path("aios.lock")).unwrap();
        flock(&held, operation).unwrap();
        held
    }

    /// The installer's view: a new top level at `target/` with the manifest repo (holding
    /// `manifest.toml` and `custom.toml`) and secrets in `@persist`.
    fn bootstrap_target(&self, custom: &str) -> PathBuf {
        let config = "target/@persist/aios/config";
        self.write(&format!("{config}/manifest.toml"), MANIFEST, 0o644);
        fs::create_dir_all(self.path(&format!("{config}/sentinel/rules"))).unwrap();
        self.write(&format!("{config}/custom.toml"), custom, 0o644);
        self.write(&format!("{config}/files/pacman.conf"), PACMAN_CONF, 0o644);
        self.write(
            &format!("{config}/files/mkinitcpio.conf"),
            MKINITCPIO_CONF,
            0o644,
        );
        self.write(
            &format!("{config}/files/nftables.conf"),
            "flush ruleset\n",
            0o644,
        );
        self.write(&format!("{config}/home/eli/zshrc"), "# zshrc\n", 0o644);
        let secrets = "target/@persist/aios/secrets";
        self.write(
            &format!("{secrets}/passwd/eli"),
            "$y$j9T$salt$hash\n",
            0o600,
        );
        fs::set_permissions(self.path(config), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(self.path(secrets), fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir_all(self.path("target-esp")).unwrap();
        self.path(config)
    }
}

/// The read-write mount every build starts with. Scripted to fail in the apply tests,
/// which only check that the build starts: the build itself is aios-exec's.
const WRITER_MOUNT: &str = r#"[["mount", "-t", "btrfs", "-o", "subvolid=5"]]"#;

fn writer_mount(m: &Machine) -> String {
    format!(
        "mount -t btrfs -o subvolid=5 /dev/mapper/aios {}\n",
        m.path("top").display()
    )
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn help_lists_every_command() {
    let out = Command::new(env!("CARGO_BIN_EXE_aios"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(out.status.success());
    let help = text(&out.stdout);
    for command in [
        "plan",
        "apply",
        "status",
        "gen",
        "rollback",
        "gc",
        "passwd",
        "secureboot",
        "tpm",
        "keys",
        "home",
        "ask",
        "fix",
        "bootstrap",
    ] {
        assert!(
            help.contains(&format!("  {command} ")),
            "{command} missing:\n{help}"
        );
    }
}

#[test]
fn usage_errors_exit_1() {
    let m = Machine::new();
    let out = m.aios(&["rollback", "0"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("invalid value '0'"));
}

#[test]
fn plan_prints_the_plan() {
    let m = Machine::new();
    let (out, pid) = m.aios_with_stdin(&["plan"], "");
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("/etc:\n"), "{stdout}");
    assert!(stdout.contains("  + /etc/hostname\n"), "{stdout}");
    assert!(stdout.contains("  ~ /etc/passwd\n"), "{stdout}");
    let calls = m.calls();
    assert!(
        calls.starts_with(&format!(
            "findmnt -no UUID {}\npacman -Qqe\n",
            m.path("esp").display()
        )),
        "{calls}"
    );
    assert!(!calls.contains("mount"), "no top-level mount: {calls}");
    assert!(!m.path(&format!("ro.{pid}")).exists());
}

#[test]
fn an_invalid_manifest_exits_2_with_locations() {
    let m = Machine::new();
    m.write(
        "config/manifest.toml",
        &MANIFEST.replace("Asia/Jerusalem", "Mars/Olympus"),
        0o644,
    );
    let out = m.aios(&["plan"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        text(&out.stderr),
        "manifest.toml:3:1: unknown timezone \"Mars/Olympus\"\n"
    );
    assert_eq!(m.calls(), "");
}

#[test]
fn a_writable_manifest_repo_is_refused() {
    let m = Machine::new();
    fs::set_permissions(m.path("config"), fs::Permissions::from_mode(0o777)).unwrap();
    let out = m.aios(&["plan"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        text(&out.stderr),
        format!(
            "aios: step validate failed: manifest repo {} must be root-owned and not \
             group/world-writable\n",
            m.path("config").display()
        )
    );
}

#[test]
fn rollback_needs_a_boot_entry() {
    let m = Machine::new();
    let out = m.aios(&["rollback", "7"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(text(&out.stderr), "aios: no boot entry for gen-0007\n");
}

/// gen-7: a complete `@gens/0007`, and a main UKI named `uki`.
fn gen_7(m: &Machine, uki: &str) {
    for file in ["usr.erofs", "usr.verity"] {
        m.write(&format!("top/@gens/0007/{file}"), "image", 0o644);
    }
    m.write(&format!("esp/EFI/Linux/{uki}"), "uki", 0o644);
}

/// What `aios rollback 7` (process `pid`) runs: a read-only look at the top level, then
/// bootctl.
fn rollback_calls(m: &Machine, pid: u32) -> String {
    let ro = m.path(&format!("ro.{pid}"));
    format!(
        "mount -t btrfs -o subvolid=5,ro /dev/mapper/aios {}\numount {}\n\
         bootctl set-default aios-gen-0007-cachyos.efi\n",
        ro.display(),
        ro.display()
    )
}

#[test]
fn gc_refuses_without_a_booted_generation() {
    let m = Machine::new();
    gen_7(&m, "aios-gen-0007-cachyos+3.efi");
    m.write("cmdline", "root=/dev/mapper/aios rw quiet\n", 0o644);
    let out = m.aios(&["gc", "--keep", "0"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        text(&out.stderr),
        "aios: cannot determine the booted generation; refusing to garbage-collect\n"
    );
    assert!(!m.calls().contains("delete"), "{}", m.calls());
    assert!(m.path("top/@gens/0007/usr.erofs").is_file());
}

#[test]
fn rollback_sets_the_boot_default() {
    let m = Machine::new();
    gen_7(&m, "aios-gen-0007-cachyos+3.efi");
    let (out, pid) = m.aios_with_stdin(&["rollback", "0007"], "");
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    assert_eq!(m.calls(), rollback_calls(&m, pid));
}

#[test]
fn rollback_refuses_a_bad_generation_without_dash_dash_force() {
    let m = Machine::new();
    gen_7(&m, "aios-gen-0007-cachyos+0-3.efi");
    let out = m.aios(&["rollback", "7"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        text(&out.stderr),
        "aios: gen-0007 is marked bad (its boot tries ran out); use --force to boot it \
         anyway\n"
    );
    assert_eq!(m.calls(), "");
    let (out, pid) = m.aios_with_stdin(&["rollback", "--force", "7"], "");
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    assert_eq!(m.calls(), rollback_calls(&m, pid));
}

#[test]
fn rollback_needs_the_generation_s_image() {
    let m = Machine::new();
    m.write("esp/EFI/Linux/aios-gen-0007-cachyos+3.efi", "uki", 0o644);
    let out = m.aios(&["rollback", "7"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        text(&out.stderr),
        "aios: gen-0007 is not installed: @gens/0007 is missing\n"
    );
    assert!(!m.calls().contains("bootctl"));
}

#[test]
fn a_held_lock_stops_a_second_command() {
    let m = Machine::new();
    let held = fs::File::create(m.path("aios.lock")).unwrap();
    flock(&held, FlockOperation::NonBlockingLockExclusive).unwrap();
    for args in [&["rollback", "7"][..], &["status"][..]] {
        let out = m.aios(args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert_eq!(
            text(&out.stderr),
            "aios: another aios operation is running\n"
        );
    }
}

#[test]
fn passwd_writes_the_secret() {
    let m = Machine::new();
    let out = Command::new(env!("CARGO_BIN_EXE_aios"))
        .args(["passwd", "ada"])
        .env("AIOS_FAKE_RUNNER", m.path("fake.json"))
        .env("AIOS_SECRETS", m.path("secrets"))
        .env("AIOS_LOCK", m.path("aios.lock"))
        .env("AIOS_TEST_PASSWORD", "hunter2")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    let secret = m.path("secrets/passwd/ada");
    assert_eq!(fs::read_to_string(&secret).unwrap(), "$y$j9T$abc$def\n");
    assert_eq!(
        fs::metadata(&secret).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(m.calls(), "mkpasswd -m yescrypt -s\n");
}

#[test]
fn apply_asks_first_and_anything_but_yes_aborts() {
    let m = Machine::new();
    let (out, _) = m.aios_with_stdin(&["apply"], "n\n");
    assert_eq!(out.status.code(), Some(1));
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("  + /etc/hostname\n"),
        "the plan comes first: {stdout}"
    );
    assert!(stdout.ends_with("Proceed? [y/N] "), "{stdout}");
    assert_eq!(text(&out.stderr), "aios: aborted\n");
    assert!(!m.calls().contains(&writer_mount(&m)), "nothing was built");
}

#[test]
fn apply_builds_after_yes_or_with_dash_dash_yes() {
    for (args, stdin) in [
        (&["apply"][..], "y\nsigning pass\n"),
        (&["apply", "--yes"][..], "signing pass\n"),
    ] {
        let m = Machine::new();
        m.script(RESPOND, WRITER_MOUNT);
        let (out, _) = m.aios_with_stdin(args, stdin);
        let stdout = text(&out.stdout);
        assert_eq!(
            stdout.contains("Proceed?"),
            stdin.starts_with("y\n"),
            "{args:?}: {stdout}"
        );
        assert!(
            m.calls().contains(&writer_mount(&m)),
            "{args:?}: {}",
            m.calls()
        );
        assert!(
            text(&out.stderr).contains("aios: step mount-top failed: "),
            "{}",
            text(&out.stderr)
        );
        assert_eq!(out.status.code(), Some(1));
    }
}

#[test]
fn apply_prints_package_file_notices_before_the_summary_and_still_says_reboot() {
    let m = Machine::new();
    m.buildable("[]");
    let cand = m.path("cand");
    m.write("cand/opt/tool.conf", "x\n", 0o644);
    let fake = fs::read_to_string(m.path("fake.json")).unwrap();
    let listing = format!(
        r#"{{"respond": [
                    {{"argv": ["arch-chroot", "{}", "pacman", "-Qlq"], "stdout": "/opt/tool.conf\n"}},"#,
        cand.display()
    );
    m.write(
        "fake.json",
        &fake.replacen("{\"respond\": [", &listing, 1),
        0o644,
    );
    // A daemon that accepts the rules, so the only output is the notice.
    let listener = std::os::unix::net::UnixListener::bind(m.path("sentinel.sock")).unwrap();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut s, _) = listener.accept().unwrap();
        let mut b = [0u8; 4096];
        let _ = s.read(&mut b);
        let _ = s.write_all(b"{\"parameters\":{\"ok\":true}}\0");
    });
    let (out, _) = m.aios_with_stdin(&["apply", "--yes"], "signing pass\n");
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
    assert!(
        stderr.contains(
            "\naios: note: package file /opt/tool.conf lives outside /usr and /etc and is lost \
             at every boot\n"
        ),
        "{stderr}"
    );
    assert!(!stderr.contains("aios: warning:"), "{stderr}");
    assert!(
        stdout.ends_with("reboot to activate gen-0002\n"),
        "{stdout}"
    );
}

#[test]
fn apply_builds_gen_2_and_reports_post_commit_failures_as_warnings() {
    let m = Machine::new();
    m.buildable(r#"[["bootctl"]]"#);
    let (out, _) = m.aios_with_stdin(&["apply", "--yes"], "signing pass\n");
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
    let rev_parse = format!(
        "GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1 \
         GIT_CEILING_DIRECTORIES={} git -C {} \
         --attr-source=4b825dc642cb6eb9a060e54bf8d69288fbee4904 \
         -c core.attributesFile=/dev/null -c core.hooksPath=/dev/null \
         -c core.fsmonitor=false -c commit.gpgsign=false rev-parse --short 3f9c2a1\n",
        m.dir.path().display(),
        m.path("config").display()
    );
    assert!(m.calls().contains(&rev_parse), "{}", m.calls());
    assert!(
        stderr.contains(
            "\naios: warning: `bootctl set-default ''` exited with status 1: injected \
             failure; `bootctl set-default ''` makes gen-0002 the default\n"
        ),
        "{stderr}"
    );
    assert!(
        text(&out.stdout).ends_with(
            "gen-0002 is installed; check the warnings above, then reboot to activate it\n"
        ),
        "{}",
        text(&out.stdout)
    );
    assert!(m.path("top/@gens/0002/generation.toml").is_file());
    assert!(!m.path("top/@gens/.0002.tmp").exists());
    assert!(m
        .path("esp/EFI/Linux/aios-gen-0002-cachyos+3.efi")
        .is_file());
    let cmdline = fs::read_to_string(m.path("cand/var/tmp/aios/cmdline")).unwrap();
    assert!(
        cmdline.ends_with(&format!(" aios.usrhash={USRHASH}\n")),
        "{cmdline}"
    );
    for name in ["@usr-cand", "@etc-cand", "@root-cand"] {
        assert!(!m.path(&format!("top/{name}")).exists(), "{name}");
    }
}

/// aios sets its own umask (022), so what it creates never inherits a caller's looser one.
#[test]
fn a_loose_umask_does_not_reach_what_apply_creates() {
    let m = Machine::new();
    m.buildable("[]");
    let mut cmd = m.command(&["apply", "--yes"]);
    // SAFETY: umask(2) is async-signal-safe and touches no memory.
    unsafe {
        cmd.pre_exec(|| {
            rustix::process::umask(rustix::fs::Mode::empty());
            Ok(())
        });
    }
    let (out, _) = m.spawn(cmd, "signing pass\n");
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    let persist = m.path("persist/var/lib/NetworkManager");
    assert_eq!(
        fs::metadata(&persist).unwrap().permissions().mode() & 0o777,
        0o755
    );
}

#[test]
fn apply_without_changes_exits_0_and_builds_nothing() {
    let m = Machine::new();
    m.sync("[]");
    let (out, _) = m.aios_with_stdin(&["apply"], "");
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "no changes\n");
    assert!(!m.calls().contains(&writer_mount(&m)), "{}", m.calls());
}

#[test]
fn apply_upgrade_builds_even_without_changes() {
    let m = Machine::new();
    m.sync(WRITER_MOUNT);
    let (out, _) = m.aios_with_stdin(&["apply", "--upgrade", "--yes"], "signing pass\n");
    assert_eq!(
        text(&out.stdout),
        "no changes\nupgrading: no manifest changes\n"
    );
    assert!(m.calls().contains(&writer_mount(&m)), "{}", m.calls());
    assert!(text(&out.stderr).contains("aios: step mount-top failed: "));
}

#[test]
fn gen_list_prints_one_row_per_generation() {
    let m = Machine::new();
    let meta = GenerationMeta {
        id: 1,
        parent: 0,
        created: "2026-11-01T10:00:00Z".to_string(),
        manifest_commit: "3f9c2a1".to_string(),
        kernels: vec!["linux-cachyos 7.3.0-4".to_string()],
        package_set_sha256: "ab".repeat(32),
    };
    m.write("top/@gens/0001/generation.toml", &meta.to_toml(), 0o644);
    for file in ["usr.erofs", "usr.verity"] {
        m.write(&format!("top/@gens/0001/{file}"), "image", 0o644);
    }
    m.write("esp/EFI/Linux/aios-gen-0001-cachyos.efi", "uki", 0o644);
    let out = m.aios(&["gen", "list"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    assert_eq!(
        text(&out.stdout),
        "\
GEN   CREATED               COMMIT   STATE           KERNELS
0001  2026-11-01T10:00:00Z  3f9c2a1  booted,default  linux-cachyos 7.3.0-4
"
    );
}

#[test]
fn shared_readers_run_side_by_side() {
    let m = Machine::new();
    let _reader = m.hold_lock(FlockOperation::NonBlockingLockShared);
    for args in [&["gen", "list"][..], &["status"][..], &["plan"][..]] {
        let out = m.aios(args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{args:?}: {}",
            text(&out.stderr)
        );
    }
}

#[test]
fn a_shared_holder_blocks_a_writer() {
    let m = Machine::new();
    let _reader = m.hold_lock(FlockOperation::NonBlockingLockShared);
    for args in [&["rollback", "7"][..], &["gc"][..], &["apply", "--yes"][..]] {
        let out = m.aios(args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert_eq!(
            text(&out.stderr),
            "aios: another aios operation is running\n"
        );
    }
    assert_eq!(m.calls(), "");
}

#[test]
fn without_the_fake_runner_aios_needs_root() {
    if rustix::process::geteuid().is_root() {
        return; // the check passes as root, and a real command must not run here
    }
    let out = Command::new(env!("CARGO_BIN_EXE_aios"))
        .arg("status")
        .env_clear()
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        text(&out.stderr),
        "aios: must run as root (try: run0 aios <cmd>)\n"
    );
}

#[test]
fn bootstrap_loads_the_manifest_it_is_given() {
    let m = Machine::new();
    let invalid = MANIFEST.replace("Asia/Jerusalem", "Mars/Olympus");
    let config = m.bootstrap_target(&invalid);
    let custom = config.join("custom.toml");
    let (target, esp) = (m.path("target"), m.path("target-esp"));
    let out = m.aios(&[
        "bootstrap",
        "--target",
        &target.display().to_string(),
        "--esp",
        &esp.display().to_string(),
        "--manifest",
        &custom.display().to_string(),
        "--luks-uuid",
        LUKS_UUID,
        "--keys",
        &m.path("keys").display().to_string(),
    ]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", text(&out.stderr));
    assert_eq!(
        text(&out.stderr),
        "manifest.toml:3:1: unknown timezone \"Mars/Olympus\"\n"
    );
}

#[test]
fn bootstrap_needs_the_manifest_s_directory() {
    let m = Machine::new();
    m.bootstrap_target(MANIFEST);
    let (target, esp) = (m.path("target"), m.path("target-esp"));
    for manifest in ["manifest.toml", "/"] {
        let out = m.aios(&[
            "bootstrap",
            "--target",
            &target.display().to_string(),
            "--esp",
            &esp.display().to_string(),
            "--manifest",
            manifest,
            "--luks-uuid",
            LUKS_UUID,
            "--keys",
            &m.path("keys").display().to_string(),
        ]);
        assert_eq!(out.status.code(), Some(1), "{manifest}");
        assert_eq!(
            text(&out.stderr),
            "aios: --manifest must be a path to a file in the manifest repo, such as \
             <target>/@persist/aios/config/manifest.toml\n",
            "{manifest}"
        );
    }
    assert!(!Path::new("manifest.toml").exists());
}

/// Code scanning alerts #57 and #67 (spec 2026-12-18 §3.2): apply asks for the signing
/// passphrase after the plan is confirmed and unlocks the keystore before it mounts
/// anything; the passphrase reaches cryptsetup only on stdin.
#[test]
fn apply_unlocks_the_keystore_before_building() {
    let m = Machine::new();
    m.script(RESPOND, WRITER_MOUNT);
    let (out, _) = m.aios_with_stdin(&["apply"], "y\nsigning pass\n");
    let calls = m.calls();
    let open = format!(
        "cryptsetup open --readonly --key-file=- {} aios-keys\n",
        m.path("persist/aios/keys/signing.luks").display()
    );
    let (opened, mounted) = (calls.find(&open), calls.find(&writer_mount(&m)));
    assert!(
        opened.is_some() && mounted.is_some() && opened < mounted,
        "{calls}"
    );
    assert!(!calls.contains("signing pass"), "{calls}");
    assert!(
        text(&out.stdout).contains("Proceed? [y/N] "),
        "the confirmation read the first line: {}",
        text(&out.stdout)
    );
}

#[test]
fn a_wrong_signing_passphrase_stops_apply_before_anything_is_mounted() {
    let m = Machine::new();
    m.script(RESPOND, r#"[["cryptsetup", "open"]]"#);
    let (out, _) = m.aios_with_stdin(&["apply", "--yes"], "wrong\n");
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).starts_with("aios: wrong signing passphrase"),
        "{}",
        text(&out.stderr)
    );
    assert!(!m.calls().contains(&writer_mount(&m)), "{}", m.calls());
}

#[test]
fn apply_needs_a_signing_passphrase() {
    let m = Machine::new();
    let (out, _) = m.aios_with_stdin(&["apply", "--yes"], "");
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(text(&out.stderr), "aios: no signing passphrase\n");
    assert!(!m.calls().contains("cryptsetup open"), "{}", m.calls());
}

#[test]
fn keys_seal_and_passwd_drive_cryptsetup() {
    let m = Machine::new();
    let store = m.path("new/signing.luks");
    let from = m.path("from");
    let (out, _) = m.aios_with_stdin(
        &[
            "keys",
            "seal",
            "--from",
            &from.display().to_string(),
            "--store",
            &store.display().to_string(),
        ],
        "signing pass\n",
    );
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    let calls = m.calls();
    assert!(
        calls.contains(&format!(
            "tar --create --file=/dev/mapper/aios-keys -C {} -- sbctl pcr\n",
            from.display()
        )),
        "{calls}"
    );
    assert!(store.is_file());

    let out = m.aios(&["keys", "passwd"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    assert!(m.calls().contains(&format!(
        "cryptsetup luksChangeKey --pbkdf argon2id {}\n",
        m.path("persist/aios/keys/signing.luks").display()
    )));
}

/// An EC P-384 PCR policy key, which a TPM that cannot load RSA 3072 gets (code scanning
/// alert #88).
const PCR_EC_P384: &str = "-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEKHFsSLZVrjN3v6v2hMKS7/H8e/vtBK2O
yUg0l17n65pBRnWxlH4n6QYCk/QFZOYNfg1w9Y7vfHDRTdiiQ540URVHKAj01lVh
VqPUkr5kMluzcM0UAXW1U5df8MnpXnoO
-----END PUBLIC KEY-----
";

#[test]
fn tpm_enroll_unlocks_the_keystore_for_the_pcr_public_key() {
    let m = Machine::new();
    m.write("keys/pcr/tpm2-pcr-public-key.pem", PCR_EC_P384, 0o600);
    let respond = RESPOND.replacen(
        "[",
        r#"[{"argv": ["sbctl", "status", "--json"], "stdout": "{\"setup_mode\":false,\"secure_boot\":true}"},
            {"argv": ["tpm"], "stdout": "80010000000a00000000"},"#,
        1,
    );
    m.script(&respond, "[]");
    let (out, _) = m.aios_with_stdin(&["tpm", "enroll"], "signing pass\n");
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    let calls = m.calls();
    let asked = format!(
        "tpm {} 8001000000140000018a00230010001000040010\n",
        m.path("tpmrm0").display()
    );
    let enrolled = format!(
        "--tpm2-public-key={} --tpm2-public-key-pcrs=11",
        m.path("keys/pcr/tpm2-pcr-public-key.pem").display()
    );
    let (Some(asked), Some(enrolled)) = (calls.find(&asked), calls.find(&enrolled)) else {
        panic!("{calls}");
    };
    assert!(asked < enrolled, "{calls}");
}

/// `aios ask` (spec 2026-12-26 §3) takes no lock and mounts nothing, so it also answers while
/// `aios apply` runs.
#[test]
fn ask_shows_a_topic_while_another_aios_holds_the_lock() {
    let m = Machine::new();
    m.script(
        r#"[{"argv": ["timeout", "20", "df"], "stdout": "Mounted on Size\n/ 473G\n"}]"#,
        "[]",
    );
    let lock = fs::File::create(m.path("aios.lock")).unwrap();
    flock(&lock, FlockOperation::LockExclusive).unwrap();
    let out = m.aios(&["ask", "storage"]);
    let shown = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0), "{shown}");
    assert!(
        shown.contains("Space:\n  Mounted on Size\n  / 473G\n"),
        "{shown}"
    );
    let calls = m.calls();
    assert!(calls.lines().all(|c| c.contains("timeout 20 ")), "{calls}");
}

#[test]
fn ask_lists_the_topics_and_runs_nothing_for_words_that_are_none() {
    let m = Machine::new();
    let out = m.aios(&["ask"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .contains("\n  security "));
    let out = m.aios(&["ask", "why", "is", "it", "slow"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8(out.stderr)
        .unwrap()
        .contains("\n  activity "));
    assert_eq!(m.calls(), "");
}

#[test]
fn ask_fails_when_nothing_could_be_checked() {
    let m = Machine::new();
    m.script(RESPOND, r#"[["timeout"]]"#);
    let out = m.aios(&["ask", "security"]);
    assert_eq!(out.status.code(), Some(1));
    let shown = String::from_utf8(out.stdout).unwrap();
    assert!(
        shown.contains("Sentinel: could not check: injected failure"),
        "{shown}"
    );
    assert!(!shown.contains(": none"), "{shown}");
}

/// Answer one question at the model's socket with this choice of topics.
fn model(m: &Machine, choice: &'static str) -> std::thread::JoinHandle<String> {
    model_says(m, format!(r#"{{\"lookups\":{choice}}}"#).leak())
}

fn model_says(m: &Machine, content: &'static str) -> std::thread::JoinHandle<String> {
    use std::io::Read;
    let listener = std::os::unix::net::UnixListener::bind(m.path("model.sock")).unwrap();
    std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let (mut asked, mut buffer) = (Vec::new(), [0; 8192]);
        // The request ends with the schema's `"required":["lookups"],...`; wait for a pause.
        s.set_read_timeout(Some(std::time::Duration::from_millis(300)))
            .unwrap();
        while let Ok(n @ 1..) = s.read(&mut buffer) {
            asked.extend_from_slice(&buffer[..n]);
        }
        let body = format!(r#"{{"choices":[{{"message":{{"content":"{content}"}}}}]}}"#);
        s.write_all(format!("HTTP/1.1 200 OK\r\n\r\n{body}").as_bytes())
            .unwrap();
        String::from_utf8(asked).unwrap()
    })
}

/// Spec 2026-12-26 §6: the model chooses, code shows, and what was looked at is said first.
#[test]
fn ask_shows_what_the_model_picked() {
    let m = Machine::new();
    let server = model(&m, r#"[\"system\",\"storage\"]"#);
    let out = m.aios(&["ask", "is", "it", "full?"]);
    let shown = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0), "{shown}");
    assert!(
        shown.starts_with("Looked at: system, storage\n\n== system: "),
        "{shown}"
    );
    assert!(shown.contains("\n\n== storage: "), "{shown}");
    assert!(server.join().unwrap().contains(r#""is it full?""#));
    assert!(!m.calls().contains("full?"));
}

#[test]
fn ask_lists_the_topics_when_the_model_finds_none() {
    let m = Machine::new();
    let server = model(&m, "[]");
    let out = m.aios(&["ask", "tell", "me", "a", "joke"]);
    server.join().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let said = String::from_utf8(out.stderr).unwrap();
    assert!(
        said.contains("no topic fits") && said.contains("\n  storage "),
        "{said}"
    );
    assert_eq!(m.calls(), "");
}

#[test]
fn ask_without_the_model_says_how_to_turn_it_on() {
    let m = Machine::new();
    let out = m.aios(&["ask", "why", "is", "it", "slow"]);
    let said = String::from_utf8(out.stderr).unwrap();
    assert!(said.contains("run0 aios ask --get-model"), "{said}");
    let out = m.aios(&["ask", "software", "firefox"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .starts_with("Looked at: software\n"));
}

/// `aios fix` (spec 2026-12-27) with a guard that gives this one reply.
fn fix(m: &Machine, args: &[&str], reply: &'static str) -> (Output, String) {
    use std::io::BufRead;
    let listener = std::os::unix::net::UnixListener::bind(m.path("guard.sock")).unwrap();
    let guard = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        std::io::BufReader::new(&stream)
            .read_line(&mut line)
            .unwrap();
        stream.write_all(reply.as_bytes()).unwrap();
        line
    });
    let out = m.aios(args);
    fs::remove_file(m.path("guard.sock")).unwrap();
    (out, guard.join().unwrap())
}

#[test]
fn fix_lists_what_is_possible_and_carries_a_repair_to_the_guard() {
    let m = Machine::new();
    let possible = r#"{"possible":{"offers":[{"repair":{"usb":13},"what":"Allow it.\u001b[2J","warning":"It types.","hint":"h"}],"problems":["cups"]}}"#;
    let (out, asked) = fix(&m, &["fix"], possible);
    assert_eq!(asked, "\"list\"\n");
    let shown = text(&out.stdout);
    assert!(
        shown.starts_with(
            "Possible now:\n  aios fix usb 13\n      Allow it.\\u{1b}[2J\n      \
             Careful: It types.\nCould not check: cups\n"
        ),
        "{shown}"
    );
    let (out, asked) = fix(
        &m,
        &["fix", "restart", "cups"],
        r#"{"done":"cups runs again"}"#,
    );
    assert_eq!(asked, "{\"do\":{\"restart\":\"cups\"}}\n");
    assert_eq!(
        (out.status.code(), text(&out.stdout)),
        (Some(0), "cups runs again\n".into())
    );
    for (reply, said) in [
        (r#"{"refused":"no"}"#, "aios: nothing was done: no\n"),
        (r#"{"failed":"no"}"#, "aios: it failed: no\n"),
    ] {
        let (out, _) = fix(&m, &["fix", "network"], reply);
        assert_eq!(
            (out.status.code(), text(&out.stderr)),
            (Some(1), said.into())
        );
    }
    assert!(
        !m.path("fake.json.calls").exists(),
        "aios itself runs nothing"
    );
}

#[test]
fn fix_without_a_guard_or_a_known_repair_says_so() {
    let m = Machine::new();
    let said = |args: &[&str]| {
        let out = m.aios(args);
        assert_eq!(out.status.code(), Some(1));
        text(&out.stderr)
    };
    assert!(said(&["fix"]).contains("aios-guard.socket"));
    let nothing = r#"{"possible":{"offers":[],"problems":[]}}"#;
    let (out, asked) = fix(&m, &["fix", "restart", "aios-sentinel"], nothing);
    assert_eq!(asked, "\"list\"\n");
    assert!(text(&out.stderr).contains("no such repair"));
}

/// Spec 2026-12-27 §7: the model picks from what the guard offers; the user says yes or no.
#[test]
fn fix_in_own_words_shows_the_pick_and_asks_first() {
    use std::io::{BufRead, BufReader};
    const OFFERS: &str = r#"{"possible":{"offers":[{"repair":{"restart":"cups"},"what":"Restart cups.","warning":null,"hint":"Printers"},{"repair":"network","what":"Reconnect.","warning":null,"hint":"Wifi"}],"problems":[]}}"#;
    // What the model says, what the user says, what the guard is asked for, the output.
    for (choice, answer, asked, code, said) in [
        (
            "restart cups",
            "y\n",
            2,
            0,
            "Restart cups.\nProceed? [y/N] cups runs again\n",
        ),
        (
            "restart cups",
            "n\n",
            1,
            1,
            "Restart cups.\nProceed? [y/N] ",
        ),
        ("restart cups", "", 1, 1, "Restart cups.\nProceed? [y/N] "),
        ("none", "y\n", 1, 1, ""),
        ("restart sshd", "y\n", 1, 1, ""),
    ] {
        let m = Machine::new();
        let listener = std::os::unix::net::UnixListener::bind(m.path("guard.sock")).unwrap();
        let guard = std::thread::spawn(move || {
            let mut lines = Vec::new();
            for reply in [OFFERS, r#"{"done":"cups runs again"}"#]
                .into_iter()
                .take(asked)
            {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                stream.write_all(reply.as_bytes()).unwrap();
                lines.push(line);
            }
            lines
        });
        let content: &'static str = format!(r#"{{\"repair\":\"{choice}\"}}"#).leak();
        let server = model_says(&m, content);
        let (out, _) = m.aios_with_stdin(&["fix", "the", "printer", "is", "dead"], answer);
        let lines = guard.join().unwrap();
        assert_eq!(lines[0], "\"list\"\n");
        if asked == 2 {
            assert_eq!(lines[1], "{\"do\":{\"restart\":\"cups\"}}\n");
        }
        let question = server.join().unwrap();
        assert!(question.contains("the printer is dead") && question.contains("cups: Printers"));
        assert_eq!(
            (out.status.code(), text(&out.stdout)),
            (Some(code), said.into())
        );
    }
}

#[test]
fn fix_log_finds_a_changed_entry() {
    use aios_fix::log::{Entry, Event, Log};
    let m = Machine::new();
    let out = m.aios(&["fix", "--log"]);
    assert_eq!(text(&out.stdout), "no repair was asked for yet\n");
    let path = m.path("repairs.log");
    let entry = Entry {
        at: "2026-12-27T10:00:00Z".into(),
        uid: 1000,
        event: Event::Done,
        what: "Restart it.".into(),
        detail: "it runs".into(),
    };
    Log::open(&path).unwrap().unwrap().append(&entry).unwrap();
    let out = m.aios(&["fix", "--log"]);
    assert_eq!(
        text(&out.stdout),
        "2026-12-27T10:00:00Z  done      user 1000  Restart it. [it runs]\n1 entries, none changed\n"
    );
    let changed = fs::read_to_string(&path).unwrap().replace("1000", "1001");
    fs::write(&path, changed).unwrap();
    let out = m.aios(&["fix", "--log"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("line 1 (2026-12-27T10:00:00Z) was changed"));
    // What was changed can also be the time, and hold what a terminal would act on.
    let changed = fs::read_to_string(&path)
        .unwrap()
        .replace("2026-12-27T10:00:00Z", "\\u001b[2Jnone changed");
    fs::write(&path, changed).unwrap();
    let out = m.aios(&["fix", "--log"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!out.stderr.contains(&0x1b) && !out.stdout.contains(&0x1b));
    // A full one says so.
    fs::write(&path, "x\n".repeat(aios_fix::log::FULL as usize / 2)).unwrap();
    let out = m.aios(&["fix", "--log"]);
    assert!(text(&out.stdout).contains("The log is full"));
}
