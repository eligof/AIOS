//! Shared fixtures: a whole machine in a tempdir plus a scripted `FakeRunner`. Each test
//! binary uses a different subset, hence the `allow`.
#![allow(dead_code)]

use aios_exec::StepError;
use aios_exec::{apply, ApplyCtx, ApplyOutcome, FakeRunner, Layout, MachineFacts, Mode, Output};
use aios_exec::{generation_etc, hardening_cmdline, skeleton, ManifestTree};
use aios_gen::GenId;
use aios_manifest::{parse, Manifest};
use std::fs;
use std::io::{Read, Write as _};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;

pub const MANIFEST: &str = r#"[system]
hostname = "nightcity"
timezone = "Asia/Jerusalem"
locale = "en_US.UTF-8"
keymap = "us"

[kernel]
default = "linux-cachyos"
fallback = "linux-cachyos-lts"
lockdown = "integrity"
extra_cmdline = []

[packages]
install = ["base", "zsh", "git"]

[services]
enable = ["NetworkManager", "fwupd-refresh.timer"]
disable = ["bluetooth"]
mask = ["sshd.socket"]

[files]
"/etc/pacman.conf" = { source = "files/pacman.conf" }
"/etc/nftables.conf" = { source = "files/nftables.conf", mode = "0600" }
"/etc/usbguard/usbguard-daemon.conf" = { source = "files/usbguard-daemon.conf", mode = "0600", group = "wheel" }
"/etc/pacman.d/hooks/90-mkinitcpio-install.hook" = { symlink = "/dev/null" }

[persist]
directories = ["/var/lib/NetworkManager", "/var/cache/pacman/pkg"]
files = ["/etc/machine-id"]

[users.eli]
uid = 1000
groups = ["wheel"]
shell = "/usr/bin/zsh"

[users.eli.home]
".zshrc" = "home/eli/zshrc"
".config/autostart/" = "home/eli/autostart/"
".ssh/authorized_keys" = "home/eli/authorized_keys"
"#;

pub const PACMAN_CONF: &str = "[options]
DBPath       = /usr/lib/pacman/
CacheDir     = /var/cache/pacman/pkg/
LogFile      = /var/log/pacman.log
SigLevel     = Required DatabaseOptional

[aios-local]
SigLevel = Required DatabaseRequired
Server = file:///persist/aios/repo

[core]
Include = /etc/pacman.d/mirrorlist
";

pub const LUKS_UUID: &str = "0b6c2e7f-5d0a-4c2e-9a71-3f1d2c4b5a69";
pub const ESP_UUID: &str = "7A1B-2C3D";
pub const HARDENING: &str = "init_on_alloc=1 quiet\n";
pub const ELI_HASH: &str = "$y$j9T$salt$hash";
pub const BOOTED: GenId = GenId(7);

/// PCR policy public keys as `openssl pkey -pubout` writes them (code scanning alert #88),
/// from `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072` and the like.
pub const PCR_RSA3072: &str = "-----BEGIN PUBLIC KEY-----
MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEA9jTmxhnCjSKLfGqv29Kz
Buiov/Ko5DGpWafJiZV0er9+oxLt/ANqtU8MhnrV2I3sUku2bS4gMi6ClW8FSmVG
QplXBLNFejjJbrSjJSBnGz/lErE4jVZSlWuO9dG/6gEXuyRxkFhe7Jw9jjnIEUYC
MW1C0pWEqNGGJVefn9R1SbPR7LWTftGq8PiuUOl43DM05B/8vXaUEdGpqm77/IP4
0vG4QzTuk1iMtjyDhEC9rHCANLEmPDPeFnTTalHgiGJN0TdRKUrNVW4zM/ZW2CKa
lJjSAoaBhyDw0Dtp5xFn6ErcbSzAOGKNS1EgSLxZAq5WKVGGf0o+2NMkV/Ad7saP
XfmNKTJWN50wzJkWGZoyLIhAlJ5/2HdJtU4bumPQwTISOtYwM/02S6dnnrAjKg4y
f0NinChQ0JOzeGijY0JYgvqontHuGxBFnErlvvRwdRlWbdA2DWkTwE8KL5VqSg/5
exRboz1JoFRtUb4Cwm8Td3SVjttr8VWfeBENnVq6CohfAgMBAAE=
-----END PUBLIC KEY-----
";
/// What an older installer made.
pub const PCR_RSA2048: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA6jvQSqc45kWvVNvM4RFb
IM+ll8G+/pxB7jwqZb2jKKpWTrxiPDrpyDTPo1ZTcN4T55kHJpwkWTJnnmt4LisC
gvZqrck21N9ioE5cwDy0wcTNqsX+txygseHelTRM6jyAk90CBk6ZU4gWq8m4j8Fk
G1V9P5T2Bac1wd/gW9j1MdYjOKl70Oa9eSQgR3EtqKNPLqKf+dVctyUdaUkSXH7E
y9LytRh1NOH2iidTXG8DJ+N+se4QcrxEptBW+RSmxxUITsoqpk5vkW642iyYzeE+
Csiko81qQf3KBVv12HhCzcr3lnNLsO27qPmFSpI+YoOyEtJE8Yg4Tzgd7hvURDF1
bQIDAQAB
-----END PUBLIC KEY-----
";
/// `-pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve`.
pub const PCR_EC_P384: &str = "-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEKHFsSLZVrjN3v6v2hMKS7/H8e/vtBK2O
yUg0l17n65pBRnWxlH4n6QYCk/QFZOYNfg1w9Y7vfHDRTdiiQ540URVHKAj01lVh
VqPUkr5kMluzcM0UAXW1U5df8MnpXnoO
-----END PUBLIC KEY-----
";
pub const PCR_EC_P256: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEdkc5Od1HKPQH1ZSMWFWsQfpO6MtG
e9UofU1dYjLM6cmSZDgmkeiNWl/1qP09lywOsr+ac1O369EBssygpNjmLw==
-----END PUBLIC KEY-----
";
pub const PCR_ED25519: &str = "-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAvAo77yBixmxMAKN/tpEL7qv+D/r5Nqr2whfdbcsjU+g=
-----END PUBLIC KEY-----
";
/// `-algorithm RSA-PSS -pkeyopt rsa_keygen_bits:3072`.
pub const PCR_RSA_PSS: &str = "-----BEGIN PUBLIC KEY-----
MIIBoDALBgkqhkiG9w0BAQoDggGPADCCAYoCggGBAPKCqSbj+WazSiRMHcvod5BZ
CjmGgE4GLUaSp1kqh1lVaOPtGoQuPLImT6Vv/nr//N0tfJRZzr4SZqjBovVT0qQA
o+nVZ4P0hkdIB8/XRy1p9Sc7S4R2sHN4q0sYTsOhWfrmtRulI4nQ0D4CbnxfF2IB
AhMwNcUQyYvjSB222sHGhJkDKU/mr1C75peEvZAygV6ZRTv++SixevWnuXzXCtFb
uw4gjFkabbdWNk9FRCQLYTqYHjxkrkEycEKZsK/g04bEtzZVqDec80z7UCKlb/ru
0G/uuiFZtfCXKssdmtBzlLUfvX48pT7XbaVbMPtHUfj6Wfg5mO/JDvWSEIcaV/rf
6UdLVOGBMiU+1NBuoIHSM+mq0eBBwYfpgF6/spBtugEjtQvqzoq5IPr8SKmPMn3l
jRTm6gjJgmxed08DZNCrz62cgKSpg1x/QbC1jmhCuJ9gYdpNdLg/VmWHTivx5qGG
nzXiddHIRJr/tF4L75cFTMPeAHWt78aAlEV/ffPJQQIDAQAB
-----END PUBLIC KEY-----
";
/// RSA 3072 with `-pkeyopt rsa_keygen_pubexp:3`.
pub const PCR_RSA3072_E3: &str = "-----BEGIN PUBLIC KEY-----
MIIBoDANBgkqhkiG9w0BAQEFAAOCAY0AMIIBiAKCAYEApJ/5H5LraLAwLQd0uFdO
OL6Xyabi14dO/o/+lL2Xl2Ivw+0Fv6oovRbewSsYjJ6Y2hps6zqK9v8QWF91HdSV
1PLccytXKCBpWHxgoQlvOurSe7Z/9J4/f7+0fAFWslymeLvegfptZ63KbN34ASq5
qFWccp5mN8KvYXhJFAO5PbujFdeW6+XEkVk7wpuqyCmMM16YfRv3Zb04GHG0nCvi
Ib4qgQQeScyfRMQj5BJzFri/PXMeWJV6xPSjdZ1emYT2xFcka7n3LuH0tpeSetbQ
eLwiiQFE90R0uQrtm/it/dbk1xtUna0JNJnFf6+aNp01Nof2C0CE8jiD6aOnZP3i
UAGhaJeQ6vXm+mFIWpitB2cVHllWjbkK4kjzTXcy9qkhMs8JdjuMfHDLyAefg2vm
0QjdzlL1keE/3nDtlOyCmXrRQCPkRB8DSB195ZTEXB1AkLeJsXLrGWvdZuzvdeBV
Qk+/nDUx5BwjbkGYaxihi2p/RS/zC00qDRPQ9pJly8nrAgED
-----END PUBLIC KEY-----
";
/// What `pacman -Q <kernels>` prints in the candidate.
pub const KERNELS: &str = "linux-cachyos 7.3.0-4\nlinux-cachyos-lts 6.18.55-2\n";
/// What `pacman -Qq` prints in the candidate (deliberately unsorted).
pub const ALL_PACKAGES: &str = "zsh\nbase\nlinux-cachyos\n";

/// The root hash `veritysetup format` prints for the new image.
pub const USRHASH: &str = "4392712c1a9e0f8d7b6a5c4e3d2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f";

/// What `veritysetup format DATA HASH` prints, as cryptsetup 2.7 does.
pub fn verity_format(hash: &str) -> String {
    format!(
        "VERITY header information for /run/aios/top/@gens/.0008.tmp/usr.verity\n\
         UUID:            \t2b2c9e3a-4f2e-4b8e-9c71-0d4e5f6a7b8c\n\
         Hash type:       \t1\n\
         Data blocks:     \t262144\n\
         Data block size: \t4096\n\
         Hash blocks:     \t2065\n\
         Hash block size: \t4096\n\
         Hash algorithm:  \tsha256\n\
         Salt:            \t9f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0\n\
         Root hash:      \t{hash}\n"
    )
}

/// What sentineld answers to a `LoadGeneration` it accepts.
pub const SENTINEL_OK: &str = r#"{"parameters":{"ok":true,"changes":["+ exec-shm"]}}"#;

/// The commit `HEAD` names in the manifest repo, and the tree it holds.
pub const HEAD: &str = "3f9c2a1b5d7e9f00112233445566778899aabbcc";
pub const HEAD_TREE: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f9001122334";

/// A systemd-boot binary of `version`, as far as aios looks into it.
pub fn loader(version: &str) -> String {
    format!("MZ #### LoaderInfo: systemd-boot {version} #### code")
}
/// The version in the candidate, and in `Fixture::booted` on the ESP.
pub const LOADER_VERSION: &str = "262.3-1-arch";
pub const LOADERS: [&str; 2] = ["EFI/BOOT/BOOTX64.EFI", "EFI/systemd/systemd-bootx64.efi"];

/// What `sbctl verify --json` prints for a signed file.
pub const SIGNED: &str = r#"[{"file_name":"x","is_signed":1}]"#;
pub const UNSIGNED: &str = r#"[{"file_name":"x","is_signed":0}]"#;

/// 2026-11-03T21:14:05Z.
pub fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_793_740_445)
}

pub fn facts() -> MachineFacts {
    MachineFacts {
        hardening_cmdline: HARDENING.to_string(),
        luks_uuid: LUKS_UUID.to_string(),
        esp_uuid: ESP_UUID.to_string(),
    }
}

/// The cmdline gen-7 booted with.
pub fn booted_cmdline() -> String {
    format!("rd.luks.name={LUKS_UUID}=aios root=/dev/mapper/aios rw aios.gen=0007 quiet\n")
}

pub fn write(path: &Path, content: &str, mode: u32) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

pub fn mkdir(path: &Path) {
    fs::create_dir_all(path).unwrap();
}

/// A machine in a tempdir. `runner` emulates subvolumes as directories and answers the
/// queries apply makes. The candidate tree (`cand/`) is pre-populated with what the
/// package manager would have left there: account files, kernel modules, a unit file, and
/// the UKIs `ukify` would build.
pub struct Fixture {
    pub dir: TempDir,
    pub layout: Layout,
    pub manifest: Manifest,
    /// The manifest tree apply builds from: here the repo itself, clean.
    pub tree: ManifestTree,
    pub facts: MachineFacts,
    pub runner: FakeRunner,
    pub mode: Mode,
    /// Owner `check_trusted_dirs` requires: whoever runs the tests.
    pub trusted_uid: u32,
}

impl Fixture {
    /// An installed machine that booted gen-7; gen-6 and gen-7 exist (`@gens/NNNN` with both
    /// image files, and a main UKI each). `{usr}` is gen-7's verified image. Apply builds
    /// gen-8.
    pub fn booted() -> Fixture {
        let fx = Fixture::machine(MANIFEST, Mode::Apply { booted: BOOTED }, GenId(8));
        let l = &fx.layout;
        for gen in ["0006", "0007"] {
            for file in ["usr.erofs", "usr.verity"] {
                write(&l.gens().join(gen).join(file), "image", 0o644);
            }
            write(
                &l.uki_dir().join(format!("aios-gen-{gen}-cachyos.efi")),
                "old",
                0o644,
            );
        }
        write(&l.proc_cmdline, &booted_cmdline(), 0o644);
        // gen-7 managed a file this manifest no longer has.
        write(
            &l.cand.join("etc/aios/managed-files"),
            "/etc/old.conf\n",
            0o644,
        );
        write(&l.cand.join("etc/old.conf"), "old\n", 0o644);
        write(
            &generation_etc(&l.usr).join("hostname"),
            "nightcity\n",
            0o644,
        );
        mkdir(&skeleton(&l.usr).join("var/lib"));
        for path in LOADERS {
            write(&l.esp.join(path), &loader(LOADER_VERSION), 0o644);
        }
        fx
    }

    /// An installer target: the top level holds only an empty `@gens`. Bootstrap builds
    /// gen-1.
    pub fn fresh() -> Fixture {
        let fx = Fixture::machine(MANIFEST, Mode::Bootstrap, GenId(1));
        write(
            &fx.layout.proc_cmdline,
            "archisobasedir=arch quiet\n",
            0o644,
        );
        fx
    }

    fn machine(manifest: &str, mode: Mode, gen: GenId) -> Fixture {
        let dir = TempDir::new().unwrap();
        let layout = Layout::under(dir.path());
        let l = &layout;
        write(&l.manifest_path(), manifest, 0o644);
        write(&l.config.join("files/pacman.conf"), PACMAN_CONF, 0o644);
        write(
            &l.config.join("files/nftables.conf"),
            "flush ruleset\n",
            0o644,
        );
        write(
            &l.config.join("files/usbguard-daemon.conf"),
            "RuleFile=x\n",
            0o644,
        );
        write(&l.config.join("home/eli/zshrc"), "# zshrc\n", 0o644);
        write(
            &l.config.join("sentinel/rules/default.toml"),
            "[[rule]]\nid = \"x\"\non = \"exec\"\nseverity = \"low\"\n\
             action = \"alert\"\nmatch = { exe_memfd = true }\n",
            0o644,
        );
        write(&l.config.join("home/eli/authorized_keys"), "", 0o644);
        write(
            &l.config.join("home/eli/autostart/hello.desktop"),
            "[Desktop Entry]\n",
            0o644,
        );
        write(&l.passwd_secret("eli"), &format!("{ELI_HASH}\n"), 0o600);
        fs::set_permissions(&l.config, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&l.secrets, fs::Permissions::from_mode(0o700)).unwrap();
        mkdir(&l.gens());
        mkdir(&l.home);
        mkdir(&l.esp);
        let etc = l.cand.join("etc");
        write(
            &etc.join("passwd"),
            "root:x:0:0::/root:/usr/bin/bash\n",
            0o644,
        );
        write(&etc.join("group"), "root:x:0:root\nwheel:x:998:\n", 0o644);
        write(&etc.join("shadow"), "root:*:20000::::::\n", 0o600);
        write(&etc.join("gshadow"), "root:::root\nwheel:!*::\n", 0o600);
        let modules = l.cand.join("usr/lib/modules");
        write(
            &modules.join("7.3.0-4-cachyos/pkgbase"),
            "linux-cachyos\n",
            0o644,
        );
        write(
            &modules.join("6.18.55-2-cachyos-lts/pkgbase"),
            "linux-cachyos-lts\n",
            0o644,
        );
        mkdir(&modules.join("6.1.0-old/kernel"));
        // The root skeleton aios-base ships, which the next boot starts from.
        mkdir(&skeleton(&l.cand.join("usr")));
        write(&hardening_cmdline(&l.cand.join("usr")), HARDENING, 0o644);
        write(
            &l.cand.join("usr/lib/systemd/boot/efi/systemd-bootx64.efi"),
            &loader(LOADER_VERSION),
            0o644,
        );
        write(
            &l.cand.join("usr/lib/systemd/system/bluetooth.service"),
            "[Unit]\n",
            0o644,
        );
        for flavor in ["cachyos", "lts"] {
            let uki = format!("var/tmp/aios/aios-gen-{gen}-{flavor}.efi");
            write(&l.cand.join(uki), &format!("UKI {flavor}"), 0o644);
        }
        let manifest = parse(manifest).expect("fixture manifest parses");
        let mut runner = FakeRunner::new();
        let cand = l.cand.display().to_string();
        let explicit = format!("{}\nnano\n", manifest.package_set().join("\n"));
        runner
            .emulate_subvolumes()
            .emulate_top_mounts(&l.top)
            .respond(&git(&l.config, &["rev-parse"]), Output::ok("3f9c2a1\n"))
            .respond(
                &["arch-chroot", &cand, "pacman", "-Qqe"],
                Output::ok(explicit),
            )
            .respond(
                &["arch-chroot", &cand, "pacman", "-Qdtq"],
                Output::ok("libnano\n"),
            )
            .respond(&["arch-chroot", &cand, "pacman", "-Q"], Output::ok(KERNELS))
            .respond(
                &["arch-chroot", &cand, "pacman", "-Qq"],
                Output::ok(ALL_PACKAGES),
            )
            .respond(
                &["veritysetup", "format"],
                Output::ok(verity_format(USRHASH)),
            )
            .respond(
                &["sbctl", "--disable-landlock", "verify"],
                Output::ok(SIGNED),
            )
            .respond(&["df"], Output::ok("     Avail\n2000000000\n"))
            .respond(&["mountpoint"], Output::failed(32, ""));
        Fixture {
            trusted_uid: fs::metadata(dir.path()).unwrap().uid(),
            facts: facts(),
            tree: ManifestTree {
                dir: layout.config.clone(),
                id: HEAD_TREE.to_string(),
                head: Some((HEAD.to_string(), HEAD_TREE.to_string())),
            },
            manifest,
            runner,
            mode,
            layout,
            dir,
        }
    }

    /// A fake sentineld on `layout.sentinel_socket`, bound before this returns. It
    /// accepts one connection, reads one frame, writes `<run>/sentinel.called` and then
    /// answers `reply`. The request arrives on the channel.
    pub fn sentinel_daemon(&self, reply: &'static str) -> Receiver<serde_json::Value> {
        let listener = UnixListener::bind(&self.layout.sentinel_socket).unwrap();
        let marker = self.dir.path().join("sentinel.called");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 1024];
            while !req.ends_with(&[0]) {
                let n = s.read(&mut b).unwrap();
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&b[..n]);
            }
            req.pop();
            fs::write(&marker, "").unwrap();
            tx.send(serde_json::from_slice(&req).unwrap()).unwrap();
            s.write_all(reply.as_bytes()).unwrap();
            s.write_all(&[0]).unwrap();
        });
        rx
    }

    /// Replace the manifest (written to the repo too).
    pub fn set_manifest(&mut self, raw: &str) {
        write(&self.layout.manifest_path(), raw, 0o644);
        self.manifest = parse(raw).expect("test manifest parses");
    }

    pub fn ctx(&self) -> ApplyCtx<'_> {
        ApplyCtx {
            runner: &self.runner,
            layout: &self.layout,
            tree: &self.tree,
            manifest: &self.manifest,
            facts: &self.facts,
            now: now(),
            mode: self.mode,
            trusted_uid: self.trusted_uid,
            keys: &self.layout.keys,
        }
    }

    pub fn run(&self) -> Result<ApplyOutcome, StepError> {
        apply(&self.ctx())
    }

    /// The calls so far, with paths written as `{top}`, `{cand}`, ... (see `expand`).
    pub fn calls(&self) -> Vec<String> {
        let mut calls = self.runner.calls();
        for (key, value) in self.placeholders() {
            for call in &mut calls {
                *call = call.replace(&value, key);
            }
        }
        calls
    }

    /// `{top}`, `{cand}`, `{config}`, `{persist}`, `{log}`, `{home}`, `{esp}`, `{usr}`, `{ro}`
    /// (where readers mount the top level) and `{run}` (the tempdir root) replaced by
    /// their paths; `{set}` by the package set. `{git}` stands for
    /// `<GIT_ENV> GIT_CEILING_DIRECTORIES=<parent of {config}> git -C {config} <GIT_OPTIONS>`.
    /// One entry per non-empty line.
    pub fn expand(&self, text: &str) -> Vec<String> {
        let set = self.manifest.package_set().join(" ");
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(|l| l.replace("{set}", &set))
            .collect()
    }

    /// Longest paths first, so `{top}` never eats part of `{cand}`.
    fn placeholders(&self) -> Vec<(&'static str, String)> {
        let l = &self.layout;
        let git = format!(
            "{GIT_ENV} GIT_CEILING_DIRECTORIES={} git -C {} {}",
            l.config.parent().unwrap().display(),
            l.config.display(),
            GIT_OPTIONS.join(" ")
        );
        let mut pairs = vec![
            ("{git}", git),
            ("{top}", l.top.display().to_string()),
            ("{cand}", l.cand.display().to_string()),
            ("{config}", l.config.display().to_string()),
            ("{persist}", l.persist.display().to_string()),
            ("{log}", l.log.display().to_string()),
            ("{home}", l.home.display().to_string()),
            ("{esp}", l.esp.display().to_string()),
            ("{usr}", l.usr.display().to_string()),
            ("{run}", self.dir.path().display().to_string()),
            ("{ro}", l.ro_top().display().to_string()),
            ("{keys}", l.keys.display().to_string()),
            ("{sbctl}", l.sbctl.display().to_string()),
            ("{tpm}", l.tpm.display().to_string()),
        ];
        pairs.sort_by_key(|(_, path)| std::cmp::Reverse(path.len()));
        pairs
    }

    /// Calls made after the first call starting with `failing` (placeholder form).
    pub fn calls_after(&self, failing: &str) -> Vec<String> {
        let calls = self.calls();
        let at = calls
            .iter()
            .position(|c| c.starts_with(failing))
            .unwrap_or_else(|| panic!("no call starts with {failing:?} in {calls:#?}"));
        calls[at + 1..].to_vec()
    }

    /// No candidate subvolume is left in the top level.
    pub fn assert_no_candidates(&self) {
        for name in ["@usr-cand", "@etc-cand", "@root-cand"] {
            assert!(!self.layout.subvol(name).exists(), "{name} left behind");
        }
    }
}

/// The environment aios gives every git call, as `Display` prefixes it.
pub const GIT_ENV: &str = "GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1";

/// The options aios passes every git call after `-C CONFIG`.
pub const GIT_OPTIONS: [&str; 9] = [
    "--attr-source=4b825dc642cb6eb9a060e54bf8d69288fbee4904",
    "-c",
    "core.attributesFile=/dev/null",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "commit.gpgsign=false",
];

/// `git -C CONFIG <GIT_OPTIONS> ARGS...`, as a `respond` prefix.
pub fn git<'a>(config: &'a Path, args: &[&'a str]) -> Vec<&'a str> {
    let config = config.to_str().expect("tempdir paths are UTF-8");
    let mut argv = vec!["git", "-C", config];
    argv.extend(GIT_OPTIONS);
    argv.extend(args);
    argv
}

/// The cleanup after a failure once the candidate tree is mounted, before the image step
/// (apply mode).
pub const CLEANUP_MOUNTED: &str = "
umount -R {cand}
btrfs subvolume show {top}/@usr-cand
btrfs subvolume delete --recursive {top}/@usr-cand
btrfs subvolume show {top}/@etc-cand
btrfs subvolume delete --recursive {top}/@etc-cand
btrfs subvolume show {top}/@root-cand
btrfs subvolume delete --recursive {top}/@root-cand
umount {top}
";

/// The cleanup after a failure once the image step created gen-8's image (apply mode).
pub const CLEANUP_IMAGE: &str = "
umount -R {cand}
btrfs subvolume show {top}/@usr-cand
btrfs subvolume delete --recursive {top}/@usr-cand
btrfs subvolume show {top}/@etc-cand
btrfs subvolume delete --recursive {top}/@etc-cand
btrfs subvolume show {top}/@root-cand
btrfs subvolume delete --recursive {top}/@root-cand
btrfs subvolume show {top}/@gens/.0008.tmp
btrfs subvolume delete --recursive {top}/@gens/.0008.tmp
umount {top}
";
