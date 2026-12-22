use aios_gen::GenId;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// GUID of the systemd-boot loader interface EFI variables.
const LOADER_GUID: &str = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";

/// Every path aios reads or writes. `from_vars` asks its lookup function for an override of
/// each one. The `aios` binary passes its test hook, which reads the environment only in
/// builds with the `test-hooks` feature, so tests can point every path at a tempdir while
/// release builds always use the defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// btrfs top level (`subvolid=5`) mount point. `AIOS_TOP`, default `/run/aios/top`.
    pub top: PathBuf,
    /// Candidate root during apply/bootstrap. `AIOS_CAND`, default `/run/aios/cand`.
    pub cand: PathBuf,
    /// ESP mount point. `AIOS_ESP`, default `/efi`.
    pub esp: PathBuf,
    /// Manifest git repo. `AIOS_CONFIG`, default `/persist/aios/config`.
    pub config: PathBuf,
    /// Secrets (`passwd/<user>`). `AIOS_SECRETS`, default `/persist/aios/secrets`.
    pub secrets: PathBuf,
    /// The `@persist` subvolume. `AIOS_PERSIST`, default `/persist`.
    pub persist: PathBuf,
    /// The `@home` subvolume. `AIOS_HOME`, default `/home`.
    pub home: PathBuf,
    /// The `@log` subvolume. `AIOS_LOG`, default `/var/log`.
    pub log: PathBuf,
    /// The running system's `/etc`, for drift. `AIOS_LIVE_ETC`, default `/etc`.
    pub live_etc: PathBuf,
    /// The booted generation's `/usr`: its verified image, which holds the generation's
    /// `/etc` and the root skeleton (spec 2026-12-18 §4.1). `AIOS_USR`, default `/usr`.
    pub usr: PathBuf,
    /// Kernel cmdline. `AIOS_CMDLINE`, default `/proc/cmdline`.
    pub proc_cmdline: PathBuf,
    /// efivarfs. `AIOS_EFIVARS`, default `/sys/firmware/efi/efivars`.
    pub efivars: PathBuf,
    /// flock file. `AIOS_LOCK`, default `/run/aios.lock`.
    pub lock: PathBuf,
    /// Unlocked LUKS device holding btrfs. `AIOS_DEVICE`, default `/dev/mapper/aios`.
    pub device: PathBuf,
    /// The sentineld varlink socket. `AIOS_SENTINEL_SOCKET`, default
    /// `/run/aios-sentinel/io.aios.Sentinel`.
    pub sentinel_socket: PathBuf,
    /// The signing keystore: a LUKS2 file holding the Secure Boot and PCR signing keys,
    /// locked by the signing passphrase (spec 2026-12-18 §3.1). `AIOS_KEYSTORE`, default
    /// `/persist/aios/keys/signing.luks`.
    pub keystore: PathBuf,
    /// Where an unlocked keystore is extracted: a tmpfs mounted in the command's private
    /// mount namespace. `AIOS_KEYS`, default `/run/aios/keys`.
    pub keys: PathBuf,
    /// sbctl's directory, where the unlocked keys are bound for `sbctl sign` and
    /// `sbctl enroll-keys`. `AIOS_SBCTL`, default `/var/lib/sbctl`.
    pub sbctl: PathBuf,
    /// The TPM, through the kernel's resource manager: `aios tpm enroll` asks it whether it
    /// can load the PCR policy key. `AIOS_TPM`, default `/dev/tpmrm0`.
    pub tpm: PathBuf,
    /// Where apply checks out the manifest tree it builds from: a tmpfs mounted in the
    /// command's private mount namespace. `AIOS_MANIFEST_TREE`, default `/run/aios/manifest`.
    pub manifest_tree: PathBuf,
}

impl Layout {
    /// The layout with each path overridden by `var(<its AIOS_* name>)` when that is
    /// `Some`. `Layout::from_vars(|_| None)` is the production layout.
    pub fn from_vars(var: impl Fn(&str) -> Option<OsString>) -> Layout {
        let path = |name: &str, default: &str| var(name).map_or_else(|| default.into(), Into::into);
        Layout {
            top: path("AIOS_TOP", "/run/aios/top"),
            cand: path("AIOS_CAND", "/run/aios/cand"),
            esp: path("AIOS_ESP", "/efi"),
            config: path("AIOS_CONFIG", "/persist/aios/config"),
            secrets: path("AIOS_SECRETS", "/persist/aios/secrets"),
            persist: path("AIOS_PERSIST", "/persist"),
            home: path("AIOS_HOME", "/home"),
            log: path("AIOS_LOG", "/var/log"),
            live_etc: path("AIOS_LIVE_ETC", "/etc"),
            usr: path("AIOS_USR", "/usr"),
            proc_cmdline: path("AIOS_CMDLINE", "/proc/cmdline"),
            efivars: path("AIOS_EFIVARS", "/sys/firmware/efi/efivars"),
            lock: path("AIOS_LOCK", "/run/aios.lock"),
            device: path("AIOS_DEVICE", "/dev/mapper/aios"),
            sentinel_socket: path("AIOS_SENTINEL_SOCKET", sentinel_client::SOCKET_PATH),
            keystore: path("AIOS_KEYSTORE", "/persist/aios/keys/signing.luks"),
            keys: path("AIOS_KEYS", "/run/aios/keys"),
            sbctl: path("AIOS_SBCTL", "/var/lib/sbctl"),
            tpm: path("AIOS_TPM", "/dev/tpmrm0"),
            manifest_tree: path("AIOS_MANIFEST_TREE", "/run/aios/manifest"),
        }
    }

    /// Every path below `root` (named like its field), except `device`. The sentinel socket
    /// is `sentinel.sock`, so no test reaches a real daemon.
    pub fn under(root: &Path) -> Layout {
        Layout {
            top: root.join("top"),
            cand: root.join("cand"),
            esp: root.join("esp"),
            config: root.join("config"),
            secrets: root.join("secrets"),
            persist: root.join("persist"),
            home: root.join("home"),
            log: root.join("log"),
            live_etc: root.join("live-etc"),
            usr: root.join("usr"),
            proc_cmdline: root.join("cmdline"),
            efivars: root.join("efivars"),
            lock: root.join("aios.lock"),
            device: PathBuf::from("/dev/mapper/aios"),
            sentinel_socket: root.join("sentinel.sock"),
            keystore: root.join("keystore"),
            keys: root.join("keys"),
            sbctl: root.join("sbctl"),
            tpm: root.join("tpmrm0"),
            manifest_tree: root.join("manifest-tree"),
        }
    }

    pub fn manifest_path(&self) -> PathBuf {
        self.config.join("manifest.toml")
    }

    /// Where a read-only command mounts the top level: `ro.<pid>` next to `top`
    /// (`/run/aios/ro.<pid>`). Read-only commands share the lock, so each needs its own
    /// mount point.
    pub fn ro_top(&self) -> PathBuf {
        self.top
            .with_file_name(format!("ro.{}", std::process::id()))
    }

    /// A subvolume in the top level, e.g. `@usr-cand`.
    pub fn subvol(&self, name: &str) -> PathBuf {
        self.top.join(name)
    }

    /// The `@gens` subvolume, which holds one subvolume per generation (spec 2026-12-18
    /// §4.1).
    pub fn gens(&self) -> PathBuf {
        self.top.join("@gens")
    }

    /// `@gens/NNNN`, generation `gen`'s subvolume ([`GenId::gens_dir`]).
    pub fn gen_dir(&self, gen: GenId) -> PathBuf {
        self.top.join(gen.gens_dir())
    }

    /// `@gens/.NNNN.tmp`, where apply builds generation `gen`'s image ([`GenId::image_tmp`]).
    pub fn image_tmp(&self, gen: GenId) -> PathBuf {
        self.top.join(gen.image_tmp())
    }

    /// Where UKIs live on the ESP.
    pub fn uki_dir(&self) -> PathBuf {
        self.esp.join("EFI/Linux")
    }

    /// The `LoaderEntryDefault` EFI variable (`bootctl set-default`).
    pub fn loader_entry_default(&self) -> PathBuf {
        self.efivars
            .join(format!("LoaderEntryDefault-{LOADER_GUID}"))
    }

    /// Local pacman repo, bound into the candidate at `/persist/aios/repo`.
    pub fn repo(&self) -> PathBuf {
        self.persist.join("aios/repo")
    }

    /// Persisted pacman cache, bound into the candidate.
    pub fn pkg_cache(&self) -> PathBuf {
        self.persist.join("var/cache/pacman/pkg")
    }

    /// `secrets/passwd/<user>`.
    pub fn passwd_secret(&self, user: &str) -> PathBuf {
        self.secrets.join("passwd").join(user)
    }

    /// Map an absolute `/persist/...` path onto `persist`.
    pub fn persist_path(&self, abs: &str) -> PathBuf {
        let rel = abs.strip_prefix("/persist").unwrap_or(abs);
        self.persist.join(rel.trim_start_matches('/'))
    }
}

/// The generation's `/etc` inside its `/usr` image: `usr/lib/aios/generation/etc`, copied in by
/// apply (spec 2026-12-18 §4.1).
pub fn generation_etc(usr: &Path) -> PathBuf {
    generation_dir(usr).join("etc")
}

/// `usr/lib/aios/generation`, which holds [`generation_etc`]: private (0700), since the copy
/// of `/etc` holds `shadow`.
pub(crate) fn generation_dir(usr: &Path) -> PathBuf {
    usr.join("lib/aios/generation")
}

/// The root skeleton inside a `/usr`: `usr/lib/aios/skeleton`, shipped by `aios-base` (spec
/// 2026-12-18 §4.1).
pub fn skeleton(usr: &Path) -> PathBuf {
    usr.join("lib/aios/skeleton")
}

/// The hardening cmdline inside a `/usr`: `usr/lib/aios/cmdline-hardening`, shipped by
/// `aios-base` (base ISO spec §5.3).
pub fn hardening_cmdline(usr: &Path) -> PathBuf {
    usr.join("lib/aios/cmdline-hardening")
}
