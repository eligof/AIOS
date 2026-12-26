use crate::sentinel::Sentinel;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

/// Packages AIOS always installs, whatever the manifest says (spec §4.6). `erofs-utils`
/// builds each generation's `/usr` image (verified boot spec 2026-12-18 §4.2).
pub const CORE_PACKAGES: &[&str] = &[
    "base",
    "aios-cli",
    "aios-base",
    "aios-sentinel",
    "btrfs-progs",
    "cryptsetup",
    "dosfstools",
    "erofs-utils",
    "tpm2-tss",
    "sbctl",
    "systemd-ukify",
    "mkinitcpio",
    "nftables",
    "usbguard",
    "apparmor",
    "zram-generator",
    "fwupd",
    "polkit",
];

/// Units AIOS always enables (spec §4.3 step 7, §11.4). `systemd-bless-boot.service` comes in
/// through `boot-complete.target`. `aios-sentinel.service` is enabled even when a generation
/// sets `enable = false`: the daemon then reports ready and exits 3, which the unit treats as
/// success without a restart, and the setting is re-read at every boot. `[services]` may not
/// disable or mask them. `aios-home.service` makes the managed home paths' binds (§4.4).
pub const CORE_UNITS: &[&str] = &[
    "aios-health.service",
    "aios-home.service",
    "aios-sentinel.service",
];

/// The server of the local model, and the socket that starts it, with `[ask] model = true`.
pub const MODEL_PACKAGE: &str = "llama-cpp";
pub const MODEL_UNIT: &str = "aios-model.socket";

/// Kernel packages the manifest may name in `[kernel]`.
pub const KNOWN_KERNELS: &[&str] = &["linux-cachyos", "linux-cachyos-lts", "linux", "linux-lts"];

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub system: System,
    pub kernel: Kernel,
    #[serde(default)]
    pub packages: Packages,
    #[serde(default)]
    pub services: Services,
    #[serde(default)]
    pub files: BTreeMap<String, FileEntry>,
    #[serde(default)]
    pub persist: Persist,
    #[serde(default)]
    pub users: BTreeMap<String, User>,
    /// `Option`, not a defaulted value: §11.2 warns when Sentinel is disabled,
    /// and the planner has to tell "the manifest said nothing" from "the
    /// manifest asked for the defaults explicitly".
    #[serde(default)]
    pub sentinel: Option<Sentinel>,
    #[serde(default)]
    pub ask: Ask,
}

/// `[ask]`: the local model behind `aios ask` (spec 2026-12-26 §6).
#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ask {
    /// Install the model server and enable its socket.
    #[serde(default)]
    pub model: bool,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct System {
    pub hostname: String,
    pub timezone: String,
    pub locale: String,
    pub keymap: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lockdown {
    #[default]
    Integrity,
    None,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kernel {
    pub default: String,
    #[serde(default)]
    pub fallback: Option<String>,
    #[serde(default)]
    pub lockdown: Lockdown,
    #[serde(default)]
    pub extra_cmdline: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Packages {
    #[serde(default)]
    pub install: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Services {
    #[serde(default)]
    pub enable: Vec<String>,
    #[serde(default)]
    pub disable: Vec<String>,
    #[serde(default)]
    pub mask: Vec<String>,
}

/// One managed file under `/etc`. Exactly one of `source` or `symlink` must be set.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub symlink: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
}

impl FileEntry {
    pub fn mode_or_default(&self) -> &str {
        self.mode.as_deref().unwrap_or("0644")
    }

    pub fn owner_or_default(&self) -> &str {
        self.owner.as_deref().unwrap_or("root")
    }

    pub fn group_or_default(&self) -> &str {
        self.group.as_deref().unwrap_or("root")
    }
}

#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Persist {
    #[serde(default)]
    pub directories: Vec<String>,
    #[serde(default)]
    pub files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub uid: u32,
    #[serde(default)]
    pub groups: Vec<String>,
    pub shell: String,
    /// Home-relative target path -> manifest-repo-relative source. A trailing `/` marks a directory.
    #[serde(default)]
    pub home: BTreeMap<String, String>,
}

impl Manifest {
    /// Full explicit package set: core + kernels + `[packages].install`, sorted and deduplicated.
    pub fn package_set(&self) -> Vec<String> {
        let mut set: BTreeSet<String> = CORE_PACKAGES.iter().map(|p| p.to_string()).collect();
        set.insert(self.kernel.default.clone());
        if let Some(fallback) = &self.kernel.fallback {
            set.insert(fallback.clone());
        }
        set.extend(self.packages.install.iter().cloned());
        if self.ask.model {
            set.insert(MODEL_PACKAGE.to_string());
        }
        set.into_iter().collect()
    }

    /// Units enabled whatever `[services]` says.
    pub fn aios_units(&self) -> Vec<&'static str> {
        let model = self.ask.model.then_some(MODEL_UNIT);
        CORE_UNITS.iter().copied().chain(model).collect()
    }
}
