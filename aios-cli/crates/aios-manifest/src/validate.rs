use crate::pacman_conf::{self, Included};
use crate::{build_code, mkinitcpio_conf, modprobe_conf};
use crate::{
    locate_key, locate_section, locate_value, FileEntry, Manifest, ManifestError, CORE_UNITS,
    KNOWN_KERNELS,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

/// Files aios renders into every generation's `/etc` (spec §4.3 step 5). Persisting one would
/// shadow the rendered copy.
const GENERATED_ETC: &[&str] = &[
    "/etc/passwd",
    "/etc/group",
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/fstab",
    "/etc/hostname",
    "/etc/locale.conf",
    "/etc/locale.gen",
    "/etc/vconsole.conf",
    "/etc/localtime",
    "/etc/kernel/cmdline",
    "/etc/tmpfiles.d/aios-persist.conf",
    "/etc/tmpfiles.d/aios-home.conf",
    "/etc/tmpfiles.d/zz-aios-pkgdirs.conf",
];

/// `/etc` paths that decide who may log in and with what rights, what runs as root, and which
/// keys and certificates are trusted (code scanning alert #111). A persist path is bound from
/// `/persist`, which runtime root can write, over the verified generation at every boot: one
/// equal to, under or above any of these would let root change it for good without the manifest
/// or the signed image (a PAM module that accepts any password, a sudoers line, a unit, a
/// preload). They come from the manifest and the packages alone.
const SECURITY_ETC: &[&str] = &[
    // Logins, privileges and their policy.
    "/etc/pam.d",
    "/etc/security",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/sudo.conf",
    "/etc/doas.conf",
    "/etc/polkit-1",
    "/etc/ssh",
    "/etc/login.defs",
    "/etc/securetty",
    "/etc/shells",
    "/etc/nsswitch.conf",
    "/etc/sddm.conf",
    "/etc/sddm.conf.d",
    // What runs as root, or in every login.
    "/etc/systemd",
    "/etc/environment",
    "/etc/environment.d",
    "/etc/profile",
    "/etc/profile.d",
    "/etc/bash.bashrc",
    "/etc/bash.bash_logout",
    "/etc/zsh",
    "/etc/xdg",
    "/etc/X11",
    "/etc/dbus-1",
    "/etc/udev",
    "/etc/binfmt.d",
    "/etc/sysusers.d",
    "/etc/tmpfiles.d",
    "/etc/modprobe.d",
    "/etc/modules-load.d",
    "/etc/sysctl.conf",
    "/etc/sysctl.d",
    "/etc/crontab",
    "/etc/anacrontab",
    "/etc/cron.d",
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/etc/NetworkManager/dispatcher.d",
    "/etc/ld.so.preload",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/ld.so.cache",
    // The boot chain and what it trusts.
    "/etc/crypttab",
    "/etc/mkinitcpio.conf",
    "/etc/mkinitcpio.conf.d",
    "/etc/mkinitcpio.d",
    "/etc/initcpio",
    "/etc/pacman.conf",
    "/etc/pacman.d",
    "/etc/ca-certificates",
    "/etc/ssl",
    "/etc/pki",
    // Protection.
    "/etc/apparmor",
    "/etc/apparmor.d",
    "/etc/nftables.conf",
    "/etc/usbguard",
];

/// Mount points and runtime trees a persist bind may not equal or sit under.
/// `/bin`, `/sbin`, `/lib`, `/lib64` and the pacman database are symlinks into (or live on) the
/// read-only `/usr`, so binding over them would reach it.
const SYSTEM_TREES: &[&str] = &[
    "/efi",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/tmp",
    "/var/log",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/var/lib/pacman",
];

/// Kernel parameters aios puts on the command line itself (`aios-render`'s `cmdline`, the
/// hardening file and `aios.usrhash=`, which apply adds to each UKI), and the ones
/// systemd-veritysetup-generator acts on (`usrhash`, `roothash`, `systemd.verity`,
/// `rd.systemd.verity`; verified boot spec 2026-12-18 §4.2). `kernel.extra_cmdline` may not
/// set them. `installer/lib/config.sh` keeps the same list.
const RESERVED_CMDLINE_KEYS: &[&str] = &[
    "root",
    "rootflags",
    "rw",
    "ro",
    "mount.usr",
    "mount.usrfstype",
    "mount.usrflags",
    "aios.usrhash",
    "usrhash",
    "roothash",
    "systemd.verity",
    "rd.systemd.verity",
    "rd.luks.name",
    "aios.gen",
    "lockdown",
    "lsm",
    "init",
    "rdinit",
    "systemd.debug_shell",
    "rd.systemd.debug_shell",
    "apparmor",
    "security",
];

/// kmod's configuration, which mkinitcpio's `modconf` hook copies into the initramfs (code
/// scanning alert #107).
const MODPROBE_D: &str = "/etc/modprobe.d";

/// pacman's configuration: which package and database signatures count (spec 2026-12-18
/// §2.4).
const PACMAN_CONF: &str = "/etc/pacman.conf";

/// mkinitcpio's configuration, which it sources as shell in every build (code scanning
/// alert #92).
const MKINITCPIO_CONF: &str = "/etc/mkinitcpio.conf";

/// Where validation looks for files the manifest refers to.
#[derive(Debug, Clone)]
pub struct ValidationEnv {
    /// Root of the manifest git repo (holds `files/` and `home/`).
    pub repo_root: PathBuf,
    /// `/persist/aios/secrets` (holds `passwd/<user>`).
    pub secrets_dir: PathBuf,
    /// `/usr/share/zoneinfo`.
    pub zoneinfo_dir: PathBuf,
}

/// Check every semantic rule from spec §4.1. Returns all problems found (empty = valid).
pub fn validate(m: &Manifest, raw: &str, env: &ValidationEnv) -> Vec<ManifestError> {
    let mut v = Validator {
        raw,
        errors: Vec::new(),
    };
    v.system(m, env);
    v.kernel(m);
    v.packages(m);
    v.services(m);
    v.files(m, env);
    v.persist(m);
    v.users(m, env);
    v.sentinel(m, env);
    v.errors
}

struct Validator<'a> {
    raw: &'a str,
    errors: Vec<ManifestError>,
}

impl Validator<'_> {
    fn err(&mut self, (line, col): (usize, usize), message: String) {
        self.errors.push(ManifestError { line, col, message });
    }

    fn system(&mut self, m: &Manifest, env: &ValidationEnv) {
        let host = &m.system.hostname;
        if !valid_hostname(host) {
            self.err(
                locate_key(self.raw, "system", "hostname"),
                format!("invalid hostname {host:?}"),
            );
        }
        let locale = &m.system.locale;
        if !ascii_word(locale, "_.@-") {
            self.err(
                locate_key(self.raw, "system", "locale"),
                format!("invalid locale {locale:?}"),
            );
        }
        let keymap = &m.system.keymap;
        if !ascii_word(keymap, "_.-") {
            self.err(
                locate_key(self.raw, "system", "keymap"),
                format!("invalid keymap {keymap:?}"),
            );
        }
        let tz = &m.system.timezone;
        if !is_safe_relative(tz) || !env.zoneinfo_dir.join(tz).is_file() {
            self.err(
                locate_key(self.raw, "system", "timezone"),
                format!("unknown timezone {tz:?}"),
            );
        }
    }

    fn kernel(&mut self, m: &Manifest) {
        let known = KNOWN_KERNELS.join(", ");
        let default = &m.kernel.default;
        if !KNOWN_KERNELS.contains(&default.as_str()) {
            self.err(
                locate_key(self.raw, "kernel", "default"),
                format!("unknown kernel {default:?} (expected one of: {known})"),
            );
        }
        if let Some(fallback) = &m.kernel.fallback {
            if !KNOWN_KERNELS.contains(&fallback.as_str()) {
                self.err(
                    locate_key(self.raw, "kernel", "fallback"),
                    format!("unknown kernel {fallback:?} (expected one of: {known})"),
                );
            }
            if fallback == default {
                self.err(
                    locate_key(self.raw, "kernel", "fallback"),
                    "fallback kernel must differ from default".to_string(),
                );
            }
        }
        for t in &m.kernel.extra_cmdline {
            let pos = locate_value(self.raw, "kernel", &format!("\"{t}\""));
            if t.is_empty() || t.chars().any(|c| is_space_or_control(c) || c == '"') {
                self.err(
                    pos,
                    format!("extra_cmdline token {t:?} must be a single word"),
                );
            } else if is_reserved_cmdline_key(cmdline_key(t)) {
                self.err(
                    pos,
                    format!("extra_cmdline token {t:?} overrides a parameter AIOS sets"),
                );
            }
        }
    }

    /// Package names reach `pacman` as argv, so they may not start with `-`.
    fn packages(&mut self, m: &Manifest) {
        for p in &m.packages.install {
            if !valid_package_name(p) {
                let pos = locate_value(self.raw, "packages", &format!("\"{p}\""));
                self.err(pos, format!("invalid package name {p:?}"));
            }
        }
    }

    /// Unit names reach `systemctl` as argv, so they may not start with `-`.
    fn services(&mut self, m: &Manifest) {
        let s = &m.services;
        for u in s.enable.iter().chain(&s.disable).chain(&s.mask) {
            if !valid_unit_name(u) {
                let pos = locate_value(self.raw, "services", &format!("\"{u}\""));
                self.err(pos, format!("invalid unit name {u:?}"));
            }
        }
        // AIOS enables its core units on every build, so listing one here would
        // make the plan fight itself forever.
        for u in s.disable.iter().chain(&s.mask) {
            let full = if u.contains('.') {
                u.clone()
            } else {
                format!("{u}.service")
            };
            if CORE_UNITS.contains(&full.as_str()) {
                let pos = locate_value(self.raw, "services", &format!("\"{u}\""));
                let hint = if full == "aios-sentinel.service" {
                    "; to turn Sentinel off set [sentinel] enable = false"
                } else {
                    ""
                };
                self.err(
                    pos,
                    format!(
                        "core unit {u:?} is always enabled and cannot be disabled or masked{hint}"
                    ),
                );
            }
        }
    }

    /// The `[sentinel]` section and its rule files (spec 11.1, 11.2). An
    /// absent section means the defaults, which still name a rule directory,
    /// so the rules are validated either way.
    fn sentinel(&mut self, m: &Manifest, env: &ValidationEnv) {
        let s = m.sentinel.clone().unwrap_or_default();
        let pos = locate_section(self.raw, &["sentinel"]);

        for problem in s.problems() {
            self.err(pos, problem);
        }
        // Same containment `[files]` sources get; a rules dir outside the repo
        // would otherwise pass here and fail later at render time.
        let rules = &s.config.rules;
        let dir = env.repo_root.join(rules);
        if !is_safe_relative(rules) || (dir.exists() && escapes_repo(&env.repo_root, rules)) {
            self.err(
                pos,
                format!("[sentinel] rules: {rules:?} must stay inside the manifest repo"),
            );
            return;
        }
        if let Err(problems) = s.load_rules(&env.repo_root) {
            // One error per problem, so `aios plan` lists them all rather than
            // making the user fix them one build at a time.
            for problem in problems {
                self.err(pos, problem);
            }
        }
    }

    fn files(&mut self, m: &Manifest, env: &ValidationEnv) {
        // Code scanning alert #78: the signature checks below need pacman.conf's text, so
        // the manifest must declare it, as a file with a source (a symlink is refused below).
        if !m.files.keys().any(|p| is_pacman_conf(p)) {
            self.err(
                locate_section(self.raw, &["files"]),
                format!(
                    "[files] must declare {PACMAN_CONF:?} with a source: its signature \
                     settings decide what apply installs"
                ),
            );
        }
        // Code scanning alert #92: the same for mkinitcpio.conf, which the check below reads
        // for anything but settings.
        if !m.files.keys().any(|p| is_mkinitcpio_conf(p)) {
            self.err(
                locate_section(self.raw, &["files"]),
                format!(
                    "[files] must declare {MKINITCPIO_CONF:?} with a source: mkinitcpio \
                     sources it as shell in every build, so aios checks that it only sets \
                     mkinitcpio's variables"
                ),
            );
        }
        for (path, entry) in &m.files {
            let pos = locate_key(self.raw, "files", &format!("\"{path}\""));
            if has_forbidden_path_char(path) {
                self.err(
                    pos,
                    format!("file {path:?}: contains a forbidden character"),
                );
            }
            if !path.starts_with("/etc/") || path.ends_with('/') || has_parent(path) {
                self.err(
                    pos,
                    format!("file {path:?}: only paths under /etc are allowed"),
                );
            }
            if is_under(path, "/etc/aios") {
                self.err(
                    pos,
                    format!(
                        "file {path:?}: /etc/aios is managed by aios; configure Sentinel with \
                         [sentinel] and sentinel/rules instead"
                    ),
                );
            }
            if let Some(why) = build_code::refusal(path, entry) {
                self.err(pos, format!("file {path:?}: {why}"));
            }
            if Path::new(path) == Path::new(MODPROBE_D) {
                self.err(
                    pos,
                    format!(
                        "file {path:?}: must stay a directory: mkinitcpio copies its *.conf \
                         files into the initramfs, so aios checks each one"
                    ),
                );
            }
            match (&entry.source, &entry.symlink) {
                (Some(_), Some(_)) | (None, None) => self.err(
                    pos,
                    format!("file {path:?}: set exactly one of source or symlink"),
                ),
                (Some(src), None) => {
                    if !is_safe_relative(src) || !env.repo_root.join(src).is_file() {
                        self.err(
                            pos,
                            format!("file {path:?}: source {src:?} not found in manifest repo"),
                        );
                    } else if escapes_repo(&env.repo_root, src) {
                        self.err(
                            pos,
                            format!(
                                "file {path:?}: source {src:?} resolves outside the manifest repo"
                            ),
                        );
                    } else if is_pacman_conf(path) {
                        // Spec 2026-12-18 §2.4 (code scanning alerts #58, #73): root can edit
                        // the manifest, so the setting that makes the local repo's signatures
                        // count is not left to it, in this file or in one it includes.
                        match std::fs::read_to_string(env.repo_root.join(src)) {
                            Ok(text) => {
                                let resolve = |include: &str| included(m, env, include);
                                for problem in pacman_conf::problems(&text, resolve) {
                                    self.err(pos, format!("file {path:?}: {problem}"));
                                }
                            }
                            Err(e) => {
                                self.err(pos, format!("file {path:?}: cannot read {src:?}: {e}"))
                            }
                        }
                    } else if is_mkinitcpio_conf(path) {
                        // Code scanning alert #92: mkinitcpio sources the file as shell in
                        // the build, where the signing keys are unlocked, so root's edits may
                        // only set mkinitcpio's variables.
                        match std::fs::read_to_string(env.repo_root.join(src)) {
                            Ok(text) => {
                                for problem in mkinitcpio_conf::problems(&text) {
                                    self.err(pos, format!("file {path:?}: {problem}"));
                                }
                            }
                            Err(e) => {
                                self.err(pos, format!("file {path:?}: cannot read {src:?}: {e}"))
                            }
                        }
                    } else if is_under(path, MODPROBE_D) {
                        // Code scanning alert #107: the initramfs runs no command the manifest
                        // supplies.
                        match std::fs::read_to_string(env.repo_root.join(src)) {
                            Ok(text) => {
                                for problem in modprobe_conf::problems(&text) {
                                    self.err(pos, format!("file {path:?}: {problem}"));
                                }
                            }
                            Err(e) => {
                                self.err(pos, format!("file {path:?}: cannot read {src:?}: {e}"))
                            }
                        }
                    }
                }
                (None, Some(_)) if is_pacman_conf(path) => self.err(
                    pos,
                    format!(
                        "file {path:?}: must be a file with a source, not a symlink: aios \
                         reads it to check which signatures pacman accepts"
                    ),
                ),
                (None, Some(_)) if is_mkinitcpio_conf(path) => self.err(
                    pos,
                    format!(
                        "file {path:?}: must be a file with a source, not a symlink: aios \
                         reads it to check that it only sets mkinitcpio's variables"
                    ),
                ),
                (None, Some(_)) if is_under(path, MODPROBE_D) => self.err(
                    pos,
                    format!(
                        "file {path:?}: must be a file with a source, not a symlink: \
                         mkinitcpio copies it into the initramfs, so aios checks that it \
                         runs no command"
                    ),
                ),
                (None, Some(_)) => {}
            }
            if let Some(mode) = &entry.mode {
                if !valid_mode(mode) {
                    self.err(pos, format!("file {path:?}: invalid mode {mode:?}"));
                }
            }
            // Names only (no numeric ids, no leading '-'): they reach `chown` as argv.
            if let Some(o) = &entry.owner {
                if !valid_username(o) {
                    self.err(pos, format!("file {path:?}: invalid owner {o:?}"));
                }
            }
            if let Some(g) = &entry.group {
                if !valid_username(g) {
                    self.err(pos, format!("file {path:?}: invalid group {g:?}"));
                }
            }
        }
    }

    fn persist(&mut self, m: &Manifest) {
        let all: Vec<&String> = m
            .persist
            .directories
            .iter()
            .chain(m.persist.files.iter())
            .collect();
        for p in &all {
            let pos = locate_value(self.raw, "persist", &format!("\"{p}\""));
            if has_forbidden_path_char(p) {
                self.err(
                    pos,
                    format!("persist path {p:?} contains a forbidden character"),
                );
            }
            if !p.starts_with('/') || has_parent(p) {
                self.err(
                    pos,
                    format!("persist path {p:?} must be absolute without '..'"),
                );
                continue;
            }
            if Path::new(p.as_str()).components().count() == 1 {
                self.err(
                    pos,
                    format!("persist path {p:?} may not be the root directory"),
                );
                continue;
            }
            for forbidden in ["/usr", "/persist", "/home"] {
                if is_under(p, forbidden) {
                    self.err(
                        pos,
                        format!("persist path {p:?} may not be under {forbidden}"),
                    );
                }
            }
            if let Some(other) = managed_conflict(p, m) {
                self.err(
                    pos,
                    format!("persist path {p:?} conflicts with {other:?}, which aios manages"),
                );
            }
            // Code scanning alert #111.
            if let Some(sec) = SECURITY_ETC
                .iter()
                .find(|s| is_under(p, s) || is_under(s, p))
            {
                self.err(
                    pos,
                    format!(
                        "persist path {p:?} would let runtime root change {sec:?} for good, \
                         outside the manifest and the verified image: it decides logins, \
                         privileges, code run as root or what is trusted"
                    ),
                );
            }
        }
        for (i, a) in all.iter().enumerate() {
            for b in all.iter().skip(i + 1) {
                if is_under(a, b) || is_under(b, a) {
                    self.err(
                        locate_value(self.raw, "persist", &format!("\"{b}\"")),
                        format!("persist paths {a:?} and {b:?} overlap"),
                    );
                }
            }
        }
    }

    fn users(&mut self, m: &Manifest, env: &ValidationEnv) {
        let mut seen: BTreeMap<u32, &str> = BTreeMap::new();
        for (name, user) in &m.users {
            let home_section = format!("users.{name}.home");
            let pos = locate_section(self.raw, &[&format!("users.{name}"), &home_section]);
            if !valid_username(name) {
                self.err(pos, format!("invalid user name {name:?}"));
            }
            if !(1000..=59999).contains(&user.uid) {
                self.err(
                    pos,
                    format!("user {name:?}: uid {} outside 1000-59999", user.uid),
                );
            }
            if let Some(other) = seen.insert(user.uid, name) {
                self.err(
                    pos,
                    format!("user {name:?}: uid {} already used by {other:?}", user.uid),
                );
            }
            if !valid_shell(&user.shell) {
                self.err(
                    pos,
                    format!("user {name:?}: invalid shell {:?}", user.shell),
                );
            }
            if !env.secrets_dir.join("passwd").join(name).is_file() {
                self.err(
                    pos,
                    format!(
                        "user {name:?}: missing password hash secrets/passwd/{name} (run `aios passwd {name}`)"
                    ),
                );
            }
            let mut targets: BTreeSet<&str> = BTreeSet::new();
            let mut keys: Vec<(&str, &str)> = Vec::new();
            for (target, src) in &user.home {
                let hpos = locate_key(self.raw, &home_section, &format!("\"{target}\""));
                if has_forbidden_path_char(target) {
                    self.err(
                        hpos,
                        format!(
                            "user {name:?}: home entry {target:?} contains a forbidden character"
                        ),
                    );
                }
                if !valid_home_key(target) {
                    self.err(
                        hpos,
                        format!(
                            "user {name:?}: home entry {target:?} must be relative inside the home directory"
                        ),
                    );
                    continue;
                }
                let trimmed = target.strip_suffix('/').unwrap_or(target);
                keys.push((trimmed, target));
                if !targets.insert(trimmed) {
                    self.err(
                        hpos,
                        format!("user {name:?}: duplicate home entry {target:?}"),
                    );
                }
                let want_dir = target.ends_with('/');
                let kind = if want_dir { "directory" } else { "file" };
                let ok = is_safe_relative(src) && {
                    let source = env.repo_root.join(src);
                    if want_dir {
                        source.is_dir()
                    } else {
                        source.is_file()
                    }
                };
                if !ok {
                    self.err(
                        hpos,
                        format!("user {name:?}: home entry {target:?} needs a {kind} at {src:?}"),
                    );
                } else if escapes_repo(&env.repo_root, src) {
                    self.err(
                        hpos,
                        format!(
                            "user {name:?}: home entry {target:?} resolves outside the manifest repo"
                        ),
                    );
                }
            }
            for (inner, inner_key) in &keys {
                for (outer, outer_key) in &keys {
                    if inner != outer && is_under(inner, outer) {
                        let hpos = locate_key(self.raw, &home_section, &format!("\"{inner_key}\""));
                        self.err(
                            hpos,
                            format!(
                                "user {name:?}: home entry {inner_key:?} is inside home entry {outer_key:?}"
                            ),
                        );
                    }
                }
            }
        }
    }
}

/// `path` names pacman.conf, compared component by component.
fn is_pacman_conf(path: &str) -> bool {
    Path::new(path) == Path::new(PACMAN_CONF)
}

/// `path` names mkinitcpio.conf, compared component by component.
fn is_mkinitcpio_conf(path: &str) -> bool {
    Path::new(path) == Path::new(MKINITCPIO_CONF)
}

/// Where pacman finds the files packages ship for it to include, such as the mirrorlists.
const PACMAN_D: &str = "/etc/pacman.d";

/// What the plain absolute path a pacman.conf `Include`s is (code scanning alert #73). A
/// `[files]` file is read from its source; a `[files]` symlink, at the path or at a
/// directory above it, leads wherever root points it. A path `[files]` doesn't declare comes
/// from a signed package, which is only trusted for the files under `/etc/pacman.d/`.
fn included(m: &Manifest, env: &ValidationEnv, include: &str) -> Result<Included, String> {
    let path = Path::new(include);
    if let Some(above) = m
        .files
        .keys()
        .find(|k| path.starts_with(k) && path != Path::new(k))
    {
        return Err(format!(
            "lies below the [files] entry {above:?}, which decides where it leads"
        ));
    }
    match m.files.iter().find(|(k, _)| path == Path::new(k)) {
        Some((
            _,
            FileEntry {
                source: Some(src),
                symlink: None,
                ..
            },
        )) => {
            if !is_safe_relative(src) || escapes_repo(&env.repo_root, src) {
                return Err(format!("its source {src:?} is not in the manifest repo"));
            }
            std::fs::read_to_string(env.repo_root.join(src))
                .map(Included::Fragment)
                .map_err(|e| format!("cannot read {src:?}: {e}"))
        }
        Some(_) => Err("must be a [files] file with a source, not a symlink".to_string()),
        None if path.starts_with(PACMAN_D) && path != Path::new(PACMAN_D) => Ok(Included::Package),
        None => Err(format!(
            "neither a [files] file nor a package's file under {PACMAN_D}/"
        )),
    }
}

/// True if `repo_root/src` resolves (through symlinks) to somewhere outside `repo_root`.
/// Unresolvable paths count as escaping.
fn escapes_repo(repo_root: &Path, src: &str) -> bool {
    match (
        std::fs::canonicalize(repo_root),
        std::fs::canonicalize(repo_root.join(src)),
    ) {
        (Ok(root), Ok(resolved)) => !resolved.starts_with(root),
        _ => true,
    }
}

/// The aios-managed path `p` (a persist path) equals, contains or lies under, if any.
/// `/etc` itself only conflicts when equal, so `/etc/<subdir>` can still be persisted.
fn managed_conflict(p: &str, m: &Manifest) -> Option<String> {
    if Path::new(p) == Path::new("/etc") {
        return Some("/etc".to_string());
    }
    let managed = GENERATED_ETC
        .iter()
        .copied()
        .chain(["/etc/aios", "/etc/systemd/system"])
        .chain(m.files.keys().map(String::as_str));
    for other in managed {
        if is_under(p, other) || is_under(other, p) {
            return Some(other.to_string());
        }
    }
    SYSTEM_TREES
        .iter()
        .find(|tree| is_under(p, tree))
        .map(|tree| tree.to_string())
}

/// Characters that would split or reinterpret a path in fstab, tmpfiles.d or a unit file:
/// whitespace, control characters, `%` (specifiers), `\` (escapes) and quotes.
fn has_forbidden_path_char(p: &str) -> bool {
    p.chars()
        .any(|c| is_space_or_control(c) || matches!(c, '%' | '\\' | '"' | '\''))
}

fn is_space_or_control(c: char) -> bool {
    c.is_whitespace() || c.is_control()
}

/// Non-empty, and every char is ASCII alphanumeric or one of `extra`.
fn ascii_word(s: &str, extra: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

/// An absolute path usable as the last `/etc/passwd` field.
fn valid_shell(shell: &str) -> bool {
    shell.starts_with('/') && !shell.chars().any(|c| c == ':' || is_space_or_control(c))
}

/// Relative, with only real components: no empty, `.` or `..` parts. One trailing `/`
/// (the directory marker) is allowed.
fn valid_home_key(key: &str) -> bool {
    let rel = key.strip_suffix('/').unwrap_or(key);
    !key.starts_with('/') && rel.split('/').all(|c| !matches!(c, "" | "." | ".."))
}

/// True if `key` is in [`RESERVED_CMDLINE_KEYS`]; the kernel treats `-` and `_` in names alike.
fn is_reserved_cmdline_key(key: &str) -> bool {
    let key = key.replace('-', "_");
    RESERVED_CMDLINE_KEYS
        .iter()
        .any(|reserved| reserved.replace('-', "_") == key)
}

/// The parameter name of a cmdline token: the text before the first `=`, or the whole token.
fn cmdline_key(token: &str) -> &str {
    token.split_once('=').map_or(token, |(key, _)| key)
}

fn has_parent(p: &str) -> bool {
    Path::new(p).components().any(|c| c == Component::ParentDir)
}

fn is_safe_relative(p: &str) -> bool {
    !p.is_empty() && !p.starts_with('/') && !has_parent(p)
}

/// True if `p` equals `base` or lies below it, compared component by component.
fn is_under(p: &str, base: &str) -> bool {
    Path::new(p).starts_with(Path::new(base))
}

fn valid_mode(mode: &str) -> bool {
    (3..=4).contains(&mode.len()) && mode.chars().all(|c| ('0'..='7').contains(&c))
}

fn valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 63
        && !h.starts_with('-')
        && !h.ends_with('-')
        && h.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn valid_username(n: &str) -> bool {
    let mut chars = n.chars();
    let first_ok = matches!(chars.next(), Some(c) if c.is_ascii_lowercase() || c == '_');
    first_ok
        && n.len() <= 32
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// `^[a-z0-9@_+][a-z0-9@._+-]*$`: pacman's package-name alphabet, with no leading `-` or `.`.
fn valid_package_name(n: &str) -> bool {
    let mut chars = n.chars();
    let first_ok = matches!(chars.next(), Some(c) if c.is_ascii_lowercase()
        || c.is_ascii_digit() || matches!(c, '@' | '_' | '+'));
    first_ok
        && chars.all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '@' | '.' | '_' | '+' | '-')
        })
}

/// Unit types systemctl accepts as a suffix.
const UNIT_SUFFIXES: &[&str] = &[
    "service",
    "socket",
    "timer",
    "path",
    "mount",
    "automount",
    "target",
    "slice",
    "swap",
    "device",
    "scope",
];

/// Non-empty, no leading `-`, only `[A-Za-z0-9:_.@\-\\]`; a name with a `.` must end in a
/// known unit suffix.
fn valid_unit_name(u: &str) -> bool {
    if u.is_empty()
        || u.starts_with('-')
        || !u
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '.' | '@' | '-' | '\\'))
    {
        return false;
    }
    match u.rsplit_once('.') {
        Some((_, suffix)) => UNIT_SUFFIXES.contains(&suffix),
        None => true,
    }
}
