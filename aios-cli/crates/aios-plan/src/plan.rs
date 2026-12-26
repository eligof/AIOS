use crate::{desired_etc, EtcEntry, Inputs, PlanError, SystemProbe, UnitState};
use crate::{MANAGED_FILES, PKGDIRS_CONF};
use aios_manifest::{Lockdown, MODEL_UNIT};
use aios_render::{parse_managed_list, RULES_DIR, SENTINEL_TOML};
use sentinel_rules::config::SentinelConfig;
use sentinel_rules::model::Rule;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Printed whenever the manifest turns kernel lockdown off (spec §5.4).
pub const LOCKDOWN_NONE_WARNING: &str =
    "kernel.lockdown = \"none\": unsigned kernel modules can be loaded";

/// Printed whenever the manifest disables Sentinel (spec §11.2).
pub const SENTINEL_DISABLED_WARNING: &str =
    "Sentinel is disabled: no exec, network, device or BPF \
     monitoring, and no quarantine. Takes effect after a reboot into this generation.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    Add,
    Modify,
    Remove,
}

impl ChangeKind {
    fn marker(self) -> char {
        match self {
            ChangeKind::Add => '+',
            ChangeKind::Modify => '~',
            ChangeKind::Remove => '-',
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtcChange {
    pub path: String,
    pub kind: ChangeKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitChange {
    pub unit: String,
    pub from: UnitState,
    pub to: UnitState,
}

/// What `aios apply` would change relative to the booted generation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Plan {
    pub packages_add: Vec<String>,
    pub packages_remove: Vec<String>,
    pub etc_changes: Vec<EtcChange>,
    pub unit_changes: Vec<UnitChange>,
    pub warnings: Vec<String>,
    /// Rule and `[sentinel]` changes, in the wording the daemon's own
    /// `config-changed` alert uses (spec §11.2).
    pub sentinel_changes: Vec<String>,
}

impl Plan {
    /// True when there is nothing to apply. Warnings don't count, and neither does
    /// `sentinel_changes`: every Sentinel change is also an `/etc` change (the rule files and
    /// `sentinel.toml` are managed files), so it is already covered by `etc_changes`.
    pub fn is_empty(&self) -> bool {
        self.packages_add.is_empty()
            && self.packages_remove.is_empty()
            && self.etc_changes.is_empty()
            && self.unit_changes.is_empty()
    }
}

/// Diff the manifest against the booted generation.
///
/// - Packages: the manifest's package set against `pacman -Qqe`.
/// - `/etc`: [`desired_etc`] against the booted snapshot; paths listed in its
///   `managed-files` that are no longer desired are removals. [`PKGDIRS_CONF`] is never
///   compared: its content follows the packages, which only an apply's candidate has.
/// - Units: `enable`/`disable`/`mask`, with `mask` beating `disable` beating `enable` for a
///   unit listed twice. `static` satisfies `enable`; `static` and `not-found` satisfy `disable`.
pub fn build_plan(inputs: &Inputs, probe: &dyn SystemProbe) -> Result<Plan, PlanError> {
    let m = inputs.manifest;

    let want: BTreeSet<String> = m.package_set().into_iter().collect();
    let have = probe.explicit_packages()?;
    let packages_add = want.difference(&have).cloned().collect();
    let packages_remove = have.difference(&want).cloned().collect();

    let desired = desired_etc(inputs, probe)?;
    let mut etc_changes = Vec::new();
    for (path, entry) in &desired {
        let kind = match probe.etc_entry(path)? {
            None => Some(ChangeKind::Add),
            Some(current) if current != *entry => Some(ChangeKind::Modify),
            Some(_) => None,
        };
        if let Some(kind) = kind {
            etc_changes.push(EtcChange {
                path: path.clone(),
                kind,
            });
        }
    }
    let mut booted_listed: Vec<String> = Vec::new();
    if let Some(EtcEntry::File { content, .. }) = probe.etc_entry(MANAGED_FILES)? {
        let text = String::from_utf8(content).map_err(|e| PlanError::Io {
            path: MANAGED_FILES.to_string(),
            message: e.to_string(),
        })?;
        let listed = parse_managed_list(&text).map_err(|e| PlanError::Io {
            path: MANAGED_FILES.to_string(),
            message: e.to_string(),
        })?;
        for path in &listed {
            if !desired.contains_key(path) && path != PKGDIRS_CONF {
                etc_changes.push(EtcChange {
                    path: path.clone(),
                    kind: ChangeKind::Remove,
                });
            }
        }
        booted_listed = listed;
    }
    etc_changes.sort_by(|a, b| a.path.cmp(&b.path));

    let services = &m.services;
    let mut wanted: BTreeMap<String, UnitState> = BTreeMap::new();
    for (units, state) in [
        (&services.enable, UnitState::Enabled),
        (&services.disable, UnitState::Disabled),
        (&services.mask, UnitState::Masked),
    ] {
        for unit in units {
            wanted.insert(unit_name(unit), state);
        }
    }
    // The core units are enabled in every generation; this one follows the manifest.
    if m.ask.model {
        wanted.insert(MODEL_UNIT.to_string(), UnitState::Enabled);
    }
    let mut unit_changes = Vec::new();
    for (unit, to) in wanted {
        let from = probe.unit_state(&unit)?;
        if !satisfied(from, to) {
            unit_changes.push(UnitChange { unit, from, to });
        }
    }

    let mut warnings = Vec::new();
    if m.kernel.lockdown == Lockdown::None {
        warnings.push(LOCKDOWN_NONE_WARNING.to_string());
    }

    let new_config = m.sentinel.clone().unwrap_or_default().config;
    warnings.extend(sentinel_warnings(&new_config));

    // New side: exactly the rule files an apply installs.
    let new_rules = parse_rule_files(desired.iter().filter_map(|(path, entry)| match entry {
        EtcEntry::File { content, .. } if is_rule_file(path) => {
            Some((path.clone(), content.clone()))
        }
        _ => None,
    }));
    // Old side: the booted generation's own managed rule files. Unreadable ones are skipped.
    let mut old_files = Vec::new();
    for path in booted_listed.iter().filter(|p| is_rule_file(p)) {
        if let Some(EtcEntry::File { content, .. }) = probe.etc_entry(path)? {
            old_files.push((path.clone(), content));
        }
    }
    let old_rules = parse_rule_files(old_files);
    let mut sentinel_changes = sentinel_summary(&old_rules, &new_rules);
    // No booted sentinel.toml (first apply, or Sentinel newly added): the /etc section already
    // shows it as added, so no per-field lines. An unparseable old one is skipped likewise.
    if let Some(EtcEntry::File { content, .. }) = probe.etc_entry(SENTINEL_TOML)? {
        let old_config = std::str::from_utf8(&content)
            .ok()
            .and_then(|t| sentinel_rules::config::parse(t).ok());
        if let Some(old_config) = old_config {
            sentinel_changes.extend(sentinel_config_summary(&old_config, &new_config));
        }
    }

    Ok(Plan {
        packages_add,
        packages_remove,
        etc_changes,
        unit_changes,
        warnings,
        sentinel_changes,
    })
}

/// A rule file directly in `rules.d`, by the daemon's own predicate: its `load_dir` does not
/// descend and skips hidden files, so those are copied but never loaded, and the summary must
/// not report them.
fn is_rule_file(path: &str) -> bool {
    path.strip_prefix(RULES_DIR)
        .and_then(|rest| rest.strip_prefix('/'))
        .is_some_and(sentinel_rules::is_rule_file_name)
}

/// Parse `(path, content)` rule files, setting each rule's `source` to the file name the way
/// the daemon's loader does. Used for both sides of the diff so they parse identically; a file
/// that is not UTF-8 or does not parse contributes no rules.
fn parse_rule_files(files: impl IntoIterator<Item = (String, Vec<u8>)>) -> Vec<Rule> {
    let mut rules = Vec::new();
    for (path, content) in files {
        let name = path.rsplit('/').next().unwrap_or(&path).to_string();
        let Ok(text) = String::from_utf8(content) else {
            continue;
        };
        let Ok(file) = sentinel_rules::model::parse(&text) else {
            continue;
        };
        for mut rule in file.rules {
            rule.source = name.clone();
            rules.push(rule);
        }
    }
    rules
}

/// Rule changes between two rule sets, worded as the daemon words them.
pub fn sentinel_summary(old: &[Rule], new: &[Rule]) -> Vec<String> {
    sentinel_rules::diff::diff_rules(old, new).summary()
}

/// Changed `[sentinel]` fields, one line each, worded exactly as the daemon's `LoadGeneration`
/// reply words them (`sentinel_rules::diff::config_summary`): `[sentinel] <change> (now)` for a
/// change that can only make Sentinel stricter, which the daemon puts in force at once, and
/// `(after reboot)` for every other (S5 §2.4).
pub fn sentinel_config_summary(old: &SentinelConfig, new: &SentinelConfig) -> Vec<String> {
    sentinel_rules::diff::config_summary(old, new)
}

/// The §11.2 warning for a disabled Sentinel.
pub fn sentinel_warnings(c: &SentinelConfig) -> Vec<String> {
    if c.enable {
        return Vec::new();
    }
    vec![SENTINEL_DISABLED_WARNING.to_string()]
}

/// `NetworkManager` -> `NetworkManager.service`. Names with a type suffix are kept.
fn unit_name(name: &str) -> String {
    if name.contains('.') {
        name.to_string()
    } else {
        format!("{name}.service")
    }
}

fn satisfied(from: UnitState, to: UnitState) -> bool {
    from == to
        || matches!(
            (to, from),
            (UnitState::Enabled, UnitState::Static)
                | (UnitState::Disabled, UnitState::Static | UnitState::NotFound)
        )
}

impl fmt::Display for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            writeln!(f, "no changes")?;
        }
        if !self.packages_add.is_empty() || !self.packages_remove.is_empty() {
            writeln!(f, "packages:")?;
            for name in &self.packages_add {
                writeln!(f, "  + {name}")?;
            }
            for name in &self.packages_remove {
                writeln!(f, "  - {name}")?;
            }
        }
        if !self.etc_changes.is_empty() {
            writeln!(f, "/etc:")?;
            for change in &self.etc_changes {
                writeln!(f, "  {} {}", change.kind.marker(), change.path)?;
            }
        }
        if !self.unit_changes.is_empty() {
            writeln!(f, "services:")?;
            for change in &self.unit_changes {
                writeln!(f, "  {}: {} -> {}", change.unit, change.from, change.to)?;
            }
        }
        if !self.sentinel_changes.is_empty() {
            writeln!(f, "Sentinel:")?;
            for line in &self.sentinel_changes {
                writeln!(f, "  {line}")?;
            }
        }
        for warning in &self.warnings {
            writeln!(f, "warning: {warning}")?;
        }
        Ok(())
    }
}
