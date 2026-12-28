//! The run directory, `/run/aios-sentinel` (S5 §2.3, §2.4): what must
//! outlive a restart of the daemon within one boot -- one record per
//! quarantine, and the restart snapshot. A guarded
//! directory (§1.4) on tmpfs, so a reboot starts it empty. Every file
//! operation goes through a held directory fd.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use sentinel_rules::config::SentinelConfig;
use sentinel_sys::dirfd::Dir;

use crate::action::Quarantine;

/// Where the daemon keeps its run-time state. A constant: a flag would let
/// a unit drop-in point a restart at a planted directory (S5 §2.4).
pub const SENTINEL_RUN: &str = "/run/aios-sentinel";
/// The quarantine records, one `<alert-id>.json` each.
pub const QUARANTINE_DIR: &str = "quarantine";

/// The restart snapshot's directory and file.
pub const LIVE_DIR: &str = "live";
pub const SNAPSHOT: &str = "snapshot.json";

/// What a start was told (S5 §2.4 (A)): the flags and paths a release build
/// accepts, the parsed `sentinel.toml` and the rule files. The debug-only
/// system paths and test triggers are no part of it: a release build parses
/// none of them, so no unit drop-in can use them.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub no_selfguard: bool,
    pub no_enforce: bool,
    pub config_path: PathBuf,
    pub rules_path: PathBuf,
    pub alerts: PathBuf,
    pub socket: PathBuf,
    pub state: PathBuf,
    pub home_binds: Option<PathBuf>,
    pub generation_file: PathBuf,
    /// The parsed, valid `sentinel.toml`; `None` when it was unusable.
    pub config: Option<SentinelConfig>,
    /// The rule files, name -> text; `None` when they could not all be read.
    pub rules: Option<BTreeMap<String, String>>,
}

/// The restart snapshot (S5 §2.4 (A)): what the first start of this boot
/// was told, and what is in force now. A restart runs from it.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    /// What the first start of this boot was told. Never changes.
    pub boot: Settings,
    /// The `[sentinel]` config in force: the boot config tightened by every
    /// `LoadGeneration` since.
    pub config: SentinelConfig,
    /// The latest `LoadGeneration`'s config: what the next one diffs against.
    pub latest: SentinelConfig,
    /// The rule files in force, and their generation.
    pub rules: BTreeMap<String, String>,
    pub generation: String,
}

impl Snapshot {
    /// The snapshot a start writes from what it was told: its config and
    /// rules must be usable.
    pub fn first(own: &Settings, generation: &str) -> Result<Snapshot, String> {
        let config = own
            .config
            .clone()
            .ok_or_else(|| "its own sentinel.toml is unusable".to_string())?;
        let rules = own
            .rules
            .clone()
            .ok_or_else(|| "its own rule files cannot be read".to_string())?;
        Ok(Snapshot {
            boot: own.clone(),
            latest: config.clone(),
            config,
            rules,
            generation: generation.to_string(),
        })
    }
}

/// The fields of `own` that differ from `boot`, by the name an operator
/// knows them by, in a fixed order.
pub fn ignored_fields(boot: &Settings, own: &Settings) -> Vec<&'static str> {
    let mut v = Vec::new();
    if own.no_selfguard != boot.no_selfguard {
        v.push("--no-selfguard");
    }
    if own.no_enforce != boot.no_enforce {
        v.push("--no-enforce");
    }
    if own.config_path != boot.config_path {
        v.push("--config");
    }
    if own.rules_path != boot.rules_path {
        v.push("--rules");
    }
    if own.alerts != boot.alerts {
        v.push("--alerts");
    }
    if own.socket != boot.socket {
        v.push("--socket");
    }
    if own.state != boot.state {
        v.push("--state");
    }
    if own.home_binds != boot.home_binds {
        v.push("--home-binds");
    }
    if own.generation_file != boot.generation_file {
        v.push("--generation-file");
    }
    if own.config != boot.config {
        v.push("sentinel.toml");
    }
    if own.rules != boot.rules {
        v.push("rule files");
    }
    v
}

/// How this start runs (S5 §2.4 (A)).
#[derive(Debug, Clone, PartialEq)]
pub struct StartPlan {
    pub snapshot: Snapshot,
    /// What this start was told that differs from the snapshot's boot
    /// settings, and is ignored.
    pub ignored: Vec<&'static str>,
    /// A restart found no usable snapshot: why.
    pub lost: Option<String>,
    /// Write `snapshot` once the kernel side is up: a first start, or a
    /// restart that lost it.
    pub write: bool,
}

/// Decide how a start runs (S5 §2.4 (A)): a first start (no pins) from
/// what it was told, a restart from the saved snapshot -- or, with none
/// usable, from what it was told, which must then be complete.
pub fn plan_start(
    restart: bool,
    own: &Settings,
    saved: Option<Result<Snapshot, String>>,
    generation: &str,
) -> Result<StartPlan, String> {
    match (restart, saved) {
        (true, Some(Ok(snapshot))) => Ok(StartPlan {
            ignored: ignored_fields(&snapshot.boot, own),
            snapshot,
            lost: None,
            write: false,
        }),
        (true, saved) => {
            let why = match saved {
                Some(Err(e)) => e,
                _ => "no snapshot".to_string(),
            };
            let snapshot = Snapshot::first(own, generation)
                .map_err(|e| format!("a restart with no usable snapshot ({why}), and {e}"))?;
            Ok(StartPlan {
                snapshot,
                ignored: Vec::new(),
                lost: Some(why),
                write: true,
            })
        }
        (false, _) => Ok(StartPlan {
            snapshot: Snapshot::first(own, generation)?,
            ignored: Vec::new(),
            lost: None,
            write: true,
        }),
    }
}

/// A complete set of settings, for tests.
#[cfg(test)]
pub(crate) fn test_settings() -> Settings {
    Settings {
        no_selfguard: false,
        no_enforce: false,
        config_path: "/etc/aios/sentinel/sentinel.toml".into(),
        rules_path: "/etc/aios/sentinel/rules.d".into(),
        alerts: "/var/log/aios/sentinel".into(),
        socket: "/run/aios-sentinel/io.aios.Sentinel".into(),
        state: "/run/aios-sentinel/state".into(),
        home_binds: Some("/etc/aios/sentinel/home-binds".into()),
        generation_file: "/etc/aios/generation.toml".into(),
        config: Some(SentinelConfig::default()),
        rules: Some(BTreeMap::from([(
            "p.toml".to_string(),
            "# no rules\n".to_string(),
        )])),
    }
}

/// The run directory and its subdirectories, held open.
#[derive(Debug)]
pub struct RunDir {
    root: Dir,
    quarantine: Dir,
    live: Dir,
}

impl RunDir {
    /// Hold `path` open, and `path/quarantine` through it (both made if
    /// missing).
    pub fn open(path: &Path) -> io::Result<RunDir> {
        let root = Dir::open(path)?;
        let quarantine = root.subdir(QUARANTINE_DIR)?;
        let live = root.subdir(LIVE_DIR)?;
        Ok(RunDir {
            root,
            quarantine,
            live,
        })
    }

    /// The path it was opened at, for messages.
    pub fn path(&self) -> &Path {
        self.root.path()
    }

    fn record_name(id: &str) -> String {
        format!("{id}.json")
    }

    /// Write, or rewrite, a quarantine's record.
    pub fn save_record(&self, q: &Quarantine) -> io::Result<()> {
        let body = serde_json::to_vec(q).map_err(io::Error::other)?;
        self.quarantine
            .write_atomic(&Self::record_name(&q.alert_id), &body)
    }

    /// Drop a quarantine's record.
    pub fn remove_record(&self, id: &str) -> io::Result<()> {
        self.quarantine.remove(&Self::record_name(id))
    }

    /// Every readable record by alert id, and one warning per `.json` file
    /// that is not one (unreadable, not a quarantine, or naming another id).
    /// Temporary files a crash left behind are skipped.
    pub fn records(&self) -> (BTreeMap<String, Quarantine>, Vec<String>) {
        let mut out = BTreeMap::new();
        let mut warnings = Vec::new();
        let names = match self.quarantine.names() {
            Ok(n) => n,
            Err(e) => {
                warnings.push(format!("{}: {e}", self.quarantine.path().display()));
                return (out, warnings);
            }
        };
        for name in names {
            if name.starts_with('.') {
                continue;
            }
            let Some(id) = name.strip_suffix(".json") else {
                continue;
            };
            let read = self
                .quarantine
                .read_to_string(&name)
                .map_err(|e| e.to_string())
                .and_then(|t| serde_json::from_str::<Quarantine>(&t).map_err(|e| e.to_string()));
            match read {
                Ok(q) if q.alert_id == id => {
                    out.insert(id.to_string(), q);
                }
                Ok(q) => warnings.push(format!(
                    "{}: holds quarantine {}",
                    self.quarantine.display_of(&name),
                    q.alert_id
                )),
                Err(e) => warnings.push(format!("{}: {e}", self.quarantine.display_of(&name))),
            }
        }
        (out, warnings)
    }

    /// Keep the snapshot for a restart in this boot.
    pub fn save_snapshot(&self, s: &Snapshot) -> io::Result<()> {
        let body = serde_json::to_vec_pretty(s).map_err(io::Error::other)?;
        self.live.write_atomic(SNAPSHOT, &body)
    }

    /// The saved snapshot: `None` when there is none (the first start of a
    /// boot), `Err` when it cannot be read or its config does not validate.
    pub fn snapshot(&self) -> Option<Result<Snapshot, String>> {
        if !self.live.exists(SNAPSHOT) {
            return None;
        }
        Some(
            self.live
                .read_to_string(SNAPSHOT)
                .map_err(|e| e.to_string())
                .and_then(|t| serde_json::from_str::<Snapshot>(&t).map_err(|e| e.to_string()))
                .and_then(|s| {
                    let mut p = sentinel_rules::config::validate(&s.config);
                    p.extend(sentinel_rules::config::validate(&s.latest));
                    if p.is_empty() {
                        Ok(s)
                    } else {
                        Err(p.join("; "))
                    }
                }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    pub(crate) fn q(id: &str) -> Quarantine {
        Quarantine {
            alert_id: id.to_string(),
            cgroup: format!("/sys/fs/cgroup/aios-sentinel.slice/q-{id}"),
            cgroup_id: 41,
            pids: vec![200, 201],
            original: HashMap::from([(200, "/sys/fs/cgroup/system.slice/foo.service".to_string())]),
            root_pid: 200,
            killed: false,
            frozen_at_ns: 5,
            deadline_ns: Some(30_000_000_005),
            unsure: Vec::new(),
            leaky: false,
            on: None,
        }
    }

    #[test]
    fn a_record_survives_a_reopen_and_is_forgotten_on_remove() {
        let d = tempfile::tempdir().unwrap();
        let run = RunDir::open(&d.path().join("run")).unwrap();
        run.save_record(&q("A")).unwrap();
        run.save_record(&q("B")).unwrap();
        let again = RunDir::open(&d.path().join("run")).unwrap();
        let (records, warnings) = again.records();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(records.len(), 2);
        assert_eq!(records["A"], q("A"));
        again.remove_record("A").unwrap();
        assert_eq!(again.records().0.keys().collect::<Vec<_>>(), vec!["B"]);
        assert!(d.path().join("run/quarantine/B.json").is_file());
    }

    #[test]
    fn a_file_that_is_not_a_record_is_a_warning_not_an_error() {
        let d = tempfile::tempdir().unwrap();
        let run = RunDir::open(&d.path().join("run")).unwrap();
        run.save_record(&q("A")).unwrap();
        let qdir = d.path().join("run/quarantine");
        std::fs::write(qdir.join("junk.json"), "not json").unwrap();
        std::fs::write(qdir.join("C.json"), serde_json::to_string(&q("D")).unwrap()).unwrap();
        std::fs::write(qdir.join(".A.json.tmp"), "half").unwrap();
        std::fs::write(qdir.join("notes.txt"), "x").unwrap();
        let (records, warnings) = run.records();
        assert_eq!(records.keys().collect::<Vec<_>>(), vec!["A"]);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(
            warnings.iter().any(|w| w.contains("junk.json")),
            "{warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("C.json") && w.contains("D")),
            "{warnings:?}"
        );
    }

    #[test]
    fn the_snapshot_round_trips_and_a_bad_one_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let run = RunDir::open(&d.path().join("run")).unwrap();
        assert!(
            run.snapshot().is_none(),
            "the first start of a boot has none"
        );
        let s = Snapshot::first(&test_settings(), "gen-0007").unwrap();
        run.save_snapshot(&s).unwrap();
        assert_eq!(run.snapshot(), Some(Ok(s.clone())));
        assert!(d.path().join("run/live/snapshot.json").is_file());
        let mut bad = s.clone();
        bad.config.lockdown_after = "1ms".into();
        run.save_snapshot(&bad).unwrap();
        let e = run.snapshot().unwrap().unwrap_err();
        assert!(e.contains("lockdown_after"), "{e}");
        std::fs::write(d.path().join("run/live/snapshot.json"), "{").unwrap();
        assert!(run.snapshot().unwrap().is_err());
    }

    #[test]
    fn every_differing_setting_is_named() {
        let boot = test_settings();
        assert!(ignored_fields(&boot, &boot).is_empty());
        let mut own = boot.clone();
        own.no_selfguard = true;
        own.no_enforce = true;
        own.config_path = "/tmp/c.toml".into();
        own.rules_path = "/tmp/rules".into();
        own.alerts = "/tmp/a".into();
        own.socket = "/tmp/s".into();
        own.state = "/tmp/st".into();
        own.home_binds = None;
        own.generation_file = "/tmp/g".into();
        own.config = Some(SentinelConfig {
            lockdown_after: "30s".into(),
            ..Default::default()
        });
        own.rules = Some(BTreeMap::new());
        assert_eq!(
            ignored_fields(&boot, &own),
            vec![
                "--no-selfguard",
                "--no-enforce",
                "--config",
                "--rules",
                "--alerts",
                "--socket",
                "--state",
                "--home-binds",
                "--generation-file",
                "sentinel.toml",
                "rule files",
            ]
        );
        let mut unreadable = boot.clone();
        unreadable.config = None;
        assert_eq!(
            ignored_fields(&boot, &unreadable),
            vec!["sentinel.toml"],
            "an unreadable one differs too"
        );
    }

    #[test]
    fn a_first_start_writes_what_it_was_told() {
        let own = test_settings();
        let p = plan_start(false, &own, None, "gen-0003").unwrap();
        assert!(p.write);
        assert!(p.ignored.is_empty());
        assert_eq!(p.lost, None);
        assert_eq!(p.snapshot, Snapshot::first(&own, "gen-0003").unwrap());
        assert_eq!(Some(p.snapshot.config.clone()), own.config);
        assert_eq!(p.snapshot.latest, p.snapshot.config);
        let mut broken = own.clone();
        broken.config = None;
        assert!(plan_start(false, &broken, None, "").is_err());
    }

    #[test]
    fn a_restart_runs_from_the_snapshot_and_names_what_it_ignores() {
        let boot = test_settings();
        let mut saved = Snapshot::first(&boot, "gen-0003").unwrap();
        saved.config.lockdown_after = "3s".into(); // tightened live since
        let mut own = boot.clone();
        own.no_selfguard = true;
        own.config = Some(SentinelConfig {
            enable: false,
            ..Default::default()
        });
        let p = plan_start(true, &own, Some(Ok(saved.clone())), "gen-0009").unwrap();
        assert_eq!(
            p.snapshot, saved,
            "the snapshot, not what this start was told"
        );
        assert_eq!(p.ignored, vec!["--no-selfguard", "sentinel.toml"]);
        assert!(!p.write);
        assert_eq!(p.lost, None);
        let p = plan_start(true, &boot, Some(Ok(saved)), "gen-0003").unwrap();
        assert!(p.ignored.is_empty(), "a live tighten since is no tampering");
    }

    #[test]
    fn a_restart_without_a_usable_snapshot_runs_from_its_own_settings() {
        let own = test_settings();
        for saved in [None, Some(Err("bad json".to_string()))] {
            let p = plan_start(true, &own, saved, "gen-0004").unwrap();
            assert!(p.write);
            assert!(p.lost.is_some());
            assert_eq!(p.snapshot.boot, own);
        }
        let mut broken = own.clone();
        broken.rules = None;
        let e = plan_start(true, &broken, None, "").unwrap_err();
        assert!(e.contains("no usable snapshot"), "{e}");
    }
}
