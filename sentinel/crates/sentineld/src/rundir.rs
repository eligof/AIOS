//! The run directory, `/run/aios-sentinel` (S5 §2.3, §2.4): what must
//! outlive a restart of the daemon within one boot -- one record per
//! quarantine (and, from S5 §2.4, the restart snapshot). A guarded
//! directory (§1.4) on tmpfs, so a reboot starts it empty. Every file
//! operation goes through a held directory fd.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use sentinel_sys::dirfd::Dir;

use crate::action::Quarantine;

/// Where the daemon keeps its run-time state. A constant: a flag would let
/// a unit drop-in point a restart at a planted directory (S5 §2.4).
pub const SENTINEL_RUN: &str = "/run/aios-sentinel";
/// The quarantine records, one `<alert-id>.json` each.
pub const QUARANTINE_DIR: &str = "quarantine";

/// The run directory and its subdirectories, held open.
#[derive(Debug)]
pub struct RunDir {
    root: Dir,
    quarantine: Dir,
}

impl RunDir {
    /// Hold `path` open, and `path/quarantine` through it (both made if
    /// missing).
    pub fn open(path: &Path) -> io::Result<RunDir> {
        let root = Dir::open(path)?;
        let quarantine = root.subdir(QUARANTINE_DIR)?;
        Ok(RunDir { root, quarantine })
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
}
