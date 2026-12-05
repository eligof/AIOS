//! The manifest's `[sentinel]` section (spec §11.1, amendment §17.9).

use std::path::{Path, PathBuf};

use serde::Deserialize;

/// The rule directory a manifest repo gets from the default pack.
const DEFAULT_RULES_DIR: &str = "sentinel/rules";

/// The `[sentinel]` section. Absent from a manifest means
/// [`Sentinel::default`] — Sentinel enabled with the §11.1 defaults.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sentinel {
    #[serde(flatten)]
    pub config: sentinel_rules::config::SentinelConfig,
}

impl Sentinel {
    /// Problems with the section, in the shape `aios plan` prints. Empty is valid.
    pub fn problems(&self) -> Vec<String> {
        sentinel_rules::config::validate(&self.config)
            .into_iter()
            .map(|p| format!("[sentinel]: {p}"))
            .collect()
    }

    /// The rule directory inside the manifest repo, as configured.
    pub fn rules_dir(&self, repo_root: &Path) -> PathBuf {
        repo_root.join(&self.config.rules)
    }

    /// Load and validate the rule files. `Err` holds one message per problem,
    /// in the shape `aios plan` prints; the strings come from `sentinel-rules`,
    /// so they match what `sentineld` would report for the same files
    /// (§17.9 decision 1).
    pub fn load_rules(
        &self,
        repo_root: &Path,
    ) -> Result<Vec<sentinel_rules::model::Rule>, Vec<String>> {
        let dir = self.rules_dir(repo_root);
        if !dir.is_dir() {
            let hint = if self.config.rules == DEFAULT_RULES_DIR {
                "; copy the default rule pack from \
                 /usr/share/aios/defaults/manifest/sentinel/rules"
            } else {
                ""
            };
            return Err(vec![format!(
                "[sentinel] rules: {} is not a directory{hint}",
                self.config.rules
            )]);
        }
        let fmt = |errs: Vec<sentinel_rules::RuleError>| -> Vec<String> {
            errs.iter()
                .map(|e| format!("[sentinel] rules: {e}"))
                .collect()
        };
        let rules = sentinel_rules::load_dir(&dir).map_err(fmt)?;
        // The same compile the daemon runs, so a set that does not fit the
        // kernel tables fails here rather than at the first boot (§11.2).
        sentinel_rules::matcher::compile_all(&rules).map_err(fmt)?;
        Ok(rules)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_absent_section_means_the_documented_defaults() {
        let s = Sentinel::default();
        assert!(s.config.enable);
        assert_eq!(s.config.lockdown_after, "5s");
        assert_eq!(s.config.storm_brake, 5);
        assert_eq!(s.config.rules, "sentinel/rules");
        assert!(s.problems().is_empty());
    }

    #[test]
    fn the_section_parses_the_spec_example() {
        let raw = r#"
enable         = true
rules          = "sentinel/rules"
lockdown_after = "5s"
storm_brake    = 5
never_act_on   = ["systemd-*.service", "dbus-broker.service"]
bpf_loaders    = []

[beacon]
min_connects = 6
max_cov      = 0.2
allow        = ["9.9.9.9/32"]

[dns_tunnel]
label_len      = 20
entropy        = 3.5
unique_per_min = 30
"#;
        let s: Sentinel = toml::from_str(raw).expect("parses");
        assert_eq!(s.config.beacon.min_connects, 6);
        assert_eq!(s.config.dns_tunnel.label_len, 20);
        assert!(s.problems().is_empty());
    }

    #[test]
    fn an_unknown_key_is_rejected() {
        let e = toml::from_str::<Sentinel>("enabel = true\n").expect_err("typo rejected");
        assert!(
            e.to_string().contains("enabel") || e.to_string().contains("unknown"),
            "the error names the typo: {e}"
        );
    }

    #[test]
    fn a_bad_duration_is_a_problem_not_a_parse_error() {
        let s: Sentinel = toml::from_str("lockdown_after = \"5 fortnights\"\n").expect("parses");
        let p = s.problems();
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].starts_with("[sentinel]: "), "{p:?}");
        assert!(p[0].contains("lockdown_after"), "{p:?}");
    }

    #[test]
    fn the_service_freeze_timeout_is_validated() {
        let ok: Sentinel = toml::from_str("service_freeze_timeout = \"2m\"\n").expect("parses");
        assert!(ok.problems().is_empty(), "{:?}", ok.problems());
        let short: Sentinel = toml::from_str("service_freeze_timeout = \"1s\"\n").expect("parses");
        let p = short.problems();
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(
            p[0].starts_with("[sentinel]: service_freeze_timeout"),
            "{p:?}"
        );
    }

    #[test]
    fn a_valid_rule_directory_loads() {
        let dir = tempfile::tempdir().unwrap();
        let rules = dir.path().join("sentinel/rules");
        std::fs::create_dir_all(&rules).unwrap();
        std::fs::write(
            rules.join("pack.toml"),
            "[[rule]]\nid = \"x\"\non = \"exec\"\nseverity = \"low\"\n\
             action = \"alert\"\nmatch = { exe_memfd = true }\n",
        )
        .unwrap();

        let s = Sentinel::default();
        let loaded = s.load_rules(dir.path()).expect("valid rules load");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, "x");
    }

    #[test]
    fn an_invalid_rule_fails_with_the_validators_own_message() {
        let dir = tempfile::tempdir().unwrap();
        let rules = dir.path().join("sentinel/rules");
        std::fs::create_dir_all(&rules).unwrap();
        std::fs::write(
            rules.join("pack.toml"),
            "[[rule]]\nid = \"x\"\non = \"exec\"\nseverity = \"low\"\n\
             action = \"alert\"\nmatch = { nope = true }\n",
        )
        .unwrap();

        let errs = Sentinel::default()
            .load_rules(dir.path())
            .expect_err("rejected");
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert!(errs[0].contains("pack.toml"), "names the file: {errs:?}");
        assert!(errs[0].contains("nope"), "names the predicate: {errs:?}");
    }

    fn write_n_kernel_rules(root: &Path, n: usize) {
        let rules = root.join("sentinel/rules");
        std::fs::create_dir_all(&rules).unwrap();
        let mut text = String::new();
        for i in 0..n {
            text.push_str(&format!(
                "[[rule]]\nid = \"r{i}\"\non = \"exec\"\nseverity = \"low\"\n\
                 action = \"alert\"\nmatch = {{ exe_memfd = true }}\n"
            ));
        }
        std::fs::write(rules.join("many.toml"), text).unwrap();
    }

    #[test]
    fn a_set_that_exceeds_the_kernel_tables_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        write_n_kernel_rules(dir.path(), 65);
        let errs = Sentinel::default()
            .load_rules(dir.path())
            .expect_err("65 kernel rules do not fit");
        assert!(
            errs.iter()
                .any(|e| e.starts_with("[sentinel] rules: ") && e.contains("limit of 64")),
            "{errs:?}"
        );
    }

    #[test]
    fn a_set_that_fits_the_kernel_tables_loads() {
        let dir = tempfile::tempdir().unwrap();
        write_n_kernel_rules(dir.path(), 64);
        let loaded = Sentinel::default().load_rules(dir.path()).expect("fits");
        assert_eq!(loaded.len(), 64);
    }

    #[test]
    fn a_missing_rule_directory_is_an_error_naming_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let errs = Sentinel::default()
            .load_rules(dir.path())
            .expect_err("rejected");
        assert!(
            errs.iter().any(|e| e.contains("sentinel/rules")),
            "names the configured directory: {errs:?}"
        );
    }

    #[test]
    fn a_disabled_sentinel_still_validates_its_rules() {
        // enable = false takes effect at the next boot (§11.3); shipping a
        // generation whose rules do not compile would arm a trap for whoever
        // re-enables it.
        let dir = tempfile::tempdir().unwrap();
        let rules = dir.path().join("sentinel/rules");
        std::fs::create_dir_all(&rules).unwrap();
        std::fs::write(rules.join("pack.toml"), "[[rule]]\nid = \"x\"\n").unwrap();
        let mut s = Sentinel::default();
        s.config.enable = false;
        assert!(s.load_rules(dir.path()).is_err());
    }
}
