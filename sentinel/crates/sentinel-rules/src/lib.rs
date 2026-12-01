//! Sentinel rules: parse TOML, validate, classify kernel vs user space,
//! compile to kernel tables and user-space matchers, diff rule sets.
//!
//! Pure: no I/O except `load_dir` (`load_files` takes the text), no clock. Builds on stable so `aios-cli`
//! can path-depend on it (S4).

pub mod classify;
pub mod compile;
pub mod config;
pub mod diff;
pub mod matcher;
pub mod model;
pub mod window;

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use model::Rule;

/// A rule problem, located to a file and (usually) a rule id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    pub file: String,
    pub rule: Option<String>,
    pub message: String,
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.rule {
            Some(id) => write!(f, "{}: rule {}: {}", self.file, id, self.message),
            None => write!(f, "{}: {}", self.file, self.message),
        }
    }
}

impl std::error::Error for RuleError {}

/// Read every `*.toml` directly under `dir` and load them as [`load_files`].
/// Returns the rules in load order, or every problem found.
pub fn load_dir(dir: &Path) -> Result<Vec<Rule>, Vec<RuleError>> {
    let paths: Vec<_> = match std::fs::read_dir(dir) {
        Ok(rd) => rd
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "toml"))
            .collect(),
        Err(e) => {
            return Err(vec![RuleError {
                file: dir.display().to_string(),
                rule: None,
                message: format!("cannot read rules directory: {e}"),
            }])
        }
    };

    let mut files = BTreeMap::new();
    let mut errors = Vec::new();
    for p in &paths {
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        match std::fs::read_to_string(p) {
            Ok(raw) => {
                files.insert(name, raw);
            }
            Err(e) => errors.push(RuleError {
                file: name,
                rule: None,
                message: format!("cannot read: {e}"),
            }),
        }
    }
    match load_files(&files) {
        Ok(rules) if errors.is_empty() => Ok(rules),
        Ok(_) => Err(errors),
        Err(mut more) => {
            errors.append(&mut more);
            Err(errors)
        }
    }
}

/// Parse and validate rule files given as name -> TOML text, in name order.
/// Names not ending in `.toml` are ignored, as `load_dir` ignores them. A name
/// is a bare file name: one with a `/`, or an empty, `.` or `..` name, is an
/// error, because it may arrive over a socket.
pub fn load_files(files: &BTreeMap<String, String>) -> Result<Vec<Rule>, Vec<RuleError>> {
    let mut rules = Vec::new();
    let mut errors = Vec::new();
    for (name, raw) in files {
        if !name.ends_with(".toml") {
            continue;
        }
        if name.contains('/') || name == ".toml" || name == "." || name == ".." {
            errors.push(RuleError {
                file: name.clone(),
                rule: None,
                message: "invalid rule file name".to_string(),
            });
            continue;
        }
        match model::parse(raw) {
            Ok(rf) => {
                for mut r in rf.rules {
                    r.source = name.clone();
                    rules.push(r);
                }
            }
            Err(msg) => errors.push(RuleError {
                file: name.clone(),
                rule: None,
                message: msg,
            }),
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let verrs = validate::validate(&rules);
    if verrs.is_empty() {
        Ok(rules)
    } else {
        Err(verrs)
    }
}

pub mod validate;
pub use validate::parse_duration_ms;
pub use validate::{parse_action, parse_mode, parse_on};
