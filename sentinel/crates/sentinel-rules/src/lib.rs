//! Sentinel rules: parse TOML, validate, classify kernel vs user space,
//! compile to kernel tables and user-space matchers, diff rule sets.
//!
//! Pure: no I/O except `load_dir` (`load_files` takes the text), no clock. Builds on stable so `aios-cli`
//! can path-depend on it (S4).

pub mod builtin;
pub mod classify;
pub mod compile;
pub mod config;
pub mod diff;
pub mod matcher;
pub mod model;
pub mod record;
pub mod text;
pub mod window;
pub mod words;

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

/// The size above which a rule file is refused (a rule pack is a few KiB).
pub const MAX_RULE_FILE_BYTES: u64 = 1024 * 1024;

/// Whether `name` is the name of a rule file: `<non-empty stem>.toml`, a bare
/// name (no `/`, no NUL) that does not start with `.`. Hidden files are not
/// rules: editors drop `.foo.toml.swp`-style and `.#foo.toml` droppings next
/// to the real file, and a lone `.toml` has no stem. The one predicate behind
/// `load_dir`, `load_files` and `aios`'s file listing.
pub fn is_rule_file_name(name: &str) -> bool {
    !name.starts_with('.')
        && !name.contains(['/', '\0'])
        && name
            .strip_suffix(".toml")
            .is_some_and(|stem| !stem.is_empty())
}

/// The rule files ([`is_rule_file_name`]) directly under `dir`, name ->
/// text, and one error per matching entry that could not be read: a
/// matching entry must be a regular file of at most 1 MiB (a symlink -- to
/// `/dev/zero`, say --, fifo, device or directory is an error, not something
/// to open and read). `Err` when `dir` itself cannot be read. What
/// [`load_dir`] loads and a restart snapshot keeps (S5 §2.4).
#[allow(clippy::type_complexity)]
pub fn read_files(
    dir: &Path,
) -> Result<(BTreeMap<String, String>, Vec<RuleError>), Vec<RuleError>> {
    let entries: Vec<_> = match std::fs::read_dir(dir) {
        Ok(rd) => rd.filter_map(|e| e.ok().map(|e| e.path())).collect(),
        Err(e) => {
            return Err(vec![RuleError {
                file: dir.display().to_string(),
                rule: None,
                message: format!("cannot read rules directory: {e}"),
            }])
        }
    };

    let mut files = BTreeMap::new();
    let mut errors: Vec<RuleError> = Vec::new();
    for p in &entries {
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if !is_rule_file_name(&name) {
            continue;
        }
        let fail = |message: String| RuleError {
            file: name.clone(),
            rule: None,
            message,
        };
        // `symlink_metadata`, before opening: opening a fifo blocks and a
        // symlink to a device never ends.
        match std::fs::symlink_metadata(p) {
            Ok(m) if !m.file_type().is_file() => {
                errors.push(fail("not a regular file".to_string()));
                continue;
            }
            Ok(m) if m.len() > MAX_RULE_FILE_BYTES => {
                errors.push(fail("larger than 1 MiB".to_string()));
                continue;
            }
            Ok(_) => {}
            Err(e) => {
                errors.push(fail(format!("cannot read: {e}")));
                continue;
            }
        }
        match read_bounded(p) {
            Ok(raw) => {
                files.insert(name, raw);
            }
            Err(e) => errors.push(fail(e)),
        }
    }
    Ok((files, errors))
}

/// Read every rule file directly under `dir` ([`read_files`]) and load them
/// as [`load_files`]. Returns the rules in load order, or every problem
/// found.
pub fn load_dir(dir: &Path) -> Result<Vec<Rule>, Vec<RuleError>> {
    let (files, mut errors) = read_files(dir)?;
    match load_files(&files) {
        Ok(rules) if errors.is_empty() => Ok(rules),
        Ok(_) => Err(errors),
        Err(mut more) => {
            errors.append(&mut more);
            Err(errors)
        }
    }
}

/// Read a file as UTF-8, never more than the size limit (it may have grown
/// since the metadata check).
fn read_bounded(p: &Path) -> Result<String, String> {
    use std::io::Read;
    let f = std::fs::File::open(p).map_err(|e| format!("cannot read: {e}"))?;
    let mut raw = String::new();
    f.take(MAX_RULE_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("cannot read: {e}"))?;
    if raw.len() as u64 > MAX_RULE_FILE_BYTES {
        return Err("larger than 1 MiB".to_string());
    }
    Ok(raw)
}

/// Parse and validate rule files given as name -> TOML text, in name order.
/// Names that are not rule files ([`is_rule_file_name`]) are ignored, as
/// `load_dir` ignores them. A `.toml` name with a `/` or NUL in it, or a
/// lone `.toml`, `.` or `..`, is an error instead, because the names may
/// arrive over a socket.
pub fn load_files(files: &BTreeMap<String, String>) -> Result<Vec<Rule>, Vec<RuleError>> {
    let mut rules = Vec::new();
    let mut errors = Vec::new();
    for (name, raw) in files {
        let path_like = name.ends_with(".toml") && name.contains(['/', '\0']);
        if path_like || matches!(name.as_str(), ".toml" | "." | "..") {
            errors.push(RuleError {
                file: name.clone(),
                rule: None,
                message: "invalid rule file name".to_string(),
            });
            continue;
        }
        if !is_rule_file_name(name) {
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
