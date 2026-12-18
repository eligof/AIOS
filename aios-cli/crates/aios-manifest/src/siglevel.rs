//! `SigLevel` in a pacman.conf, as pacman reads it (pacman.conf(5); pacman `conf.c`,
//! `process_siglevel` and `merge_siglevel`). Spec 2026-12-18 §2.4: every repo must require a
//! trusted package signature, and a repo served from `file://` -- a local directory that
//! runtime root can write -- a trusted database signature too.

use crate::pacman_conf::{line, Line};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Check {
    Never,
    Optional,
    Required,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trust {
    TrustedOnly,
    TrustAll,
}

/// The four fields one `SigLevel` value can set; `None` = not set here.
#[derive(Debug, Clone, Copy, Default)]
struct Level {
    pkg_check: Option<Check>,
    pkg_trust: Option<Trust>,
    db_check: Option<Check>,
    db_trust: Option<Trust>,
}

impl Level {
    /// Apply one token. `Err` gives back a token pacman would refuse.
    fn apply(&mut self, token: &str) -> Result<(), String> {
        let (pkg, db, word) = if let Some(w) = token.strip_prefix("Package") {
            (true, false, w)
        } else if let Some(w) = token.strip_prefix("Database") {
            (false, true, w)
        } else {
            (true, true, token)
        };
        let check = match word {
            "Never" => Some(Check::Never),
            "Optional" => Some(Check::Optional),
            "Required" => Some(Check::Required),
            _ => None,
        };
        let trust = match word {
            "TrustedOnly" => Some(Trust::TrustedOnly),
            "TrustAll" => Some(Trust::TrustAll),
            _ => None,
        };
        if check.is_none() && trust.is_none() {
            return Err(token.to_string());
        }
        if pkg {
            self.pkg_check = check.or(self.pkg_check);
            self.pkg_trust = trust.or(self.pkg_trust);
        }
        if db {
            self.db_check = check.or(self.db_check);
            self.db_trust = trust.or(self.db_trust);
        }
        Ok(())
    }

    /// `self` over `base`, field by field.
    fn over(self, base: Level) -> Level {
        Level {
            pkg_check: self.pkg_check.or(base.pkg_check),
            pkg_trust: self.pkg_trust.or(base.pkg_trust),
            db_check: self.db_check.or(base.db_check),
            db_trust: self.db_trust.or(base.db_trust),
        }
    }
}

/// pacman's built-in default: `Required DatabaseOptional TrustedOnly`.
const DEFAULT: Level = Level {
    pkg_check: Some(Check::Required),
    pkg_trust: Some(Trust::TrustedOnly),
    db_check: Some(Check::Optional),
    db_trust: Some(Trust::TrustedOnly),
};

struct Section {
    name: String,
    level: Level,
    local: bool,
    bad_tokens: Vec<String>,
}

/// Every way a repo in `text` (a pacman.conf) accepts an unsigned or untrusted package or,
/// for a `file://` repo, database: one message each, in file order. Empty = all signed.
/// `Include` lines are skipped: [`crate::pacman_conf::problems`] inlines the included files
/// the manifest provides before it calls this (code scanning alert #73).
pub fn unsigned_repos(text: &str) -> Vec<String> {
    let mut options = Level::default();
    let mut options_bad = Vec::new();
    let mut repos: Vec<Section> = Vec::new();
    let mut in_options = false;
    for raw in text.lines() {
        let (key, value) = match line(raw) {
            Line::Section(name) => {
                in_options = name == "options";
                if !in_options {
                    repos.push(Section {
                        name: name.to_string(),
                        level: Level::default(),
                        local: false,
                        bad_tokens: Vec::new(),
                    });
                }
                continue;
            }
            Line::Pair(key, value) => (key, value),
            Line::Blank | Line::Flag => continue,
        };
        match (key, in_options, repos.last_mut()) {
            ("SigLevel", true, _) => {
                for t in value.split_whitespace() {
                    if let Err(t) = options.apply(t) {
                        options_bad.push(t);
                    }
                }
            }
            ("SigLevel", false, Some(repo)) => {
                for t in value.split_whitespace() {
                    if let Err(t) = repo.level.apply(t) {
                        repo.bad_tokens.push(t);
                    }
                }
            }
            ("Server", false, Some(repo)) => repo.local |= is_file_url(value),
            _ => {}
        }
    }
    let base = options.over(DEFAULT);
    let mut out: Vec<String> = options_bad
        .iter()
        .map(|t| format!("[options]: unknown SigLevel value {t:?}"))
        .collect();
    for repo in &repos {
        let name = &repo.name;
        out.extend(
            repo.bad_tokens
                .iter()
                .map(|t| format!("[{name}]: unknown SigLevel value {t:?}")),
        );
        let l = repo.level.over(base);
        if let Some(c) = l.pkg_check.filter(|c| *c != Check::Required) {
            out.push(format!("[{name}]: packages must be Required, not {c:?}"));
        }
        if l.pkg_trust == Some(Trust::TrustAll) {
            out.push(format!("[{name}]: packages must not be TrustAll"));
        }
        if repo.local {
            if l.db_check != Some(Check::Required) {
                out.push(format!("[{name}]: a file:// repo needs DatabaseRequired"));
            }
            if l.db_trust == Some(Trust::TrustAll) {
                out.push(format!("[{name}]: the database must not be TrustAll"));
            }
        }
    }
    out
}

/// A `file:` URL, as curl reads one: the scheme in any case, with one slash or more.
fn is_file_url(url: &str) -> bool {
    url.split_once(':')
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("file"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conf(body: &str) -> String {
        format!("[options]\nArchitecture = x86_64\n{body}")
    }

    #[test]
    fn pacmans_defaults_require_signed_packages_only() {
        // [core] has no SigLevel: Required packages, Optional database -- fine for a
        // remote repo, not for a file:// one.
        assert!(unsigned_repos(&conf("[core]\nInclude = /etc/pacman.d/mirrorlist\n")).is_empty());
        let local = conf("[aios-local]\nServer = file:///persist/aios/repo\n");
        assert_eq!(
            unsigned_repos(&local),
            vec!["[aios-local]: a file:// repo needs DatabaseRequired".to_string()]
        );
    }

    #[test]
    fn the_shipped_setting_passes_and_the_old_one_is_refused() {
        let ok = conf(
            "[aios-local]\nSigLevel = Required DatabaseRequired\nServer = file:///persist/aios/repo\n",
        );
        assert!(unsigned_repos(&ok).is_empty());
        let old = conf(
            "[aios-local]\nSigLevel = Optional TrustAll\nServer = file:///persist/aios/repo\n",
        );
        assert_eq!(
            unsigned_repos(&old),
            vec![
                "[aios-local]: packages must be Required, not Optional".to_string(),
                "[aios-local]: packages must not be TrustAll".to_string(),
                "[aios-local]: a file:// repo needs DatabaseRequired".to_string(),
                "[aios-local]: the database must not be TrustAll".to_string(),
            ]
        );
    }

    #[test]
    fn options_set_the_base_and_a_repo_overrides_each_field_alone() {
        // [options] turns package checks off; the repo sets only the database.
        let text =
            "[options]\nSigLevel = Never\n[x]\nSigLevel = DatabaseRequired\nServer = file:///r\n";
        assert_eq!(
            unsigned_repos(text),
            vec!["[x]: packages must be Required, not Never".to_string()]
        );
        // The repo's PackageRequired beats [options]' Never for packages only.
        let text = "[options]\nSigLevel = Never\n[x]\nSigLevel = PackageRequired DatabaseRequired\nServer = file:///r\n";
        assert!(unsigned_repos(text).is_empty());
    }

    #[test]
    fn a_later_token_wins_and_several_lines_add_up() {
        let text = conf(
            "[x]\nSigLevel = Optional\nSigLevel = Required DatabaseRequired\nServer = file:///r\n",
        );
        assert!(unsigned_repos(&text).is_empty());
        let text =
            conf("[x]\nSigLevel = Required PackageTrustAll\nServer = https://example.org/$repo\n");
        assert_eq!(
            unsigned_repos(&text),
            vec!["[x]: packages must not be TrustAll".to_string()]
        );
    }

    #[test]
    fn unknown_tokens_and_comments() {
        // PackageRequired leaves the database at pacman's Optional.
        let text =
            conf("[x] # local\nSigLevel = PackageRequired Sometimes # note\nServer = file:///r\n");
        assert_eq!(
            unsigned_repos(&text),
            vec![
                "[x]: unknown SigLevel value \"Sometimes\"".to_string(),
                "[x]: a file:// repo needs DatabaseRequired".to_string(),
            ]
        );
    }

    #[test]
    fn the_file_scheme_is_matched_without_regard_to_case() {
        // curl reads URL schemes case-insensitively, and accepts `file:/path`.
        for server in ["FILE:///r", "File:///r", "file:/r"] {
            let text = conf(&format!("[x]\nServer = {server}\n"));
            assert_eq!(
                unsigned_repos(&text),
                vec!["[x]: a file:// repo needs DatabaseRequired".to_string()],
                "{server}"
            );
        }
    }
}
