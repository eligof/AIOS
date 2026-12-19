//! The manifest's pacman.conf as pacman reads it, `Include`d files and all (spec 2026-12-18
//! §2.4; pacman `ini.c`). pacman reads an included file's lines as if they stood at the
//! `Include` line: a `SigLevel` or `Server` there counts for the section that includes it,
//! and a section header there opens a section that goes on after the `Include`.

use crate::siglevel;
use std::path::{Component, Path};

/// What an `Include` names, as the manifest's `[files]` decides it.
pub(crate) enum Included {
    /// A `[files]` file: the text of its source, which stands in for the `Include` line.
    Fragment(String),
    /// A file a signed package ships, such as a mirrorlist. It is not read.
    Package,
}

/// One pacman.conf line, split the way pacman splits it: the comment from the first `#`
/// dropped, a section header, a key and value around the first `=`, or a key alone (such as
/// `CheckSpace`).
pub(crate) enum Line<'a> {
    Blank,
    Section(&'a str),
    Pair(&'a str, &'a str),
    Flag,
}

pub(crate) fn line(raw: &str) -> Line<'_> {
    let text = trim(raw.split('#').next().unwrap_or(""));
    if text.is_empty() {
        Line::Blank
    } else if let Some(name) = text.strip_prefix('[').and_then(|t| t.strip_suffix(']')) {
        Line::Section(name)
    } else if let Some((key, value)) = text.split_once('=') {
        Line::Pair(trim(key), trim(value))
    } else {
        Line::Flag
    }
}

/// `s` without the leading and trailing bytes pacman's `strtrim` drops: C's `isspace`, which
/// leaves a no-break space and the other Unicode spaces alone.
fn trim(s: &str) -> &str {
    s.trim_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r'])
}

/// pacman reads a line at most `PATH_MAX - 1` (4095) bytes at a time and parses what is left
/// as a line of its own; this parser reads whole lines. Longer lines are refused, with room
/// to spare, so both see the same ones.
const MAX_LINE: usize = 4000;

/// Why pacman would read `text` as other lines than [`line`] does, if it would.
fn split_differently(text: &str) -> Option<String> {
    if text.contains('\0') {
        return Some("contains a NUL byte, where pacman would end the line".to_string());
    }
    let long = text.split('\n').position(|l| l.len() > MAX_LINE)?;
    Some(format!(
        "line {} is longer than {MAX_LINE} bytes, which pacman would split",
        long + 1
    ))
}

/// What a [`PINNED`] option may be set to.
enum Pin {
    /// This path only.
    Only(&'static str),
    /// Nothing, for the reason given.
    Never(&'static str),
}

/// Options that point pacman's trust or code somewhere else (code scanning alert #79).
const PINNED: &[(&str, Pin)] = &[
    // The keyring the keyring step rebuilds at every build (spec 2026-12-18 §2.5).
    ("GPGDir", Pin::Only("/etc/pacman.d/gnupg/")),
    // Hooks run as root in the build.
    ("HookDir", Pin::Only("/etc/pacman.d/hooks/")),
    ("RootDir", Pin::Only("/")),
    // AIOS keeps the database in /usr (base spec §2). pacman runs the install scriptlets of
    // the local database when apply removes a package.
    ("DBPath", Pin::Only("/usr/lib/pacman/")),
    (
        "XferCommand",
        Pin::Never("it runs as root for every download"),
    ),
];

/// Every problem with the pacman.conf `text`: an `Include` the rules refuse, and, with its
/// included files inlined, every [`PINNED`] option set to another value and every way it
/// accepts an unsigned package (see [`siglevel::unsigned_repos`]). `resolve` looks a plain
/// absolute `Include` path up in the manifest, or says why it may not be included.
pub(crate) fn problems(
    text: &str,
    resolve: impl Fn(&str) -> Result<Included, String>,
) -> Vec<String> {
    let mut out: Vec<String> = split_differently(text).into_iter().collect();
    let mut inlined = String::new();
    for raw in text.lines() {
        let Line::Pair("Include", path) = line(raw) else {
            inlined.push_str(raw);
            inlined.push('\n');
            continue;
        };
        match plain_path(path).and_then(|()| resolve(path)) {
            Ok(Included::Package) => {}
            Ok(Included::Fragment(fragment)) => {
                if let Some(why) = split_differently(&fragment) {
                    out.push(format!("Include {path:?}: {why}"));
                }
                for raw in fragment.lines() {
                    if let Line::Pair("Include", inner) = line(raw) {
                        out.push(format!(
                            "Include {path:?}: includes {inner:?}, and an included file may not \
                             include another"
                        ));
                    } else {
                        inlined.push_str(raw);
                        inlined.push('\n');
                    }
                }
            }
            Err(why) => out.push(format!("Include {path:?}: {why}")),
        }
    }
    out.extend(moved(&inlined));
    out.extend(siglevel::unsigned_repos(&inlined));
    out
}

/// A message for each [`PINNED`] option in `text` set to another value. Paths compare
/// component by component, so a trailing `/` doesn't matter.
fn moved(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let Line::Pair(key, value) = line(raw) else {
            continue;
        };
        match PINNED.iter().find(|(k, _)| *k == key) {
            Some((_, Pin::Only(only))) if Path::new(value) != Path::new(only) => {
                out.push(format!("{key} must be {only}, not {value:?}"));
            }
            Some((_, Pin::Never(why))) => out.push(format!("{key} is refused: {why}")),
            _ => {}
        }
    }
    out
}

/// pacman expands an `Include` value with `glob(3)`, which also reads `\` as an escape, so
/// only a plain absolute path without `..` names one file the rules can look up.
fn plain_path(path: &str) -> Result<(), String> {
    if path.contains(['*', '?', '[', '\\']) {
        return Err("a glob pattern; name one file".to_string());
    }
    let parent = Path::new(path)
        .components()
        .any(|c| c == Component::ParentDir);
    if !path.starts_with('/') || parent {
        return Err("must be an absolute path without \"..\"".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `problems` with `frag` included from `/f` and every other path a package's file.
    fn with_fragment(text: &str, frag: &str) -> Vec<String> {
        problems(text, |path| {
            Ok(if path == "/f" {
                Included::Fragment(frag.to_string())
            } else {
                Included::Package
            })
        })
    }

    #[test]
    fn lines_split_the_way_pacman_splits_them() {
        assert!(matches!(line("  # all comment"), Line::Blank));
        assert!(matches!(line("[core] # c"), Line::Section("core")));
        assert!(matches!(
            line(" Server = a=b # c"),
            Line::Pair("Server", "a=b")
        ));
        assert!(matches!(line("CheckSpace"), Line::Flag));
    }

    #[test]
    fn a_fragment_counts_for_the_section_that_includes_it() {
        let text = "[options]\n[x]\nServer = file:///r\nInclude = /f\n";
        assert!(with_fragment(text, "SigLevel = Required DatabaseRequired\n").is_empty());
        assert_eq!(
            with_fragment(text, "SigLevel = Optional\n"),
            vec![
                "[x]: packages must be Required, not Optional".to_string(),
                "[x]: a file:// repo needs DatabaseRequired".to_string(),
            ]
        );
    }

    #[test]
    fn a_fragment_server_is_expanded_for_the_including_section() {
        // Code scanning alert #91: `$repo` is the section that includes the fragment, and an
        // Architecture the fragment sets in [options] is `$arch`.
        let text = "[options]\n[file]\nInclude = /f\n";
        assert_eq!(
            with_fragment(text, "Server = $repo:///persist/aios/repo\n"),
            vec!["[file]: a file:// repo needs DatabaseRequired".to_string()]
        );
        let text = "[options]\nInclude = /f\n[x]\nServer = $arch:///persist/aios/repo\n";
        assert_eq!(
            with_fragment(text, "Architecture = file\n"),
            vec!["[x]: a file:// repo needs DatabaseRequired".to_string()]
        );
    }

    #[test]
    fn a_section_a_fragment_opens_goes_on_after_the_include() {
        // As pacman-conf shows: the SigLevel after the Include belongs to [y].
        let text = "[options]\n[x]\nInclude = /f\nSigLevel = Never\n";
        assert_eq!(
            with_fragment(text, "[y]\nServer = https://example.org\n"),
            vec!["[y]: packages must be Required, not Never".to_string()]
        );
    }

    #[test]
    fn a_package_file_is_not_read_and_a_refusal_names_the_include() {
        let text = "[options]\n[x]\nInclude = /etc/pacman.d/mirrorlist\nInclude = rel\n";
        assert_eq!(
            with_fragment(text, ""),
            vec!["Include \"rel\": must be an absolute path without \"..\"".to_string()]
        );
        let refused = problems("[x]\nInclude = /g\n", |_| Err("no".to_string()));
        assert_eq!(refused, vec!["Include \"/g\": no".to_string()]);
    }

    /// The local repo, signed; `tail` follows it.
    fn signed_local(tail: &str) -> String {
        format!(
            "[options]\n[aios-local]\nSigLevel = Required DatabaseRequired\n\
             Server = file:///persist/aios/repo\n{tail}"
        )
    }

    #[test]
    fn a_line_pacman_would_split_is_refused() {
        // pacman reads 4095 bytes of a line at a time: past them, this comment is
        // `SigLevel = Never` for [aios-local].
        let text = signed_local(&format!("#{}SigLevel = Never\n", "a".repeat(4094)));
        assert_eq!(
            with_fragment(&text, ""),
            vec!["line 5 is longer than 4000 bytes, which pacman would split".to_string()]
        );
        let text = signed_local("Include = /f\n");
        let fragment = format!("#{}SigLevel = Never\n", "a".repeat(4094));
        assert_eq!(
            with_fragment(&text, &fragment),
            vec![
                "Include \"/f\": line 1 is longer than 4000 bytes, which pacman would split"
                    .to_string()
            ]
        );
    }

    #[test]
    fn a_nul_byte_is_refused() {
        // pacman's strings end at the NUL, so it reads a section [y] here, with an unsigned
        // database.
        let text = signed_local("[y]\0\nServer = file:///persist/aios/other\n");
        assert_eq!(
            with_fragment(&text, ""),
            vec!["contains a NUL byte, where pacman would end the line".to_string()]
        );
    }

    #[test]
    fn only_the_spaces_pacman_trims_are_trimmed() {
        // pacman's isspace() leaves a no-break space alone: no section starts here, and the
        // SigLevel below is [aios-local]'s.
        let text = signed_local("\u{a0}[y]\nSigLevel = DatabaseOptional\n");
        assert_eq!(
            with_fragment(&text, ""),
            vec!["[aios-local]: a file:// repo needs DatabaseRequired".to_string()]
        );
        assert!(matches!(
            line("\t\x0b\x0cServer = x\r"),
            Line::Pair("Server", "x")
        ));
    }
}
