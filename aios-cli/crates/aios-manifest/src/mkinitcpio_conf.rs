//! The manifest's mkinitcpio.conf, which mkinitcpio sources as bash in the candidate chroot
//! during apply (code scanning alert #92). Root can edit the manifest, so a command in the
//! file would run as root in a later build, while the signing keys are unlocked. The file
//! may therefore only set mkinitcpio's variables to plain words: blank lines, `#` comments
//! and one setting per line, `NAME=(word ...)`, `NAME=word`, `NAME="words"` or
//! `NAME='words'`, followed by nothing but a comment. A word holds no character that bash
//! would expand, substitute, glob, quote, redirect or end a command at. What the file puts
//! in the initramfs comes from the packages, in `/usr`, alone (code scanning alert #107).

/// The variables mkinitcpio reads from its configuration (mkinitcpio.conf(5)).
const VARIABLES: &[&str] = &[
    "MODULES",
    "BINARIES",
    "FILES",
    "HOOKS",
    "COMPRESSION",
    "COMPRESSION_OPTIONS",
    "MODULES_DECOMPRESS",
];

/// The variables that hold one value, not a list.
const SCALARS: &[&str] = &["COMPRESSION", "MODULES_DECOMPRESS"];

/// The compressors mkinitcpio knows (mkinitcpio.conf(5)). mkinitcpio runs `COMPRESSION` as
/// the command it pipes the image through, so it may name nothing else.
const COMPRESSORS: &[&str] = &["cat", "gzip", "bzip2", "lzma", "xz", "lzop", "lz4", "zstd"];

/// What a word may hold besides ASCII letters and digits: nothing here means anything to
/// bash in a word or between quotes.
const PUNCTUATION: &str = "_-./:+,=@";

/// The blanks bash separates words with on a line.
const BLANKS: [char; 2] = [' ', '\t'];

/// Every problem with the mkinitcpio.conf `text`, each naming its line.
pub(crate) fn problems(text: &str) -> Vec<String> {
    // bash ends a line at `\n` only: a `\r` stays part of the line, where `line` refuses it.
    text.split('\n')
        .enumerate()
        .filter_map(|(i, raw)| line(raw).err().map(|why| format!("line {}: {why}", i + 1)))
        .collect()
}

/// A setting's value: a list, `NAME=(...)`, or one string.
enum Value {
    List(Vec<String>),
    One(String),
}

/// Why bash would read `raw` as more than a comment or a plain setting, if it would.
fn line(raw: &str) -> Result<(), String> {
    if raw.contains('\0') {
        return Err("contains a NUL byte".to_string());
    }
    let text = raw.trim_start_matches(BLANKS);
    if text.is_empty() || text.starts_with('#') {
        return Ok(());
    }
    let name_end = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(text.len());
    let (name, rest) = text.split_at(name_end);
    let not_a_setting = || {
        "neither a comment nor a NAME=value setting; mkinitcpio would run it as shell".to_string()
    };
    let Some(rest) = rest.strip_prefix('=') else {
        return Err(not_a_setting());
    };
    if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
        return Err(not_a_setting());
    }
    if !VARIABLES.contains(&name) {
        return Err(format!(
            "{name} is not one of mkinitcpio's settings ({})",
            VARIABLES.join(", ")
        ));
    }
    let (value, tail) = value(rest).map_err(|why| format!("{name}: {why}"))?;
    let after = tail.trim_start_matches(BLANKS);
    // A `#` starts a comment only at the start of a word.
    if !(after.is_empty() || (after.starts_with('#') && after.len() < tail.len())) {
        return Err(format!("{name}: only a comment may follow the value"));
    }
    check(name, &value)
}

/// The value at the start of `text` (just after `NAME=`) and what follows it on the line.
fn value(text: &str) -> Result<(Value, &str), String> {
    let Some(mut rest) = text.strip_prefix('(') else {
        let (one, tail) = word(text, false)?;
        return Ok((Value::One(one), tail));
    };
    let mut list = Vec::new();
    loop {
        rest = rest.trim_start_matches(BLANKS);
        if let Some(tail) = rest.strip_prefix(')') {
            return Ok((Value::List(list), tail));
        }
        if rest.is_empty() {
            return Err("the ( has no ) on its line".to_string());
        }
        let (item, tail) = word(rest, true)?;
        if !(tail.is_empty() || tail.starts_with(BLANKS) || tail.starts_with(')')) {
            return Err(format!("a quoted word is followed by {tail:?}"));
        }
        list.push(item);
        rest = tail;
    }
}

/// One word at the start of `text` and what follows it: in double or single quotes, which
/// may also hold blanks, or bare, up to a blank (or, in a list, a `)`).
fn word(text: &str, in_list: bool) -> Result<(String, &str), String> {
    if let Some(quote) = text.chars().next().filter(|c| matches!(c, '"' | '\'')) {
        let inner = &text[1..];
        let end = inner
            .find(quote)
            .ok_or_else(|| format!("the {quote} has no closing {quote} on its line"))?;
        let content = &inner[..end];
        plain(content, true)?;
        return Ok((content.to_string(), &inner[end + 1..]));
    }
    let end = text
        .find(|c: char| BLANKS.contains(&c) || (in_list && c == ')'))
        .unwrap_or(text.len());
    let (bare, tail) = text.split_at(end);
    plain(bare, false)?;
    Ok((bare.to_string(), tail))
}

/// `Err` names the first character of `s` that isn't a letter, a digit, [`PUNCTUATION`] or
/// (with `blanks`, between quotes) a blank.
fn plain(s: &str, blanks: bool) -> Result<(), String> {
    let allowed = |c: char| {
        c.is_ascii_alphanumeric() || PUNCTUATION.contains(c) || (blanks && BLANKS.contains(&c))
    };
    match s.chars().find(|&c| !allowed(c)) {
        Some(c) => Err(format!(
            "{c:?} is not allowed in a value (only letters, digits and {PUNCTUATION})"
        )),
        None => Ok(()),
    }
}

/// The rules for what the settings mean: `HOOKS` names scripts mkinitcpio sources,
/// `COMPRESSION` a command it runs, `COMPRESSION_OPTIONS` that command's arguments, and
/// `MODULES`, `BINARIES` and `FILES` what it puts in the initramfs.
fn check(name: &str, value: &Value) -> Result<(), String> {
    let words: Vec<&str> = match value {
        Value::List(_) if SCALARS.contains(&name) => {
            return Err(format!("{name} takes one value, not a list"));
        }
        Value::List(list) => list.iter().map(String::as_str).collect(),
        // mkinitcpio splits a string given for a list at its blanks.
        Value::One(one) => one.split(BLANKS).filter(|w| !w.is_empty()).collect(),
    };
    match name {
        // mkinitcpio looks a hook up by name in its hook directories and sources it; a
        // name with a `/` in it would reach a file anywhere, one the manifest wrote too.
        "HOOKS" => match words.iter().find(|h| !is_hook_name(h)) {
            Some(h) => Err(format!(
                "HOOKS: {h:?} is not a hook name ([A-Za-z0-9_-], not starting with -)"
            )),
            None => Ok(()),
        },
        "COMPRESSION" => match words.as_slice() {
            [] => Ok(()),
            [one] if COMPRESSORS.contains(one) => Ok(()),
            _ => Err(format!(
                "COMPRESSION must name one of mkinitcpio's compressors ({}), which it runs",
                COMPRESSORS.join(", ")
            )),
        },
        // mkinitcpio runs `$COMPRESSION "${COMPRESSION_OPTIONS[@]}"`: an output flag or a
        // file name would make the compressor write or read any file in the candidate as
        // root, after the image is hashed (code scanning alert #92). Levels, threads,
        // window sizes and integrity checks only.
        "COMPRESSION_OPTIONS" => match words.iter().find(|w| !is_compressor_option(w)) {
            Some(w) => Err(format!(
                "COMPRESSION_OPTIONS: {w:?} is not a level (-N), thread count (-TN, \
                 --threads=N), --long[=N], --fast[=N], --best, --ultra, --check=..., -q, -l \
                 or -e"
            )),
            None => Ok(()),
        },
        // Code scanning alert #107: what these three name goes into the initramfs, which
        // runs before the root is unlocked, with the TPM able to unseal it, and which apply
        // signs. A file the manifest wrote under /etc would run there at every boot: a unit
        // in initrd.target.wants, a script a unit runs, a module built to order. So only the
        // packages' files, in the verified /usr, by path or by the name mkinitcpio looks
        // up there.
        "MODULES" => match words.iter().find(|m| !is_module_name(m)) {
            Some(m) => Err(format!(
                "MODULES: {m:?} is not a module name ([A-Za-z0-9_-]): \
                 mkinitcpio would add the file a path names to the initramfs"
            )),
            None => Ok(()),
        },
        "BINARIES" => match words
            .iter()
            .find(|b| !(is_command_name(b) || is_usr_path(b)))
        {
            Some(b) => Err(format!(
                "BINARIES: {b:?} is neither a command name nor a path under /usr/: the \
                 initramfs takes only the packages' programs"
            )),
            None => Ok(()),
        },
        "FILES" => match words.iter().find(|f| !is_usr_path(f)) {
            Some(f) => Err(format!(
                "FILES: {f:?} is not a path under /usr/: the initramfs takes only the \
                 packages' files, not ones the manifest writes"
            )),
            None => Ok(()),
        },
        _ => Ok(()),
    }
}

/// An absolute path below `/usr/`, every component a name: no `.`, `..` or empty one.
fn is_usr_path(p: &str) -> bool {
    p.strip_prefix("/usr/").is_some_and(|rest| {
        rest.split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
    })
}

/// A program name, which mkinitcpio looks up on the PATH (in `/usr`): no `/`.
fn is_command_name(b: &str) -> bool {
    !b.is_empty() && !b.contains('/') && !b.starts_with('-') && b != "." && b != ".."
}

/// A kernel module's name, which mkinitcpio looks up under `/usr/lib/modules`. `modinfo`,
/// which resolves it, would take a path as the file. (mkinitcpio's optional `name?` is a
/// glob to bash, refused with the other glob characters.)
fn is_module_name(m: &str) -> bool {
    !m.is_empty()
        && !m.starts_with('-')
        && m.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

/// A compressor flag that names no file: a level, a thread count, a window size or an
/// integrity check.
fn is_compressor_option(w: &str) -> bool {
    let number = |s: &str| (1..=3).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
    match w.split_once('=') {
        Some(("--long" | "--fast" | "--threads", n)) => number(n),
        Some(("--check", c)) => matches!(c, "crc32" | "crc64" | "sha256" | "none"),
        Some(_) => false,
        None => {
            matches!(
                w,
                "--long" | "--fast" | "--best" | "--ultra" | "-q" | "-l" | "-e"
            ) || w.strip_prefix("-T").is_some_and(number)
                || w.strip_prefix('-').is_some_and(number)
        }
    }
}

fn is_hook_name(h: &str) -> bool {
    !h.is_empty()
        && !h.starts_with('-')
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

#[cfg(test)]
mod tests {
    use super::problems;

    /// The problems of a one-line file.
    fn one(line: &str) -> Vec<String> {
        problems(&format!("{line}\n"))
    }

    /// `line` alone is refused with a message containing `needle`.
    fn refused(line: &str, needle: &str) {
        let got = one(line);
        assert!(
            got.len() == 1 && got[0].starts_with("line 1: ") && got[0].contains(needle),
            "{line:?}: expected one line-1 problem containing {needle:?}, got {got:#?}"
        );
    }

    #[test]
    fn settings_comments_and_blank_lines_pass() {
        let text = "# AIOS
   # indented comment

MODULES=(btrfs)
BINARIES=()
FILES=(/usr/lib/firmware/x.bin \"/usr/share/a b\" '/usr/lib/c')
BINARIES=(fsck.btrfs /usr/bin/btrfs)
MODULES=(btrfs nvidia_drm dm-verity)
HOOKS=(base systemd autodetect microcode sd-vconsole sd-encrypt aios) # a comment
\tHOOKS='base udev'
COMPRESSION=\"zstd\"
COMPRESSION=
COMPRESSION=''
COMPRESSION_OPTIONS=( -T0 --long=27 )
MODULES_DECOMPRESS=no";
        assert_eq!(problems(text), Vec::<String>::new());
    }

    #[test]
    fn every_compressor_mkinitcpio_knows_passes() {
        for c in ["cat", "gzip", "bzip2", "lzma", "xz", "lzop", "lz4", "zstd"] {
            assert_eq!(one(&format!("COMPRESSION={c}")), Vec::<String>::new());
        }
    }

    /// Code scanning alert #92: a command, or a value that bash would expand into one.
    #[test]
    fn commands_and_shell_syntax_are_refused() {
        for (line, needle) in [
            (
                "cp /var/tmp/aios/keys/tpm2-pcr-private-key.pem /var/log/",
                "neither a comment nor a NAME=value setting",
            ),
            ("HOOKS=(base $(cp a b))", "'$' is not allowed"),
            ("HOOKS=(base `id`)", "'`' is not allowed"),
            ("MODULES=($EVIL)", "'$' is not allowed"),
            ("COMPRESSION=\"$(id)\"", "'$' is not allowed"),
            ("COMPRESSION=\"zstd;id\"", "';' is not allowed"),
            ("COMPRESSION=zstd;id", "';' is not allowed"),
            ("COMPRESSION=zstd&", "'&' is not allowed"),
            ("COMPRESSION=zstd|id", "'|' is not allowed"),
            ("FILES=(</etc/shadow)", "'<' is not allowed"),
            ("FILES=(>/var/log/x)", "'>' is not allowed"),
            ("FILES=(a\\ b)", "'\\\\' is not allowed"),
            ("FILES=(a(b))", "'(' is not allowed"),
            ("FILES=(\"a'b\")", "'\\'' is not allowed"),
            ("FILES=('a\"b')", "'\"' is not allowed"),
            ("FILES=(a\"b\")", "'\"' is not allowed"),
            ("FILES=(/etc/*)", "'*' is not allowed"),
            ("FILES=(/etc/passw?)", "'?' is not allowed"),
            ("FILES=(/etc/[ps]asswd)", "'[' is not allowed"),
            ("FILES=(~/x)", "'~' is not allowed"),
            ("FILES=({a,b})", "'{' is not allowed"),
            ("FILES=(a!b)", "'!' is not allowed"),
            ("HOOKS=(base #udev)", "'#' is not allowed"),
            ("COMPRESSION=zstd#x", "'#' is not allowed"),
            ("COMPRESSION=zstd\r", "'\\r' is not allowed"),
            ("\r", "neither a comment nor a NAME=value setting"),
            (
                "build() { id; }",
                "neither a comment nor a NAME=value setting",
            ),
        ] {
            refused(line, needle);
        }
    }

    #[test]
    fn only_mkinitcpios_variables_may_be_set() {
        for (line, needle) in [
            ("PATH=/etc", "PATH is not one of mkinitcpio's settings"),
            (
                "_d_install=/etc/x",
                "_d_install is not one of mkinitcpio's settings",
            ),
            ("hooks=(base)", "hooks is not one of mkinitcpio's settings"),
            (
                "export HOOKS=(base)",
                "neither a comment nor a NAME=value setting",
            ),
            (
                "HOOKS+=(evil)",
                "neither a comment nor a NAME=value setting",
            ),
            ("MODULES[0]=x", "neither a comment nor a NAME=value setting"),
            ("=x", "neither a comment nor a NAME=value setting"),
            ("1HOOKS=(x)", "neither a comment nor a NAME=value setting"),
        ] {
            refused(line, needle);
        }
    }

    /// bash runs what follows a value on its line: `NAME=value cmd` runs `cmd`.
    #[test]
    fn only_a_comment_may_follow_a_value() {
        for (line, needle) in [
            (
                "COMPRESSION=zstd id",
                "COMPRESSION: only a comment may follow the value",
            ),
            (
                "COMPRESSION= id",
                "COMPRESSION: only a comment may follow the value",
            ),
            (
                "COMPRESSION=\"zstd\"id",
                "COMPRESSION: only a comment may follow the value",
            ),
            (
                "HOOKS=(base)id",
                "HOOKS: only a comment may follow the value",
            ),
            (
                "HOOKS=(base)#c",
                "HOOKS: only a comment may follow the value",
            ),
            (
                "HOOKS=(base)\r",
                "HOOKS: only a comment may follow the value",
            ),
            ("HOOKS=(\"base\"id)", "HOOKS: a quoted word is followed by"),
            ("HOOKS=(base", "HOOKS: the ( has no ) on its line"),
            (
                "COMPRESSION=\"zstd",
                "COMPRESSION: the \" has no closing \" on its line",
            ),
            (
                "COMPRESSION='zstd",
                "COMPRESSION: the ' has no closing ' on its line",
            ),
        ] {
            refused(line, needle);
        }
    }

    /// A list that goes on to the next line: each line is checked on its own, and neither
    /// passes.
    #[test]
    fn a_list_must_close_on_its_line() {
        assert_eq!(
            problems("# c\nHOOKS=(base\nudev)\n"),
            vec![
                "line 2: HOOKS: the ( has no ) on its line".to_string(),
                "line 3: neither a comment nor a NAME=value setting; mkinitcpio would run it as \
                 shell"
                    .to_string(),
            ]
        );
    }

    /// mkinitcpio sources the hook it finds by name; with a `/` the name is a path.
    #[test]
    fn hooks_must_be_hook_names() {
        for line in [
            "HOOKS=(base ../../../../etc/evil)",
            "HOOKS=(/etc/evil)",
            "HOOKS=\"base /etc/evil\"",
            "HOOKS=(-P)",
            "HOOKS=(base.sh)",
        ] {
            refused(line, "is not a hook name");
        }
    }

    /// Code scanning alert #107: the initramfs takes only the packages' files, never one
    /// the manifest wrote under /etc, which would run before the root is unlocked.
    #[test]
    fn files_binaries_and_modules_come_from_usr() {
        for (line, needle) in [
            (
                "FILES=(/etc/systemd/system/evil.service)",
                "FILES: \"/etc/systemd/system/evil.service\" is not a path under /usr/",
            ),
            (
                "FILES=(/usr/../etc/x)",
                "FILES: \"/usr/../etc/x\" is not a path",
            ),
            ("FILES=(/usr/./x)", "is not a path under /usr/"),
            ("FILES=(/usr//x)", "is not a path under /usr/"),
            ("FILES=(/usr/)", "is not a path under /usr/"),
            ("FILES=(/usr)", "is not a path under /usr/"),
            ("FILES=(usr/lib/x)", "is not a path under /usr/"),
            (
                "FILES=\"/usr/lib/a /etc/b\"",
                "FILES: \"/etc/b\" is not a path",
            ),
            ("FILES=(/crypto_keyfile.bin)", "is not a path under /usr/"),
            (
                "BINARIES=(/etc/evil)",
                "BINARIES: \"/etc/evil\" is neither a command name nor a path under /usr/",
            ),
            ("BINARIES=(../etc/evil)", "is neither a command name"),
            ("BINARIES=(-x)", "is neither a command name"),
            ("BINARIES=(/usr/../etc/x)", "is neither a command name"),
            (
                "MODULES=(/etc/evil.ko)",
                "MODULES: \"/etc/evil.ko\" is not a module name",
            ),
            ("MODULES=(evil.ko)", "is not a module name"),
            ("MODULES=(-x)", "is not a module name"),
            ("MODULES=(a.b)", "is not a module name"),
        ] {
            refused(line, needle);
        }
    }

    /// mkinitcpio runs `COMPRESSION` as a command.
    #[test]
    fn compression_must_name_a_compressor() {
        for line in [
            "COMPRESSION=/etc/evil",
            "COMPRESSION=sh",
            "COMPRESSION=\"zstd xz\"",
        ] {
            refused(
                line,
                "COMPRESSION must name one of mkinitcpio's compressors",
            );
        }
        refused(
            "COMPRESSION=(zstd)",
            "COMPRESSION takes one value, not a list",
        );
        refused(
            "MODULES_DECOMPRESS=(yes)",
            "MODULES_DECOMPRESS takes one value",
        );
    }

    /// mkinitcpio passes `COMPRESSION_OPTIONS` to the compressor: an output flag or a file
    /// name would write or read any file in the candidate (code scanning alert #92).
    #[test]
    fn compression_options_name_no_file() {
        for line in [
            "COMPRESSION_OPTIONS=(-T0 --long=27 -19 --ultra)",
            "COMPRESSION_OPTIONS=(-9 -e --check=crc32 --threads=4)",
            "COMPRESSION_OPTIONS=(-l --fast=3 --best -q --long)",
            "COMPRESSION_OPTIONS=()",
        ] {
            assert_eq!(one(line), Vec::<String>::new(), "{line}");
        }
        for (line, bad) in [
            ("COMPRESSION_OPTIONS=(-o /usr/bin/x)", "\"-o\""),
            (
                "COMPRESSION_OPTIONS=(--output-dir-flat=/usr)",
                "\"--output-dir-flat=/usr\"",
            ),
            ("COMPRESSION_OPTIONS=(-T0 /etc/shadow)", "\"/etc/shadow\""),
            ("COMPRESSION_OPTIONS=(--long=1234)", "\"--long=1234\""),
            ("COMPRESSION_OPTIONS=(-T)", "\"-T\""),
            ("COMPRESSION_OPTIONS=(--check=x)", "\"--check=x\""),
            ("COMPRESSION_OPTIONS='-f -o x'", "\"-f\""),
        ] {
            refused(line, &format!("COMPRESSION_OPTIONS: {bad} is not a level"));
        }
    }

    #[test]
    fn a_nul_byte_is_refused_even_in_a_comment() {
        assert_eq!(
            problems("HOOKS=(base)\n# a\0b\n"),
            vec!["line 2: contains a NUL byte".to_string()]
        );
    }
}
