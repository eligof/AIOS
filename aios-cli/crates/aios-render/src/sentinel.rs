//! `/etc/aios/sentinel/sentinel.toml` (spec §11.3).

use aios_manifest::Manifest;

use crate::home::home_binds;

/// Where the daemon reads its configuration.
pub const SENTINEL_TOML: &str = "/etc/aios/sentinel/sentinel.toml";
/// Where the daemon reads its rules.
pub const RULES_DIR: &str = "/etc/aios/sentinel/rules.d";

/// `/etc/aios/sentinel/sentinel.toml`: the `[sentinel]` section resolved with
/// the §11.1 defaults. An absent section renders the defaults, so the file is
/// always present and `sentineld` never has to guess.
pub fn sentinel_toml(m: &Manifest) -> String {
    let s = m.sentinel.clone().unwrap_or_default();
    // Serialised from the same type the daemon parses, so a field added to
    // SentinelConfig cannot be silently dropped on the way to disk.
    let body = toml::to_string_pretty(&s.config)
        .unwrap_or_else(|e| panic!("the [sentinel] section must serialise: {e}"));
    format!("# Written by aios. Do not edit.\n{body}")
}

/// Where the daemon reads the manifest-managed home targets (`--home-binds`).
pub const HOME_BINDS: &str = "/etc/aios/sentinel/home-binds";

/// `/etc/aios/sentinel/home-binds`: every manifest home target, so the daemon
/// can set `managed_home` on a refused write (spec §5.5, amendment 5).
///
/// Format, read by `sentineld`'s `HomeBinds::parse`: the header line
/// `# Written by aios. Do not edit.`, then one absolute target per line,
/// sorted, over all users. A directory target (manifest key with a trailing
/// `/`) is written WITH a trailing `/`; the daemon then matches the directory
/// and everything beneath it, because a persistence attempt creates a new file
/// inside it. A file target has no trailing `/` and matches exactly. The
/// header guarantees the file is never empty, so it is always written, even
/// with no home entries.
pub fn sentinel_home_binds(m: &Manifest) -> String {
    let mut lines: Vec<String> = home_binds(m)
        .into_iter()
        .map(|b| {
            if b.is_dir {
                format!("{}/", b.target)
            } else {
                b.target
            }
        })
        .collect();
    lines.sort();
    let mut out = String::from("# Written by aios. Do not edit.\n");
    for l in lines {
        out.push_str(&l);
        out.push('\n');
    }
    out
}
