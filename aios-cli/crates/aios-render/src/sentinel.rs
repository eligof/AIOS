//! `/etc/aios/sentinel/sentinel.toml` (spec §11.3).

use aios_manifest::Manifest;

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
