//! The `[sentinel]` manifest section (§11.1) and the two detector configs
//! (§5.4). Shared by `aios-cli` and `sentineld`.

use globset::Glob;
use serde::{Deserialize, Serialize};

use crate::validate::{parse_duration_ms, parse_severity};
use sentinel_common::wire::MAX_BPF_LOADERS;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SentinelConfig {
    pub enable: bool,
    pub rules: String,
    pub lockdown_after: String,
    pub storm_brake: u32,
    pub never_act_on: Vec<String>,
    pub bpf_loaders: Vec<String>,
    /// How long a quarantine holding a service's process stays frozen before
    /// it is killed (S5 §2.3): a manager may be waiting on that process, and
    /// nobody is at the keyboard during boot or shutdown. 5s..=10m.
    pub service_freeze_timeout: String,
    pub beacon: Beacon,
    pub dns_tunnel: DnsTunnel,
}

impl Default for SentinelConfig {
    fn default() -> SentinelConfig {
        SentinelConfig {
            enable: true,
            rules: "sentinel/rules".to_string(),
            lockdown_after: "5s".to_string(),
            storm_brake: 5,
            never_act_on: vec![
                "systemd-*.service".to_string(),
                "dbus-broker.service".to_string(),
            ],
            bpf_loaders: Vec::new(),
            service_freeze_timeout: "30s".to_string(),
            beacon: Beacon::default(),
            dns_tunnel: DnsTunnel::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Beacon {
    pub min_connects: u32,
    pub max_cov: f64,
    pub allow: Vec<String>,
    pub severity: String,
    pub action: String,
}

impl Default for Beacon {
    fn default() -> Beacon {
        Beacon {
            min_connects: 6,
            max_cov: 0.2,
            allow: vec![
                "9.9.9.9/32".to_string(),
                "149.112.112.112/32".to_string(),
                "1.1.1.1/32".to_string(),
            ],
            severity: "high".to_string(),
            action: "alert".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DnsTunnel {
    pub label_len: u32,
    pub entropy: f64,
    pub unique_per_min: u32,
    pub severity: String,
    pub action: String,
}

impl Default for DnsTunnel {
    fn default() -> DnsTunnel {
        DnsTunnel {
            label_len: 20,
            entropy: 3.5,
            unique_per_min: 30,
            severity: "high".to_string(),
            action: "alert".to_string(),
        }
    }
}

/// Parse a standalone `[sentinel]`-section TOML (the rendered `sentinel.toml`,
/// whose keys are top-level).
pub fn parse(raw: &str) -> Result<SentinelConfig, String> {
    toml::from_str(raw).map_err(|e| e.message().to_string())
}

/// A detector action may only be alert, freeze or kill — never deny (§5.4).
fn detector_action_ok(a: &str) -> bool {
    matches!(a, "alert" | "freeze" | "kill")
}

/// Validate the documented ranges. Returns one message per problem.
pub fn validate(c: &SentinelConfig) -> Vec<String> {
    let mut e = Vec::new();

    match parse_duration_ms(&c.lockdown_after) {
        Ok(ms) if (2000..=30000).contains(&ms) => {}
        Ok(_) => e.push(format!(
            "lockdown_after {:?} must be 2s..=30s",
            c.lockdown_after
        )),
        Err(m) => e.push(format!("lockdown_after: {m}")),
    }
    if c.storm_brake < 1 {
        e.push("storm_brake must be >= 1".to_string());
    }
    for u in &c.never_act_on {
        if Glob::new(u).is_err() {
            e.push(format!("never_act_on: glob {u:?} does not compile"));
        }
    }

    // bpf_loaders (S5 §1.3): executables, matched by their file identity.
    if c.bpf_loaders.len() > MAX_BPF_LOADERS {
        e.push(format!(
            "bpf_loaders: at most {MAX_BPF_LOADERS} executables, got {}",
            c.bpf_loaders.len()
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for l in &c.bpf_loaders {
        if !l.starts_with('/') {
            e.push(format!("bpf_loaders: {l:?} must be an absolute path"));
        }
        if !seen.insert(l.as_str()) {
            e.push(format!("bpf_loaders: {l:?} is listed twice"));
        }
    }

    // service_freeze_timeout (S5 §2.3)
    match parse_duration_ms(&c.service_freeze_timeout) {
        Ok(ms) if (5_000..=600_000).contains(&ms) => {}
        Ok(_) => e.push(format!(
            "service_freeze_timeout {:?} must be 5s..=10m",
            c.service_freeze_timeout
        )),
        Err(m) => e.push(format!("service_freeze_timeout: {m}")),
    }

    // beacon
    if !(0.0..=1.0).contains(&c.beacon.max_cov) {
        e.push(format!(
            "beacon.max_cov {} must be 0.0..=1.0",
            c.beacon.max_cov
        ));
    }
    if c.beacon.min_connects < 2 {
        e.push("beacon.min_connects must be >= 2".to_string());
    }
    for a in &c.beacon.allow {
        // a CIDR, or a `/`-prefixed executable glob
        let ok = a.parse::<ipnet::IpNet>().is_ok() || (a.starts_with('/') && Glob::new(a).is_ok());
        if !ok {
            e.push(format!(
                "beacon.allow {a:?} must be a CIDR or a /-prefixed exe glob"
            ));
        }
    }
    if parse_severity(&c.beacon.severity).is_none() {
        e.push(format!(
            "beacon.severity {:?} is not a severity",
            c.beacon.severity
        ));
    }
    if !detector_action_ok(&c.beacon.action) {
        e.push(format!(
            "beacon.action {:?} must be alert|freeze|kill",
            c.beacon.action
        ));
    }

    // dns_tunnel
    if c.dns_tunnel.label_len < 1 {
        e.push("dns_tunnel.label_len must be >= 1".to_string());
    }
    if !(0.0..=8.0).contains(&c.dns_tunnel.entropy) {
        e.push(format!(
            "dns_tunnel.entropy {} must be 0.0..=8.0",
            c.dns_tunnel.entropy
        ));
    }
    if c.dns_tunnel.unique_per_min < 1 {
        e.push("dns_tunnel.unique_per_min must be >= 1".to_string());
    }
    if parse_severity(&c.dns_tunnel.severity).is_none() {
        e.push(format!(
            "dns_tunnel.severity {:?} is not a severity",
            c.dns_tunnel.severity
        ));
    }
    if !detector_action_ok(&c.dns_tunnel.action) {
        e.push(format!(
            "dns_tunnel.action {:?} must be alert|freeze|kill",
            c.dns_tunnel.action
        ));
    }

    e
}

/// What a running daemon may put in force from `new` while it enforces
/// `enforced` (S5 §2.4): only what can make Sentinel stricter -- a shorter
/// `lockdown_after` or `service_freeze_timeout`, and the `never_act_on` and
/// `bpf_loaders` entries of `enforced` that `new` still lists. Everything
/// else keeps its enforced value until the next boot. Never looser than
/// `enforced`, and `diff::diff_config` words exactly these changes "(now)".
pub fn tighten(enforced: &SentinelConfig, new: &SentinelConfig) -> SentinelConfig {
    let mut out = enforced.clone();
    out.lockdown_after = shorter(&enforced.lockdown_after, &new.lockdown_after);
    out.service_freeze_timeout = shorter(
        &enforced.service_freeze_timeout,
        &new.service_freeze_timeout,
    );
    out.never_act_on.retain(|e| new.never_act_on.contains(e));
    out.bpf_loaders.retain(|e| new.bpf_loaders.contains(e));
    out
}

/// `new` when it parses and is strictly shorter, else `enforced`.
fn shorter(enforced: &str, new: &str) -> String {
    match (parse_duration_ms(enforced), parse_duration_ms(new)) {
        (Ok(e), Ok(n)) if n < e => new.to_string(),
        _ => enforced.to_string(),
    }
}
