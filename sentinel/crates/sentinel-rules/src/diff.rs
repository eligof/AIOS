//! Diff two rule sets and two configs for `aios plan` (§11.2).

use std::collections::BTreeMap;

use crate::config::SentinelConfig;
use crate::model::Rule;
use crate::validate::parse_duration_ms;

#[derive(Debug, Default, PartialEq)]
pub struct RuleSetDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    /// (id, per-field change lines)
    pub changed: Vec<(String, Vec<String>)>,
    /// The rules both have come in another order. Of the rules the kernel
    /// judges, the first that matches is the one that acts.
    pub reordered: bool,
}

impl RuleSetDiff {
    /// Human lines for the plan output: what is gone first, as a long list
    /// may be cut at its end.
    pub fn summary(&self) -> Vec<String> {
        let mut out = Vec::new();
        for id in &self.removed {
            out.push(format!("- {id}"));
        }
        if self.reordered {
            out.push("the order of the rules changed".to_string());
        }
        for (id, fields) in &self.changed {
            for f in fields {
                out.push(format!("{id}: {f}"));
            }
        }
        for id in &self.added {
            out.push(format!("+ {id}"));
        }
        out
    }

    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.changed.is_empty()
            && !self.reordered
    }
}

fn by_id(rules: &[Rule]) -> BTreeMap<&str, &Rule> {
    rules.iter().map(|r| (r.id.as_str(), r)).collect()
}

fn action_of(r: &Rule) -> &str {
    r.action.as_deref().unwrap_or("alert")
}
fn mode_of(r: &Rule) -> &str {
    r.mode.as_deref().unwrap_or("enforce")
}

/// The field-level changes between two rules of the same id.
pub fn rule_field_changes(old: &Rule, new: &Rule) -> Vec<String> {
    let mut c = Vec::new();
    if old.on != new.on {
        c.push(format!("on {} → {}", old.on, new.on));
    }
    if old.severity != new.severity {
        c.push(format!("severity {} → {}", old.severity, new.severity));
    }
    if action_of(old) != action_of(new) {
        c.push(format!("action {} → {}", action_of(old), action_of(new)));
    }
    if mode_of(old) != mode_of(new) {
        c.push(format!("mode {} → {}", mode_of(old), mode_of(new)));
    }
    if old.match_ != new.match_ {
        c.push("match changed".to_string());
    }
    if old.except != new.except {
        c.push("except changed".to_string());
    }
    if old.window != new.window {
        c.push("window changed".to_string());
    }
    c
}

pub fn diff_rules(old: &[Rule], new: &[Rule]) -> RuleSetDiff {
    let om = by_id(old);
    let nm = by_id(new);
    let mut d = RuleSetDiff::default();

    for id in nm.keys() {
        if !om.contains_key(id) {
            d.added.push(id.to_string());
        }
    }
    for id in om.keys() {
        if !nm.contains_key(id) {
            d.removed.push(id.to_string());
        }
    }
    for (id, nr) in &nm {
        if let Some(or) = om.get(id) {
            let fields = rule_field_changes(or, nr);
            if !fields.is_empty() {
                d.changed.push((id.to_string(), fields));
            }
        }
    }
    let common = |of: &[Rule], other: &BTreeMap<&str, &Rule>| -> Vec<String> {
        let ids = of.iter().map(|r| r.id.clone());
        ids.filter(|id| other.contains_key(id.as_str())).collect()
    };
    d.reordered = common(old, &nm) != common(new, &om);
    d.added.sort();
    d.removed.sort();
    d.changed.sort_by(|a, b| a.0.cmp(&b.0));
    d
}

/// When a `[sentinel]` change takes effect (S5 §2.4): at once when it can
/// only make Sentinel stricter, otherwise at the next boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applies {
    Now,
    AfterReboot,
}

impl Applies {
    pub fn label(self) -> &'static str {
        match self {
            Applies::Now => "now",
            Applies::AfterReboot => "after reboot",
        }
    }
}

/// One changed `[sentinel]` field, or one entry of a list field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigChange {
    pub text: String,
    pub applies: Applies,
}

impl ConfigChange {
    /// The one wording `aios plan` prints and `LoadGeneration` returns:
    /// `[sentinel] <change> (now)` or `[sentinel] <change> (after reboot)`.
    pub fn line(&self) -> String {
        format!("[sentinel] {} ({})", self.text, self.applies.label())
    }
}

fn push(out: &mut Vec<ConfigChange>, text: String, applies: Applies) {
    out.push(ConfigChange { text, applies });
}

/// A duration field: shorter applies now, longer after a reboot. Equal
/// values in other units ("60s", "1m") are no change; a side that does not
/// parse (never valid config) is compared as text and waits for a reboot.
fn duration(out: &mut Vec<ConfigChange>, name: &str, old: &str, new: &str) {
    match (parse_duration_ms(old), parse_duration_ms(new)) {
        (Ok(o), Ok(n)) if o == n => {}
        (Ok(o), Ok(n)) => push(
            out,
            format!("{name} {old} → {new}"),
            if n < o {
                Applies::Now
            } else {
                Applies::AfterReboot
            },
        ),
        _ if old != new => push(out, format!("{name} {old} → {new}"), Applies::AfterReboot),
        _ => {}
    }
}

/// A list field: an entry removed applies now, one added after a reboot.
fn list(out: &mut Vec<ConfigChange>, name: &str, old: &[String], new: &[String]) {
    for e in old.iter().filter(|e| !new.contains(e)) {
        push(out, format!("{name} removes {e:?}"), Applies::Now);
    }
    for e in new.iter().filter(|e| !old.contains(e)) {
        push(out, format!("{name} adds {e:?}"), Applies::AfterReboot);
    }
}

/// Changed `[sentinel]` fields, each tagged with when it takes effect
/// (S5 §2.4), in field order.
pub fn diff_config(old: &SentinelConfig, new: &SentinelConfig) -> Vec<ConfigChange> {
    let mut c = Vec::new();
    if old.enable != new.enable {
        push(
            &mut c,
            format!("enable {} → {}", old.enable, new.enable),
            Applies::AfterReboot,
        );
    }
    if old.rules != new.rules {
        push(
            &mut c,
            format!("rules {} → {}", old.rules, new.rules),
            Applies::AfterReboot,
        );
    }
    duration(
        &mut c,
        "lockdown_after",
        &old.lockdown_after,
        &new.lockdown_after,
    );
    if old.storm_brake != new.storm_brake {
        push(
            &mut c,
            format!("storm_brake {} → {}", old.storm_brake, new.storm_brake),
            Applies::AfterReboot,
        );
    }
    list(&mut c, "never_act_on", &old.never_act_on, &new.never_act_on);
    list(&mut c, "bpf_loaders", &old.bpf_loaders, &new.bpf_loaders);
    duration(
        &mut c,
        "service_freeze_timeout",
        &old.service_freeze_timeout,
        &new.service_freeze_timeout,
    );
    if old.beacon != new.beacon {
        push(&mut c, "beacon changed".to_string(), Applies::AfterReboot);
    }
    if old.dns_tunnel != new.dns_tunnel {
        push(
            &mut c,
            "dns_tunnel changed".to_string(),
            Applies::AfterReboot,
        );
    }
    c
}

/// The lines `aios plan` shows and `LoadGeneration` returns for a config
/// change -- one function, so the plan says exactly what the daemon does.
pub fn config_summary(old: &SentinelConfig, new: &SentinelConfig) -> Vec<String> {
    diff_config(old, new)
        .iter()
        .map(ConfigChange::line)
        .collect()
}
