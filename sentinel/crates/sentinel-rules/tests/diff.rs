use sentinel_rules::config::SentinelConfig;
use sentinel_rules::diff::{config_summary, diff_config, diff_rules, Applies};
use sentinel_rules::model::parse;

fn rules(raw: &str) -> Vec<sentinel_rules::model::Rule> {
    parse(raw).unwrap().rules
}

#[test]
fn added_removed_and_changed_rules() {
    let old = rules(
        r#"
[[rule]]
id="keep"
on="exec"
severity="low"
action="freeze"
match={any=true}
[[rule]]
id="gone"
on="exec"
severity="low"
match={any=true}
"#,
    );
    let new = rules(
        r#"
[[rule]]
id="keep"
on="exec"
severity="low"
action="kill"
match={any=true}
[[rule]]
id="added"
on="exec"
severity="low"
match={any=true}
"#,
    );
    let d = diff_rules(&old, &new);
    assert_eq!(d.added, vec!["added".to_string()]);
    assert_eq!(d.removed, vec!["gone".to_string()]);
    assert_eq!(d.changed.len(), 1);
    assert_eq!(d.changed[0].0, "keep");
    let line = d.summary().join("\n");
    assert!(line.contains("keep: action freeze → kill"), "{line}");
    assert!(line.contains("+ added"));
    assert!(line.contains("- gone"));
}

#[test]
fn config_change_is_reported() {
    let old = SentinelConfig::default();
    let new = SentinelConfig {
        lockdown_after: "10s".into(),
        ..SentinelConfig::default()
    };
    assert_eq!(
        config_summary(&old, &new),
        ["[sentinel] lockdown_after 5s → 10s (after reboot)"]
    );
    assert!(config_summary(&old, &old).is_empty());
}

#[test]
fn a_changed_service_freeze_timeout_is_reported() {
    let old = SentinelConfig::default();
    let new = SentinelConfig {
        service_freeze_timeout: "1m".into(),
        ..SentinelConfig::default()
    };
    assert_eq!(
        config_summary(&old, &new),
        ["[sentinel] service_freeze_timeout 30s → 1m (after reboot)"]
    );
}

#[test]
fn only_what_tightens_applies_now() {
    let old = SentinelConfig {
        lockdown_after: "10s".into(),
        never_act_on: vec!["a.service".into(), "b.service".into()],
        bpf_loaders: vec!["/usr/bin/x".into()],
        service_freeze_timeout: "1m".into(),
        ..Default::default()
    };
    let new = SentinelConfig {
        lockdown_after: "5s".into(),
        never_act_on: vec!["b.service".into(), "c.service".into()],
        bpf_loaders: vec!["/usr/bin/y".into()],
        service_freeze_timeout: "20s".into(),
        storm_brake: 9,
        ..Default::default()
    };
    assert_eq!(
        config_summary(&old, &new),
        [
            "[sentinel] lockdown_after 10s → 5s (now)",
            "[sentinel] storm_brake 5 → 9 (after reboot)",
            "[sentinel] never_act_on removes \"a.service\" (now)",
            "[sentinel] never_act_on adds \"c.service\" (after reboot)",
            "[sentinel] bpf_loaders removes \"/usr/bin/x\" (now)",
            "[sentinel] bpf_loaders adds \"/usr/bin/y\" (after reboot)",
            "[sentinel] service_freeze_timeout 1m → 20s (now)",
        ]
    );
    assert_eq!(
        config_summary(&new, &old),
        [
            "[sentinel] lockdown_after 5s → 10s (after reboot)",
            "[sentinel] storm_brake 9 → 5 (after reboot)",
            "[sentinel] never_act_on removes \"c.service\" (now)",
            "[sentinel] never_act_on adds \"a.service\" (after reboot)",
            "[sentinel] bpf_loaders removes \"/usr/bin/y\" (now)",
            "[sentinel] bpf_loaders adds \"/usr/bin/x\" (after reboot)",
            "[sentinel] service_freeze_timeout 20s → 1m (after reboot)",
        ]
    );
}

#[test]
fn the_same_duration_in_other_units_is_no_change() {
    let old = SentinelConfig {
        service_freeze_timeout: "60s".into(),
        ..Default::default()
    };
    let new = SentinelConfig {
        service_freeze_timeout: "1m".into(),
        ..Default::default()
    };
    assert!(diff_config(&old, &new).is_empty());
}

#[test]
fn the_boot_only_fields_never_apply_now() {
    let old = SentinelConfig::default();
    let new = SentinelConfig {
        enable: false,
        rules: "other".into(),
        storm_brake: 1,
        beacon: sentinel_rules::config::Beacon {
            min_connects: 9,
            ..Default::default()
        },
        dns_tunnel: sentinel_rules::config::DnsTunnel {
            label_len: 30,
            ..Default::default()
        },
        ..Default::default()
    };
    let changes = diff_config(&old, &new);
    assert_eq!(changes.len(), 5, "{changes:?}");
    assert!(
        changes.iter().all(|c| c.applies == Applies::AfterReboot),
        "{changes:?}"
    );
}
