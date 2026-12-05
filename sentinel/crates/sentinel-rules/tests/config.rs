use sentinel_rules::config::{parse, tighten, validate, Beacon, SentinelConfig};

#[test]
fn empty_config_is_the_documented_defaults() {
    let c = SentinelConfig::default();
    assert!(c.enable);
    assert_eq!(c.rules, "sentinel/rules");
    assert_eq!(c.lockdown_after, "5s");
    assert_eq!(c.storm_brake, 5);
    assert_eq!(c.beacon.min_connects, 6);
    assert_eq!(c.beacon.max_cov, 0.2);
    assert_eq!(c.dns_tunnel.label_len, 20);
    assert_eq!(c.dns_tunnel.entropy, 3.5);
    assert!(validate(&c).is_empty());
}

#[test]
fn a_full_config_parses_and_validates() {
    let raw = r#"
enable = true
rules = "sentinel/rules"
lockdown_after = "8s"
storm_brake = 3
never_act_on = ["systemd-*.service"]
bpf_loaders = ["/usr/bin/bpftool"]

[beacon]
min_connects = 10
max_cov = 0.1
allow = ["9.9.9.9/32", "/usr/bin/chronyd"]
action = "freeze"

[dns_tunnel]
label_len = 24
entropy = 4.0
unique_per_min = 50
"#;
    let c = parse(raw).expect("parses");
    assert_eq!(c.lockdown_after, "8s");
    assert_eq!(c.beacon.action, "freeze");
    assert!(validate(&c).is_empty());
}

#[test]
fn out_of_range_values_are_rejected() {
    let c = SentinelConfig {
        lockdown_after: "60s".into(), // > 30s
        ..Default::default()
    };
    assert!(validate(&c).iter().any(|m| m.contains("lockdown_after")));

    let c = SentinelConfig {
        beacon: Beacon {
            max_cov: 2.0,
            ..Default::default()
        }, // > 1.0
        ..Default::default()
    };
    assert!(validate(&c).iter().any(|m| m.contains("max_cov")));

    let c = SentinelConfig {
        beacon: Beacon {
            allow: vec!["not a cidr or /glob".into()],
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(validate(&c).iter().any(|m| m.contains("allow")));

    let c = SentinelConfig {
        // detectors never deny (§5.4)
        beacon: Beacon {
            action: "deny".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(validate(&c).iter().any(|m| m.contains("action")));
}

#[test]
fn bpf_loaders_are_absolute_distinct_and_few() {
    let with = |l: Vec<String>| SentinelConfig {
        bpf_loaders: l,
        ..Default::default()
    };
    assert!(validate(&with(vec!["/usr/bin/bpftool".into()])).is_empty());
    assert!(validate(&with(vec!["bpftool".into()]))
        .iter()
        .any(|m| m.contains("bpf_loaders") && m.contains("absolute")));
    assert!(validate(&with(vec![
        "/usr/bin/bpftool".into(),
        "/usr/bin/bpftool".into()
    ]))
    .iter()
    .any(|m| m.contains("twice")));
    let many = (0..17).map(|i| format!("/usr/bin/l{i}")).collect();
    assert!(validate(&with(many))
        .iter()
        .any(|m| m.contains("at most 16")));
    let sixteen = (0..16).map(|i| format!("/usr/bin/l{i}")).collect();
    assert!(validate(&with(sixteen)).is_empty());
}

#[test]
fn service_freeze_timeout_defaults_to_30s_and_is_bounded() {
    assert_eq!(SentinelConfig::default().service_freeze_timeout, "30s");
    let with = |t: &str| SentinelConfig {
        service_freeze_timeout: t.into(),
        ..Default::default()
    };
    for ok in ["5s", "30s", "90s", "10m"] {
        assert!(
            validate(&with(ok)).is_empty(),
            "{ok}: {:?}",
            validate(&with(ok))
        );
    }
    for bad in ["4s", "601s", "1h"] {
        assert!(
            validate(&with(bad))
                .iter()
                .any(|m| m.contains("service_freeze_timeout") && m.contains("5s..=10m")),
            "{bad}: {:?}",
            validate(&with(bad))
        );
    }
    assert!(validate(&with("soon"))
        .iter()
        .any(|m| m.starts_with("service_freeze_timeout:")));
}

#[test]
fn service_freeze_timeout_parses_from_toml() {
    let c = parse("service_freeze_timeout = \"2m\"\n").expect("parses");
    assert_eq!(c.service_freeze_timeout, "2m");
    assert!(validate(&c).is_empty());
}

#[test]
fn tighten_takes_only_what_is_stricter() {
    let enforced = SentinelConfig {
        lockdown_after: "10s".into(),
        never_act_on: vec!["a.service".into(), "b.service".into()],
        bpf_loaders: vec!["/x".into(), "/y".into()],
        service_freeze_timeout: "1m".into(),
        ..Default::default()
    };
    let new = SentinelConfig {
        lockdown_after: "20s".into(),
        never_act_on: vec!["b.service".into(), "c.service".into()],
        bpf_loaders: vec!["/y".into(), "/z".into()],
        service_freeze_timeout: "20s".into(),
        storm_brake: 99,
        enable: false,
        ..Default::default()
    };
    let t = tighten(&enforced, &new);
    assert_eq!(
        t.lockdown_after, "10s",
        "a longer lockdown_after waits for a reboot"
    );
    assert_eq!(t.service_freeze_timeout, "20s");
    assert_eq!(t.never_act_on, vec!["b.service".to_string()]);
    assert_eq!(t.bpf_loaders, vec!["/y".to_string()]);
    assert_eq!(t.storm_brake, enforced.storm_brake);
    assert!(t.enable);
    assert_eq!(tighten(&enforced, &enforced), enforced);
}

#[test]
fn tighten_changes_exactly_what_the_wording_says_applies_now() {
    use sentinel_rules::diff::{diff_config, Applies};
    let old = SentinelConfig {
        lockdown_after: "10s".into(),
        never_act_on: vec!["a.service".into(), "b.service".into()],
        bpf_loaders: vec!["/usr/bin/x".into()],
        ..Default::default()
    };
    let cases = [
        SentinelConfig {
            lockdown_after: "5s".into(),
            ..old.clone()
        },
        SentinelConfig {
            lockdown_after: "20s".into(),
            ..old.clone()
        },
        SentinelConfig {
            never_act_on: vec!["b.service".into()],
            ..old.clone()
        },
        SentinelConfig {
            never_act_on: vec!["a.service".into(), "b.service".into(), "c.service".into()],
            ..old.clone()
        },
        SentinelConfig {
            bpf_loaders: vec![],
            ..old.clone()
        },
        SentinelConfig {
            service_freeze_timeout: "10s".into(),
            ..old.clone()
        },
        SentinelConfig {
            service_freeze_timeout: "1m".into(),
            ..old.clone()
        },
        SentinelConfig {
            storm_brake: 1,
            enable: false,
            ..old.clone()
        },
    ];
    for new in cases {
        let now = diff_config(&old, &new)
            .iter()
            .any(|c| c.applies == Applies::Now);
        assert_eq!(tighten(&old, &new) != old, now, "{new:?}");
    }
}
