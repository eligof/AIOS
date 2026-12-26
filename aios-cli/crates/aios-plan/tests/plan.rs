mod common;

use aios_plan::{
    build_plan, sentinel_config_summary, sentinel_summary, sentinel_warnings, ChangeKind,
    EtcChange, EtcEntry, Plan, PlanError, ProbeError, UnitChange, UnitState, MANAGED_FILES,
    PKGDIRS_CONF,
};
use common::{fixture, fixture_with, text_file, write, FakeProbe, MANIFEST};
use sentinel_rules::model::Rule;
use std::collections::BTreeMap;

fn change(path: &str, kind: ChangeKind) -> EtcChange {
    EtcChange {
        path: path.to_string(),
        kind,
    }
}

fn unit(name: &str, from: UnitState, to: UnitState) -> UnitChange {
    UnitChange {
        unit: name.to_string(),
        from,
        to,
    }
}

#[test]
fn probe_with_only_root_adds_everything_else() {
    let fx = fixture_with(&MANIFEST.replace("groups = [\"wheel\"]", "groups = []"));
    let plan = build_plan(&fx.inputs(), &FakeProbe::root_only()).unwrap();
    assert_eq!(plan.packages_add, fx.manifest.package_set());
    assert!(plan.packages_remove.is_empty());
    assert_eq!(plan.etc_changes.len(), 22);
    for c in &plan.etc_changes {
        let want = if c.path == "/etc/passwd" {
            ChangeKind::Modify
        } else {
            ChangeKind::Add
        };
        assert_eq!(c.kind, want, "{}", c.path);
    }
    assert!(plan.etc_changes.windows(2).all(|w| w[0].path < w[1].path));
    assert_eq!(
        plan.unit_changes,
        [
            unit(
                "NetworkManager.service",
                UnitState::NotFound,
                UnitState::Enabled
            ),
            unit(
                "fwupd-refresh.timer",
                UnitState::NotFound,
                UnitState::Enabled
            ),
            unit("sshd.socket", UnitState::NotFound, UnitState::Masked),
        ]
    );
}

#[test]
fn synced_probe_has_no_changes() {
    let fx = fixture();
    let plan = build_plan(&fx.inputs(), &FakeProbe::synced(&fx)).unwrap();
    assert!(plan.is_empty(), "unexpected plan:\n{plan}");
    assert_eq!(plan.to_string(), "no changes\n");
}

#[test]
fn synced_probe_stays_clean_on_a_later_day() {
    let fx = fixture();
    let probe = FakeProbe::synced(&fx);
    let mut inputs = fx.inputs();
    inputs.today_days += 30;
    assert!(build_plan(&inputs, &probe).unwrap().is_empty());
}

#[test]
fn content_change_is_modify() {
    let fx = fixture();
    let mut probe = FakeProbe::synced(&fx);
    probe.etc.insert(
        "/etc/nftables.conf".to_string(),
        text_file("old ruleset\n", 0o600),
    );
    let plan = build_plan(&fx.inputs(), &probe).unwrap();
    assert_eq!(
        plan.etc_changes,
        [change("/etc/nftables.conf", ChangeKind::Modify)]
    );
}

#[test]
fn mode_change_is_modify() {
    let fx = fixture();
    let mut probe = FakeProbe::synced(&fx);
    probe.etc.insert(
        "/etc/nftables.conf".to_string(),
        text_file("flush ruleset\n", 0o644),
    );
    let plan = build_plan(&fx.inputs(), &probe).unwrap();
    assert_eq!(
        plan.etc_changes,
        [change("/etc/nftables.conf", ChangeKind::Modify)]
    );
}

#[test]
fn dropped_file_is_removed_via_managed_files() {
    let probe = FakeProbe::synced(&fixture());
    let fx = fixture_with(&MANIFEST.replace(
        "\"/etc/pacman.d/hooks/90-mkinitcpio-install.hook\" = { symlink = \"/dev/null\" }\n",
        "",
    ));
    let plan = build_plan(&fx.inputs(), &probe).unwrap();
    assert_eq!(
        plan.etc_changes,
        [
            change("/etc/aios/managed-files", ChangeKind::Modify),
            change(
                "/etc/pacman.d/hooks/90-mkinitcpio-install.hook",
                ChangeKind::Remove
            ),
        ]
    );
}

/// Its content follows the package set, which only the candidate has: plan never compares
/// it (spec §4.2), and the managed-files entry is no removal.
#[test]
fn pkgdirs_conf_is_never_compared() {
    let fx = fixture();
    let mut probe = FakeProbe::synced(&fx);
    probe.etc.insert(
        PKGDIRS_CONF.to_string(),
        text_file("d /opt 0755 0 0 -\n", 0o644),
    );
    let plan = build_plan(&fx.inputs(), &probe).unwrap();
    assert!(plan.is_empty(), "unexpected plan:\n{plan}");
}

#[test]
fn package_differences_are_sorted() {
    let fx = fixture();
    let mut probe = FakeProbe::synced(&fx);
    probe.packages.remove("zsh");
    probe.packages.insert("vim".to_string());
    probe.packages.insert("nano".to_string());
    let plan = build_plan(&fx.inputs(), &probe).unwrap();
    assert_eq!(plan.packages_add, ["zsh"]);
    assert_eq!(plan.packages_remove, ["nano", "vim"]);
    assert!(plan.etc_changes.is_empty());
}

#[test]
fn unit_changes_sorted_with_service_suffix_and_static_as_enabled() {
    let fx = fixture();
    let mut probe = FakeProbe::synced(&fx);
    probe.units = BTreeMap::from([
        ("NetworkManager.service".to_string(), UnitState::Disabled),
        ("fwupd-refresh.timer".to_string(), UnitState::Static),
        ("bluetooth.service".to_string(), UnitState::Enabled),
        ("sshd.socket".to_string(), UnitState::Disabled),
    ]);
    let plan = build_plan(&fx.inputs(), &probe).unwrap();
    assert_eq!(
        plan.unit_changes,
        [
            unit(
                "NetworkManager.service",
                UnitState::Disabled,
                UnitState::Enabled
            ),
            unit("bluetooth.service", UnitState::Enabled, UnitState::Disabled),
            unit("sshd.socket", UnitState::Disabled, UnitState::Masked),
        ]
    );
}

#[test]
fn disable_is_satisfied_by_static_or_missing_units() {
    let fx = fixture();
    let mut probe = FakeProbe::synced(&fx);
    probe
        .units
        .insert("bluetooth.service".to_string(), UnitState::Static);
    assert!(build_plan(&fx.inputs(), &probe)
        .unwrap()
        .unit_changes
        .is_empty());
    probe.units.remove("bluetooth.service");
    assert!(build_plan(&fx.inputs(), &probe)
        .unwrap()
        .unit_changes
        .is_empty());
}

#[test]
fn mask_beats_disable_beats_enable() {
    let probe = FakeProbe::synced(&fixture());
    let fx = fixture_with(&MANIFEST.replace(
        "disable = [\"bluetooth\"]",
        "disable = [\"bluetooth\", \"NetworkManager\", \"sshd.socket\"]",
    ));
    let plan = build_plan(&fx.inputs(), &probe).unwrap();
    assert_eq!(
        plan.unit_changes,
        [unit(
            "NetworkManager.service",
            UnitState::Enabled,
            UnitState::Disabled
        )]
    );
}

#[test]
fn lockdown_none_warns_without_dirtying_the_plan() {
    let fx = fixture_with(&MANIFEST.replace("lockdown = \"integrity\"", "lockdown = \"none\""));
    let plan = build_plan(&fx.inputs(), &FakeProbe::synced(&fx)).unwrap();
    assert!(plan.is_empty());
    assert_eq!(
        plan.warnings,
        ["kernel.lockdown = \"none\": unsigned kernel modules can be loaded"]
    );
    assert_eq!(
        plan.to_string(),
        "no changes\nwarning: kernel.lockdown = \"none\": unsigned kernel modules can be loaded\n"
    );
}

#[test]
fn switching_lockdown_modifies_the_kernel_cmdline() {
    let probe = FakeProbe::synced(&fixture());
    let fx = fixture_with(&MANIFEST.replace("lockdown = \"integrity\"", "lockdown = \"none\""));
    let plan = build_plan(&fx.inputs(), &probe).unwrap();
    assert_eq!(
        plan.etc_changes,
        [change("/etc/kernel/cmdline", ChangeKind::Modify)]
    );
}

#[test]
fn display_lists_every_section_in_order() {
    let plan = Plan {
        packages_add: vec!["tree".to_string()],
        packages_remove: vec!["nano".to_string()],
        etc_changes: vec![
            change("/etc/fstab", ChangeKind::Modify),
            change("/etc/issue", ChangeKind::Add),
            change("/etc/old.conf", ChangeKind::Remove),
        ],
        unit_changes: vec![unit("sshd.service", UnitState::Enabled, UnitState::Masked)],
        warnings: vec!["something to know".to_string()],
        sentinel_changes: Vec::new(),
    };
    assert_eq!(
        plan.to_string(),
        "packages:
  + tree
  - nano
/etc:
  ~ /etc/fstab
  + /etc/issue
  - /etc/old.conf
services:
  sshd.service: enabled -> masked
warning: something to know
"
    );
}

#[test]
fn display_omits_empty_sections() {
    let plan = Plan {
        unit_changes: vec![unit("a.service", UnitState::NotFound, UnitState::Enabled)],
        ..Plan::default()
    };
    assert!(!plan.is_empty());
    assert_eq!(
        plan.to_string(),
        "services:\n  a.service: not-found -> enabled\n"
    );
}

#[test]
fn probe_errors_propagate() {
    let fx = fixture();
    let probe = FakeProbe {
        fail: Some("pacman exited 1".to_string()),
        ..FakeProbe::default()
    };
    assert_eq!(
        build_plan(&fx.inputs(), &probe).unwrap_err(),
        PlanError::Probe(ProbeError("pacman exited 1".to_string()))
    );
}

#[test]
fn non_utf8_managed_files_is_an_io_error() {
    let fx = fixture();
    let mut probe = FakeProbe::synced(&fx);
    probe.etc.insert(
        MANAGED_FILES.to_string(),
        EtcEntry::File {
            content: b"/etc/fstab\n/etc/bad\xff\n".to_vec(),
            mode: 0o644,
        },
    );
    match build_plan(&fx.inputs(), &probe).unwrap_err() {
        PlanError::Io { path, .. } => assert_eq!(path, MANAGED_FILES),
        other => panic!("expected PlanError::Io, got {other:?}"),
    }
}

#[test]
fn managed_files_with_a_path_outside_etc_is_an_io_error() {
    let fx = fixture();
    let mut probe = FakeProbe::synced(&fx);
    probe.etc.insert(
        MANAGED_FILES.to_string(),
        EtcEntry::File {
            content: b"/etc/fstab\n/usr/bin/sudo\n".to_vec(),
            mode: 0o644,
        },
    );
    match build_plan(&fx.inputs(), &probe).unwrap_err() {
        PlanError::Io { path, message } => {
            assert_eq!(path, MANAGED_FILES);
            assert!(message.contains("/usr/bin/sudo"), "got {message}");
        }
        other => panic!("expected PlanError::Io, got {other:?}"),
    }
}

fn rule(id: &str, action: &str) -> Rule {
    let raw = format!(
        "[[rule]]\nid = \"{id}\"\non = \"exec\"\nseverity = \"low\"\n\
         action = \"{action}\"\nmatch = {{ exe_memfd = true }}\n"
    );
    sentinel_rules::model::parse(&raw)
        .expect("parses")
        .rules
        .remove(0)
}

#[test]
fn the_summary_names_added_removed_and_changed_rules() {
    let old = vec![rule("gone", "alert"), rule("changed", "freeze")];
    let new = vec![rule("changed", "kill"), rule("added", "alert")];
    let lines = sentinel_summary(&old, &new);
    assert!(lines.iter().any(|l| l == "+ added"), "{lines:?}");
    assert!(lines.iter().any(|l| l == "- gone"), "{lines:?}");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("changed") && l.contains("freeze") && l.contains("kill")),
        "{lines:?}"
    );
}

#[test]
fn an_unchanged_rule_set_summarises_to_nothing() {
    let same = vec![rule("x", "alert")];
    assert!(sentinel_summary(&same, &same).is_empty());
}

#[test]
fn a_changed_section_field_is_reported() {
    let old = sentinel_rules::config::SentinelConfig::default();
    let new = sentinel_rules::config::SentinelConfig {
        storm_brake: 9,
        ..Default::default()
    };
    let lines = sentinel_config_summary(&old, &new);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("storm_brake"), "{lines:?}");
    // Exactly the daemon's wording (spec 11.3): its diff line, then the reboot note.
    assert!(
        lines[0].starts_with("[sentinel] ") && lines[0].ends_with(" (after reboot)"),
        "{lines:?}"
    );
    assert!(
        lines[0].contains('5') && lines[0].contains('9'),
        "{lines:?}"
    );
}

#[test]
fn disabling_sentinel_is_a_warning() {
    let off = sentinel_rules::config::SentinelConfig {
        enable: false,
        ..Default::default()
    };
    let w = sentinel_warnings(&off);
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(
        w[0].contains("Sentinel") && w[0].contains("reboot"),
        "{w:?}"
    );
    assert!(sentinel_warnings(&Default::default()).is_empty());
}

#[test]
fn the_summary_prints_under_its_own_heading() {
    let p = Plan {
        sentinel_changes: vec!["+ added".to_string(), "x: action alert → kill".to_string()],
        ..Default::default()
    };
    let text = p.to_string();
    assert!(text.contains("Sentinel:"), "{text}");
    assert!(text.contains("+ added"), "{text}");
    assert!(text.contains("x: action alert → kill"), "{text}");
}

const RULES_D_DEFAULT: &str = "/etc/aios/sentinel/rules.d/default.toml";

/// A booted generation synced to the fixture, then with its Sentinel rule file replaced.
fn booted_with_rule(fx: &common::Fixture, id: &str, action: &str) -> FakeProbe {
    let mut probe = FakeProbe::synced(fx);
    let raw = format!(
        "[[rule]]\nid = \"{id}\"\non = \"exec\"\nseverity = \"low\"\n\
         action = \"{action}\"\nmatch = {{ exe_memfd = true }}\n"
    );
    probe
        .etc
        .insert(RULES_D_DEFAULT.to_string(), text_file(&raw, 0o644));
    probe
}

fn fixture_with_rule(id: &str, action: &str) -> common::Fixture {
    let fx = fixture();
    let raw = format!(
        "[[rule]]\nid = \"{id}\"\non = \"exec\"\nseverity = \"low\"\n\
         action = \"{action}\"\nmatch = {{ exe_memfd = true }}\n"
    );
    write(fx.repo.path(), "sentinel/rules/default.toml", &raw, 0o644);
    fx
}

#[test]
fn a_changed_rule_action_shows_in_the_plan() {
    let fx = fixture_with_rule("r", "kill");
    let probe = booted_with_rule(&fx, "r", "freeze");
    let plan = build_plan(&fx.inputs(), &probe).unwrap();
    assert!(
        plan.sentinel_changes
            .iter()
            .any(|l| l.contains("r: action freeze → kill")),
        "{:?}",
        plan.sentinel_changes
    );
    let text = plan.to_string();
    assert!(text.contains("Sentinel:"), "{text}");
}

#[test]
fn first_apply_lists_rules_as_additions_and_no_config_lines() {
    let fx = fixture();
    let plan = build_plan(&fx.inputs(), &FakeProbe::base()).unwrap();
    assert_eq!(plan.sentinel_changes, ["+ x"]);
}

#[test]
fn a_changed_sentinel_section_shows_in_the_plan() {
    let old = fixture();
    let probe = FakeProbe::synced(&old);
    let fx = fixture_with(&format!("{MANIFEST}\n[sentinel]\nstorm_brake = 9\n"));
    let plan = build_plan(&fx.inputs(), &probe).unwrap();
    assert_eq!(
        plan.sentinel_changes,
        ["[sentinel] storm_brake 5 → 9 (after reboot)"]
    );
}

#[test]
fn a_disabled_sentinel_warns_in_the_plan() {
    let fx = fixture_with(&format!("{MANIFEST}\n[sentinel]\nenable = false\n"));
    let plan = build_plan(&fx.inputs(), &FakeProbe::synced(&fixture())).unwrap();
    assert!(
        plan.warnings
            .iter()
            .any(|w| w.contains("Sentinel is disabled")),
        "{:?}",
        plan.warnings
    );
    assert!(
        build_plan(&fixture().inputs(), &FakeProbe::synced(&fixture()))
            .unwrap()
            .warnings
            .is_empty()
    );
}

#[test]
fn an_unparseable_booted_rule_file_does_not_fail_planning() {
    let fx = fixture();
    let mut probe = FakeProbe::synced(&fx);
    probe
        .etc
        .insert(RULES_D_DEFAULT.to_string(), text_file("not [ toml", 0o644));
    let plan = build_plan(&fx.inputs(), &probe).expect("tolerant of old files");
    assert!(
        plan.sentinel_changes.iter().any(|l| l == "+ x"),
        "{:?}",
        plan.sentinel_changes
    );
}

#[test]
fn a_hidden_toml_file_in_rules_d_is_not_a_rule_file() {
    // The daemon's loader skips `.hidden.toml`, so the summary must not report it.
    let fx = fixture();
    let plan = build_plan(&fx.inputs(), &FakeProbe::base()).unwrap();
    assert_eq!(plan.sentinel_changes, ["+ x"]);
    let mut probe = FakeProbe::synced(&fx);
    probe.etc.insert(
        "/etc/aios/sentinel/rules.d/.old.toml".to_string(),
        text_file(
            "[[rule]]\nid = \"ghost\"\non = \"exec\"\nseverity = \"low\"\n\
             action = \"alert\"\nmatch = { exe_memfd = true }\n",
            0o644,
        ),
    );
    let plan = build_plan(&fx.inputs(), &probe).unwrap();
    assert!(
        !plan.sentinel_changes.iter().any(|l| l.contains("ghost")),
        "{:?}",
        plan.sentinel_changes
    );
}

#[test]
fn a_tightening_change_is_worded_now_and_a_loosening_one_after_reboot() {
    let old = sentinel_rules::config::SentinelConfig {
        lockdown_after: "10s".into(),
        ..Default::default()
    };
    let tighter = sentinel_rules::config::SentinelConfig {
        lockdown_after: "5s".into(),
        ..Default::default()
    };
    assert_eq!(
        sentinel_config_summary(&old, &tighter),
        ["[sentinel] lockdown_after 10s → 5s (now)"]
    );
    assert_eq!(
        sentinel_config_summary(&tighter, &old),
        ["[sentinel] lockdown_after 5s → 10s (after reboot)"]
    );
}

#[test]
fn turning_the_local_model_on_adds_its_package_and_socket() {
    let probe = FakeProbe::synced(&fixture());
    let fx = fixture_with(&format!("{MANIFEST}\n[ask]\nmodel = true\n"));
    let plan = build_plan(&fx.inputs(), &probe).unwrap();
    assert_eq!(plan.packages_add, ["llama-cpp"]);
    let missing = UnitState::NotFound;
    assert_eq!(
        plan.unit_changes,
        [unit("aios-model.socket", missing, UnitState::Enabled)]
    );
}
