mod common;

use aios_render::{sentinel_home_binds, sentinel_toml};
use common::{manifest_from, MANIFEST};

fn with_sentinel(sentinel: &str) -> aios_manifest::Manifest {
    manifest_from(&format!("{MANIFEST}\n{sentinel}"))
}

#[test]
fn an_absent_section_renders_the_defaults() {
    let out = sentinel_toml(&manifest_from(MANIFEST));
    println!("{out}");
    assert!(out.starts_with("# Written by aios. Do not edit.\n"));
    assert!(out.contains("enable = true"), "{out}");
    assert!(out.contains("lockdown_after = \"5s\""), "{out}");
    assert!(out.contains("storm_brake = 5"), "{out}");
}

#[test]
fn the_rendered_file_is_what_the_daemon_parses() {
    // The round trip is the point: this file is sentineld's --config.
    let out = sentinel_toml(&with_sentinel("[sentinel]\nstorm_brake = 3\n"));
    let parsed = sentinel_rules::config::parse(&out).expect("the daemon can read it");
    assert_eq!(parsed.storm_brake, 3);
    assert!(parsed.enable);
    assert!(
        sentinel_rules::config::validate(&parsed).is_empty(),
        "and it validates"
    );
}

#[test]
fn a_disabled_sentinel_renders_enable_false() {
    let out = sentinel_toml(&with_sentinel("[sentinel]\nenable = false\n"));
    assert!(out.contains("enable = false"), "{out}");
    let parsed = sentinel_rules::config::parse(&out).unwrap();
    assert!(!parsed.enable);
}

#[test]
fn the_detector_tables_survive_the_round_trip() {
    let out = sentinel_toml(&with_sentinel(
        "[sentinel]\n\n[sentinel.beacon]\nmin_connects = 9\n\n\
         [sentinel.dns_tunnel]\nlabel_len = 30\n",
    ));
    let parsed = sentinel_rules::config::parse(&out).unwrap();
    assert_eq!(parsed.beacon.min_connects, 9);
    assert_eq!(parsed.dns_tunnel.label_len, 30);
}

#[test]
fn home_binds_list_files_bare_and_directories_with_a_trailing_slash() {
    let out = sentinel_home_binds(&manifest_from(MANIFEST));
    assert_eq!(
        out,
        "# Written by aios. Do not edit.\n/home/eli/.config/autostart/\n/home/eli/.zshrc\n"
    );
}

#[test]
fn no_home_entries_render_just_the_header() {
    let raw = MANIFEST.split("[users.eli.home]").next().unwrap();
    let out = sentinel_home_binds(&manifest_from(raw));
    assert_eq!(out, "# Written by aios. Do not edit.\n");
}

#[test]
fn the_service_freeze_timeout_is_rendered_and_survives_the_round_trip() {
    let out = sentinel_toml(&manifest_from(MANIFEST));
    assert!(out.contains("service_freeze_timeout = \"30s\""), "{out}");
    let out = sentinel_toml(&with_sentinel(
        "[sentinel]\nservice_freeze_timeout = \"2m\"\n",
    ));
    let parsed = sentinel_rules::config::parse(&out).expect("the daemon can read it");
    assert_eq!(parsed.service_freeze_timeout, "2m");
    assert!(sentinel_rules::config::validate(&parsed).is_empty());
}
