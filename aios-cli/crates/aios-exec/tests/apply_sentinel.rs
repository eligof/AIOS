//! `aios apply` tells the running sentineld about the generation it built (spec §11.3).

mod common;

use common::{Fixture, SENTINEL_OK};
use std::fs;
use std::path::Path;

fn sentinel_warnings(warnings: &[String]) -> Vec<&String> {
    warnings
        .iter()
        .filter(|w| w.contains("sentineld"))
        .collect()
}

/// At `umount TOP`, record whether sentineld had already been called: the marker is
/// written by the fake daemon before it answers.
fn note_the_call_before_umount(argv: &[&str]) {
    let top = Path::new(argv[1]);
    let seen = top.with_file_name("sentinel.called").exists();
    fs::write(top.with_file_name("seen-at-umount"), seen.to_string()).unwrap();
}

#[test]
fn apply_loads_the_new_generations_rules_before_the_top_level_goes_away() {
    let mut fx = Fixture::booted();
    let top = fx.layout.top.display().to_string();
    fx.runner
        .on_success(&["umount", &top], note_the_call_before_umount);
    let rx = fx.sentinel_daemon(SENTINEL_OK);
    let outcome = fx.run().unwrap();
    let req = rx.try_recv().expect("the daemon was called");
    assert_eq!(req["method"], "io.aios.Sentinel.LoadGeneration");
    assert_eq!(req["parameters"]["gen"], "gen-0008");
    // The new generation's etc subvolume, not the booted /etc.
    assert_eq!(
        req["parameters"]["dir"],
        fx.layout
            .subvol("@etc-gen-0008")
            .join("aios/sentinel/rules.d")
            .to_string_lossy()
            .as_ref()
    );
    assert!(sentinel_warnings(&outcome.warnings).is_empty());
    assert_eq!(
        fs::read_to_string(fx.dir.path().join("seen-at-umount")).unwrap(),
        "true",
        "the call comes before the top level is unmounted"
    );
}

#[test]
fn a_missing_daemon_is_one_next_boot_warning() {
    let fx = Fixture::booted();
    let outcome = fx.run().unwrap();
    let w = sentinel_warnings(&outcome.warnings);
    assert_eq!(w.len(), 1, "{:?}", outcome.warnings);
    assert!(w[0].contains("next boot"), "{w:?}");
}

#[test]
fn rejected_rules_are_a_warning_and_the_generation_is_still_built() {
    let fx = Fixture::booted();
    let _daemon = fx.sentinel_daemon(
        r#"{"error":"io.aios.Sentinel.InvalidRules","parameters":{"errors":["x.toml: bad"]}}"#,
    );
    let outcome = fx.run().unwrap();
    let w = sentinel_warnings(&outcome.warnings);
    assert_eq!(w.len(), 1, "{:?}", outcome.warnings);
    assert!(w[0].contains("kept the running set") && w[0].contains("x.toml: bad"));
    assert!(fx.layout.subvol("@etc-gen-0008").is_dir());
}

#[test]
fn bootstrap_never_contacts_a_daemon() {
    let fx = Fixture::fresh();
    let rx = fx.sentinel_daemon(SENTINEL_OK);
    let outcome = fx.run().unwrap();
    assert!(sentinel_warnings(&outcome.warnings).is_empty());
    assert!(rx.try_recv().is_err(), "no call was made");
}

#[test]
fn a_manifest_that_disables_sentinel_makes_no_call_and_no_warning() {
    let mut fx = Fixture::booted();
    let raw = format!("{}\n[sentinel]\nenable = false\n", common::MANIFEST);
    fx.set_manifest(&raw);
    let rx = fx.sentinel_daemon(SENTINEL_OK);
    let outcome = fx.run().unwrap();
    assert!(sentinel_warnings(&outcome.warnings).is_empty());
    assert!(rx.try_recv().is_err(), "no call was made");
}
