//! `aios apply` tells the running sentineld about the generation it built (spec §11.3).

mod common;

use common::{Fixture, SENTINEL_OK};
use std::fs;

fn sentinel_warnings(warnings: &[String]) -> Vec<&String> {
    warnings
        .iter()
        .filter(|w| w.contains("sentineld"))
        .collect()
}

#[test]
fn apply_sends_the_rendered_rule_files_not_a_path() {
    let fx = Fixture::booted();
    let rx = fx.sentinel_daemon(SENTINEL_OK);
    let outcome = fx.run().unwrap();
    let req = rx.try_recv().expect("the daemon was called");
    assert_eq!(req["method"], "io.aios.Sentinel.LoadGeneration");
    assert_eq!(req["parameters"]["gen"], "gen-0008");
    // The private mount namespace hides every path apply computes from sentineld, so the
    // call carries the files: exactly the fixture repo's rule files, name -> content.
    let want = fs::read_to_string(fx.layout.config.join("sentinel/rules/default.toml")).unwrap();
    assert_eq!(
        req["parameters"]["files"],
        serde_json::json!({ "default.toml": want })
    );
    assert!(req["parameters"].get("dir").is_none(), "{req}");
    // And they are the bytes that landed in the new generation.
    let written = fs::read_to_string(
        fx.layout
            .cand
            .join("etc/aios/sentinel/rules.d/default.toml"),
    )
    .unwrap();
    assert_eq!(written, want);
    assert!(sentinel_warnings(&outcome.warnings).is_empty());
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
