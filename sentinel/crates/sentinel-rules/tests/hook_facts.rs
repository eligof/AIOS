//! The kernel hooks fill every fact group a rule may test on their kind
//! (code scanning alert #75). A compiled predicate needs its group's bits
//! (`compile::build_masks`), so one whose group the hook leaves empty never
//! matches: a deny on it never denies, and the user-space rules, which read
//! the same facts off the record, never fire either.

use sentinel_common::eval as rule_matches;
use sentinel_common::{slot_bit, Action, EventKind, Facts, F_LISTEN_NON_LOOPBACK, G_FLAGS, G_PORT};
use sentinel_rules::compile::{compile_kernel, Tables};
use sentinel_rules::model::parse;
use sentinel_rules::validate::validate;

/// The eBPF source of the network hooks.
const OBSERVE: &str = include_str!("../../sentinel-ebpf/src/observe.rs");

fn rules(raw: &str) -> Vec<sentinel_rules::model::Rule> {
    let mut rs = parse(raw).unwrap().rules;
    for r in &mut rs {
        r.source = "t.toml".into();
    }
    rs
}

/// The body of the function in `OBSERVE` that judges `kind`, up to its
/// `engine::evaluate` call: what it builds before the rules see the facts.
fn judged_by(kind: &str) -> &'static str {
    let call = format!("evaluate(EventKind::{kind} as u8");
    let mut hits = OBSERVE.match_indices(&call);
    let (at, _) = hits
        .next()
        .unwrap_or_else(|| panic!("no hook judges {kind}"));
    assert!(hits.next().is_none(), "{kind} is judged in two places");
    let before = &OBSERVE[..at];
    let start = ["\nfn ", "\nunsafe fn ", "\npub fn ", "\npub unsafe fn "]
        .iter()
        .filter_map(|f| before.rfind(f))
        .max()
        .unwrap_or_else(|| panic!("no function around {call}"));
    &OBSERVE[start..at]
}

#[test]
fn every_network_predicate_is_filled_by_the_hook_that_judges_its_kind() {
    for (on, predicate, filler) in [
        ("connect", "dest = [\"10.0.0.0/8\"]", "dest_facts("),
        ("connect", "port = [22]", "port_facts("),
        ("listen", "port = [22]", "port_facts("),
        (
            "listen",
            "listen_scope = \"non-loopback\"",
            "F_LISTEN_NON_LOOPBACK",
        ),
    ] {
        let raw = format!(
            "[[rule]]\nid=\"x\"\non=\"{on}\"\nseverity=\"high\"\naction=\"deny\"\nmatch={{ {predicate} }}\n"
        );
        let errors = validate(&rules(&raw));
        assert!(errors.is_empty(), "{on} accepts {predicate}: {errors:?}");
        let kind = if on == "connect" { "Connect" } else { "Listen" };
        assert!(
            judged_by(kind).contains(filler),
            "the {on} hook judges without {filler}, so `{predicate}` can never match"
        );
    }
}

/// `facts_kern::port_facts` over the tables `compile_kernel` built: the
/// slot bit of every port set holding `port` (the planner writes each
/// range with its set's slot).
fn port_facts(t: &Tables, port: u16) -> u32 {
    t.port_sets
        .iter()
        .enumerate()
        .filter(|(_, set)| set.iter().any(|&(lo, hi)| lo <= port && port <= hi))
        .fold(0, |bits, (slot, _)| bits | slot_bit(slot))
}

#[test]
fn a_listen_on_a_denied_port_matches_the_deny() {
    let t = compile_kernel(&rules(
        r#"
[[rule]]
id       = "deny-listen"
on       = "listen"
severity = "high"
action   = "deny"
match    = { port = [8888, "9000-9010"], listen_scope = "non-loopback" }
"#,
    ))
    .unwrap();
    assert_eq!(t.rules.len(), 1);
    let kr = &t.rules[0];
    assert_eq!(kr.on, EventKind::Listen as u8);
    assert_eq!(kr.action, Action::Deny as u8);
    // What the listen hook builds for a non-loopback listen on `port`.
    let listen = |port: u16| {
        let mut f = Facts::new();
        f.set(G_FLAGS, F_LISTEN_NON_LOOPBACK);
        f.0[G_PORT] = port_facts(&t, port);
        f
    };
    assert!(rule_matches(kr, &listen(8888)));
    assert!(rule_matches(kr, &listen(9005)));
    assert!(
        !rule_matches(kr, &listen(8889)),
        "another port is not denied"
    );
    let mut no_port = Facts::new();
    no_port.set(G_FLAGS, F_LISTEN_NON_LOOPBACK);
    assert!(
        !rule_matches(kr, &no_port),
        "without the port facts the deny cannot match: the hook must fill them"
    );
}
