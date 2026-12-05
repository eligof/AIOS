mod common;
use sentinel_common::{eval, EventKind, Facts};
use sentinel_common::{slot_bit, F_MEMFD, G_DEST, G_FLAGS, G_MOUNT, G_UID, U_USER};
use sentinel_rules::compile::compile_kernel;
use sentinel_rules::model::parse;

fn rules(raw: &str) -> Vec<sentinel_rules::model::Rule> {
    let mut rs = parse(raw).unwrap().rules;
    for r in &mut rs {
        r.source = "t.toml".into();
    }
    rs
}

#[test]
fn memfd_rule_compiles_to_a_flags_bit() {
    let t = compile_kernel(&rules(common::SAMPLE)).unwrap();
    // SAMPLE has one kernel rule (exec-memfd); reverse-shell is user-space.
    assert_eq!(t.rules.len(), 1);
    let kr = &t.rules[0];
    assert_eq!(kr.on, EventKind::Exec as u8);
    assert_eq!(kr.all[G_FLAGS], F_MEMFD);
    // a memfd exec matches; a plain exec does not
    let mut f = Facts::new();
    assert!(!eval(kr, &f));
    f.set(G_FLAGS, F_MEMFD);
    assert!(eval(kr, &f));
}

#[test]
fn exe_on_list_and_uid_and_dest_use_any() {
    let raw = r#"
[[rule]]
id="exec-shm"
on="exec"
severity="high"
action="deny"
match={ exe_on=["/dev/shm","/tmp"] }

[[rule]]
id="user-beacon"
on="connect"
severity="medium"
match={ uid="user", dest=["10.0.0.0/8","192.168.0.0/16"] }
"#;
    let t = compile_kernel(&rules(raw)).unwrap();
    assert_eq!(t.mounts.len(), 2);
    assert_eq!(t.cidrs.len(), 2);
    // exec-shm: any over the two mount slots
    let shm = &t.rules[0];
    assert_eq!(shm.any[G_MOUNT], slot_bit(0) | slot_bit(1));
    // user-beacon: uid and dest both land in any (uid -> any[UID], per the mapping)
    let bc = &t.rules[1];
    assert_eq!(bc.any[G_UID], U_USER);
    assert_eq!(bc.any[G_DEST], slot_bit(0) | slot_bit(1));
}

#[test]
fn slots_are_deduplicated_across_rules() {
    let raw = r#"
[[rule]]
id="a"
on="connect"
severity="low"
match={ dest=["10.0.0.0/8"] }
[[rule]]
id="b"
on="connect"
severity="low"
match={ dest=["10.0.0.0/8"] }
"#;
    let t = compile_kernel(&rules(raw)).unwrap();
    assert_eq!(t.cidrs.len(), 1, "same CIDR shares one slot");
    assert_eq!(t.rules[0].any[G_DEST], t.rules[1].any[G_DEST]);
}

#[test]
fn too_many_rules_is_an_error() {
    let mut raw = String::new();
    for i in 0..65 {
        raw.push_str(&format!(
            "[[rule]]\nid=\"r{i}\"\non=\"exec\"\nseverity=\"low\"\nmatch={{any=true}}\n"
        ));
    }
    assert!(compile_kernel(&rules(&raw)).is_err());
}

fn kernel_rules(n: usize) -> Vec<sentinel_rules::model::Rule> {
    let mut raw = String::new();
    for i in 0..n {
        raw.push_str(&format!(
            "[[rule]]\nid = \"k{i}\"\ndesc = \"d\"\non = \"exec\"\nseverity = \"low\"\nmatch = {{ exe_memfd = true }}\n"
        ));
    }
    rules(&raw)
}

#[test]
fn compile_all_accepts_exactly_the_kernel_rule_limit() {
    use sentinel_rules::matcher::compile_all;
    let (t, _) = compile_all(&kernel_rules(64)).unwrap();
    assert_eq!(t.rules.len(), 64);
    let errs = compile_all(&kernel_rules(65)).err().expect("must fail");
    assert!(
        errs.iter().any(|e| e.message.contains("kernel rules")
            && e.message.contains("65")
            && e.message.contains("64")),
        "{errs:?}"
    );
}

#[test]
fn compile_all_rejects_more_port_ranges_than_the_kernel_table_holds() {
    use sentinel_rules::matcher::compile_all;
    // Three distinct port sets of 11 ranges each: 33 > 32 entries in PORTS,
    // although only 3 sets.
    let mut raw = String::new();
    for s in 0..3 {
        let ports: Vec<String> = (0..11)
            .map(|i| {
                format!(
                    "\"{}-{}\"",
                    1000 * (s + 1) + 10 * i,
                    1000 * (s + 1) + 10 * i + 5
                )
            })
            .collect();
        raw.push_str(&format!(
            "[[rule]]\nid = \"p{s}\"\ndesc = \"d\"\non = \"connect\"\nseverity = \"low\"\nmatch = {{ port = [{}] }}\n",
            ports.join(", ")
        ));
    }
    let errs = compile_all(&rules(&raw)).err().expect("must fail");
    assert!(
        errs.iter().any(|e| e.message.contains("port ranges")
            && e.message.contains("33")
            && e.message.contains("32")),
        "{errs:?}"
    );
}

#[test]
fn compile_all_rejects_too_many_cidrs() {
    use sentinel_rules::matcher::compile_all;
    let nets: Vec<String> = (0..33).map(|i| format!("\"10.{i}.0.0/16\"")).collect();
    let raw = format!(
        "[[rule]]\nid = \"c\"\ndesc = \"d\"\non = \"connect\"\nseverity = \"low\"\nmatch = {{ dest = [{}] }}\n",
        nets.join(", ")
    );
    let errs = compile_all(&rules(&raw)).err().expect("must fail");
    assert!(errs.iter().any(|e| e.message.contains("CIDR")), "{errs:?}");
}

#[test]
fn exe_userns_fs_is_a_kernel_fact_of_exec_events() {
    let rs = rules(
        "[[rule]]\nid = \"u\"\non = \"exec\"\nseverity = \"low\"\nmatch = { exe_userns_fs = true }\n",
    );
    let t = compile_kernel(&rs).unwrap();
    assert_eq!(t.rules.len(), 1);
    assert_eq!(t.rules[0].all[G_FLAGS], sentinel_common::F_USERNS_FS);
    let rs = rules(
        "[[rule]]\nid = \"u\"\non = \"connect\"\nseverity = \"low\"\nmatch = { exe_userns_fs = true }\n",
    );
    let e = sentinel_rules::validate::validate(&rs);
    assert!(
        e.iter()
            .any(|e| e.message.contains("does not apply to on = connect")),
        "{e:?}"
    );
}

#[test]
fn the_compilers_refuse_a_deny_no_hook_can_carry_out() {
    // Compiled without validation: the compilers check on their own.
    let rs = rules(
        "[[rule]]\nid = \"m\"\non = \"module\"\nseverity = \"high\"\naction = \"deny\"\nmatch = { any = true }\n",
    );
    let e = compile_kernel(&rs).expect_err("compile_kernel refuses it");
    assert!(
        e[0].message.contains("needs a hook that can refuse"),
        "{e:?}"
    );
    assert_eq!(e[0].rule.as_deref(), Some("m"));
    let e = sentinel_rules::matcher::compile_all(&rs)
        .err()
        .expect("compile_all refuses it");
    assert!(
        e[0].message.contains("needs a hook that can refuse"),
        "{e:?}"
    );

    let rs = rules(
        "[[rule]]\nid = \"u\"\non = \"exec\"\nseverity = \"high\"\naction = \"deny\"\nmatch = { exe = [\"/usr/bin/x\"] }\n",
    );
    let e = sentinel_rules::matcher::compile_all(&rs)
        .err()
        .expect("a user-space deny is refused too");
    assert!(
        e[0].message.contains("must be decided in the kernel"),
        "{e:?}"
    );
}

#[test]
fn module_outside_usr_is_a_kernel_fact_of_module_events() {
    let rs = rules(
        "[[rule]]\nid = \"m\"\non = \"module\"\nseverity = \"medium\"\nmatch = { module_outside_usr = true }\n",
    );
    assert!(sentinel_rules::validate::validate(&rs).is_empty());
    let t = compile_kernel(&rs).unwrap();
    assert_eq!(t.rules.len(), 1);
    assert_eq!(t.rules[0].all[G_FLAGS], sentinel_common::F_OUTSIDE_USR);
    let rs = rules(
        "[[rule]]\nid = \"m\"\non = \"exec\"\nseverity = \"medium\"\nmatch = { module_outside_usr = true }\n",
    );
    let e = sentinel_rules::validate::validate(&rs);
    assert!(
        e.iter()
            .any(|e| e.message.contains("does not apply to on = exec")),
        "{e:?}"
    );
}

#[test]
fn module_autoload_user_is_a_kernel_rule_that_excepts_root() {
    let rs = rules(
        "[[rule]]\nid = \"a\"\non = \"module\"\nseverity = \"medium\"\nmatch = { module_request = true }\nexcept = { uid = [0] }\n",
    );
    assert!(sentinel_rules::validate::validate(&rs).is_empty());
    let t = compile_kernel(&rs).unwrap();
    assert_eq!(t.rules.len(), 1);
    assert_eq!(t.rules[0].all[G_FLAGS], sentinel_common::F_MODULE_REQUEST);
    assert_eq!(t.uid_lits, vec![0]);
    assert_eq!(
        t.rules[0].ex_any[sentinel_common::G_UID],
        sentinel_common::uid_literal_bit(0)
    );
    assert_ne!(
        sentinel_common::F_MODULE_REQUEST,
        sentinel_common::F_OUTSIDE_USR
    );
}
