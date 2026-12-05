use sentinel_rules::{is_rule_file_name, load_dir, load_files};
use std::collections::BTreeMap;

const RULE: &str = "[[rule]]\nid = \"r\"\ndesc = \"d\"\non = \"exec\"\nseverity = \"low\"\nmatch = { exe_memfd = true }\n";

#[test]
fn the_rule_file_predicate() {
    for ok in ["a.toml", "10-custom.toml", "a.b.toml", "x y.toml"] {
        assert!(is_rule_file_name(ok), "{ok}");
    }
    for bad in [
        "",
        ".toml",
        ".hidden.toml",
        "a.txt",
        "a.toml.bak",
        "a.toml~",
        "toml",
        "a/b.toml",
        "/a.toml",
        "../a.toml",
        "a\0.toml",
        ".",
        "..",
    ] {
        assert!(!is_rule_file_name(bad), "{bad:?}");
    }
}

#[test]
fn load_dir_ignores_hidden_and_non_toml_names() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("a.toml"), RULE).unwrap();
    std::fs::write(d.path().join(".toml"), "garbage {{{").unwrap();
    std::fs::write(d.path().join(".swp.toml"), "garbage {{{").unwrap();
    std::fs::write(d.path().join("a.toml~"), "garbage {{{").unwrap();
    let rules = load_dir(d.path()).unwrap();
    assert_eq!(rules.len(), 1);
}

#[test]
fn load_dir_and_load_files_agree_on_which_names_are_rule_files() {
    let names = ["a.toml", ".toml", ".h.toml", "b.txt", "c.toml~", "d.toml"];
    let d = tempfile::tempdir().unwrap();
    let mut files = BTreeMap::new();
    for n in names {
        let text = RULE.replace(
            "\"r\"",
            &format!("\"id-{}\"", n.replace('.', "-").replace('~', "t")),
        );
        std::fs::write(d.path().join(n), &text).unwrap();
        files.insert(n.to_string(), text);
    }
    // ".toml" is a hard error over a socket, so drop it from the map.
    files.remove(".toml");
    let ids =
        |rs: Vec<sentinel_rules::model::Rule>| rs.into_iter().map(|r| r.source).collect::<Vec<_>>();
    assert_eq!(
        ids(load_dir(d.path()).unwrap()),
        ids(load_files(&files).unwrap())
    );
}

#[test]
fn load_files_still_rejects_path_like_names_hard() {
    for bad in ["../evil.toml", "a/b.toml", ".toml", "a\0.toml", "..", "."] {
        let mut m = BTreeMap::new();
        m.insert(bad.to_string(), RULE.to_string());
        let errs = load_files(&m).unwrap_err();
        assert!(
            errs[0].message.contains("invalid rule file name"),
            "{bad:?}"
        );
    }
    // A hidden file is just not a rule file, as in a directory.
    let mut m = BTreeMap::new();
    m.insert(".hidden.toml".to_string(), "garbage {{{".to_string());
    assert!(load_files(&m).unwrap().is_empty());
}

#[test]
fn load_dir_rejects_a_symlink() {
    let d = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("/dev/zero", d.path().join("z.toml")).unwrap();
    let errs = load_dir(d.path()).unwrap_err();
    assert_eq!(errs[0].file, "z.toml");
    assert!(errs[0].message.contains("not a regular file"), "{errs:?}");
}

#[test]
fn load_dir_rejects_a_symlink_to_a_regular_file_too() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("real.txt"), RULE).unwrap();
    std::os::unix::fs::symlink(d.path().join("real.txt"), d.path().join("l.toml")).unwrap();
    let errs = load_dir(d.path()).unwrap_err();
    assert!(errs[0].message.contains("not a regular file"));
}

#[test]
fn load_dir_rejects_a_directory_and_a_fifo() {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir(d.path().join("sub.toml")).unwrap();
    let errs = load_dir(d.path()).unwrap_err();
    assert!(errs[0].message.contains("not a regular file"));

    let d = tempfile::tempdir().unwrap();
    let st = std::process::Command::new("mkfifo")
        .arg(d.path().join("f.toml"))
        .status()
        .unwrap();
    assert!(st.success());
    let errs = load_dir(d.path()).unwrap_err();
    assert!(errs[0].message.contains("not a regular file"));
}

#[test]
fn load_dir_rejects_a_file_over_one_mebibyte() {
    let d = tempfile::tempdir().unwrap();
    let big = format!("# {}\n", "x".repeat(1024 * 1024));
    std::fs::write(d.path().join("big.toml"), big).unwrap();
    let errs = load_dir(d.path()).unwrap_err();
    assert_eq!(errs[0].file, "big.toml");
    assert!(errs[0].message.contains("larger than 1 MiB"), "{errs:?}");

    // Exactly 1 MiB is fine.
    let d = tempfile::tempdir().unwrap();
    let mut ok = String::from(RULE);
    ok.push_str(&"#".repeat(1024 * 1024 - ok.len()));
    assert_eq!(ok.len(), 1024 * 1024);
    std::fs::write(d.path().join("ok.toml"), ok).unwrap();
    assert_eq!(load_dir(d.path()).unwrap().len(), 1);
}

#[test]
fn read_files_keeps_the_texts_a_restart_snapshot_needs() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("a.toml"), RULE).unwrap();
    std::fs::write(d.path().join(".hidden.toml"), "x").unwrap();
    std::fs::write(d.path().join("notes.txt"), "x").unwrap();
    std::fs::create_dir(d.path().join("b.toml")).unwrap();
    let (files, errors) = sentinel_rules::read_files(d.path()).unwrap();
    assert_eq!(files.keys().collect::<Vec<_>>(), vec!["a.toml"]);
    assert_eq!(files["a.toml"], RULE);
    assert_eq!(
        errors.len(),
        1,
        "the directory named like a rule file: {errors:?}"
    );
    assert!(sentinel_rules::read_files(&d.path().join("missing")).is_err());
    assert!(
        load_dir(d.path()).is_err(),
        "load_dir still reports the bad entry"
    );
}
