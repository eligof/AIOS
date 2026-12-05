use sentinel_rules::{load_dir, load_files};
use std::collections::BTreeMap;
use std::path::Path;

fn pack_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../manifest/sentinel/rules")
}

fn pack_files() -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for e in std::fs::read_dir(pack_dir()).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "toml") {
            m.insert(
                p.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read_to_string(&p).unwrap(),
            );
        }
    }
    assert!(!m.is_empty());
    m
}

#[test]
fn load_files_matches_load_dir_for_the_same_content() {
    let from_dir = load_dir(&pack_dir()).unwrap();
    let from_files = load_files(&pack_files()).unwrap();
    let key = |rs: &[sentinel_rules::model::Rule]| {
        rs.iter()
            .map(|r| (r.id.clone(), r.source.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(key(&from_dir), key(&from_files));
    assert!(from_files.iter().all(|r| r.source.ends_with(".toml")));
}

#[test]
fn load_files_rejects_names_that_are_not_bare_file_names() {
    for bad in ["../evil.toml", "a/b.toml", "/abs.toml", ".toml"] {
        let mut m = BTreeMap::new();
        m.insert(bad.to_string(), String::new());
        let errs = load_files(&m).unwrap_err();
        assert_eq!(errs.len(), 1, "{bad}");
        assert_eq!(errs[0].file, bad);
        assert!(errs[0].message.contains("invalid rule file name"));
    }
}

#[test]
fn load_files_ignores_names_without_the_toml_suffix() {
    let mut m = pack_files();
    let n = load_files(&m).unwrap().len();
    m.insert("README.md".into(), "not toml {{{".into());
    m.insert("../x.txt".into(), "ignored".into());
    assert_eq!(load_files(&m).unwrap().len(), n);
}

#[test]
fn load_files_parse_error_names_the_file() {
    let mut m = pack_files();
    m.insert("zz-broken.toml".into(), "this is = = not toml".into());
    let errs = load_files(&m).unwrap_err();
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].file, "zz-broken.toml");
}

#[test]
fn load_files_validates_across_files() {
    // The same rules twice under two names: duplicate ids must be caught.
    let m = pack_files();
    let (name, text) = m.iter().next().unwrap();
    let mut dup = m.clone();
    dup.insert(format!("copy-{name}"), text.clone());
    assert!(load_files(&dup).is_err());
}
