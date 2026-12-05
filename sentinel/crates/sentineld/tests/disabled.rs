//! A configuration with `enable = false` ends the daemon before it touches BPF, so
//! this needs no root (spec §11.4: the unit treats exit 3 as success).

use std::process::Command;

#[test]
fn a_disabled_config_exits_with_the_disabled_code() {
    let d = tempfile::tempdir().unwrap();
    let conf = d.path().join("sentinel.toml");
    std::fs::write(&conf, "enable = false\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_sentineld"))
        .arg("--config")
        .arg(&conf)
        .env_remove("NOTIFY_SOCKET")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(sentineld::status::EXIT_DISABLED));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("disabled by configuration"), "{err}");
}
