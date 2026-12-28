//! Getting the model (spec 2026-12-26 §6): one file, from a fixed revision, checked against
//! the checksum here before it gets its name.

use aios_exec::{run_ok, sha256_file, Cmd, CommandRunner, ExecError};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

/// A model file at a fixed address.
pub struct Model {
    pub url: &'static str,
    pub sha256: &'static str,
    pub bytes: u64,
}

/// Qwen3.5-4B, Q4_K_M, Apache 2.0. A change needs the picking test (spec §7).
pub const MODEL: Model = Model {
    url: "https://huggingface.co/unsloth/Qwen3.5-4B-GGUF/resolve/\
          e87f176479d0855a907a41277aca2f8ee7a09523/Qwen3.5-4B-Q4_K_M.gguf",
    sha256: "00fe7986ff5f6b463e62455821146049db6f9313603938a70800d1fb69ef11a4",
    bytes: 2_740_937_888,
};

/// The name `aios-model-server.service` reads it by.
const FILE: &str = "ask.gguf";
const PART: &str = "ask.gguf.part";

/// Put `model` into `dir`; `false` if it was there already. An interrupted download goes on
/// where it stopped.
pub fn get_model(runner: &dyn CommandRunner, dir: &Path, model: &Model) -> Result<bool, ExecError> {
    let (file, part) = (dir.join(FILE), dir.join(PART));
    fs::create_dir_all(dir).map_err(|e| ExecError::io(dir, e))?;
    let mode = |path: &Path, mode| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|e| ExecError::io(path, e))
    };
    mode(dir, 0o755)?;
    if file.exists() && sha256_file(&file)? == model.sha256 {
        return Ok(false);
    }
    // curl prints and aios writes, as AppArmor keeps curl out of this directory. `-q` first:
    // no .curlrc.
    let have = fs::metadata(&part).map_or(0, |m| m.len());
    if have < model.bytes {
        let curl = Cmd::new("curl")
            .args(["-q", "--fail", "--location", "--proto", "=https"])
            // Counted without what is there already.
            .args(["--max-filesize", &(model.bytes - have).to_string()])
            // A server that falls silent: give up below 1 kB/s for a minute.
            .args(["--connect-timeout", "30"])
            .args(["--speed-limit", "1000", "--speed-time", "60"])
            .args(["--continue-at", &have.to_string()])
            .arg(model.url)
            .append_to(&part);
        run_ok(runner, &curl)?;
    }
    let got = sha256_file(&part)?;
    if got != model.sha256 {
        fs::remove_file(&part).map_err(|e| ExecError::io(&part, e))?;
        return Err(ExecError::new(format!(
            "the download is not the expected file (SHA-256 {got}); it was deleted"
        )));
    }
    mode(&part, 0o644)?;
    fs::File::open(&part)
        .and_then(|f| f.sync_all())
        .and_then(|()| fs::rename(&part, &file))
        .map_err(|e| ExecError::io(&part, e))?;
    runner.sync_dir(dir)?;
    Ok(true)
}

/// Is the file at `path` still `model`? Asked before each start of the server: `/persist` is
/// not covered by the verified image, so whoever was root once could have left another file, or
/// the right one where a user can change it after this look.
pub fn check_model(path: &Path, model: &Model, owner: u32) -> Result<(), ExecError> {
    let wrong = |why: String| {
        let what = path.display();
        ExecError::new(format!(
            "{what} {why}: delete it and run `run0 aios ask --get-model`"
        ))
    };
    let meta = fs::symlink_metadata(path).map_err(|e| ExecError::io(path, e))?;
    if !meta.is_file() || meta.uid() != owner || meta.mode() & 0o022 != 0 {
        return Err(wrong("is not a file that only root can change".into()));
    }
    match sha256_file(path)? {
        got if got == model.sha256 => Ok(()),
        got => Err(wrong(format!("is not the expected file (SHA-256 {got})"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aios_exec::{sha256_hex, FakeRunner, Output};
    use tempfile::TempDir;

    fn small() -> Model {
        Model {
            url: "https://example.org/m",
            sha256: Box::leak(sha256_hex(b"model").into_boxed_str()),
            bytes: 5,
        }
    }

    fn printing(text: &str) -> FakeRunner {
        let mut fake = FakeRunner::new();
        fake.respond(&["curl"], Output::ok(text));
        fake
    }

    #[test]
    fn a_file_that_was_swapped_or_that_a_user_can_change_is_not_the_model() {
        let d = TempDir::new().unwrap();
        let path = d.path().join(FILE);
        let me = fs::metadata(d.path()).unwrap().uid();
        let why = |path: &Path, owner| match check_model(path, &small(), owner) {
            Ok(()) => String::new(),
            Err(e) => e.to_string(),
        };
        fs::write(&path, "model").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(why(&path, me), "");
        assert!(why(&path, me + 1).contains("only root can change"));
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(why(&link, me).contains("only root can change"));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o664)).unwrap();
        assert!(why(&path, me).contains("only root can change"));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&path, "modem").unwrap();
        let swapped = why(&path, me);
        assert!(swapped.contains("is not the expected file") && swapped.contains("--get-model"));
        assert!(!why(&d.path().join("none"), me).is_empty());
    }

    #[test]
    fn a_checked_file_gets_the_name_and_is_not_fetched_twice() {
        let d = TempDir::new().unwrap();
        let dir = d.path().join("models");
        let fake = printing("model");
        assert_eq!(get_model(&fake, &dir, &small()), Ok(true));
        assert_eq!(fs::read(dir.join(FILE)).unwrap(), b"model");
        assert!(!dir.join(PART).exists());
        assert_eq!(get_model(&fake, &dir, &small()), Ok(false));
        assert_eq!(
            fake.calls()
                .iter()
                .filter(|c| c.starts_with("curl -q "))
                .count(),
            1
        );
    }

    #[test]
    fn a_wrong_file_is_deleted_and_the_old_one_stays() {
        let d = TempDir::new().unwrap();
        fs::write(d.path().join(FILE), "older").unwrap();
        let fake = printing("m0del");
        let e = get_model(&fake, d.path(), &small()).unwrap_err();
        assert!(e.to_string().contains("not the expected file"), "{e}");
        assert!(!d.path().join(PART).exists());
        assert_eq!(fs::read(d.path().join(FILE)).unwrap(), b"older");
    }

    #[test]
    fn an_interrupted_download_keeps_what_it_has() {
        let d = TempDir::new().unwrap();
        fs::write(d.path().join(PART), "mod").unwrap();
        let mut fake = FakeRunner::new();
        fake.respond(
            &["curl"],
            Output {
                stdout: b"e".to_vec(),
                ..Output::failed(56, "")
            },
        );
        assert!(get_model(&fake, d.path(), &small()).is_err());
        assert_eq!(fs::read(d.path().join(PART)).unwrap(), b"mode");
        let rest = printing("l");
        assert_eq!(get_model(&rest, d.path(), &small()), Ok(true));
        assert!(
            rest.calls()[0].contains("--max-filesize 1 ")
                && rest.calls()[0].contains("--continue-at 4 "),
            "{:?}",
            rest.calls()
        );
        // One that broke off after its last byte asks for no more.
        fs::write(d.path().join(FILE), "older").unwrap();
        fs::write(d.path().join(PART), "model").unwrap();
        fake.fail_on(&["curl"]);
        assert_eq!(get_model(&fake, d.path(), &small()), Ok(true));
    }
}
