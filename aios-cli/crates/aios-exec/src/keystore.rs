//! The signing keystore (spec 2026-12-18 §3.1, code scanning alerts #57 and #67): the
//! Secure Boot keys (sbctl's directory) and the PCR policy signing key, as a tar stream in
//! a LUKS2 file that the signing passphrase unlocks. Runtime root can read the file but
//! cannot use what is in it; plaintext keys exist only in a tmpfs, while a command that
//! needs them runs.

use crate::{btrfs, run_ok, Cmd, CommandRunner, ExecError, Layout};
use std::fmt;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// The device-mapper name the keystore is opened under, only while tar reads or writes it.
pub const MAPPER: &str = "aios-keys";

/// The opened keystore: tar reads and writes the archive straight to it, no filesystem.
const DEVICE: &str = "/dev/mapper/aios-keys";

/// The keystore file's size: LUKS2's 16 MiB header plus room for the archive (a few KiB).
const STORE_BYTES: u64 = 32 << 20;

/// The files an unlocked keystore must hold: sbctl's signing key and certificate, and the
/// PCR policy key pair `ukify genkey` makes.
const KEY_FILES: [&str; 4] = [
    "sbctl/keys/db/db.key",
    "sbctl/keys/db/db.pem",
    "pcr/tpm2-pcr-private-key.pem",
    "pcr/tpm2-pcr-public-key.pem",
];

/// The signing passphrase. Its bytes reach cryptsetup only on standard input
/// (`--key-file=-`, read to the end, so no newline is added); it is zeroed when dropped
/// and never printed.
pub struct Passphrase(Vec<u8>);

impl Passphrase {
    pub fn new(bytes: Vec<u8>) -> Result<Passphrase, ExecError> {
        if bytes.is_empty() {
            return Err(ExecError::new("no signing passphrase"));
        }
        Ok(Passphrase(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Passphrase {
    fn drop(&mut self) {
        for b in self.0.iter_mut() {
            // SAFETY: `b` is a valid, aligned, exclusive reference into the buffer; the
            // volatile write keeps the compiler from dropping the zeroing as dead.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
    }
}

impl fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Passphrase(<redacted>)")
    }
}

/// `cryptsetup open [--readonly] --key-file=- STORE aios-keys`, the passphrase on stdin.
fn open(
    runner: &dyn CommandRunner,
    store: &Path,
    pass: &Passphrase,
    read_only: bool,
) -> Result<(), ExecError> {
    let mut cmd = Cmd::new("cryptsetup").arg("open");
    if read_only {
        cmd = cmd.arg("--readonly");
    }
    let cmd = cmd
        .arg("--key-file=-")
        .arg_path(store)
        .arg(MAPPER)
        .stdin(pass.as_bytes());
    run_ok(runner, &cmd).map(drop)
}

fn close(runner: &dyn CommandRunner) -> Result<(), ExecError> {
    run_ok(runner, &Cmd::new("cryptsetup").args(["close", MAPPER])).map(drop)
}

/// Seal `from` (holding `sbctl/` and `pcr/`) into a new keystore at `store`: a LUKS2 file
/// (argon2id) holding their tar stream. `store` must not exist; its directory is made 0700.
/// On failure the half-made file is removed. Used by the installer (`aios keys seal`).
pub fn seal(
    runner: &dyn CommandRunner,
    store: &Path,
    pass: &Passphrase,
    from: &Path,
) -> Result<(), ExecError> {
    if let Some(dir) = store.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| ExecError::io(dir, e))?;
    }
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(store)
        .and_then(|f| f.set_len(STORE_BYTES))
        .map_err(|e| ExecError::io(store, e))?;
    let sealed = format_and_write(runner, store, pass, from);
    if sealed.is_err() {
        let _ = fs::remove_file(store);
    }
    sealed
}

fn format_and_write(
    runner: &dyn CommandRunner,
    store: &Path,
    pass: &Passphrase,
    from: &Path,
) -> Result<(), ExecError> {
    let format = Cmd::new("cryptsetup")
        .args([
            "luksFormat",
            "--type",
            "luks2",
            "--pbkdf",
            "argon2id",
            "--batch-mode",
            "--key-file=-",
        ])
        .arg_path(store)
        .stdin(pass.as_bytes());
    run_ok(runner, &format)?;
    open(runner, store, pass, false)?;
    let tar = Cmd::new("tar")
        .args(["--create", &format!("--file={DEVICE}"), "-C"])
        .arg_path(from)
        .args(["--", "sbctl", "pcr"]);
    let written = run_ok(runner, &tar).map(drop);
    let closed = close(runner);
    written.and(closed)
}

/// The keys of an unlocked keystore, in a tmpfs at `layout.keys` that only this command's
/// mount namespace sees. Dropping it unmounts the tmpfs, which discards the keys.
pub struct Unlocked<'a> {
    runner: &'a dyn CommandRunner,
    dir: PathBuf,
}

impl Unlocked<'_> {
    /// The directory holding `sbctl/` and `pcr/`.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// sbctl's directory (`keys/`, `GUID`, `files.json`), to bind over `/var/lib/sbctl`.
    pub fn sbctl(&self) -> PathBuf {
        self.dir.join("sbctl")
    }

    pub fn pcr_private(&self) -> PathBuf {
        self.dir.join("pcr/tpm2-pcr-private-key.pem")
    }

    pub fn pcr_public(&self) -> PathBuf {
        self.dir.join("pcr/tpm2-pcr-public-key.pem")
    }
}

impl Drop for Unlocked<'_> {
    fn drop(&mut self) {
        if let Err(e) = btrfs::umount(self.runner, &self.dir) {
            eprintln!("aios: cannot unmount the unlocked keys: {e}");
        }
    }
}

/// Unlock `layout.keystore` with `pass` into a fresh tmpfs at `layout.keys`. The keystore
/// is opened read-only and closed again right after tar has read it. A mapping a crashed
/// command left open is closed first: it would leave the keys readable.
pub fn unlock<'a>(
    runner: &'a dyn CommandRunner,
    layout: &Layout,
    pass: &Passphrase,
) -> Result<Unlocked<'a>, ExecError> {
    if runner
        .run(&Cmd::new("cryptsetup").args(["status", MAPPER]))?
        .status
        == 0
    {
        close(runner)?;
    }
    let dir = &layout.keys;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| ExecError::io(dir, e))?;
    let tmpfs = Cmd::new("mount")
        .args([
            "-t",
            "tmpfs",
            "-o",
            "mode=0700,size=16m,nosuid,nodev,noexec",
            "tmpfs",
        ])
        .arg_path(dir);
    run_ok(runner, &tmpfs)?;
    let unlocked = Unlocked {
        runner,
        dir: dir.clone(),
    };
    open(runner, &layout.keystore, pass, true).map_err(|e| {
        ExecError(format!(
            "wrong signing passphrase, or the keystore {} cannot be opened: {e}",
            layout.keystore.display()
        ))
    })?;
    let tar = Cmd::new("tar")
        .args(["--extract", &format!("--file={DEVICE}"), "-C"])
        .arg_path(dir)
        .args([
            "--no-same-owner",
            "--no-overwrite-dir",
            "--",
            "sbctl",
            "pcr",
        ]);
    let extracted = run_ok(runner, &tar).map(drop);
    let closed = close(runner);
    extracted.and(closed)?;
    for rel in KEY_FILES {
        if !fs::symlink_metadata(dir.join(rel)).is_ok_and(|m| m.is_file()) {
            return Err(ExecError(format!("the keystore holds no {rel}")));
        }
    }
    Ok(unlocked)
}

/// `aios keys passwd`: cryptsetup asks for the old and the new signing passphrase.
pub fn change_passphrase(runner: &dyn CommandRunner, store: &Path) -> Result<(), ExecError> {
    let cmd = Cmd::new("cryptsetup")
        .args(["luksChangeKey", "--pbkdf", "argon2id"])
        .arg_path(store)
        .interactive();
    run_ok(runner, &cmd).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FakeRunner, Output};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    const PASS: &[u8] = b"correct horse";

    fn pass() -> Passphrase {
        Passphrase::new(PASS.to_vec()).unwrap()
    }

    /// A runner on which no stale keystore mapping is open.
    fn runner() -> FakeRunner {
        let mut r = FakeRunner::new();
        r.respond(&["cryptsetup", "status", MAPPER], Output::failed(4, ""));
        r
    }

    /// What the fake tar would have extracted: the key files `unlock` checks.
    fn keys_in(dir: &Path) {
        for rel in KEY_FILES {
            let p = dir.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "key").unwrap();
        }
    }

    fn assert_secret_only_on_stdin(r: &FakeRunner) {
        for c in r.commands() {
            assert!(
                !c.argv().any(|a| a.contains("correct horse")),
                "the passphrase is in argv: {c}"
            );
            if c.program == "cryptsetup" && c.args.iter().any(|a| a == "--key-file=-") {
                assert_eq!(c.stdin.as_deref(), Some(PASS), "{c}");
            }
        }
    }

    #[test]
    fn seal_formats_opens_writes_and_closes_with_the_passphrase_on_stdin_only() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("keys/signing.luks");
        let from = dir.path().join("from");
        let r = runner();
        seal(&r, &store, &pass(), &from).unwrap();
        let (s, f) = (store.display(), from.display());
        assert_eq!(
            r.calls(),
            [
                format!(
                    "cryptsetup luksFormat --type luks2 --pbkdf argon2id --batch-mode \
                     --key-file=- {s}"
                ),
                format!("cryptsetup open --key-file=- {s} aios-keys"),
                format!("tar --create --file=/dev/mapper/aios-keys -C {f} -- sbctl pcr"),
                "cryptsetup close aios-keys".to_string(),
            ]
        );
        assert_secret_only_on_stdin(&r);
        let meta = fs::metadata(&store).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(meta.len(), 32 << 20);
        assert_eq!(
            fs::metadata(store.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[test]
    fn a_failed_seal_closes_the_mapping_and_removes_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("signing.luks");
        let mut r = runner();
        r.fail_on(&["tar"]);
        let err = seal(&r, &store, &pass(), dir.path()).unwrap_err();
        assert!(err.to_string().contains("`tar --create"), "{err}");
        assert_eq!(r.calls().last().unwrap(), "cryptsetup close aios-keys");
        assert!(!store.exists());

        // A format that fails removes the file and opens nothing.
        let mut r = runner();
        r.fail_on(&["cryptsetup", "luksFormat"]);
        seal(&r, &store, &pass(), dir.path()).unwrap_err();
        assert_eq!(r.calls().len(), 1);
        assert!(!store.exists());
    }

    #[test]
    fn seal_refuses_an_existing_store_and_leaves_it_alone() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("signing.luks");
        fs::write(&store, "old").unwrap();
        let r = runner();
        seal(&r, &store, &pass(), dir.path()).unwrap_err();
        assert!(r.calls().is_empty());
        assert_eq!(fs::read_to_string(&store).unwrap(), "old");
    }

    #[test]
    fn unlock_mounts_a_private_tmpfs_opens_read_only_extracts_and_closes() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::under(dir.path());
        keys_in(&layout.keys);
        let r = runner();
        let unlocked = unlock(&r, &layout, &pass()).unwrap();
        let (k, s) = (layout.keys.display(), layout.keystore.display());
        assert_eq!(
            r.calls(),
            [
                "cryptsetup status aios-keys".to_string(),
                format!("mount -t tmpfs -o mode=0700,size=16m,nosuid,nodev,noexec tmpfs {k}"),
                format!("cryptsetup open --readonly --key-file=- {s} aios-keys"),
                format!(
                    "tar --extract --file=/dev/mapper/aios-keys -C {k} --no-same-owner \
                     --no-overwrite-dir -- sbctl pcr"
                ),
                "cryptsetup close aios-keys".to_string(),
            ]
        );
        assert_secret_only_on_stdin(&r);
        assert_eq!(unlocked.sbctl(), layout.keys.join("sbctl"));
        assert_eq!(
            unlocked.pcr_private(),
            layout.keys.join("pcr/tpm2-pcr-private-key.pem")
        );
        assert_eq!(
            unlocked.pcr_public(),
            layout.keys.join("pcr/tpm2-pcr-public-key.pem")
        );
        drop(unlocked);
        assert_eq!(r.calls().last().unwrap(), &format!("umount {k}"));
    }

    #[test]
    fn a_wrong_passphrase_unmounts_and_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::under(dir.path());
        let mut r = runner();
        r.fail_on(&["cryptsetup", "open"]);
        let err = unlock(&r, &layout, &pass()).err().unwrap();
        assert!(
            err.to_string().starts_with("wrong signing passphrase"),
            "{err}"
        );
        assert!(!r.calls().iter().any(|c| c.starts_with("tar")));
        assert_eq!(
            r.calls().last().unwrap(),
            &format!("umount {}", layout.keys.display())
        );
    }

    #[test]
    fn a_failed_extract_still_closes_and_unmounts() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::under(dir.path());
        let mut r = runner();
        r.fail_on(&["tar"]);
        unlock(&r, &layout, &pass()).err().unwrap();
        let calls = r.calls();
        assert_eq!(
            calls[calls.len() - 2..],
            [
                "cryptsetup close aios-keys".to_string(),
                format!("umount {}", layout.keys.display())
            ]
        );
    }

    #[test]
    fn a_stale_mapping_is_closed_first() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::under(dir.path());
        keys_in(&layout.keys);
        let mut r = FakeRunner::new();
        r.respond(&["cryptsetup", "status", MAPPER], Output::ok(""));
        let _unlocked = unlock(&r, &layout, &pass()).unwrap();
        assert_eq!(
            r.calls()[..2],
            [
                "cryptsetup status aios-keys".to_string(),
                "cryptsetup close aios-keys".to_string()
            ]
        );
    }

    #[test]
    fn a_keystore_missing_a_key_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::under(dir.path());
        keys_in(&layout.keys);
        fs::remove_file(layout.keys.join("pcr/tpm2-pcr-private-key.pem")).unwrap();
        let r = runner();
        let err = unlock(&r, &layout, &pass()).err().unwrap();
        assert_eq!(
            err.to_string(),
            "the keystore holds no pcr/tpm2-pcr-private-key.pem"
        );
        assert_eq!(
            r.calls().last().unwrap(),
            &format!("umount {}", layout.keys.display())
        );
    }

    #[test]
    fn change_passphrase_lets_cryptsetup_ask() {
        let r = runner();
        change_passphrase(&r, Path::new("/k/signing.luks")).unwrap();
        assert_eq!(
            r.calls(),
            ["cryptsetup luksChangeKey --pbkdf argon2id /k/signing.luks"]
        );
        assert!(r.commands()[0].interactive);
    }

    #[test]
    fn a_passphrase_is_never_empty_and_never_printed() {
        assert!(Passphrase::new(Vec::new()).is_err());
        let p = pass();
        assert_eq!(p.as_bytes(), PASS);
        assert_eq!(format!("{p:?}"), "Passphrase(<redacted>)");
    }
}
