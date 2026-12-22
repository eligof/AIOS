use super::{mkdir, Run};
use crate::{run_ok, Cmd, CommandRunner, ExecError};
use serde::Deserialize;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// systemd-boot as the systemd package ships it, unsigned.
const SOURCE: &str = "usr/lib/systemd/boot/efi/systemd-bootx64.efi";

/// Where `bootctl install` put it on the ESP. The fallback path comes first: the firmware's
/// boot entry names the other one, which is replaced only once this one is on disk.
const TARGETS: [&str; 2] = ["EFI/BOOT/BOOTX64.EFI", "EFI/systemd/systemd-bootx64.efi"];

/// One file of `sbctl verify --json`.
#[derive(Deserialize)]
struct Verified {
    /// 1: signed with the key in sbctl's directory. 0: not. -1: no such file.
    is_signed: i64,
}

/// `path` carries a valid signature by the Secure Boot key bound over sbctl's directory.
/// `sbctl verify` exits 0 for an unsigned file as well, so only its JSON tells. Without
/// `--disable-landlock` sbctl may read only the ESP and the files in its database, and
/// answers `null` for any other, as it does for a file that is no EFI binary.
pub(super) fn verify_signed(runner: &dyn CommandRunner, path: &Path) -> Result<(), ExecError> {
    let cmd = Cmd::new("sbctl")
        .args(["--disable-landlock", "verify", "--json"])
        .arg_path(path);
    let out = run_ok(runner, &cmd)?;
    let files: Option<Vec<Verified>> =
        serde_json::from_slice(&out.stdout).map_err(|e| ExecError(format!("`{cmd}`: {e}")))?;
    match files.as_deref() {
        Some([Verified { is_signed: 1 }]) => Ok(()),
        _ => Err(ExecError(format!(
            "{} is not signed with the Secure Boot key",
            path.display()
        ))),
    }
}

/// `sbctl sign PATH`, then [`verify_signed`].
pub(super) fn sign_file(runner: &dyn CommandRunner, path: &Path) -> Result<(), ExecError> {
    run_ok(runner, &Cmd::new("sbctl").arg("sign").arg_path(path))?;
    verify_signed(runner, path)
}

/// The version systemd-boot carries (`#### LoaderInfo: systemd-boot 262.3-1-arch ####`,
/// what `bootctl update` compares too), package release included. `None`: not systemd-boot.
fn version(binary: &[u8]) -> Option<&[u8]> {
    const START: &[u8] = b"#### LoaderInfo: systemd-boot ";
    const END: &[u8] = b" ####";
    let at = binary.windows(START.len()).position(|w| w == START)? + START.len();
    let rest = &binary[at..];
    let len = rest.windows(END.len()).position(|w| w == END)?;
    Some(&rest[..len])
}

impl Run<'_> {
    /// systemd-boot on the ESP follows the candidate's systemd package (base ISO spec §4.3
    /// step 9): each copy with another version, or without our valid signature, is to be
    /// replaced by the candidate's, signed here. The keys must be bound. A missing
    /// main copy is put back. A file that isn't systemd-boot (another system's fallback
    /// loader) is left alone, as `bootctl update` does, and so is a missing fallback. PCR 7 stays the same: it measures the key, not the binary.
    pub(super) fn sign_loader(&mut self) -> Result<(), ExecError> {
        let (runner, l) = (self.ctx.runner, self.ctx.layout);
        let source = l.cand.join(SOURCE);
        let new = fs::read(&source).map_err(|e| ExecError::io(&source, e))?;
        let new_version = version(&new)
            .ok_or_else(|| ExecError(format!("{} is not systemd-boot", source.display())))?;
        let mut stale = Vec::new();
        for target in TARGETS.map(|t| l.esp.join(t)) {
            remove_if_there(&tmp_name(&target))?;
            let main = target.ends_with(TARGETS[1]);
            let old = match fs::read(&target) {
                Ok(old) => old,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    if main {
                        stale.push(target);
                    }
                    continue;
                }
                Err(e) => return Err(ExecError::io(&target, e)),
            };
            match version(&old) {
                Some(v) if v == new_version && verify_signed(runner, &target).is_ok() => {}
                Some(_) => stale.push(target),
                None if main => self.notices.push(format!(
                    "{} is not systemd-boot, so aios does not update it",
                    target.display()
                )),
                None => {}
            }
        }
        if !stale.is_empty() {
            let signed = self.built_loader();
            mkdir(&self.build_dir())?;
            fs::write(&signed, &new).map_err(|e| ExecError::io(&signed, e))?;
            sign_file(runner, &signed)?;
        }
        self.loader = stale;
        Ok(())
    }

    /// Host path of the signed systemd-boot.
    pub(super) fn built_loader(&self) -> PathBuf {
        self.build_dir().join("systemd-bootx64.efi")
    }
}

/// `<path>.tmp`, which neither the firmware nor systemd-boot starts.
pub(super) fn tmp_name(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".tmp");
    name.into()
}

fn remove_if_there(path: &Path) -> Result<(), ExecError> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(ExecError::io(path, e)),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FakeRunner, Output};

    #[test]
    fn the_version_includes_the_package_release() {
        let binary = b"MZ\0\0#### LoaderInfo: systemd-boot 262.3-1-arch ####\0rest ####";
        assert_eq!(version(binary), Some(&b"262.3-1-arch"[..]));
        for other in [
            &b""[..],
            b"MZ grub",
            b"#### LoaderInfo: refind 1 ####",
            b"#### LoaderInfo: systemd-boot 262",
        ] {
            assert_eq!(version(other), None);
        }
    }

    /// What sbctl 0.18 printed for each kind of file.
    #[test]
    fn only_a_file_sbctl_calls_signed_passes() {
        let verify = |out: Output| {
            let mut r = FakeRunner::new();
            r.respond(&["sbctl"], out);
            let result = verify_signed(&r, Path::new("/x.efi"));
            assert_eq!(r.calls(), ["sbctl --disable-landlock verify --json /x.efi"]);
            result
        };
        let one = |n: i32| Output::ok(format!(r#"[{{"file_name":"/x.efi","is_signed":{n}}}]"#));
        assert!(verify(one(1)).is_ok());
        for bad in [
            one(0),
            one(-1),
            Output::ok("null\n"),
            Output::ok("[]"),
            Output::ok(""),
            Output::ok(r#"[{"is_signed":1},{"is_signed":0}]"#),
            Output::failed(1, "incorrect digest"),
        ] {
            assert!(verify(bad).is_err());
        }
    }
}
