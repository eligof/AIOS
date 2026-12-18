use crate::{btrfs, luks_uuid_from_cmdline, run_ok, Cmd, CommandRunner, ExecError, Layout};
use serde::Deserialize;
use std::fs;
use std::path::Path;

/// The fields of `sbctl status --json` that aios reads.
#[derive(Deserialize)]
struct SbctlStatus {
    #[serde(default)]
    setup_mode: bool,
    #[serde(default)]
    secure_boot: bool,
}

fn sbctl_status(runner: &dyn CommandRunner) -> Result<SbctlStatus, ExecError> {
    let cmd = Cmd::new("sbctl").args(["status", "--json"]);
    let out = run_ok(runner, &cmd)?;
    serde_json::from_slice(&out.stdout).map_err(|e| ExecError(format!("`{cmd}`: {e}")))
}

/// Printed when the firmware is not in Setup Mode.
pub const SETUP_MODE_HELP: &str = "the firmware is not in Secure Boot Setup Mode, so keys \
cannot be enrolled. Reboot into the firmware setup, clear (reset) the Secure Boot keys to \
enter Setup Mode, boot AIOS again and re-run `aios secureboot enroll`";

/// `aios secureboot enroll`, before the keystore is unlocked: `Some(message)` when there is
/// nothing to do (Secure Boot is on), `None` in Setup Mode, where the keys can be enrolled;
/// otherwise an error explaining how to enter Setup Mode.
pub fn secureboot_ready(runner: &dyn CommandRunner) -> Result<Option<String>, ExecError> {
    let status = sbctl_status(runner)?;
    if status.secure_boot {
        return Ok(Some("Secure Boot is already enabled".to_string()));
    }
    if !status.setup_mode {
        return Err(ExecError::new(SETUP_MODE_HELP));
    }
    Ok(None)
}

/// `aios secureboot enroll`: enroll the keystore's keys (`keys/sbctl`, bound over
/// `layout.sbctl` for the duration) plus Microsoft's, which GPU option ROMs need.
pub fn secureboot_enroll(
    runner: &dyn CommandRunner,
    layout: &Layout,
    keys: &Path,
) -> Result<String, ExecError> {
    fs::create_dir_all(&layout.sbctl).map_err(|e| ExecError::io(&layout.sbctl, e))?;
    btrfs::bind(runner, &keys.join("sbctl"), &layout.sbctl)?;
    let enrolled = run_ok(
        runner,
        &Cmd::new("sbctl").args(["enroll-keys", "--microsoft"]),
    );
    let unbound = btrfs::umount(runner, &layout.sbctl);
    enrolled?;
    unbound?;
    Ok(
        "Secure Boot keys enrolled. Enable Secure Boot in the firmware if it is off, \
reboot, then run `aios tpm enroll`."
            .to_string(),
    )
}

/// `aios tpm enroll`, before the keystore is unlocked: the LUKS device to enroll, once
/// Secure Boot is enforcing (on and out of Setup Mode, so PCR 7 measures our keys).
pub fn tpm_target(runner: &dyn CommandRunner, layout: &Layout) -> Result<String, ExecError> {
    let status = sbctl_status(runner)?;
    if !status.secure_boot {
        return Err(ExecError::new(
            "Secure Boot is not enabled: run `aios secureboot enroll`, enable Secure Boot \
in the firmware, reboot and retry",
        ));
    }
    if status.setup_mode {
        return Err(ExecError::new(
            "the firmware is still in Secure Boot Setup Mode: run `aios secureboot enroll`, \
reboot and retry",
        ));
    }
    let cmdline = fs::read_to_string(&layout.proc_cmdline)
        .map_err(|e| ExecError::io(&layout.proc_cmdline, e))?;
    let uuid = luks_uuid_from_cmdline(&cmdline)
        .ok_or_else(|| ExecError::new("no rd.luks.name=<uuid>=aios on the kernel cmdline"))?;
    Ok(format!("/dev/disk/by-uuid/{uuid}"))
}

/// `aios tpm enroll`: bind `device` to TPM2 PCR 7, a PIN, and the PCR 11 policy signed by
/// the keystore's PCR key (spec 2026-12-18 §3.4, code scanning alerts #57 and #67). The TPM
/// then unseals only for a UKI Secure Boot accepts that carries our PCR signature, which
/// covers only the initrd phase: older UKIs without it, and the running system, cannot
/// unseal. `public_key` comes from the unlocked keystore, not a copy root could replace.
/// Interactive: `systemd-cryptenroll` asks for an existing passphrase and the new PIN. A
/// previous TPM2 slot is replaced (`--wipe-slot=tpm2`, applied after the new one is
/// enrolled); the passphrase and recovery key slots stay.
pub fn tpm_enroll(
    runner: &dyn CommandRunner,
    device: &str,
    public_key: &Path,
) -> Result<String, ExecError> {
    let cmd = Cmd::new("systemd-cryptenroll")
        .args(["--tpm2-device=auto", "--tpm2-with-pin=yes", "--tpm2-pcrs=7"])
        .arg(format!("--tpm2-public-key={}", public_key.display()))
        .args(["--tpm2-public-key-pcrs=11", "--wipe-slot=tpm2", device])
        .interactive();
    run_ok(runner, &cmd)?;
    // No disk identifier in what is printed (code scanning alert #70): there is one LUKS
    // volume, and its UUID needs no echo.
    Ok(
        "TPM2 + PIN enrolled for the LUKS volume; the passphrase and recovery key still work"
            .to_string(),
    )
}
