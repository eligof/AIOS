mod common;

use aios_exec::ops::{secureboot_enroll, secureboot_ready, tpm_enroll, tpm_target};
use aios_exec::Output;
use common::{write, Fixture, LUKS_UUID};
use std::path::Path;

fn sbctl_says(fx: &mut Fixture, json: &str) {
    fx.runner
        .respond(&["sbctl", "status", "--json"], Output::ok(json));
}

const SETUP: &str =
    r#"{"installed":true,"guid":"x","setup_mode":true,"secure_boot":false,"vendors":[]}"#;
const ENFORCING: &str = r#"{"installed":true,"guid":"x","setup_mode":false,"secure_boot":true,"vendors":["microsoft"]}"#;
const USER_MODE_OFF: &str = r#"{"installed":true,"setup_mode":false,"secure_boot":false}"#;

#[test]
fn in_setup_mode_there_is_work_and_the_keystore_keys_are_enrolled() {
    let mut fx = Fixture::booted();
    sbctl_says(&mut fx, SETUP);
    assert_eq!(secureboot_ready(&fx.runner).unwrap(), None);
    let keys = Path::new("/run/k");
    let message = secureboot_enroll(&fx.runner, &fx.layout, keys).unwrap();
    assert!(
        message.starts_with("Secure Boot keys enrolled."),
        "{message}"
    );
    assert_eq!(
        fx.calls(),
        [
            "sbctl status --json",
            "mount --bind /run/k/sbctl {sbctl}",
            "sbctl enroll-keys --microsoft",
            "umount {sbctl}",
        ]
    );
}

#[test]
fn a_failed_enroll_still_unbinds_the_keys() {
    let mut fx = Fixture::booted();
    fx.runner.fail_on(&["sbctl", "enroll-keys"]);
    secureboot_enroll(&fx.runner, &fx.layout, Path::new("/run/k")).unwrap_err();
    assert_eq!(fx.calls().last().unwrap(), "umount {sbctl}");
}

#[test]
fn secure_boot_already_on_needs_no_keys() {
    let mut fx = Fixture::booted();
    sbctl_says(&mut fx, ENFORCING);
    assert_eq!(
        secureboot_ready(&fx.runner).unwrap().as_deref(),
        Some("Secure Boot is already enabled")
    );
    assert_eq!(fx.calls(), ["sbctl status --json"]);
}

#[test]
fn outside_setup_mode_explains_how_to_get_there() {
    let mut fx = Fixture::booted();
    sbctl_says(&mut fx, USER_MODE_OFF);
    let err = secureboot_ready(&fx.runner).unwrap_err();
    assert!(
        err.to_string().contains("not in Secure Boot Setup Mode"),
        "{err}"
    );
    assert_eq!(fx.calls(), ["sbctl status --json"]);
}

#[test]
fn unparsable_sbctl_output_is_an_error() {
    let mut fx = Fixture::booted();
    sbctl_says(&mut fx, "Installed: yes");
    let err = secureboot_ready(&fx.runner).unwrap_err();
    assert!(
        err.to_string().starts_with("`sbctl status --json`: "),
        "{err}"
    );
}

/// Code scanning alerts #57 and #67: the TPM unseals for a UKI that Secure Boot accepts
/// (PCR 7) and that carries a PCR 11 signature from the keystore's PCR key, which only
/// covers the initrd phase. The public key comes from the unlocked keystore.
#[test]
fn tpm_enroll_binds_pcr7_and_the_signed_pcr11_policy_with_a_pin() {
    let mut fx = Fixture::booted();
    sbctl_says(&mut fx, ENFORCING);
    let device = tpm_target(&fx.runner, &fx.layout).unwrap();
    assert_eq!(device, format!("/dev/disk/by-uuid/{LUKS_UUID}"));
    let message = tpm_enroll(&fx.runner, &device, Path::new("/run/k/pcr/pub.pem")).unwrap();
    // Code scanning alert #70: what aios prints carries no identifier of the disk.
    assert!(!message.contains(LUKS_UUID), "{message}");
    assert!(
        message.starts_with("TPM2 + PIN enrolled for the LUKS volume"),
        "{message}"
    );
    assert_eq!(
        fx.calls()[1],
        format!(
            "systemd-cryptenroll --tpm2-device=auto --tpm2-with-pin=yes --tpm2-pcrs=7 \
             --tpm2-public-key=/run/k/pcr/pub.pem --tpm2-public-key-pcrs=11 \
             --wipe-slot=tpm2 /dev/disk/by-uuid/{LUKS_UUID}"
        )
    );
    assert!(
        fx.runner.commands()[1].interactive,
        "systemd-cryptenroll prompts for the passphrase and the PIN"
    );
}

#[test]
fn tpm_enroll_refuses_setup_mode() {
    let mut fx = Fixture::booted();
    sbctl_says(
        &mut fx,
        r#"{"installed":true,"setup_mode":true,"secure_boot":true}"#,
    );
    let err = tpm_target(&fx.runner, &fx.layout).unwrap_err();
    assert!(
        err.to_string()
            .starts_with("the firmware is still in Secure Boot Setup Mode"),
        "{err}"
    );
    assert_eq!(fx.calls().len(), 1);
}

#[test]
fn tpm_enroll_needs_a_canonical_luks_uuid() {
    let mut fx = Fixture::booted();
    sbctl_says(&mut fx, ENFORCING);
    write(
        &fx.layout.proc_cmdline,
        "rd.luks.name=../../../dev/sda2=aios aios.gen=0007\n",
        0o644,
    );
    let err = tpm_target(&fx.runner, &fx.layout).unwrap_err();
    assert_eq!(
        err.to_string(),
        "no rd.luks.name=<uuid>=aios on the kernel cmdline"
    );
    assert_eq!(fx.calls().len(), 1, "systemd-cryptenroll never runs");
}

#[test]
fn tpm_enroll_needs_secure_boot() {
    let mut fx = Fixture::booted();
    sbctl_says(&mut fx, USER_MODE_OFF);
    let err = tpm_target(&fx.runner, &fx.layout).unwrap_err();
    assert!(
        err.to_string().starts_with("Secure Boot is not enabled"),
        "{err}"
    );
    assert_eq!(fx.calls().len(), 1);
}

#[test]
fn tpm_enroll_needs_the_luks_uuid_on_the_cmdline() {
    let mut fx = Fixture::booted();
    sbctl_says(&mut fx, ENFORCING);
    write(
        &fx.layout.proc_cmdline,
        "root=/dev/sda2 aios.gen=0007\n",
        0o644,
    );
    let err = tpm_target(&fx.runner, &fx.layout).unwrap_err();
    assert_eq!(
        err.to_string(),
        "no rd.luks.name=<uuid>=aios on the kernel cmdline"
    );
}
