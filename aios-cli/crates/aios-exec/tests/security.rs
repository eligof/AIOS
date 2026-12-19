mod common;

use aios_exec::ops::{secureboot_enroll, secureboot_ready, tpm_enroll, tpm_target};
use aios_exec::Output;
use common::{write, Fixture, LUKS_UUID};
use common::{PCR_EC_P256, PCR_EC_P384, PCR_ED25519, PCR_RSA2048, PCR_RSA3072};
use common::{PCR_RSA3072_E3, PCR_RSA_PSS};
use std::path::{Path, PathBuf};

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

/// TPM2_TestParms' answers: success, and TPM_RC_VALUE for parameter 1 (the key size or
/// curve), in hex as the fake runner takes them.
const TPM_CAN: &str = "80010000000a00000000";
const TPM_CANNOT: &str = "80010000000a000002c4";

/// TPM2_TestParms for RSA 3072 and for EC P-384, in hex as the fake runner records them.
const TEST_RSA3072: &str = "8001000000160000018a0001001000100c0000000000";
const TEST_EC_P384: &str = "8001000000140000018a00230010001000040010";

fn tpm_says(fx: &mut Fixture, response: &str) {
    fx.runner.respond(&["tpm"], Output::ok(response));
}

/// The PCR public key `pem` where the unlocked keystore has it.
fn pcr_key(fx: &Fixture, pem: &str) -> PathBuf {
    let path = fx.layout.keys.join("pcr/tpm2-pcr-public-key.pem");
    write(&path, pem, 0o600);
    path
}

const CRYPTENROLL: &str = "systemd-cryptenroll --tpm2-device=auto --tpm2-with-pin=yes \
--tpm2-pcrs=7 --tpm2-public-key={keys}/pcr/tpm2-pcr-public-key.pem --tpm2-public-key-pcrs=11 \
--wipe-slot=tpm2";

/// Code scanning alerts #57 and #67: the TPM unseals for a UKI that Secure Boot accepts
/// (PCR 7) and that carries a PCR 11 signature from the keystore's PCR key, which only
/// covers the initrd phase. The public key comes from the unlocked keystore. Code scanning
/// alert #88: first the TPM is asked whether it can load that key, an RSA 3072 one.
#[test]
fn tpm_enroll_binds_pcr7_and_the_signed_pcr11_policy_with_a_pin() {
    let mut fx = Fixture::booted();
    sbctl_says(&mut fx, ENFORCING);
    tpm_says(&mut fx, TPM_CAN);
    let device = tpm_target(&fx.runner, &fx.layout).unwrap();
    assert_eq!(device, format!("/dev/disk/by-uuid/{LUKS_UUID}"));
    let key = pcr_key(&fx, PCR_RSA3072);
    let message = tpm_enroll(&fx.runner, &fx.layout, &device, &key).unwrap();
    // Code scanning alert #70: what aios prints carries no identifier of the disk.
    assert!(!message.contains(LUKS_UUID), "{message}");
    assert!(
        message.starts_with("TPM2 + PIN enrolled for the LUKS volume"),
        "{message}"
    );
    assert_eq!(
        fx.calls(),
        [
            "sbctl status --json".to_string(),
            format!("tpm {{tpm}} {TEST_RSA3072}"),
            format!("{CRYPTENROLL} /dev/disk/by-uuid/{LUKS_UUID}"),
        ]
    );
    assert!(
        fx.runner.commands()[2].interactive,
        "systemd-cryptenroll prompts for the passphrase and the PIN"
    );
}

/// Code scanning alert #88: on a TPM that cannot load RSA 3072, the installer makes an EC
/// P-384 key.
#[test]
fn tpm_enroll_takes_an_ec_p384_key() {
    let mut fx = Fixture::booted();
    tpm_says(&mut fx, TPM_CAN);
    let key = pcr_key(&fx, PCR_EC_P384);
    tpm_enroll(&fx.runner, &fx.layout, "/dev/sda2", &key).unwrap();
    assert_eq!(
        fx.calls(),
        [
            format!("tpm {{tpm}} {TEST_EC_P384}"),
            format!("{CRYPTENROLL} /dev/sda2"),
        ]
    );
}

/// Code scanning alert #88: a TPM that cannot load the key could never release the disk
/// key with it, so the disk is not bound to it.
#[test]
fn tpm_enroll_refuses_a_tpm_that_cannot_load_the_key() {
    for (pem, test, parms) in [
        (PCR_RSA3072, TEST_RSA3072, "RSA 3072"),
        (PCR_EC_P384, TEST_EC_P384, "EC P-384"),
    ] {
        let mut fx = Fixture::booted();
        tpm_says(&mut fx, TPM_CANNOT);
        let key = pcr_key(&fx, pem);
        let err = tpm_enroll(&fx.runner, &fx.layout, "/dev/sda2", &key).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "this machine's TPM cannot load the PCR policy key ({parms}; TPM2_TestParms \
answered 0x2c4), as it would at every unlock: TPM enrollment refused, and the disk unlocks \
with its passphrase"
            )
        );
        assert_eq!(fx.calls(), [format!("tpm {{tpm}} {test}")]);
    }
}

/// Code scanning alert #88: a system installed before has an RSA 2048 key, below CNSA 1.0's
/// 3072. aios has no way to replace it, so the message says to reinstall.
#[test]
fn tpm_enroll_refuses_an_older_installs_rsa_2048_key_before_asking_the_tpm() {
    let mut fx = Fixture::booted();
    tpm_says(&mut fx, TPM_CAN);
    let key = pcr_key(&fx, PCR_RSA2048);
    let err = tpm_enroll(&fx.runner, &fx.layout, "/dev/sda2", &key).unwrap_err();
    assert_eq!(
        err.to_string(),
        "the PCR policy key is RSA 2048, too weak: aios binds the disk only to an RSA 3072 or \
EC P-384 key: TPM enrollment refused, and the disk's key slots are left as they are. An \
older installer made this key, and aios cannot replace it: reinstall AIOS for a stronger one"
    );
    assert!(fx.calls().is_empty(), "{:?}", fx.calls());
}

#[test]
fn tpm_enroll_refuses_keys_the_installer_does_not_make() {
    for (pem, why) in [
        (
            PCR_EC_P256,
            "an EC key on the curve 1.2.840.10045.3.1.7, not P-384",
        ),
        (PCR_RSA3072_E3, "an RSA key with the exponent 3, not 65537"),
        (
            PCR_RSA_PSS,
            "neither an RSA nor an EC key (algorithm 1.2.840.113549.1.1.10)",
        ),
        (
            PCR_ED25519,
            "neither an RSA nor an EC key (algorithm 1.3.101.112)",
        ),
        ("key\n", "not a PEM public key aios can read"),
        (
            "-----BEGIN PUBLIC KEY-----\nMIIB*\n-----END PUBLIC KEY-----\n",
            "not a PEM public key aios can read",
        ),
    ] {
        let mut fx = Fixture::booted();
        tpm_says(&mut fx, TPM_CAN);
        let key = pcr_key(&fx, pem);
        let err = tpm_enroll(&fx.runner, &fx.layout, "/dev/sda2", &key).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "the PCR policy key is {why}: TPM enrollment refused, and the disk's key \
slots are left as they are"
            )
        );
        assert!(fx.calls().is_empty(), "{:?}", fx.calls());
    }
}

#[test]
fn tpm_enroll_needs_a_tpm_that_answers() {
    let mut fx = Fixture::booted();
    fx.runner.fail_on(&["tpm"]);
    let key = pcr_key(&fx, PCR_RSA3072);
    let err = tpm_enroll(&fx.runner, &fx.layout, "/dev/sda2", &key).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!(
            "cannot ask the TPM whether it can load the PCR policy key: {}: injected failure",
            fx.layout.tpm.display()
        )
    );

    let mut fx = Fixture::booted();
    tpm_says(&mut fx, "8001000000");
    let key = pcr_key(&fx, PCR_RSA3072);
    let err = tpm_enroll(&fx.runner, &fx.layout, "/dev/sda2", &key).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!(
            "cannot ask the TPM whether it can load the PCR policy key: {}: not a TPM \
response: 8001000000",
            fx.layout.tpm.display()
        )
    );
    assert_eq!(fx.calls().len(), 1, "systemd-cryptenroll never runs");
}

#[test]
fn tpm_enroll_needs_the_pcr_public_key() {
    let fx = Fixture::booted();
    let key = fx.layout.keys.join("pcr/tpm2-pcr-public-key.pem");
    let err = tpm_enroll(&fx.runner, &fx.layout, "/dev/sda2", &key).unwrap_err();
    assert!(
        err.to_string().starts_with(&format!("{}: ", key.display())),
        "{err}"
    );
    assert!(fx.calls().is_empty());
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
