use crate::RenderCtx;
use aios_manifest::{Lockdown, Manifest};

/// Kernel command line baked into every UKI (`/etc/kernel/cmdline`, spec §3 step 3).
///
/// One line: the AIOS root/usr tokens, the hardening tokens, `lockdown=integrity` when
/// enabled, then `kernel.extra_cmdline`. Tokens are joined by single spaces.
///
/// `/usr` is the generation's EROFS image, which the initrd opens with dm-verity as
/// `aios-usr` (verified boot spec 2026-12-18 §4.2, §4.3). Its root hash is not here: this
/// file sits inside the hashed image, so `uki` appends `aios.usrhash=` to the UKI's copy.
pub fn cmdline(m: &Manifest, ctx: &RenderCtx) -> String {
    let mut tokens: Vec<String> = vec![
        format!("rd.luks.name={}=aios", ctx.luks_uuid),
        "root=/dev/mapper/aios".to_string(),
        "rootflags=subvol=@root-live,compress=zstd".to_string(),
        "rw".to_string(),
        "mount.usr=/dev/mapper/aios-usr".to_string(),
        "mount.usrfstype=erofs".to_string(),
        // systemd-fstab-generator turns x-systemd.device-timeout= into a JobRunningTimeoutSec
        // drop-in for the device unit. systemd-cryptsetup-generator gives only
        // /dev/mapper/aios an endless timeout, so without `0` sysusr-usr.mount would give up
        // on /dev/mapper/aios-usr 90 s into the boot, while the user may still be typing the
        // LUKS passphrase or TPM PIN.
        "mount.usrflags=ro,x-systemd.device-timeout=0".to_string(),
        format!("aios.gen={}", ctx.gen),
    ];
    tokens.extend(ctx.hardening_cmdline.split_whitespace().map(str::to_string));
    if m.kernel.lockdown == Lockdown::Integrity {
        tokens.push("lockdown=integrity".to_string());
    }
    tokens.extend(
        m.kernel
            .extra_cmdline
            .iter()
            .flat_map(|entry| entry.split_whitespace())
            .map(str::to_string),
    );
    format!("{}\n", tokens.join(" "))
}
