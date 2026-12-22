use super::loader::sign_file;
use super::{mkdir, Mode, Run};
use crate::{btrfs, ops, parse_df_avail, run_ok, Cmd, ExecError};
use aios_gen::{Flavor, UkiName};
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Where UKIs are built, as seen inside the candidate.
const BUILD_DIR: &str = "/var/tmp/aios";

/// How mkinitcpio runs (code scanning alerts #107, #112): in a mount namespace of its own,
/// whose `/etc` holds only copies of the files named here. mkinitcpio's hooks take much more
/// from `/etc` when it is there: drop-ins and units (`systemd/system`), `fstab.initramfs`,
/// `crypttab`, `udev/hwdb.bin`, and whatever a later version adds. A manifest file among them
/// would act in the initramfs, before the root is unlocked and with the TPM able to unseal
/// it. The files here are aios's own (`vconsole.conf`, without which the passphrase prompt
/// would fall back to the US keymap, and the accounts), the packages' (`ld.so.cache`,
/// `os-release`), or checked by aios-manifest (`mkinitcpio.conf`, `modprobe.d`). `cp` fails
/// the build when one is missing. They are staged in [`BUILD_DIR`]: a candidate has no `/mnt`.
/// The namespace ends with mkinitcpio; nothing is left to unmount.
const MKINITCPIO_SCRIPT: &str = "mkdir -p /var/tmp/aios/etc \
                                 && mount -t tmpfs -o nosuid,nodev,noexec,mode=0755 aios-etc /var/tmp/aios/etc \
                                 && cd /etc \
                                 && cp -a mkinitcpio.conf modprobe.d vconsole.conf passwd group \
                                 nsswitch.conf ld.so.cache os-release /var/tmp/aios/etc \
                                 && mount -o remount,bind,ro /var/tmp/aios/etc \
                                 && mount --bind /var/tmp/aios/etc /etc \
                                 && cd / \
                                 && exec mkinitcpio \"$@\"";

/// One kernel the `uki` step builds for.
struct Kernel {
    /// Its `/usr/lib/modules` directory name.
    version: String,
    flavor: Flavor,
}

impl Kernel {
    /// The initramfs mkinitcpio builds for it, as seen inside the candidate.
    fn initrd(&self) -> String {
        format!("{BUILD_DIR}/initramfs-{}.img", self.flavor.token())
    }
}

impl Run<'_> {
    /// Spec §4.3 step 8, for the default kernel (`cachyos`) and the fallback (`lts`): an
    /// initramfs (microcode comes from mkinitcpio's `microcode` hook) and a UKI, with the
    /// cmdline that carries the image's root hash (`write_cmdline`).
    /// Every initramfs is built before the PCR key is bound: mkinitcpio sources its
    /// configuration and hooks as shell, so nothing it runs finds the key in the candidate
    /// (code scanning alert #92). Only then are the UKIs built, with the key bound read-only
    /// into the candidate and unbound again right after, also when a build fails (spec
    /// 2026-12-18 §3.3).
    pub(super) fn uki(&mut self) -> Result<(), ExecError> {
        mkdir(&self.build_dir())?;
        self.write_cmdline()?;
        let kernels = self.kernels()?;
        for kernel in &kernels {
            let initrd = kernel.initrd();
            self.chroot(
                &[
                    "unshare",
                    "--mount",
                    "--propagation",
                    "private",
                    "sh",
                    "-c",
                    MKINITCPIO_SCRIPT,
                    "mkinitcpio",
                    "-k",
                    &kernel.version,
                    "-g",
                    &initrd,
                ],
                &[],
            )?;
        }
        self.bind_pcr_key()?;
        let built = self.build_ukis(&kernels);
        let unbound = self.unbind_pcr_key();
        built.and(unbound)
    }

    /// The UKIs' cmdline, `BUILD_DIR/cmdline`: the candidate's `/etc/kernel/cmdline` plus
    /// `aios.usrhash=<root hash>` (verified boot spec 2026-12-18 §4.2). The rendered file
    /// can't carry the hash: it sits inside the hashed image.
    fn write_cmdline(&self) -> Result<(), ExecError> {
        let hash = self
            .usrhash
            .as_deref()
            .ok_or_else(|| ExecError::new("internal error: the image step left no root hash"))?;
        let rendered = self.ctx.layout.cand.join("etc/kernel/cmdline");
        let base = fs::read_to_string(&rendered).map_err(|e| ExecError::io(&rendered, e))?;
        let path = self.build_dir().join("cmdline");
        let line = format!("{} aios.usrhash={hash}\n", base.trim_end());
        fs::write(&path, line).map_err(|e| ExecError::io(&path, e))
    }

    /// Where ukify finds the PCR key in the candidate: a bind of the unlocked keys' `pcr/`,
    /// a tmpfs, over the candidate's on-disk directory, so the key never reaches a disk.
    fn pcr_key_mount(&self) -> PathBuf {
        self.build_dir().join("keys")
    }

    fn bind_pcr_key(&mut self) -> Result<(), ExecError> {
        let target = self.pcr_key_mount();
        mkdir(&target)?;
        btrfs::bind(self.ctx.runner, &self.ctx.keys.join("pcr"), &target)?;
        self.pcr_bound = true;
        let ro = Cmd::new("mount")
            .args(["-o", "remount,bind,ro"])
            .arg_path(&target);
        run_ok(self.ctx.runner, &ro).map(drop)
    }

    pub(super) fn unbind_pcr_key(&mut self) -> Result<(), ExecError> {
        btrfs::umount(self.ctx.runner, &self.pcr_key_mount())?;
        self.pcr_bound = false;
        Ok(())
    }

    /// The default kernel and the fallback, each with the one module directory whose
    /// `pkgbase` names it.
    fn kernels(&self) -> Result<Vec<Kernel>, ExecError> {
        let (l, m) = (self.ctx.layout, self.ctx.manifest);
        let versions = module_versions(&l.cand.join("usr/lib/modules"))?;
        let kernels = std::iter::once((&m.kernel.default, Flavor::Main))
            .chain(m.kernel.fallback.iter().map(|k| (k, Flavor::Fallback)));
        kernels
            .map(|(kernel, flavor)| {
                let version = match versions.get(kernel.as_str()).map(Vec::as_slice) {
                    Some([only]) => only.clone(),
                    Some(several) if several.len() > 1 => {
                        return Err(ExecError(format!(
                            "several module directories for {kernel}: {}",
                            several.join(", ")
                        )))
                    }
                    _ => {
                        return Err(ExecError(format!(
                            "no /usr/lib/modules/*/pkgbase names {kernel}"
                        )))
                    }
                };
                Ok(Kernel { version, flavor })
            })
            .collect()
    }

    /// The UKIs carry a PCR 11 signature for the `enter-initrd` phase only (spec
    /// 2026-12-18 §3.3, code scanning alerts #57 and #67): a TPM policy bound to the key
    /// unseals only before switch-root, never for the running system.
    fn build_ukis(&mut self, kernels: &[Kernel]) -> Result<(), ExecError> {
        for kernel in kernels {
            let name = UkiName::fresh(self.gen, kernel.flavor);
            self.chroot(
                &[
                    "ukify",
                    "build",
                    &format!("--linux=/usr/lib/modules/{}/vmlinuz", kernel.version),
                    &format!("--initrd={}", kernel.initrd()),
                    &format!("--cmdline=@{BUILD_DIR}/cmdline"),
                    "--os-release=@/usr/lib/os-release",
                    &format!("--pcr-private-key={BUILD_DIR}/keys/tpm2-pcr-private-key.pem"),
                    &format!("--pcr-public-key={BUILD_DIR}/keys/tpm2-pcr-public-key.pem"),
                    "--phases=enter-initrd",
                    &format!("--output={BUILD_DIR}/{}", name.entry_id()),
                ],
                &[],
            )?;
            self.ukis.push(name);
        }
        Ok(())
    }

    pub(super) fn build_dir(&self) -> PathBuf {
        self.ctx.layout.cand.join(BUILD_DIR.trim_start_matches('/'))
    }

    /// Host path of a UKI built in the candidate.
    pub(super) fn built_uki(&self, name: &UkiName) -> PathBuf {
        self.build_dir().join(name.entry_id())
    }

    /// Sign the UKIs, and (apply) systemd-boot where the ESP's copy needs replacing, on the
    /// host with the unlocked Secure Boot keys, bound over `layout.sbctl` for the duration
    /// only (spec §4.3 step 9, spec 2026-12-18 §3.3). Each signature is checked: a file
    /// that didn't get one fails the step, before anything reaches the ESP. The installer
    /// puts systemd-boot on the ESP itself, after bootstrap.
    pub(super) fn sign(&mut self) -> Result<(), ExecError> {
        let l = self.ctx.layout;
        mkdir(&l.sbctl)?;
        btrfs::bind(self.ctx.runner, &self.ctx.keys.join("sbctl"), &l.sbctl)?;
        self.sbctl_bound = true;
        let ukis = self
            .ukis
            .iter()
            .try_for_each(|name| sign_file(self.ctx.runner, &self.built_uki(name)));
        let signed = ukis.and_then(|()| match self.ctx.mode {
            Mode::Apply { .. } => self.sign_loader(),
            Mode::Bootstrap => Ok(()),
        });
        let unbound = self.unbind_sbctl();
        signed.and(unbound)
    }

    pub(super) fn unbind_sbctl(&mut self) -> Result<(), ExecError> {
        btrfs::umount(self.ctx.runner, &self.ctx.layout.sbctl)?;
        self.sbctl_bound = false;
        Ok(())
    }

    /// The ESP needs 1.2 × the size of the new UKIs (and systemd-boot copies) free. If it doesn't have it, delete old
    /// generations (`gc`, keep 5) and check again (spec §4.3 step 10).
    pub(super) fn esp_space(&mut self) -> Result<(), ExecError> {
        let l = self.ctx.layout;
        remove_stale_copies(&l.uki_dir())?;
        let mut total = 0;
        let ukis = self.ukis.iter().map(|name| self.built_uki(name));
        let loaders = self.loader.iter().map(|_| self.built_loader());
        for path in ukis.chain(loaders) {
            total += fs::metadata(&path)
                .map_err(|e| ExecError::io(&path, e))?
                .len();
        }
        let need = (total * 6).div_ceil(5);
        let mut free = self.esp_free()?;
        if free < need {
            eprintln!("aios: the ESP has {free} bytes free and needs {need}: running gc");
            let mode = match self.ctx.mode {
                Mode::Apply { .. } => ops::GcMode::Running,
                Mode::Bootstrap => ops::GcMode::Bootstrap,
            };
            ops::gc_mounted(self.ctx.runner, l, 5, mode)?;
            free = self.esp_free()?;
        }
        if free < need {
            return Err(ExecError(format!(
                "{} has {free} bytes free, the new UKIs need {need}",
                l.esp.display()
            )));
        }
        Ok(())
    }

    fn esp_free(&self) -> Result<u64, ExecError> {
        let cmd = Cmd::new("df")
            .args(["--output=avail", "-B1"])
            .arg_path(&self.ctx.layout.esp);
        let out = run_ok(self.ctx.runner, &cmd)?;
        parse_df_avail(&out.stdout_text())
            .ok_or_else(|| ExecError(format!("`{cmd}` printed no free space")))
    }
}

/// `pkgbase` -> module directory names, from `/usr/lib/modules/*/pkgbase`.
fn module_versions(dir: &Path) -> Result<BTreeMap<String, Vec<String>>, ExecError> {
    let mut versions: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let entries = fs::read_dir(dir).map_err(|e| ExecError::io(dir, e))?;
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for name in names {
        let pkgbase = dir.join(&name).join("pkgbase");
        match fs::read_to_string(&pkgbase) {
            Ok(text) => versions
                .entry(text.trim().to_string())
                .or_default()
                .push(name),
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
            Err(e) => return Err(ExecError::io(&pkgbase, e)),
        }
    }
    Ok(versions)
}

/// Delete `aios-gen-*.efi.tmp` copies an interrupted finalize left on the ESP.
fn remove_stale_copies(dir: &Path) -> Result<(), ExecError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(ExecError::io(dir, e)),
    };
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("aios-gen-") && name.ends_with(".efi.tmp") {
            let path = entry.path();
            fs::remove_file(&path).map_err(|e| ExecError::io(&path, e))?;
        }
    }
    Ok(())
}
