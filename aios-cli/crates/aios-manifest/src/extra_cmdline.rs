//! What `kernel.extra_cmdline` may set (code scanning alert #114). The tokens end up in the
//! signed UKI, and the kernel is not their only reader: systemd acts on `systemd.*` and
//! `rd.*` names in the initramfs and after it (`rd.systemd.break=` opens a root shell before
//! the root is unlocked), a word the kernel does not know becomes an argument or an
//! environment variable of PID 1, everything after `--` is an argument of PID 1, and
//! `sysctl.*=` sets any sysctl. No list of refused names keeps up with that, so this is the
//! list of allowed ones: anything else is refused, `--` included.
//!
//! `installer/lib/config.sh` keeps the same two lists. `tests/cmdline-corpus.txt` holds
//! tokens both must judge alike.

/// Parameters allowed by their full name. Dotted names of drivers whose other parameters
/// matter to security (`usbcore.authorized_default` overrides usbguard) are here one by one.
const ALLOWED_CMDLINE_KEYS: &[&str] = &[
    // Console and boot output.
    "console",
    "consoleblank",
    "fbcon",
    "loglevel",
    "logo.nologo",
    "quiet",
    "splash",
    "vt.global_cursor_default",
    "systemd.show_status",
    "rd.systemd.show_status",
    "udev.log_level",
    "rd.udev.log_level",
    // Display.
    "nomodeset",
    "video",
    "nvidia.NVreg_DynamicPowerManagement",
    "nvidia.NVreg_EnableGpuFirmware",
    "nvidia.NVreg_PreserveVideoMemoryAllocations",
    // Power, firmware and platform quirks.
    "acpi_backlight",
    "acpi_osi",
    "acpi_sleep",
    "amd_pstate",
    "clocksource",
    "cpufreq.default_governor",
    "intel_idle.max_cstate",
    "intel_pstate",
    "mem_sleep_default",
    "nmi_watchdog",
    "nowatchdog",
    "pcie_aspm",
    "pcie_port_pm",
    "processor.max_cstate",
    "reboot",
    "tsc",
    "usbcore.autosuspend",
    // Scheduling and memory.
    "preempt",
    "threadirqs",
    "transparent_hugepage",
    // Waiting for slow disks.
    "rootdelay",
    "rootwait",
    // The e2e tests' switch: the generation reports itself unhealthy.
    "aios.test.fail_health",
];

/// Hardware drivers any of whose parameters may be set, as `<module>.<parameter>`.
const ALLOWED_CMDLINE_MODULES: &[&str] = &[
    "amdgpu",
    "ath10k_core",
    "ath11k",
    "ath12k",
    "atkbd",
    "btusb",
    "hid_apple",
    "i8042",
    "i915",
    "iwlmvm",
    "iwlwifi",
    "mt7921e",
    "nouveau",
    "nvidia_drm",
    "nvidia_modeset",
    "nvme",
    "nvme_core",
    "psmouse",
    "r8169",
    "radeon",
    "rtw88_core",
    "rtw88_pci",
    "rtw89_core",
    "rtw89_pci",
    "snd_hda_intel",
    "thinkpad_acpi",
    "xe",
];

/// Whether the manifest may put `token`, a single word, on the kernel command line. The
/// kernel and systemd treat `-` and `_` in a name alike.
pub(crate) fn is_allowed(token: &str) -> bool {
    let key = token.split_once('=').map_or(token, |(key, _)| key);
    let key = key.replace('-', "_");
    if ALLOWED_CMDLINE_KEYS.contains(&key.as_str()) {
        return true;
    }
    key.split_once('.').is_some_and(|(module, param)| {
        ALLOWED_CMDLINE_MODULES.contains(&module)
            && !param.is_empty()
            && param.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}
