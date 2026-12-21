//! The `Status` snapshot, `/run/aios-sentinel/state` and systemd readiness
//! (spec §10.1, §11.5, §12).

use std::path::Path;

use serde::Serialize;

/// Where the health check reads the daemon's own verdict (spec §11.5).
pub const STATE_PATH: &str = "/run/aios-sentinel/state";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Health {
    Ok,
    Degraded,
}

impl Health {
    pub fn as_str(self) -> &'static str {
        match self {
            Health::Ok => "ok",
            Health::Degraded => "degraded",
        }
    }
}

/// The `Status` reply (spec §10.1). Field names are camelCase, as varlink
/// interfaces conventionally use.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub version: String,
    pub health: Health,
    pub programs: Vec<String>,
    pub heartbeat_age_ms: u64,
    pub lockdown_active: bool,
    pub lockdown_counts: Vec<u64>,
    pub kernel_rules: usize,
    pub user_rules: usize,
    pub audit_rules: usize,
    pub generation: String,
    pub drops: u64,
    pub quarantines: usize,
    pub dns_monitor: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store_error: Option<String>,
    /// Why this daemon's trust is weaker than designed (S5 §1.1: it runs
    /// from overlayfs, where no exec earns the trust mark).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_warning: Option<String>,
}

/// Write `ok` or `degraded` where `aios-health.sh` looks (spec §11.5).
pub fn write_state(path: &Path, h: Health) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, h.as_str())
}

/// The login gate (code scanning alert #110): a `pam_access` rule file,
/// linked as `/etc/security/access.d/aios-sentinel.conf`, that `tmpfiles.d`
/// makes at every boot refusing every user but root. The daemon opens it once
/// it runs with its LSM programs attached (`ok`), or when the configuration
/// turns Sentinel off; a daemon that never starts, or comes up `degraded`,
/// enforcing nothing, leaves it shut. Root still logs in to repair.
pub const LOGIN_GATE: &str = "/run/aios/sentinel-access.conf";

/// The gate shut: every user but root is refused.
pub const LOGIN_REFUSED: &str = "-:ALL EXCEPT root:ALL\n";

/// The gate open: no rule.
pub const LOGIN_OPEN: &str = "# Sentinel is running: no login is refused here.\n";

/// Open or shut the login gate at `path`, replacing the file whole so
/// `pam_access` never reads half of it.
pub fn set_login_gate(path: &Path, open: bool) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("gate")
    ));
    std::fs::write(&tmp, if open { LOGIN_OPEN } else { LOGIN_REFUSED })?;
    std::fs::rename(&tmp, path)
}

/// What the daemon writes on its way out of a shutdown (S5 §2.2).
pub const STOPPED: &str = "stopped";

/// Write `stopped` where `aios-health.sh` reads the daemon's verdict.
pub fn write_stopped(path: &Path) -> std::io::Result<()> {
    std::fs::write(path, STOPPED)
}

/// Milliseconds since the last heartbeat. A heartbeat at or after `now`
/// reads as 0, never as an enormous gap from wrapping.
pub fn heartbeat_age_ms(now_ns: u64, beat_ns: u64) -> u64 {
    now_ns.saturating_sub(beat_ns) / 1_000_000
}

/// The same test the kernel hooks make (spec §8.3). A heartbeat of 0 means
/// "not started", and there is no lockdown before the first one.
pub fn lockdown_active(now_ns: u64, beat_ns: u64, after_ns: u64) -> bool {
    beat_ns != 0 && now_ns.saturating_sub(beat_ns) > after_ns
}

/// The `sd_notify` readiness datagram.
pub fn ready_payload() -> Vec<u8> {
    b"READY=1\n".to_vec()
}

/// The exit code of a daemon its configuration disabled: the LSB "program is not
/// running" code. The unit lists it in `SuccessExitStatus=` and
/// `RestartPreventExitStatus=`, so a generation that set `enable = false` ends with a
/// clean, inactive unit instead of a restart loop.
pub const EXIT_DISABLED: i32 = 3;

/// The datagram for a disabled daemon: ready (so `Type=notify` counts the start as
/// successful) and a status line `systemctl status` shows.
pub fn disabled_payload() -> Vec<u8> {
    b"READY=1\nSTATUS=disabled by configuration\n".to_vec()
}

/// `NOTIFY_SOCKET` as a connectable address: a leading `@` means the abstract
/// namespace, which is a leading NUL on the wire. Kept as its own function
/// because the two cases need different send calls — a path holding an
/// interior NUL cannot go through `send_to`, which converts it to a C string.
pub fn notify_addr(raw: &str) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    Some(match raw.strip_prefix('@') {
        Some(rest) => format!("\0{rest}"),
        None => raw.to_string(),
    })
}

/// Tell systemd the unit is ready (`Type=notify`, spec §11.4). Silent when
/// `NOTIFY_SOCKET` is unset, which is the case outside systemd.
pub fn notify_ready() {
    notify(&ready_payload());
}

/// Send one `sd_notify` datagram. Silent when `NOTIFY_SOCKET` is unset.
pub fn notify(payload: &[u8]) {
    let Ok(raw) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    if raw.is_empty() {
        return;
    }
    let Ok(sock) = std::os::unix::net::UnixDatagram::unbound() else {
        return;
    };
    match raw.strip_prefix('@') {
        Some(name) => {
            // An abstract socket is addressed by name, not by path.
            use std::os::linux::net::SocketAddrExt;
            if let Ok(addr) = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()) {
                let _ = sock.send_to_addr(payload, &addr);
            }
        }
        None => {
            let _ = sock.send_to(payload, &raw);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_disabled_daemon_is_ready_and_says_why() {
        let p = String::from_utf8(disabled_payload()).unwrap();
        assert_eq!(p, "READY=1\nSTATUS=disabled by configuration\n");
        assert_eq!(EXIT_DISABLED, 3);
    }

    #[test]
    fn the_login_gate_opens_and_shuts_whole() {
        let d = tempfile::tempdir().unwrap();
        let gate = d.path().join("run/aios/sentinel-access.conf");
        set_login_gate(&gate, false).unwrap();
        assert_eq!(std::fs::read_to_string(&gate).unwrap(), LOGIN_REFUSED);
        set_login_gate(&gate, true).unwrap();
        let open = std::fs::read_to_string(&gate).unwrap();
        assert!(
            open.lines().all(|l| l.starts_with('#')),
            "an open gate holds no rule: {open:?}"
        );
        set_login_gate(&gate, false).unwrap();
        assert_eq!(std::fs::read_to_string(&gate).unwrap(), LOGIN_REFUSED);
        let left: Vec<_> = std::fs::read_dir(gate.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left.len(), 1, "no temporary file left: {left:?}");
    }

    #[test]
    fn the_state_file_holds_ok_or_degraded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        write_state(&path, Health::Ok).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "ok");
        write_state(&path, Health::Degraded).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "degraded");
    }

    #[test]
    fn the_last_state_written_is_stopped() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state");
        write_state(&p, Health::Ok).unwrap();
        write_stopped(&p).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), STOPPED);
        assert_eq!(STOPPED, "stopped");
    }

    #[test]
    fn the_state_file_directory_is_created() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/run/state");
        write_state(&path, Health::Ok).unwrap();
        assert!(path.exists());
    }

    #[test]
    fn heartbeat_age_is_the_gap_in_milliseconds() {
        assert_eq!(heartbeat_age_ms(5_000_000_000, 3_000_000_000), 2_000);
        assert_eq!(
            heartbeat_age_ms(1_000, 9_000),
            0,
            "a heartbeat from the future reads as fresh, never as a huge gap"
        );
    }

    #[test]
    fn lockdown_is_active_only_past_the_threshold() {
        // 5 s threshold, 2 s gap.
        assert!(!lockdown_active(
            7_000_000_000,
            5_000_000_000,
            5_000_000_000
        ));
        // 6 s gap.
        assert!(lockdown_active(
            11_000_000_000,
            5_000_000_000,
            5_000_000_000
        ));
        // Never started.
        assert!(!lockdown_active(11_000_000_000, 0, 5_000_000_000));
    }

    #[test]
    fn status_serialises_every_field_the_spec_names() {
        let s = Status {
            version: "0.1.0".to_string(),
            health: Health::Degraded,
            programs: vec!["exec".to_string(), "connect".to_string()],
            heartbeat_age_ms: 400,
            lockdown_active: false,
            lockdown_counts: vec![0, 0, 0, 0, 0, 0, 0, 3],
            kernel_rules: 4,
            user_rules: 6,
            audit_rules: 1,
            generation: "gen-7".to_string(),
            drops: 0,
            quarantines: 2,
            dns_monitor: false,
            store_error: Some("disk full".to_string()),
            trust_warning: Some("runs from overlayfs".to_string()),
        };
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["health"], "degraded");
        assert_eq!(v["programs"][0], "exec");
        assert_eq!(v["lockdownCounts"][7], 3);
        assert_eq!(v["kernelRules"], 4);
        assert_eq!(v["userRules"], 6);
        assert_eq!(v["auditRules"], 1);
        assert_eq!(v["heartbeatAgeMs"], 400);
        assert_eq!(v["dnsMonitor"], false);
        assert_eq!(v["storeError"], "disk full");
        assert_eq!(v["trustWarning"], "runs from overlayfs");
    }

    #[test]
    fn notify_payload_is_the_systemd_ready_line() {
        assert_eq!(ready_payload(), b"READY=1\n".to_vec());
    }

    #[test]
    fn an_abstract_notify_socket_is_translated() {
        assert_eq!(notify_addr("@/run/x"), Some("\0/run/x".to_string()));
        assert_eq!(notify_addr("/run/x"), Some("/run/x".to_string()));
        assert_eq!(notify_addr(""), None);
    }
}
