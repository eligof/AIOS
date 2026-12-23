//! CLI-side wrapper over `sentinel-client` (spec §10.2): the protocol is
//! shared, the wording is the CLI's, because a person is reading it.

use anyhow::{bail, Result};

pub use sentinel_client::SOCKET_PATH;

/// A readable message for an error reply, or `None` if it is not an error.
pub fn reply_error(v: &serde_json::Value) -> Option<String> {
    let short = sentinel_client::reply_error_name(v)?;
    let short = short.as_str();
    let params = v.get("parameters").cloned().unwrap_or_default();
    let detail = match short {
        "PermissionDenied" => {
            " — this command changes something, so it needs root: re-run it with run0".to_string()
        }
        "NoSuchAlert" => format!(
            " — no alert with id {}",
            params.get("id").and_then(|i| i.as_str()).unwrap_or("?")
        ),
        "NoSuchQuarantine" => format!(
            " — no quarantine with id {}",
            params.get("id").and_then(|i| i.as_str()).unwrap_or("?")
        ),
        "InvalidRules" => {
            let errs = params
                .get("errors")
                .and_then(|e| e.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|e| e.as_str())
                        .collect::<Vec<_>>()
                        .join("\n  ")
                })
                .unwrap_or_default();
            format!(":\n  {errs}")
        }
        _ => {
            let p = params.to_string();
            if p == "{}" {
                String::new()
            } else {
                format!(" {p}")
            }
        }
    };
    Some(format!("{short}{detail}"))
}

/// `1h`, `30m`, `2d`, or a timestamp passed through unchanged.
pub fn since_to_ts(spec: &str, now_ms: u64) -> Option<String> {
    if spec.contains('T') && spec.ends_with('Z') {
        return Some(spec.to_string());
    }
    let (num, unit) = spec.split_at(spec.len().checked_sub(1)?);
    let n: u64 = num.parse().ok()?;
    let ms = match unit {
        "s" => n * 1000,
        "m" => n * 60_000,
        "h" => n * 3_600_000,
        "d" => n * 86_400_000,
        _ => return None,
    };
    Some(format_ts(now_ms.saturating_sub(ms)))
}

/// The same RFC 3339 rendering the daemon uses.
pub fn format_ts(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let millis = ms % 1000;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60,
        millis
    )
}

/// One line of `sentinel alerts`.
pub fn alert_line(a: &serde_json::Value) -> String {
    let s = |k: &str| a.get(k).and_then(|v| v.as_str()).unwrap_or("");
    let time = s("ts")
        .split('T')
        .nth(1)
        .unwrap_or("")
        .trim_end_matches('Z');
    let time = time.split('.').next().unwrap_or(time);
    let who = match a.get("process") {
        Some(p) if p.is_object() => format!(
            "pid {} {}",
            p.get("pid").and_then(|v| v.as_u64()).unwrap_or(0),
            p.get("exe").and_then(|v| v.as_str()).unwrap_or("")
        ),
        _ => s("message").to_string(),
    };
    // Printed to an operator's terminal: the exe and the message are any user's choice,
    // so whatever a terminal would act on is escaped (code scanning alert #3).
    sentinel_rules::text::terminal_safe(&format!(
        "{:<26}  {:<8}  {:<18}  {:<8}  {:<12}  {}",
        s("id"),
        time,
        s("rule"),
        s("severity"),
        s("outcome"),
        who
    ))
}

/// `v` as pretty JSON for an operator's terminal (code scanning alert #64). serde_json
/// escapes the C0 controls in a string but leaves DEL, the C1 controls and the bidi
/// overrides raw, and an alert's exe, argv and paths are any user's choice. Those come
/// out as `\uXXXX` escapes: the same JSON value, nothing a terminal acts on. They can
/// only stand inside a string -- the JSON around them is ASCII -- so the escape is valid.
pub fn json_text(v: &serde_json::Value) -> Result<String> {
    let raw = serde_json::to_string_pretty(v)?;
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if (c.is_control() && c != '\n') || sentinel_rules::text::is_bidi_control(c) {
            out.push_str(&format!("\\u{:04x}", c as u32));
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

/// A connected client.
pub struct Client(sentinel_client::Client);

impl Client {
    pub fn connect(path: &str) -> Result<Client> {
        let c = sentinel_client::Client::connect(path).map_err(|e| {
            anyhow::anyhow!(
                "{e}\nIs aios-sentinel.service running, and are you root or in the wheel group?"
            )
        })?;
        Ok(Client(c))
    }

    /// Whether the daemon's pids are this program's too. The kernel gives the
    /// pid of the socket's other end as this side would write it, and 0 when
    /// it has none here: in a container.
    pub fn same_pids(&self) -> bool {
        use std::os::fd::{AsFd, AsRawFd};
        let mut peer = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `peer` and `len` are valid for the option's type.
        let r = unsafe {
            libc::getsockopt(
                self.0.as_fd().as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut peer).cast(),
                &mut len,
            )
        };
        r == 0 && peer.pid > 0
    }

    /// One call, one reply.
    pub fn call(
        &mut self,
        method: &str,
        parameters: serde_json::Value,
    ) -> Result<serde_json::Value> {
        let v = self.0.call_raw(method, parameters)?;
        if let Some(e) = reply_error(&v) {
            bail!("{e}");
        }
        Ok(v.get("parameters").cloned().unwrap_or_default())
    }

    /// A streaming call: `f` is invoked per reply until the peer closes.
    pub fn call_more(
        &mut self,
        method: &str,
        parameters: serde_json::Value,
        mut f: impl FnMut(&serde_json::Value),
    ) -> Result<()> {
        self.0.call_more_raw(method, parameters, |v| {
            if let Some(e) = reply_error(v) {
                bail!("{e}");
            }
            if let Some(p) = v.get("parameters") {
                f(p);
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_error_reply_becomes_a_readable_message() {
        let v = serde_json::json!({
            "error": "io.aios.Sentinel.PermissionDenied",
            "parameters": {"method": "Release", "uid": 1000}
        });
        let e = reply_error(&v).expect("an error");
        assert!(e.contains("PermissionDenied"), "{e}");
        assert!(e.contains("run0"), "the hint names run0: {e}");

        let v = serde_json::json!({
            "error": "io.aios.Sentinel.NoSuchAlert",
            "parameters": {"id": "A9"}
        });
        let e = reply_error(&v).unwrap();
        assert!(e.contains("NoSuchAlert") && e.contains("A9"), "{e}");

        assert!(reply_error(&serde_json::json!({"parameters": {}})).is_none());
    }

    #[test]
    fn relative_times_become_timestamps() {
        // `date -u -d @1794571200` is 2026-11-13T12:00:00.
        let now = 1_794_571_200_000u64;
        assert_eq!(
            since_to_ts("1h", now),
            Some("2026-11-13T11:00:00.000Z".to_string())
        );
        assert_eq!(
            since_to_ts("30m", now),
            Some("2026-11-13T11:30:00.000Z".to_string())
        );
        assert_eq!(
            since_to_ts("2d", now),
            Some("2026-11-11T12:00:00.000Z".to_string())
        );
        assert_eq!(since_to_ts("nonsense", now), None);
        // An explicit timestamp passes through.
        assert_eq!(
            since_to_ts("2026-11-01T00:00:00.000Z", now),
            Some("2026-11-01T00:00:00.000Z".to_string())
        );
    }

    #[test]
    fn the_client_renders_the_same_timestamps_as_the_daemon() {
        // Both sides format by hand, so one shared case is checked against
        // `date -u -d @1763000571` -> 2025-11-13T02:22:51.
        assert_eq!(format_ts(1_763_000_571_123), "2025-11-13T02:22:51.123Z");
    }

    #[test]
    fn the_alert_table_line_is_aligned_and_complete() {
        let a = serde_json::json!({
            "id": "01JCZZ", "ts": "2026-11-12T16:42:51.123Z", "rule": "reverse-shell",
            "severity": "high", "outcome": "frozen",
            "process": {"pid": 4242, "exe": "/usr/bin/bash"}
        });
        let line = alert_line(&a);
        for want in [
            "01JCZZ",
            "16:42:51",
            "reverse-shell",
            "high",
            "frozen",
            "4242",
            "/usr/bin/bash",
        ] {
            assert!(line.contains(want), "{want:?} missing from {line:?}");
        }
    }

    /// Code scanning alert #3: `sentinel alerts` and `sentinel watch` print this line to
    /// an operator's terminal, and the exe and the message are any user's choice.
    #[test]
    fn the_alert_table_line_carries_no_terminal_control_characters() {
        for a in [
            serde_json::json!({
                "id": "01JCZZ", "ts": "2026-11-12T16:42:51.123Z", "rule": "exec-devshm",
                "severity": "high", "outcome": "denied",
                "process": {"pid": 4242, "exe": "/dev/shm/x\u{1b}]52;c;cm0g\u{7}\u{1b}[2J\r\n\u{9b}6n\u{202e}"}
            }),
            serde_json::json!({
                "id": "01JD00", "ts": "2026-11-12T16:00:00.000Z", "rule": "lockdown-gap",
                "severity": "critical", "outcome": "alerted", "message": "x\u{1b}[2Jy"
            }),
        ] {
            let line = alert_line(&a);
            assert!(
                !line.chars().any(|c| c.is_control() || c == '\u{202e}'),
                "{line:?}"
            );
            assert!(line.contains(r"\x1b"), "{line}");
        }
    }

    /// Code scanning alert #64: `sentinel show` and the `--json` outputs print the
    /// alert's JSON, where serde_json leaves DEL, the C1 controls and the bidi
    /// overrides raw. They come out as JSON escapes: the same value, nothing a
    /// terminal acts on.
    #[test]
    fn json_output_carries_no_terminal_control_characters() {
        let a = serde_json::json!({
            "process": {"exe": "/dev/shm/x\u{9b}2J\u{7f}\u{85}\u{202e}\u{2066}y\u{1b}]52;c;x\u{7}"},
            "ancestors": [{"argv": ["sh", "-c", "\u{9b}6n"]}],
            "message": "caf\u{e9} \u{65e5}\u{672c}"
        });
        let out = json_text(&a).unwrap();
        assert!(
            !out.chars().any(|c| (c.is_control() && c != '\n')
                || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')),
            "{out:?}"
        );
        assert!(out.contains(r"\u009b"), "{out}");
        assert!(
            out.contains("caf\u{e9} \u{65e5}\u{672c}"),
            "other text is kept: {out}"
        );
        let back: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(back, a, "the same value");
    }

    #[test]
    fn an_alert_without_a_process_still_renders() {
        let a = serde_json::json!({
            "id": "01JD00", "ts": "2026-11-12T16:00:00.000Z", "rule": "lockdown-gap",
            "severity": "critical", "outcome": "alerted",
            "message": "lockdown was active for 20.0 s"
        });
        let line = alert_line(&a);
        assert!(line.contains("lockdown-gap"));
        assert!(
            line.contains("lockdown was active"),
            "the message stands in: {line}"
        );
    }
}
