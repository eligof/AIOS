//! CLI-side wrapper over `sentinel-client` (spec §10.2): the protocol is
//! shared, the wording is the CLI's, because a person is reading it.

use anyhow::{bail, Result};
use sentinel_rules::record::{format_ts, ALL_STORED};
use sentinel_rules::text::terminal_safe;
use sentinel_rules::words::{Words, HARD_SPACE};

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

/// The id of the first alert of `a`'s group, which may be `a`.
pub fn group_id(a: &serde_json::Value) -> &str {
    let of = |key: &str| a.get(key).and_then(|v| v.as_str());
    of("repeat_of").or_else(|| of("id")).unwrap_or("")
}

/// How often an alert came, if not once. From the number on where only some
/// are stored it is the least there were.
pub fn times(n: u64) -> String {
    match n {
        0 | 1 => String::new(),
        n if n < ALL_STORED => format!("×{n}"),
        n => format!("×{n}+"),
    }
}

/// Which alert of its group `a` is, if not the first.
pub fn number(a: &serde_json::Value) -> String {
    match a.get("repeat").and_then(|n| n.as_u64()) {
        None => String::new(),
        Some(n) => format!("#{n}"),
    }
}

/// One line of `sentinel alerts`. `how_often`: [`times`], or the [`number`] of
/// one that is listed on its own.
pub fn alert_line(a: &serde_json::Value, how_often: &str) -> String {
    let s = |k: &str| a.get(k).and_then(|v| v.as_str()).unwrap_or("");
    let time = s("ts")
        .split('T')
        .nth(1)
        .unwrap_or("")
        .trim_end_matches('Z');
    let time = time.split('.').next().unwrap_or(time);
    // Printed to an operator's terminal: the exe and what a message quotes are any user's
    // choice. As on the page of `sentinel explain` they stand in quotes, with whatever a
    // terminal would act on escaped (code scanning alert #3), and are cut: broken at the
    // terminal's edge, a path with many spaces in it could pass for a line of its own.
    const CHOSEN: Words = Words::new(56);
    let who = match a.get("process") {
        Some(p) if p.is_object() => format!(
            "pid {} {}",
            p["pid"].as_u64().unwrap_or(0),
            CHOSEN.program(p["exe"].as_str().unwrap_or(""), p["system"] == true)
        ),
        _ => CHOSEN.message(s("message")),
    };
    let ours = terminal_safe(&format!(
        "{:<26}  {:<8}  {:<18}  {:<8}  {:<12}  {:>7}",
        s("id"),
        time,
        s("rule"),
        s("severity"),
        s("outcome"),
        how_often,
    ));
    format!("{ours}  {}", who.replace(HARD_SPACE, " "))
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
    fn the_alert_table_line_is_aligned_and_complete() {
        let a = serde_json::json!({
            "id": "01JCZZ", "ts": "2026-11-12T16:42:51.123Z", "rule": "reverse-shell",
            "severity": "high", "outcome": "frozen",
            "process": {"pid": 4242, "exe": "/usr/bin/bash"}
        });
        let line = alert_line(&a, "");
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

    /// Spec 2026-12-23 alert grouping §6.2: how often stands in a column of its own, before
    /// anything a program chose, which could otherwise claim a number.
    #[test]
    fn a_line_says_how_often_an_alert_came() {
        let a = serde_json::json!({
            "id": "01JCZZ", "ts": "2026-11-12T16:42:51.123Z", "rule": "self-guard",
            "severity": "critical", "outcome": "denied",
            "process": {"pid": 7, "exe": "/tmp/x  ×9"}
        });
        let end = |how_often: &str| alert_line(&a, how_often).split_off(68);
        assert_eq!(
            end(&times(1)),
            r#"denied                 pid 7 "/tmp/x  \u{d7}9""#
        );
        assert_eq!(
            end(&times(74)),
            r#"denied            ×74  pid 7 "/tmp/x  \u{d7}9""#
        );
        for (n, want) in [(0, ""), (99, "×99"), (100, "×100+"), (12_800, "×12800+")] {
            assert_eq!(times(n), want);
        }
    }

    /// A terminal breaks a long line at its edge. What a program chose is never so long that a
    /// line drawn in it could stand there as one of ours.
    #[test]
    fn no_path_draws_a_line_of_its_own() {
        let fake = "01JCZZ                      16:42:51  self-guard          critical  denied";
        for pad in [0, 20, 54, 60, 500] {
            let exe = format!("/tmp/x{}{fake}", " ".repeat(pad));
            let mut a = serde_json::json!({"process": {"pid": 7, "exe": exe}});
            let line = alert_line(&a, "");
            assert!(!line.contains(fake), "{line}");
            // What is inside quotes, in one piece.
            for chosen in line.split('"').skip(1).step_by(2) {
                assert!(chosen.chars().count() <= 50, "{chosen:?} in {line}");
            }
            a = serde_json::json!({"message": format!("check 7 in {exe:?}")});
            assert!(!alert_line(&a, "").contains(fake));
        }
        // A program of the system's goes by its name.
        let own = serde_json::json!({
            "process": {"pid": 7, "exe": "/usr/bin/bpftool", "system": true}
        });
        assert!(alert_line(&own, "").ends_with("  pid 7 bpftool"));
    }

    #[test]
    fn a_repeat_names_its_group_and_its_number() {
        let first = serde_json::json!({"id": "A1"});
        let third = serde_json::json!({"id": "A3", "repeat_of": "A1", "repeat": 3});
        assert_eq!((group_id(&first), group_id(&third)), ("A1", "A1"));
        assert_eq!((&*number(&first), &*number(&third)), ("", "#3"));
        // What no daemon writes.
        assert_eq!(group_id(&serde_json::json!({"repeat_of": 7})), "");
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
            let line = alert_line(&a, "");
            assert!(
                !line.chars().any(|c| c.is_control() || c == '\u{202e}'),
                "{line:?}"
            );
            assert!(line.contains(r"\x1b") || line.contains(r"\u{1b}"), "{line}");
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
        let line = alert_line(&a, "");
        assert!(line.contains("lockdown-gap"));
        assert!(
            line.contains("lockdown was active"),
            "the message stands in: {line}"
        );
    }
}
