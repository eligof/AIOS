//! Where an alert goes besides the store: the journal and the TTYs (spec §9).

use std::io::Write;

use crate::alert::Alert;

/// syslog priority from a severity name (spec §9).
pub fn priority(severity: &str) -> u8 {
    match severity {
        "critical" => 2,
        "high" => 3,
        "medium" => 4,
        "low" => 5,
        _ => 6,
    }
}

/// Is `a` broadcast to the TTYs (spec §9)? A high or critical one is, once: not
/// when it says again what they were told a moment ago (`crate::repeats`).
pub fn broadcasts(a: &Alert) -> bool {
    matches!(a.severity.as_str(), "high" | "critical") && a.repeat_of.is_empty()
}

/// Encode journald native-protocol fields. A value with a newline in it uses
/// the length-prefixed binary framing; everything else is `KEY=value\n`.
pub fn encode_fields(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (k, v) in fields {
        if v.contains('\n') {
            out.extend_from_slice(k.as_bytes());
            out.push(b'\n');
            out.extend_from_slice(&(v.len() as u64).to_le_bytes());
            out.extend_from_slice(v.as_bytes());
            out.push(b'\n');
        } else {
            out.extend_from_slice(k.as_bytes());
            out.push(b'=');
            out.extend_from_slice(v.as_bytes());
            out.push(b'\n');
        }
    }
    out
}

/// The one-line form used for the journal MESSAGE and the TTY broadcast.
pub fn summary(a: &Alert) -> String {
    // Written to every TTY and to the journal: the exe and the message are any user's
    // choice, so whatever a terminal would act on is escaped (code scanning alert #2).
    sentinel_rules::text::terminal_safe(&summary_raw(a))
}

fn summary_raw(a: &Alert) -> String {
    let again = match a.repeat {
        0 => String::new(),
        n => format!(", repeat {n}"),
    };
    match &a.process {
        Some(p) => format!(
            "sentinel: {} [{}] {}{again} — pid {} {} (uid {})",
            a.rule, a.severity, a.outcome, p.pid, p.exe, p.uid
        ),
        None => {
            let tail = if a.message.is_empty() {
                String::new()
            } else {
                format!(" — {}", a.message)
            };
            format!(
                "sentinel: {} [{}] {}{again}{tail}",
                a.rule, a.severity, a.outcome
            )
        }
    }
}

/// What a terminal shows of an alert: its summary, and where the rest is
/// (spec 2026-12-23 §4.7). An id is the daemon's own, never a program's.
pub fn terminal_lines(a: &Alert) -> String {
    format!(
        "{}\r\nsentinel: what this means and what to do: sentinel explain {}",
        summary(a),
        a.id
    )
}

/// Where alerts are reported, besides the store.
pub trait Sink: Send {
    fn emit(&mut self, a: &Alert);
}

/// The real sink: journald over its native socket, plus the TTYs.
pub struct SystemSink {
    journal: Option<std::os::unix::net::UnixDatagram>,
}

impl Default for SystemSink {
    fn default() -> SystemSink {
        SystemSink::new()
    }
}

impl SystemSink {
    pub fn new() -> SystemSink {
        SystemSink::to_journal("/run/systemd/journal/socket")
    }

    /// The sink, sending to the journal socket at `path`. Non-blocking (code
    /// scanning alert #97): a datagram socket blocks a send while the
    /// receiver's queue is full, and journald stopped -- or stopped reading
    /// -- would hold the event loop, and the daemon's lock, in that send for
    /// good. A send that would block is dropped; the store still has the
    /// alert, and the TTYs what is told there.
    pub fn to_journal(path: &str) -> SystemSink {
        let journal = std::os::unix::net::UnixDatagram::unbound()
            .ok()
            .filter(|s| s.set_nonblocking(true).is_ok())
            .filter(|s| s.connect(path).is_ok());
        SystemSink { journal }
    }

    /// Every TTY an alert is broadcast to (amendment 10).
    fn ttys() -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir("/dev/pts") {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if name.chars().all(|c| c.is_ascii_digit()) {
                    out.push(format!("/dev/pts/{name}"));
                }
            }
        }
        for n in 1..=12 {
            let p = format!("/dev/tty{n}");
            if std::path::Path::new(&p).exists() {
                out.push(p);
            }
        }
        out.sort();
        out
    }
}

impl Sink for SystemSink {
    fn emit(&mut self, a: &Alert) {
        let prio = priority(&a.severity).to_string();
        let msg = summary(a);
        let mut fields = vec![
            ("MESSAGE", msg.as_str()),
            ("PRIORITY", &prio),
            ("SYSLOG_IDENTIFIER", "sentineld"),
            ("AIOS_SENTINEL_ALERT", &a.id),
            ("AIOS_SENTINEL_RULE", &a.rule),
            ("AIOS_SENTINEL_OUTCOME", &a.outcome),
        ];
        if !a.repeat_of.is_empty() {
            fields.push(("AIOS_SENTINEL_REPEAT_OF", &a.repeat_of));
        }
        if let Some(s) = &self.journal {
            // A failed journal write must never take the daemon down; the
            // store still has the alert, and the TTYs are next (spec §12).
            let _ = s.send(&encode_fields(&fields));
        }
        if broadcasts(a) {
            let line = format!("\r\n{}\r\n", terminal_lines(a));
            for t in Self::ttys() {
                if let Ok(mut f) = open_tty(&t) {
                    let _ = f.write_all(line.as_bytes());
                }
            }
        }
    }
}

/// The flags [`open_tty`] adds to a write-only open.
pub const TTY_OPEN_FLAGS: i32 = libc::O_NONBLOCK | libc::O_NOCTTY;

/// Open a terminal to broadcast to.
///
/// O_NONBLOCK on both the open and the write: a terminal whose reader is gone,
/// or whose output is stopped, would otherwise block this thread inside the
/// event loop and start costing ring-buffer drops (spec §13). A broadcast is
/// best effort.
///
/// O_NOCTTY, and write-only: the daemon is a session leader with no
/// controlling terminal, and a terminal it opened that way would become its
/// controlling terminal -- a user's pty, whose master closing would hang it up
/// and have the kernel SIGHUP the daemon past the self-guard (code scanning
/// alert #51). Linux already declines a write-only open; O_NOCTTY says so
/// outright.
pub fn open_tty(path: &str) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(TTY_OPEN_FLAGS)
        .open(path)
}

/// A sink that records instead of writing, for tests.
#[derive(Default)]
pub struct FakeSink {
    pub journal: Vec<String>,
    pub tty: Vec<String>,
}

impl Sink for FakeSink {
    fn emit(&mut self, a: &Alert) {
        let msg = summary(a);
        self.journal.push(msg);
        if broadcasts(a) {
            self.tty.push(terminal_lines(a));
        }
    }
}

#[cfg(test)]
mod tests {

    /// Code scanning alert #97: a journal that reads nothing never holds an
    /// emit. Each datagram fills its queue until a send would block; it is
    /// dropped, not waited on.
    #[test]
    fn a_journal_that_reads_nothing_never_blocks_an_emit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("socket");
        let _journal = std::os::unix::net::UnixDatagram::bind(&path).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut sink = SystemSink::to_journal(path.to_str().unwrap());
            assert!(sink.journal.is_some(), "connected");
            let a = alert_at("01J", "x", "low", "alerted");
            for _ in 0..5_000 {
                sink.emit(&a);
            }
            tx.send(()).unwrap();
        });
        rx.recv_timeout(std::time::Duration::from_secs(20))
            .expect("5000 emits into a full queue returned");
    }

    use super::*;

    #[test]
    fn priority_follows_severity() {
        assert_eq!(priority("critical"), 2);
        assert_eq!(priority("high"), 3);
        assert_eq!(priority("medium"), 4);
        assert_eq!(priority("low"), 5);
        assert_eq!(priority("info"), 6);
        assert_eq!(priority("nonsense"), 6, "unknown severities are info");
    }

    #[test]
    fn plain_fields_are_key_equals_value_lines() {
        let out = encode_fields(&[("PRIORITY", "3"), ("SYSLOG_IDENTIFIER", "sentineld")]);
        assert_eq!(out, b"PRIORITY=3\nSYSLOG_IDENTIFIER=sentineld\n");
    }

    #[test]
    fn a_multiline_value_uses_the_binary_framing() {
        let out = encode_fields(&[("MESSAGE", "one\ntwo")]);
        let mut want = Vec::new();
        want.extend_from_slice(b"MESSAGE\n");
        want.extend_from_slice(&7u64.to_le_bytes());
        want.extend_from_slice(b"one\ntwo");
        want.push(b'\n');
        assert_eq!(out, want);
    }

    #[test]
    fn broadcast_covers_high_and_critical_only() {
        let told = |severity| broadcasts(&alert_at("A1", "r", severity, "alerted"));
        assert!(told("critical"));
        assert!(told("high"));
        assert!(!told("medium"));
        assert!(!told("low"));
    }

    /// Spec 2026-12-23 alert grouping §5: the terminals were told of the first one.
    #[test]
    fn a_repeat_reaches_the_journal_and_no_terminal() {
        let mut a = alert_at("A2", "self-guard", "critical", "denied");
        a.repeat_of = "A1".to_string();
        a.repeat = 12;
        let mut s = FakeSink::default();
        s.emit(&a);
        assert!(s.tty.is_empty(), "{:?}", s.tty);
        assert_eq!(
            s.journal,
            ["sentinel: self-guard [critical] denied, repeat 12"]
        );

        // The journal's own fields name the first; a medium one is sent nowhere else.
        a.severity = "medium".to_string();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("socket");
        let journal = std::os::unix::net::UnixDatagram::bind(&path).unwrap();
        SystemSink::to_journal(path.to_str().unwrap()).emit(&a);
        let mut buf = [0; 4096];
        let n = journal.recv(&mut buf).unwrap();
        let sent = String::from_utf8_lossy(&buf[..n]);
        assert!(sent.contains("AIOS_SENTINEL_ALERT=A2\n"), "{sent}");
        assert!(sent.contains("AIOS_SENTINEL_REPEAT_OF=A1\n"), "{sent}");
    }

    fn alert_at(id: &str, rule: &str, severity: &str, outcome: &str) -> crate::alert::Alert {
        crate::alert::Alert {
            id: id.to_string(),
            ts: "2026-11-12T16:42:51.123Z".to_string(),
            rule: rule.to_string(),
            severity: severity.to_string(),
            action: "freeze".to_string(),
            mode: "enforce".to_string(),
            outcome: outcome.to_string(),
            event: serde_json::json!({"on": "exec"}),
            prev_hash: crate::alert::GENESIS.to_string(),
            hash: "abc".to_string(),
            ..crate::alert::Alert::default()
        }
    }

    #[test]
    fn the_fake_sink_records_what_it_was_given() {
        let mut s = FakeSink::default();
        let a = alert_at("A1", "reverse-shell", "high", "frozen");
        s.emit(&a);
        assert_eq!(s.journal.len(), 1);
        assert_eq!(s.tty.len(), 1, "high severity reaches the TTYs");
        assert!(
            s.tty[0].contains("reverse-shell"),
            "message was {}",
            s.tty[0]
        );
        assert!(s.tty[0].contains("frozen"));
        assert!(
            s.tty[0].ends_with("\r\nsentinel: what this means and what to do: sentinel explain A1")
        );
        assert!(!s.journal[0].contains("explain"), "one line there");
    }

    #[test]
    fn the_fake_sink_skips_the_tty_for_a_low_alert() {
        let mut s = FakeSink::default();
        let a = alert_at("A2", "camera-open", "low", "alerted");
        s.emit(&a);
        assert_eq!(s.journal.len(), 1);
        assert!(s.tty.is_empty());
    }

    #[test]
    fn the_one_line_summary_names_rule_outcome_and_process() {
        let mut a = alert_at("A3", "exec-memfd", "critical", "denied");
        a.action = "deny".to_string();
        a.process = Some(crate::alert::ProcRef {
            pid: 4242,
            exe: "/usr/bin/x".to_string(),
            uid: 1000,
            ..Default::default()
        });
        let line = summary(&a);
        assert!(line.contains("exec-memfd"));
        assert!(line.contains("denied"));
        assert!(line.contains("4242"));
        assert!(line.contains("/usr/bin/x"));
    }

    #[test]
    fn a_summary_without_a_process_carries_the_message() {
        let mut a = alert_at("A4", "lockdown-gap", "critical", "alerted");
        a.message = "lockdown engaged 1200 ms after boot".to_string();
        let line = summary(&a);
        assert!(line.contains("lockdown-gap"));
        assert!(
            line.contains("lockdown engaged"),
            "a host-level alert has only its message to say what happened: {line}"
        );
    }

    /// Code scanning alert #2: the summary goes to every TTY, root's included, and the
    /// executable's name is any user's choice -- its control characters are escaped.
    #[test]
    fn a_summary_carries_no_terminal_control_characters() {
        let mut a = alert_at("A5", "exec-devshm", "high", "denied");
        a.process = Some(crate::alert::ProcRef {
            pid: 4242,
            exe: "/dev/shm/x\x1b]52;c;cm0gLXJmIH4=\x07\x1b[2J\r\n\u{9b}6n\u{202e}".to_string(),
            uid: 1000,
            ..Default::default()
        });
        let line = summary(&a);
        assert!(
            !line.chars().any(|c| c.is_control() || c == '\u{202e}'),
            "{line:?}"
        );
        assert!(line.contains(r"/dev/shm/x\x1b]52;c;"), "{line}");
        a.process = None;
        a.message = "bad\x1b[2Jname".to_string();
        assert!(!summary(&a).contains('\x1b'));
    }

    /// Set in the child [`a_broadcast_never_gives_the_daemon_a_controlling_terminal`]
    /// starts.
    const CTTY_CHILD: &str = "SENTINELD_TEST_CTTY_CHILD";

    /// Code scanning alert #51: systemd makes the daemon a session leader with no
    /// controlling terminal, and the first terminal such a process opens without
    /// O_NOCTTY becomes its controlling terminal. A user who allocates a pty and
    /// trips a high alert would then own the daemon's terminal: closing the master
    /// hangs it up and the kernel's SIGHUP kills the daemon, past the self-guard.
    /// The check runs in a child made a session leader the same way.
    #[test]
    fn a_broadcast_never_gives_the_daemon_a_controlling_terminal() {
        use std::os::unix::process::CommandExt;
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--exact",
            "report::tests::ctty_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CTTY_CHILD, "1");
        // SAFETY: setsid is async-signal-safe; the child has no other threads yet.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let out = cmd.output().expect("spawn the child");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{text}");
        assert!(text.contains("1 passed"), "the child ran the check: {text}");
    }

    /// The child half of the test above; passes trivially when run on its own.
    #[test]
    fn ctty_child() {
        if std::env::var_os(CTTY_CHILD).is_none() {
            return;
        }
        // SAFETY: plain libc calls on a pty this test owns; ptsname_r gets a
        // buffer of the length it is told.
        let slave = unsafe {
            let master = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
            assert!(
                master >= 0,
                "posix_openpt: {}",
                std::io::Error::last_os_error()
            );
            assert_eq!(libc::grantpt(master), 0);
            assert_eq!(libc::unlockpt(master), 0);
            let mut buf = [0 as libc::c_char; 64];
            assert_eq!(libc::ptsname_r(master, buf.as_mut_ptr(), buf.len()), 0);
            std::ffi::CStr::from_ptr(buf.as_ptr())
                .to_string_lossy()
                .into_owned()
        };
        // The broadcast's own open, then the same flags on a read-write open,
        // which Linux would otherwise make the controlling terminal: the
        // second shows O_NOCTTY is what holds.
        use std::os::unix::fs::OpenOptionsExt;
        let _w = open_tty(&slave).expect("open the pty slave");
        let _rw = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(TTY_OPEN_FLAGS)
            .open(&slave)
            .expect("open the pty slave read-write");
        let ctty = std::fs::OpenOptions::new().write(true).open("/dev/tty");
        assert!(
            ctty.is_err(),
            "opening {slave} made it this session's controlling terminal"
        );
    }
}
