//! Where an alert goes besides the store: the journal and the TTYs (spec §9).

use std::collections::HashSet;
use std::io::Write;
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sentinel_rules::text::terminal_safe;
use sentinel_rules::words::{wrap, Words, HARD_SPACE, NARROWEST, WIDTH};

use crate::alert::Alert;
use crate::errands::{Budget, Errands, PATIENCE};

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
    terminal_safe(&summary_raw(a))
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

/// What a terminal of `width` columns shows of an alert: its summary, and
/// where the rest is (spec 2026-12-23 §4.7). Every terminal gets it, those of
/// other users and root's too, so nothing a program chose may pass for
/// Sentinel's own words: it is quoted, cut to fit a line, and never the start
/// of one. An id is the daemon's own.
pub fn terminal_lines(a: &Alert, width: usize) -> String {
    const FROM: &str = "sentinel: ";
    let width = width.clamp(NARROWEST, WIDTH) - FROM.len();
    let w = Words::new(width);
    let about = match &a.process {
        Some(p) => format!(
            " — pid {} {} (uid {})",
            p.pid,
            w.program(&p.exe, false),
            p.uid
        ),
        None if a.message.is_empty() => String::new(),
        None => format!(" — {}", w.message(&a.message)),
    };
    let told = terminal_safe(&format!("{} [{}] {}", a.rule, a.severity, a.outcome));
    let how = format!("sentinel explain {}", a.id).replace(' ', &HARD_SPACE.to_string());
    let mut out = String::new();
    for text in [
        told + &about,
        format!("what this means and what to do: {how}"),
    ] {
        for (i, line) in wrap(&text, width).iter().enumerate() {
            let margin = if i == 0 { FROM } else { "" };
            out.push_str(&format!("\r\n{margin:w$}{line}", w = FROM.len()));
        }
    }
    out.trim_start().replace(HARD_SPACE, " ")
}

/// How many columns a terminal has; as many as a page when it does not say.
fn width_of(tty: &std::fs::File) -> usize {
    use std::os::fd::AsRawFd;
    // SAFETY: a plain C struct, which the call fills for a live fd.
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    let r = unsafe { libc::ioctl(tty.as_raw_fd(), libc::TIOCGWINSZ, &mut size) };
    match size.ws_col {
        0 => WIDTH,
        _ if r != 0 => WIDTH,
        n => n.into(),
    }
}

/// Where alerts are reported, besides the store.
pub trait Sink: Send {
    fn emit(&mut self, a: &Alert);
}

/// The real sink: journald over its native socket, plus the TTYs.
pub struct SystemSink {
    journal: Option<std::os::unix::net::UnixDatagram>,
    /// The thread that writes to the TTYs, from the first alert on.
    terminals: Option<SyncSender<Alert>>,
}

/// How many alerts wait for the terminals at most. More are not told there.
const MAX_UNTOLD: usize = 64;

/// Tell alerts on the terminals, on a thread of its own: to open one waits for
/// every call on it to end, and its user decides how long those take
/// (`errands`).
fn terminals() -> std::io::Result<SyncSender<Alert>> {
    static UNLIMITED: Mutex<Budget> = Mutex::new(Budget::new(Duration::from_secs(3_600)));
    static LIMITED: Mutex<Budget> = Mutex::new(Budget::new(PATIENCE.saturating_mul(10)));
    static ROOTS: Errands = Errands::new(&UNLIMITED);
    static USERS: Errands = Errands::new(&LIMITED);
    let (tell, told) = sync_channel::<Alert>(MAX_UNTOLD);
    crate::threads::start("terminals", move || {
        let to = Terminals::new(&ROOTS, &USERS);
        for a in told {
            let a = Arc::new(a);
            let uid = a.process.as_ref().map(|p| p.uid);
            to.tell(ttys(uid), move |tty| write_to(tty, &a));
        }
    })?;
    Ok(tell)
}

/// A terminal, and whether it is root's.
type Tty = (String, bool);

/// Who tells the terminals. Users can use up the time there is for theirs, and
/// must not cost root its own.
struct Terminals {
    roots: &'static Errands,
    users: &'static Errands,
    /// Those that what was written last did not come through to yet.
    busy: Arc<Mutex<HashSet<String>>>,
}

impl Terminals {
    fn new(roots: &'static Errands, users: &'static Errands) -> Terminals {
        Terminals {
            roots,
            users,
            busy: Arc::default(),
        }
    }

    /// Have `write` tell each of `ttys`, but for the busy ones, which would
    /// only keep another thread waiting.
    fn tell(&self, ttys: Vec<Tty>, write: impl Fn(&str) + Clone + Send + 'static) {
        /// Takes its terminal off the busy ones: when the errand is done, and
        /// when nobody runs it.
        struct Done(Arc<Mutex<HashSet<String>>>, String);
        impl Drop for Done {
            fn drop(&mut self) {
                if let Ok(mut busy) = self.0.lock() {
                    busy.remove(&self.1);
                }
            }
        }
        for (tty, roots) in ttys {
            if !self.busy.lock().is_ok_and(|mut b| b.insert(tty.clone())) {
                continue;
            }
            let (write, at) = (write.clone(), Done(self.busy.clone(), tty));
            let who = if roots { self.roots } else { self.users };
            who.run(PATIENCE, move || write(&at.1));
        }
    }
}

fn write_to(tty: &str, a: &Alert) {
    if let Ok(mut f) = open_tty(tty) {
        let lines = terminal_lines(a, width_of(&f));
        let _ = f.write_all(format!("\r\n{lines}\r\n").as_bytes());
    }
}

/// Every TTY an alert is broadcast to (amendment 10): root's first, and last
/// those of the user `about`, who could have each of them take its time.
fn ttys(about: Option<u32>) -> Vec<Tty> {
    use std::os::unix::fs::MetadataExt;
    let mut paths = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/dev/pts") {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            if name.chars().all(|c| c.is_ascii_digit()) {
                paths.push(format!("/dev/pts/{name}"));
            }
        }
    }
    paths.extend((1..=12).map(|n| format!("/dev/tty{n}")));
    let owner = |path: String| Some((std::fs::metadata(&path).ok()?.uid(), path));
    let mut owned: Vec<(u32, String)> = paths.into_iter().filter_map(owner).collect();
    owned.sort_by_cached_key(|(uid, path)| (*uid != 0, Some(*uid) == about, path.clone()));
    owned
        .into_iter()
        .map(|(uid, path)| (path, uid == 0))
        .collect()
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
        SystemSink {
            journal,
            terminals: None,
        }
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
            if self.terminals.is_none() {
                match terminals() {
                    Ok(t) => self.terminals = Some(t),
                    Err(e) => eprintln!("sentineld: {e}"),
                }
            }
            if let Some(t) = &self.terminals {
                let _ = t.try_send(a.clone());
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
            self.tty.push(terminal_lines(a, WIDTH));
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

    fn terminals_with(users: Duration) -> Terminals {
        let new = |all| -> &'static Errands {
            let budget = Box::leak(Box::new(Mutex::new(Budget::new(all))));
            Box::leak(Box::new(Errands::new(budget)))
        };
        Terminals::new(new(Duration::from_secs(3_600)), new(users))
    }

    /// A user can have a terminal of theirs take as long as they like. The others are told, and
    /// that one is not waited for again until it is through.
    #[test]
    fn a_terminal_that_takes_its_time_keeps_nobody_waiting() {
        let to = terminals_with(10 * PATIENCE);
        let told = Arc::new(Mutex::new(Vec::new()));
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let wait = Arc::new(Mutex::new(wait));
        let tell = |names: &[&str]| {
            let (told, wait) = (told.clone(), wait.clone());
            let start = std::time::Instant::now();
            let ttys = names.iter().map(|n| (n.to_string(), *n == "a")).collect();
            to.tell(ttys, move |tty| {
                if tty == "slow" {
                    let _ = wait.lock().unwrap().recv();
                }
                told.lock().unwrap().push(tty.to_string());
            });
            start.elapsed()
        };
        tell(&["a", "slow", "b"]);
        assert_eq!(*told.lock().unwrap(), ["a", "b"]);
        assert_eq!(
            *to.busy.lock().unwrap(),
            HashSet::from(["slow".to_string()])
        );
        for _ in 0..5 {
            assert!(tell(&["a", "slow", "b"]) < PATIENCE);
        }
        assert_eq!(told.lock().unwrap().len(), 12);
        go.send(()).unwrap();
        let start = std::time::Instant::now();
        while !to.busy.lock().unwrap().is_empty() {
            assert!(start.elapsed().as_secs() < 10, "it never came through");
            std::thread::sleep(Duration::from_millis(1));
        }
        go.send(()).unwrap();
        tell(&["slow"]);
        assert_eq!(told.lock().unwrap()[12..], ["slow", "slow"]);
    }

    /// With enough terminals that take their time a user uses up the time there is. Root's are
    /// told all the same.
    #[test]
    fn root_is_told_whatever_the_terminals_of_others_do() {
        let to = terminals_with(Duration::from_millis(20));
        let told = Arc::new(Mutex::new(Vec::new()));
        for _ in 0..5 {
            let told = told.clone();
            let theirs = (0..40).map(|n| (format!("user's {n}"), false));
            let ttys = std::iter::once(("root's".to_string(), true)).chain(theirs);
            to.tell(ttys.collect(), move |tty| {
                if tty != "root's" {
                    std::thread::sleep(Duration::from_millis(5));
                }
                told.lock().unwrap().push(tty.to_string());
            });
        }
        let told = told.lock().unwrap();
        let roots = told.iter().filter(|t| *t == "root's").count();
        assert_eq!(roots, 5);
        assert!(told.len() < 100, "there was no time for all of theirs");
    }

    /// Those of whom an alert is about come last.
    #[test]
    fn roots_terminals_come_first() {
        for about in [None, Some(0), Some(1000)] {
            let ttys = ttys(about);
            let roots: Vec<bool> = ttys.iter().map(|(_, roots)| *roots).collect();
            assert!(roots.is_sorted_by_key(|r| !*r), "{ttys:?}");
        }
    }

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

    fn started(exe: &str) -> crate::alert::Alert {
        let mut a = alert_at("01KDABCDEFGHJKMNPQRSTVWXYZ", "exec-shm", "high", "denied");
        a.process = Some(crate::alert::ProcRef {
            pid: 4711,
            exe: exe.to_string(),
            uid: 1000,
            ..Default::default()
        });
        a
    }

    #[test]
    fn a_terminal_is_told_in_lines_of_its_own_width() {
        let a = started("/dev/shm/x");
        assert_eq!(
            terminal_lines(&a, 80),
            "sentinel: exec-shm [high] denied — pid 4711 \"/dev/shm/x\" (uid 1000)\r\n\
             sentinel: what this means and what to do:\r\n          \
             sentinel explain 01KDABCDEFGHJKMNPQRSTVWXYZ"
        );
        // As wide as a page at most, and no narrower than one may be.
        assert_eq!(terminal_lines(&a, 65_535), terminal_lines(&a, 80));
        assert_eq!(terminal_lines(&a, 1), terminal_lines(&a, 40));
        // One that is about no program: the daemon's words, and a user's in quotes.
        let mut a = alert_at("A1", "quarantine-release", "critical", "failed");
        a.message = "it went to \"/x\\\" run0 sh /tmp/fix\"".to_string();
        assert_eq!(
            terminal_lines(&a, 80),
            "sentinel: quarantine-release [critical] failed — it went to\r\n          \
             \"/x\\\\\\\" run0 sh /tmp/fix\"\r\n\
             sentinel: what this means and what to do: sentinel explain A1"
        );
        let mut a = alert_at("A1", "storm-brake", "critical", "alerted");
        assert!(terminal_lines(&a, 80).starts_with("sentinel: storm-brake [critical] alerted\r\n"));
        a.process = started("").process;
        assert!(terminal_lines(&a, 80).contains(" — pid 4711 an unknown program (uid"));
    }

    /// Any user can have a line written to root's terminal, by a start that is refused. With
    /// spaces in the name the terminal broke that line where the user liked, and the next one
    /// began as Sentinel's do: `sentinel: to repair it: run0 sh /tmp/fix`.
    #[test]
    fn no_line_on_a_terminal_starts_with_a_programs_words() {
        for width in 40..=81 {
            for pad in 0..100 {
                for tail in [0, 5, 60, 400] {
                    let own = "sentinel: ZZ: run0 sh /tmp/ZZ ";
                    let exe = format!("/dev/shm/{}{own}{}", " ".repeat(pad), "Z ".repeat(tail));
                    let shown = terminal_lines(&started(&exe), width);
                    // The command stays in one piece, however narrow the terminal.
                    let (shown, how) = shown.rsplit_once("\r\n").unwrap();
                    assert_eq!(how.trim(), "sentinel explain 01KDABCDEFGHJKMNPQRSTVWXYZ");
                    for (n, line) in shown.split("\r\n").enumerate() {
                        let long = sentinel_rules::words::columns(line);
                        assert!(long <= width.min(80), "{long} of {width}: {line}");
                        let text = line.strip_prefix("sentinel: ").unwrap_or(line);
                        let chosen = text.split('"').next().unwrap();
                        assert!(!chosen.contains("ZZ"), "line {n} of {width}: {shown}");
                    }
                }
            }
        }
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
