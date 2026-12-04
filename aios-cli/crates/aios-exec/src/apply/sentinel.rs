//! Telling the running daemon about a new generation (spec §11.3).

use super::{Mode, Run};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

/// Rule compilation and the map swap take milliseconds; 30 s only bounds a wedged daemon,
/// so `aios apply` cannot hang after its commit point.
const LOAD_TIMEOUT: Duration = Duration::from_secs(30);

/// What `LoadGeneration` did, for the apply report.
#[derive(Debug, Clone, PartialEq)]
pub enum Loaded {
    /// The daemon swapped the rules; the lines are its change summary.
    Swapped(Vec<String>),
    /// The daemon rejected them and kept the rules it had.
    Rejected(Vec<String>),
    /// No daemon answered: the rules take effect at the next boot.
    NotRunning(String),
    /// The daemon accepted the call and then did not answer in time. It may still apply the
    /// rules later, so this is not "not running": the text is the timeout, not a cause.
    NoAnswer(String),
    /// The daemon answered with a reply that cannot be read (malformed, or
    /// past the client's size limit; review finding F10). It is running, and
    /// may or may not have loaded the rules.
    BadReply(String),
}

impl Loaded {
    /// The warnings this outcome adds to the apply report. A swap is not a
    /// warning: it is what was asked for.
    pub fn warnings(&self) -> Vec<String> {
        match self {
            Loaded::Swapped(_) => Vec::new(),
            Loaded::Rejected(errors) => vec![format!(
                "sentineld rejected the new rules and kept the running set: {}",
                errors.join("; ")
            )],
            Loaded::NotRunning(why) => vec![format!(
                "sentineld is not reachable ({why}); the new rules take effect at the next boot"
            )],
            Loaded::NoAnswer(after) => vec![format!(
                "sentineld did not answer within {after}; it may still load the new rules, \
                 otherwise they take effect at the next boot"
            )],
            Loaded::BadReply(why) => vec![format!(
                "sentineld answered with a reply aios cannot read ({why}); it may or may not \
                 have loaded the new rules: check `sentinel status`, otherwise they take effect \
                 at the next boot"
            )],
        }
    }
}

impl Loaded {
    /// [`warnings`](Self::warnings), except that a daemon nobody can reach is no news when the
    /// generation being applied turns Sentinel off: there is nothing running to tell.
    pub fn warnings_for(&self, sentinel_enabled: bool) -> Vec<String> {
        if !sentinel_enabled && matches!(self, Loaded::NotRunning(_)) {
            return Vec::new();
        }
        self.warnings()
    }
}

/// The strings of `v[parameters][key]`, when it is an array.
fn strings(v: &serde_json::Value, key: &str) -> Vec<String> {
    v.get("parameters")
        .and_then(|p| p.get(key))
        .and_then(|a| a.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Call `LoadGeneration` on `socket` for generation `generation` with the rule `files`
/// (name -> TOML text), the rendered `sentinel.toml` text `config` and the manifest `commit`,
/// waiting at most `LOAD_TIMEOUT` for the answer. The files travel in
/// the call: `aios apply` has a private mount namespace, so a path of ours means nothing to
/// sentineld.
pub fn load_generation(
    socket: &Path,
    generation: &str,
    files: &BTreeMap<String, String>,
    config: &str,
    commit: &str,
) -> Loaded {
    load_generation_within(socket, generation, files, config, commit, LOAD_TIMEOUT)
}

fn load_generation_within(
    socket: &Path,
    generation: &str,
    files: &BTreeMap<String, String>,
    config: &str,
    commit: &str,
    timeout: Duration,
) -> Loaded {
    let mut c = match sentinel_client::Client::connect(&socket.to_string_lossy()) {
        Ok(c) => c,
        Err(e) => return Loaded::NotRunning(e.to_string()),
    };
    if let Err(e) = c.set_timeout(Some(timeout)) {
        return Loaded::NotRunning(e.to_string());
    }
    let params = serde_json::json!({
        "gen": generation,
        "files": files,
        "config": config,
        "commit": commit,
    });
    match c.call_raw("LoadGeneration", params) {
        Ok(v) => match sentinel_client::reply_error_name(&v) {
            Some(name) => {
                let mut errors = strings(&v, "errors");
                if errors.is_empty() {
                    errors.push(name);
                }
                Loaded::Rejected(errors)
            }
            None => Loaded::Swapped(strings(&v, "changes")),
        },
        Err(e) if sentinel_client::is_bad_reply(&e) => Loaded::BadReply(e.to_string()),
        Err(e) if sentinel_client::is_timeout(&e) => {
            Loaded::NoAnswer(format!("{}s", timeout.as_secs_f32()))
        }
        Err(e) => Loaded::NotRunning(e.to_string()),
    }
}

impl Run<'_> {
    /// Spec §11.3: after the generation is built, load its rules into the running
    /// sentineld. The rules are the files `render_etc` wrote into the new generation, sent
    /// in the call (see `load_generation`); `/etc` is the booted generation's, so reading it
    /// would reload the old set.
    /// Every outcome is a warning, never an error: the generation is installed, so the
    /// caller adds the returned warnings to its own list, in order.
    /// Nothing happens in bootstrap (the target has no daemon yet). A manifest that
    /// disables Sentinel still calls the daemon, so it can raise its alert about the change;
    /// if none answers there is nothing to warn about.
    pub(super) fn load_sentinel(&self) -> Vec<String> {
        if !matches!(self.ctx.mode, Mode::Apply { .. }) {
            return Vec::new();
        }
        let config = self
            .ctx
            .manifest
            .sentinel
            .clone()
            .unwrap_or_default()
            .config;
        let l = self.ctx.layout;
        let loaded = load_generation(
            &l.sentinel_socket,
            &format!("gen-{}", self.gen),
            &self.sentinel_rules,
            self.sentinel_config.as_deref().unwrap_or_default(),
            &self.manifest_commit,
        );
        if let Loaded::Swapped(changes) = &loaded {
            for line in changes {
                eprintln!("aios: sentinel: {line}");
            }
        }
        loaded.warnings_for(config.enable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;

    /// A fake daemon: bound before the thread starts, it accepts once, reads one frame,
    /// sends the request on the channel and answers with `reply` plus a NUL.
    fn daemon(sock: &Path, reply: &'static str) -> mpsc::Receiver<serde_json::Value> {
        let listener = UnixListener::bind(sock).unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 1024];
            while !req.ends_with(&[0]) {
                let n = s.read(&mut b).unwrap();
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&b[..n]);
            }
            req.pop();
            tx.send(serde_json::from_slice(&req).unwrap()).unwrap();
            s.write_all(reply.as_bytes()).unwrap();
            s.write_all(&[0]).unwrap();
        });
        rx
    }

    fn one_file() -> BTreeMap<String, String> {
        BTreeMap::from([("a.toml".to_string(), "[[rule]]\nid = \"x\"\n".to_string())])
    }

    fn load(reply: &'static str) -> (Loaded, serde_json::Value) {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("s");
        let rx = daemon(&sock, reply);
        let loaded = load_generation(&sock, "gen-0008", &one_file(), "enable = true\n", "abc123");
        (loaded, rx.recv().unwrap())
    }

    #[test]
    fn a_swap_reports_the_changes_and_no_warning() {
        let (loaded, req) = load(
            r#"{"parameters":{"ok":true,"changes":["+ exec-shm","reverse-shell: action freeze → kill"]}}"#,
        );
        assert_eq!(
            loaded,
            Loaded::Swapped(vec![
                "+ exec-shm".into(),
                "reverse-shell: action freeze → kill".into()
            ])
        );
        assert!(loaded.warnings().is_empty());
        assert_eq!(req["method"], "io.aios.Sentinel.LoadGeneration");
        assert_eq!(req["parameters"]["gen"], "gen-0008");
        assert_eq!(req["parameters"]["files"], serde_json::json!(one_file()));
        assert!(req["parameters"].get("dir").is_none());
        assert_eq!(req["parameters"]["config"], "enable = true\n");
        assert_eq!(req["parameters"]["commit"], "abc123");
    }

    #[test]
    fn nothing_running_and_sentinel_off_is_not_worth_a_warning() {
        let gone = Loaded::NotRunning("no socket".into());
        assert!(gone.warnings_for(false).is_empty());
        assert_eq!(gone.warnings_for(true).len(), 1);
        let rejected = Loaded::Rejected(vec!["bad".into()]);
        assert_eq!(rejected.warnings_for(false).len(), 1);
        let silent = Loaded::NoAnswer("30s".into());
        assert_eq!(silent.warnings_for(false).len(), 1);
    }

    #[test]
    fn rejected_rules_warn_that_the_running_set_was_kept() {
        let (loaded, _) = load(
            r#"{"error":"io.aios.Sentinel.InvalidRules","parameters":{"errors":["bad.toml: no id"]}}"#,
        );
        let w = loaded.warnings();
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("kept the running set") && w[0].contains("bad.toml: no id"));
    }

    #[test]
    fn an_absent_socket_means_the_next_boot() {
        let d = tempfile::tempdir().unwrap();
        let loaded = load_generation(&d.path().join("none"), "gen-0008", &one_file(), "", "");
        assert!(matches!(loaded, Loaded::NotRunning(_)));
        let w = loaded.warnings();
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("next boot"), "{w:?}");
    }

    #[test]
    fn a_reply_without_changes_is_an_empty_swap() {
        let (loaded, _) = load(r#"{"parameters":{"ok":true}}"#);
        assert_eq!(loaded, Loaded::Swapped(vec![]));
    }

    #[test]
    fn an_error_without_a_list_still_names_itself() {
        for reply in [
            r#"{"error":"io.aios.Sentinel.PermissionDenied","parameters":{}}"#,
            r#"{"error":"io.aios.Sentinel.PermissionDenied","parameters":{"errors":[]}}"#,
        ] {
            let (loaded, _) = load(reply);
            assert!(
                loaded.warnings()[0].contains("PermissionDenied"),
                "{loaded:?}"
            );
        }
    }

    #[test]
    fn a_daemon_that_dies_mid_call_is_not_running() {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("s");
        let l = UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || drop(l.accept()));
        let loaded = load_generation(&sock, "gen-0008", &one_file(), "", "");
        assert!(matches!(loaded, Loaded::NotRunning(_)), "{loaded:?}");
    }

    #[test]
    fn a_daemon_that_never_answers_is_a_timeout_not_an_absence() {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("s");
        let l = UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            let (_s, _) = l.accept().unwrap();
            std::thread::sleep(Duration::from_secs(10));
        });
        let t = std::time::Instant::now();
        let loaded = load_generation_within(
            &sock,
            "gen-0008",
            &one_file(),
            "",
            "",
            Duration::from_millis(100),
        );
        assert!(t.elapsed() < Duration::from_secs(5));
        assert!(matches!(loaded, Loaded::NoAnswer(_)), "{loaded:?}");
        let w = loaded.warnings();
        assert!(
            w[0].contains("did not answer") && w[0].contains("may still load"),
            "{w:?}"
        );
    }

    #[test]
    fn a_malformed_reply_is_its_own_warning_not_an_absent_daemon() {
        let (loaded, _) = load("{not json");
        assert!(matches!(loaded, Loaded::BadReply(_)), "{loaded:?}");
        let w = loaded.warnings_for(false);
        assert_eq!(
            w.len(),
            1,
            "a daemon that answered is news even when Sentinel is turned off"
        );
        assert!(
            w[0].contains("cannot read") && !w[0].contains("not reachable"),
            "{w:?}"
        );
    }

    #[test]
    fn an_oversized_reply_is_a_bad_reply_not_a_timeout() {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("s");
        let l = UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0u8; 1024];
            let _ = s.read(&mut b);
            let chunk = vec![b'x'; 1 << 20];
            for _ in 0..=(sentinel_client::MAX_REPLY >> 20) {
                if s.write_all(&chunk).is_err() {
                    return;
                }
            }
        });
        let loaded = load_generation_within(
            &sock,
            "gen-0008",
            &one_file(),
            "",
            "",
            Duration::from_secs(20),
        );
        assert!(matches!(loaded, Loaded::BadReply(_)), "{loaded:?}");
    }
}
