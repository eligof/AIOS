//! The final SIGTERM (S5 §2.2). The kernel lets only PID 1 running
//! systemd-shutdown signal a guarded daemon; the daemon obeys only that
//! SIGTERM (with `--no-selfguard` anyone may send one, and it is ignored
//! unless PID 1 is systemd-shutdown). On it, every quarantine is
//! `cgroup.kill`ed -- frozen tasks ignore SIGTERM, and systemd-shutdown
//! would wait its timeout out on them -- and `stopped` is written; the
//! caller then `_exit(0)`s, joining nothing.

use std::path::Path;

use sentinel_common::wire::FileId;

/// What a SIGTERM led to.
#[derive(Debug, PartialEq, Eq)]
pub enum Sigterm {
    /// PID 1 runs systemd-shutdown: the quarantines were killed and
    /// `stopped` written. Holds one line per step that failed.
    Final(Vec<String>),
    /// Anything else.
    Ignored,
}

/// Kill what is in every `q-*` cgroup directly under `slice`, read from the
/// filesystem rather than the daemon's registry: no lock is taken, so a
/// daemon wedged holding its own lock still clears the way. Returns one
/// line per failure.
pub fn kill_quarantines(slice: &Path) -> Vec<String> {
    let entries = match std::fs::read_dir(slice) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => return vec![format!("{}: {e}", slice.display())],
    };
    let mut failed = Vec::new();
    for e in entries.flatten() {
        let is_dir = e.file_type().is_ok_and(|t| t.is_dir());
        let name = e.file_name();
        if !is_dir || !name.to_str().is_some_and(|n| n.starts_with("q-")) {
            continue;
        }
        let path = e.path();
        if let Err(err) = crate::loader::kill_all_in(&path.to_string_lossy()) {
            failed.push(format!("{}: {err}", path.join("cgroup.kill").display()));
        }
    }
    failed
}

/// Decide a SIGTERM and, when it is the final one, act on it -- all but the
/// `_exit`, which the caller makes. `pid1` is PID 1's executable now,
/// `shutdown` systemd-shutdown's as recorded at start.
pub fn on_sigterm(
    pid1: Option<FileId>,
    shutdown: Option<FileId>,
    slice: &Path,
    state: &Path,
) -> Sigterm {
    if !crate::loader::shutdown_matches(pid1, shutdown) {
        return Sigterm::Ignored;
    }
    let mut failed = kill_quarantines(slice);
    if let Err(e) = crate::status::write_stopped(state) {
        failed.push(format!("{}: {e}", state.display()));
    }
    Sigterm::Final(failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_common::wire::FileId;

    fn id(ino: u64) -> FileId {
        FileId {
            kind: 2,
            dev: 9,
            id: 9,
            ino,
        }
    }

    fn read(p: &std::path::Path) -> String {
        std::fs::read_to_string(p).unwrap()
    }

    #[test]
    fn the_final_sigterm_kills_every_quarantine_and_writes_stopped() {
        let d = tempfile::tempdir().unwrap();
        let slice = d.path().join("slice");
        for n in ["q-A", "q-B", "other"] {
            std::fs::create_dir_all(slice.join(n)).unwrap();
        }
        std::fs::write(slice.join("q-file"), "").unwrap();
        let state = d.path().join("state");
        std::fs::write(&state, "ok").unwrap();
        assert_eq!(
            on_sigterm(Some(id(5)), Some(id(5)), &slice, &state),
            Sigterm::Final(vec![])
        );
        for n in ["q-A", "q-B"] {
            assert_eq!(read(&slice.join(n).join("cgroup.kill")), "1", "{n}");
        }
        assert!(
            !slice.join("other/cgroup.kill").exists(),
            "not a quarantine"
        );
        assert_eq!(read(&state), "stopped");
    }

    #[test]
    fn any_other_pid_1_is_ignored_and_touches_nothing() {
        let d = tempfile::tempdir().unwrap();
        let slice = d.path().join("slice");
        std::fs::create_dir_all(slice.join("q-A")).unwrap();
        let state = d.path().join("state");
        std::fs::write(&state, "ok").unwrap();
        for (pid1, shutdown) in [
            (Some(id(4)), Some(id(5))),
            (None, Some(id(5))),
            (Some(id(5)), None),
            (None, None),
        ] {
            assert_eq!(on_sigterm(pid1, shutdown, &slice, &state), Sigterm::Ignored);
        }
        assert!(!slice.join("q-A/cgroup.kill").exists());
        assert_eq!(read(&state), "ok");
    }

    #[test]
    fn no_quarantine_slice_is_nothing_to_kill() {
        let d = tempfile::tempdir().unwrap();
        assert!(kill_quarantines(&d.path().join("missing")).is_empty());
    }

    #[test]
    fn a_kill_that_fails_is_reported_and_the_rest_go_on() {
        let d = tempfile::tempdir().unwrap();
        let slice = d.path().join("slice");
        // cgroup.kill a directory: the write fails.
        std::fs::create_dir_all(slice.join("q-A/cgroup.kill")).unwrap();
        std::fs::create_dir_all(slice.join("q-B")).unwrap();
        let failed = kill_quarantines(&slice);
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert!(failed[0].contains("q-A"), "{failed:?}");
        assert_eq!(read(&slice.join("q-B/cgroup.kill")), "1");
    }
}
