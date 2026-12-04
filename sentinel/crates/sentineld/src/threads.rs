//! The daemon's threads. `std::thread::spawn` panics when no thread can be
//! made -- EAGAIN once a `pids.max` above the daemon or `RLIMIT_NPROC` caps
//! its tasks -- and a panic ends the daemon. Every thread is made with a
//! `Builder`: one the daemon cannot start without is an error its caller
//! returns; one per client connection that cannot be made drops that
//! connection, and the daemon goes on (S5 §1.5, review).

use std::io;
use std::thread::JoinHandle;

/// The exit status of a daemon that cannot go on (S5 §2.6, review): a thread
/// panicked, or the state it locks is poisoned. Not `EXIT_DISABLED`, so the
/// unit's `Restart=always` brings the daemon back onto its pins, and the
/// restart reports the gap.
pub const EXIT_FATAL: i32 = 70;

/// End the daemon at once, for systemd to restart it: `_exit`, no unwinding
/// and no thread joined. Not `abort`: the self-guard refuses every signal to
/// the daemon, its own SIGABRT too.
pub fn fatal(why: &str) -> ! {
    eprintln!("sentineld: {why}; exiting for a restart");
    // SAFETY: _exit ends the process; a restart redoes whatever it cut short.
    unsafe { libc::_exit(EXIT_FATAL) }
}

/// Make a panic in any thread end the daemon (S5 §2.6, review). A thread
/// that panics otherwise dies alone: the drain's would stop the heartbeat
/// and leave a lockdown no restart clears, the process living on; the DNS
/// monitor's, the mount watch's or the upkeep's would stop its work while
/// the heartbeat beats on. The hook runs before any unwinding, so no lock
/// is poisoned either.
pub fn exit_on_panic() {
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        report(info);
        fatal("a thread panicked");
    }));
}

/// Start `f` on a thread named `name`; the error names the thread.
pub fn start<T: Send + 'static>(
    name: &str,
    f: impl FnOnce() -> T + Send + 'static,
) -> io::Result<JoinHandle<T>> {
    std::thread::Builder::new()
        .name(name.to_string())
        .spawn(f)
        .map_err(|e| io::Error::new(e.kind(), format!("cannot start the {name} thread: {e}")))
}

/// Work for a thread, owning what it serves.
pub type Work = Box<dyn FnOnce() + Send + 'static>;

/// Run `work` -- which owns a client's connection -- on a thread `spawn`
/// makes. When none can be made, `work` is dropped with the connection,
/// which the client sees close: false, and never a panic.
pub fn serve_or_drop(work: Work, spawn: impl FnOnce(Work) -> io::Result<()>) -> bool {
    match spawn(work) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("sentineld: dropped a client connection: no thread to serve it: {e}");
            false
        }
    }
}

/// The spawner `serve_or_drop` uses in the daemon: a thread per
/// connection, not joined.
pub fn connection_thread(work: Work) -> io::Result<()> {
    std::thread::Builder::new()
        .name("varlink-conn".to_string())
        .spawn(work)
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    #[test]
    fn a_connection_no_thread_can_serve_is_closed_and_nothing_panics() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let work: Work = Box::new(move || drop(ours));
        // What pthread_create says once pids.max is reached.
        let served = serve_or_drop(work, |_| Err(io::Error::from_raw_os_error(libc::EAGAIN)));
        assert!(!served);
        let mut buf = [0u8; 1];
        assert_eq!((&theirs).read(&mut buf).unwrap(), 0, "the client sees EOF");
    }

    #[test]
    fn a_connection_a_thread_can_serve_is_served() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let work: Work = Box::new(move || {
            use std::io::Write;
            (&ours).write_all(b"x").unwrap();
        });
        assert!(serve_or_drop(work, connection_thread));
        let mut buf = [0u8; 1];
        (&theirs).read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"x");
    }

    #[test]
    fn a_started_thread_carries_its_name() {
        let h = start("hb", || std::thread::current().name().map(str::to_string)).unwrap();
        assert_eq!(h.join().unwrap().as_deref(), Some("hb"));
    }

    // S5 §2.6 (review): a thread that panicked died alone -- the drain's left
    // a lockdown no restart cleared, any other's stopped its work while the
    // heartbeat beat on. The hook ends the process instead. Run in a child
    // process: the hook would end the test binary too.
    #[test]
    fn a_panic_in_any_thread_ends_the_process() {
        if std::env::var_os("SENTINELD_TEST_PANIC_CHILD").is_some() {
            exit_on_panic();
            let _ = std::thread::spawn(|| panic!("boom in a thread holding no lock")).join();
            // Reached only if the panic killed the thread alone.
            std::process::exit(0);
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "threads::tests::a_panic_in_any_thread_ends_the_process",
                "--nocapture",
                "--test-threads",
                "1",
            ])
            .env("SENTINELD_TEST_PANIC_CHILD", "1")
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(EXIT_FATAL), "{out:?}");
        assert!(err.contains("boom in a thread holding no lock"), "{err}");
        assert!(
            err.contains("sentineld: a thread panicked; exiting for a restart"),
            "{err}"
        );
    }
}
