//! The pins' mount watch (S5 §1.2). The self-guard refuses the unmounts,
//! moves and propagation changes it can see, but `mount_setattr(2)` reaches
//! no LSM hook on 7.3, and an unmount that propagates through a peer mount
//! made by a bind of a guarded one reaches it only as the bind's unmount.
//! This thread wakes on every change of the daemon's mount table
//! (`POLLPRI` on `/proc/self/mountinfo`), and on a slow timer besides,
//! has the kernel check its pins and re-pin what was taken, and raises
//! what it finds as a critical alert. The same wake-ups re-resolve
//! `exe_on` and `/usr` by filesystem identity (S5 §3.1,
//! `Daemon::filesystems_changed`), and which home binds are in place
//! (S5 §3.3).

use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::daemon::Daemon;
use crate::kernel::Kernel;

/// How often the pins are checked when the mount table has not changed.
const IDLE_CHECK: Duration = Duration::from_secs(5);
/// How long one `poll` waits, so `stop` is seen.
const POLL_MS: i32 = 500;

/// `shutdown` is systemd-shutdown's identity as recorded at start: while PID 1
/// runs it, what the watch finds raises nothing (`Daemon::on_pin_watch`).
pub fn run(
    daemon: Arc<Mutex<Daemon>>,
    kernel: Arc<Mutex<Box<dyn Kernel>>>,
    handover: Arc<crate::handover::Handover>,
    stop: Arc<AtomicBool>,
    shutdown: Option<sentinel_common::wire::FileId>,
) {
    let mountinfo = match std::fs::File::open("/proc/self/mountinfo") {
        Ok(f) => f,
        Err(e) => {
            eprintln!("sentineld: cannot watch the mount table: {e}");
            return;
        }
    };
    let mut last = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        let mut pfd = libc::pollfd {
            fd: mountinfo.as_raw_fd(),
            events: libc::POLLPRI,
            revents: 0,
        };
        // SAFETY: one valid pollfd; the fd outlives the call.
        let n = unsafe { libc::poll(&mut pfd, 1, POLL_MS) };
        let changed = n > 0 && pfd.revents & (libc::POLLPRI | libc::POLLERR) != 0;
        if !changed && last.elapsed() < IDLE_CHECK {
            continue;
        }
        last = Instant::now();
        // Lock order is daemon then kernel, everywhere; the daemon through
        // the hand-over, so a flood's drain makes room (S5 §2.6).
        let Ok(mut d) = handover.lock(&daemon) else {
            continue;
        };
        let Ok(mut k) = kernel.lock() else {
            continue;
        };
        // S5 §3.1: what exe_on and /usr name may have moved; S5 §3.3:
        // which home binds are in place.
        d.filesystems_changed(k.as_mut());
        // S5 §1.4: whether the alert store is still where its path says.
        d.look_at_store(k.wall_ms(), || crate::loader::pid1_is_shutdown(shutdown));
        let found = match k.check_pins() {
            Ok(None) => continue,
            Ok(Some(what)) => what,
            Err(e) => format!("Sentinel's pins were taken and could not be made again: {e}"),
        };
        let now = k.wall_ms();
        drop(k);
        d.on_pin_watch(&found, now, crate::loader::pid1_is_shutdown(shutdown));
    }
}
