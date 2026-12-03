//! The heartbeat (spec §8.3, S5 §2.6). Its thread owns its own handle on
//! the pinned `HEARTBEAT` map and takes no daemon or kernel lock, so no
//! event flood can hold a beat up. It beats only while the drain shows
//! progress -- an iteration counter that moved since the last tick -- so a
//! wedged daemon still lets the kernel's lockdown arm.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use crate::kernel::KernelError;

/// Where a beat goes: `HEARTBEAT[0]`, through the daemon's own handle.
pub trait Beat: Send {
    fn beat(&mut self, ns: u64) -> Result<(), KernelError>;
}

/// Beat only when the drain made progress since the last tick.
#[derive(Debug, Default)]
pub struct ProgressGate {
    last: Option<u64>,
}

impl ProgressGate {
    /// Whether to beat, given the drain's iteration count now: on the first
    /// tick (a restart ends its predecessor's lockdown at once), then on
    /// every tick after the count moved.
    pub fn tick(&mut self, count: u64) -> bool {
        let beat = self.last != Some(count);
        self.last = Some(count);
        beat
    }
}

/// `CLOCK_MONOTONIC` now, in ns: the clock `bpf_ktime_get_ns` reads.
pub fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is a valid out-pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// One tick: beat `now` if the drain moved. True when it beat. A failed
/// write is logged; the next tick tries again.
pub fn tick(gate: &mut ProgressGate, progress: &AtomicU64, beat: &mut dyn Beat, now: u64) -> bool {
    if !gate.tick(progress.load(Ordering::Relaxed)) {
        return false;
    }
    if let Err(e) = beat.beat(now) {
        eprintln!("sentineld: heartbeat: {e}");
    }
    true
}

/// The heartbeat thread's loop.
pub fn run(beat: &mut dyn Beat, progress: &AtomicU64, stop: &AtomicBool, every: Duration) {
    let mut gate = ProgressGate::default();
    while !stop.load(Ordering::Relaxed) {
        tick(&mut gate, progress, beat, monotonic_ns());
        std::thread::sleep(every);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[derive(Default)]
    struct FakeBeat {
        beats: Vec<u64>,
    }

    impl Beat for FakeBeat {
        fn beat(&mut self, ns: u64) -> Result<(), crate::kernel::KernelError> {
            self.beats.push(ns);
            Ok(())
        }
    }

    #[test]
    fn the_first_tick_beats_and_then_only_progress_does() {
        let mut g = ProgressGate::default();
        assert!(
            g.tick(0),
            "the first tick beats: a restart's lockdown ends at once"
        );
        assert!(!g.tick(0), "no progress since");
        assert!(g.tick(1));
        assert!(!g.tick(1));
        assert!(g.tick(7), "any move counts, not a step of one");
    }

    #[test]
    fn a_tick_writes_the_clock_only_while_the_drain_moves() {
        let mut b = FakeBeat::default();
        let progress = AtomicU64::new(0);
        let mut g = ProgressGate::default();
        assert!(tick(&mut g, &progress, &mut b, 100));
        assert!(
            !tick(&mut g, &progress, &mut b, 200),
            "a wedged drain: no beat"
        );
        progress.fetch_add(1, Ordering::Relaxed);
        assert!(tick(&mut g, &progress, &mut b, 300));
        assert!(!tick(&mut g, &progress, &mut b, 400));
        assert_eq!(b.beats, vec![100, 300]);
    }

    #[test]
    fn the_monotonic_clock_moves_forward() {
        let a = monotonic_ns();
        let b = monotonic_ns();
        assert!(a > 0 && b >= a);
    }
}
