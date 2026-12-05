//! Fair hand-over of the daemon's lock (S5 §2.6). The drain takes the
//! daemon lock once per batch; between batches it waits until every thread
//! that asked for the lock through [`Handover::lock`] or
//! [`Handover::try_lock`] got it, so `LoadGeneration`, the mount watch, the
//! DNS detector and the status tick are never starved by a flood.
//! `std::sync::Mutex` is not fair: without this the drain, which unlocks
//! and relocks at once, keeps winning.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LockResult, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

/// The longest the drain waits for registered waiters between two batches:
/// a waiter that registered and then never takes the lock (it cannot, by
/// construction) does not stall the drain for good. Also how long
/// [`Handover::try_lock`] tries.
pub const HANDOVER_MAX: Duration = Duration::from_millis(50);

/// How often a registered party looks again.
const RECHECK: Duration = Duration::from_micros(100);

#[derive(Debug, Default)]
pub struct Handover {
    pub(crate) waiting: AtomicUsize,
}

impl Handover {
    /// Lock `m` as a waiter the drain makes room for.
    pub fn lock<'a, T>(&self, m: &'a Mutex<T>) -> LockResult<MutexGuard<'a, T>> {
        self.waiting.fetch_add(1, Ordering::SeqCst);
        let g = m.lock();
        self.waiting.fetch_sub(1, Ordering::SeqCst);
        g
    }

    /// Try for `m` as a waiter the drain makes room for, for at most
    /// [`HANDOVER_MAX`]: a busy drain steps aside after its batch, so a
    /// flood does not make the try fail; a lock held for longer -- a
    /// `LoadGeneration` -- does, and the caller skips its turn. A bare
    /// `try_lock` would almost never find the lock free under a flood: the
    /// drain releases it only for as long as it takes to relock. `None` for
    /// a poisoned lock too.
    pub fn try_lock<'a, T>(&self, m: &'a Mutex<T>) -> Option<MutexGuard<'a, T>> {
        self.waiting.fetch_add(1, Ordering::SeqCst);
        let t = Instant::now();
        let g = loop {
            match m.try_lock() {
                Ok(g) => break Some(g),
                Err(TryLockError::WouldBlock) if t.elapsed() < HANDOVER_MAX => {
                    std::thread::sleep(RECHECK)
                }
                Err(_) => break None,
            }
        };
        self.waiting.fetch_sub(1, Ordering::SeqCst);
        g
    }

    /// How many threads wait through [`Handover::lock`] or
    /// [`Handover::try_lock`] now.
    pub fn waiting(&self) -> usize {
        self.waiting.load(Ordering::SeqCst)
    }

    /// The drain, between two batches and holding no lock: wait until
    /// every registered waiter has taken the lock, at most [`HANDOVER_MAX`].
    pub fn yield_to_waiters(&self) {
        let t = Instant::now();
        while self.waiting() > 0 && t.elapsed() < HANDOVER_MAX {
            std::thread::sleep(RECHECK);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    #[test]
    fn a_waiter_is_counted_while_it_waits() {
        let m = Arc::new(Mutex::new(0u32));
        let h = Arc::new(Handover::default());
        let held = m.lock().unwrap();
        let t = {
            let (m, h) = (m.clone(), h.clone());
            std::thread::spawn(move || {
                *h.lock(&m).unwrap() += 1;
            })
        };
        let start = Instant::now();
        while h.waiting() == 0 {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "the waiter never registered"
            );
            std::thread::yield_now();
        }
        drop(held);
        t.join().unwrap();
        assert_eq!(h.waiting(), 0, "and uncounted once it has the lock");
        assert_eq!(*m.lock().unwrap(), 1);
    }

    #[test]
    fn with_nobody_waiting_the_drain_does_not_pause() {
        let h = Handover::default();
        let t = Instant::now();
        h.yield_to_waiters();
        assert!(t.elapsed() < Duration::from_millis(5));
    }

    #[test]
    fn a_waiter_that_never_takes_the_lock_holds_the_drain_back_no_longer_than_the_bound() {
        let h = Handover::default();
        h.waiting.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let t = Instant::now();
        h.yield_to_waiters();
        let e = t.elapsed();
        assert!(e >= HANDOVER_MAX, "{e:?}");
        assert!(e < HANDOVER_MAX * 4, "{e:?}");
    }

    /// The drain: take, hold 1 ms (a batch), release, hand over, again.
    fn busy_drain(
        m: &Arc<Mutex<u32>>,
        h: &Arc<Handover>,
        stop: &Arc<AtomicBool>,
    ) -> std::thread::JoinHandle<()> {
        let (m, h, stop) = (m.clone(), h.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let g = m.lock().unwrap();
                std::thread::sleep(Duration::from_millis(1));
                drop(g);
                h.yield_to_waiters();
            }
        })
    }

    #[test]
    fn a_registered_waiter_gets_in_between_two_batches_of_a_busy_drain() {
        let m = Arc::new(Mutex::new(0u32));
        let h = Arc::new(Handover::default());
        let stop = Arc::new(AtomicBool::new(false));
        let drain = busy_drain(&m, &h, &stop);
        for _ in 0..50 {
            let t = Instant::now();
            *h.lock(&m).unwrap() += 1;
            assert!(t.elapsed() < Duration::from_millis(40), "{:?}", t.elapsed());
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        drain.join().unwrap();
        assert_eq!(*m.lock().unwrap(), 50);
    }

    #[test]
    fn a_try_gets_in_between_two_batches_of_a_busy_drain() {
        // A bare `try_lock` against this drain almost never finds the lock
        // free: it is released for the length of one `yield_to_waiters`
        // with nobody waiting. The status tick would starve under a flood.
        let m = Arc::new(Mutex::new(0u32));
        let h = Arc::new(Handover::default());
        let stop = Arc::new(AtomicBool::new(false));
        let drain = busy_drain(&m, &h, &stop);
        for _ in 0..50 {
            let t = Instant::now();
            *h.try_lock(&m)
                .expect("a busy drain still hands the lock over") += 1;
            assert!(t.elapsed() < Duration::from_millis(40), "{:?}", t.elapsed());
        }
        assert_eq!(h.waiting(), 0);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        drain.join().unwrap();
        assert_eq!(*m.lock().unwrap(), 50);
    }

    #[test]
    fn a_try_skips_a_lock_held_past_the_bound() {
        let m = Mutex::new(0u32);
        let h = Handover::default();
        let held = m.lock().unwrap();
        let t = Instant::now();
        assert!(
            h.try_lock(&m).is_none(),
            "held throughout: the tick is skipped"
        );
        let e = t.elapsed();
        assert!(e >= HANDOVER_MAX, "{e:?}");
        assert!(e < HANDOVER_MAX * 4, "{e:?}");
        assert_eq!(h.waiting(), 0, "and no longer counted");
        drop(held);
        assert!(h.try_lock(&m).is_some(), "free: taken at once");
    }
}
