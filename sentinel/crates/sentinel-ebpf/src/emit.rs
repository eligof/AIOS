use crate::maps::{COMMITS, DROPS, EVENTS};
use aya_ebpf::maps::ring_buf::{RingBuf, RingBufEntry};
use sentinel_common::wire::{ExecCommit, RawEvent};

/// Count a record a full ring lost: slot 0 `EVENTS`, slot 1 `COMMITS`.
fn count_drop(slot: u32) {
    if let Some(d) = DROPS.get_ptr_mut(slot) {
        unsafe {
            *d += 1;
        }
    }
}

pub fn reserve() -> Option<RingBufEntry<RawEvent>> {
    let e = EVENTS.reserve::<RawEvent>(0);
    if e.is_none() {
        count_drop(0);
    }
    e
}

/// An exec-commit record on `COMMITS` (S5 §3.2).
pub fn reserve_commit() -> Option<RingBufEntry<ExecCommit>> {
    let e = COMMITS.reserve::<ExecCommit>(0);
    if e.is_none() {
        count_drop(1);
    }
    e
}

/// `BPF_RB_NO_WAKEUP`, for the records of forks, exits and execs. To wake the
/// daemon puts the program that does it aside, on the spot (Linux 7.4), and the
/// kernel then skips that program for every other task on the processor: with a
/// dozen programs that fork, hundreds of forks a second went unseen by both
/// programs. So a third one does it, which makes no record ([`wake`]).
pub const WAKES_NOBODY: u64 = 1;
/// `BPF_RB_FORCE_WAKEUP`.
const WAKES: u64 = 2;
/// `BPF_RB_AVAIL_DATA`: how many bytes the daemon has not taken yet.
const WAITING: u64 = 0;
/// With this many bytes waiting, the daemon is awake: it sleeps only when there
/// are none.
const AWAKE: u64 = 16 * 1024;

/// Wake the daemon if a record waits in `ring`, with an item that it skips. When
/// this is skipped itself, or the ring is full, the daemon looks 250 ms after
/// it fell asleep at the latest (`drain` in sentineld).
#[inline(always)]
pub fn wake(ring: &RingBuf) {
    let waiting = ring.query(WAITING);
    if waiting == 0 || waiting > AWAKE {
        return;
    }
    if let Some(e) = ring.reserve::<u64>(0) {
        e.discard(WAKES);
    }
}
