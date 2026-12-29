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
/// `BPF_RB_FORCE_WAKEUP`, for every other record: without it one wakes the
/// daemon only if nothing else waits, such as a record that woke nobody.
pub const WAKES: u64 = 2;
/// `BPF_RB_AVAIL_DATA`: how many bytes the daemon has not taken yet.
const WAITING: u64 = 0;

/// Wake the daemon if a record waits in `ring`, with an item that it skips. No
/// other task gets the processor before the item is done: the daemon reads
/// nothing past one that is not. When the kernel skips this program the daemon
/// looks 250 ms after it fell asleep at the latest (`drain` in sentineld), and
/// with a full ring it has more to do than it can.
#[inline(always)]
pub fn wake(ring: &RingBuf) {
    if ring.query(WAITING) == 0 {
        return;
    }
    let item = || {
        if let Some(e) = ring.reserve::<u64>(0) {
            e.discard(WAKES);
        }
    };
    unsafe { crate::shim::undisturbed(item) };
}
