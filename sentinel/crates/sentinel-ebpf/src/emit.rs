use crate::maps::{COMMITS, DROPS, EVENTS};
use aya_ebpf::maps::ring_buf::RingBufEntry;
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

/// DIAGNOSIS ONLY: wake the daemon (BPF_RB_FORCE_WAKEUP) with an item it skips.
/// It sleeps only when nothing waits: with this much waiting, it is awake.
pub fn wake() {
    if EVENTS.query(0) > 16384 {
        return;
    }
    if let Some(e) = EVENTS.reserve::<u64>(0) {
        e.discard(2);
    }
}
