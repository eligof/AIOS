use crate::maps::{ACTIVE_SET, CONFIG, HEARTBEAT, LOCKDOWN_COUNTS, RULES, RULE_COUNT};
use aya_ebpf::helpers::{bpf_ktime_get_ns, bpf_loop};
use sentinel_common::event::{Action, Mode};
use sentinel_common::facts::Facts;
use sentinel_common::rule::{eval as rule_match, rule_slot, MAX_RULES};
use sentinel_common::wire::{FsId, KVerdict, RawEvent, CFG_ENFORCE};

/// §8.3: lockdown is on when the heartbeat is stale by more than
/// `lockdown_after_ns`. Before the first heartbeat (0) there is no lockdown.
pub fn lockdown_active() -> bool {
    let hb = HEARTBEAT.get(0).copied().unwrap_or(0);
    if hb == 0 {
        return false;
    }
    let after = CONFIG
        .get(0)
        .map(|c| c.lockdown_after_ns)
        .unwrap_or(5_000_000_000);
    let now = unsafe { bpf_ktime_get_ns() };
    now.saturating_sub(hb) > after
}

/// Is a file on filesystem `fs`, reached through mount `mnt_id`, on `/usr`
/// (S5 §3.1)? By filesystem when the daemon trusts `/usr`'s identity, by
/// the mount otherwise, as before §3. False before `CONFIG` is written.
#[inline(always)]
pub fn on_usr(fs: &FsId, mnt_id: u32) -> bool {
    match CONFIG.get(0) {
        Some(c) if c.usr_fs.is_set() => *fs == c.usr_fs,
        Some(c) => c.usr_mnt_id != 0 && mnt_id == c.usr_mnt_id,
        None => false,
    }
}

pub fn count_lockdown(hook: u32) {
    if let Some(p) = LOCKDOWN_COUNTS.get_ptr_mut(hook) {
        unsafe {
            *p += 1;
        }
    }
}

/// The rule-table set the hooks read now (S5 §1.6). Read once per event --
/// in `facts_kern::judge` by a hook that decides, in `fill_header` by one
/// that only records -- and the facts, the walk and the header use that
/// copy, so one event never mixes two sets.
pub fn active_set() -> u32 {
    ACTIVE_SET.get(0).copied().unwrap_or(0) & 1
}

pub struct Verdict {
    pub matched: i32,
    pub deny: bool,
    pub would_deny: bool,
}

struct WalkCtx {
    kind: u8,
    /// The set this walk reads, fixed for the whole event.
    set: u32,
    facts: Facts,
    v: Verdict,
}

/// `bpf_loop` callback: one rule. Returns 0 to continue. The verifier checks
/// this body once (not once per unrolled iteration), which keeps the 64-rule
/// walk far inside the instruction budget.
unsafe extern "C" fn walk_one(i: u64, ctx: *mut core::ffi::c_void) -> i64 {
    let c = &mut *(ctx as *mut WalkCtx);
    if let Some(r) = RULES.get(rule_slot(c.set, i as u32)) {
        if r.on == c.kind && rule_match(r, &c.facts) {
            if c.v.matched < 0 {
                c.v.matched = i as i32;
            }
            if r.action == Action::Deny as u8 {
                if r.mode == Mode::Enforce as u8 {
                    if !c.v.deny {
                        c.v.matched = i as i32;
                    }
                    c.v.deny = true;
                } else {
                    c.v.would_deny = true;
                }
            }
        }
    }
    0
}

/// Walk `set`'s compiled kernel rules whose `on` equals `kind`; the first
/// Deny+Enforce match wins the deny and names the rule, else the first match
/// names it. Bounded by MAX_RULES (and `bpf_loop`'s own cap). `matched` is a
/// position within the set, which is what user space indexes its own copy by.
pub fn evaluate(kind: u8, facts: &Facts, set: u32) -> Verdict {
    let count = RULE_COUNT.get(set).copied().unwrap_or(0);
    let n = if count > MAX_RULES as u32 {
        MAX_RULES as u32
    } else {
        count
    };
    let mut c = WalkCtx {
        kind,
        set,
        facts: *facts,
        v: Verdict {
            matched: -1,
            deny: false,
            would_deny: false,
        },
    };
    unsafe {
        bpf_loop(
            n,
            walk_one as *mut core::ffi::c_void,
            &mut c as *mut WalkCtx as *mut core::ffi::c_void,
            0,
        );
    }
    c.v
}

/// Evaluate an event being built against the set its header names.
///
/// # Safety
/// `p` points at a reserved event whose header `fill_header` has filled.
pub unsafe fn evaluate_event(p: *const RawEvent) -> Verdict {
    evaluate((*p).hdr.kind, &Facts((*p).hdr.facts), (*p).hdr.set as u32)
}

/// What the kernel answers for a verdict (S5 §2.5): `Some(-EPERM)` when a
/// Deny+Enforce rule matched and the global `CFG_ENFORCE` gate is set.
/// Decided before the ring; the record follows, best-effort.
#[inline(always)]
pub fn deny_of(v: &Verdict) -> Option<i32> {
    let enforce = CONFIG
        .get(0)
        .map(|c| c.flags & CFG_ENFORCE != 0)
        .unwrap_or(false);
    if v.deny && enforce {
        Some(-1) // -EPERM
    } else {
        None
    }
}

/// Record a verdict on a reserved event: the rule it names, and `Denied`
/// (when the hook refuses) or `WouldDeny`.
///
/// # Safety
/// `p` points at a reserved event whose header is filled.
#[inline(always)]
pub unsafe fn record_verdict(p: *mut RawEvent, v: &Verdict, denied: bool) {
    (*p).hdr.matched_rule = v.matched;
    if denied {
        (*p).hdr.kverdict = KVerdict::Denied as u8;
    } else if v.would_deny {
        (*p).hdr.kverdict = KVerdict::WouldDeny as u8;
    }
}
