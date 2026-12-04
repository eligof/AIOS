use crate::shim::{self, TaskCore};
use aya_ebpf::helpers::bpf_ktime_get_ns;
use sentinel_common::facts::*;
use crate::maps::{CIDRS, PORTS, UID_LITERALS};
use sentinel_common::rule::{
    cidr_slot, port_slot, uid_slot, MAX_CIDRS, MAX_PORT_SETS, MAX_UID_LITERALS,
};
use sentinel_common::wire::{CidrEntry, RawEvent};

/// Fill the common header from the current task; returns the task core for reuse.
pub fn fill_header(ev: *mut RawEvent, kind: u8) -> Option<TaskCore> {
    let c = unsafe { shim::current_core()? };
    fill_header_with(ev, kind, c, crate::engine::active_set())
}

/// Fill the common header from `task`, not the current task: for a report
/// about a task the kernel acts on outside its own context (plan amendment
/// 13).
pub fn fill_header_for(
    ev: *mut RawEvent,
    kind: u8,
    task: *const core::ffi::c_void,
) -> Option<TaskCore> {
    let c = unsafe { shim::task_core(task)? };
    fill_header_with(ev, kind, c, crate::engine::active_set())
}

fn fill_header_with(ev: *mut RawEvent, kind: u8, c: TaskCore, set: u32) -> Option<TaskCore> {
    unsafe {
        (*ev).hdr.kind = kind;
        (*ev).hdr.kverdict = 0;
        (*ev).hdr.guard = 0;
        // The set that judges this event (S5 §1.6): read once, by the
        // caller, and used by the facts and the rule walk alike.
        (*ev).hdr.set = set as u8;
        (*ev).hdr.matched_rule = -1;
        (*ev).hdr.pid = c.pid;
        (*ev).hdr.tid = c.tid;
        (*ev).hdr.ppid = c.ppid;
        (*ev).hdr.uid = c.uid;
        (*ev).hdr.euid = c.euid;
        (*ev).hdr._pad1 = 0;
        (*ev).hdr.cgroup_id = c.cgroup_id;
        (*ev).hdr.ts_ns = bpf_ktime_get_ns();
        (*ev).hdr.facts = [0; NGROUPS];
        (*ev).hdr._pad2 = 0;
    }
    Some(c)
}

/// What a hook decides by (S5 §2.5), built on the BPF stack before any ring
/// space is reserved: the one `ACTIVE_SET` read, the task's uid and tgid and
/// the 28-byte facts. No per-CPU scratch: a non-sleepable LSM program can be
/// preempted on a fully preemptible kernel, and another task on the same
/// CPU would overwrite it mid-evaluation. The rest of the task core is read
/// again for the record (`fill_header_judged`): held through the walk, it
/// would cost the hooks 40 bytes of their 512.
pub struct Judge {
    pub set: u32,
    pub uid: u32,
    pub pid: u32,
    /// False when the task could not be read: the facts then lack what
    /// needs it, and the verdict is what the rest decides.
    pub known: bool,
    pub facts: Facts,
}

/// Start judging the current task: the set, its uid and tgid, and its uid
/// facts.
#[inline(always)]
pub fn judge() -> Judge {
    let set = crate::engine::active_set();
    let mut j = Judge {
        set,
        uid: 0,
        pid: 0,
        known: false,
        facts: Facts::new(),
    };
    if let Some(c) = unsafe { shim::current_core() } {
        j.uid = c.uid;
        j.pid = c.pid;
        j.known = true;
        uid_facts(&mut j.facts, set, c.uid);
    }
    j
}

/// Fill a reserved event's header for a judgement: the task as
/// `fill_header` reads it, then the set and the facts that decided -- over
/// `fill_header`'s own read of the set, which a swap may have flipped since
/// -- so user space names a hit by what judged it. False when the task could
/// not be read: the caller discards the entry, and the verdict it computed
/// stands.
#[inline(always)]
pub fn fill_header_judged(ev: *mut RawEvent, kind: u8, j: &Judge) -> bool {
    if fill_header(ev, kind).is_none() {
        return false;
    }
    unsafe {
        (*ev).hdr.set = j.set as u8;
        (*ev).hdr.facts = j.facts.0;
    }
    true
}

/// uid summary facts (§5.2): user (>=1000) / system (<1000), and the
/// literal-uid slots of `set` equal to `uid` (an unused slot holds
/// `u32::MAX`; the loader fills the whole set).
#[inline(always)]
pub fn uid_facts(f: &mut Facts, set: u32, uid: u32) {
    f.0[G_UID] |= if uid >= 1000 { U_USER } else { U_SYSTEM };
    let mut i: u32 = 0;
    while i < MAX_UID_LITERALS as u32 {
        if let Some(v) = UID_LITERALS.get(uid_slot(set, i)) {
            if *v == uid && uid != u32::MAX {
                f.0[G_UID] |= uid_literal_bit(i as usize);
            }
        }
        i += 1;
    }
}

/// The uid facts of a reserved event, for the hooks that only record (the
/// self-guard reports, memfd, module, write_refused). Or-ed into the header
/// in place: `Facts` is a `repr(C)` wrapper of the header's group array, and
/// a copy on the stack would deepen every guard refusal's call chain toward
/// the 512 bytes (S5 §2.5; `file_open`'s is the deepest).
pub fn set_uid_facts(ev: *mut RawEvent, uid: u32) {
    const _: () = assert!(
        core::mem::size_of::<Facts>() == core::mem::size_of::<[u32; NGROUPS]>()
            && core::mem::align_of::<Facts>() == core::mem::align_of::<[u32; NGROUPS]>()
    );
    unsafe {
        let f = &mut *(core::ptr::addr_of_mut!((*ev).hdr.facts) as *mut Facts);
        uid_facts(f, (*ev).hdr.set as u32, uid);
    }
}

/// Family-aware prefix match of `addr` against a CIDR entry.
fn cidr_match(addr: &[u8; 16], e: &CidrEntry) -> bool {
    let prefix = e.prefix as usize;
    if prefix > 128 {
        return false;
    }
    let full = prefix / 8;
    let rem = (prefix % 8) as u32;
    let mut i = 0usize;
    while i < 16 {
        if i < full {
            if addr[i] != e.addr[i] {
                return false;
            }
        } else if i == full && rem != 0 {
            let mask = 0xffu8 << (8 - rem);
            if (addr[i] ^ e.addr[i]) & mask != 0 {
                return false;
            }
        }
        i += 1;
    }
    true
}

/// Destination CIDR facts: `slot_bit` for every used CIDR of `set`
/// containing the address.
#[inline(always)]
pub fn dest_facts(f: &mut Facts, set: u32, a: &shim::SockAddr) {
    let mut i: u32 = 0;
    while i < MAX_CIDRS as u32 {
        if let Some(e) = CIDRS.get(cidr_slot(set, i)) {
            if e.used != 0 && e.family as u16 == a.family && cidr_match(&a.addr, e) {
                f.0[G_DEST] |= slot_bit((e.slot & 31) as usize);
            }
        }
        i += 1;
    }
}

/// Destination port facts: `slot_bit` for every used range of `set`
/// containing the port.
#[inline(always)]
pub fn port_facts(f: &mut Facts, set: u32, port: u16) {
    let mut i: u32 = 0;
    while i < MAX_PORT_SETS as u32 {
        if let Some(r) = PORTS.get(port_slot(set, i)) {
            if r.used != 0 && port >= r.lo && port <= r.hi {
                f.0[G_PORT] |= slot_bit((r.slot & 31) as usize);
            }
        }
        i += 1;
    }
}

fn name_ends_with(name: &[u8; 64], len: usize, c: u8) -> bool {
    len > 0 && len <= 64 && name[(len - 1) & 63] == c
}

fn starts_with(name: &[u8; 64], pre: &[u8]) -> bool {
    let mut i = 0;
    while i < pre.len() {
        if name[i] != pre[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Device class of a char device by major / dentry name: (OpenPayload.dev_class, D_* bit).
pub fn device_class(major: u32, name: &[u8; 64], len: usize) -> Option<(u8, u32)> {
    match major {
        81 => Some((1, D_CAMERA)),
        13 => Some((3, D_INPUT)),
        116 if name_ends_with(name, len, b'c') => Some((2, D_MIC)),
        _ if starts_with(name, b"uinput") => Some((4, D_UINPUT)),
        _ if starts_with(name, b"hidraw") => Some((5, D_HIDRAW)),
        _ => None,
    }
}
