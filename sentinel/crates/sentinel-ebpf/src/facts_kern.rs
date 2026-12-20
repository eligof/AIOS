use crate::shim::{self, TaskCore};
use aya_ebpf::helpers::bpf_ktime_get_ns;
use sentinel_common::facts::*;
use crate::maps::{CIDRS, DEV_CLASSES, PORTS, UID_LITERALS};
use sentinel_common::rule::{
    cidr_slot, port_slot, uid_slot, MAX_CIDRS, MAX_PORT_SETS, MAX_UID_LITERALS,
};
use sentinel_common::wire::{
    CidrEntry, EventHeader, RawEvent, DEV_CAMERA, DEV_HIDRAW, DEV_INPUT, DEV_MIC, DEV_MINOR_ANY,
    DEV_UINPUT, FILE_ID_BTRFS,
};

/// Fill the common header from the current task; returns the task core for reuse.
pub fn fill_header(ev: *mut RawEvent, kind: u8) -> Option<TaskCore> {
    let c = unsafe { shim::current_core()? };
    fill_header_with(
        unsafe { core::ptr::addr_of_mut!((*ev).hdr) },
        kind,
        c,
        crate::engine::active_set(),
    )
}

/// Fill any record's header from the current task (S5 §3.2: the exec
/// commit's is not inside a `RawEvent`).
pub fn fill_hdr(h: *mut EventHeader, kind: u8) -> Option<TaskCore> {
    let c = unsafe { shim::current_core()? };
    fill_header_with(h, kind, c, crate::engine::active_set())
}

/// The facts of the image an exec installs (S5 §3.1, §3.2), for the check
/// and the commit alike: memfd or deleted, outside `/usr` (the comparison
/// the lockdown makes), a filesystem mounted in a user namespace, and the
/// `exe_on` slots of `set` its filesystem fills -- a namespace copy or a
/// bind keeps the filesystem.
#[inline(always)]
pub fn exec_file_facts(f: &mut Facts, set: u32, i: &shim::ExecInfo) {
    if i.is_memfd != 0 {
        f.0[G_FLAGS] |= F_MEMFD;
    } else if i.nlink == 0 {
        f.0[G_FLAGS] |= F_DELETED;
    }
    if !crate::engine::on_usr(&i.fs, i.mnt_id) {
        f.0[G_FLAGS] |= F_OUTSIDE_USR;
    }
    if i.userns != 0 {
        f.0[G_FLAGS] |= F_USERNS_FS;
    }
    if let Some(bit) = unsafe {
        crate::maps::FILESYSTEMS.get(&sentinel_common::rule::fs_key(set, i.fs))
    } {
        f.0[G_MOUNT] |= *bit;
    }
    // Review F1: a btrfs subvolume nested in an exe_on root -- which any
    // user may create where it may write -- is an identity of its own; the
    // image is under every subvolume the walk passes.
    if i.fs.kind == FILE_ID_BTRFS && i.dentry != 0 {
        match unsafe { nested_fs_bits(set, i.dentry) } {
            Some(bits) => f.0[G_MOUNT] |= bits,
            // Fails closed (code scanning alert #104): every slot, so a deny
            // on any `exe_on` root holds, and `F_MOUNT_UNKNOWN`, so `eval`
            // lets no `exe_on` exception spare the image.
            None => {
                f.0[G_MOUNT] = u32::MAX;
                f.0[G_FLAGS] |= F_MOUNT_UNKNOWN;
            }
        }
    }
}

/// How many dentries the subvolume walk climbs (review F1). Executables
/// sit a few dozen directories deep at most; deeper is an attacker's
/// nesting, and a walk that stops there fails closed.
const MAX_SUBVOL_WALK: u32 = 1024;

/// The inode of every btrfs subvolume's root directory
/// (`BTRFS_FIRST_FREE_OBJECTID`).
const BTRFS_SUBVOL_ROOT_INO: u64 = 256;

/// The subvolume walk's state, in the `bpf_loop` context (review F1).
#[repr(C)]
struct SubvolWalk {
    /// The `struct dentry *` to look at next.
    d: u64,
    /// The rule-table set the event reads.
    set: u32,
    /// The `exe_on` slots of the subvolumes passed so far.
    bits: u32,
    /// 0 walking, 1 at the filesystem's root, 2 unreadable.
    done: u32,
    _pad: u32,
}

/// `bpf_loop` callback: one dentry on the way up. A btrfs subvolume's root
/// directory (inode 256) hangs off a dentry of the subvolume it is nested
/// in: that one's `exe_on` slots are the image's too. Every dentry of the
/// walk is on the image's superblock, where inode 256 is always a
/// subvolume root.
unsafe extern "C" fn subvol_walk_one(_i: u64, ctx: *mut core::ffi::c_void) -> i64 {
    let c = &mut *(ctx as *mut SubvolWalk);
    let Some((ino, parent)) = shim::dentry_step(c.d as *const core::ffi::c_void) else {
        c.done = 2;
        return 1;
    };
    if parent.is_null() {
        c.done = 1;
        return 1;
    }
    if ino == BTRFS_SUBVOL_ROOT_INO {
        match shim::dentry_file_id(parent) {
            Some(id) => {
                if let Some(b) = crate::maps::FILESYSTEMS
                    .get(&sentinel_common::rule::fs_key(c.set, id.fs()))
                {
                    c.bits |= *b;
                }
            }
            None => {
                c.done = 2;
                return 1;
            }
        }
    }
    c.d = parent as u64;
    0
}

/// The `exe_on` slots of `set` of every btrfs subvolume the image at
/// `dentry` is nested in (review F1), walking `d_parent` to the
/// filesystem's root; `None` for a walk that cannot finish -- deeper than
/// `MAX_SUBVOL_WALK`, or unreadable -- which the caller fails closed.
unsafe fn nested_fs_bits(set: u32, dentry: u64) -> Option<u32> {
    let mut c = SubvolWalk {
        d: dentry,
        set,
        bits: 0,
        done: 0,
        _pad: 0,
    };
    aya_ebpf::helpers::bpf_loop(
        MAX_SUBVOL_WALK,
        subvol_walk_one as *mut core::ffi::c_void,
        &mut c as *mut SubvolWalk as *mut core::ffi::c_void,
        0,
    );
    if c.done == 1 {
        Some(c.bits)
    } else {
        None
    }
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
    fill_header_with(
        unsafe { core::ptr::addr_of_mut!((*ev).hdr) },
        kind,
        c,
        crate::engine::active_set(),
    )
}

fn fill_header_with(h: *mut EventHeader, kind: u8, c: TaskCore, set: u32) -> Option<TaskCore> {
    unsafe {
        (*h).kind = kind;
        (*h).kverdict = 0;
        (*h).guard = 0;
        // The set that judges this event (S5 §1.6): read once, by the
        // caller, and used by the facts and the rule walk alike.
        (*h).set = set as u8;
        (*h).matched_rule = -1;
        (*h).pid = c.pid;
        (*h).tid = c.tid;
        (*h).ppid = c.ppid;
        (*h).uid = c.uid;
        (*h).euid = c.euid;
        (*h)._pad1 = 0;
        (*h).cgroup_id = c.cgroup_id;
        (*h).ts_ns = bpf_ktime_get_ns();
        (*h).facts = [0; NGROUPS];
        (*h)._pad2 = 0;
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

/// Device class of a char device, `(OpenPayload.dev_class, D_* bit)`, by
/// its number `rdev` (`i_rdev`) first (code scanning alert #105): what
/// `DEV_CLASSES` says of the device, or of its whole major; then the fixed
/// numbers (V4L 81, input 13, uinput 10:223). The opened name -- anyone
/// root lets `mknod` can give a device any name -- decides only for a
/// device the map does not hold yet: one plugged in since the daemon's last
/// look at sysfs.
pub fn device_class(rdev: u32, name: &[u8; 64], len: usize) -> Option<(u8, u32)> {
    let known = unsafe { DEV_CLASSES.get(&rdev) }
        .or_else(|| unsafe { DEV_CLASSES.get(&(rdev | DEV_MINOR_ANY)) });
    if let Some(&class) = known {
        return device_bit(class).map(|bit| (class, bit));
    }
    let (major, minor) = (rdev >> 20, rdev & DEV_MINOR_ANY);
    match major {
        81 => Some((DEV_CAMERA, D_CAMERA)),
        13 => Some((DEV_INPUT, D_INPUT)),
        10 if minor == UINPUT_MINOR => Some((DEV_UINPUT, D_UINPUT)),
        116 if name_ends_with(name, len, b'c') => Some((DEV_MIC, D_MIC)),
        _ if starts_with(name, b"uinput") => Some((DEV_UINPUT, D_UINPUT)),
        _ if starts_with(name, b"hidraw") => Some((DEV_HIDRAW, D_HIDRAW)),
        _ => None,
    }
}

/// uinput's fixed minor on the misc major 10 (`UINPUT_MINOR`).
const UINPUT_MINOR: u32 = 223;
