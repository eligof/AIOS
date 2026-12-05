//! The complete desired contents of the rule-driven kernel maps, computed
//! without touching the kernel.
//!
//! A swap must replace the tables exactly: anything left over from the old
//! set (a `FILESYSTEMS` slot bit, a `used = 1` port entry) silently changes what the
//! new rules match. So every map is described in full here -- unused tails
//! included -- and every capacity check happens here, before the first write.
//! The kernel holds two sets; a swap writes the one the hooks do not read and
//! then flips `ACTIVE_SET` (S5 §1.6).

use std::collections::BTreeMap;

use sentinel_common::facts::slot_bit;
use sentinel_common::rule::{
    KRule, MAX_CIDRS, MAX_MOUNTS, MAX_PORT_SETS, MAX_RULES, MAX_UID_LITERALS,
};
use sentinel_common::wire::{CidrEntry, FsId, PortRange};
use sentinel_rules::compile::Tables;

use crate::kernel::{ActiveSet, KernelError};

/// What an `exe_on` path names (S5 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExeOn {
    /// The root of this filesystem identity: rules on the path match it.
    Fs(FsId),
    /// A directory inside a filesystem, or a bind of one: matching its
    /// filesystem would widen the rule, so the path matches nothing.
    NotRoot,
    /// Not there, or unreadable: matches nothing until it is.
    Missing,
}

/// Everything a rule swap writes, in the shape the maps hold it.
#[derive(Debug, Clone)]
pub struct TableWrites {
    /// The set's rules `0..rules.len()`; the rest of the set is dead behind
    /// its `RULE_COUNT`.
    pub rules: Vec<KRule>,
    /// The set's final `FILESYSTEMS` contents: filesystem -> exact slot bits.
    pub filesystems: BTreeMap<FsId, u32>,
    /// The set's existing filesystems that are not in the new rules.
    pub filesystems_delete: Vec<FsId>,
    /// All `MAX_CIDRS` entries; unused ones have `used == 0`.
    pub cidrs: Vec<CidrEntry>,
    /// All `MAX_PORT_SETS` entries; unused ones have `used == 0`.
    pub ports: Vec<PortRange>,
    /// All `MAX_UID_LITERALS` entries, padded with `u32::MAX` (an unwritten
    /// slot reads 0, which would match root, §17.7).
    pub uids: Vec<u32>,
}

impl TableWrites {
    pub fn rule_count(&self) -> u32 {
        self.rules.len() as u32
    }
}

/// One `CIDRS` entry for a compiled network.
pub fn cidr_entry(net: &ipnet::IpNet, slot: usize) -> CidrEntry {
    let mut e = CidrEntry {
        addr: [0; 16],
        prefix: net.prefix_len(),
        family: 0,
        slot: slot as u8,
        used: 1,
    };
    match net.network() {
        std::net::IpAddr::V4(v) => {
            e.addr[..4].copy_from_slice(&v.octets());
            e.family = 2;
        }
        // The kernel reports an IPv4-mapped address as the IPv4 one (core.c
        // `unmap_v4`): a CIDR within ::ffff:0:0/96 is that IPv4 CIDR.
        std::net::IpAddr::V6(v) => match v.to_ipv4_mapped() {
            Some(v4) if net.prefix_len() >= 96 => {
                e.addr[..4].copy_from_slice(&v4.octets());
                e.prefix = net.prefix_len() - 96;
                e.family = 2;
            }
            _ => {
                e.addr = v.octets();
                e.family = 10;
            }
        },
    }
    e
}

/// Check every capacity, then build the full desired contents of every map.
///
/// `resolve` says what each `exe_on` path names (`ExeOn`): only a
/// filesystem root contributes. `existing` are the filesystems
/// `FILESYSTEMS` holds now for the set being written; those not in the new
/// rules come back in `filesystems_delete`.
pub fn plan_tables(
    t: &Tables,
    resolve: impl Fn(&str) -> ExeOn,
    existing: &[FsId],
) -> Result<TableWrites, KernelError> {
    let over = |what: &str, n: usize, max: usize| {
        Err(KernelError(format!(
            "{what}: {n} exceed the kernel limit of {max}"
        )))
    };
    if t.rules.len() > MAX_RULES {
        return over("kernel rules", t.rules.len(), MAX_RULES);
    }
    if t.mounts.len() > MAX_MOUNTS {
        // The slot bitmask is one u32 wide, and MAX_MOUNTS is that width.
        return over("exe_on mount points", t.mounts.len(), MAX_MOUNTS);
    }
    if t.cidrs.len() > MAX_CIDRS {
        return over("dest CIDRs", t.cidrs.len(), MAX_CIDRS);
    }
    let ranges: usize = t.port_sets.iter().map(Vec::len).sum();
    if ranges > MAX_PORT_SETS {
        return over("port ranges", ranges, MAX_PORT_SETS);
    }
    if t.uid_lits.len() > MAX_UID_LITERALS {
        return over("literal uids", t.uid_lits.len(), MAX_UID_LITERALS);
    }

    // Two paths on one filesystem share a key: OR their slot bits.
    let mut filesystems: BTreeMap<FsId, u32> = BTreeMap::new();
    for (slot, path) in t.mounts.iter().enumerate() {
        if let ExeOn::Fs(fs) = resolve(path) {
            *filesystems.entry(fs).or_insert(0) |= slot_bit(slot);
        }
    }
    let filesystems_delete = existing
        .iter()
        .copied()
        .filter(|k| !filesystems.contains_key(k))
        .collect();

    let mut cidrs = vec![unused_cidr(); MAX_CIDRS];
    for (slot, net) in t.cidrs.iter().enumerate() {
        cidrs[slot] = cidr_entry(net, slot);
    }

    let mut ports = vec![unused_port(); MAX_PORT_SETS];
    let mut idx = 0;
    for (slot, set) in t.port_sets.iter().enumerate() {
        for &(lo, hi) in set {
            ports[idx] = PortRange {
                lo,
                hi,
                slot: slot as u8,
                used: 1,
                _pad: [0; 2],
            };
            idx += 1;
        }
    }

    let mut uids = vec![u32::MAX; MAX_UID_LITERALS];
    uids[..t.uid_lits.len()].copy_from_slice(&t.uid_lits);

    Ok(TableWrites {
        rules: t.rules.clone(),
        filesystems,
        filesystems_delete,
        cidrs,
        ports,
        uids,
    })
}

fn unused_cidr() -> CidrEntry {
    CidrEntry {
        addr: [0; 16],
        prefix: 0,
        family: 0,
        slot: 0,
        used: 0,
    }
}

fn unused_port() -> PortRange {
    PortRange {
        lo: 0,
        hi: 0,
        slot: 0,
        used: 0,
        _pad: [0; 2],
    }
}

/// The maps a swap writes, behind one seam so the sequencing in
/// [`apply_tables`] is tested without a kernel. Every table method takes the
/// set it writes; the sink turns `(set, i)` into the map's slot or key.
pub trait TableSink {
    /// `CLOCK_MONOTONIC` in ns: the clock `bpf_ktime_get_ns` reads, which
    /// stamps every event.
    fn monotonic_ns(&mut self) -> u64;
    /// The set the hooks read now (`ACTIVE_SET[0]`).
    fn active_set(&mut self) -> Result<u32, KernelError>;
    /// Point the hooks at `set`: one 4-byte map update.
    fn set_active(&mut self, set: u32) -> Result<(), KernelError>;
    /// Return once every BPF program that was running at the call has
    /// finished (an RCU grace period).
    fn rcu_barrier(&mut self) -> Result<(), KernelError>;
    fn set_rule_count(&mut self, set: u32, n: u32) -> Result<(), KernelError>;
    fn set_rule(&mut self, set: u32, i: u32, r: &KRule) -> Result<(), KernelError>;
    /// The filesystems `FILESYSTEMS` holds for `set`.
    fn fs_ids(&mut self, set: u32) -> Result<Vec<FsId>, KernelError>;
    fn fs_set(&mut self, set: u32, fs: FsId, bits: u32) -> Result<(), KernelError>;
    fn fs_del(&mut self, set: u32, fs: FsId) -> Result<(), KernelError>;
    fn set_cidr(&mut self, set: u32, i: u32, e: &CidrEntry) -> Result<(), KernelError>;
    fn set_port(&mut self, set: u32, i: u32, p: &PortRange) -> Result<(), KernelError>;
    fn set_uid(&mut self, set: u32, i: u32, v: u32) -> Result<(), KernelError>;
}

/// Plan, then write the set the hooks do not read, flip `ACTIVE_SET`, and
/// wait for the hooks still on the old set (S5 §1.6). Kernel rules are never
/// off: until the flip every hook reads the old, complete set; after it, the
/// new, complete one. All checks are done before the first write, and a
/// planning, wait or write error leaves the old set active and in force.
/// Returns the set made active and the time that separates its events from
/// those of the generation it overwrote ([`ActiveSet`]).
pub fn apply_tables(
    sink: &mut dyn TableSink,
    t: &Tables,
    resolve: impl Fn(&str) -> ExeOn,
) -> Result<ActiveSet, KernelError> {
    let active = sink.active_set()? & 1;
    let next = 1 - active;
    let existing = sink.fs_ids(next)?;
    let w = plan_tables(t, resolve, &existing)?;
    // `next` was the active set before the previous flip: a hook that read
    // ACTIVE_SET then may still be walking it, if that swap's own wait
    // failed. Wait it out before writing over it.
    sink.rcu_barrier()
        .map_err(|e| KernelError(format!("no rule was changed: {e}")))?;
    // Every hook on `next`'s previous generation has finished, and none
    // reads `next` again until the flip: an event of `next` stamped before
    // this time is the old generation's, one stamped after is the new one's.
    let since_ns = sink.monotonic_ns();
    write_planned(sink, next, &w)
        .and_then(|()| sink.set_active(next))
        .map_err(|e| {
            KernelError(format!(
                "the new rules were not loaded; the old ones stay active: {e}"
            ))
        })?;
    eprintln!(
        "sentineld: kernel rules: set {next} active ({} rules)",
        w.rule_count()
    );
    // The new set is in force whatever happens here; the next swap waits
    // again before it writes over the old one.
    if let Err(e) = sink.rcu_barrier() {
        eprintln!(
            "sentineld: the new rules are active; waiting for hooks on the old set failed: {e}"
        );
    }
    Ok(ActiveSet {
        set: next as u8,
        since_ns,
    })
}

fn write_planned(sink: &mut dyn TableSink, set: u32, w: &TableWrites) -> Result<(), KernelError> {
    sink.set_rule_count(set, 0)?;
    // Stale keys first: FILESYSTEMS has room for MAX_MOUNTS keys per set.
    for fs in &w.filesystems_delete {
        sink.fs_del(set, *fs)?;
    }
    for (fs, bits) in &w.filesystems {
        sink.fs_set(set, *fs, *bits)?;
    }
    for (i, e) in w.cidrs.iter().enumerate() {
        sink.set_cidr(set, i as u32, e)?;
    }
    for (i, p) in w.ports.iter().enumerate() {
        sink.set_port(set, i as u32, p)?;
    }
    for (i, v) in w.uids.iter().enumerate() {
        sink.set_uid(set, i as u32, *v)?;
    }
    for (i, r) in w.rules.iter().enumerate() {
        sink.set_rule(set, i as u32, r)?;
    }
    sink.set_rule_count(set, w.rule_count())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_common::wire::{FsId, FILE_ID_DEV};
    use sentinel_common::{Action, EventKind, Mode};

    /// A filesystem identified by its device alone, as tmpfs is.
    fn fs(dev: u32) -> FsId {
        FsId {
            kind: FILE_ID_DEV,
            dev,
            id: dev as u64,
        }
    }

    fn tables(mounts: &[&str]) -> Tables {
        Tables {
            mounts: mounts.iter().map(|s| s.to_string()).collect(),
            ..Tables::default()
        }
    }

    fn resolver(path: &str) -> ExeOn {
        match path {
            "/dev/shm" => ExeOn::Fs(fs(10)),
            "/tmp" => ExeOn::Fs(fs(20)),
            "/var/tmp" => ExeOn::Fs(fs(30)),
            // A second path on the root of the same filesystem: a bind.
            "/tmp-alias" => ExeOn::Fs(fs(20)),
            "/home/x/dl" => ExeOn::NotRoot,
            _ => ExeOn::Missing,
        }
    }

    #[test]
    fn an_ipv4_mapped_cidr_is_written_as_the_ipv4_one() {
        // The kernel reports a connect to ::ffff:a.b.c.d as IPv4 (core.c
        // `unmap_v4`): a rule written in the mapped form must match it there.
        let net = |s: &str| s.parse::<ipnet::IpNet>().unwrap();
        let e = cidr_entry(&net("::ffff:10.0.2.0/120"), 3);
        assert_eq!((e.family, e.prefix, e.slot), (2, 24, 3));
        assert_eq!(e.addr, [10, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let e = cidr_entry(&net("::ffff:0:0/96"), 0);
        assert_eq!((e.family, e.prefix, e.addr), (2, 0, [0; 16]));
        // Wider than the mapped range, or outside it: IPv6, as written.
        let e = cidr_entry(&net("::fffe:0:0/95"), 0);
        assert_eq!((e.family, e.prefix), (10, 95));
        let e = cidr_entry(&net("2001:db8::/32"), 0);
        assert_eq!(
            (e.family, e.prefix, e.addr[..4].to_vec()),
            (10, 32, vec![0x20, 1, 0xd, 0xb8])
        );
        let e = cidr_entry(&net("10.0.2.99/32"), 0);
        assert_eq!(
            (e.family, e.prefix, e.addr[..4].to_vec()),
            (2, 32, vec![10, 0, 2, 99])
        );
    }

    #[test]
    fn a_slot_shift_replaces_the_mount_bits_exactly() {
        // Old pack: 0=/dev/shm 1=/tmp 2=/var/tmp.
        let old = plan_tables(&tables(&["/dev/shm", "/tmp", "/var/tmp"]), resolver, &[]).unwrap();
        assert_eq!(old.filesystems[&fs(20)], slot_bit(1));
        // A user file sorting first adds /tmp: every slot shifts by one.
        let existing: Vec<FsId> = old.filesystems.keys().copied().collect();
        let new = plan_tables(
            &tables(&["/tmp", "/dev/shm", "/var/tmp"]),
            resolver,
            &existing,
        )
        .unwrap();
        assert_eq!(
            new.filesystems[&fs(20)],
            slot_bit(0),
            "no stale slot-1 or slot-2 bit"
        );
        assert_eq!(new.filesystems[&fs(10)], slot_bit(1));
        assert_eq!(new.filesystems[&fs(30)], slot_bit(2));
        assert!(new.filesystems_delete.is_empty());
    }

    #[test]
    fn mounts_that_are_gone_are_deleted() {
        let w = plan_tables(&tables(&["/tmp"]), resolver, &[fs(10), fs(20), fs(99)]).unwrap();
        assert_eq!(w.filesystems.len(), 1);
        assert_eq!(w.filesystems_delete, vec![fs(10), fs(99)]);
    }

    #[test]
    fn two_paths_on_one_mount_or_their_bits() {
        let w = plan_tables(&tables(&["/tmp", "/tmp-alias"]), resolver, &[]).unwrap();
        assert_eq!(w.filesystems[&fs(20)], slot_bit(0) | slot_bit(1));
    }

    #[test]
    fn a_non_mount_path_contributes_nothing() {
        let w = plan_tables(&tables(&["/nope", "/tmp"]), resolver, &[]).unwrap();
        assert_eq!(w.filesystems.len(), 1);
        assert_eq!(
            w.filesystems[&fs(20)],
            slot_bit(1),
            "the slot number is still 1"
        );
    }

    #[test]
    fn a_path_that_is_no_filesystem_root_matches_nothing() {
        // Its filesystem would be all of /home: it is left out, never widened.
        let w = plan_tables(&tables(&["/home/x/dl", "/tmp"]), resolver, &[]).unwrap();
        assert_eq!(w.filesystems.len(), 1);
        assert_eq!(w.filesystems[&fs(20)], slot_bit(1));
    }

    #[test]
    fn shrinking_sets_clears_the_tails() {
        let t = Tables {
            cidrs: vec!["10.0.0.0/8".parse().unwrap()],
            port_sets: vec![vec![(80, 80)], vec![(443, 443), (8000, 8100)]],
            uid_lits: vec![1000],
            ..Tables::default()
        };
        let w = plan_tables(&t, resolver, &[]).unwrap();
        assert_eq!(w.cidrs.len(), MAX_CIDRS);
        assert_eq!(w.cidrs.iter().filter(|c| c.used == 1).count(), 1);
        assert_eq!(w.ports.len(), MAX_PORT_SETS);
        assert_eq!(w.ports.iter().filter(|p| p.used == 1).count(), 3);
        assert_eq!(
            (w.ports[2].lo, w.ports[2].hi, w.ports[2].slot),
            (8000, 8100, 1)
        );
        assert!(w.ports[3..].iter().all(|p| p.used == 0));
        assert_eq!(w.uids.len(), MAX_UID_LITERALS);
        assert_eq!(w.uids[0], 1000);
        assert!(w.uids[1..].iter().all(|&u| u == u32::MAX));

        // The next, smaller set: the old entries are overwritten by unused ones.
        let w2 = plan_tables(&Tables::default(), resolver, &[]).unwrap();
        assert!(w2.cidrs.iter().all(|c| c.used == 0));
        assert!(w2.ports.iter().all(|p| p.used == 0));
        assert!(w2.uids.iter().all(|&u| u == u32::MAX));
    }

    #[test]
    fn every_capacity_overflow_is_an_error_from_the_planner() {
        let t = Tables {
            rules: vec![
                KRule::empty(EventKind::Exec, Action::Alert, Mode::Enforce, 0);
                MAX_RULES + 1
            ],
            ..Tables::default()
        };
        assert!(plan_tables(&t, resolver, &[])
            .unwrap_err()
            .0
            .contains("kernel rules"));

        let t = Tables {
            port_sets: vec![vec![(1, 1); MAX_PORT_SETS + 1]],
            ..Tables::default()
        };
        assert!(plan_tables(&t, resolver, &[])
            .unwrap_err()
            .0
            .contains("port ranges"));

        let t = Tables {
            cidrs: vec!["10.0.0.0/8".parse().unwrap(); MAX_CIDRS + 1],
            ..Tables::default()
        };
        assert!(plan_tables(&t, resolver, &[])
            .unwrap_err()
            .0
            .contains("CIDRs"));

        let t = Tables {
            uid_lits: vec![1; MAX_UID_LITERALS + 1],
            ..Tables::default()
        };
        assert!(plan_tables(&t, resolver, &[])
            .unwrap_err()
            .0
            .contains("uids"));

        let t = tables(&vec!["/tmp"; MAX_MOUNTS + 1]);
        assert!(plan_tables(&t, resolver, &[])
            .unwrap_err()
            .0
            .contains("mount"));
    }

    #[derive(Default)]
    struct Log {
        ops: Vec<String>,
        fail_on: Option<&'static str>,
        active: u32,
        barriers: usize,
        /// The n-th barrier (1-based) fails.
        fail_barrier: Option<usize>,
        /// Each clock read, as (barriers passed, ops done) at the time.
        clock_reads: Vec<(usize, usize)>,
    }

    impl Log {
        fn op(&mut self, name: &'static str, text: String) -> Result<(), KernelError> {
            if self.fail_on == Some(name) {
                return Err(KernelError(format!("{name} refused")));
            }
            self.ops.push(text);
            Ok(())
        }
    }

    impl TableSink for Log {
        fn monotonic_ns(&mut self) -> u64 {
            self.clock_reads.push((self.barriers, self.ops.len()));
            1000 * self.clock_reads.len() as u64
        }
        fn active_set(&mut self) -> Result<u32, KernelError> {
            Ok(self.active)
        }
        fn set_active(&mut self, set: u32) -> Result<(), KernelError> {
            self.op("active", format!("active {set}"))?;
            self.active = set;
            Ok(())
        }
        fn rcu_barrier(&mut self) -> Result<(), KernelError> {
            self.barriers += 1;
            if self.fail_barrier == Some(self.barriers) {
                return Err(KernelError("barrier refused".to_string()));
            }
            self.ops.push("barrier".to_string());
            Ok(())
        }
        fn set_rule_count(&mut self, set: u32, n: u32) -> Result<(), KernelError> {
            self.op("count", format!("count {set} {n}"))
        }
        fn set_rule(&mut self, set: u32, i: u32, _: &KRule) -> Result<(), KernelError> {
            self.op("rule", format!("rule {set} {i}"))
        }
        fn fs_ids(&mut self, set: u32) -> Result<Vec<FsId>, KernelError> {
            self.op("ids", format!("ids {set}"))?;
            Ok(vec![fs(99)])
        }
        fn fs_set(&mut self, set: u32, f: FsId, bits: u32) -> Result<(), KernelError> {
            self.op("mount", format!("mount {set} {} {bits}", f.dev))
        }
        fn fs_del(&mut self, set: u32, f: FsId) -> Result<(), KernelError> {
            self.op("del", format!("del {set} {}", f.dev))
        }
        fn set_cidr(&mut self, set: u32, i: u32, _: &CidrEntry) -> Result<(), KernelError> {
            self.op("cidr", format!("cidr {set} {i}"))
        }
        fn set_port(&mut self, set: u32, i: u32, _: &PortRange) -> Result<(), KernelError> {
            self.op("port", format!("port {set} {i}"))
        }
        fn set_uid(&mut self, set: u32, i: u32, _: u32) -> Result<(), KernelError> {
            self.op("uid", format!("uid {set} {i}"))
        }
    }

    fn one_rule_tables() -> Tables {
        let mut t = tables(&["/tmp"]);
        t.rules = vec![KRule::empty(
            EventKind::Exec,
            Action::Alert,
            Mode::Enforce,
            0,
        )];
        t
    }

    #[test]
    fn a_swap_waits_writes_the_inactive_set_flips_and_waits_again() {
        let mut log = Log::default(); // set 0 is active
        let at = apply_tables(&mut log, &one_rule_tables(), resolver).unwrap();
        assert_eq!(
            at,
            ActiveSet {
                set: 1,
                since_ns: 1000
            }
        );
        // The boundary is read after the first wait and before any write:
        // every hook on an older generation of set 1 stamped its event
        // before it, every hook on this one after.
        assert_eq!(log.clock_reads, vec![(1, 2)]);
        let ops = &log.ops;
        assert_eq!(
            ops[0], "ids 1",
            "the stale keys are those of the set written"
        );
        assert_eq!(
            ops[1], "barrier",
            "readers of set 1 from the flip before last"
        );
        assert_eq!(ops[2], "count 1 0");
        let n = ops.len();
        assert_eq!(ops[n - 3], "count 1 1", "the count is published last");
        assert_eq!(ops[n - 2], "active 1");
        assert_eq!(ops[n - 1], "barrier");
        for o in &ops[2..n - 2] {
            assert_eq!(o.split(' ').nth(1), Some("1"), "{o} touches the active set");
        }
        assert!(ops.contains(&"del 1 99".to_string()));
        assert!(ops.contains(&"mount 1 20 1".to_string()));
        // Every slot of the set is written: unused tails included.
        for (what, max) in [
            ("cidr", MAX_CIDRS),
            ("port", MAX_PORT_SETS),
            ("uid", MAX_UID_LITERALS),
        ] {
            assert_eq!(
                ops.iter().filter(|o| o.starts_with(what)).count(),
                max,
                "{what}"
            );
        }
        assert_eq!(log.active, 1);
    }

    #[test]
    fn swaps_alternate_between_the_two_sets() {
        let mut log = Log::default();
        apply_tables(&mut log, &one_rule_tables(), resolver).unwrap();
        log.ops.clear();
        let at = apply_tables(&mut log, &one_rule_tables(), resolver).unwrap();
        assert_eq!(at.set, 0);
        assert_eq!(log.ops[0], "ids 0");
        assert!(log.ops.contains(&"count 0 1".to_string()));
        assert!(log.ops.contains(&"active 0".to_string()));
        assert!(!log.ops.iter().any(|o| o.split(' ').nth(1) == Some("1")));
        assert_eq!(log.active, 0);
    }

    #[test]
    fn a_failed_write_leaves_the_old_set_active() {
        let mut log = Log {
            fail_on: Some("rule"),
            ..Log::default()
        };
        let err = apply_tables(&mut log, &one_rule_tables(), resolver).unwrap_err();
        assert!(err.0.contains("the old ones stay active"), "{}", err.0);
        assert_eq!(log.active, 0);
        assert!(!log.ops.iter().any(|o| o.starts_with("active")));
        assert!(!log.ops.iter().any(|o| o.split(' ').nth(1) == Some("0")));
    }

    #[test]
    fn a_failed_flip_leaves_the_old_set_active() {
        let mut log = Log {
            fail_on: Some("active"),
            ..Log::default()
        };
        let err = apply_tables(&mut log, &one_rule_tables(), resolver).unwrap_err();
        assert!(err.0.contains("the old ones stay active"), "{}", err.0);
        assert_eq!(log.active, 0);
        assert_eq!(log.barriers, 1, "no wait after a flip that did not happen");
    }

    #[test]
    fn a_failed_first_wait_changes_nothing() {
        let mut log = Log {
            fail_barrier: Some(1),
            ..Log::default()
        };
        let err = apply_tables(&mut log, &one_rule_tables(), resolver).unwrap_err();
        assert!(err.0.contains("no rule was changed"), "{}", err.0);
        assert_eq!(log.ops, vec!["ids 1".to_string()]);
        assert_eq!(log.active, 0);
    }

    #[test]
    fn a_failed_wait_after_the_flip_is_not_a_failed_swap() {
        let mut log = Log {
            fail_barrier: Some(2),
            ..Log::default()
        };
        let at = apply_tables(&mut log, &one_rule_tables(), resolver).unwrap();
        assert_eq!(at.set, 1, "the new set is in force");
        assert_eq!(log.active, 1);
    }

    #[test]
    fn a_planning_failure_writes_nothing() {
        let t = Tables {
            port_sets: vec![vec![(1, 1); MAX_PORT_SETS + 1]],
            ..Tables::default()
        };
        let mut log = Log::default();
        let err = apply_tables(&mut log, &t, resolver).unwrap_err();
        assert!(!err.0.contains("stay active"), "{}", err.0);
        assert_eq!(log.ops, vec!["ids 1".to_string()]);
        assert_eq!(log.barriers, 0);
    }
}
