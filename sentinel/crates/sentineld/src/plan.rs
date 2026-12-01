//! The complete desired contents of the rule-driven kernel maps, computed
//! without touching the kernel.
//!
//! A swap must replace the tables exactly: anything left over from the old
//! set (a `MOUNTS` slot bit, a `used = 1` port entry) silently changes what the
//! new rules match. So every map is described in full here -- unused tails
//! included -- and every capacity check happens here, before the first write.

use std::collections::BTreeMap;

use sentinel_common::facts::slot_bit;
use sentinel_common::rule::{
    KRule, MAX_CIDRS, MAX_MOUNTS, MAX_PORT_SETS, MAX_RULES, MAX_UID_LITERALS,
};
use sentinel_common::wire::{CidrEntry, PortRange};
use sentinel_rules::compile::Tables;

use crate::kernel::KernelError;

/// Everything a rule swap writes, in the shape the maps hold it.
#[derive(Debug, Clone)]
pub struct TableWrites {
    /// `RULES[0..rules.len()]`; the rest of the array is dead behind `RULE_COUNT`.
    pub rules: Vec<KRule>,
    /// Final `MOUNTS` contents: mnt_id -> exact slot bitmask.
    pub mounts: BTreeMap<u64, u32>,
    /// Existing `MOUNTS` keys that are not in the new set.
    pub mounts_delete: Vec<u64>,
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
        std::net::IpAddr::V6(v) => {
            e.addr = v.octets();
            e.family = 10;
        }
    }
    e
}

/// Check every capacity, then build the full desired contents of every map.
///
/// `mount_id_for` resolves an `exe_on` path to its mnt_id (`None`: not a mount
/// point, so rules on it cannot match). `existing_mount_keys` are the keys
/// `MOUNTS` holds now; those not in the new set come back in `mounts_delete`.
pub fn plan_tables(
    t: &Tables,
    mount_id_for: impl Fn(&str) -> Option<u64>,
    existing_mount_keys: &[u64],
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

    // Two paths on one mount share a key: OR their slot bits.
    let mut mounts: BTreeMap<u64, u32> = BTreeMap::new();
    for (slot, path) in t.mounts.iter().enumerate() {
        if let Some(id) = mount_id_for(path) {
            *mounts.entry(id).or_insert(0) |= slot_bit(slot);
        }
    }
    let mounts_delete = existing_mount_keys
        .iter()
        .copied()
        .filter(|k| !mounts.contains_key(k))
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
        mounts,
        mounts_delete,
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

/// The maps a swap writes, behind one seam so the real map types (loaded
/// object, or re-opened pins) share the sequencing in [`apply_tables`].
pub trait TableSink {
    fn set_rule_count(&mut self, n: u32) -> Result<(), KernelError>;
    fn set_rule(&mut self, i: u32, r: &KRule) -> Result<(), KernelError>;
    fn mount_keys(&mut self) -> Result<Vec<u64>, KernelError>;
    fn mount_set(&mut self, id: u64, bits: u32) -> Result<(), KernelError>;
    fn mount_del(&mut self, id: u64) -> Result<(), KernelError>;
    fn set_cidr(&mut self, i: u32, e: &CidrEntry) -> Result<(), KernelError>;
    fn set_port(&mut self, i: u32, p: &PortRange) -> Result<(), KernelError>;
    fn set_uid(&mut self, i: u32, v: u32) -> Result<(), KernelError>;
}

/// Plan, then write. All checks are done before the first write, so a planning
/// error leaves the running set untouched.
///
/// Not double-buffered (out of scope): `RULE_COUNT` goes to 0 first, so the
/// hooks see no rules while the tables change underneath them -- rule deny is
/// fail-open by design (§8) -- and only the last write publishes the new count.
/// If a write fails part-way the count stays 0: the kernel rules are OFF, and
/// the error says so rather than pretending the old set still runs.
pub fn apply_tables(
    sink: &mut dyn TableSink,
    t: &Tables,
    mount_id_for: impl Fn(&str) -> Option<u64>,
) -> Result<(), KernelError> {
    let existing = sink.mount_keys()?;
    let w = plan_tables(t, mount_id_for, &existing)?;
    write_planned(sink, &w).map_err(|e| {
        KernelError(format!(
            "kernel rules are OFF until the next successful load or a reboot: {e}"
        ))
    })
}

fn write_planned(sink: &mut dyn TableSink, w: &TableWrites) -> Result<(), KernelError> {
    sink.set_rule_count(0)?;
    // Stale keys first: MOUNTS holds at most MAX_MOUNTS entries.
    for id in &w.mounts_delete {
        sink.mount_del(*id)?;
    }
    for (id, bits) in &w.mounts {
        sink.mount_set(*id, *bits)?;
    }
    for (i, e) in w.cidrs.iter().enumerate() {
        sink.set_cidr(i as u32, e)?;
    }
    for (i, p) in w.ports.iter().enumerate() {
        sink.set_port(i as u32, p)?;
    }
    for (i, v) in w.uids.iter().enumerate() {
        sink.set_uid(i as u32, *v)?;
    }
    for (i, r) in w.rules.iter().enumerate() {
        sink.set_rule(i as u32, r)?;
    }
    sink.set_rule_count(w.rule_count())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_common::{Action, EventKind, Mode};

    fn tables(mounts: &[&str]) -> Tables {
        Tables {
            mounts: mounts.iter().map(|s| s.to_string()).collect(),
            ..Tables::default()
        }
    }

    fn resolver(path: &str) -> Option<u64> {
        match path {
            "/dev/shm" => Some(10),
            "/tmp" => Some(20),
            "/var/tmp" => Some(30),
            "/tmp-alias" => Some(20),
            _ => None,
        }
    }

    #[test]
    fn a_slot_shift_replaces_the_mount_bits_exactly() {
        // Old pack: 0=/dev/shm 1=/tmp 2=/var/tmp.
        let old = plan_tables(&tables(&["/dev/shm", "/tmp", "/var/tmp"]), resolver, &[]).unwrap();
        assert_eq!(old.mounts[&20], slot_bit(1));
        // A user file sorting first adds /tmp: every slot shifts by one.
        let existing: Vec<u64> = old.mounts.keys().copied().collect();
        let new = plan_tables(
            &tables(&["/tmp", "/dev/shm", "/var/tmp"]),
            resolver,
            &existing,
        )
        .unwrap();
        assert_eq!(
            new.mounts[&20],
            slot_bit(0),
            "no stale slot-1 or slot-2 bit"
        );
        assert_eq!(new.mounts[&10], slot_bit(1));
        assert_eq!(new.mounts[&30], slot_bit(2));
        assert!(new.mounts_delete.is_empty());
    }

    #[test]
    fn mounts_that_are_gone_are_deleted() {
        let w = plan_tables(&tables(&["/tmp"]), resolver, &[10, 20, 99]).unwrap();
        assert_eq!(w.mounts.len(), 1);
        assert_eq!(w.mounts_delete, vec![10, 99]);
    }

    #[test]
    fn two_paths_on_one_mount_or_their_bits() {
        let w = plan_tables(&tables(&["/tmp", "/tmp-alias"]), resolver, &[]).unwrap();
        assert_eq!(w.mounts[&20], slot_bit(0) | slot_bit(1));
    }

    #[test]
    fn a_non_mount_path_contributes_nothing() {
        let w = plan_tables(&tables(&["/nope", "/tmp"]), resolver, &[]).unwrap();
        assert_eq!(w.mounts.len(), 1);
        assert_eq!(w.mounts[&20], slot_bit(1), "the slot number is still 1");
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
        fn set_rule_count(&mut self, n: u32) -> Result<(), KernelError> {
            self.op("count", format!("count {n}"))
        }
        fn set_rule(&mut self, i: u32, _: &KRule) -> Result<(), KernelError> {
            self.op("rule", format!("rule {i}"))
        }
        fn mount_keys(&mut self) -> Result<Vec<u64>, KernelError> {
            Ok(vec![99])
        }
        fn mount_set(&mut self, id: u64, bits: u32) -> Result<(), KernelError> {
            self.op("mount", format!("mount {id} {bits}"))
        }
        fn mount_del(&mut self, id: u64) -> Result<(), KernelError> {
            self.op("del", format!("del {id}"))
        }
        fn set_cidr(&mut self, _: u32, _: &CidrEntry) -> Result<(), KernelError> {
            Ok(())
        }
        fn set_port(&mut self, _: u32, _: &PortRange) -> Result<(), KernelError> {
            Ok(())
        }
        fn set_uid(&mut self, _: u32, _: u32) -> Result<(), KernelError> {
            Ok(())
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
    fn apply_zeroes_the_count_first_and_publishes_it_last() {
        let mut log = Log::default();
        apply_tables(&mut log, &one_rule_tables(), resolver).unwrap();
        assert_eq!(log.ops.first().unwrap(), "count 0");
        assert_eq!(log.ops.last().unwrap(), "count 1");
        assert!(log.ops.contains(&"del 99".to_string()));
    }

    #[test]
    fn a_failed_write_leaves_the_count_at_zero_and_says_rules_are_off() {
        let mut log = Log {
            fail_on: Some("rule"),
            ..Log::default()
        };
        let err = apply_tables(&mut log, &one_rule_tables(), resolver).unwrap_err();
        assert!(err.0.contains("kernel rules are OFF"), "{}", err.0);
        assert_eq!(log.ops.iter().filter(|o| o.starts_with("count")).count(), 1);
        assert_eq!(log.ops[0], "count 0");
    }

    #[test]
    fn a_planning_failure_writes_nothing() {
        let t = Tables {
            port_sets: vec![vec![(1, 1); MAX_PORT_SETS + 1]],
            ..Tables::default()
        };
        let mut log = Log::default();
        let err = apply_tables(&mut log, &t, resolver).unwrap_err();
        assert!(!err.0.contains("OFF"));
        assert!(log.ops.is_empty());
    }
}
