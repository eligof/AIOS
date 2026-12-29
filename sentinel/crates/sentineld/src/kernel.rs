//! Every effect the daemon has on the kernel, behind one trait (spec §14).

use std::collections::{HashMap, HashSet};

use sentinel_rules::compile::Tables;

/// Number of enforcement hooks counted in `LOCKDOWN_COUNTS` (S2's `NHOOKS`).
pub const NHOOKS: usize = 8;

/// The lowest `lockdown_after` a live change may write (S5 §2.4): below a
/// second the 500 ms heartbeat would race it.
pub const MIN_LOCKDOWN_AFTER_NS: u64 = 1_000_000_000;

#[derive(Debug)]
pub struct KernelError(pub String);

impl std::fmt::Display for KernelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for KernelError {}

/// Where a rule swap left the kernel rules (S5 §1.6): the set the hooks now
/// read, and a `CLOCK_MONOTONIC` time between the swap's first grace-period
/// wait and its flip. Every hook that judged an event by an older generation
/// in `set` stamped it (`EventHeader.ts_ns`) before `since_ns`; every hook on
/// this generation stamps it after. So an event's set and time name the
/// generation that judged it, even one drained after later swaps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveSet {
    pub set: u8,
    pub since_ns: u64,
}

/// What became of a process `Kernel::cgroup_return` was to move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Returned {
    /// It is in its new cgroup.
    Moved,
    /// It ended before the move; nothing was written.
    Gone,
    /// It ended around the write, so the number may have named another
    /// process by then, which would now be in the new cgroup.
    Unproven,
}

/// Maps, cgroupfs, socket destruction and the clock — every effect the daemon
/// has on the kernel.
pub trait Kernel: Send {
    /// `CLOCK_MONOTONIC` in ns — the clock `bpf_ktime_get_ns` reads.
    fn monotonic_ns(&self) -> u64;
    /// Wall clock in ms since the epoch, for an alert's `ts`.
    fn wall_ms(&self) -> u64;
    /// `CLOCK_BOOTTIME` in ns: quarantine deadlines (S5 §2.3) keep counting
    /// through a suspend, which `CLOCK_MONOTONIC` does not.
    fn boottime_ns(&self) -> u64;

    fn heartbeat(&mut self, ns: u64) -> Result<(), KernelError>;
    fn heartbeat_value(&self) -> Result<u64, KernelError>;
    /// How many events no record tells of, at most. It never falls.
    fn drops(&self) -> Result<u64, KernelError>;
    fn commit_drops(&self) -> Result<u64, KernelError> {
        Ok(0)
    }
    fn lockdown_counts(&self) -> Result<[u64; NHOOKS], KernelError>;

    /// Replace the kernel rule tables (spec §11.3, S5 §1.6): write the set
    /// the hooks do not read, flip `ACTIVE_SET`, wait out an RCU grace
    /// period. Kernel rules are never off during a swap, and a failed write
    /// leaves the old set active. Returns where the new rules are, which the
    /// daemon needs to name the rule of a kernel hit.
    fn swap_rules(&mut self, tables: &Tables) -> Result<ActiveSet, KernelError>;

    /// What an `exe_on` path names now (S5 §3.1): what `swap_rules`'s
    /// planner asks too, so the daemon reports exactly what it left out.
    fn resolve_exe_on(&self, path: &str) -> crate::plan::ExeOn;

    /// What `path` stands for in the tables in force: what it named when
    /// `swap_rules`, or the load, looked.
    fn exe_on_in_force(&self, path: &str) -> crate::plan::ExeOn;

    /// Re-resolve `/usr`'s filesystem and mount after a mount-table change
    /// (S5 §3.1), rewriting `CONFIG` when they moved. `Some(why)` when the
    /// filesystem just stopped being trusted, for a critical alert.
    fn refresh_usr(&mut self) -> Result<Option<String>, KernelError> {
        Ok(None)
    }

    /// Keep only these `bpf_loaders` in `BPF_LOADERS` and bump `LOADER_GEN`,
    /// so every loader mark already given stops counting (S5 §2.4). Called
    /// only when the list shrank.
    fn revoke_loaders(&mut self, keep: &[std::path::PathBuf]) -> Result<(), KernelError>;

    /// Rewrite `CONFIG.lockdown_after_ns`, never below
    /// [`MIN_LOCKDOWN_AFTER_NS`] (S5 §2.4: live, and only ever lower; the
    /// caller decides that).
    fn set_lockdown_after(&mut self, ns: u64) -> Result<(), KernelError>;

    /// Every call made so far, for tests that hold only the trait object.
    /// `FakeKernel` answers; nothing else records.
    #[cfg(test)]
    fn recorded(&self) -> Vec<String> {
        Vec::new()
    }

    fn quarantine_add(&mut self, cgroup_id: u64) -> Result<(), KernelError>;
    fn quarantine_remove(&mut self, cgroup_id: u64) -> Result<(), KernelError>;

    /// Create the cgroup directory and return its id (its inode).
    fn cgroup_create(&mut self, path: &str) -> Result<u64, KernelError>;
    fn cgroup_remove(&mut self, path: &str) -> Result<(), KernelError>;
    /// Move `pid` into the cgroup `path`; `false` when there is no such
    /// process any more. One that has just ended may count as moved: what a
    /// cgroup holds, `cgroup_procs` says.
    fn cgroup_attach(&mut self, path: &str, pid: u32) -> Result<bool, KernelError>;
    /// Move `pid` from the cgroup `from` to `to`, proving it is the process
    /// `from` holds and not a later one given the same number (code scanning
    /// alert #113). An error leaves the process in `from`.
    fn cgroup_return(&mut self, from: &str, to: &str, pid: u32) -> Result<Returned, KernelError>;
    fn cgroup_freeze(&mut self, path: &str, on: bool) -> Result<(), KernelError>;
    /// Whether `path`'s own `cgroup.freeze` is set.
    fn cgroup_frozen(&self, path: &str) -> Result<bool, KernelError>;
    /// Wait, at most `limit`, until every process in `path`, whose
    /// `cgroup.freeze` was just set, is frozen (`cgroup.events` says
    /// `frozen 1`); whether it got there.
    fn cgroup_settle(&self, path: &str, limit: std::time::Duration) -> bool;
    fn cgroup_kill(&mut self, path: &str) -> Result<(), KernelError>;
    /// The cgroup path of a live process, recorded before a freeze so
    /// `release` can put it back (spec §6).
    fn cgroup_of(&self, pid: u32) -> Result<String, KernelError>;
    /// The path of the cgroup with this id, which every event carries; `None`
    /// when it is gone.
    fn cgroup_by_id(&self, id: u64) -> Option<String>;
    /// The innermost cgroup around `path`, itself included, that only root
    /// can thaw or move a process out of. A user's own cgroups are theirs to
    /// thaw, and PID 1 moves a user's processes between their sessions.
    /// `None` when `path` is gone: what is above it holds nothing of it.
    fn cgroup_of_root(&self, path: &str) -> Option<String>;
    /// Note on the quarantine `q` what is held while its tree is taken: an
    /// instance that dies then leaves it frozen, and the next one lets go of
    /// it (`loader::let_go_of_held`).
    fn cgroup_note_held(&mut self, q: &str, held: &[String]) -> Result<(), KernelError>;
    /// A freeze starts to hold anew: what became of the hold before does not
    /// count.
    fn hold_anew(&mut self) {}
    /// The freeze gets on, whatever it asks `/proc`.
    fn gets_on(&self) {}
    /// Whether all noted by [`Kernel::cgroup_note_held`] was held all the
    /// time since: nobody let go of it because the freeze hung.
    fn still_held(&self) -> bool {
        true
    }
    /// The names of the direct child cgroups of `path`, sorted (S5 §2.3:
    /// the `q-*` quarantines a previous instance left). A missing `path`
    /// is an error the caller reads as "none".
    fn cgroup_children(&self, path: &str) -> Result<Vec<String>, KernelError>;
    /// The processes that run in `path`, those that ended their main thread
    /// included.
    fn cgroup_procs(&self, path: &str) -> Result<Vec<u32>, KernelError>;
    /// The threads that run in `path` itself, in one look. A main thread that
    /// has ended is not among them, so a process whose number is runs there.
    /// None when that cannot be told: each is to be asked then.
    fn cgroup_threads(&self, _path: &str) -> Vec<u32> {
        Vec::new()
    }
    /// A cgroup's id (its inode): the key of the `QUARANTINE` map.
    fn cgroup_id(&self, path: &str) -> Result<u64, KernelError>;

    /// Destroy the TCP and UDP sockets of these pids (spec §17.2). Returns how
    /// many were destroyed.
    fn destroy_sockets(&mut self, pids: &[u32]) -> Result<usize, KernelError>;

    /// Check that Sentinel's pins are still in place, after the mount table
    /// changed (S5 §1.2); pin again what was taken. `Some(what happened)`
    /// when something was, for a critical alert.
    fn check_pins(&mut self) -> Result<Option<String>, KernelError> {
        Ok(None)
    }

    /// The home binds in place now (S5 §3.3): each target that is a mount
    /// root, by the identity of its root -- the bind's source -- written to
    /// `HOME_BINDS`. Returns `(target, identity)` for each.
    fn refresh_home_binds(
        &mut self,
        targets: &[String],
    ) -> Result<Vec<(String, sentinel_common::wire::FileId)>, KernelError>;

    /// Make `DEV_CLASSES` the char devices' classes by number,
    /// `sentinel_sys::devclass::scan` (code scanning alert #105).
    fn set_dev_classes(
        &mut self,
        classes: &std::collections::BTreeMap<u32, u8>,
    ) -> Result<(), KernelError>;
}

/// A `Kernel` that records calls instead of making them.
#[derive(Default)]
pub struct FakeKernel {
    /// Every call, in order, as `"<op> <args>"`.
    pub calls: Vec<String>,
    /// Calls that should fail, matched against the same strings as `calls`.
    pub fail_on: HashSet<String>,
    /// Every call whose text starts with this prefix fails. For when the
    /// argument contains a generated id, so the exact string is unknowable.
    pub fail_all_prefixed: Option<String>,
    pub quarantined: HashSet<u64>,
    pub cgroups: HashMap<String, u64>,
    pub frozen: HashSet<String>,
    pub killed: HashSet<String>,
    /// How many more times what is held is let go of in the middle.
    pub lets_go: std::cell::Cell<usize>,
    /// The cgroups a user may do with as they like, and the innermost around
    /// them that is root's; none for one that is gone.
    pub users: HashMap<String, String>,
    /// Pids that have ended, and that nobody has waited for yet.
    pub zombies: HashSet<u32>,
    pub noted: HashMap<String, Vec<String>>,
    /// What `cgroup_of` answers, per pid.
    pub pid_cgroups: HashMap<u32, String>,
    /// What `cgroup_procs` answers, per cgroup path.
    pub cgroup_pids: HashMap<String, Vec<u32>>,
    /// What `cgroup.threads` of a path has.
    pub cgroup_tids: HashMap<String, Vec<u32>>,
    /// Pids `cgroup_attach` and `cgroup_return` find gone, and ones that end
    /// around the write of the latter.
    pub gone: std::collections::HashSet<u32>,
    pub reused: std::collections::HashSet<u32>,
    pub heartbeat_ns: u64,
    pub drops_value: u64,
    pub commit_drops_value: u64,
    pub lockdown: [u64; NHOOKS],
    pub destroyed: Vec<u32>,
    pub rule_swaps: usize,
    /// The set the last swap made active; the next swap uses the other.
    pub rules_set: u8,
    /// The loader list after the last `revoke_loaders`, and the generation.
    pub loaders: Vec<std::path::PathBuf>,
    pub loader_gen: u32,
    /// The last `set_lockdown_after`.
    pub lockdown_after_ns: u64,
    /// What `resolve_exe_on` answers, by path; `Missing` for any other.
    pub exe_on: HashMap<String, crate::plan::ExeOn>,
    /// What it answered when the rules were last swapped in.
    pub exe_on_in_force: HashMap<String, crate::plan::ExeOn>,
    /// What the next `refresh_usr` answers (then `None`).
    pub usr_alert: Option<String>,
    /// The home binds in place, by target (S5 §3.3).
    pub home_binds: HashMap<String, sentinel_common::wire::FileId>,
    now_ms: u64,
    /// How long the machine has been suspended: what `CLOCK_BOOTTIME` is
    /// ahead of `CLOCK_MONOTONIC`.
    pub slept_ns: u64,
    next_cgroup_id: u64,
}

impl FakeKernel {
    /// Move the fake clock forward.
    pub fn advance_ms(&mut self, ms: u64) {
        self.now_ms += ms;
    }

    fn record(&mut self, call: String) -> Result<(), KernelError> {
        let fail = self.fail_on.contains(&call)
            || self
                .fail_all_prefixed
                .as_ref()
                .is_some_and(|p| call.starts_with(p.as_str()));
        self.calls.push(call.clone());
        if fail {
            Err(KernelError(format!("fake failure: {call}")))
        } else {
            Ok(())
        }
    }
}

impl Kernel for FakeKernel {
    fn monotonic_ns(&self) -> u64 {
        self.now_ms * 1_000_000
    }
    fn wall_ms(&self) -> u64 {
        self.now_ms
    }
    fn boottime_ns(&self) -> u64 {
        self.now_ms * 1_000_000 + self.slept_ns
    }
    fn heartbeat(&mut self, ns: u64) -> Result<(), KernelError> {
        self.heartbeat_ns = ns;
        Ok(())
    }
    fn heartbeat_value(&self) -> Result<u64, KernelError> {
        Ok(self.heartbeat_ns)
    }
    fn drops(&self) -> Result<u64, KernelError> {
        Ok(self.drops_value)
    }
    fn commit_drops(&self) -> Result<u64, KernelError> {
        Ok(self.commit_drops_value)
    }
    fn lockdown_counts(&self) -> Result<[u64; NHOOKS], KernelError> {
        Ok(self.lockdown)
    }
    fn swap_rules(&mut self, tables: &Tables) -> Result<ActiveSet, KernelError> {
        self.rule_swaps += 1;
        self.record(format!("swap_rules {}", tables.rules.len()))?;
        self.rules_set = 1 - (self.rules_set & 1);
        let looked = tables
            .mounts
            .iter()
            .map(|p| (p.clone(), self.resolve_exe_on(p)))
            .collect();
        self.exe_on_in_force = looked;
        Ok(ActiveSet {
            set: self.rules_set,
            since_ns: self.monotonic_ns(),
        })
    }
    fn resolve_exe_on(&self, path: &str) -> crate::plan::ExeOn {
        self.exe_on
            .get(path)
            .copied()
            .unwrap_or(crate::plan::ExeOn::Missing)
    }
    fn exe_on_in_force(&self, path: &str) -> crate::plan::ExeOn {
        self.exe_on_in_force
            .get(path)
            .copied()
            .unwrap_or(crate::plan::ExeOn::Missing)
    }
    fn refresh_usr(&mut self) -> Result<Option<String>, KernelError> {
        self.record("refresh_usr".to_string())?;
        Ok(self.usr_alert.take())
    }
    fn revoke_loaders(&mut self, keep: &[std::path::PathBuf]) -> Result<(), KernelError> {
        self.record(format!(
            "revoke_loaders {}",
            keep.iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(",")
        ))?;
        self.loaders = keep.to_vec();
        self.loader_gen = sentinel_common::wire::next_loader_gen(self.loader_gen);
        Ok(())
    }
    fn set_lockdown_after(&mut self, ns: u64) -> Result<(), KernelError> {
        self.record(format!("set_lockdown_after {ns}"))?;
        self.lockdown_after_ns = ns.max(MIN_LOCKDOWN_AFTER_NS);
        Ok(())
    }
    fn refresh_home_binds(
        &mut self,
        targets: &[String],
    ) -> Result<Vec<(String, sentinel_common::wire::FileId)>, KernelError> {
        self.record(format!("refresh_home_binds {}", targets.len()))?;
        Ok(targets
            .iter()
            .filter_map(|t| self.home_binds.get(t).map(|id| (t.clone(), *id)))
            .collect())
    }
    fn set_dev_classes(
        &mut self,
        classes: &std::collections::BTreeMap<u32, u8>,
    ) -> Result<(), KernelError> {
        self.record(format!("set_dev_classes {}", classes.len()))
    }
    #[cfg(test)]
    fn recorded(&self) -> Vec<String> {
        self.calls.clone()
    }
    fn quarantine_add(&mut self, cgroup_id: u64) -> Result<(), KernelError> {
        self.record(format!("quarantine_add {cgroup_id}"))?;
        self.quarantined.insert(cgroup_id);
        Ok(())
    }
    fn quarantine_remove(&mut self, cgroup_id: u64) -> Result<(), KernelError> {
        self.record(format!("quarantine_remove {cgroup_id}"))?;
        self.quarantined.remove(&cgroup_id);
        Ok(())
    }
    fn cgroup_create(&mut self, path: &str) -> Result<u64, KernelError> {
        self.record(format!("cgroup_create {path}"))?;
        self.next_cgroup_id += 1;
        let id = 1000 + self.next_cgroup_id;
        self.cgroups.insert(path.to_string(), id);
        Ok(id)
    }
    fn cgroup_remove(&mut self, path: &str) -> Result<(), KernelError> {
        self.record(format!("cgroup_remove {path}"))?;
        self.cgroups.remove(path);
        self.frozen.remove(path);
        Ok(())
    }
    fn cgroup_attach(&mut self, path: &str, pid: u32) -> Result<bool, KernelError> {
        if self.gone.contains(&pid) {
            return Ok(false);
        }
        self.record(format!("cgroup_attach {path} {pid}"))?;
        if !self.zombies.contains(&pid) {
            let inside = self.cgroup_pids.entry(path.to_string()).or_default();
            inside.push(pid);
        }
        Ok(true)
    }
    fn cgroup_return(&mut self, from: &str, to: &str, pid: u32) -> Result<Returned, KernelError> {
        if self.gone.contains(&pid) {
            return Ok(Returned::Gone);
        }
        self.record(format!("cgroup_attach {to} {pid}"))?;
        if let Some(pids) = self.cgroup_pids.get_mut(from) {
            pids.retain(|p| *p != pid);
        }
        Ok(if self.reused.contains(&pid) {
            Returned::Unproven
        } else {
            Returned::Moved
        })
    }
    fn cgroup_freeze(&mut self, path: &str, on: bool) -> Result<(), KernelError> {
        self.record(format!(
            "cgroup_freeze {path} {}",
            if on { "on" } else { "off" }
        ))?;
        if on {
            self.frozen.insert(path.to_string());
        } else {
            self.frozen.remove(path);
        }
        Ok(())
    }
    fn cgroup_frozen(&self, path: &str) -> Result<bool, KernelError> {
        Ok(self.frozen.contains(path))
    }
    fn still_held(&self) -> bool {
        let left = self.lets_go.get();
        self.lets_go.set(left.saturating_sub(1));
        left == 0
    }
    fn cgroup_settle(&self, _path: &str, _limit: std::time::Duration) -> bool {
        true
    }
    fn cgroup_kill(&mut self, path: &str) -> Result<(), KernelError> {
        self.record(format!("cgroup_kill {path}"))?;
        self.killed.insert(path.to_string());
        Ok(())
    }
    fn cgroup_of(&self, pid: u32) -> Result<String, KernelError> {
        self.pid_cgroups
            .get(&pid)
            .cloned()
            .ok_or_else(|| KernelError(format!("no cgroup recorded for pid {pid}")))
    }
    fn cgroup_by_id(&self, id: u64) -> Option<String> {
        let mut all = self.cgroups.iter();
        all.find(|(_, i)| **i == id).map(|(path, _)| path.clone())
    }
    fn cgroup_of_root(&self, path: &str) -> Option<String> {
        let roots = self.users.get(path).map_or(path, |r| r);
        (!roots.is_empty()).then(|| roots.to_string())
    }
    fn cgroup_note_held(&mut self, q: &str, held: &[String]) -> Result<(), KernelError> {
        self.record(format!("cgroup_note_held {}", held.join(",")))?;
        self.noted.insert(q.to_string(), held.to_vec());
        Ok(())
    }
    fn cgroup_children(&self, path: &str) -> Result<Vec<String>, KernelError> {
        let prefix = format!("{path}/");
        let mut v: Vec<String> = self
            .cgroups
            .keys()
            .filter_map(|p| p.strip_prefix(prefix.as_str()))
            .filter(|rest| !rest.contains('/'))
            .map(str::to_string)
            .collect();
        v.sort();
        Ok(v)
    }
    fn cgroup_threads(&self, path: &str) -> Vec<u32> {
        self.cgroup_tids.get(path).cloned().unwrap_or_default()
    }
    fn cgroup_procs(&self, path: &str) -> Result<Vec<u32>, KernelError> {
        Ok(self.cgroup_pids.get(path).cloned().unwrap_or_default())
    }
    fn cgroup_id(&self, path: &str) -> Result<u64, KernelError> {
        self.cgroups
            .get(path)
            .copied()
            .ok_or_else(|| KernelError(format!("no cgroup {path}")))
    }
    fn destroy_sockets(&mut self, pids: &[u32]) -> Result<usize, KernelError> {
        self.record(format!(
            "destroy_sockets {}",
            pids.iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(",")
        ))?;
        self.destroyed.extend_from_slice(pids);
        Ok(pids.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fake_records_every_call_in_order() {
        let mut k = FakeKernel::default();
        let id = k
            .cgroup_create("/sys/fs/cgroup/aios-sentinel.slice/q-A")
            .unwrap();
        k.cgroup_attach("/sys/fs/cgroup/aios-sentinel.slice/q-A", 42)
            .unwrap();
        k.cgroup_freeze("/sys/fs/cgroup/aios-sentinel.slice/q-A", true)
            .unwrap();
        k.quarantine_add(id).unwrap();
        assert_eq!(
            k.calls,
            vec![
                "cgroup_create /sys/fs/cgroup/aios-sentinel.slice/q-A".to_string(),
                "cgroup_attach /sys/fs/cgroup/aios-sentinel.slice/q-A 42".to_string(),
                "cgroup_freeze /sys/fs/cgroup/aios-sentinel.slice/q-A on".to_string(),
                format!("quarantine_add {id}"),
            ]
        );
        assert!(k.quarantined.contains(&id));
    }

    #[test]
    fn the_fake_clock_advances_only_when_told() {
        let mut k = FakeKernel::default();
        assert_eq!(k.monotonic_ns(), 0);
        k.advance_ms(1500);
        assert_eq!(k.monotonic_ns(), 1_500_000_000);
        assert_eq!(k.wall_ms(), 1500);
    }

    #[test]
    fn a_configured_failure_surfaces_as_an_error() {
        let mut k = FakeKernel::default();
        k.fail_on.insert("cgroup_freeze /x on".to_string());
        assert!(k.cgroup_freeze("/x", true).is_err());
        // The attempt is still recorded, so a test can assert it was tried.
        assert_eq!(k.calls, vec!["cgroup_freeze /x on".to_string()]);
    }

    #[test]
    fn heartbeat_and_counters_round_trip() {
        let mut k = FakeKernel::default();
        k.heartbeat(123).unwrap();
        assert_eq!(k.heartbeat_value().unwrap(), 123);
        k.drops_value = 7;
        assert_eq!(k.drops().unwrap(), 7);
        k.lockdown = [1, 0, 0, 0, 0, 0, 0, 2];
        assert_eq!(k.lockdown_counts().unwrap()[7], 2);
    }

    #[test]
    fn release_undoes_quarantine() {
        let mut k = FakeKernel::default();
        let id = k.cgroup_create("/q").unwrap();
        k.quarantine_add(id).unwrap();
        k.quarantine_remove(id).unwrap();
        assert!(!k.quarantined.contains(&id));
    }

    #[test]
    fn cgroup_of_answers_from_the_configured_map() {
        let mut k = FakeKernel::default();
        k.pid_cgroups
            .insert(42, "/user.slice/session-2.scope".to_string());
        assert_eq!(k.cgroup_of(42).unwrap(), "/user.slice/session-2.scope");
        assert!(k.cgroup_of(43).is_err());
    }

    #[test]
    fn the_fake_lists_child_cgroups_with_their_pids_and_ids() {
        let mut k = FakeKernel::default();
        let a = k.cgroup_create("/s/q-A").unwrap();
        k.cgroup_create("/s/q-B").unwrap();
        k.cgroup_create("/s/q-B/inner").unwrap();
        k.cgroup_pids.insert("/s/q-A".to_string(), vec![5, 6]);
        assert_eq!(k.cgroup_children("/s").unwrap(), vec!["q-A", "q-B"]);
        assert_eq!(k.cgroup_procs("/s/q-A").unwrap(), vec![5, 6]);
        assert!(k.cgroup_procs("/s/q-B").unwrap().is_empty());
        assert_eq!(k.cgroup_id("/s/q-A").unwrap(), a);
        assert!(k.cgroup_id("/s/none").is_err());
        assert!(k.cgroup_children("/nowhere").unwrap().is_empty());
    }

    #[test]
    fn the_fake_boot_clock_follows_the_fake_clock() {
        let mut k = FakeKernel::default();
        k.advance_ms(2_500);
        assert_eq!(k.boottime_ns(), 2_500_000_000);
    }

    #[test]
    fn revoking_loaders_keeps_the_list_and_bumps_the_generation() {
        use std::path::PathBuf;
        let mut k = FakeKernel {
            loaders: vec![PathBuf::from("/usr/bin/a"), PathBuf::from("/usr/bin/b")],
            ..FakeKernel::default()
        };
        k.revoke_loaders(&[PathBuf::from("/usr/bin/a")]).unwrap();
        assert_eq!(k.loaders, vec![PathBuf::from("/usr/bin/a")]);
        assert_eq!(k.loader_gen, 1);
        assert_eq!(k.calls, vec!["revoke_loaders /usr/bin/a".to_string()]);
        k.revoke_loaders(&[]).unwrap();
        assert!(k.loaders.is_empty());
        assert_eq!(k.loader_gen, 2);
    }

    #[test]
    fn a_lockdown_after_write_is_recorded_and_floored_at_one_second() {
        let mut k = FakeKernel::default();
        k.set_lockdown_after(3_000_000_000).unwrap();
        assert_eq!(k.lockdown_after_ns, 3_000_000_000);
        assert_eq!(
            k.recorded(),
            vec!["set_lockdown_after 3000000000".to_string()]
        );
        k.set_lockdown_after(10).unwrap();
        assert_eq!(k.lockdown_after_ns, MIN_LOCKDOWN_AFTER_NS);
        k.fail_all_prefixed = Some("set_lockdown_after".to_string());
        assert!(k.set_lockdown_after(2_000_000_000).is_err());
        assert_eq!(
            k.lockdown_after_ns, MIN_LOCKDOWN_AFTER_NS,
            "a failed write changes nothing"
        );
    }
}
