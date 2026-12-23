//! freeze, kill and release over the [`Kernel`] trait (spec §6).

use std::collections::{HashMap, HashSet};

use crate::kernel::{Kernel, KernelError, Returned};
use crate::proc::ProcSource;
use crate::table::Table;

/// Parent slice of every quarantine cgroup (spec §6).
pub const QUARANTINE_SLICE: &str = "/sys/fs/cgroup/aios-sentinel.slice";

/// How many times the descendant rescan runs before giving up. A tree that
/// keeps forking faster than this is a `kill` case, not a `freeze` case.
const RESCAN_ROUNDS: usize = 4;

/// A fork the drain has taken out of the ring but the table has not seen
/// yet: one queued behind the event being handled (code scanning alert #81).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fork {
    pub parent: u32,
    pub child: u32,
    /// When it happened, in ns: the kernel's `CLOCK_MONOTONIC` stamp as the
    /// ring carries it; [`freeze_with`] takes it on `CLOCK_BOOTTIME`.
    pub ts_ns: u64,
}

/// One quarantine. Serialised, it is its record in the run directory
/// (`quarantine/<alert-id>.json`, S5 §2.3).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Quarantine {
    /// The alert that caused it; also the cgroup's name suffix.
    pub alert_id: String,
    pub cgroup: String,
    pub cgroup_id: u64,
    /// Every pid moved into the quarantine cgroup.
    pub pids: Vec<u32>,
    /// Where each pid came from, so `release` can put it back and the
    /// deadline knows which came from a service.
    pub original: HashMap<u32, String>,
    /// The process the rule actually hit.
    pub root_pid: u32,
    pub killed: bool,
    /// When it was frozen, `CLOCK_BOOTTIME` ns (S5 §2.3).
    #[serde(default)]
    pub frozen_at_ns: u64,
    /// When it is killed unless released first, `CLOCK_BOOTTIME` ns: set when
    /// it holds a service's process, or when it was adopted without a record.
    #[serde(default)]
    pub deadline_ns: Option<u64>,
}

/// Whether a process in this cgroup belongs to a service (S5 §2.3): the
/// innermost unit on the path -- the last component naming a `.service` or
/// a `.scope` -- is a `.service`. Under a user manager that is an app's own
/// service (`user@1000.service/app.slice/foo.service`), not the manager's
/// `user@1000.service` around a session's scope; transient `systemd-run`
/// units (`run-u12.service`) count; a delegated sub-cgroup inside a service
/// (`docker.service/inner`) counts as its service.
pub fn origin_is_service(cgroup: &str) -> bool {
    for part in cgroup.rsplit('/') {
        if part.ends_with(".scope") {
            return false;
        }
        if part.ends_with(".service") {
            return true;
        }
    }
    false
}

impl Quarantine {
    /// Any of its processes came from a service, so a manager may be waiting
    /// on it and it gets a deadline (S5 §2.3).
    pub fn holds_a_service(&self) -> bool {
        self.original.values().any(|c| origin_is_service(c))
    }
}

/// How long the tree's origin cgroups may take to freeze, all of them
/// together, before the freeze goes on without waiting (code scanning alert
/// #81): a process in uninterruptible sleep freezes only once it wakes.
pub const ORIGIN_SETTLE: std::time::Duration = std::time::Duration::from_millis(100);

/// Rounds of holding the origins the queued forks reveal. A tree lives in
/// one cgroup unless it may move itself between delegated ones; this bounds
/// a tree that does.
const ORIGIN_ROUNDS: usize = 4;

/// The cgroup v2 root, which cannot be frozen.
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// What a half-finished freeze has done so far, so it can be undone.
struct Partial {
    cgroup: String,
    cgroup_id: u64,
    moved: Vec<u32>,
    in_cgroup: HashSet<u32>,
    original: HashMap<u32, String>,
    froze: bool,
    mapped: bool,
    /// The tree's origin cgroups this freeze froze, to thaw once the
    /// quarantine holds the tree (code scanning alert #81).
    held: Vec<String>,
}

impl Partial {
    /// Put the machine back as it was. Spec §6: after a failed action the
    /// process is neither frozen nor killed — and it must not be left in a
    /// cgroup that nothing holds a record of either, because the caller is
    /// about to drop this state and no `release` could ever reach it.
    ///
    /// Every process goes back before the quarantine thaws, and the origins
    /// thaw last, so nothing of the tree runs in the quarantine, unmapped.
    ///
    /// Best effort by design: an error here cannot be surfaced without losing
    /// the original one, which is the error worth reporting.
    fn undo(mut self, k: &mut dyn Kernel) {
        for pid in &self.moved {
            if let Some(from) = self.original.get(pid) {
                let _ = k.cgroup_return(&self.cgroup, from, *pid);
            }
        }
        if self.mapped {
            let _ = k.quarantine_remove(self.cgroup_id);
        }
        if self.froze {
            let _ = k.cgroup_freeze(&self.cgroup, false);
        }
        let _ = k.cgroup_remove(&self.cgroup);
        self.thaw_origins(k);
    }

    /// Thaw the origins this freeze froze, the last first. One that will not
    /// thaw is tried again, then reported: every process left in it stays
    /// frozen until someone thaws it.
    fn thaw_origins(&mut self, k: &mut dyn Kernel) {
        while let Some(cg) = self.held.pop() {
            if k.cgroup_freeze(&cg, false).is_err() {
                if let Err(e) = k.cgroup_freeze(&cg, false) {
                    eprintln!("sentineld: {cg} stays frozen after a freeze held it: {e}");
                }
            }
        }
    }
}

/// Move `root_pid` and its descendants into a fresh quarantine cgroup, freeze
/// them, deny their network and destroy their sockets. With `kill`, also set
/// `cgroup.kill` once the tree is frozen (spec §6).
///
/// `src` is read for the rescan: a process that forked while its siblings were
/// being moved is in `/proc` but not in `table`, which is a snapshot taken
/// before the move began.
///
/// `born_by_ns` is when the triggering event happened, in `CLOCK_BOOTTIME`
/// ns: every process the table holds for the tree had started by then.
pub fn freeze(
    k: &mut dyn Kernel,
    table: &Table,
    src: &dyn ProcSource,
    alert_id: &str,
    root_pid: u32,
    kill: bool,
    born_by_ns: u64,
) -> Result<Quarantine, KernelError> {
    freeze_with(
        k,
        table,
        src,
        alert_id,
        root_pid,
        kill,
        born_by_ns,
        &mut Vec::new,
    )
}

/// [`freeze`], knowing what the table does not yet (code scanning alert
/// #81). `ahead` gives every fork queued behind the triggering event --
/// stamped on `CLOCK_BOOTTIME`, oldest first, read from the ring again at
/// each call. A process of the tree that forked and exited before the
/// freeze ran left a child the kernel gave to pid 1 or a subreaper: in
/// neither the table nor `/proc` is it a descendant, and its fork, still
/// queued, is the only record that it is.
///
/// So the freeze first holds the tree where it is: it freezes the cgroups
/// the tree's processes are in -- their origins -- and waits until they
/// are frozen. Nothing there can fork or exit after that, and every fork
/// made before it is in the ring, so the look ahead that follows sees the
/// whole tree. The quarantine is frozen before anything is moved in, so a
/// process moved there stays frozen; the origins thaw once the quarantine
/// holds the tree. An origin is never a quarantine, a service manager's
/// `init.scope`, the cgroup root or the daemon's own cgroup (or one above
/// it), and one someone else froze is left as it was.
#[allow(clippy::too_many_arguments)]
pub fn freeze_with(
    k: &mut dyn Kernel,
    table: &Table,
    src: &dyn ProcSource,
    alert_id: &str,
    root_pid: u32,
    kill: bool,
    born_by_ns: u64,
    ahead: &mut dyn FnMut() -> Vec<Fork>,
) -> Result<Quarantine, KernelError> {
    let cgroup = format!("{QUARANTINE_SLICE}/q-{alert_id}");
    let cgroup_id = k.cgroup_create(&cgroup)?;
    let mut st = Partial {
        cgroup,
        cgroup_id,
        moved: Vec::new(),
        in_cgroup: HashSet::new(),
        original: HashMap::new(),
        froze: false,
        mapped: false,
        held: Vec::new(),
    };

    let tree = Tree {
        known: table.descendants(root_pid),
        root_pid,
        born_by_ns,
    };
    match take_tree(k, &tree, src, kill, ahead, &mut st) {
        Ok(()) => Ok(Quarantine {
            alert_id: alert_id.to_string(),
            cgroup: st.cgroup,
            cgroup_id: st.cgroup_id,
            pids: st.moved,
            original: st.original,
            root_pid,
            killed: kill,
            frozen_at_ns: 0,
            deadline_ns: None,
        }),
        Err(e) => {
            st.undo(k);
            Err(e)
        }
    }
}

/// The tree a freeze takes, as the table knows it.
struct Tree {
    /// `root_pid` and its live descendants, as of the triggering event.
    known: Vec<u32>,
    root_pid: u32,
    /// When the triggering event happened, `CLOCK_BOOTTIME` ns.
    born_by_ns: u64,
}

impl Tree {
    /// Every pid of the tree, the table's first, then the children `forks`
    /// add in order, each with the latest start its process may have: the
    /// triggering event for the table's, its own fork for a queued child.
    /// A pid the queue shows given to a child of a process outside the tree
    /// is the tree's no longer: its old process exited.
    fn with(&self, forks: &[Fork]) -> Vec<(u32, u64)> {
        let mut born: HashMap<u32, u64> =
            self.known.iter().map(|&p| (p, self.born_by_ns)).collect();
        let mut order = self.known.clone();
        let mut parents: HashSet<u32> = self.known.iter().copied().collect();
        parents.insert(self.root_pid);
        for f in forks.iter().filter(|f| f.child != f.parent) {
            if parents.contains(&f.parent) {
                parents.insert(f.child);
                born.insert(f.child, f.ts_ns);
                order.push(f.child);
            } else if parents.remove(&f.child) {
                born.remove(&f.child);
            }
        }
        let mut seen = HashSet::new();
        order
            .into_iter()
            .filter(|p| seen.insert(*p))
            .filter_map(|p| born.get(&p).map(|b| (p, *b)))
            .collect()
    }
}

/// The pids of `tree` whose process is the one the tree knows: a pid that
/// has since gone to a process started later is someone else's, and moving
/// it by number would freeze -- or kill -- an unrelated process (code
/// scanning alert #54). An unreadable start means the pid is gone, and
/// `attach` skips it anyway.
fn still_theirs(src: &dyn ProcSource, tree: &[(u32, u64)]) -> Vec<u32> {
    tree.iter()
        .filter(|(pid, born_by)| !src.start_boot_ns(*pid).is_some_and(|s| s > *born_by))
        .map(|(pid, _)| *pid)
        .collect()
}

/// Whether a freeze may hold `cgroup`, an origin of the tree, while it
/// takes the tree: never a quarantine, never a service manager's
/// `init.scope`, never the root, never `own` (the daemon's) or one above it.
fn may_hold(cgroup: &str, own: Option<&str>) -> bool {
    let c = cgroup.trim_end_matches('/');
    !(c.is_empty()
        || c == CGROUP_ROOT
        || c.starts_with(QUARANTINE_SLICE)
        || c.rsplit('/').next() == Some("init.scope")
        || own.is_some_and(|o| o == c || o.starts_with(&format!("{c}/"))))
}

/// Freeze the origins of `pids` not yet looked at, and wait for them to
/// settle until `settle_by`. Whether it froze any.
fn hold_origins(
    k: &mut dyn Kernel,
    st: &mut Partial,
    pids: &[u32],
    seen: &mut HashSet<String>,
    own: Option<&str>,
    settle_by: std::time::Instant,
) -> bool {
    let mut froze = false;
    for &pid in pids {
        let Ok(cg) = k.cgroup_of(pid) else { continue };
        if !seen.insert(cg.clone()) || !may_hold(&cg, own) {
            continue;
        }
        // Someone else's freeze (or an unreadable one) is left as it is.
        if k.cgroup_frozen(&cg).unwrap_or(true) || k.cgroup_freeze(&cg, true).is_err() {
            continue;
        }
        st.held.push(cg.clone());
        froze = true;
        let left = settle_by.saturating_duration_since(std::time::Instant::now());
        k.cgroup_settle(&cg, left);
    }
    froze
}

/// The body of [`freeze_with`], split out so every exit path can be rolled
/// back.
fn take_tree(
    k: &mut dyn Kernel,
    tree: &Tree,
    src: &dyn ProcSource,
    kill: bool,
    ahead: &mut dyn FnMut() -> Vec<Fork>,
    st: &mut Partial,
) -> Result<(), KernelError> {
    // Hold the tree in its origins, looking at the queue again after each
    // round that froze one: a queued child may live in a cgroup the table's
    // processes do not.
    let own = k.cgroup_of(std::process::id()).ok();
    let settle_by = std::time::Instant::now() + ORIGIN_SETTLE;
    let mut seen = HashSet::new();
    let mut pids = still_theirs(src, &tree.with(&ahead()));
    for _ in 0..ORIGIN_ROUNDS {
        if !hold_origins(k, st, &pids, &mut seen, own.as_deref(), settle_by) {
            break;
        }
        pids = still_theirs(src, &tree.with(&ahead()));
    }

    // Frozen first: a process moved into a frozen cgroup is frozen on the
    // way in, so nothing of the tree runs again once it is taken.
    k.cgroup_freeze(&st.cgroup, true)?;
    st.froze = true;
    for pid in pids {
        attach(k, st, pid)?;
    }

    // Rescan until a round adds nothing. A child forked by a process still
    // waiting its turn shows up only in `/proc` when its fork never reached
    // the ring (a full ring drops it) and its origin could not be held.
    for _ in 0..RESCAN_ROUNDS {
        let mut added = 0;
        for pid in src.pids() {
            if st.in_cgroup.contains(&pid) {
                continue;
            }
            let Some(p) = src.read(pid) else { continue };
            if !st.in_cgroup.contains(&p.ppid) {
                continue;
            }
            if attach(k, st, pid)? {
                added += 1;
            }
        }
        if added == 0 {
            break;
        }
    }

    if st.moved.is_empty() {
        // A quarantine of nothing is no success; §6's failure path (a
        // critical alert naming the error) is the honest answer.
        return Err(KernelError(format!(
            "nothing to freeze: pid {} and its tree are already gone",
            tree.root_pid
        )));
    }

    // The quarantine holds the tree, frozen: the rest of its origins may run.
    st.thaw_origins(k);
    k.quarantine_add(st.cgroup_id)?;
    st.mapped = true;
    // New connections are already denied by the LSM hooks; this closes the
    // ones that were open before (spec §17.2) -- every process the
    // quarantine holds, a child forked in it included.
    let mut holds = st.moved.clone();
    for pid in k.cgroup_procs(&st.cgroup).unwrap_or_default() {
        if !holds.contains(&pid) {
            holds.push(pid);
        }
    }
    k.destroy_sockets(&holds)?;

    if kill {
        k.cgroup_kill(&st.cgroup)?;
    }
    Ok(())
}

/// Move one pid in, recording where it came from first. Returns `false` for a
/// process that is already gone: it has no cgroup to record, and skipping it
/// is not a failure of the whole action.
fn attach(k: &mut dyn Kernel, st: &mut Partial, pid: u32) -> Result<bool, KernelError> {
    if st.in_cgroup.contains(&pid) {
        return Ok(false);
    }
    let Ok(from) = k.cgroup_of(pid) else {
        return Ok(false);
    };
    k.cgroup_attach(&st.cgroup, pid)?;
    st.original.insert(pid, from);
    st.moved.push(pid);
    st.in_cgroup.insert(pid);
    Ok(true)
}

/// Put every process back in its original cgroup and drop the quarantine
/// (spec §6 `release`). Adds to `unproven`, also when it fails later, the pids
/// whose move could not be proven to have reached the quarantined process, with
/// where they were sent: a retry would not see them again.
///
/// The processes move while the quarantine is frozen and mapped (code
/// scanning alert #113): one that ran could exit at any moment, and its pid
/// go to an unrelated process, which the move by number would put into the
/// recorded origin -- a user-delegated cgroup, whose user may cgroup.kill
/// it. A process moved out of a frozen cgroup thaws on the way. An error
/// leaves every process not yet moved frozen in the quarantine, for a retry
/// or a kill.
pub fn release(
    k: &mut dyn Kernel,
    q: &Quarantine,
    unproven: &mut Vec<(u32, String)>,
) -> Result<(), KernelError> {
    // A quarantine adopted without a record (S5 §2.3) does not know where its
    // processes came from. Refuse before changing anything.
    if q.original.is_empty() && !q.pids.is_empty() {
        return Err(KernelError(format!(
            "quarantine {} was adopted without a record of where its processes came from: \
             kill it, or let its deadline pass",
            q.alert_id
        )));
    }
    // What the quarantine holds now, not what was recorded: a process killed
    // in the freezer leaves a pid that may be anyone's (S5 §2 review, F3).
    // One without an origin of its own was forked by the tree while it was
    // taken, and goes where the tree's root came from.
    let known = |pid: &u32| q.original.get(pid).filter(|c| **c != q.cgroup);
    let mut moves = Vec::new();
    for pid in k.cgroup_procs(&q.cgroup)? {
        let to = known(&pid).or_else(|| known(&q.root_pid)).ok_or_else(|| {
            KernelError(format!(
                "quarantine {}: where pid {pid} came from is unknown: kill it",
                q.alert_id
            ))
        })?;
        // systemd removes a scope the freeze emptied.
        if k.cgroup_id(to).is_err() {
            return Err(KernelError(format!(
                "quarantine {}: {to}, where pid {pid} came from, is gone; its processes stay \
                 frozen: kill it",
                q.alert_id
            )));
        }
        moves.push((pid, to.clone()));
    }
    for (pid, to) in moves {
        if k.cgroup_return(&q.cgroup, &to, pid)? == Returned::Unproven {
            unproven.push((pid, to));
        }
    }
    // Fails, changing nothing, while the cgroup holds a process.
    k.cgroup_remove(&q.cgroup)?;
    if let Err(e) = k.quarantine_remove(q.cgroup_id) {
        // The cgroup is gone and its id is never given again.
        eprintln!("sentineld: quarantine {} released: {e}", q.alert_id);
    }
    Ok(())
}

/// `cgroup.kill = 1` on an existing quarantine (spec §6 `kill`).
pub fn kill_quarantine(k: &mut dyn Kernel, q: &Quarantine) -> Result<(), KernelError> {
    k.cgroup_kill(&q.cgroup)
}

/// The live quarantines, keyed by alert id.
#[derive(Default)]
pub struct Registry {
    items: HashMap<String, Quarantine>,
}

impl Registry {
    pub fn insert(&mut self, q: Quarantine) {
        self.items.insert(q.alert_id.clone(), q);
    }
    pub fn get(&self, alert_id: &str) -> Option<&Quarantine> {
        self.items.get(alert_id)
    }
    /// Remove and return one, for `Release` and `Kill`. The caller owns the
    /// record from then on: if its release fails it must put it back, or the
    /// quarantine becomes unreachable.
    pub fn take(&mut self, alert_id: &str) -> Option<Quarantine> {
        self.items.remove(alert_id)
    }
    /// Every quarantine, sorted by alert id so `ListQuarantine` is stable.
    pub fn list(&self) -> Vec<&Quarantine> {
        let mut v: Vec<&Quarantine> = self.items.values().collect();
        v.sort_by(|a, b| a.alert_id.cmp(&b.alert_id));
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::FakeKernel;
    use crate::proc::{FakeProc, Proc, ProcSource};
    use crate::table::Table;

    fn p(pid: u32, ppid: u32) -> Proc {
        Proc {
            pid,
            ppid,
            exe: "/usr/bin/bash".to_string(),
            argv: "bash -i".to_string(),
            uid: 1000,
            unit: "session-2.scope".to_string(),
            system_unit: true,
            cgroup_id: 77,
            ..Proc::default()
        }
    }

    fn setup() -> (Table, FakeKernel, FakeProc) {
        let mut t = Table::default();
        let mut src = FakeProc::default();
        for (pid, ppid) in [(1u32, 0u32), (200, 1), (201, 200)] {
            t.insert(p(pid, ppid));
            src.add(p(pid, ppid));
        }
        let mut k = FakeKernel::default();
        for pid in [200u32, 201] {
            k.pid_cgroups
                .insert(pid, "/user.slice/session-2.scope".to_string());
        }
        k.cgroups.insert(ORIGIN.to_string(), 77);
        (t, k, src)
    }

    fn ops(k: &FakeKernel) -> Vec<&str> {
        k.calls
            .iter()
            .map(|c| c.split(' ').next().unwrap())
            .collect()
    }

    /// Where `call` is in `k.calls`.
    fn at(k: &FakeKernel, call: &str) -> usize {
        k.calls
            .iter()
            .position(|c| c == call)
            .unwrap_or_else(|| panic!("no {call}: {:?}", k.calls))
    }

    const ORIGIN: &str = "/user.slice/session-2.scope";

    #[test]
    fn freeze_freezes_the_quarantine_moves_the_tree_in_then_cuts_the_network() {
        let (t, mut k, src) = setup();
        let q = freeze(&mut k, &t, &src, "A1", 200, false, u64::MAX).expect("freeze succeeds");
        assert_eq!(q.cgroup, "/sys/fs/cgroup/aios-sentinel.slice/q-A1");
        let mut pids = q.pids.clone();
        pids.sort_unstable();
        assert_eq!(pids, vec![200, 201]);

        // The order is the guarantee: freeze, attach, quarantine, destroy. A
        // process moved into a frozen cgroup is frozen on the way in, so none
        // of the tree runs again once it is taken.
        let ops = ops(&k);
        let freeze_at = at(&k, &format!("cgroup_freeze {} on", q.cgroup));
        let quarantine_at = ops.iter().position(|o| *o == "quarantine_add").unwrap();
        let destroy_at = ops.iter().position(|o| *o == "destroy_sockets").unwrap();
        let first_attach = ops.iter().position(|o| *o == "cgroup_attach").unwrap();
        let last_attach = ops.iter().rposition(|o| *o == "cgroup_attach").unwrap();
        assert!(
            freeze_at < first_attach,
            "the quarantine is frozen before anything is moved in"
        );
        assert!(
            last_attach < quarantine_at,
            "every pid is in before the quarantine map"
        );
        assert!(
            quarantine_at < destroy_at,
            "map entry before destroying sockets"
        );
        assert!(k.frozen.contains(&q.cgroup));
        assert!(k.quarantined.contains(&q.cgroup_id));
    }

    #[test]
    fn freeze_records_the_original_cgroup_of_each_process() {
        let (t, mut k, src) = setup();
        let q = freeze(&mut k, &t, &src, "A1", 200, false, u64::MAX).unwrap();
        assert_eq!(
            q.original.get(&200).map(String::as_str),
            Some("/user.slice/session-2.scope")
        );
        assert_eq!(q.original.len(), 2);
    }

    #[test]
    fn kill_freezes_first_then_kills() {
        let (t, mut k, src) = setup();
        let q = freeze(&mut k, &t, &src, "A2", 200, true, u64::MAX).unwrap();
        let ops = ops(&k);
        let freeze_at = ops.iter().position(|o| *o == "cgroup_freeze").unwrap();
        let kill_at = ops.iter().position(|o| *o == "cgroup_kill").unwrap();
        assert!(freeze_at < kill_at, "freeze stops forking before the kill");
        assert!(k.killed.contains(&q.cgroup));
    }

    /// Code scanning alert #54: the table is as of the triggering event, and a
    /// pid in it may since have exited and been given to another process. One
    /// that started after the event is not the process the rule judged, and is
    /// left alone.
    #[test]
    fn a_table_pid_now_held_by_a_process_born_after_the_trigger_is_left_alone() {
        let (t, mut k, mut src) = setup();
        // 201 exited after the event; its pid now belongs to an unrelated
        // process, a child of pid 1, started after it.
        src.add(p(201, 1));
        src.starts.insert(200, 5_000);
        src.starts.insert(201, 9_000);
        let q = freeze(&mut k, &t, &src, "R1", 200, false, 6_000).unwrap();
        assert_eq!(q.pids, vec![200]);
        assert!(
            !k.calls
                .iter()
                .any(|c| c.starts_with("cgroup_attach") && c.ends_with(" 201")),
            "{:?}",
            k.calls
        );
    }

    /// A process that started by the event's time, to the tick, is the one the
    /// table holds.
    #[test]
    fn a_table_pid_born_by_the_trigger_is_taken() {
        let (t, mut k, mut src) = setup();
        src.starts.insert(200, 5_000);
        src.starts.insert(201, 6_000);
        let mut pids = freeze(&mut k, &t, &src, "R2", 200, false, 6_000)
            .unwrap()
            .pids;
        pids.sort_unstable();
        assert_eq!(pids, vec![200, 201]);
    }

    #[test]
    fn a_failed_freeze_reports_the_error_and_leaves_nothing_quarantined() {
        let (t, mut k, src) = setup();
        k.fail_on
            .insert("cgroup_freeze /sys/fs/cgroup/aios-sentinel.slice/q-A3 on".to_string());
        let e = freeze(&mut k, &t, &src, "A3", 200, false, u64::MAX).unwrap_err();
        assert!(e.to_string().contains("cgroup_freeze"), "error was {e}");
        assert!(
            k.quarantined.is_empty(),
            "a failed freeze must not leave a quarantine entry"
        );
    }

    #[test]
    fn a_failed_freeze_puts_every_process_back_and_drops_the_cgroup() {
        let (t, mut k, src) = setup();
        let cgroup = "/sys/fs/cgroup/aios-sentinel.slice/q-A3b";
        // The fake numbers its first cgroup 1001; the map entry comes once
        // every process is in.
        k.fail_on.insert("quarantine_add 1001".to_string());
        freeze(&mut k, &t, &src, "A3b", 200, false, u64::MAX).unwrap_err();
        // Spec §6: the process is then neither frozen nor killed -- and not
        // left sitting in a cgroup nothing holds a record of either.
        for pid in [200u32, 201] {
            assert!(
                k.calls
                    .contains(&format!("cgroup_attach /user.slice/session-2.scope {pid}")),
                "pid {pid} was not put back: {:?}",
                k.calls
            );
        }
        assert!(k.calls.contains(&format!("cgroup_remove {cgroup}")));
        assert!(k.frozen.is_empty());
        assert!(!k.cgroups.contains_key(cgroup), "the cgroup was removed");
    }

    #[test]
    fn a_freeze_that_takes_nothing_fails_instead_of_freezing_an_empty_cgroup() {
        let (t, mut k, src) = setup();
        // Every process in the tree is already gone, so none has a cgroup.
        k.pid_cgroups.clear();
        let e = freeze(&mut k, &t, &src, "A3c", 200, false, u64::MAX).unwrap_err();
        assert!(e.to_string().contains("200"), "error was {e}");
        assert!(k.frozen.is_empty(), "nothing was frozen");
        assert!(k
            .calls
            .contains(&"cgroup_remove /sys/fs/cgroup/aios-sentinel.slice/q-A3c".to_string()));
    }

    #[test]
    fn the_rescan_catches_a_process_that_forked_during_the_move() {
        let (t, mut k, base) = setup();
        for pid in [202u32, 203] {
            k.pid_cgroups
                .insert(pid, "/user.slice/session-2.scope".to_string());
        }
        // 202 is forked by 201 while the move is in progress, and 203 by 202
        // during the rescan itself: both are in /proc but neither is in the
        // table snapshot the first pass walked, and the second needs a second
        // round to be seen.
        let src = GrowingProc {
            base,
            extras: vec![p(202, 201), p(203, 202)],
            scans: std::cell::Cell::new(0),
        };
        let q = freeze(&mut k, &t, &src, "A7", 200, false, u64::MAX).unwrap();
        let mut pids = q.pids.clone();
        pids.sort_unstable();
        assert_eq!(
            pids,
            vec![200, 201, 202, 203],
            "the rescan must run until a round adds nothing"
        );
        let last_attach = ops(&k).iter().rposition(|o| *o == "cgroup_attach").unwrap();
        assert!(
            last_attach < at(&k, &format!("quarantine_add {}", q.cgroup_id)),
            "the late children are in before the map entry"
        );
    }

    /// `setup`, with 200 gone: it forked 300 and exited before the freeze
    /// ran, so the kernel gave 300 to pid 1. Neither the table (its fork is
    /// still queued) nor `/proc` (its parent is pid 1 now) ties 300 to 200.
    fn orphaned() -> (Table, FakeKernel, FakeProc) {
        let (t, mut k, _) = setup();
        let mut src = FakeProc::default();
        for (pid, ppid) in [(1u32, 0u32), (201, 1), (300, 1)] {
            src.add(p(pid, ppid));
        }
        k.pid_cgroups.remove(&200);
        k.pid_cgroups.insert(300, ORIGIN.to_string());
        (t, k, src)
    }

    fn fork(parent: u32, child: u32, ts_ns: u64) -> Fork {
        Fork {
            parent,
            child,
            ts_ns,
        }
    }

    /// Code scanning alert #81: the process the rule hit forked and exited
    /// before the freeze ran. Its child is no descendant in the table or in
    /// `/proc`; only the fork queued behind the triggering event names it,
    /// and the freeze takes it from there.
    #[test]
    fn a_child_orphaned_before_the_freeze_is_taken_from_its_queued_fork() {
        let (t, mut k, src) = orphaned();
        let queued = vec![fork(200, 300, 7_000)];
        let q = freeze_with(&mut k, &t, &src, "F1", 200, false, 6_000, &mut || {
            queued.clone()
        })
        .expect("the orphan is there to take");
        let mut pids = q.pids.clone();
        pids.sort_unstable();
        assert_eq!(pids, vec![201, 300], "{:?}", k.calls);
        assert!(k.destroyed.contains(&300), "its sockets go too");
    }

    /// Code scanning alert #81: the tree is held where it is -- its origin
    /// cgroup frozen -- while it is taken, so nothing in it can fork and exit
    /// between the look at the queue and the move. The origin runs again
    /// once the quarantine holds the tree.
    #[test]
    fn the_tree_is_held_in_its_origin_while_it_is_taken() {
        let (t, mut k, src) = orphaned();
        let queued = vec![fork(200, 300, 7_000)];
        let q = freeze_with(&mut k, &t, &src, "F2", 200, false, 6_000, &mut || {
            queued.clone()
        })
        .unwrap();
        let held = at(&k, &format!("cgroup_freeze {ORIGIN} on"));
        let first_attach = ops(&k).iter().position(|o| *o == "cgroup_attach").unwrap();
        let thawed = at(&k, &format!("cgroup_freeze {ORIGIN} off"));
        assert!(held < first_attach, "{:?}", k.calls);
        assert!(
            at(&k, &format!("cgroup_freeze {} on", q.cgroup)) < thawed,
            "{:?}",
            k.calls
        );
        assert!(!k.frozen.contains(ORIGIN), "the origin runs again");
        assert!(k.frozen.contains(&q.cgroup));
    }

    /// Code scanning alert #81: what the queue shows is read again once the
    /// origin is frozen -- a fork made while the daemon was getting there is
    /// in the ring by then -- and taken too.
    #[test]
    fn forks_queued_until_the_origin_froze_are_taken_too() {
        let (t, mut k, mut src) = orphaned();
        src.add(p(301, 1));
        k.pid_cgroups.insert(301, ORIGIN.to_string());
        let looks = std::cell::Cell::new(0);
        let q = freeze_with(&mut k, &t, &src, "F3", 200, false, 6_000, &mut || {
            looks.set(looks.get() + 1);
            if looks.get() == 1 {
                vec![fork(200, 300, 7_000)]
            } else {
                // 300 forked 301 and exited before its origin froze.
                vec![fork(200, 300, 7_000), fork(300, 301, 8_000)]
            }
        })
        .unwrap();
        let mut pids = q.pids.clone();
        pids.sort_unstable();
        assert_eq!(pids, vec![201, 300, 301], "{:?}", k.calls);
    }

    /// A pid the queue shows given to a new process whose parent is outside
    /// the tree is no longer the tree's: its old process exited.
    #[test]
    fn a_pid_the_queue_shows_given_to_an_outsider_is_left_alone() {
        let (t, mut k, mut src) = setup();
        // 201 exited; its pid went to a new child of pid 1.
        src.add(p(201, 1));
        let queued = vec![fork(1, 201, 7_000)];
        let q = freeze_with(&mut k, &t, &src, "F4", 200, false, 6_000, &mut || {
            queued.clone()
        })
        .unwrap();
        assert_eq!(q.pids, vec![200], "{:?}", k.calls);
    }

    /// A queued child is judged by its own fork's stamp: a pid that has gone
    /// to a process started after that fork is someone else's (#54).
    #[test]
    fn a_queued_child_whose_pid_was_reused_since_is_left_alone() {
        let (t, mut k, mut src) = orphaned();
        src.starts.insert(300, 9_000);
        let queued = vec![fork(200, 300, 7_000)];
        let q = freeze_with(&mut k, &t, &src, "F5", 200, false, 6_000, &mut || {
            queued.clone()
        })
        .unwrap();
        assert_eq!(q.pids, vec![201], "{:?}", k.calls);
    }

    /// An origin someone else froze stays frozen: the freeze neither freezes
    /// nor thaws it.
    #[test]
    fn an_origin_already_frozen_is_left_as_it_was() {
        let (t, mut k, src) = setup();
        k.frozen.insert(ORIGIN.to_string());
        freeze(&mut k, &t, &src, "F6", 200, false, u64::MAX).unwrap();
        assert!(
            !k.calls
                .iter()
                .any(|c| c.starts_with(&format!("cgroup_freeze {ORIGIN}"))),
            "{:?}",
            k.calls
        );
        assert!(k.frozen.contains(ORIGIN));
    }

    /// The freeze never holds a quarantine, a service manager (`init.scope`),
    /// the cgroup root, or the cgroup the daemon itself runs in.
    #[test]
    fn no_quarantine_manager_root_or_own_cgroup_is_held() {
        let (t, mut k, src) = setup();
        let own = "/sys/fs/cgroup/system.slice/aios-sentinel.service";
        let other_q = format!("{QUARANTINE_SLICE}/q-OTHER");
        k.pid_cgroups.insert(std::process::id(), own.to_string());
        let mut src = src;
        for (pid, cg) in [
            (210u32, own.to_string()),
            (211, other_q.clone()),
            (212, "/sys/fs/cgroup/init.scope".to_string()),
            (
                213,
                "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/init.scope"
                    .to_string(),
            ),
            (214, "/sys/fs/cgroup".to_string()),
        ] {
            src.add(p(pid, 200));
            k.pid_cgroups.insert(pid, cg);
        }
        let mut t = t;
        for pid in 210u32..=214 {
            t.insert(p(pid, 200));
        }
        freeze(&mut k, &t, &src, "F7", 200, false, u64::MAX).unwrap();
        let held: Vec<&String> = k
            .calls
            .iter()
            .filter(|c| c.starts_with("cgroup_freeze") && c.ends_with(" on"))
            .collect();
        assert_eq!(
            held,
            vec![
                &format!("cgroup_freeze {ORIGIN} on"),
                &format!("cgroup_freeze {QUARANTINE_SLICE}/q-F7 on"),
            ],
            "{:?}",
            k.calls
        );
    }

    /// A failed freeze thaws the origins it held, last of all.
    #[test]
    fn a_failed_freeze_thaws_the_origins_it_held() {
        let (t, mut k, src) = setup();
        k.fail_on
            .insert(format!("cgroup_attach {QUARANTINE_SLICE}/q-F8 201"));
        freeze(&mut k, &t, &src, "F8", 200, false, u64::MAX).unwrap_err();
        assert!(k.frozen.is_empty(), "{:?}", k.calls);
        assert_eq!(
            k.calls.last().map(String::as_str),
            Some(format!("cgroup_freeze {ORIGIN} off").as_str())
        );
    }

    /// A process the quarantine holds that is no moved pid -- one forked
    /// in it -- has its sockets destroyed too.
    #[test]
    fn every_process_the_quarantine_holds_has_its_sockets_destroyed() {
        let (t, mut k, src) = setup();
        let cgroup = format!("{QUARANTINE_SLICE}/q-F9");
        k.cgroup_pids.insert(cgroup, vec![200, 201, 205]);
        freeze(&mut k, &t, &src, "F9", 200, false, u64::MAX).unwrap();
        let mut destroyed = k.destroyed.clone();
        destroyed.sort_unstable();
        assert_eq!(destroyed, vec![200, 201, 205]);
    }

    #[test]
    fn the_rescan_does_not_take_a_process_outside_the_tree() {
        let (t, mut k, mut base) = setup();
        // A sibling under pid 1, not under the root being frozen.
        base.add(p(300, 1));
        k.pid_cgroups
            .insert(300, "/user.slice/session-2.scope".to_string());
        let q = freeze(&mut k, &t, &base, "A8", 200, false, u64::MAX).unwrap();
        assert!(
            !q.pids.contains(&300),
            "an unrelated process must not be quarantined: {:?}",
            q.pids
        );
    }

    #[test]
    fn release_unfreezes_restores_cgroups_and_clears_the_map() {
        let (t, mut k, src) = setup();
        let q = freeze(&mut k, &t, &src, "A4", 200, false, u64::MAX).unwrap();
        k.cgroup_pids.insert(q.cgroup.clone(), q.pids.clone());
        k.calls.clear();
        release(&mut k, &q, &mut Vec::new()).expect("release succeeds");
        assert!(!k.frozen.contains(&q.cgroup));
        assert!(!k.quarantined.contains(&q.cgroup_id));
        assert!(
            k.calls
                .contains(&"cgroup_attach /user.slice/session-2.scope 200".to_string()),
            "calls were {:?}",
            k.calls
        );
        assert!(k.calls.contains(&format!("cgroup_remove {}", q.cgroup)));
    }

    /// Code scanning alert #113.
    #[test]
    fn release_moves_every_process_before_the_quarantine_goes_and_never_thaws_it() {
        let (t, mut k, src) = setup();
        let q = freeze(&mut k, &t, &src, "R1", 200, false, u64::MAX).unwrap();
        k.cgroup_pids.insert(q.cgroup.clone(), q.pids.clone());
        k.calls.clear();
        let mut unproven = Vec::new();
        release(&mut k, &q, &mut unproven).unwrap();
        assert!(unproven.is_empty());
        assert_eq!(
            k.calls,
            vec![
                format!("cgroup_attach {ORIGIN} 200"),
                format!("cgroup_attach {ORIGIN} 201"),
                format!("cgroup_remove {}", q.cgroup),
                format!("quarantine_remove {}", q.cgroup_id),
            ]
        );
    }

    #[test]
    fn a_release_that_cannot_finish_leaves_the_quarantine_frozen_and_mapped() {
        // The origin is gone: nothing changes.
        let (t, mut k, src) = setup();
        let q = freeze(&mut k, &t, &src, "R2", 200, false, u64::MAX).unwrap();
        k.cgroup_pids.insert(q.cgroup.clone(), q.pids.clone());
        k.cgroups.remove(ORIGIN);
        k.calls.clear();
        let e = release(&mut k, &q, &mut Vec::new()).unwrap_err();
        assert!(e.to_string().contains("is gone"), "{e}");
        assert!(k.calls.is_empty(), "{:?}", k.calls);

        // A move fails: the process stays, and a second release finishes.
        k.cgroups.insert(ORIGIN.to_string(), 77);
        let call = format!("cgroup_attach {ORIGIN} 201");
        k.fail_on.insert(call.clone());
        assert!(release(&mut k, &q, &mut Vec::new()).is_err());
        assert!(k.frozen.contains(&q.cgroup) && k.quarantined.contains(&q.cgroup_id));
        assert_eq!(k.cgroup_pids[&q.cgroup], vec![201]);
        k.fail_on.remove(&call);
        release(&mut k, &q, &mut Vec::new()).unwrap();
        assert!(!k.quarantined.contains(&q.cgroup_id));
    }

    #[test]
    fn release_names_a_move_it_cannot_prove_and_skips_a_process_that_is_gone() {
        let (t, mut k, src) = setup();
        let q = freeze(&mut k, &t, &src, "R3", 200, false, u64::MAX).unwrap();
        k.cgroup_pids.insert(q.cgroup.clone(), q.pids.clone());
        k.gone.insert(200);
        k.reused.insert(201);
        // The release then fails: the unproven move is named all the same.
        k.fail_on.insert(format!("cgroup_remove {}", q.cgroup));
        let mut unproven = Vec::new();
        assert!(release(&mut k, &q, &mut unproven).is_err());
        assert_eq!(unproven, vec![(201, ORIGIN.to_string())]);
        assert!(!k.calls.contains(&format!("cgroup_attach {ORIGIN} 200")));
    }

    #[test]
    fn release_sends_a_process_forked_in_the_quarantine_to_the_roots_origin() {
        let (t, mut k, src) = setup();
        let mut q = freeze(&mut k, &t, &src, "R4", 200, false, u64::MAX).unwrap();
        // One the rescan recorded as born in the quarantine, one never recorded.
        q.original.insert(300, q.cgroup.clone());
        k.cgroup_pids.insert(q.cgroup.clone(), vec![200, 300, 301]);
        release(&mut k, &q, &mut Vec::new()).unwrap();
        for pid in [300, 301] {
            assert!(k.calls.contains(&format!("cgroup_attach {ORIGIN} {pid}")));
        }
    }

    #[test]
    fn release_moves_only_the_recorded_processes_the_quarantine_still_holds() {
        let (t, mut k, src) = setup();
        let q = freeze(&mut k, &t, &src, "A5", 200, false, u64::MAX).unwrap();
        assert_eq!(q.pids, vec![200, 201]);
        // 200's owner killed it in the freezer; its pid may now name an
        // unrelated process anywhere. The quarantine holds 201 only.
        k.cgroup_pids.insert(q.cgroup.clone(), vec![201]);
        k.calls.clear();
        release(&mut k, &q, &mut Vec::new()).expect("release succeeds");
        assert!(
            k.calls
                .contains(&"cgroup_attach /user.slice/session-2.scope 201".to_string()),
            "{:?}",
            k.calls
        );
        assert!(
            !k.calls
                .iter()
                .any(|c| c.starts_with("cgroup_attach") && c.ends_with(" 200")),
            "a pid the quarantine no longer holds is not moved: {:?}",
            k.calls
        );
    }

    #[test]
    fn kill_quarantine_kills_an_existing_quarantine() {
        let (t, mut k, src) = setup();
        let q = freeze(&mut k, &t, &src, "A5", 200, false, u64::MAX).unwrap();
        k.calls.clear();
        kill_quarantine(&mut k, &q).expect("kill succeeds");
        assert!(k.killed.contains(&q.cgroup));
    }

    #[test]
    fn the_registry_tracks_and_drops_quarantines() {
        let (t, mut k, src) = setup();
        let mut reg = Registry::default();
        let q = freeze(&mut k, &t, &src, "A6", 200, false, u64::MAX).unwrap();
        reg.insert(q);
        assert_eq!(reg.list().len(), 1);
        assert!(reg.get("A6").is_some());
        let taken = reg.take("A6").expect("present");
        assert_eq!(taken.alert_id, "A6");
        assert!(reg.list().is_empty());
        assert!(reg.take("A6").is_none());
    }

    #[test]
    fn a_service_origin_is_the_innermost_unit_being_a_service() {
        for s in [
            "/sys/fs/cgroup/system.slice/foo.service",
            "/sys/fs/cgroup/system.slice/run-u12.service",
            "/sys/fs/cgroup/system.slice/docker.service/inner",
            "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/foo.service",
            "/sys/fs/cgroup/qa-victim.service",
        ] {
            assert!(origin_is_service(s), "{s}");
        }
        for s in [
            "/sys/fs/cgroup/user.slice/user-1000.slice/session-2.scope",
            "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/app-x-1.scope",
            "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/init.scope",
            "/sys/fs/cgroup/init.scope",
            "/sys/fs/cgroup/fake.slice",
            "/sys/fs/cgroup",
            "",
        ] {
            assert!(!origin_is_service(s), "{s}");
        }
    }

    #[test]
    fn a_quarantine_holds_a_service_when_any_process_came_from_one() {
        let (t, mut k, src) = setup();
        let mut q = freeze(&mut k, &t, &src, "S1", 200, false, u64::MAX).unwrap();
        assert!(!q.holds_a_service(), "both came from session-2.scope");
        q.original
            .insert(201, "/sys/fs/cgroup/system.slice/foo.service".to_string());
        assert!(q.holds_a_service());
        assert_eq!(q.frozen_at_ns, 0, "freeze leaves the clock to its caller");
        assert_eq!(q.deadline_ns, None);
    }

    #[test]
    fn a_quarantine_round_trips_as_its_record() {
        let (t, mut k, src) = setup();
        let mut q = freeze(&mut k, &t, &src, "S2", 200, false, u64::MAX).unwrap();
        q.frozen_at_ns = 5;
        q.deadline_ns = Some(30_000_000_005);
        let text = serde_json::to_string(&q).unwrap();
        assert!(text.contains("\"alertId\":\"S2\""), "{text}");
        assert!(text.contains("\"deadlineNs\":30000000005"), "{text}");
        assert_eq!(serde_json::from_str::<Quarantine>(&text).unwrap(), q);
    }

    #[test]
    fn a_quarantine_without_origins_is_not_released() {
        let mut k = FakeKernel::default();
        let q = Quarantine {
            alert_id: "O".to_string(),
            cgroup: format!("{QUARANTINE_SLICE}/q-O"),
            cgroup_id: 9,
            pids: vec![300],
            original: HashMap::new(),
            root_pid: 300,
            killed: false,
            frozen_at_ns: 0,
            deadline_ns: Some(1),
        };
        let e = release(&mut k, &q, &mut Vec::new()).unwrap_err();
        assert!(e.to_string().contains("without a record"), "{e}");
        assert!(
            k.calls.is_empty(),
            "nothing was thawed or moved: {:?}",
            k.calls
        );
    }

    /// A `/proc` that reveals one more process on each scan, which is what a
    /// tree still forking during the move looks like from user space.
    struct GrowingProc {
        base: FakeProc,
        extras: Vec<Proc>,
        scans: std::cell::Cell<usize>,
    }

    impl GrowingProc {
        /// How many of `extras` the scans so far have exposed.
        fn visible(&self) -> usize {
            self.scans.get().min(self.extras.len())
        }
    }

    impl ProcSource for GrowingProc {
        fn read(&self, pid: u32) -> Option<Proc> {
            if let Some(p) = self.extras[..self.visible()].iter().find(|p| p.pid == pid) {
                return Some(p.clone());
            }
            self.base.read(pid)
        }
        fn pids(&self) -> Vec<u32> {
            self.scans.set(self.scans.get() + 1);
            let mut v = self.base.pids();
            v.extend(self.extras[..self.visible()].iter().map(|p| p.pid));
            v
        }
    }
}
