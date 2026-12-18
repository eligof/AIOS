//! The process table and the alert-context ring (spec §7, amendment 9).

use std::collections::{HashMap, HashSet, VecDeque};

use crate::proc::{Proc, ProcSource};

/// Longest ancestor chain an alert carries; also the cycle guard.
pub const MAX_ANCESTORS: usize = 64;
/// Context events per alert (spec §7).
pub const MAX_CONTEXT: usize = 20;
/// How long a context event stays in the ring (spec §4: "about five minutes").
pub const CONTEXT_WINDOW_MS: u64 = 5 * 60 * 1000;
/// Hard cap on the ring, so a storm cannot grow it past the §13 budget.
pub const MAX_CONTEXT_RING: usize = 200_000;
/// Exits remembered for a commit handled after its pid's exit (S5 §3.2). The
/// drain merges the two rings in stamp order, which puts an exec's commit
/// before its exit; but a ring shows nothing past a record still being
/// written, so a commit queued behind another exec's can surface after the
/// exit. It lags by at most what `COMMITS` holds (about 880 records); this
/// is far past it. The same holds the other way round: a fork can surface
/// after its child's commit (review F4), which `Table::on_fork_at` handles
/// by the stamps.
pub const MAX_RECENT_EXITS: usize = 16_384;

#[derive(Debug, Clone)]
struct ContextEvent {
    pid: u32,
    at_ms: u64,
    json: serde_json::Value,
}

/// The live process table plus the recent-event ring.
///
/// `procs` holds live processes and *tombstones*: pids that have exited but
/// still have something alive below them. A tombstone keeps the chain
/// walkable, because the kernel's own reparenting would otherwise hand an
/// attacker a one-line bypass: fork, let the middle process exit, and the
/// orphan is a child of pid 1 with no `sshd` anywhere in its ancestry — past
/// every `parent` and `ancestors` rule (spec §4), and outside the tree a
/// `freeze` of the original process would take (spec §6). A tombstone is
/// dropped as soon as its last descendant goes, so the extra entries are
/// bounded by the number of live processes.
#[derive(Default)]
pub struct Table {
    /// Live processes and tombstones. Invariant: `exited` ⊆ keys of `procs`.
    procs: HashMap<u32, Proc>,
    /// Parent pid -> its children, so an exit does not have to scan the table.
    children: HashMap<u32, HashSet<u32>>,
    /// Tombstoned pids: present in `procs`, but gone from the machine.
    exited: HashSet<u32>,
    ring: VecDeque<ContextEvent>,
    /// The latest exits, oldest first, as `(pid, stamp)`: the kernel's
    /// `ts_ns` of the exit.
    recent_exits: VecDeque<(u32, u64)>,
    /// pid -> stamp of its latest exit, while that exit is in
    /// `recent_exits`. A commit stamped before it is of the process that
    /// exited; one stamped after, of a new process given the pid.
    exited_at: HashMap<u32, u64>,
    /// pid -> stamp of the commit that last set its image (review F4): a
    /// fork stamped before it is that process's own, surfacing late.
    committed_at: HashMap<u32, u64>,
}

impl Table {
    /// Build the table from a full `/proc` scan (spec §4: at start).
    pub fn seed(&mut self, src: &dyn ProcSource) {
        for pid in src.pids() {
            if let Some(p) = src.read(pid) {
                self.insert(p);
            }
        }
    }

    /// How many processes are alive; tombstones do not count.
    pub fn len(&self) -> usize {
        self.procs.len().saturating_sub(self.exited.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The live process `pid`, or `None` once it has exited — a tombstone is
    /// an ancestry link, not a process anything may act on.
    pub fn get(&self, pid: u32) -> Option<&Proc> {
        if self.exited.contains(&pid) {
            return None;
        }
        self.procs.get(&pid)
    }

    /// `pid` whether it is alive or a tombstone — what an alert wants, since
    /// a record of what the process *was* is the point of the ancestor chain.
    /// Anything that acts on a process must use [`Table::get`] instead.
    pub fn get_any(&self, pid: u32) -> Option<&Proc> {
        self.procs.get(&pid)
    }

    pub fn insert(&mut self, p: Proc) {
        let (pid, ppid) = (p.pid, p.ppid);
        if let Some(old) = self.procs.get(&pid) {
            let old_ppid = old.ppid;
            if old_ppid != ppid {
                self.unlink(pid, old_ppid);
            }
        }
        // A pid that is being inserted is alive again: either it is new, or
        // the kernel reused a number we still held a tombstone for.
        self.exited.remove(&pid);
        self.children.entry(ppid).or_default().insert(pid);
        self.procs.insert(pid, p);
    }

    fn unlink(&mut self, pid: u32, ppid: u32) {
        if let Some(kids) = self.children.get_mut(&ppid) {
            kids.remove(&pid);
            if kids.is_empty() {
                self.children.remove(&ppid);
            }
        }
    }

    /// A fork, stamped before anything else this table has seen of `child`.
    pub fn on_fork(&mut self, parent: u32, child: u32) {
        self.on_fork_at(parent, child, 0);
    }

    /// A fork stamped `ts_ns`: the child starts as a copy of the parent --
    /// unless the child's own commit, stamped later, is already in its entry
    /// (review F4: a fork record still being written on another CPU holds
    /// `EVENTS` back, and the commit overtakes it). That entry is newer than
    /// anything the fork knows, so it stays.
    ///
    /// A child that is the parent itself is a new thread, not a process
    /// (code scanning alert #63): nothing changes.
    pub fn on_fork_at(&mut self, parent: u32, child: u32, ts_ns: u64) {
        if child == parent {
            return;
        }
        if self.procs.contains_key(&child)
            && self.committed_at.get(&child).is_some_and(|c| *c > ts_ns)
        {
            return;
        }
        self.committed_at.remove(&child);
        let mut p = self.procs.get(&parent).cloned().unwrap_or_default();
        p.pid = child;
        p.ppid = parent;
        self.insert(p);
    }

    /// An exec committed (S5 §3.2): the image, argv and cgroup changed.
    /// `/proc` answers for the uid, unit and cgroup; a process already gone
    /// keeps what its fork recorded, and one never seen takes the record's
    /// parent, so even a short-lived program is in the table. `exe` (the
    /// kernel's path, canonicalised; `None` for a memfd or deleted image, or
    /// a relative path) and `argv` come from the record and win over
    /// `/proc`, which may be stale or empty by now.
    ///
    /// The parent stays the one the table recorded while the table still
    /// holds it, alive or a tombstone (code scanning alert #77). Once the
    /// parent has exited, `/proc` and the record name the reaper -- a
    /// subreaper or pid 1 -- and taking it would cut the original parent out
    /// of the chain just before the exec rules read it: fork, let the parent
    /// exit, exec, and no `parent` or `ancestors` rule matched. The same
    /// holds for `CLONE_PARENT`, where the kernel names the forker's parent:
    /// the table keeps the forker. `/proc`'s parent repairs only a link to a
    /// parent the table never held (a missed fork).
    ///
    /// True when the pid's exit, stamped after this commit's `ts_ns`, was
    /// already handled (see [`MAX_RECENT_EXITS`]). The entry is then the dead
    /// process's, for this commit's alerts only: the caller ends it with
    /// [`Table::retire`] once they are raised, so the commit does not bring
    /// the pid back to life. An exit stamped before the commit was of an
    /// earlier process given the same pid.
    pub fn on_commit(
        &mut self,
        pid: u32,
        ppid: u32,
        src: &dyn ProcSource,
        exe: Option<&str>,
        argv: &str,
        ts_ns: u64,
    ) -> bool {
        let exited = self.exited_at.get(&pid).is_some_and(|e| *e >= ts_ns);
        let fresh = if exited { None } else { src.read(pid) };
        let recorded = self
            .procs
            .get(&pid)
            .map(|old| old.ppid)
            .filter(|pp| self.procs.contains_key(pp));
        let mut p = fresh
            .or_else(|| self.procs.get(&pid).cloned())
            .unwrap_or_else(|| Proc {
                pid,
                ppid,
                ..Proc::default()
            });
        if let Some(pp) = recorded {
            p.ppid = pp;
        }
        if let Some(exe) = exe {
            p.exe = exe.to_string();
        }
        if !argv.is_empty() {
            p.argv = argv.to_string();
        }
        self.insert(p);
        self.committed_at.insert(pid, ts_ns);
        exited
    }

    /// An exit stamped after everything this table has seen of `pid`.
    pub fn on_exit(&mut self, pid: u32) {
        self.on_exit_at(pid, u64::MAX);
    }

    /// An exit stamped `ts_ns`: drop the pid, or keep it as a tombstone while
    /// anything below it is still running. Its context events age out of the
    /// ring on their own, so an alert raised moments later still has them.
    pub fn on_exit_at(&mut self, pid: u32, ts_ns: u64) {
        self.remember_exit(pid, ts_ns);
        self.retire(pid);
    }

    /// End an exited pid's entry, as its exit does, without noting another
    /// exit: what a commit handled after its pid's exit calls once its
    /// alerts are raised.
    pub fn retire(&mut self, pid: u32) {
        if !self.procs.contains_key(&pid) {
            return;
        }
        self.exited.insert(pid);
        self.prune(pid);
    }

    /// Note an exit for the commits still to come (S5 §3.2), forgetting the
    /// oldest past [`MAX_RECENT_EXITS`].
    fn remember_exit(&mut self, pid: u32, ts_ns: u64) {
        self.exited_at.insert(pid, ts_ns);
        self.recent_exits.push_back((pid, ts_ns));
        while self.recent_exits.len() > MAX_RECENT_EXITS {
            let Some((old, t)) = self.recent_exits.pop_front() else {
                break;
            };
            if self.exited_at.get(&old) == Some(&t) {
                self.exited_at.remove(&old);
            }
        }
    }

    /// Drop `pid` if it is a childless tombstone, then do the same to its
    /// parent, and so on up: the death of the last descendant clears the whole
    /// dead chain above it in one pass.
    fn prune(&mut self, pid: u32) {
        let mut cur = pid;
        for _ in 0..MAX_ANCESTORS {
            if !self.exited.contains(&cur) {
                break;
            }
            if self.children.get(&cur).is_some_and(|k| !k.is_empty()) {
                break;
            }
            let Some(p) = self.procs.remove(&cur) else {
                break;
            };
            self.committed_at.remove(&cur);
            self.exited.remove(&cur);
            self.children.remove(&cur);
            self.unlink(cur, p.ppid);
            if p.ppid == cur {
                break;
            }
            cur = p.ppid;
        }
    }

    /// The ancestors of `pid`, nearest first, excluding `pid` itself; stops at
    /// pid 1, at an unknown pid, at a cycle, or after [`MAX_ANCESTORS`].
    pub fn ancestors(&self, pid: u32) -> Vec<Proc> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = pid;
        seen.insert(cur);
        while out.len() < MAX_ANCESTORS {
            let Some(p) = self.procs.get(&cur) else { break };
            let parent = p.ppid;
            if parent == 0 || !seen.insert(parent) {
                break;
            }
            let Some(pp) = self.procs.get(&parent) else {
                break;
            };
            out.push(pp.clone());
            if parent == 1 {
                break;
            }
            cur = parent;
        }
        out
    }

    /// `pid` and every live descendant of it (spec §6: what a freeze takes).
    /// The walk goes *through* tombstones but never reports one: a dead pid
    /// cannot be moved into a quarantine cgroup, while the live orphans below
    /// it must still be.
    pub fn descendants(&self, pid: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut seen = HashSet::from([pid]);
        let mut queue = vec![pid];
        let mut i = 0;
        while i < queue.len() {
            let cur = queue[i];
            i += 1;
            if self.get(cur).is_some() {
                out.push(cur);
            }
            if let Some(kids) = self.children.get(&cur) {
                for &child in kids {
                    if seen.insert(child) {
                        queue.push(child);
                    }
                }
            }
        }
        out
    }

    /// Record one event for the alert context of `pid`'s tree.
    pub fn record_context(&mut self, pid: u32, json: serde_json::Value, now_ms: u64) {
        self.ring.push_back(ContextEvent {
            pid,
            at_ms: now_ms,
            json,
        });
        while self.ring.len() > MAX_CONTEXT_RING {
            self.ring.pop_front();
        }
        while let Some(front) = self.ring.front() {
            if now_ms.saturating_sub(front.at_ms) > CONTEXT_WINDOW_MS {
                self.ring.pop_front();
            } else {
                break;
            }
        }
    }

    /// The newest [`MAX_CONTEXT`] events belonging to `pid`'s tree — `pid`
    /// itself, its ancestors and its descendants — oldest first.
    pub fn context_for(&self, pid: u32, now_ms: u64) -> Vec<serde_json::Value> {
        let mut tree: HashSet<u32> = self.descendants(pid).into_iter().collect();
        tree.insert(pid);
        for a in self.ancestors(pid) {
            tree.insert(a.pid);
        }
        let mut out: Vec<serde_json::Value> = self
            .ring
            .iter()
            .filter(|e| {
                tree.contains(&e.pid) && now_ms.saturating_sub(e.at_ms) <= CONTEXT_WINDOW_MS
            })
            .map(|e| e.json.clone())
            .collect();
        if out.len() > MAX_CONTEXT {
            out.drain(..out.len() - MAX_CONTEXT);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc::{FakeProc, Proc};

    fn p(pid: u32, ppid: u32, exe: &str) -> Proc {
        Proc {
            pid,
            ppid,
            exe: exe.to_string(),
            argv: exe.to_string(),
            uid: 1000,
            unit: "session-2.scope".to_string(),
            system_unit: true,
            cgroup_id: 77,
        }
    }

    fn seeded() -> (Table, FakeProc) {
        let mut src = FakeProc::default();
        src.add(p(1, 0, "/usr/lib/systemd/systemd"));
        src.add(p(100, 1, "/usr/bin/sshd"));
        src.add(p(200, 100, "/usr/bin/bash"));
        let mut t = Table::default();
        t.seed(&src);
        (t, src)
    }

    #[test]
    fn seed_reads_every_pid() {
        let (t, _) = seeded();
        assert_eq!(t.len(), 3);
        assert_eq!(t.get(200).unwrap().exe, "/usr/bin/bash");
    }

    #[test]
    fn ancestors_walk_up_to_pid_one() {
        let (t, _) = seeded();
        let exes: Vec<String> = t.ancestors(200).iter().map(|a| a.exe.clone()).collect();
        assert_eq!(
            exes,
            vec!["/usr/bin/sshd", "/usr/lib/systemd/systemd"],
            "the chain excludes the process itself and ends at pid 1"
        );
    }

    #[test]
    fn ancestors_terminate_on_a_cycle() {
        let mut t = Table::default();
        t.insert(p(5, 6, "/a"));
        t.insert(p(6, 5, "/b"));
        assert!(t.ancestors(5).len() <= MAX_ANCESTORS);
    }

    #[test]
    fn fork_inserts_the_child_with_the_parents_image() {
        let (mut t, _) = seeded();
        t.on_fork(200, 201);
        let c = t.get(201).expect("child present");
        assert_eq!(c.ppid, 200);
        assert_eq!(c.exe, "/usr/bin/bash", "a fork shares the parent's image");
    }

    #[test]
    fn a_commit_replaces_the_image_of_an_existing_pid() {
        let (mut t, mut src) = seeded();
        src.add(p(200, 100, "/usr/bin/python3"));
        t.on_commit(200, 100, &src, None, "", 0);
        assert_eq!(t.get(200).unwrap().exe, "/usr/bin/python3");
    }

    #[test]
    fn the_commit_events_image_and_argv_win_over_proc() {
        let (mut t, src) = seeded();
        t.on_commit(200, 100, &src, Some("/usr/bin/true"), "/usr/bin/true x", 0);
        let p = t.get(200).unwrap();
        assert_eq!(p.exe, "/usr/bin/true");
        assert_eq!(p.argv, "/usr/bin/true x");
    }

    #[test]
    fn a_process_gone_from_proc_keeps_its_fork_entry() {
        let (mut t, src) = seeded();
        t.on_fork(200, 201); // 201 has no /proc entry
        t.on_commit(201, 200, &src, Some("/usr/bin/true"), "/usr/bin/true", 0);
        let p = t.get(201).unwrap();
        assert_eq!(p.ppid, 200);
        assert_eq!(p.exe, "/usr/bin/true");
    }

    #[test]
    fn a_commit_of_an_unknown_pid_takes_the_events_parent() {
        let (mut t, src) = seeded();
        t.on_commit(4242, 200, &src, Some("/usr/bin/true"), "", 0);
        assert_eq!(t.get(4242).unwrap().ppid, 200);
    }

    #[test]
    fn a_commit_read_after_its_exit_says_so() {
        // A commit can surface after its pid's exit (MAX_RECENT_EXITS): it
        // must not bring the pid back to life for good (S5 §3.2).
        let (mut t, src) = seeded();
        t.on_fork_at(200, 300, 10);
        t.on_exit_at(300, 30);
        assert!(t.on_commit(300, 200, &src, Some("/usr/bin/true"), "", 20));
        t.retire(300);
        assert!(t.get_any(300).is_none(), "no entry is left behind");
        // A new process given the pid is not the one that exited: its
        // commit is stamped after the exit.
        t.on_fork_at(200, 300, 40);
        assert!(!t.on_commit(300, 200, &src, Some("/usr/bin/true"), "", 50));
        assert_eq!(t.get(300).unwrap().exe, "/usr/bin/true");
    }

    #[test]
    fn the_exits_remembered_are_bounded() {
        let (mut t, src) = seeded();
        for pid in 10_000..10_000 + MAX_RECENT_EXITS as u32 + 1 {
            t.on_exit_at(pid, 100);
        }
        assert!(
            !t.on_commit(10_000, 1, &src, None, "", 50),
            "the oldest is forgotten"
        );
        assert!(t.on_commit(10_001, 1, &src, None, "", 50));
    }

    // Review F4: a fork record still being written on another CPU holds
    // EVENTS back, and the child's commit is handled first.
    #[test]
    fn a_late_fork_keeps_the_commit_that_overtook_it() {
        let (mut t, src) = seeded();
        assert!(!t.on_commit(300, 200, &src, Some("/usr/bin/true"), "/usr/bin/true x", 20));
        t.on_fork_at(200, 300, 10);
        let p = t.get(300).unwrap();
        assert_eq!(p.exe, "/usr/bin/true", "the commit's image stays");
        assert_eq!(p.argv, "/usr/bin/true x");
        assert_eq!(p.ppid, 200);
        // A fork stamped after the commit is a new process given the pid.
        t.on_fork_at(200, 300, 30);
        assert_eq!(t.get(300).unwrap().exe, "/usr/bin/bash");
    }

    #[test]
    fn an_exit_drops_what_the_pids_commit_noted() {
        let (mut t, src) = seeded();
        t.on_commit(300, 200, &src, Some("/usr/bin/true"), "", 20);
        t.on_exit_at(300, 30);
        assert!(t.get_any(300).is_none());
        // The entry and its commit's stamp go together: a fork of the pid,
        // even one stamped before that commit, is a new process now.
        t.on_fork_at(200, 300, 5);
        assert_eq!(t.get(300).unwrap().exe, "/usr/bin/bash");
    }

    #[test]
    fn exit_removes_the_pid() {
        let (mut t, _) = seeded();
        t.on_exit(200);
        assert!(t.get(200).is_none());
    }

    #[test]
    fn descendants_include_the_whole_subtree() {
        let (mut t, _) = seeded();
        t.on_fork(200, 201);
        t.on_fork(201, 202);
        let mut d = t.descendants(200);
        d.sort_unstable();
        assert_eq!(d, vec![200, 201, 202]);
    }

    #[test]
    fn context_keeps_only_the_trees_newest_events() {
        let (mut t, _) = seeded();
        t.on_fork(200, 201);
        for i in 0..25u64 {
            t.record_context(200, serde_json::json!({"on": "connect", "n": i}), i);
        }
        t.record_context(201, serde_json::json!({"on": "exec"}), 30);
        // A sibling's events must not appear.
        t.record_context(999, serde_json::json!({"on": "open"}), 31);

        let ctx = t.context_for(200, 32);
        assert_eq!(ctx.len(), MAX_CONTEXT);
        assert_eq!(ctx.last().unwrap()["on"], "exec", "newest last");
        assert!(
            ctx.iter().all(|e| e["on"] != "open"),
            "unrelated events excluded: {ctx:?}"
        );
    }

    #[test]
    fn an_exiting_parent_stays_reachable_while_its_children_live() {
        let (mut t, _) = seeded();
        t.on_fork(200, 201);
        t.on_exit(200);
        assert!(t.get(200).is_none(), "the dead pid is not a live process");
        let mut d = t.descendants(100);
        d.sort_unstable();
        assert_eq!(d, vec![100, 201], "the orphan stays under sshd");
        let exes: Vec<String> = t.ancestors(201).iter().map(|a| a.exe.clone()).collect();
        assert_eq!(
            exes,
            vec!["/usr/bin/bash", "/usr/bin/sshd", "/usr/lib/systemd/systemd"],
            "the chain still reaches pid 1 through the dead parent"
        );
    }

    #[test]
    fn a_tombstone_goes_once_its_last_descendant_does() {
        let (mut t, _) = seeded();
        t.on_fork(200, 201);
        t.on_exit(200);
        t.on_exit(201);
        assert_eq!(t.len(), 2, "only pid 1 and sshd are left");
        assert!(t.ancestors(201).is_empty(), "nothing left to walk");
        assert_eq!(t.descendants(100), vec![100]);
    }

    #[test]
    fn a_double_fork_keeps_the_orphan_in_its_original_tree() {
        let (mut t, _) = seeded();
        t.on_fork(200, 201);
        t.on_fork(201, 202);
        t.on_exit(201);
        let mut d = t.descendants(200);
        d.sort_unstable();
        assert_eq!(
            d,
            vec![200, 202],
            "the middle pid is gone, the orphan is not"
        );
        let exes: Vec<String> = t.ancestors(202).iter().map(|a| a.exe.clone()).collect();
        assert!(
            exes.contains(&"/usr/bin/sshd".to_string()),
            "an `ancestors` rule still matches after the double fork: {exes:?}"
        );
    }

    #[test]
    fn tombstones_cascade_away_together() {
        let (mut t, _) = seeded();
        t.on_fork(200, 201);
        t.on_fork(201, 202);
        t.on_exit(200);
        t.on_exit(201);
        t.on_exit(202);
        assert_eq!(t.len(), 2);
        assert_eq!(t.descendants(100), vec![100]);
    }

    // Code scanning alert #77: fork, let the parent exit, then exec. /proc
    // (and the commit record) now name the reaper as the parent; the exec
    // rules must still see the original one.
    #[test]
    fn a_child_that_execs_after_its_parent_exits_keeps_the_parent() {
        let (mut t, mut src) = seeded();
        t.on_fork(200, 201);
        t.on_exit(200);
        src.add(p(201, 1, "/usr/bin/curl"));
        t.on_commit(201, 1, &src, Some("/usr/bin/curl"), "", 0);
        let me = t.get(201).unwrap();
        assert_eq!(me.exe, "/usr/bin/curl", "the exec is taken in");
        assert_eq!(me.ppid, 200, "the parent is the one that forked it");
        let exes: Vec<String> = t.ancestors(201).iter().map(|a| a.exe.clone()).collect();
        assert_eq!(
            exes,
            vec!["/usr/bin/bash", "/usr/bin/sshd", "/usr/lib/systemd/systemd"],
            "the chain still runs through the dead parent"
        );
        let mut d = t.descendants(100);
        d.sort_unstable();
        assert_eq!(d, vec![100, 201], "a freeze of sshd still takes it");
    }

    #[test]
    fn a_commit_keeps_the_parent_its_fork_recorded() {
        // CLONE_PARENT: /proc names the forker's parent, the fork event the
        // forker. The forker stays in the chain, as it did with no exec.
        let (mut t, mut src) = seeded();
        t.on_fork(200, 201);
        src.add(p(201, 100, "/usr/bin/python3"));
        t.on_commit(201, 100, &src, None, "", 0);
        assert_eq!(t.get(201).unwrap().ppid, 200);
        assert_eq!(t.get(201).unwrap().exe, "/usr/bin/python3");
        let mut d = t.descendants(200);
        d.sort_unstable();
        assert_eq!(d, vec![200, 201]);
    }

    #[test]
    fn a_commit_takes_procs_parent_when_the_recorded_one_is_unknown() {
        // A missed fork left a link to a parent the table never held.
        let (mut t, mut src) = seeded();
        t.insert(p(201, 999, "/usr/bin/bash"));
        src.add(p(201, 100, "/usr/bin/python3"));
        t.on_commit(201, 100, &src, None, "", 0);
        assert_eq!(t.get(201).unwrap().ppid, 100);
        let mut d = t.descendants(100);
        d.sort_unstable();
        assert_eq!(d, vec![100, 200, 201]);
    }

    #[test]
    fn context_survives_the_death_of_a_middle_process() {
        let (mut t, _) = seeded();
        t.on_fork(200, 201);
        t.record_context(200, serde_json::json!({"on": "exec"}), 1);
        t.record_context(201, serde_json::json!({"on": "connect"}), 2);
        t.on_exit(200);
        let ctx = t.context_for(201, 3);
        assert_eq!(
            ctx.len(),
            2,
            "the dead parent's events are still the orphan's context: {ctx:?}"
        );
    }

    #[test]
    fn context_drops_events_older_than_the_window() {
        let mut t = Table::default();
        t.insert(p(10, 1, "/a"));
        t.record_context(10, serde_json::json!({"on": "connect"}), 0);
        t.record_context(
            10,
            serde_json::json!({"on": "listen"}),
            CONTEXT_WINDOW_MS + 1,
        );
        let ctx = t.context_for(10, CONTEXT_WINDOW_MS + 2);
        assert_eq!(ctx.len(), 1);
        assert_eq!(ctx[0]["on"], "listen");
    }
}
