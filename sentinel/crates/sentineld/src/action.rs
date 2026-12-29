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

/// How often a freeze holds its tree again after what it held was let go of
/// in the middle (`loader::watch_hold`), and how long all of it may take.
/// Nothing else is handled meanwhile, and the lockdown must not arm for it,
/// however many processes there are; the daemon goes on later
/// (`Daemon::look_after_quarantines`).
const HOLD_TRIES: usize = 3;
pub const TAKE_FOR: std::time::Duration = std::time::Duration::from_secs(2);
/// How many processes of a tree a later try sets out to take.
const AT_ONCE: usize = 4096;

/// What a start read from `/proc` may be too early by: it comes in ticks of
/// a hundredth of a second.
const START_TICK_NS: u64 = 10_000_000;

/// A fork the drain has taken out of the ring but the table has not seen
/// yet: one queued behind the event being handled (code scanning alert #81).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fork {
    pub parent: u32,
    pub child: u32,
    /// When it happened, in ns: the kernel's `CLOCK_MONOTONIC` stamp as the
    /// ring carries it; [`freeze_with`] takes it on `CLOCK_BOOTTIME`.
    pub ts_ns: u64,
    /// Where it happened: the parent's cgroup, by its id.
    pub cgroup_id: u64,
}

/// What a freeze is about.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Trigger {
    pub pid: u32,
    /// When the triggering event happened, in `CLOCK_BOOTTIME` ns: every
    /// process the table holds for the tree had started by then.
    pub born_by_ns: u64,
    /// The cgroup it happened in, by its id; 0 for none known.
    pub cgroup_id: u64,
    /// How many records the full ring had dropped ([`Kernel::drops`]); `None`
    /// when some were since `pid` began.
    pub drops: Option<u64>,
    /// When the event happened that all this is about: `born_by_ns`, but for a
    /// [`retake`], whose table is of a later time.
    pub event_ns: u64,
    /// How far `CLOCK_BOOTTIME` is ahead of the records' stamps.
    pub to_boot: u64,
    /// Whose process it was.
    pub uid: Option<u32>,
    /// When `pid` itself began, by the records' clock and in
    /// `CLOCK_BOOTTIME` ns, or earlier: it started nothing before.
    pub root_ns: u64,
    pub root_boot_ns: u64,
    /// How long the freeze may take; [`TAKE_FOR`] at most.
    pub take_for: Option<std::time::Duration>,
}

impl Trigger {
    fn until(&self) -> std::time::Instant {
        std::time::Instant::now() + self.take_for.unwrap_or(TAKE_FOR).min(TAKE_FOR)
    }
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
    /// Those of its processes that no record ties to the tree or to anything
    /// else ([`unexplained`]). With any, nothing is killed but by hand.
    #[serde(default)]
    pub unsure: Vec<u32>,
    /// It may not hold all of the tree: the hold was let go of each time.
    #[serde(skip)]
    pub leaky: bool,
    /// What it is about, until the daemon takes it over with the quarantine.
    #[serde(skip)]
    pub on: Option<Trigger>,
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
        self.original
            .iter()
            .any(|(pid, c)| origin_is_service(c) && !self.unsure.contains(pid))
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
    /// What is in the quarantine once the tree is taken.
    inside: Vec<u32>,
    in_cgroup: HashSet<u32>,
    original: HashMap<u32, String>,
    froze: bool,
    mapped: bool,
    /// The tree's origin cgroups this freeze froze, to thaw once the
    /// quarantine holds the tree (code scanning alert #81).
    held: Vec<String>,
    /// See [`Quarantine::unsure`].
    unsure: HashSet<u32>,
    /// See [`Quarantine::leaky`].
    leaky: bool,
    /// All that is held was seen to stand still.
    settled: bool,
    /// Not all of the tree was looked at.
    partial: bool,
    /// When to stop, done or not.
    until: std::time::Instant,
    /// Something the tree leads to was not held: nobody looked there.
    unheld: bool,
    /// All of the user's programs were held, or tried to.
    users: bool,
}

impl Partial {
    fn late(&self) -> bool {
        std::time::Instant::now() >= self.until
    }

    /// Put the machine back as it was. Spec §6: after a failed action the
    /// process is neither frozen nor killed — and it must not be left in a
    /// cgroup that nothing holds a record of either, because the caller is
    /// about to drop this state and no `release` could ever reach it.
    ///
    /// Every process goes back before the quarantine thaws, and what is held
    /// thaws after it, so nothing of the tree runs in the quarantine, unmapped.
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
        self.let_go(k);
        // With the note of what stays frozen on it, the next start needs it.
        if self.held.is_empty() {
            let _ = k.cgroup_remove(&self.cgroup);
        }
    }

    /// Thaw what this freeze held, the last first. One that will not thaw is
    /// tried again, then reported, and stays noted for the next start: every
    /// process left in it stays frozen until then.
    fn let_go(&mut self, k: &mut dyn Kernel) {
        if self.held.is_empty() {
            return;
        }
        self.held.reverse();
        self.held.retain(|cg| {
            let thaw = |k: &mut dyn Kernel| k.cgroup_freeze(cg, false);
            let Err(e) = thaw(k).or_else(|_| thaw(k)) else {
                return false;
            };
            eprintln!("sentineld: {cg:?} stays frozen after a freeze held it: {e}");
            true
        });
        let _ = k.cgroup_note_held(&self.cgroup, &self.held);
    }
}

/// Move `root_pid` and its descendants into a fresh quarantine cgroup, freeze
/// them, deny their network and destroy their sockets. With `kill`, also set
/// `cgroup.kill` once the tree is frozen (spec §6).
///
/// `src` is read for the rescan: a process that forked while its siblings were
/// being moved is in `/proc` but not in `table`, which is a snapshot taken
/// before the move began.
pub fn freeze(
    k: &mut dyn Kernel,
    table: &Table,
    src: &dyn ProcSource,
    alert_id: &str,
    root_pid: u32,
    kill: bool,
    born_by_ns: u64,
) -> Result<Quarantine, KernelError> {
    let on = Trigger {
        pid: root_pid,
        born_by_ns,
        cgroup_id: 0,
        drops: Some(0),
        event_ns: born_by_ns,
        ..Trigger::default()
    };
    freeze_with(k, table, src, alert_id, on, kill, &mut Vec::new)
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
/// process moved there stays frozen; what is held thaws once the quarantine
/// has the tree.
///
/// A user may thaw the cgroups below their own, and move processes from one
/// to the next, or have PID 1 move them. So what is held for an origin is the
/// innermost cgroup around it that only root can let go of: for a program of
/// a user's session, all of that user's, for that moment. A process may be gone before its cgroup is
/// looked up, so the ids the events carry count too. What is held is never a
/// quarantine, the cgroup root, PID 1's or the daemon's own cgroup, or one
/// above those, and what someone else froze is left as it was.
pub fn freeze_with(
    k: &mut dyn Kernel,
    table: &Table,
    src: &dyn ProcSource,
    alert_id: &str,
    on: Trigger,
    kill: bool,
    ahead: &mut dyn FnMut() -> Vec<Fork>,
) -> Result<Quarantine, KernelError> {
    let cgroup = format!("{QUARANTINE_SLICE}/q-{alert_id}");
    let cgroup_id = k.cgroup_create(&cgroup)?;
    let mut st = Partial {
        cgroup,
        cgroup_id,
        moved: Vec::new(),
        inside: Vec::new(),
        in_cgroup: HashSet::new(),
        original: HashMap::new(),
        froze: false,
        mapped: false,
        held: Vec::new(),
        unsure: HashSet::new(),
        leaky: false,
        settled: true,
        partial: false,
        unheld: false,
        users: false,
        until: on.until(),
    };

    let known = table.descendants(on.pid);
    let tree = Tree {
        running: HashSet::new(),
        ended: HashSet::new(),
        active: last_active(table, on, known.iter().copied()),
        known: known.into_iter().map(|p| (p, on.born_by_ns)).collect(),
        on,
        again: false,
    };
    match take_tree(k, &tree, table, src, kill, ahead, &mut st) {
        Ok(()) => Ok(Quarantine {
            alert_id: alert_id.to_string(),
            cgroup: st.cgroup,
            cgroup_id: st.cgroup_id,
            pids: st.inside,
            original: st.original,
            root_pid: on.pid,
            killed: kill && st.unsure.is_empty(),
            frozen_at_ns: 0,
            deadline_ns: None,
            unsure: st.unsure.iter().copied().collect(),
            leaky: st.leaky,
            on: Some(on),
        }),
        Err(e) => {
            st.undo(k);
            Err(e)
        }
    }
}

/// What of a tree is not in its quarantine, each with the latest start its
/// process may have.
#[derive(Debug, Default, PartialEq)]
pub struct Loose {
    pub running: Vec<(u32, u64)>,
    /// These have ended, though the table does not know yet: the records
    /// still queued tell what they forked before.
    pub ended: Vec<(u32, u64)>,
}

/// The processes `table` has marked as of `tree`, `q`'s, that run outside any
/// quarantine: none, unless the freeze missed one. `frozen_ns` is when the freeze was done, by the records' clock.
pub fn at_large(
    k: &dyn Kernel,
    table: &Table,
    src: &dyn ProcSource,
    q: &Quarantine,
    tree: u64,
    on: Trigger,
    frozen_ns: u64,
) -> Loose {
    let inside: HashSet<u32> = q.pids.iter().copied().collect();
    let mut out = Loose::default();
    // What is held is not asked for: there may be thousands, at every look.
    let mut marked = table.marked(tree);
    marked.retain(|(pid, forked_ns)| !(inside.contains(pid) && *forked_ns <= frozen_ns));
    // A parent before its children: what a process forked that has the number
    // of an earlier one is no more of the tree than it is. By pid, since when.
    marked.sort_unstable_by_key(|(_, forked_ns)| *forked_ns);
    let mut others: HashMap<u32, u64> = HashMap::new();
    // Of so many, most have ended: one look at all of `/proc` tells which.
    let there: Option<HashSet<u32>> = (marked.len() >= AT_ONCE)
        .then(|| src.pids().into_iter().collect())
        .filter(|all: &HashSet<u32>| all.contains(&1));
    for (pid, forked_ns) in marked {
        let born_by_ns = match forked_ns {
            0 => on.event_ns,
            at => at.saturating_add(on.to_boot),
        };
        let parent = table.get(pid).and_then(|p| others.get(&p.ppid));
        if parent.is_some_and(|since| *since <= born_by_ns) {
            others.insert(pid, 0);
            continue;
        }
        if there.as_ref().is_some_and(|all| !all.contains(&pid)) {
            out.ended.push((pid, born_by_ns));
            continue;
        }
        if let Some(s) = src.start_boot_ns(pid).filter(|s| *s > born_by_ns) {
            others.insert(pid, s);
            continue;
        }
        match k.cgroup_of(pid) {
            Ok(c) if c.starts_with(QUARANTINE_SLICE) => {}
            Ok(_) => out.running.push((pid, born_by_ns)),
            Err(_) => out.ended.push((pid, born_by_ns)),
        }
        // Not for the ended: any number of them may come before one that runs.
        if out.running.len() >= AT_ONCE {
            break;
        }
    }
    out
}

/// What a later try found.
#[derive(Debug, PartialEq)]
pub struct Retaken {
    /// How many it took that were outside.
    pub moved: usize,
    /// Nothing of the tree can be left outside, whatever record was lost: all
    /// it leads to stood still and was looked through, and so were the user's
    /// own programs, which is where PID 1 moves a process for its user. Root
    /// moves one anywhere.
    pub proven: bool,
}

/// Take what is left of `q`'s tree outside it, `known` and what the queue and
/// [`unexplained`] add, as [`freeze_with`] does, into
/// the same quarantine. What it holds already stays there, whatever happens.
pub fn retake(
    k: &mut dyn Kernel,
    table: &Table,
    src: &dyn ProcSource,
    q: &mut Quarantine,
    loose: &Loose,
    on: Trigger,
    ahead: &mut dyn FnMut() -> Vec<Fork>,
) -> Result<Retaken, KernelError> {
    // One that was killed may have been removed.
    q.cgroup_id = k.cgroup_create(&q.cgroup)?;
    let known: Vec<(u32, u64)> = loose.running.iter().chain(&loose.ended).copied().collect();
    let tree = Tree {
        running: loose.running.iter().map(|(pid, _)| *pid).collect(),
        ended: loose.ended.iter().map(|(pid, _)| *pid).collect(),
        active: last_active(table, on, known.iter().map(|(pid, _)| *pid)),
        known,
        on,
        again: true,
    };
    let mut st = Partial {
        cgroup: q.cgroup.clone(),
        cgroup_id: q.cgroup_id,
        moved: Vec::new(),
        inside: Vec::new(),
        in_cgroup: k.cgroup_procs(&q.cgroup)?.into_iter().collect(),
        original: std::mem::take(&mut q.original),
        froze: true,
        mapped: true,
        held: Vec::new(),
        unsure: HashSet::new(),
        leaky: false,
        settled: true,
        partial: false,
        unheld: false,
        users: false,
        until: on.until(),
    };
    let taken = take_tree(k, &tree, table, src, q.killed, ahead, &mut st);
    st.let_go(k);
    q.original = st.original;
    q.unsure.extend(&st.unsure);
    q.killed &= st.unsure.is_empty();
    q.leaky = st.leaky || taken.is_err();
    let found = Retaken {
        moved: st.moved.len(),
        proven: !q.leaky && st.settled && st.users && !st.unheld,
    };
    q.pids = k.cgroup_procs(&q.cgroup).unwrap_or(st.moved);
    taken.map(|()| found)
}

/// The tree a freeze takes, as the table knows it.
struct Tree {
    /// The process of the triggering event and its live descendants, as of
    /// that event, each with the latest start its process may have.
    known: Vec<(u32, u64)>,
    /// Those of them seen to run, and seen to have ended, just before; none
    /// when nobody looked.
    running: HashSet<u32>,
    ended: HashSet<u32>,
    /// See [`last_active`].
    active: HashMap<u32, u64>,
    on: Trigger,
    /// A [`retake`].
    again: bool,
}

/// When each of `pids` last forked or was forked, in `CLOCK_BOOTTIME` ns, as
/// far as the table knows.
fn last_active(table: &Table, on: Trigger, pids: impl Iterator<Item = u32>) -> HashMap<u32, u64> {
    let mut active = HashMap::new();
    for pid in pids {
        let at = match table.met_ns(pid) {
            0 => 0,
            ns => ns.saturating_add(on.to_boot),
        };
        let parent = table.get(pid).map(|p| p.ppid);
        for of in [Some(pid), parent].into_iter().flatten() {
            let last: &mut u64 = active.entry(of).or_default();
            *last = at.max(*last);
        }
    }
    active
}

impl Tree {
    /// Every pid of the tree, the triggering process first, then those seen to
    /// run, and last those seen to have ended, of which only what they forked
    /// counts. Among each, those come first that forked or were forked last: should the time not be enough for all, it is
    /// for what goes on, not for thousands that sleep. `forks` add their
    /// children. Each has the latest start its process may have: the
    /// triggering event for the table's, its own fork for a queued child.
    /// A pid the queue shows given to a child of a process outside the tree
    /// is the tree's no longer: its old process exited. With them, the ids of
    /// the cgroups the events of the tree happened in.
    fn with(&self, forks: &[Fork]) -> (Vec<(u32, u64)>, HashSet<u64>) {
        let mut born: HashMap<u32, u64> = self.known.iter().copied().collect();
        let mut order: Vec<u32> = self.known.iter().map(|(p, _)| *p).collect();
        let mut parents: HashSet<u32> = order.iter().copied().collect();
        if !self.again {
            parents.insert(self.on.pid);
        }
        let mut cgroups = HashSet::from([self.on.cgroup_id]);
        for f in forks.iter().filter(|f| f.child != f.parent) {
            if parents.contains(&f.parent) {
                parents.insert(f.child);
                born.insert(f.child, f.ts_ns);
                order.push(f.child);
                cgroups.insert(f.cgroup_id);
            } else if parents.remove(&f.child) {
                born.remove(&f.child);
            }
        }
        let mut active = self.active.clone();
        for f in forks {
            for pid in [f.parent, f.child] {
                let last = active.entry(pid).or_default();
                *last = f.ts_ns.max(*last);
            }
        }
        // A number the queue shows given again is of a new process.
        let forked: HashSet<u32> = forks.iter().map(|f| f.child).collect();
        let seen_to = |pid: &u32| match pid {
            _ if self.running.contains(pid) => 0,
            _ if self.ended.contains(pid) && !forked.contains(pid) => 2,
            _ => 1,
        };
        let last = |pid: &u32| active.get(pid).copied().unwrap_or(0);
        order.sort_by_cached_key(|p| (*p != self.on.pid, seen_to(p), std::cmp::Reverse(last(p))));
        let mut seen = HashSet::new();
        let pids = order
            .into_iter()
            .filter(|p| seen.insert(*p))
            .filter_map(|p| born.get(&p).map(|b| (p, *b)))
            .collect();
        (pids, cgroups)
    }
}

/// The pids of `tree` whose process is the one the tree knows, and the cgroups
/// they are in, with those of `origins`, where the tree's events happened. A
/// pid that has since gone to a process started later is someone else's, and
/// moving it by number would freeze -- or kill -- an unrelated process (code
/// scanning alert #54).
///
/// A start that does not come tells nothing: a program can hold it up. Such a
/// process is the tree's when it runs where the tree does, in what a freeze
/// would hold for a process of it that is certain. No user gets one of theirs
/// out of there, and root has easier ways to start one apart from a tree.
///
/// Whether it got through all of them by `until`: what it found is taken
/// before the next try, so a tree of any size is taken in the end.
fn still_theirs(
    k: &dyn Kernel,
    src: &dyn ProcSource,
    tree: &[(u32, u64)],
    mut origins: HashSet<String>,
    until: std::time::Instant,
) -> (Vec<(u32, String)>, HashSet<String>, bool) {
    let mut pids = Vec::new();
    let mut unsure = Vec::new();
    let mut all = true;
    // Of thousands in one cgroup, one is asked for it, and it for the others.
    let mut cgroups: Vec<String> = Vec::new();
    let mut looked_at: HashSet<String> = HashSet::new();
    let mut within: HashMap<u32, usize> = HashMap::new();
    let mut cgroup_of = |pid: u32| {
        if let Some(i) = within.get(&pid) {
            return Some(cgroups[*i].clone());
        }
        let path = k.cgroup_of(pid).ok()?;
        if looked_at.insert(path.clone()) {
            for tid in k.cgroup_threads(&path) {
                within.insert(tid, cgroups.len());
            }
            cgroups.push(path.clone());
        }
        Some(path)
    };
    for (i, (pid, born_by)) in tree.iter().enumerate() {
        // The first is what it is all about.
        if i > 0 && std::time::Instant::now() >= until {
            all = false;
            break;
        }
        let start = src.start_boot_ns(*pid);
        k.gets_on();
        if start.is_some_and(|s| s > *born_by) {
            continue;
        }
        // One that is gone is in none. Without a start it may just have ended,
        // after the look at its cgroup: it is asked itself.
        let from = match start {
            Some(_) => cgroup_of(*pid),
            None => k.cgroup_of(*pid).ok(),
        };
        let Some(from) = from else {
            continue;
        };
        if start.is_some() {
            origins.insert(from.clone());
            pids.push((*pid, from));
        } else {
            unsure.push((*pid, from));
        }
    }
    let mut held: HashMap<String, Option<String>> = HashMap::new();
    let mut held_for = |cgroup: &String| {
        let of = held.entry(cgroup.clone());
        of.or_insert_with(|| k.cgroup_of_root(cgroup)).clone()
    };
    let theirs: HashSet<String> = origins.iter().filter_map(&mut held_for).collect();
    for (pid, from) in unsure {
        if theirs.is_empty() || held_for(&from).is_some_and(|c| theirs.contains(&c)) {
            origins.insert(from.clone());
            pids.push((pid, from));
        }
    }
    (pids, origins, all)
}

/// Whether no record was dropped since the tree's first process began. One may
/// still be on its way: a record being written holds up those behind it, and
/// `Daemon::look_after_quarantines` sees to what they tell.
fn complete(k: &dyn Kernel, on: Trigger) -> bool {
    on.drops.is_some() && k.drops().ok() == on.drops
}

/// The processes in what is `held` that may be of the tree, for all that is
/// known: they began after its first process, and no record says who started
/// them. The ring drops records when it is full, which any user can bring
/// about, and more so on a slow machine; and the table lets go of the oldest
/// ends when a user leaves it thousands ([`Table::cut_off`]). A chain of forks
/// with such a gap is tied to its tree by nothing. All that is held stands
/// still, so whatever of the tree got past the gap is here. `/proc`'s parent
/// explains nothing: a program may have its orphans given to another of its
/// own.
///
/// This may name a program that has nothing to do with the tree, started by
/// the same user in the same moment. It can be released again; so none of
/// these is killed.
fn unexplained(
    k: &dyn Kernel,
    table: &Table,
    src: &dyn ProcSource,
    on: Trigger,
    forks: &[Fork],
    st: &Partial,
) -> Vec<u32> {
    if st.held.is_empty() {
        return Vec::new();
    }
    let lost = !complete(k, on);
    let cut_off = table.cut_off();
    k.gets_on();
    let suspect = |pid: u32| cut_off.get(&pid).is_some_and(|at| *at >= on.root_ns);
    let pids = if lost {
        src.pids()
    } else {
        cut_off.keys().copied().collect()
    };
    // Each is asked once, however many forks there are.
    let mut starts: HashMap<u32, Option<u64>> = HashMap::new();
    let mut start_of = |pid: u32| {
        *starts.entry(pid).or_insert_with(|| {
            k.gets_on();
            src.start_boot_ns(pid)
        })
    };
    // Is it the process the table has by this number?
    let known = |pid: u32, start: u64| {
        table.get(pid).is_some()
            && start
                <= match table.met_ns(pid) {
                    0 => on.event_ns,
                    at => at.saturating_add(on.to_boot),
                }
    };
    let mut explained: HashMap<u32, u64> = HashMap::new();
    if lost {
        for f in forks.iter().filter(|f| f.child != f.parent) {
            if st.late() {
                return Vec::new();
            }
            // The table first: it is at hand.
            if explained.contains_key(&f.parent)
                || (table.get(f.parent).is_some()
                    && !suspect(f.parent)
                    && start_of(f.parent).is_some_and(|s| known(f.parent, s)))
            {
                explained.insert(f.child, f.ts_ns);
            } else {
                explained.remove(&f.child);
            }
        }
    }
    let held = |cgroup: &str| {
        st.held.iter().any(|h| {
            cgroup
                .strip_prefix(h.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
    };
    let mut out = Vec::new();
    for pid in pids {
        if st.late() {
            break;
        }
        // Another user's thousands cost no more than this.
        if st.in_cgroup.contains(&pid) || !k.cgroup_of(pid).is_ok_and(|c| held(&c)) {
            continue;
        }
        let fork = explained.get(&pid);
        let of_it = match start_of(pid) {
            Some(s) if known(pid, s) => suspect(pid),
            Some(s) => {
                lost && s.saturating_add(START_TICK_NS) > on.root_boot_ns
                    && fork.is_none_or(|at| s > *at)
            }
            // It does not let itself be looked at, or is gone.
            None if table.get(pid).is_some() => suspect(pid),
            None => lost && fork.is_none(),
        };
        if of_it {
            out.push(pid);
        }
    }
    out
}

/// Whether a freeze may hold `cgroup` while it takes its tree: never a
/// quarantine, never the root, never one of `spared` (PID 1's cgroup and the
/// daemon's) or one above those.
fn may_hold(cgroup: &str, spared: &[String]) -> bool {
    let c = cgroup.trim_end_matches('/');
    !(c.is_empty()
        || c == CGROUP_ROOT
        || c.starts_with(QUARANTINE_SLICE)
        || spared
            .iter()
            .any(|s| s == c || s.starts_with(&format!("{c}/"))))
}

thread_local!(static T0: std::cell::Cell<Option<(std::time::Instant, u64, u64)>> =
    const { std::cell::Cell::new(None) });
fn sched() -> (u64, u64) {
    let s = std::fs::read_to_string("/proc/thread-self/schedstat").unwrap_or_default();
    let mut n = s.split_whitespace().map(|v| v.parse::<u64>().unwrap_or(0) / 1000);
    (n.next().unwrap_or(0), n.next().unwrap_or(0))
}
fn diag_start() {
    let (r, w) = sched();
    T0.set(Some((std::time::Instant::now(), r, w)));
}
/// Temporary: when a step ended, in us since the freeze began, and how much of
/// that this thread ran and how much it waited for a processor.
fn diag(what: std::fmt::Arguments) {
    if let Some((t, r0, w0)) = T0.get() {
        let (r, w) = sched();
        eprintln!("DIAG at={} ran={} waited={} {what}", t.elapsed().as_micros(), r - r0, w - w0);
    }
}

/// Freeze what holds the `origins`, but for what was looked at before, and
/// wait for it to settle until `settle_by`. Whether it froze any.
fn hold(
    k: &mut dyn Kernel,
    st: &mut Partial,
    origins: HashSet<String>,
    seen: &mut HashSet<String>,
    spared: &[String],
    settle_by: std::time::Instant,
) -> bool {
    let mut froze = false;
    for origin in origins {
        let Some(mut cg) = k.cgroup_of_root(&origin) else {
            // One that is gone holds nobody.
            st.unheld |= k.cgroup_frozen(&origin).is_ok();
            continue;
        };
        if cg == CGROUP_ROOT {
            // All of it is a user's: better than nothing.
            cg = origin;
        }
        if !seen.insert(cg.clone()) {
            continue;
        }
        // Someone else's freeze (or an unreadable one) is left as it is.
        if !may_hold(&cg, spared) || k.cgroup_frozen(&cg).unwrap_or(true) {
            st.unheld = true;
            continue;
        }
        st.held.push(cg.clone());
        if let Err(e) = k.cgroup_note_held(&st.cgroup, &st.held) {
            eprintln!("sentineld: should this instance die now, {cg:?} stays frozen: {e}");
        }
        if k.cgroup_freeze(&cg, true).is_err() {
            st.held.pop();
            let _ = k.cgroup_note_held(&st.cgroup, &st.held);
            st.unheld = true;
            continue;
        }
        k.gets_on();
        froze = true;
        let left = settle_by.saturating_duration_since(std::time::Instant::now());
        st.settled &= k.cgroup_settle(&cg, left);
    }
    froze
}

/// The body of [`freeze_with`], split out so every exit path can be rolled
/// back.
fn take_tree(
    k: &mut dyn Kernel,
    tree: &Tree,
    table: &Table,
    src: &dyn ProcSource,
    kill: bool,
    ahead: &mut dyn FnMut() -> Vec<Fork>,
    st: &mut Partial,
) -> Result<(), KernelError> {
    let tries = if tree.again { 1 } else { HOLD_TRIES };
    let dropped = k.drops().ok();
    diag_start();
    diag(format_args!("start again={} known={}", tree.again, tree.known.len()));
    for i in 0..tries {
        k.hold_anew();
        take_held(k, tree, table, src, ahead, st)?;
        // Let go of in the middle, the tree ran on meanwhile: what was seen
        // of it is out of date. And what still ran at the last look is given
        // away by its fork's record only, if none was dropped.
        st.leaky = !k.still_held()
            || st.late()
            || st.partial
            || !(st.settled || k.drops().ok() == dropped);
        diag(format_args!(
            "try={i} leaky={} lost_hold={} late={} partial={} settled={} dropped={} moved={}",
            st.leaky, !k.still_held(), st.late(), st.partial, st.settled,
            k.drops().ok() != dropped, st.moved.len()
        ));
        if !st.leaky {
            break;
        }
        // All of it thaws before it is held anew: what is found frozen counts
        // as somebody else's.
        st.let_go(k);
        if st.late() {
            break;
        }
    }

    // The quarantine holds the tree, frozen: everything else may run again.
    st.let_go(k);

    // What it holds now, a child forked in it included, and not what was
    // moved: a process that has ended moves nowhere, and may still have a
    // number.
    st.inside = match k.cgroup_procs(&st.cgroup) {
        Ok(pids) => pids,
        Err(_) => st.moved.clone(),
    };
    // One that lost its hold may find the tree yet: `Daemon` looks after it.
    if st.inside.is_empty() && !st.leaky && !tree.again {
        // A quarantine of nothing is no success; §6's failure path (a
        // critical alert naming the error) is the honest answer.
        let lost = if complete(k, tree.on) {
            ""
        } else {
            ", or the records that lead to them were lost"
        };
        return Err(KernelError(format!(
            "nothing to freeze: pid {} and its tree are already gone{lost}",
            tree.on.pid
        )));
    }

    // New connections are already denied by the LSM hooks; this closes the
    // ones that were open before (spec §17.2). Frozen, the tree cannot use
    // them either: one that stays open is no reason to let it go.
    if let Err(e) = k.destroy_sockets(&st.inside) {
        eprintln!("sentineld: {}: connections stay open: {e}", st.cgroup);
    }

    // Not with a process in it that may be somebody else's.
    if kill && st.unsure.is_empty() {
        k.cgroup_kill(&st.cgroup)?;
    }
    Ok(())
}

/// Hold the tree where it is and move it into the quarantine.
fn take_held(
    k: &mut dyn Kernel,
    tree: &Tree,
    table: &Table,
    src: &dyn ProcSource,
    ahead: &mut dyn FnMut() -> Vec<Fork>,
    st: &mut Partial,
) -> Result<(), KernelError> {
    // Hold the tree in its origins, looking at the queue again after each
    // round that froze one: a queued child may live in a cgroup the table's
    // processes do not.
    let spared: Vec<String> = [1, std::process::id()]
        .iter()
        .filter_map(|pid| k.cgroup_of(*pid).ok())
        .collect();
    let settle_by = std::time::Instant::now() + ORIGIN_SETTLE;
    let mut seen = HashSet::new();
    let until = st.until;
    // Where the events happened, and where the process is that it is all about,
    // is held before each of its thousands is asked for its own: they are
    // looked at once then, standing still, and not run on meanwhile.
    st.settled = true;
    st.unheld = false;
    let (first, events) = tree.with(&ahead());
    let first: Vec<_> = first
        .into_iter()
        .take(1)
        .filter(|(pid, _)| *pid == tree.on.pid && !st.in_cgroup.contains(pid))
        .collect();
    let events = events.iter().filter_map(|id| k.cgroup_by_id(*id)).collect();
    let (_, origins, _) = still_theirs(k, src, &first, events, until);
    hold(k, st, origins, &mut seen, &spared, settle_by);
    diag(format_args!("first-hold held={} settled={}", st.held.len(), st.settled));
    let mut look = |k: &dyn Kernel, inside: &HashSet<u32>| {
        // A part of what is left, so that some is left to take them in.
        let now = std::time::Instant::now();
        let look_until = now + until.saturating_duration_since(now) / 4;
        let forks = ahead();
        let (mut tree, cgroups) = tree.with(&forks);
        tree.retain(|(pid, _)| !inside.contains(pid));
        k.gets_on();
        let events = cgroups.iter().filter_map(|id| k.cgroup_by_id(*id));
        let asked = tree.len();
        let (pids, origins, all) = still_theirs(k, src, &tree, events.collect(), look_until);
        diag(format_args!("look asked={asked} found={} all={all}", pids.len()));
        (pids, origins, forks, all)
    };
    let (mut pids, mut origins, mut forks, mut all) = look(k, &st.in_cgroup);
    // Of a tree that is inside already, what is left runs where that came from.
    origins.extend(st.original.values().cloned());
    if let (true, Some(uid)) = (origins.is_empty(), tree.on.uid) {
        // A program can remove the cgroup it left. It is among its user's.
        origins.insert(format!("{CGROUP_ROOT}/user.slice/user-{uid}.slice"));
    }
    // With records lost, one of the tree may be anywhere its user can have it
    // moved to, and nothing leads there.
    let user = tree.on.uid.filter(|uid| *uid != 0);
    if let (true, false, Some(uid)) = (tree.again, complete(k, tree.on), user) {
        origins.insert(format!("{CGROUP_ROOT}/user.slice/user-{uid}.slice"));
        st.users = true;
    }
    let unseen = |k: &dyn Kernel, seen: &HashSet<String>, origins: &HashSet<String>| {
        let roots = origins.iter().filter_map(|o| k.cgroup_of_root(o));
        roots.into_iter().any(|cg| !seen.contains(&cg))
    };
    for _ in 0..ORIGIN_ROUNDS {
        if !hold(k, st, origins.clone(), &mut seen, &spared, settle_by) {
            break;
        }
        (pids, origins, forks, all) = look(k, &st.in_cgroup);
    }

    st.unheld |= unseen(k, &seen, &origins);

    // Frozen first: a process moved into a frozen cgroup is frozen on the
    // way in, so nothing of the tree runs again once it is taken. And mapped:
    // from then on nobody else moves it out again, nor does it connect.
    k.cgroup_freeze(&st.cgroup, true)?;
    st.froze = true;
    k.quarantine_add(st.cgroup_id)?;
    st.mapped = true;
    st.partial = !all;
    loop {
        take_all(k, table, src, tree.on, pids, &forks, st)?;
        if st.settled {
            return Ok(());
        }
        // Something still ran when the queue was read, if only in the kernel,
        // at the end of a fork. Once more, and then the daemon looks after it.
        st.settled = true;
        for cg in &st.held {
            st.settled &= k.cgroup_settle(cg, ORIGIN_SETTLE / 2);
        }
        (pids, origins, forks, all) = look(k, &st.in_cgroup);
        st.unheld |= unseen(k, &seen, &origins);
        st.partial = !all;
        if !st.settled || st.late() {
            return take_all(k, table, src, tree.on, pids, &forks, st);
        }
    }
}

/// Move in the tree's `pids` and all that these and the held cgroups lead to.
fn take_all(
    k: &mut dyn Kernel,
    table: &Table,
    src: &dyn ProcSource,
    on: Trigger,
    pids: Vec<(u32, String)>,
    forks: &[Fork],
    st: &mut Partial,
) -> Result<(), KernelError> {
    for (pid, from) in pids {
        attach_from(k, st, pid, from)?;
        if st.late() {
            return Ok(());
        }
    }

    diag(format_args!("attached moved={}", st.moved.len()));
    // Whatever else of the tree runs is among what stands still and is not
    // explained; before the rescan, which takes its children.
    for pid in unexplained(k, table, src, on, forks, st) {
        if st.late() {
            return Ok(());
        }
        if attach(k, st, pid)? {
            st.unsure.insert(pid);
        }
    }

    diag(format_args!("unexplained unsure={}", st.unsure.len()));
    // Rescan until a round adds nothing. A child forked by a process still
    // waiting its turn shows up only in `/proc` when its fork never reached
    // the ring (a full ring drops it) and its origin could not be held.
    for _ in 0..RESCAN_ROUNDS {
        let mut added = 0;
        for pid in src.pids() {
            k.gets_on();
            if st.late() {
                return Ok(());
            }
            if st.in_cgroup.contains(&pid) {
                continue;
            }
            if !src.ppid(pid).is_some_and(|p| st.in_cgroup.contains(&p)) {
                continue;
            }
            if attach(k, st, pid)? {
                added += 1;
            }
        }
        diag(format_args!("rescan added={added}"));
        if added == 0 {
            break;
        }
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
    attach_from(k, st, pid, from)
}

/// The same, of a process that was just seen in `from`.
fn attach_from(
    k: &mut dyn Kernel,
    st: &mut Partial,
    pid: u32,
    from: String,
) -> Result<bool, KernelError> {
    if st.in_cgroup.contains(&pid) {
        return Ok(false);
    }
    // Its end is no failure either. A program can time one, by an alarm in
    // each of a thousand children, and had the whole freeze undone.
    if !k.cgroup_attach(&st.cgroup, pid)? {
        return Ok(false);
    }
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

        // The order is the guarantee: freeze, quarantine, attach, destroy. A
        // process moved into a frozen cgroup is frozen on the way in, so none
        // of the tree runs again once it is taken, and nobody else moves it
        // out of a cgroup that is in the map.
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
            quarantine_at < first_attach,
            "in the quarantine map before any pid is in"
        );
        assert!(last_attach < destroy_at, "every socket of every pid");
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

    /// A program can keep the daemon from reading when it started. It is the tree's when it runs
    /// where that does, and a service that has the pid by now is not.
    #[test]
    fn a_pid_whose_start_cannot_be_read_is_the_trees_where_the_tree_runs() {
        const USER: &str = "/user.slice/user-1000.slice";
        for (elsewhere, theirs) in [
            (format!("{USER}/session-2.scope"), true),
            (format!("{USER}/user@1000.service/app.slice/x"), true),
            ("/system.slice/cups.service".to_string(), false),
        ] {
            let (t, mut k, mut src) = setup();
            let home = format!("{USER}/session-2.scope");
            for (n, cg) in [&home, &elsewhere].into_iter().enumerate() {
                k.cgroups.insert(cg.clone(), 80 + n as u64);
                k.pid_cgroups.insert(200 + n as u32, cg.clone());
                if cg.starts_with(USER) {
                    k.users.insert(cg.clone(), USER.to_string());
                }
            }
            src.starts.insert(200, 5_000);
            // Its parent has ended, or the rescan would take it as a child.
            src.add(p(201, 1));
            let mut pids = freeze(&mut k, &t, &src, "R3", 200, false, 6_000)
                .unwrap()
                .pids;
            pids.sort_unstable();
            let want = if theirs { vec![200, 201] } else { vec![200] };
            assert_eq!(pids, want, "{elsewhere}");

            // The event says where the tree runs, though no start can be read.
            src.starts.clear();
            k.calls.clear();
            let on = Trigger {
                pid: 200,
                born_by_ns: 6_000,
                cgroup_id: 80,
                drops: Some(0),
                event_ns: 6_000,
                ..Trigger::default()
            };
            let q = freeze_with(&mut k, &t, &src, "R4", on, false, &mut Vec::new);
            let mut pids = q.unwrap().pids;
            pids.sort_unstable();
            assert_eq!(pids, want, "{elsewhere}, by the event");
        }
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
        // The last step, once every process is in.
        k.fail_on.insert(format!("cgroup_kill {cgroup}"));
        freeze(&mut k, &t, &src, "A3b", 200, true, u64::MAX).unwrap_err();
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
        assert!(k.quarantined.is_empty());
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
        let ops = ops(&k);
        let last_attach = ops.iter().rposition(|o| *o == "cgroup_attach").unwrap();
        assert!(
            last_attach < ops.iter().position(|o| *o == "destroy_sockets").unwrap(),
            "the late children are in before the sockets go"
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
            cgroup_id: 0,
        }
    }

    /// A freeze of 200, which something at 6 µs is about.
    fn on_200() -> Trigger {
        Trigger {
            pid: 200,
            born_by_ns: 6_000,
            cgroup_id: 0,
            drops: Some(0),
            event_ns: 6_000,
            ..Trigger::default()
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
        let q = freeze_with(&mut k, &t, &src, "F1", on_200(), false, &mut || {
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
        let q = freeze_with(&mut k, &t, &src, "F2", on_200(), false, &mut || {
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
        let q = freeze_with(&mut k, &t, &src, "F3", on_200(), false, &mut || {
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

    /// Records the full ring dropped leave a gap in a chain of forks. What runs
    /// after it is taken, where the tree runs; what a record explains, what is
    /// older, and what runs elsewhere is not. None of it is killed.
    #[test]
    fn what_no_record_explains_is_taken_when_records_were_lost() {
        for (drops, lost) in [(Some(0), true), (None, true), (Some(7), false)] {
            let (mut t, mut k, mut src) = orphaned();
            k.drops_value = 7;
            // 400 is of the chain past the gap, 401 its child; 402 was forked
            // by a program that was there before; 403 is older, 404 a service;
            // 405's parent has the number of one that was there, and is not it.
            for (pid, start) in [
                (400, 50_000_000),
                (401, 60_000_000),
                (402, 50_000_000),
                (403, 1_000),
                (404, 50_000_000),
                (405, 60_000_000),
            ] {
                src.add(p(pid, 1));
                src.starts.insert(pid, start);
                k.pid_cgroups.insert(pid, ORIGIN.to_string());
            }
            k.pid_cgroups.insert(404, "/system.slice/x.service".into());
            src.starts.insert(1, 1_000);
            t.insert(p(250, 1));
            src.starts.insert(250, 50_000_000);
            let on = Trigger {
                born_by_ns: 20_000_000,
                event_ns: 20_000_000,
                drops,
                root_boot_ns: 15_000_000,
                ..on_200()
            };
            let queued = vec![
                fork(200, 300, 21_000_000),
                fork(399, 401, 60_000_000),
                fork(1, 402, 50_000_000),
                fork(250, 405, 60_000_000),
            ];
            let q = freeze_with(&mut k, &t, &src, "G1", on, true, &mut || queued.clone()).unwrap();
            let mut pids = q.pids.clone();
            pids.sort_unstable();
            let want: &[u32] = if lost {
                &[201, 300, 400, 401, 405]
            } else {
                &[201, 300]
            };
            assert_eq!(pids, want, "{drops:?}");
            assert_eq!(q.unsure.len(), if lost { 3 } else { 0 });
            assert_eq!(q.killed, !lost);
            assert_eq!(k.killed.contains(&q.cgroup), !lost);
        }
    }

    /// What has the number of a marked process that ended is not of the tree,
    /// nor is what it forks. And a try that fails leaves the doubt.
    #[test]
    fn at_large_is_only_what_is_of_the_tree() {
        let (mut t, mut k, mut src) = setup();
        let q = freeze_with(&mut k, &t, &src, "G3", on_200(), false, &mut Vec::new);
        let mut q = q.unwrap();
        t.mark(200, 1);
        t.on_fork_at(201, 300, 10_000);
        t.on_fork_at(201, 310, 10_000);
        // 300 ended unseen, and its number went to another, which forked 301.
        t.on_fork_at(300, 301, 90_000);
        for (pid, start) in [
            (200, 0),
            (201, 0),
            (300, 50_000),
            (301, 90_000),
            (310, 9_000),
        ] {
            src.starts.insert(pid, start);
            k.pid_cgroups.insert(pid, ORIGIN.to_string());
        }
        // One that 300 forked before that is of the tree.
        t.on_fork_at(300, 302, 40_000);
        k.pid_cgroups.insert(302, ORIGIN.to_string());
        let loose = at_large(&k, &t, &src, &q, 1, on_200(), 20_000);
        assert_eq!(loose.running, vec![(310, 10_000), (302, 40_000)]);

        // However many ended ones come before them, those are found.
        for (pid, ppid) in [(300, 1), (302, 300), (310, 201)] {
            src.add(p(pid, ppid));
        }
        for pid in 10_000..10_000 + AT_ONCE as u32 + 1 {
            t.on_fork_at(201, pid, 5_000);
        }
        let all = at_large(&k, &t, &src, &q, 1, on_200(), 20_000);
        assert_eq!(
            (&all.running, all.ended.len()),
            (&loose.running, AT_ONCE + 1)
        );

        q.leaky = true;
        k.fail_on.insert(format!("cgroup_attach {} 310", q.cgroup));
        let taken = retake(&mut k, &t, &src, &mut q, &loose, on_200(), &mut Vec::new);
        assert!(taken.is_err() && q.leaky);
    }

    /// With no time at all, the process it is about is still taken, and each
    /// try takes more.
    #[test]
    fn a_tree_too_big_for_the_time_is_taken_bit_by_bit() {
        let (mut t, mut k, mut src) = setup();
        for pid in 300..310 {
            t.on_fork_at(200, pid, 1_000);
            src.add(p(pid, 200));
            k.pid_cgroups.insert(pid, ORIGIN.to_string());
        }
        let on = Trigger {
            take_for: Some(std::time::Duration::ZERO),
            ..on_200()
        };
        let q = freeze_with(&mut k, &t, &src, "G4", on, false, &mut Vec::new);
        let mut q = q.unwrap();
        assert!(q.leaky && q.pids == vec![200]);
        t.mark(200, 1);
        for held in 2..5 {
            let loose = at_large(&k, &t, &src, &q, 1, on, 20_000);
            retake(&mut k, &t, &src, &mut q, &loose, on, &mut Vec::new).unwrap();
            assert_eq!(q.pids.len(), held);
            assert!(q.leaky);
        }
    }

    /// What was let go of in the middle is held and looked at again; when that
    /// happens each time, the quarantine says so.
    #[test]
    fn a_tree_let_go_of_in_the_middle_is_held_again() {
        for (times, leaky) in [(0, false), (1, false), (2, false), (3, true)] {
            let (t, mut k, src) = setup();
            k.lets_go.set(times);
            let q = freeze_with(&mut k, &t, &src, "G2", on_200(), false, &mut Vec::new).unwrap();
            let on = format!("cgroup_freeze {ORIGIN} on");
            let held = k.calls.iter().filter(|c| **c == on).count();
            assert_eq!((held, q.leaky), ((times + 1).min(3), leaky));
            assert!(!k.frozen.contains(ORIGIN), "everything else runs again");
        }
    }

    /// A pid the queue shows given to a new process whose parent is outside
    /// the tree is no longer the tree's: its old process exited.
    #[test]
    fn a_pid_the_queue_shows_given_to_an_outsider_is_left_alone() {
        let (t, mut k, mut src) = setup();
        // 201 exited; its pid went to a new child of pid 1.
        src.add(p(201, 1));
        let queued = vec![fork(1, 201, 7_000)];
        let q = freeze_with(&mut k, &t, &src, "F4", on_200(), false, &mut || {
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
        let q = freeze_with(&mut k, &t, &src, "F5", on_200(), false, &mut || {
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

    /// The freeze never holds a quarantine, the cgroup root, PID 1's cgroup, or the one the
    /// daemon itself runs in, nor one above it.
    #[test]
    fn no_quarantine_root_pid_1s_or_own_cgroup_is_held() {
        let (t, mut k, src) = setup();
        let own = "/sys/fs/cgroup/system.slice/aios-sentinel.service";
        let other_q = format!("{QUARANTINE_SLICE}/q-OTHER");
        k.pid_cgroups.insert(std::process::id(), own.to_string());
        let mut src = src;
        let pid_1s = "/sys/fs/cgroup/init.scope";
        k.pid_cgroups.insert(1, pid_1s.to_string());
        for (pid, cg) in [
            (210u32, own.to_string()),
            (211, other_q.clone()),
            (212, pid_1s.to_string()),
            (213, "/sys/fs/cgroup/system.slice".to_string()),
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
        let thawed = at(&k, &format!("cgroup_freeze {ORIGIN} off"));
        assert!(at(&k, &format!("cgroup_freeze {QUARANTINE_SLICE}/q-F8 off")) < thawed);
        assert!(thawed < at(&k, &format!("cgroup_remove {QUARANTINE_SLICE}/q-F8")));
    }

    /// A desktop's cgroups are its user's: another program of theirs thaws one the moment it is
    /// frozen, moves the tree to the next, or calls one `init.scope`, which was never held. So
    /// what is held is around all of them.
    #[test]
    fn what_a_user_could_thaw_is_held_from_above() {
        const USERS: &str = "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service";
        let (mut t, mut k, mut src) = setup();
        for (pid, cg) in [(200u32, "app.slice/x"), (201, "init.scope"), (202, "y")] {
            let cg = format!("{USERS}/{cg}");
            k.users.insert(cg.clone(), USERS.to_string());
            k.pid_cgroups.insert(pid, cg);
        }
        t.insert(p(202, 200));
        src.add(p(202, 200));
        // A manager of its own is spared, a user's is not PID 1's.
        let q = freeze(&mut k, &t, &src, "F9", 200, false, u64::MAX).unwrap();
        let froze: Vec<&String> = k
            .calls
            .iter()
            .filter(|c| c.starts_with("cgroup_freeze"))
            .collect();
        assert_eq!(
            froze,
            vec![
                &format!("cgroup_freeze {USERS} on"),
                &format!("cgroup_freeze {} on", q.cgroup),
                &format!("cgroup_freeze {USERS} off"),
            ]
        );
        // They go back to where each of them was.
        assert_eq!(q.original[&201], format!("{USERS}/init.scope"));
    }

    /// All of it a user's, up to the root: what can be frozen is.
    #[test]
    fn without_a_cgroup_of_roots_the_origin_itself_is_held() {
        let (t, mut k, src) = setup();
        k.users.insert(ORIGIN.to_string(), CGROUP_ROOT.to_string());
        freeze(&mut k, &t, &src, "F10", 200, false, u64::MAX).unwrap();
        at(&k, &format!("cgroup_freeze {ORIGIN} on"));
        at(&k, &format!("cgroup_freeze {ORIGIN} off"));
    }

    /// A program that forks and exits without a pause is gone whenever it is looked for. The
    /// events say which cgroup it was in, and once that is held the last of its line stays.
    #[test]
    fn a_tree_that_is_always_gone_is_held_where_its_events_were() {
        let (t, mut k, mut src) = orphaned();
        for pid in [201, 300] {
            src.procs.remove(&pid);
            k.pid_cgroups.remove(&pid);
        }
        k.cgroups.insert("/moved".to_string(), 78);
        src.add(p(302, 1));
        k.pid_cgroups.insert(302, "/moved".to_string());
        let on = Trigger {
            cgroup_id: 77,
            ..on_200()
        };
        let looks = std::cell::Cell::new(0);
        let q = freeze_with(&mut k, &t, &src, "F11", on, false, &mut || {
            looks.set(looks.get() + 1);
            let mut forks = vec![fork(200, 300, 7_000)];
            if looks.get() >= 2 {
                forks.push(Fork {
                    cgroup_id: 78,
                    ..fork(300, 301, 8_000)
                });
            }
            if looks.get() >= 3 {
                forks.push(fork(301, 302, 9_000));
            }
            forks
        })
        .expect("the last of the line");
        assert_eq!(q.pids, vec![302], "{:?}", k.calls);
        let first = at(&k, &format!("cgroup_freeze {ORIGIN} on"));
        assert!(first < at(&k, "cgroup_freeze /moved on"), "{:?}", k.calls);
        // A cgroup that is gone, or was never known, is none.
        assert_eq!(looks.get(), 3);
    }

    /// Whoever dies while everything of a user's stands still has said so before.
    #[test]
    fn what_is_held_is_noted_first_and_until_it_runs_again() {
        let (t, mut k, src) = setup();
        let q = freeze(&mut k, &t, &src, "F12", 200, false, u64::MAX).unwrap();
        let noted = at(&k, &format!("cgroup_note_held {ORIGIN}"));
        assert!(noted < at(&k, &format!("cgroup_freeze {ORIGIN} on")));
        let thawed = at(&k, &format!("cgroup_freeze {ORIGIN} off"));
        assert!(thawed < at(&k, "cgroup_note_held "), "{:?}", k.calls);
        assert!(k.noted[&q.cgroup].is_empty());
    }

    /// The next start is told of what would not thaw, so its quarantine has to stay as well.
    #[test]
    fn what_will_not_thaw_stays_noted() {
        let (t, mut k, src) = setup();
        k.fail_on.insert(format!("cgroup_freeze {ORIGIN} off"));
        let q = freeze(&mut k, &t, &src, "F13", 200, false, u64::MAX).unwrap();
        assert_eq!(k.noted[&q.cgroup], [ORIGIN]);
        let (t, mut k, src) = setup();
        k.fail_on.insert(format!("cgroup_freeze {ORIGIN} off"));
        k.fail_all_prefixed = Some(format!("cgroup_attach {QUARANTINE_SLICE}"));
        freeze(&mut k, &t, &src, "F14", 200, false, u64::MAX).unwrap_err();
        let q = format!("{QUARANTINE_SLICE}/q-F14");
        assert_eq!(k.noted[&q], [ORIGIN]);
        assert!(k.cgroups.contains_key(&q));
    }

    /// A service's cgroup went away while it was looked up. What is above it is the system's.
    #[test]
    fn nothing_is_held_for_a_cgroup_that_is_gone() {
        let (t, mut k, src) = setup();
        k.users.insert(ORIGIN.to_string(), String::new());
        let q = freeze(&mut k, &t, &src, "F15", 200, false, u64::MAX).unwrap();
        let froze = |c: &&String| c.starts_with("cgroup_freeze");
        let froze: Vec<&String> = k.calls.iter().filter(froze).collect();
        assert_eq!(froze, [&format!("cgroup_freeze {} on", q.cgroup)]);
    }

    /// A frozen process still dies of a signal. One of a thousand children with an alarm each did
    /// so on its way into the quarantine, and the error put all the others back.
    #[test]
    fn a_process_that_ends_on_its_way_in_undoes_nothing() {
        let (t, mut k, src) = setup();
        k.gone.insert(201);
        let q = freeze(&mut k, &t, &src, "F16", 200, false, u64::MAX).unwrap();
        assert_eq!(q.pids, vec![200]);
        assert!(!q.original.contains_key(&201));
    }

    /// Its connections could not be closed, as when a call on one never ends. It stays frozen.
    #[test]
    fn a_socket_that_stays_open_undoes_nothing() {
        let (t, mut k, src) = setup();
        k.fail_all_prefixed = Some("destroy_sockets".to_string());
        let q = freeze(&mut k, &t, &src, "F20", 200, false, u64::MAX).unwrap();
        assert!(k.frozen.contains(&q.cgroup) && k.quarantined.contains(&q.cgroup_id));
    }

    /// The kernel takes the number of a process that has ended and moves nothing. The live one
    /// of the tree got away, and the alert said `frozen`.
    #[test]
    fn a_quarantine_of_the_dead_is_no_success() {
        let (t, mut k, src) = setup();
        k.zombies.extend([200, 201]);
        let e = freeze(&mut k, &t, &src, "F17", 200, false, u64::MAX).unwrap_err();
        assert!(e.to_string().contains("already gone"), "{e}");
        assert!(k.frozen.is_empty() && k.quarantined.is_empty());
        // With one that lives it is, and holds only that one.
        let (t, mut k, src) = setup();
        k.zombies.insert(200);
        let q = freeze(&mut k, &t, &src, "F18", 200, false, u64::MAX).unwrap();
        assert_eq!(q.pids, vec![201]);
    }

    /// Reading the command line of a program waits for the lock of its memory. A program that
    /// stands still may hold that, and then the daemon stood still too, for good.
    #[test]
    fn a_tree_is_taken_without_reading_any_programs_memory() {
        struct Locked(FakeProc);
        impl ProcSource for Locked {
            fn read(&self, pid: u32) -> Option<Proc> {
                panic!("reads the command line of {pid}")
            }
            fn pids(&self) -> Vec<u32> {
                self.0.pids()
            }
            fn ppid(&self, pid: u32) -> Option<u32> {
                self.0.ppid(pid)
            }
        }
        let (t, mut k, mut src) = setup();
        src.add(p(202, 201));
        k.pid_cgroups.insert(202, ORIGIN.to_string());
        let q = freeze(&mut k, &t, &Locked(src), "F19", 200, false, u64::MAX).unwrap();
        assert_eq!(q.pids, vec![200, 201, 202]);
    }

    /// Should the time not be enough for all of a tree, it is for what goes on:
    /// the last link of a chain, or the one that starts all the others.
    #[test]
    fn what_was_active_last_is_taken_first() {
        let on = Trigger {
            pid: 200,
            to_boot: 1_000,
            ..Trigger::default()
        };
        let mut t = Table::default();
        t.insert(p(200, 1));
        for (parent, child, at) in [(200, 201, 10), (200, 202, 20), (201, 203, 30)] {
            t.on_fork_at(parent, child, at);
        }
        let known = || [200, 201, 202, 203].into_iter();
        let tree = Tree {
            running: HashSet::new(),
            ended: HashSet::new(),
            active: last_active(&t, on, known()),
            known: known().map(|pid| (pid, 5_000)).collect(),
            on,
            again: false,
        };
        let order_of = |tree: &Tree, forks: &[Fork]| -> Vec<u32> {
            tree.with(forks).0.into_iter().map(|(pid, _)| pid).collect()
        };
        let order = |forks: &[Fork]| order_of(&tree, forks);
        assert_eq!(order(&[]), [200, 201, 203, 202]);
        let queued = Fork {
            parent: 202,
            child: 204,
            ts_ns: 1_040,
            cgroup_id: 0,
        };
        assert_eq!(order(&[queued]), [200, 202, 204, 201, 203]);

        // One that is seen to run is not kept waiting by any number that have
        // ended, however long ago it last forked, nor by the queue.
        let again = Tree {
            running: HashSet::from([201]),
            ended: HashSet::from([200, 202, 203]),
            again: true,
            on: Trigger { pid: 1, ..on },
            ..tree
        };
        assert_eq!(order_of(&again, &[queued]), [201, 204, 202, 203, 200]);
    }

    /// One look at a cgroup tells of all that run in it. One whose main thread
    /// has ended is not in that list and may run elsewhere: it is asked.
    #[test]
    fn a_cgroup_is_asked_once_for_all_its_processes() {
        let mut k = FakeKernel::default();
        let mut src = FakeProc::default();
        for pid in [200, 201, 202] {
            src.starts.insert(pid, 1);
        }
        k.pid_cgroups.insert(200, "/a".into());
        k.pid_cgroups.insert(202, "/b".into());
        k.cgroup_tids.insert("/a".into(), vec![200, 201]);
        let tree = [(200, 5), (201, 5), (202, 5)];
        let until = std::time::Instant::now() + TAKE_FOR;
        let (pids, origins, all) = still_theirs(&k, &src, &tree, HashSet::new(), until);
        let at = |pid, path: &str| (pid, path.to_string());
        assert_eq!(pids, [at(200, "/a"), at(201, "/a"), at(202, "/b")]);
        assert_eq!(origins, HashSet::from(["/a".into(), "/b".into()]));
        assert!(all);

        // It ended after that look: the list has it still, but it is nowhere.
        src.starts.remove(&201);
        let (pids, ..) = still_theirs(&k, &src, &tree, HashSet::new(), until);
        assert_eq!(pids, [at(200, "/a"), at(202, "/b")]);
    }

    /// A process the quarantine holds that is no moved pid -- one forked
    /// in it -- has its sockets destroyed too.
    #[test]
    fn every_process_the_quarantine_holds_has_its_sockets_destroyed() {
        let (t, mut k, src) = setup();
        let cgroup = format!("{QUARANTINE_SLICE}/q-F9");
        k.cgroup_pids.insert(cgroup, vec![205]);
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
        q.on = None;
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
            unsure: Vec::new(),
            leaky: false,
            on: None,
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
