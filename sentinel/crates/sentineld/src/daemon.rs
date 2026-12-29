//! The daemon state and the hot path: one raw event in, alerts and actions out.

use sentinel_common::event::{Action, EventKind};
use sentinel_common::wire::{GuardReason, KVerdict, RawEvent};
use sentinel_rules::builtin::Builtin;
use sentinel_rules::config::SentinelConfig;
use sentinel_rules::record::format_ts;

use crate::action::{self, Registry};
use crate::alert::{Alert, ProcRef, Store};
use crate::engine::{
    Decision, Detectors, KernelGenerations, Outcome, Policy, RuleSet, StormBrake,
    PREVIOUS_GENERATION,
};
use crate::kernel::Kernel;
use crate::proc::ProcSource;
use crate::report::Sink;
use crate::resolve::{HomeBinds, Resolved};
use crate::table::Table;

/// When the daemon looks at what its `exe_on` paths name (review F5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExeOnLook {
    /// At the start or a `LoadGeneration`: the rules are new.
    Load,
    /// After a change of the mount table: the rules are not.
    MountChange,
}

/// Everything the daemon owns. The threads share one `Mutex<Daemon>`.
pub struct Daemon {
    pub rules: RuleSet,
    /// The kernel rule generations a kernel hit is named by (S5 §1.6): the
    /// kernel judges an event by the set it read, which may be one `rules`
    /// has since replaced.
    pub kernel_rules: KernelGenerations,
    pub config: SentinelConfig,
    /// The `[sentinel]` config of the latest loaded generation: what the next
    /// `LoadGeneration` diffs against, so a repeated load reports nothing.
    /// `config` (what the daemon enforces) is the boot config tightened by
    /// every load since (S5 §2.4): a change that can only make Sentinel
    /// stricter is in force at once, every other waits for a reboot into
    /// that generation. `config` is therefore never looser than this.
    pub config_latest: SentinelConfig,
    pub table: Table,
    /// What happened in the last minutes, for the alerts to come.
    pub context: crate::context::Ring,
    /// The alerts of the last minutes, for those that say the same again.
    repeats: crate::repeats::Repeats,
    /// What each kind of alert may still take of the log.
    room: crate::room::Room,
    /// This boot's id, which every alert carries (spec 2026-12-23 §3.6).
    pub boot: String,
    /// Exec records were lost, and `/proc` has not been asked since what the
    /// processes run.
    refresh_due: bool,
    /// Since when programs keep the daemon waiting, and when `kept-waiting` was
    /// last raised.
    stuck_since_ns: Option<u64>,
    kept_waiting_ns: Option<u64>,
    /// When it was last asked, `CLOCK_MONOTONIC` ns.
    refreshed_ns: Option<u64>,
    pub procs: Box<dyn ProcSource>,
    pub sink: Box<dyn Sink>,
    pub store: Store,
    pub policy: Policy,
    pub binds: HomeBinds,
    pub quarantines: Registry,
    pub brake: StormBrake,
    pub detectors: Detectors,
    /// The last `DROPS` value seen, so only an increase alerts (spec §4).
    last_drops: u64,
    /// When that count was last seen to have grown (`CLOCK_MONOTONIC` ns).
    dropped_ns: Option<u64>,
    /// The quarantines looked after for a while: does all of the tree stand
    /// still?
    fresh: Vec<Fresh>,
    /// What the heartbeat goes by ([`crate::drain`]).
    pub progress: Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
    /// No try to take what a freeze missed before this.
    next_try_ns: u64,
    /// The last number given to a tree ([`Table::mark`]).
    last_tree: u64,
    /// The stamp of the last record handled: how far the table is.
    handled_ns: u64,
    /// The same, of `EVENTS` alone, which has the forks.
    events_ns: u64,
    /// The last COMMITS drop count seen (S5 §3.2).
    last_commit_drops: u64,
    /// When [`Daemon::sweep`] last looked, and what was gone then, by pid and
    /// serial.
    swept_ns: u64,
    gone: Option<(u64, std::collections::HashSet<(u32, u64)>)>,
    /// Alerts kept in memory for `WatchAlerts` subscribers (Task 17).
    pub recent: std::collections::VecDeque<Alert>,
    /// The `WatchAlerts` subscribers: every stored alert goes to them.
    pub watch: std::sync::Arc<crate::watch::WatchHub>,
    /// Set when the store is failing, for `Status` (spec §12).
    pub store_failing: Option<String>,
    /// The store's path leads elsewhere, and an alert said so.
    store_moved: bool,
    /// The generation whose rules are loaded, for `Status` (spec §10.1).
    pub generation: String,
    /// The last `Status` built, so the varlink thread does not need a kernel.
    pub status: Option<crate::status::Status>,
    /// The last wall clock the hot path saw, for alerts raised off it.
    pub last_wall_ms: u64,
    /// The run directory: quarantine records (S5 §2.3), the restart
    /// snapshot (§2.4). `None` in tests that do not need it.
    pub run: Option<crate::rundir::RunDir>,
    /// What `CONFIG.lockdown_after_ns` holds (S5 §2.4): lowered by a live
    /// change, read by the status snapshot.
    pub lockdown_after_ns: u64,
    /// The restart snapshot (S5 §2.4 (A)), kept current by every
    /// `LoadGeneration`. `None` in tests that do not need it.
    pub snapshot: Option<crate::rundir::Snapshot>,
    /// What each `exe_on` path of `rules` named at the last look (S5 §3.1).
    pub exe_on: std::collections::BTreeMap<String, crate::plan::ExeOn>,
    /// The last refused write by mount identity per thread (S5 §3.3), to
    /// merge one refusal the two write-access fexits both report.
    refusals: std::collections::HashMap<(u32, sentinel_common::wire::FileId), u64>,
}

/// Parse and validate a rendered `sentinel.toml`; every problem is prefixed so
/// the caller can tell it from a rule error.
fn parse_config(raw: &str) -> Result<SentinelConfig, Vec<String>> {
    let cfg =
        sentinel_rules::config::parse(raw).map_err(|e| vec![format!("sentinel.toml: {e}")])?;
    let problems = sentinel_rules::config::validate(&cfg);
    if problems.is_empty() {
        Ok(cfg)
    } else {
        Err(problems
            .into_iter()
            .map(|m| format!("sentinel.toml: {m}"))
            .collect())
    }
}

/// Where a `LoadGeneration` gets its rules from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleSource {
    /// File name -> TOML text, sent by the caller. The normal case: the caller
    /// may live in another mount namespace, so a path would mean nothing here.
    Files(std::collections::BTreeMap<String, String>),
    /// A directory the daemon reads itself (manual use, and the `--rules` dir).
    Dir(std::path::PathBuf),
}

/// How often, at most, `/proc` is asked again what every process runs while
/// exec records keep getting lost: it takes the daemon's lock.
const REFRESH_EVERY_NS: u64 = 30_000_000_000;

/// How long programs keep the daemon waiting before that is told -- on a
/// computer that is short of memory everything takes long for a moment -- and
/// how often, at most.
const KEPT_WAITING_AFTER_NS: u64 = 10_000_000_000;
const KEPT_WAITING_EVERY_NS: u64 = 600_000_000_000;

/// How many alerts stay in memory for watchers.
const RECENT_CAP: usize = 256;

/// What a self-guard event means, for its alert (S5 §1).
pub fn guard_message(reason: GuardReason) -> &'static str {
    match reason {
        GuardReason::File => {
            "refused: a write, rename, link, unlink, truncate or attribute change of Sentinel's \
             files, its executable or PID 1's code"
        }
        GuardReason::Signal => "refused: a signal to sentineld",
        GuardReason::Ptrace => "refused: ptrace attach of sentineld",
        GuardReason::BpfLoad => "refused: a BPF program able to observe or blind the system",
        GuardReason::BpfProbe => {
            "refused: a BPF feature probe (two instructions of a kprobe, tracepoint or perf \
             event program, as libbpf makes), which could neither observe nor blind anything"
        }
        GuardReason::BpfFd => "refused: an fd to one of Sentinel's BPF objects",
        GuardReason::Umount => {
            "refused: taking away the bpffs that holds Sentinel's pins (an unmount, a move or a \
             propagation change of it or a mount it hangs under)"
        }
        GuardReason::Cgroup => {
            "refused: a write in sentineld's cgroup or its slice (cgroup.kill, cgroup.freeze, a \
             limit, cgroup.procs), cgroup.kill or cgroup.freeze of a parent cgroup, spawning \
             into it, or moving sentineld to another cgroup"
        }
        GuardReason::Mount => {
            "a mount on Sentinel's files (refused) or over one of their parent directories \
             (reported)"
        }
        GuardReason::Loader => {
            "refused: a change to what PID 1 reads or runs when it starts again (ld.so.preload, \
             ld.so.cache, systemd's system.conf and system.conf.d, /run/nextroot, a mount on or \
             under /usr, the entries lib64, lib, bin, sbin, usr, etc and run of /) or their \
             directories"
        }
        GuardReason::KillSwitch => {
            "refused: a write to a kernel kill switch (sysrq-trigger, hard/soft_offline_page)"
        }
        GuardReason::OomAdj => {
            "refused: raising sentineld's oom_score_adj (the OOM killer's SIGKILL passes no hook)"
        }
        GuardReason::Perf => {
            "refused: a perf event aimed at sentineld (a sigtrap event's SIGTRAP passes no hook)"
        }
        GuardReason::Rlimit => "refused: a change to sentineld's resource limits",
        GuardReason::PivotRoot => {
            "refused: pivot_root in PID 1's mount namespace (it would re-root PID 1 and \
             sentineld onto another /)"
        }
        GuardReason::Sched => {
            "refused: a change to sentineld's scheduling (policy, priority, CPU affinity, nice \
             value, I/O priority, autogroup nice or timer slack)"
        }
        GuardReason::CgroupV1 => {
            "sentineld was moved to a cgroup v1 hierarchy mounted before the guard was up, whose \
             writes pass no hook that could refuse it (a v1 freezer there stops it; the \
             heartbeat lockdown answers that)"
        }
        GuardReason::CgroupV1Mount => {
            "refused: mounting a cgroup v1 hierarchy (its cgroup.procs writes pass no hook: a v1 \
             freezer would stop sentineld)"
        }
        GuardReason::Quarantine => {
            "refused: moving a quarantined process to another cgroup, where it would run again \
             (systemd does that for a process's own user who asks it to)"
        }
    }
}

impl Daemon {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        rules: RuleSet,
        config: SentinelConfig,
        procs: Box<dyn ProcSource>,
        sink: Box<dyn Sink>,
        store: Store,
        policy: Policy,
        binds: HomeBinds,
    ) -> Daemon {
        let brake = StormBrake::new(config.storm_brake);
        let detectors = Detectors::new(&config.beacon, &config.dns_tunnel);
        let lockdown_after_ns = sentinel_rules::validate::parse_duration_ms(&config.lockdown_after)
            .unwrap_or(5_000)
            .saturating_mul(1_000_000);
        Daemon {
            rules,
            kernel_rules: KernelGenerations::default(),
            config_latest: config.clone(),
            config,
            table: Table::default(),
            context: crate::context::Ring::default(),
            repeats: crate::repeats::Repeats::default(),
            room: crate::room::Room::default(),
            boot: String::new(),
            refresh_due: false,
            stuck_since_ns: None,
            kept_waiting_ns: None,
            refreshed_ns: None,
            procs,
            sink,
            store,
            policy,
            binds,
            quarantines: Registry::default(),
            brake,
            detectors,
            last_drops: 0,
            dropped_ns: None,
            fresh: Vec::new(),
            last_tree: 0,
            progress: None,
            next_try_ns: 0,
            handled_ns: 0,
            events_ns: 0,
            last_commit_drops: 0,
            swept_ns: 0,
            gone: None,
            recent: std::collections::VecDeque::new(),
            watch: std::sync::Arc::new(crate::watch::WatchHub::new()),
            store_failing: None,
            store_moved: false,
            generation: String::new(),
            status: None,
            last_wall_ms: 0,
            run: None,
            lockdown_after_ns,
            snapshot: None,
            exe_on: std::collections::BTreeMap::new(),
            refusals: std::collections::HashMap::new(),
        }
    }

    /// The kernel now holds `rules`' tables where `at` says (the boot load;
    /// `load_generation` records every later swap itself).
    pub fn kernel_loaded(&mut self, at: crate::kernel::ActiveSet) {
        self.kernel_rules.loaded(at, &self.rules);
    }

    /// Everything the read methods answer from, read here: tests only. The
    /// daemon reads the store with its lock released ([`Daemon::read_source`]).
    #[cfg(test)]
    pub(crate) fn read_view(&self) -> crate::varlink::ReadView {
        self.read_source(crate::varlink::StoreRead::Chain)
            .view_all()
    }

    /// What a read method needs, under the daemon lock: the Status
    /// snapshot, the quarantine list and, when it reads the store, the
    /// store's files as they are now -- read after the lock is released
    /// (S5 §2.6, review).
    pub fn read_source(&self, store: crate::varlink::StoreRead) -> crate::varlink::ReadSource {
        use crate::varlink::StoreRead;
        crate::varlink::ReadSource {
            status: self.status.clone(),
            store: (store != StoreRead::Nothing)
                .then(|| self.store.snapshot().map_err(|e| e.to_string())),
            quarantines: self
                .quarantines
                .list()
                .iter()
                .map(|q| {
                    let mut v = serde_json::json!({
                        "id": q.alert_id,
                        "cgroup": q.cgroup,
                        "rootPid": q.root_pid,
                        "pids": q.pids,
                        "killed": q.killed,
                    });
                    // When it is killed unless released first (S5 §2.3).
                    if let Some(at) = q.deadline_ns {
                        v["deadlineNs"] = at.into();
                    }
                    v
                })
                .collect(),
        }
    }

    /// Validate and swap a generation's rules (spec §11.3). `config` is the
    /// rendered `sentinel.toml` text and `commit` the manifest commit, both
    /// optional. On success the change summary (rule diff, then `[sentinel]`
    /// config lines marked "(now)" or "(after reboot)", S5 §2.4) is returned, the generation is
    /// recorded, and a critical alert is raised only if something changed. On
    /// failure the errors come back, and everything stays as it was: a kernel
    /// write failure leaves the old rules active in the kernel (S5 §1.6).
    pub fn load_generation(
        &mut self,
        generation: &str,
        source: &RuleSource,
        config: Option<&str>,
        commit: Option<&str>,
        kernel: std::sync::Arc<std::sync::Mutex<Box<dyn Kernel>>>,
    ) -> Result<Vec<String>, Vec<String>> {
        let mut errors = Vec::new();
        let new_config = match config.map(parse_config).transpose() {
            Ok(c) => c,
            Err(mut e) => {
                errors.append(&mut e);
                None
            }
        };
        // The rule files themselves: the restart snapshot keeps them (S5 §2.4).
        let files = match source {
            RuleSource::Files(files) => Ok(files.clone()),
            RuleSource::Dir(dir) => match sentinel_rules::read_files(dir) {
                Ok((files, errs)) if errs.is_empty() => Ok(files),
                Ok((_, errs)) | Err(errs) => Err(errs),
            },
        }
        .map_err(|errs| errs.iter().map(|e| e.to_string()).collect::<Vec<_>>());
        let next = match files.and_then(|files| {
            sentinel_rules::load_files(&files)
                .map_err(|errs| errs.iter().map(|e| e.to_string()).collect::<Vec<_>>())
                .and_then(|rules| {
                    crate::engine::RuleSet::compile(rules)
                        .map(|n| (files, n))
                        .map_err(|errs| errs.iter().map(|e| e.to_string()).collect::<Vec<_>>())
                })
        }) {
            Ok(n) => Some(n),
            Err(mut e) => {
                errors.append(&mut e);
                None
            }
        };
        let Some((files, next)) = next.filter(|_| errors.is_empty()) else {
            return Err(errors);
        };

        let mut changes =
            sentinel_rules::diff::diff_rules(&self.rules.rules, &next.rules).summary();
        if let Some(new) = &new_config {
            // One wording for this reply and `aios plan` (S5 §2.4).
            changes.extend(sentinel_rules::diff::config_summary(
                &self.config_latest,
                new,
            ));
        }

        let at = {
            let mut k = kernel.lock().map_err(|_| vec!["kernel busy".to_string()])?;
            // S5 §2.4: what can only make Sentinel stricter is put in force
            // now, before the rules change; everything else waits for a
            // reboot. A failure refuses the load with the rules untouched.
            if let Some(new) = &new_config {
                let tightened = sentinel_rules::config::tighten(&self.config, new);
                if let Err(e) = self.apply_config(tightened, k.as_mut()) {
                    self.live_config_failed(generation, &e);
                    return Err(vec![format!("live config: {e}")]);
                }
            }
            k.swap_rules(&next.tables)
                .map_err(|e| vec![e.to_string()])?
        };
        self.kernel_rules.loaded(at, &next);
        self.rules = next;
        // S5 §3.1: what the new rules' exe_on paths name, said once; S5
        // §3.3: the binds in place.
        if let Ok(mut k) = kernel.lock() {
            self.check_exe_on(k.as_mut());
            self.refresh_binds(k.as_mut());
        }
        if let Some(new) = new_config {
            self.config_latest = new;
        }
        self.generation = generation.to_string();
        // What is in force now, for a restart in this boot (S5 §2.4 (A)).
        self.save_snapshot(Some(files), Some(generation));

        if !changes.is_empty() {
            let commit = commit.filter(|c| !c.is_empty());
            let now = self.last_wall_ms;
            let mut a = self.blank_alert(Builtin::ConfigChanged, "critical", "alerted");
            a.ts = format_ts(now);
            a.message = match commit {
                Some(c) => {
                    format!("Sentinel configuration changed by {generation} (manifest commit {c})")
                }
                None => format!("Sentinel configuration changed by {generation}"),
            };
            a.event = serde_json::json!({
                "on": "config",
                "generation": generation,
                "commit": commit,
                "changes": changes,
            });
            self.raise(a);
        }
        Ok(changes)
    }

    /// A DNS-tunnel hit. Host-level, so it names the domain, not a process
    /// (spec §5.4), and its action can only be alert — freezing a host-level
    /// detection has no process to freeze.
    pub fn raise_dns(&mut self, hit: crate::engine::DetectorHit, now_ms: u64) {
        let mut a = self.blank_alert(hit.rule, &hit.severity, "alerted");
        a.ts = format_ts(now_ms);
        a.event = hit.event;
        self.raise(a);
    }

    /// Rebuild the `Status` snapshot the varlink thread serves (spec §10.1).
    ///
    /// Called from the upkeep thread every tick it gets both locks (S5 §2.6).
    /// Without it the snapshot would keep whatever values it was built
    /// with at start-up, and `sentinel status` would report a 0 ms heartbeat
    /// age and no drops however long the daemon had been running.
    pub fn refresh_status(&mut self, k: &dyn Kernel, dns_monitor: bool, lockdown_after_ns: u64) {
        let Some(prev) = self.status.clone() else {
            return;
        };
        let beat = k.heartbeat_value().unwrap_or(0);
        let now_ns = k.monotonic_ns();
        let counts = k.lockdown_counts().unwrap_or([0; crate::kernel::NHOOKS]);
        let (kernel_rules, user_rules) = self.rules.counts();
        self.status = Some(crate::status::Status {
            heartbeat_age_ms: crate::status::heartbeat_age_ms(now_ns, beat),
            lockdown_active: crate::status::lockdown_active(now_ns, beat, lockdown_after_ns),
            lockdown_counts: counts.to_vec(),
            kernel_rules,
            user_rules,
            audit_rules: self
                .rules
                .rules
                .iter()
                .filter(|r| r.mode.as_deref() == Some("audit"))
                .count(),
            generation: self.generation.clone(),
            drops: k.drops().unwrap_or(0),
            quarantines: self.quarantines.list().len(),
            dns_monitor,
            store_error: self.store_failing.clone(),
            ..prev
        });
    }

    /// The start-up `/proc` scan (spec §4). What a program that took too long
    /// to answer cost others is asked for again soon.
    pub fn seed_table(&mut self) {
        let src = &*self.procs;
        self.table.seed(src);
        self.refresh_due = self.table.has_nameless();
    }

    /// The process an alert names. An exec's check record (S5 §3.2) judges
    /// an exec that may never run -- a denied one does not -- so the table
    /// keeps the caller's image, and the alert names the program the exec
    /// named, from the kernel's path. A process whose start was lost in a
    /// flood is not in the table: its number and user are the event's.
    fn process_ref(&self, r: &Resolved) -> ProcRef {
        let mut p = self.proc_ref(r.pid).unwrap_or(ProcRef {
            pid: r.pid,
            uid: r.uid,
            ..ProcRef::default()
        });
        // The table does not know that a process became another user without a
        // new program, nor whose it is when its start was lost.
        p.uid = r.uid;
        if r.kind == EventKind::Exec && !r.commit && !r.exe.is_empty() {
            p.exe = r.exe.clone();
            p.system = r.system;
        }
        p
    }

    /// The process reference an alert carries. Reads tombstones too: an alert
    /// is a record of what was running, and the ancestor chain is worth more
    /// than the distinction between a live parent and one that just exited.
    fn proc_ref(&self, pid: u32) -> Option<ProcRef> {
        self.table.get_any(pid).map(|p| ProcRef {
            pid: p.pid,
            exe: p.exe.clone(),
            argv: p.argv.clone(),
            uid: p.uid,
            unit: p.unit.clone(),
            system: p.system,
            ..ProcRef::default()
        })
    }

    /// Raise one alert. One that says again what another said a moment ago is
    /// marked, and most of a flood of those is only counted
    /// (`crate::repeats`): the id returned is then in no record.
    pub fn raise(&mut self, mut a: Alert) -> String {
        match self.kept(&mut a) {
            Kept::Not => return a.id,
            Kept::Short => crate::room::shorten(&mut a),
            Kept::Whole => {}
        }
        self.record(a)
    }

    /// [`Daemon::raise`] for an alert about `r`, with what led to it. That is
    /// looked up only for one that is stored: a flood must not keep the
    /// daemon from its events.
    fn raise_about(&mut self, mut a: Alert, r: &Resolved) {
        match self.kept(&mut a) {
            Kept::Not => return,
            Kept::Short => crate::room::shorten(&mut a),
            Kept::Whole => {
                let before = self.context.before(r);
                a.context = before.entries;
                a.context_left_out = before.left_out;
                a.context_incomplete = before.incomplete;
            }
        }
        self.record(a);
    }

    /// Mark `a` if it is a repeat, and say how much of it is stored: nothing of
    /// most of a flood, nor when its kind has used up its room in the log.
    fn kept(&mut self, a: &mut Alert) -> Kept {
        let now_ms = crate::loader::boottime_ns_now() / 1_000_000;
        if !self.repeats.mark(a, now_ms) {
            return Kept::Not;
        }
        if self.room.is_there_for(a, now_ms) {
            return Kept::Whole;
        }
        if crate::room::acted(a) {
            return Kept::Short;
        }
        // No log has it: nothing may be told of as its repeat.
        let first = if a.repeat_of.is_empty() {
            &a.id
        } else {
            &a.repeat_of
        };
        self.repeats.forget(first);
        self.room.leave_out(a, now_ms);
        self.tell_floods(now_ms, &a.ts);
        Kept::Not
    }

    /// The high `alert-flood` for each kind of alert that found no room in the
    /// log. Always stored: there is one for a kind in an hour.
    fn tell_floods(&mut self, now_ms: u64, ts: &str) {
        for t in self.room.floods(now_ms) {
            let mut a = self.blank_alert(Builtin::AlertFlood, "high", "alerted");
            a.ts = ts.to_string();
            let last = t.process.as_ref().map_or(0, |p| p.pid);
            let more = match t.left_out {
                1 => "until there is room again, most are only counted".to_string(),
                n => format!("since {}, {n} more were only counted", t.since),
            };
            a.message =
                format!(
                "the {} alerts about {} programs{} have used up their room in the log: {more}, \
                 the last about pid {last}",
                t.kind.rule,
                if t.kind.root { "root's" } else { "users'" },
                if t.kind.let_run { " that the storm brake let run" } else { "" },
            );
            a.event = serde_json::json!({
                "on": "flood",
                "rule": t.kind.rule,
                "root": t.kind.root,
                "let_run": t.kind.let_run,
                "since": t.since,
                "left_out": t.left_out,
            });
            a.process = t.process;
            if let Some(p) = &mut a.process {
                crate::room::shorten_process(p);
            }
            self.record(a);
        }
    }

    /// Store, remember and emit one alert. A store failure is recorded for
    /// `Status` but never stops the journal or the TTYs (spec §12).
    fn record(&mut self, mut a: Alert) -> String {
        // It serialises: see `Alert::compute_hash`.
        let bytes = serde_json::to_string(&a).expect("Alert serialises").len();
        if bytes > crate::room::LARGEST {
            crate::room::shorten(&mut a);
        }
        // Read the chain head before the append: that is what this record is
        // sealed onto, so the in-memory copy can mirror the on-disk one
        // without re-reading the log to find its predecessor.
        let prev = self.store.head().to_string();
        let mut recovered = None;
        match self.store.append(a.clone()) {
            Ok(hash) => {
                let now_ms = crate::loader::boottime_ns_now() / 1_000_000;
                self.room.take(&a, self.store.appended, now_ms);
                a.prev_hash = prev;
                a.hash = hash;
                recovered = self.store_failing.take();
            }
            Err(e) => {
                // The terminals name an alert that no log has: the next one
                // like it must be a first, and told as well.
                self.repeats.forget(&a.id);
                self.store_failing = Some(e.to_string());
            }
        }
        if let Some(was) = recovered {
            // Spec §12 asks for an alert once the store works again.
            let mut note = self.blank_alert(Builtin::StoreRecovered, "critical", "alerted");
            note.ts = a.ts.clone();
            note.message = format!("the alert store is writable again (was: {was})");
            let _ = self.store.append(note);
        }
        self.sink.emit(&a);
        // Never blocks: a subscriber that has fallen behind is dropped.
        self.watch.publish(&a);
        let id = a.id.clone();
        self.recent.push_back(a);
        while self.recent.len() > RECENT_CAP {
            self.recent.pop_front();
        }
        id
    }

    /// Use this run directory for records and the snapshot.
    pub fn set_run_dir(&mut self, run: crate::rundir::RunDir) {
        self.run = Some(run);
    }

    /// `service_freeze_timeout` in force, in ns (validated at load).
    pub fn service_freeze_timeout_ns(&self) -> u64 {
        sentinel_rules::validate::parse_duration_ms(&self.config.service_freeze_timeout)
            .unwrap_or(30_000)
            .saturating_mul(1_000_000)
    }

    /// Write a quarantine's record (S5 §2.3). A failure is logged: the
    /// quarantine itself stands, only a restart would not know it.
    pub fn record_quarantine(&self, q: &action::Quarantine) {
        if let Some(run) = &self.run {
            if let Err(e) = run.save_record(q) {
                eprintln!("sentineld: cannot record quarantine {}: {e}", q.alert_id);
            }
        }
    }

    /// Drop a released quarantine's record.
    pub fn forget_quarantine(&self, id: &str) {
        if let Some(run) = &self.run {
            if let Err(e) = run.remove_record(id) {
                eprintln!("sentineld: cannot drop the record of quarantine {id}: {e}");
            }
        }
    }

    /// Register a new quarantine (S5 §2.3): stamp its freeze time, give it a
    /// deadline when it holds a service's process, and record it.
    fn add_quarantine(&mut self, mut q: action::Quarantine, k: &dyn Kernel) {
        q.frozen_at_ns = k.boottime_ns();
        let at = q.frozen_at_ns;
        self.adopt_origins(&mut q);
        self.give_deadline(&mut q, at);
        self.record_quarantine(&q);
        let now = k.monotonic_ns();
        self.last_tree += 1;
        self.table.mark(q.root_pid, self.last_tree);
        self.fresh.push(Fresh {
            id: q.alert_id.clone(),
            tree: self.last_tree,
            frozen_ns: now,
            tried_ns: now,
            next_ns: now,
            found_ns: None,
            tries: 0,
            open: q.leaky,
            told: q.leaky,
            vain: 0,
            settled: Default::default(),
            on: q.on.take(),
        });
        self.quarantines.insert(q);
    }

    /// A process taken out of another quarantine goes back to where that one
    /// had it from: that one may be gone by then. And it is that one's no
    /// longer, which must not call it killed.
    fn adopt_origins(&mut self, q: &mut action::Quarantine) {
        let mut from: std::collections::HashMap<String, Vec<u32>> = Default::default();
        for (pid, cgroup) in &q.original {
            if *cgroup != q.cgroup && cgroup.starts_with(action::QUARANTINE_SLICE) {
                from.entry(cgroup.clone()).or_default().push(*pid);
            }
        }
        for (cgroup, pids) in from {
            let all = self.quarantines.list();
            let id = all.iter().find(|o| o.cgroup == cgroup);
            let Some(id) = id.map(|o| o.alert_id.clone()) else {
                continue;
            };
            let Some(mut other) = self.quarantines.take(&id) else {
                continue;
            };
            for pid in pids {
                if let Some(first) = other.original.remove(&pid) {
                    q.original.insert(pid, first);
                }
                other.pids.retain(|p| *p != pid);
            }
            if other.pids.is_empty() {
                other.deadline_ns = None;
            }
            self.record_quarantine(&other);
            self.quarantines.insert(other);
        }
    }

    /// Whether there is a quarantine to look after.
    pub fn has_fresh_quarantines(&self) -> bool {
        !self.fresh.is_empty()
    }

    /// Look whether something of a tree frozen or killed in the last
    /// [`LOOK_AFTER_NS`] runs on, and take it. A quarantine that does not hold
    /// must not be called one: such a find is an alert, critical after
    /// [`TELL_AFTER`] tries in vain, high once a later look, too, finds that
    /// nothing runs any more. For the thread that reads the rings: `ahead`
    /// gives the forks still queued, and `quiet` says that nothing else is.
    ///
    /// At most one try a call. It may hold a user's programs, and keep
    /// everything else waiting, for seconds; they run thrice as long after it.
    pub fn look_after_quarantines(
        &mut self,
        k: &mut dyn Kernel,
        ahead: &mut dyn FnMut() -> Vec<action::Fork>,
        quiet: bool,
    ) {
        if self.fresh.is_empty() {
            return;
        }
        let now = k.monotonic_ns();
        let to_boot = k.boottime_ns().saturating_sub(now);
        // The one tried goes to the end: each has its turn.
        let mut tried: Option<Fresh> = None;
        for mut f in std::mem::take(&mut self.fresh) {
            // Once the table is past the last try, it knows what that missed.
            let due = now >= f.next_ns && (quiet || self.handled_ns > f.tried_ns);
            if tried.is_some() || !due {
                self.fresh.push(f);
                continue;
            }
            let (Some(q), Some(on)) = (self.quarantines.get(&f.id), f.on) else {
                continue; // Released.
            };
            // The offset of now: a suspend since only makes it later.
            let on = action::Trigger { to_boot, ..on };
            let src = &*self.procs;
            let loose = action::at_large(k, &self.table, src, q, f.tree, on, f.frozen_ns);
            let over = now.saturating_sub(f.frozen_ns) > LOOK_AFTER_NS;
            let had_ended: std::collections::HashSet<(u32, u64)> = loose
                .ended
                .iter()
                .map(|(pid, by)| match *by {
                    by if by == on.event_ns => (*pid, 0),
                    by => (*pid, by.saturating_sub(to_boot)),
                })
                .collect();
            // A chain of forks is always ahead of the table: what that knows
            // of it has ended, and the next one is in the queue, or was lost.
            // One lost before a try that proves nothing was left was taken by
            // it: the user's programs are not held for that again.
            let queued = !loose.ended.is_empty() && {
                let ended: std::collections::HashSet<u32> =
                    loose.ended.iter().map(|(pid, _)| *pid).collect();
                ahead().iter().any(|fork| ended.contains(&fork.parent))
            };
            let goes_on = queued
                || !had_ended.is_subset(&f.settled) && {
                    let kept = self.drops_by(on.root_ns);
                    kept.is_none() || k.drops().ok() != kept
                };
            if loose.running.is_empty() && !goes_on && !q.leaky {
                if f.open {
                    self.raise_escape(&q.clone(), &loose, Escape::Held, k.wall_ms());
                }
                f.open = false;
                f.told = false;
                f.tries = 0;
                f.vain = 0;
                f.found_ns = None;
                if !over {
                    let done = k.monotonic_ns();
                    let took = done.saturating_sub(now);
                    f.next_ns = done.saturating_add(LOOK_AGAIN_NS.max(took.saturating_mul(3)));
                    self.fresh.push(f);
                }
                continue;
            }
            if over {
                self.raise_escape(&q.clone(), &loose, Escape::GaveUp, k.wall_ms());
                continue;
            }
            let found_ns = *f.found_ns.get_or_insert(now);
            if now < self.next_try_ns {
                f.open |= !loose.running.is_empty() || queued || q.leaky;
                if f.open && !f.told && now.saturating_sub(found_ns) > TELL_WAITING_NS {
                    let why = "another quarantine is seen to first";
                    self.raise_escape(&q.clone(), &loose, Escape::Tried(why), k.wall_ms());
                    f.told = true;
                }
                f.next_ns = self.next_try_ns;
                self.fresh.push(f);
                continue;
            }
            let Some(mut q) = self.quarantines.take(&f.id) else {
                continue;
            };
            let on = action::Trigger {
                born_by_ns: self.handled_ns.saturating_add(to_boot),
                drops: self.drops_by(on.root_ns),
                take_for: self.take_for(),
                ..on
            };
            let mut ahead_boot = || on_boottime(ahead(), to_boot);
            let taken = action::retake(k, &self.table, src, &mut q, &loose, on, &mut ahead_boot);
            let proven = taken.as_ref().is_ok_and(|t| t.proven);
            if proven {
                f.settled = had_ended;
            }
            f.tries += 1;
            // Nothing got away when it is proven that there was nothing to find.
            if !proven || !loose.running.is_empty() || taken.as_ref().is_ok_and(|t| t.moved > 0) {
                f.open = true;
                f.vain += 1;
            }
            if !f.told && (taken.is_err() || f.vain >= TELL_AFTER) {
                let why = taken.map_or_else(|e| e.to_string(), |_| LEAKY.to_string());
                self.raise_escape(&q, &loose, Escape::Tried(&why), k.wall_ms());
                f.told = true;
            }
            f.tried_ns = k.monotonic_ns();
            let pause = LOOK_AGAIN_NS << f.tries.min(4);
            let took = f.tried_ns.saturating_sub(now);
            f.next_ns = f.tried_ns.saturating_add(pause);
            // For all of them together.
            self.next_try_ns = f
                .tried_ns
                .saturating_add(LOOK_AGAIN_NS.max(took.saturating_mul(3)));
            self.adopt_origins(&mut q);
            self.give_deadline(&mut q, k.boottime_ns());
            self.record_quarantine(&q);
            self.quarantines.insert(q);
            tried = Some(f);
        }
        self.fresh.extend(tried);
    }

    /// How long one freeze may take: with what comes after it, far less than
    /// the lockdown waits.
    fn take_for(&self) -> Option<std::time::Duration> {
        Some(std::time::Duration::from_nanos(self.lockdown_after_ns / 3))
    }

    /// A deadline for `q` if it holds a service's process and has none.
    fn give_deadline(&self, q: &mut action::Quarantine, now_ns: u64) {
        if !q.unsure.is_empty() {
            // What may be somebody else's is killed by hand only.
            q.deadline_ns = None;
        } else if !q.killed && q.deadline_ns.is_none() && q.holds_a_service() {
            q.deadline_ns = Some(now_ns.saturating_add(self.service_freeze_timeout_ns()));
        }
    }

    /// [`action::Trigger::drops`] for a record stamped `ts_ns`.
    fn drops_by(&self, ts_ns: u64) -> Option<u64> {
        self.dropped_ns
            .is_none_or(|at| at < ts_ns)
            .then_some(self.last_drops)
    }

    fn raise_escape(
        &mut self,
        q: &action::Quarantine,
        loose: &action::Loose,
        how: Escape,
        wall_ms: u64,
    ) {
        let (severity, outcome, how) = match how {
            Escape::Held if q.pids.is_empty() => {
                ("high", "frozen", "nothing of it runs now".to_string())
            }
            Escape::Held => ("high", "frozen", "it is held now".to_string()),
            Escape::Tried(e) => (
                "critical",
                "failed",
                format!("it may still run, Sentinel tries again: {e}"),
            ),
            Escape::GaveUp => (
                "critical",
                "failed",
                "it may still run, and Sentinel has stopped trying".to_string(),
            ),
        };
        let mut a = self.blank_alert(Builtin::FreezeEscaped, severity, outcome);
        a.ts = format_ts(wall_ms);
        a.action = "freeze".to_string();
        a.message = format!(
            "part of what quarantine {} should hold ran on outside it: {how}{}",
            q.alert_id,
            match unsure(q) {
                None => String::new(),
                Some(text) => format!(". {text}"),
            }
        );
        a.event = serde_json::json!({
            "on": "quarantine",
            "quarantine": q.alert_id,
            "cgroup": q.cgroup,
            "pids": loose.running.iter().take(64).map(|(pid, _)| *pid).collect::<Vec<u32>>(),
            "unsure": q.unsure.iter().take(64).collect::<Vec<_>>(),
        });
        self.raise(a);
    }

    /// Kill every quarantine past its deadline, with an alert each (S5
    /// §2.3). Called every upkeep tick. The deadline is dropped whatever the
    /// kill did, so a failed kill is one critical alert, not one per tick.
    pub fn expire_quarantines(&mut self, k: &mut dyn Kernel) {
        let now = k.boottime_ns();
        let due: Vec<String> = self
            .quarantines
            .list()
            .into_iter()
            .filter(|q| !q.killed && q.deadline_ns.is_some_and(|d| now >= d))
            .map(|q| q.alert_id.clone())
            .collect();
        for id in due {
            let Some(mut q) = self.quarantines.take(&id) else {
                continue;
            };
            let result = action::kill_quarantine(k, &q);
            q.deadline_ns = None;
            q.killed = result.is_ok();
            let (severity, outcome, message) = match &result {
                Ok(()) => (
                    "high",
                    "killed",
                    format!(
                        "quarantine {id} held a service's process past service_freeze_timeout \
                         ({}): killed",
                        self.config.service_freeze_timeout
                    ),
                ),
                Err(e) => (
                    "critical",
                    "failed",
                    format!(
                        "quarantine {id} is past service_freeze_timeout and could not be \
                         killed: {e}"
                    ),
                ),
            };
            let mut a = self.blank_alert(Builtin::QuarantineExpired, severity, outcome);
            a.ts = format_ts(k.wall_ms());
            a.action = "kill".to_string();
            a.message = message;
            a.event = serde_json::json!({
                "on": "quarantine",
                "quarantine": id,
                "cgroup": q.cgroup,
                "pids": q.pids,
                "timeout": self.config.service_freeze_timeout,
            });
            self.record_quarantine(&q);
            self.quarantines.insert(q);
            self.raise(a);
        }
    }

    /// Raise a critical alert for released pids whose process ended around
    /// its move (code scanning alert #113): another process may have had the
    /// number by then, and sit in a cgroup whose user may freeze or kill it.
    /// It is not moved again: it may as well belong there.
    pub fn report_unproven_release(
        &mut self,
        q: &action::Quarantine,
        pids: &[(u32, String)],
        wall_ms: u64,
    ) {
        // A user names the cgroups below their own as they like: in quotes.
        let list: Vec<String> = pids
            .iter()
            .map(|(p, to)| format!("{p} in {to:?}"))
            .collect();
        let mut a = self.blank_alert(Builtin::QuarantineReleaseRace, "critical", "released");
        a.ts = format_ts(wall_ms);
        a.action = "release".to_string();
        a.message = format!(
            "a process of quarantine {} was killed while it was released, and its pid may have \
             gone to an unrelated process, moved in its place: check {}",
            q.alert_id,
            list.join(", ")
        );
        a.event = serde_json::json!({
            "on": "quarantine",
            "quarantine": q.alert_id,
            "cgroup": q.cgroup,
            "pids": pids.iter().map(|(p, _)| *p).collect::<Vec<u32>>(),
        });
        self.raise(a);
    }

    /// Take over the quarantines a previous instance of this boot left (S5
    /// §2.3): every `aios-sentinel.slice/q-*` cgroup, from its record when
    /// there is one, deadline included. A cgroup without a record gets a
    /// deadline of now + `service_freeze_timeout` and a critical alert. Each
    /// is frozen and mapped again (both idempotent) unless it was killed.
    /// Records whose cgroup is gone are dropped. Returns how many it adopted.
    pub fn adopt_quarantines(&mut self, k: &mut dyn Kernel) -> usize {
        let (mut records, warnings) = match self.run.as_ref() {
            Some(run) => run.records(),
            None => return 0,
        };
        for w in warnings {
            eprintln!("sentineld: ignoring quarantine record {w}");
        }
        let names = k
            .cgroup_children(action::QUARANTINE_SLICE)
            .unwrap_or_default();
        let now = k.boottime_ns();
        let timeout = self.service_freeze_timeout_ns();
        let mut adopted = 0;
        for name in names {
            let Some(id) = name.strip_prefix("q-") else {
                continue;
            };
            if self.quarantines.get(id).is_some() {
                continue;
            }
            let cgroup = format!("{}/{name}", action::QUARANTINE_SLICE);
            let cgroup_id = match k.cgroup_id(&cgroup) {
                Ok(i) => i,
                Err(e) => {
                    eprintln!("sentineld: cannot adopt {cgroup}: {e}");
                    continue;
                }
            };
            let procs = k.cgroup_procs(&cgroup).ok();
            let pids = procs.clone().unwrap_or_default();
            let (mut q, orphan) = match records.remove(id) {
                Some(q) => (q, false),
                None => (
                    action::Quarantine {
                        alert_id: id.to_string(),
                        cgroup: cgroup.clone(),
                        cgroup_id,
                        pids: pids.clone(),
                        original: std::collections::HashMap::new(),
                        root_pid: pids.first().copied().unwrap_or(0),
                        killed: false,
                        frozen_at_ns: now,
                        deadline_ns: Some(now.saturating_add(timeout)),
                        unsure: Vec::new(),
                        leaky: false,
                        on: None,
                    },
                    true,
                ),
            };
            // The cgroup is the truth: one made again under the same name
            // has a new id.
            q.cgroup = cgroup;
            q.cgroup_id = cgroup_id;
            // And so are its processes: a recorded one killed in the freezer
            // is gone, and its pid may be another process's now (F3).
            if let Some(p) = procs {
                q.pids = p;
            }
            if !q.killed {
                if let Err(e) = k.cgroup_freeze(&q.cgroup, true) {
                    eprintln!("sentineld: adopting quarantine {id}: {e}");
                }
                if let Err(e) = k.quarantine_add(q.cgroup_id) {
                    eprintln!("sentineld: adopting quarantine {id}: {e}");
                }
            }
            eprintln!(
                "sentineld: adopted quarantine {id} ({} pid(s){})",
                pids.len(),
                match q.deadline_ns {
                    Some(d) if !q.killed =>
                        format!(", killed in {} s", d.saturating_sub(now) / 1_000_000_000),
                    _ => String::new(),
                }
            );
            if orphan {
                let mut a = self.blank_alert(Builtin::QuarantineOrphan, "critical", "frozen");
                a.ts = format_ts(k.wall_ms());
                a.message = format!(
                    "quarantine cgroup {} had no record: adopted; it cannot be released (where \
                     its processes came from is unknown) and is killed at its deadline, in {}, \
                     unless an operator kills it first",
                    q.cgroup, self.config.service_freeze_timeout
                );
                a.event = serde_json::json!({
                    "on": "quarantine",
                    "quarantine": id,
                    "cgroup": q.cgroup,
                    "pids": q.pids,
                });
                self.raise(a);
            }
            self.record_quarantine(&q);
            self.quarantines.insert(q);
            adopted += 1;
        }
        for id in records.keys() {
            self.forget_quarantine(id);
        }
        adopted
    }

    /// Put a tightened configuration in force (S5 §2.4). `next` comes from
    /// `tighten(&self.config, …)`, so every step makes Sentinel stricter; a
    /// step that fails leaves the steps before it in force -- they are
    /// stricter too -- and `self.config` saying exactly that.
    pub fn apply_config(&mut self, next: SentinelConfig, k: &mut dyn Kernel) -> Result<(), String> {
        let ms = |s: &str| sentinel_rules::validate::parse_duration_ms(s).unwrap_or(u64::MAX);
        if ms(&next.lockdown_after) < ms(&self.config.lockdown_after) {
            let ns = ms(&next.lockdown_after)
                .saturating_mul(1_000_000)
                .max(crate::kernel::MIN_LOCKDOWN_AFTER_NS);
            // Only ever lower what the kernel holds: after a restart that
            // lost its snapshot it may hold less than `config` says (S5 §2.4,
            // amendment 4), already at least as strict as this.
            if ns < self.lockdown_after_ns {
                k.set_lockdown_after(ns)
                    .map_err(|e| format!("lockdown_after: {e}"))?;
                self.lockdown_after_ns = ns;
            }
            self.config.lockdown_after = next.lockdown_after.clone();
        }
        if next.bpf_loaders != self.config.bpf_loaders {
            let keep: Vec<std::path::PathBuf> = next
                .bpf_loaders
                .iter()
                .map(std::path::PathBuf::from)
                .collect();
            k.revoke_loaders(&keep)
                .map_err(|e| format!("bpf_loaders: {e}"))?;
            self.config.bpf_loaders = next.bpf_loaders.clone();
        }
        if next.never_act_on != self.config.never_act_on {
            self.policy = self.policy.with_never_act_on(next.never_act_on.clone());
            self.config.never_act_on = next.never_act_on.clone();
        }
        if ms(&next.service_freeze_timeout) < ms(&self.config.service_freeze_timeout) {
            self.config.service_freeze_timeout = next.service_freeze_timeout.clone();
            self.pull_in_deadlines();
        }
        Ok(())
    }

    /// After `service_freeze_timeout` shrank: a deadline later than
    /// `frozen_at + timeout` comes in to it, and its record follows.
    fn pull_in_deadlines(&mut self) {
        let timeout = self.service_freeze_timeout_ns();
        let ids: Vec<String> = self
            .quarantines
            .list()
            .iter()
            .map(|q| q.alert_id.clone())
            .collect();
        for id in ids {
            let Some(mut q) = self.quarantines.take(&id) else {
                continue;
            };
            if let Some(d) = q.deadline_ns {
                let sooner = q.frozen_at_ns.saturating_add(timeout);
                if sooner < d {
                    q.deadline_ns = Some(sooner);
                    self.record_quarantine(&q);
                }
            }
            self.quarantines.insert(q);
        }
    }

    /// A stricter setting could not be written to the kernel (S5 §2.4).
    fn live_config_failed(&mut self, generation: &str, e: &str) {
        // What was applied before the failure must survive a restart too.
        self.save_snapshot(None, None);
        let mut a = self.blank_alert(Builtin::LiveConfigFailed, "critical", "failed");
        a.ts = format_ts(self.last_wall_ms);
        a.message = format!(
            "{generation}: a stricter [sentinel] setting could not be put in force ({e}); \
             the load was refused, and what was applied before the failure stays in force"
        );
        a.event = serde_json::json!({
            "on": "config",
            "generation": generation,
            "error": e,
        });
        self.raise(a);
    }

    /// Keep what is in force for a restart in this boot (S5 §2.4 (A)): the
    /// enforced and latest configs, and the rules and generation when they
    /// changed. A failure is logged; the snapshot on disk stays the last good one.
    fn save_snapshot(
        &mut self,
        rules: Option<std::collections::BTreeMap<String, String>>,
        generation: Option<&str>,
    ) {
        let (Some(run), Some(s)) = (&self.run, &mut self.snapshot) else {
            return;
        };
        if let Some(r) = rules {
            s.rules = r;
        }
        if let Some(g) = generation {
            s.generation = g.to_string();
        }
        s.config = self.config.clone();
        s.latest = self.config_latest.clone();
        if let Err(e) = run.save_snapshot(s) {
            eprintln!("sentineld: cannot keep the restart snapshot: {e}");
        }
    }

    /// A restart was told other settings than the boot's first start (S5
    /// §2.4 (A)): they are ignored until a reboot -- a unit drop-in plus a
    /// crash cannot lower the protection.
    pub fn raise_restart_ignored(&mut self, fields: &[&str], now_ms: u64) {
        let mut a = self.blank_alert(Builtin::RestartConfigIgnored, "critical", "alerted");
        a.ts = format_ts(now_ms);
        a.message = format!(
            "this restart was told other settings than the first start of this boot ({}); \
             it runs from that start's snapshot, and the change takes a reboot",
            fields.join(", ")
        );
        a.event = serde_json::json!({ "on": "start", "ignored": fields });
        self.raise(a);
    }

    /// A restart found no usable snapshot (S5 §2.4 (A)): it runs from its
    /// own settings, CONFIG kept no looser than the pinned kernel side.
    pub fn raise_snapshot_missing(&mut self, why: &str, now_ms: u64) {
        let mut a = self.blank_alert(Builtin::RestartSnapshotMissing, "critical", "alerted");
        a.ts = format_ts(now_ms);
        a.message = format!(
            "this restart found no usable snapshot of the boot's first start ({why}): it runs \
             from its own command line and /etc, with CONFIG no looser than the pinned one"
        );
        a.event = serde_json::json!({ "on": "start", "error": why });
        self.raise(a);
    }

    /// An alert that is not a rule hit: a lockdown report, a brake, an
    /// overflow, a configuration change.
    pub fn blank_alert(&self, rule: Builtin, severity: &str, outcome: &str) -> Alert {
        Alert {
            id: ulid::Ulid::generate().to_string(),
            ts: String::new(),
            boot: self.boot.clone(),
            rule: rule.id().to_string(),
            severity: severity.to_string(),
            action: "alert".to_string(),
            mode: "enforce".to_string(),
            outcome: outcome.to_string(),
            event: serde_json::json!({}),
            ..Alert::default()
        }
    }

    /// A self-guard event (S5 §1): every refusal, and a mount over a guarded
    /// directory, is a critical alert naming the actor and its ancestry --
    /// but a refused feature probe, which could neither observe nor blind
    /// anything, is a low `bpf-probe-refused` (S5 §4 gauntlet, P3).
    fn raise_guard(
        &mut self,
        r: &Resolved,
        reason: GuardReason,
        refused: bool,
        now_ms: u64,
        k: &dyn Kernel,
    ) {
        let outcome = if refused { "denied" } else { "alerted" };
        let (rule, severity) = match reason {
            GuardReason::BpfProbe => (Builtin::BpfProbeRefused, "low"),
            _ => (Builtin::SelfGuard, "critical"),
        };
        let mut a = self.blank_alert(rule, severity, outcome);
        a.ts = format_ts(now_ms);
        a.action = if refused { "deny" } else { "alert" }.to_string();
        a.message = guard_message(reason).to_string();
        let mut event = r.detail.clone();
        event["guard"] = reason.name().into();
        a.event = event;
        self.tell(&mut a, r, self.started_ns(r, k));
        self.raise_about(a, r);
    }

    /// Starting with a guard switched off is itself a critical alert (S5
    /// §1.1): the flags exist for VM tests, and nothing else should pass them.
    pub fn raise_unguarded(&mut self, no_enforce: bool, no_selfguard: bool, now_ms: u64) {
        let mut off = Vec::new();
        if no_enforce {
            off.push("--no-enforce (kernel deny rules only report)");
        }
        if no_selfguard {
            off.push(
                "--no-selfguard (nothing refuses signals, ptrace, BPF access or writes aimed at Sentinel)",
            );
        }
        if off.is_empty() {
            return;
        }
        let mut a = self.blank_alert(Builtin::UnguardedStart, "critical", "alerted");
        a.ts = format_ts(now_ms);
        a.message = format!("sentineld started with {}", off.join(" and "));
        a.event = serde_json::json!({
            "on": "start",
            "no_enforce": no_enforce,
            "no_selfguard": no_selfguard,
        });
        self.raise(a);
    }

    /// The previous instance of this boot died without a clean exit (S5 §2.2).
    pub fn raise_unclean_restart(&mut self, since_beat_ms: u64, now_ms: u64) {
        let mut a = self.blank_alert(Builtin::UncleanRestart, "critical", "alerted");
        a.ts = format_ts(now_ms);
        a.message = format!(
            "the previous sentineld of this boot stopped without a clean exit; its last \
             heartbeat was {:.1} s ago",
            since_beat_ms as f64 / 1000.0
        );
        a.event = serde_json::json!({
            "on": "start",
            "sinceHeartbeatMs": since_beat_ms,
        });
        self.raise(a);
    }

    /// What the pins' mount watch found (S5 §1.2), raised as `raise_bpffs`
    /// unless `final_shutdown`: PID 1 runs systemd-shutdown, whose first act
    /// makes every mount private (`MS_REC|MS_PRIVATE` on `/`) before its
    /// SIGTERM broadcast. The kernel side lets it; the watch has already
    /// guarded the mounts as they are, and this raises nothing (S5 §4.5).
    pub fn on_pin_watch(&mut self, what: &str, now_ms: u64, final_shutdown: bool) {
        if final_shutdown {
            eprintln!("sentineld: mount watch, at the final shutdown (no alert): {what}");
            return;
        }
        eprintln!("sentineld: mount watch: {what}");
        self.raise_bpffs(what, now_ms);
    }

    /// The pins' mount watch found Sentinel's bpffs taken, or the mounts it
    /// hangs on changed (S5 §1.2): critical, as every self-guard event.
    pub fn raise_bpffs(&mut self, what: &str, now_ms: u64) {
        let mut a = self.blank_alert(Builtin::BpffsTamper, "critical", "alerted");
        a.ts = format_ts(now_ms);
        a.message = what.to_string();
        a.event = serde_json::json!({ "on": "mount", "guard": "umount" });
        self.raise(a);
    }

    /// Does the alert store's path still lead to it (S5 §1.4)? An unmount of
    /// the file system it is on is not refused -- the shutdown makes one -- and
    /// neither is a mount over a directory above it. The daemon goes on
    /// writing to the store it holds open, and nothing would show that its
    /// next start opens another one. A critical `store-moved`, once until the
    /// path leads there again; nothing at the final shutdown.
    pub fn look_at_store(&mut self, now_ms: u64, final_shutdown: impl Fn() -> bool) {
        if self.store.in_place() {
            self.store_moved = false;
            return;
        }
        if self.store_moved || final_shutdown() {
            return;
        }
        self.store_moved = true;
        let path = self.store.path().display().to_string();
        let mut a = self.blank_alert(Builtin::StoreMoved, "critical", "alerted");
        a.ts = format_ts(now_ms);
        a.message = format!(
            "{path} no longer leads to the alert store: Sentinel still writes to it, but its next start will not find it"
        );
        a.event = serde_json::json!({ "on": "mount", "path": path });
        eprintln!("sentineld: {}", a.message);
        self.raise(a);
    }

    /// Look at what every `exe_on` path of the loaded rules names now (S5
    /// §3.1), after a load. A path that newly names no filesystem root is a
    /// critical `exe-on-not-root`: the planner leaves it out of the kernel
    /// tables, so its rules cannot widen to the filesystem it sits on.
    pub fn check_exe_on(&mut self, k: &mut dyn Kernel) {
        self.look_at_exe_on(k, ExeOnLook::Load)
    }

    /// `check_exe_on`, at a load or after a mount-table change (review F5):
    /// a path that was a filesystem root at the last look and is none after
    /// a mount change was unmounted -- `tmp.mount` stops before the daemon
    /// at every shutdown -- which is a low `exe-on-root-gone`; a path
    /// that is no root at a load, or never was one, is the critical
    /// `exe-on-not-root`. Either way its rules match nothing there.
    ///
    /// When a path stands for something else in the tables in force, the same
    /// rules are swapped in again, and the planner looks once more: a load
    /// that could not tell what a path is must not leave its rules out for as
    /// long as nothing is mounted. After a failed swap the next look tries
    /// again.
    fn look_at_exe_on(&mut self, k: &mut dyn Kernel, look: ExeOnLook) {
        use crate::plan::ExeOn;
        let now: std::collections::BTreeMap<String, ExeOn> = self
            .rules
            .tables
            .mounts
            .iter()
            .map(|p| (p.clone(), k.resolve_exe_on(p)))
            .collect();
        let fresh: Vec<(String, bool, Vec<String>)> = now
            .iter()
            .filter(|(p, r)| **r == ExeOn::NotRoot && self.exe_on.get(*p) != Some(&ExeOn::NotRoot))
            .map(|(p, _)| {
                let was_root = matches!(self.exe_on.get(p), Some(ExeOn::Fs(_)));
                (p.clone(), was_root, self.rules_naming(p))
            })
            .collect();
        let now_ms = k.wall_ms();
        for (path, was_root, rules) in fresh {
            if was_root && look == ExeOnLook::MountChange {
                self.raise_exe_on_root_gone(&path, &rules, now_ms);
            } else {
                self.raise_exe_on_not_root(&path, &rules, now_ms);
            }
        }
        let differs = now.iter().any(|(p, r)| k.exe_on_in_force(p) != *r);
        self.exe_on = now;
        if !differs {
            return;
        }
        match k.swap_rules(&self.rules.tables) {
            Ok(at) => {
                self.kernel_rules.loaded(at, &self.rules);
                eprintln!("sentineld: exe_on re-resolved: a path names something else now");
            }
            Err(e) => {
                eprintln!("sentineld: exe_on re-resolve failed, the old tables stay: {e}");
            }
        }
    }

    /// The mount table changed (S5 §3.1): re-resolve every `exe_on` path, and
    /// re-check `/usr`. Called by the pin watch, which wakes on every change of
    /// the daemon's mount table and every 5 s.
    pub fn filesystems_changed(&mut self, k: &mut dyn Kernel) {
        self.look_at_exe_on(k, ExeOnLook::MountChange);
        match k.refresh_usr() {
            Ok(Some(why)) => {
                let now = k.wall_ms();
                self.raise_usr_identity(&why, now);
            }
            Ok(None) => {}
            Err(e) => eprintln!("sentineld: /usr re-resolve failed: {e}"),
        }
        // S5 §3.3: a home bind mounted, unmounted or replaced since.
        self.refresh_binds(k);
    }

    /// The ids of the loaded rules whose `match` or `except` names `path`
    /// in `exe_on`.
    fn rules_naming(&self, path: &str) -> Vec<String> {
        let names = |v: &Option<sentinel_rules::model::OneOrMany<String>>| {
            v.as_ref()
                .is_some_and(|v| v.to_vec().iter().any(|x| x == path))
        };
        self.rules
            .rules
            .iter()
            .filter(|r| names(&r.match_.exe_on) || names(&r.except.exe_on))
            .map(|r| r.id.clone())
            .collect()
    }

    /// The critical `exe-on-not-root` (S5 §3.1).
    pub fn raise_exe_on_not_root(&mut self, path: &str, rules: &[String], now_ms: u64) {
        let mut a = self.blank_alert(Builtin::ExeOnNotRoot, "critical", "alerted");
        a.ts = format_ts(now_ms);
        a.message = format!(
            "exe_on path {path} is not the root of a filesystem (a mount of one, or a btrfs \
             subvolume): its rules would cover the whole filesystem it is on, so they are left \
             out of the kernel tables"
        );
        a.event = serde_json::json!({ "on": "rules", "exe_on": path, "rules": rules });
        self.raise(a);
    }

    /// The low `exe-on-root-gone` (review F5): a path that was a filesystem
    /// root is none after a mount-table change. Its rules match nothing
    /// there -- never the filesystem it now sits on -- until it is a root
    /// again. Low, not medium: every clean shutdown unmounts `/tmp` before
    /// the daemon stops, and an alert on every reboot is fatigue.
    pub fn raise_exe_on_root_gone(&mut self, path: &str, rules: &[String], now_ms: u64) {
        let mut a = self.blank_alert(Builtin::ExeOnRootGone, "low", "alerted");
        a.ts = format_ts(now_ms);
        a.message = format!(
            "exe_on path {path} is no longer the root of a filesystem (it was unmounted, or its \
             subvolume removed): its rules match nothing there until it is one again"
        );
        a.event = serde_json::json!({ "on": "mount", "exe_on": path, "rules": rules });
        self.raise(a);
    }

    /// The critical `usr-identity` (S5 §3.1): the lockdown keeps comparing
    /// mount ids, which a namespace copy renews.
    pub fn raise_usr_identity(&mut self, why: &str, now_ms: u64) {
        let mut a = self.blank_alert(Builtin::UsrIdentity, "critical", "alerted");
        a.ts = format_ts(now_ms);
        a.message = format!(
            "the lockdown cannot trust /usr's filesystem identity ({why}); it allows exec only \
             from /usr's mount, as before S5 §3"
        );
        a.event = serde_json::json!({ "on": "start", "why": why });
        self.raise(a);
    }

    /// `GUARDED_BPF`-shaped maps that hold objects but that no Sentinel
    /// program uses were seen at start (S5 §1.2): a decoy that would have
    /// blocked a start had the daemon trusted a name. Medium: it blocked
    /// nothing.
    pub fn raise_decoys(&mut self, ids: &[u32], now_ms: u64) {
        if ids.is_empty() {
            return;
        }
        let mut a = self.blank_alert(Builtin::GuardDecoy, "medium", "alerted");
        a.ts = format_ts(now_ms);
        let list = ids
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        a.message = format!(
            "BPF map(s) {list} look like Sentinel's GUARDED_BPF but no Sentinel program uses \
             them: a decoy, ignored"
        );
        a.event = serde_json::json!({ "on": "start", "map_ids": ids });
        self.raise(a);
    }

    /// Report an increase in a ring's dropped-record counter (spec §4, §12;
    /// S5 §3.2: `COMMITS` has its own).
    ///
    /// The contexts of the next minutes miss what the lost records said (spec
    /// 2026-12-23 §3.3). And a process whose start was lost keeps the entry of
    /// the program before, its parent's after a fork: none is taken for the
    /// system's until `/proc` has said again what runs (§3.4).
    pub fn check_drops(&mut self, k: &mut dyn Kernel) {
        let now_ns = k.monotonic_ns();
        if let Ok(now) = k.drops() {
            if now > self.last_drops {
                let lost = now - self.last_drops;
                self.last_drops = now;
                // After the look at the count, which one more may have got into.
                self.dropped_ns = Some(k.monotonic_ns());
                self.context.lost(now_ns);
                self.raise_overflow("events", "events", lost, now, k.wall_ms());
            }
        }
        if let Ok(now) = k.commit_drops() {
            if now > self.last_commit_drops {
                let lost = now - self.last_commit_drops;
                self.last_commit_drops = now;
                self.context.lost(now_ns);
                self.table.distrust();
                self.refresh_due = true;
                self.raise_overflow("commits", "exec-commit records", lost, now, k.wall_ms());
            }
        }
        let rested = self
            .refreshed_ns
            .is_none_or(|at| now_ns.saturating_sub(at) >= REFRESH_EVERY_NS);
        if self.refresh_due && rested {
            self.table.refresh(&*self.procs);
            self.refresh_due = false;
            self.refreshed_ns = Some(now_ns);
        }
        self.sweep(now_ns);
        self.check_stuck(now_ns, k.wall_ms());
        let boot_ms = crate::loader::boottime_ns_now() / 1_000_000;
        self.tell_floods(boot_ms, &format_ts(k.wall_ms()));
    }

    /// End the entries of processes that are gone, though no record told of it:
    /// a user can bring that about, and dead entries would pile up. Gone is
    /// what `/proc` did not have at two looks in a row, once `EVENTS` is past
    /// the first of them: what the dead forked is known then, and marked. A
    /// commit says nothing about that, it is in a ring of its own.
    fn sweep(&mut self, now_ns: u64) {
        if now_ns.saturating_sub(self.swept_ns) < REFRESH_EVERY_NS {
            return;
        }
        self.swept_ns = now_ns;
        let there: std::collections::HashSet<u32> = self.procs.pids().into_iter().collect();
        // Without PID 1 it is no list of what runs.
        if !there.contains(&1) {
            return;
        }
        let mut gone = self.table.not_in(&there);
        if let Some((at, before)) = &self.gone {
            if self.events_ns <= *at {
                return;
            }
            gone.retain(|dead| {
                let again = before.contains(dead);
                if again {
                    self.table.retire(dead.0);
                }
                !again
            });
        }
        self.gone = Some((now_ns, gone.into_iter().collect()));
    }

    /// The high `kept-waiting` (spec §4): programs that never let go of what
    /// the kernel needs to answer a question about them have taken every
    /// thread that asks such questions. Nobody is asked now, and a rule that
    /// goes by a name may miss a program that is no program of `/usr/bin`.
    fn check_stuck(&mut self, now_ns: u64, now_ms: u64) {
        let Some(pids) = self.procs.stuck() else {
            self.stuck_since_ns = None;
            return;
        };
        let since = *self.stuck_since_ns.get_or_insert(now_ns);
        let told = |at: u64| now_ns.saturating_sub(at) < KEPT_WAITING_EVERY_NS;
        if now_ns.saturating_sub(since) < KEPT_WAITING_AFTER_NS
            || self.kept_waiting_ns.is_some_and(told)
        {
            return;
        }
        self.kept_waiting_ns = Some(now_ns);
        let programs: Vec<serde_json::Value> = pids
            .iter()
            .map(|pid| {
                let p = self.table.get_any(*pid);
                let exe = p.map(|p| p.exe.as_str()).unwrap_or_default();
                serde_json::json!({ "pid": pid, "exe": exe, "uid": p.map(|p| p.uid) })
            })
            .collect();
        let list: Vec<String> = pids.iter().map(u32::to_string).collect();
        let mut a = self.blank_alert(Builtin::KeptWaiting, "high", "alerted");
        a.ts = format_ts(now_ms);
        a.message = format!(
            "programs keep Sentinel waiting when it asks what they are, so many that it can ask \
             about no other: pid {}",
            list.join(", ")
        );
        a.event = serde_json::json!({ "on": "sensor", "programs": programs });
        self.raise(a);
    }

    fn raise_overflow(&mut self, ring: &str, what: &str, lost: u64, total: u64, now_ms: u64) {
        let mut a = self.blank_alert(Builtin::SensorOverflow, "high", "alerted");
        a.ts = format_ts(now_ms);
        a.message = format!(
            "up to {lost} {what} lost: the ring buffer was full, or the kernel skipped a hook"
        );
        a.event = serde_json::json!({
            "on": "sensor",
            "ring": ring,
            "dropped": lost,
            "total": total,
        });
        self.raise(a);
    }

    /// Whether thread `tid`'s refusal on the mount whose root is `root`, at
    /// `ts_ns`, repeats one reported less than 1 ms before (S5 §3.3).
    fn repeated_refusal(
        &mut self,
        tid: u32,
        root: sentinel_common::wire::FileId,
        ts_ns: u64,
    ) -> bool {
        const SAME_REFUSAL_NS: u64 = 1_000_000;
        if self.refusals.len() > 256 {
            self.refusals
                .retain(|_, t| ts_ns.saturating_sub(*t) < SAME_REFUSAL_NS);
        }
        let prev = self.refusals.insert((tid, root), ts_ns);
        prev.is_some_and(|t| ts_ns.saturating_sub(t) < SAME_REFUSAL_NS)
    }

    /// Which home binds are in place, by identity (S5 §3.3): at start, on
    /// `LoadGeneration` and on every mount-table change.
    pub fn refresh_binds(&mut self, k: &mut dyn Kernel) {
        let targets = self.binds.targets();
        if targets.is_empty() {
            return;
        }
        match k.refresh_home_binds(&targets) {
            Ok(found) => {
                if found.len() != self.binds.in_place() {
                    eprintln!(
                        "sentineld: {} of {} home binds in place, watched by identity",
                        found.len(),
                        targets.len()
                    );
                }
                self.binds.set_ids(found);
            }
            Err(e) => eprintln!("sentineld: home binds: {e}"),
        }
    }

    fn action_name(a: Action) -> &'static str {
        match a {
            Action::Alert => "alert",
            Action::Deny => "deny",
            Action::Freeze => "freeze",
            Action::Kill => "kill",
        }
    }

    /// The ancestor chain for an alert, taken from the chain the event
    /// resolved against so a tombstoned ancestor keeps its place in it.
    fn ancestor_refs(&self, r: &Resolved) -> Vec<ProcRef> {
        r.ancestor_pids
            .iter()
            .zip(&r.ancestors)
            .map(|(pid, exe)| {
                self.proc_ref(*pid).unwrap_or(ProcRef {
                    pid: *pid,
                    exe: exe.clone(),
                    ..ProcRef::default()
                })
            })
            .collect()
    }

    /// When the process `r` is about started (spec 2026-12-23 §3.6), in
    /// `CLOCK_BOOTTIME` ns; 0 when it cannot be read. One that started after
    /// the event is another process, given the pid since (code scanning alert
    /// #54); a suspend in between only makes the bound later.
    fn started_ns(&self, r: &Resolved, k: &dyn Kernel) -> u64 {
        let to_boot = k.boottime_ns().saturating_sub(k.monotonic_ns());
        self.procs
            .start_boot_ns(r.pid)
            .filter(|start| *start <= r.ts_ns.saturating_add(to_boot))
            .unwrap_or(0)
    }

    /// Put into `a` who `r` is about -- a process that started at `started_ns`
    /// ([`Daemon::started_ns`]) -- and what is above it.
    fn tell(&self, a: &mut Alert, r: &Resolved, started_ns: u64) {
        a.process = Some(ProcRef {
            started_ns,
            ..self.process_ref(r)
        });
        a.ancestors = self.ancestor_refs(r);
    }

    /// Build the alert for one decision on one resolved event.
    fn alert_for(
        &self,
        r: &Resolved,
        d: &Decision,
        outcome: Outcome,
        now_ms: u64,
        started_ns: u64,
    ) -> Alert {
        let severity = if outcome == Outcome::Failed {
            // A failed action is critical regardless of the rule (spec §6).
            "critical".to_string()
        } else {
            d.severity.clone()
        };
        let mut a = Alert {
            id: ulid::Ulid::generate().to_string(),
            ts: format_ts(now_ms),
            boot: self.boot.clone(),
            rule: d.rule_id.clone(),
            desc: d.desc.clone(),
            severity,
            action: Self::action_name(d.action).to_string(),
            mode: match d.mode {
                sentinel_common::event::Mode::Enforce => "enforce",
                sentinel_common::event::Mode::Audit => "audit",
            }
            .to_string(),
            outcome: outcome.as_str().to_string(),
            event: r.detail.clone(),
            ..Alert::default()
        };
        self.tell(&mut a, r, started_ns);
        a
    }

    /// The whole hot path for one raw event.
    pub fn on_event(&mut self, ev: &RawEvent, k: &mut dyn Kernel) {
        self.on_event_with(ev, k, &mut Vec::new);
    }

    /// [`Daemon::on_event`], with `ahead`: the forks queued behind this event
    /// in the ring, for an action it takes (code scanning alert #81).
    pub fn on_event_with(
        &mut self,
        ev: &RawEvent,
        k: &mut dyn Kernel,
        ahead: &mut dyn FnMut() -> Vec<action::Fork>,
    ) {
        let now_ms = k.wall_ms();
        self.last_wall_ms = now_ms;

        // 1. Table upkeep. An event whose kind does not decode is dropped
        //    right here: `Resolved::from_raw` would refuse it anyway, and
        //    nothing below may run on a record we cannot read.
        let Some(kind) = EventKind::from_u8(ev.hdr.kind) else {
            return;
        };
        // S5 §3.3: one refused write can be refused twice on its way -- an
        // open's lookup of an uncached name (mnt_want_write), then its file
        // (vfs_open) -- and both fexits report it: a thread's second record
        // for the same mount within 1 ms is the same refusal.
        if kind == EventKind::WriteRefused {
            // SAFETY: the kernel wrote the open variant for this kind.
            let root = unsafe { ev.payload.open }.mount_root;
            if root.is_set() && self.repeated_refusal(ev.hdr.tid, root, ev.hdr.ts_ns) {
                return;
            }
        }
        // An exec changes the table at its commit (S5 §3.2), never here.
        if kind == EventKind::Fork {
            // SAFETY: the kernel wrote the proc_ variant for a fork.
            let p = unsafe { ev.payload.proc_ };
            self.table.on_fork_at(ev.hdr.pid, p.child_pid, ev.hdr.ts_ns);
        }

        // 2. Resolve.
        let Some(r) = ({
            let src = &*self.procs;
            Resolved::from_raw(ev, &self.table, src, &self.binds)
        }) else {
            return;
        };

        self.check_journald(r.pid);

        // 3. Self-guard (S5 §1). The kernel marks a refusal (and a reported
        //    mount) with a reason; that is an alert of its own, whatever the
        //    rules say about the event.
        let guard = GuardReason::from_u8(ev.hdr.guard);
        if let Some(reason) = guard {
            let refused = ev.hdr.kverdict == KVerdict::Denied as u8;
            self.raise_guard(&r, reason, refused, now_ms, k);
        }

        // 4. Detectors.
        if r.kind == EventKind::Connect {
            if let Some((dest, port)) = r.net.clone() {
                // By the kernel's stamps: a backlog is handled in a burst.
                let at_ms = r.ts_ns / 1_000_000;
                if let Some(hit) = self.detectors.on_connect(&r.exe, &dest, port, at_ms) {
                    self.raise_detector(hit, &r, now_ms, k, ahead);
                }
            }
        }

        // 5. Decisions: the kernel's own match first, named by the rules
        //    that judged it (S5 §1.6), then the user rules.
        let protected = self.policy.is_protected_event(&r);
        let mut decisions: Vec<Decision> = self
            .kernel_rules
            .decide(&r, protected)
            .into_iter()
            .collect();
        decisions.extend(self.rules.decide(&r, &self.policy, now_ms));
        self.kernel_rules.drained(r.ts_ns);
        for d in decisions {
            self.apply(&r, d, now_ms, k, ahead);
        }

        // 6. For the alerts to come: an alert's context is what came before.
        self.context.record(&r, guard);

        // 7. An exit is processed last, so the alert above still saw the pid.
        if kind == EventKind::Exit {
            self.table.on_exit_at(ev.hdr.pid, ev.hdr.ts_ns);
        }
    }

    /// An exec that happened (S5 §3.2): the table learns the image and argv
    /// from the record, and the user exec rules run on it -- once per exec,
    /// for a program that has exited by now too. No kernel decision: the
    /// check record carries those. A commit handled after its pid's exit
    /// (`table::MAX_RECENT_EXITS`) raises its alerts and leaves no entry.
    pub fn on_commit(&mut self, c: &sentinel_common::wire::ExecCommit, k: &mut dyn Kernel) {
        self.on_commit_with(c, k, &mut Vec::new);
    }

    /// [`Daemon::on_commit`], with `ahead`: the forks queued behind this
    /// commit, for an action it takes (code scanning alert #81).
    pub fn on_commit_with(
        &mut self,
        c: &sentinel_common::wire::ExecCommit,
        k: &mut dyn Kernel,
        ahead: &mut dyn FnMut() -> Vec<action::Fork>,
    ) {
        let now_ms = k.wall_ms();
        self.last_wall_ms = now_ms;
        // The executable is resolved against what the table holds for the
        // pid before this exec (`/proc/self/exe` re-runs it).
        let (exe, resolved, before, exited) = {
            let src = &*self.procs;
            let before = self
                .table
                .get_any(c.hdr.pid)
                .map(|p| (p.exe.clone(), p.system));
            let prev = before.as_ref().map(|(exe, _)| exe.as_str());
            let (exe, resolved) = crate::resolve::commit_exe(c, src, prev);
            let system = crate::resolve::commit_is_system(c, &exe, resolved);
            let argv = crate::resolve::commit_argv(c);
            let exited = self.table.on_commit(
                c.hdr.pid,
                c.hdr.ppid,
                src,
                (!exe.is_empty()).then_some((exe.as_str(), system)),
                &argv,
                c.hdr.ts_ns,
            );
            (exe, resolved, before, exited)
        };
        let before = before.as_ref().map(|(exe, system)| (exe.as_str(), *system));
        let r = Resolved::from_commit_with(c, &exe, resolved, before, &self.table);
        self.check_journald(r.pid);
        let decisions = self.rules.decide(&r, &self.policy, now_ms);
        for d in decisions {
            self.apply(&r, d, now_ms, k, ahead);
        }
        self.context.record(&r, None);
        if exited {
            self.table.retire(r.pid);
        }
    }

    /// Before anything is decided on an event of `pid`: if it is journald's
    /// pid and the journald process found at start no longer holds it, the
    /// policy forgets the pid (code scanning alert #96). Otherwise a root
    /// process could kill journald and take the freed pid (`clone3` with
    /// `set_tid`) to run past every freeze and kill rule. A start that
    /// cannot be read means journald is gone.
    fn check_journald(&mut self, pid: u32) {
        let Some(j) = self.policy.journald() else {
            return;
        };
        if j.pid == pid && self.procs.start_boot_ns(pid) != Some(j.start_ns) {
            self.policy.forget_journald();
            eprintln!(
                "sentineld: warning: systemd-journald (pid {pid}) is gone; its pid is no longer protected"
            );
        }
    }

    /// One ring record, by the ring it came from.
    pub fn on_record(&mut self, r: &crate::Record, k: &mut dyn Kernel) {
        self.on_record_with(r, k, &mut Vec::new);
    }

    /// [`Daemon::on_record`], with `ahead`: the forks the drain finds queued
    /// behind `r` in the ring when an action asks (code scanning alert #81).
    pub fn on_record_with(
        &mut self,
        r: &crate::Record,
        k: &mut dyn Kernel,
        ahead: &mut dyn FnMut() -> Vec<action::Fork>,
    ) {
        let ts_ns = match r {
            crate::Record::Event(ev) => {
                self.on_event_with(ev, k, ahead);
                self.events_ns = self.events_ns.max(ev.hdr.ts_ns);
                ev.hdr.ts_ns
            }
            crate::Record::Commit(c) => {
                self.on_commit_with(c, k, ahead);
                c.hdr.ts_ns
            }
        };
        self.handled_ns = self.handled_ns.max(ts_ns);
        self.look_after_quarantines(k, ahead, false);
    }

    /// Take `r`'s process tree, under the brake, naming the quarantine after
    /// `id`. `ahead` gives the forks queued behind the event, which the table
    /// has not seen yet (code scanning alert #81).
    fn act(
        &mut self,
        id: &str,
        r: &Resolved,
        kill: bool,
        now_ms: u64,
        k: &mut dyn Kernel,
        ahead: &mut dyn FnMut() -> Vec<action::Fork>,
    ) -> (Outcome, String, Option<action::Quarantine>) {
        if self.brake.trip(now_ms) {
            if self.brake.just_engaged() {
                let mut a = self.blank_alert(Builtin::StormBrake, "critical", "alerted");
                a.ts = format_ts(now_ms);
                a.message = format!(
                    "storm brake engaged: more than {} automatic actions in a minute",
                    self.config.storm_brake
                );
                self.raise(a);
            }
            return (Outcome::Braked, String::new(), None);
        }
        let src = &*self.procs;
        // The event's time on CLOCK_BOOTTIME, which a process's start is read
        // on. The offset is today's, so a suspend since the event only makes
        // this later: never a process of the event's tree left out. The
        // queued forks' stamps move the same way.
        let to_boot = k.boottime_ns().saturating_sub(k.monotonic_ns());
        let root_ns = self.table.began(r.pid);
        let on = action::Trigger {
            pid: r.pid,
            born_by_ns: r.ts_ns.saturating_add(to_boot),
            cgroup_id: r.cgroup_id,
            drops: self.drops_by(root_ns),
            event_ns: r.ts_ns.saturating_add(to_boot),
            to_boot,
            uid: Some(r.uid),
            root_ns,
            take_for: self.take_for(),
            // CLOCK_BOOTTIME is never behind the stamps' clock, so the stamp
            // itself is no later than the start on it.
            root_boot_ns: src.start_boot_ns(r.pid).unwrap_or(u64::MAX).min(root_ns),
        };
        let mut ahead_boot = || on_boottime(ahead(), to_boot);
        let start = k.monotonic_ns();
        let taken = action::freeze_with(k, &self.table, src, id, on, kill, &mut ahead_boot);
        let done = k.monotonic_ns();
        let pause = LOOK_AGAIN_NS.max(done.saturating_sub(start).saturating_mul(3));
        self.next_try_ns = self.next_try_ns.max(done.saturating_add(pause));
        // It has its own limit, and is no standstill: more may follow.
        if let Some(progress) = &self.progress {
            progress.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        match taken {
            // What may run on is not frozen, whatever the quarantine holds.
            Ok(q) if q.leaky => (Outcome::Failed, LEAKY.to_string(), Some(q)),
            Ok(q) => {
                let outcome = if q.killed {
                    Outcome::Killed
                } else {
                    Outcome::Frozen
                };
                let mut said: Vec<String> = unsure(&q).into_iter().collect();
                if kill && !q.killed {
                    said.push("so nothing was killed".to_string());
                }
                let message = said.join("; ");
                (outcome, message, Some(q))
            }
            Err(e) => (Outcome::Failed, e.to_string(), None),
        }
    }

    /// Run a decision's action, then store and emit its alert.
    fn apply(
        &mut self,
        r: &Resolved,
        d: Decision,
        now_ms: u64,
        k: &mut dyn Kernel,
        ahead: &mut dyn FnMut() -> Vec<action::Fork>,
    ) {
        let mut outcome = d.outcome;
        let mut message = String::new();
        let mut quarantine = None;
        // The alert id names the quarantine cgroup, so it is minted up front.
        let id = ulid::Ulid::generate().to_string();
        // Before the action, which may leave no process to read it from.
        let started_ns = self.started_ns(r, k);

        if d.acts() {
            let (o, m, q) = self.act(&id, r, d.outcome == Outcome::Killed, now_ms, k, ahead);
            outcome = o;
            message = m;
            quarantine = q;
        }

        let mut a = self.alert_for(r, &d, outcome, now_ms, started_ns);
        a.message = message;
        if d.rule_id == PREVIOUS_GENERATION && a.message.is_empty() {
            // No rule to look up: say which set and position the kernel named.
            a.message = d.desc.clone();
        }
        if quarantine.is_some() {
            // Keep the alert id and the cgroup name in step.
            a.id = id;
        }
        self.raise_about(a, r);
        if let Some(q) = quarantine {
            self.add_quarantine(q, k);
        }
    }

    /// A detector hit becomes an alert the same way a rule hit does.
    fn raise_detector(
        &mut self,
        hit: crate::engine::DetectorHit,
        r: &Resolved,
        now_ms: u64,
        k: &mut dyn Kernel,
        ahead: &mut dyn FnMut() -> Vec<action::Fork>,
    ) {
        let mut outcome = match hit.action {
            Action::Alert => Outcome::Alerted,
            Action::Freeze => Outcome::Frozen,
            Action::Kill => Outcome::Killed,
            // `config::validate` rejects deny for a detector (§5.4).
            Action::Deny => Outcome::Alerted,
        };
        let mut message = String::new();
        let mut quarantine = None;
        let id = ulid::Ulid::generate().to_string();
        let started_ns = self.started_ns(r, k);

        if matches!(outcome, Outcome::Frozen | Outcome::Killed) {
            if self.policy.is_protected_event(r) {
                outcome = Outcome::Suppressed;
            } else {
                let (o, m, q) = self.act(&id, r, outcome == Outcome::Killed, now_ms, k, ahead);
                outcome = o;
                message = m;
                quarantine = q;
            }
        }

        // A failed action is critical, as in `alert_for`.
        let severity = match outcome {
            Outcome::Failed => "critical",
            _ => &hit.severity,
        };
        let mut a = self.blank_alert(hit.rule, severity, outcome.as_str());
        a.ts = format_ts(now_ms);
        a.action = Self::action_name(hit.action).to_string();
        a.message = message;
        a.event = hit.event;
        self.tell(&mut a, r, started_ns);
        if quarantine.is_some() {
            a.id = id;
        }
        self.raise_about(a, r);
        if let Some(q) = quarantine {
            self.add_quarantine(q, k);
        }
    }
}

/// A quarantine taken a short while ago ([`Daemon::look_after_quarantines`]).
/// Its times are on `CLOCK_MONOTONIC`, as the records' stamps.
struct Fresh {
    id: String,
    /// The mark of its tree in the table.
    tree: u64,
    frozen_ns: u64,
    /// When the last try was done, the freeze itself or a later one.
    tried_ns: u64,
    /// When to look next.
    next_ns: u64,
    /// Since when something is known to run on.
    found_ns: Option<u64>,
    /// The tries since it last held.
    tries: u32,
    /// Something ran on, and no look has found yet that nothing does.
    open: bool,
    /// That was told by a critical alert.
    told: bool,
    /// The tries since then that found something, or prove nothing.
    vain: u32,
    /// Those that had ended by the last try that proves nothing was left
    /// ([`action::Retaken`]), with when they were forked.
    settled: std::collections::HashSet<(u32, u64)>,
    on: Option<action::Trigger>,
}

/// How long a quarantine is looked after.
const LOOK_AFTER_NS: u64 = 60_000_000_000;
/// How long until the next look; more after a try.
const LOOK_AGAIN_NS: u64 = 100_000_000;
/// How many tries in vain are a critical alert.
const TELL_AFTER: u32 = 3;
/// How long what runs on may wait for its turn before it is told of.
const TELL_WAITING_NS: u64 = 1_000_000_000;
/// Why a quarantine may not hold all of its tree.
const LEAKY: &str = "the computer was too slow to hold the program still: part of it may run on";

/// What became of a part of a tree that ran on after its freeze.
enum Escape<'a> {
    /// A later look found nothing that runs.
    Held,
    /// It could not be taken so far.
    Tried(&'a str),
    /// Nor in all of [`LOOK_AFTER_NS`].
    GaveUp,
}

/// What there is to say of the processes in `q` that no record explains.
fn unsure(q: &action::Quarantine) -> Option<String> {
    (!q.unsure.is_empty()).then(|| {
        let mut pids: Vec<String> = q.unsure.iter().take(16).map(u32::to_string).collect();
        if q.unsure.len() > pids.len() {
            pids.push("...".to_string());
        }
        format!(
            "no record says who started {} of the frozen processes ({}): they may \
             have nothing to do with this",
            q.unsure.len(),
            pids.join(", ")
        )
    })
}

/// `forks` with their stamps on `CLOCK_BOOTTIME`, `to_boot` ahead of theirs.
fn on_boottime(forks: Vec<action::Fork>, to_boot: u64) -> Vec<action::Fork> {
    let on_boot = |f: action::Fork| action::Fork {
        ts_ns: f.ts_ns.saturating_add(to_boot),
        ..f
    };
    forks.into_iter().map(on_boot).collect()
}

/// How much of an alert is stored.
enum Kept {
    Whole,
    /// See [`crate::room::shorten`].
    Short,
    Not,
}

/// Where `aios apply` writes the booted generation's metadata.
pub const GENERATION_FILE: &str = "/etc/aios/generation.toml";

/// The generation name out of the text of `generation.toml`, in the form
/// `aios apply` sends with `LoadGeneration` (`gen-0007`: the `id` field,
/// zero-padded to four digits like the CLI's `GenId`). Only `id` is read;
/// the file is the CLI's and the rest of it is none of the daemon's business.
pub fn parse_generation(text: &str) -> Result<String, String> {
    #[derive(serde::Deserialize)]
    struct Meta {
        id: u32,
    }
    let m: Meta = toml::from_str(text).map_err(|e| e.to_string())?;
    if m.id == 0 || m.id > 9999 {
        return Err(format!("generation id {} out of range", m.id));
    }
    Ok(format!("gen-{:04}", m.id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::FakeKernel;
    use crate::proc::{FakeProc, Proc};
    use crate::report::FakeSink;
    use sentinel_common::wire::{EventHeader, EventPayload, ExecPayload, NetPayload, ProcPayload};

    const PACK: &str = r#"
[[rule]]
id = "ld-preload"
on = "exec"
severity = "medium"
action = "alert"
match = { env_ld = true }

[[rule]]
id = "reverse-shell"
desc = "a shell on a socket"
on = "exec"
severity = "high"
action = "freeze"
match = { exe = ["/usr/bin/bash"], stdio_socket = true }
"#;

    /// journald as the daemon found it at start: pid 9, started at 1 µs.
    const JOURNALD: crate::engine::Journald = crate::engine::Journald {
        pid: 9,
        start_ns: 1_000,
    };

    fn p(pid: u32, ppid: u32, exe: &str) -> Proc {
        Proc {
            pid,
            ppid,
            exe: exe.to_string(),
            argv: format!("{exe} -i"),
            uid: 1000,
            unit: "session-2.scope".to_string(),
            system_unit: true,
            cgroup_id: 77,
            ..Proc::default()
        }
    }

    /// A daemon over fakes, with the two-rule pack above.
    fn daemon(dir: &std::path::Path) -> (Daemon, Box<FakeKernel>) {
        let pack = dir.join("rules");
        std::fs::create_dir_all(&pack).unwrap();
        std::fs::write(pack.join("p.toml"), PACK).unwrap();
        let rules = sentinel_rules::load_dir(&pack).unwrap();
        let rs = crate::engine::RuleSet::compile(rules).unwrap();

        let mut src = FakeProc::default();
        src.add(p(1, 0, "/usr/lib/systemd/systemd"));
        src.add(p(200, 1, "/usr/bin/bash"));
        // 201 is the child some tests fork from 200. It has no /proc entry of
        // its own on purpose, so the table keeps the image it inherited.

        let mut k = FakeKernel::default();
        for pid in [1u32, 200, 201] {
            k.pid_cgroups
                .insert(pid, "/user.slice/session-2.scope".to_string());
        }

        let cfg = sentinel_rules::config::SentinelConfig::default();
        let mut d = Daemon::new(
            rs,
            cfg,
            Box::new(src),
            Box::new(FakeSink::default()),
            crate::alert::Store::open(&dir.join("alerts")).unwrap(),
            crate::engine::Policy::new(7, Some(JOURNALD), vec![]),
            crate::resolve::HomeBinds::default(),
        );
        d.seed_table();
        (d, Box::new(k))
    }

    /// Spec §10.1: `WatchAlerts` streams new alerts -- every alert raised reaches
    /// a subscriber.
    #[test]
    fn a_raised_alert_reaches_a_watch_subscriber() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        let hub = d.watch.clone();
        let sub = hub.subscribe(false).unwrap();
        let a = d.blank_alert(Builtin::StoreRecovered, "critical", "alerted");
        let id = d.raise(a);
        assert_eq!(sub.rx.try_recv().expect("the subscriber got it").id, id);
    }

    /// A sink whose records the test keeps a hold of.
    #[derive(Default, Clone)]
    struct Told(std::sync::Arc<std::sync::Mutex<FakeSink>>);

    impl Sink for Told {
        fn emit(&mut self, a: &Alert) {
            self.0.lock().unwrap().emit(a);
        }
    }

    /// Spec 2026-12-23 alert grouping §3.1, §5: all of them are stored, sealed and handed to
    /// watchers, each with its number; the terminals are told once.
    #[test]
    fn an_alert_that_comes_again_is_marked_and_told_once() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        let told = Told::default();
        d.sink = Box::new(told.clone());
        let hub = d.watch.clone();
        let sub = hub.subscribe(false).unwrap();
        let refused = |reason, ms: u64| {
            let mut ev = guard_event(EventKind::Bpf, 200, reason, true);
            ev.hdr.ts_ns = ms * 1_000_000;
            ev
        };
        d.on_event(&refused(GuardReason::BpfLoad, 1), k.as_mut());
        d.on_event(&connect_at(200, 2), k.as_mut());
        d.on_event(&refused(GuardReason::BpfLoad, 3), k.as_mut());
        d.on_event(&refused(GuardReason::BpfLoad, 4), k.as_mut());
        d.on_event(&refused(GuardReason::BpfFd, 5), k.as_mut());

        let view = d.read_view();
        assert_eq!(view.chain, Ok(4));
        let first = view.alerts[0].id.clone();
        let marks: Vec<(&str, u64)> = view
            .alerts
            .iter()
            .map(|a| (a.repeat_of.as_str(), a.repeat))
            .collect();
        assert_eq!(marks, [("", 0), (&*first, 2), (&*first, 3), ("", 0)]);
        assert_eq!(
            view.alerts[1].context.len(),
            view.alerts[0].context.len() + 2,
            "a repeat has a context of its own: the first one and the connection"
        );
        let watched: Vec<u64> = sub.rx.try_iter().map(|a| a.repeat).collect();
        assert_eq!(watched, [0, 2, 3, 0]);
        let told = told.0.lock().unwrap();
        assert_eq!(told.journal.len(), 4);
        assert_eq!(told.tty.len(), 2, "{:?}", told.tty);
        assert!(told.tty[0].ends_with(&first));
    }

    /// Spec 2026-12-23 alert grouping §4, §5: what is not stored is told nowhere, and the log
    /// stays whole.
    #[test]
    fn a_flood_leaves_the_log_and_the_journal_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        let told = Told::default();
        d.sink = Box::new(told.clone());
        let load = guard_event(EventKind::Bpf, 200, GuardReason::BpfLoad, true);
        for _ in 0..1_000 {
            d.on_event(&load, k.as_mut());
        }
        let numbers: Vec<u64> = d
            .store
            .read_all()
            .unwrap()
            .iter()
            .map(|a| a.repeat)
            .collect();
        assert_eq!(numbers.len(), 103);
        assert_eq!(numbers[99..], [100, 200, 400, 800]);
        assert_eq!(d.store.verify().unwrap(), 103);
        assert_eq!(told.0.lock().unwrap().journal.len(), 103);
        assert_eq!(d.recent.len(), 103);
        // Nothing else is held back.
        d.on_event(
            &guard_event(EventKind::Signal, 200, GuardReason::Signal, true),
            k.as_mut(),
        );
        assert_eq!(newest(&d, "self-guard").event["guard"], "signal");
    }

    /// Spec 2026-12-24 log room: alerts that all differ take no more of the log than their kind
    /// may. One alert tells of it; other kinds, and what Sentinel acts on, are stored as ever.
    #[test]
    fn alerts_that_all_differ_use_up_their_own_room_only() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        let told = Told::default();
        d.sink = Box::new(told.clone());
        d.room.at_once = 50_000;
        let alert = |d: &Daemon, rule: &str, outcome: &str, n: u32| {
            let mut a = d.blank_alert(Builtin::SelfGuard, "critical", outcome);
            a.rule = rule.into();
            a.ts = "T".into();
            a.process = Some(crate::alert::ProcRef {
                pid: n,
                exe: format!("/tmp/{n}"),
                argv: "x".repeat(1000),
                uid: 1000,
                ..Default::default()
            });
            a
        };
        for n in 0..500 {
            d.raise(alert(&d, "exec-memfd", "denied", n));
        }
        d.raise(alert(&d, "exec-memfd", "frozen", 600));
        d.raise(alert(&d, "ptrace-other", "alerted", 601));
        let all = d.store.read_all().unwrap();
        let of = |rule: &str| all.iter().filter(|a| a.rule == rule).collect::<Vec<_>>();
        let flood = of("alert-flood");
        assert_eq!(flood.len(), 1);
        assert_eq!(flood[0].event["rule"], "exec-memfd");
        let denied = of("exec-memfd")
            .iter()
            .filter(|a| a.outcome == "denied")
            .count();
        assert!((25..60).contains(&denied), "{denied}");
        // The program whose alert was the first without room, which no other has.
        assert_eq!(flood[0].process.as_ref().unwrap().pid, denied as u32);
        let frozen = of("exec-memfd")
            .into_iter()
            .find(|a| a.outcome == "frozen")
            .unwrap();
        assert!(frozen.process.as_ref().unwrap().argv.ends_with("x…"));
        assert_eq!(
            of("ptrace-other")[0].process.as_ref().unwrap().argv.len(),
            1000
        );
        assert_eq!(d.store.verify().unwrap(), all.len());
        assert_eq!(told.0.lock().unwrap().journal.len(), all.len());
    }

    /// An alert that was only counted is no first: once there is room, the next like it is told.
    /// And a flood that went on is told of without another alert of its kind.
    #[test]
    fn what_was_left_out_is_told_later() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        d.room.at_once = 0;
        let load = guard_event(EventKind::Bpf, 200, GuardReason::BpfLoad, true);
        d.on_event(&load, k.as_mut());
        d.room = crate::room::Room::default();
        d.on_event(&load, k.as_mut());
        assert_eq!(newest(&d, "self-guard").repeat, 0);

        let a = newest(&d, "self-guard").clone();
        d.room.leave_out(&a, 0);
        d.check_drops(k.as_mut());
        let floods = d.store.read_all().unwrap();
        let floods = floods.iter().filter(|a| a.rule == "alert-flood");
        assert_eq!(floods.count(), 2);
    }

    /// The room is that of the user the kernel names: the table keeps an older one, or, when a
    /// start was lost, root.
    #[test]
    fn an_alert_goes_by_the_user_the_kernel_names() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        for uid in [0, 1000] {
            let mut ev = guard_event(EventKind::Signal, 200, GuardReason::Signal, true);
            ev.hdr.uid = uid;
            d.on_event(&ev, k.as_mut());
            let a = newest(&d, "self-guard");
            assert_eq!(a.process.as_ref().unwrap().uid, uid);
        }
    }

    /// One alert takes 64 KiB at most, and a repeat that was left out ends its group: the first
    /// one's page would not know of it.
    #[test]
    fn a_giant_is_cut_and_a_repeat_left_out_ends_its_group() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        let mut a = d.blank_alert(Builtin::SelfGuard, "critical", "denied");
        a.process = Some(crate::alert::ProcRef {
            pid: 1,
            exe: "/x".into(),
            argv: "\u{1}".repeat(1 << 20),
            ..Default::default()
        });
        let again = |d: &mut Daemon| {
            let id = ulid::Ulid::generate().to_string();
            d.raise(Alert { id, ..a.clone() });
        };
        again(&mut d);
        assert!(d.store.appended < 5_000 && newest(&d, "self-guard").shortened);
        let room = std::mem::take(&mut d.room);
        d.room.at_once = 0;
        again(&mut d);
        d.room = room;
        again(&mut d);
        assert_eq!(newest(&d, "self-guard").repeat, 0);
    }

    /// Spec 2026-12-23 alert grouping §3.4: with no log to look into, a terminal is told each
    /// time.
    #[test]
    fn an_alert_the_store_refused_has_no_repeats() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        let told = Told::default();
        d.sink = Box::new(told.clone());
        let load = guard_event(EventKind::Bpf, 200, GuardReason::BpfLoad, true);
        d.on_event(&load, k.as_mut());
        std::fs::remove_dir_all(tmp.path().join("alerts")).unwrap();
        for _ in 0..3 {
            d.on_event(&load, k.as_mut());
        }
        assert!(d.store_failing.is_some());
        let told = told.0.lock().unwrap();
        // They repeat one that was stored, and that the terminals were told of.
        assert_eq!(told.journal.len(), 4);
        assert_eq!(told.tty.len(), 1, "{:?}", told.tty);
        drop(told);
        // A new one that is refused is a first, and so is the one after it.
        let told = Told::default();
        d.sink = Box::new(told.clone());
        let signal = guard_event(EventKind::Signal, 200, GuardReason::Signal, true);
        for _ in 0..3 {
            d.on_event(&signal, k.as_mut());
        }
        assert_eq!(told.0.lock().unwrap().tty.len(), 3);
    }

    /// Spec 2026-12-23 alert grouping §3.3: a shell that should have been frozen and was not runs
    /// on. Each is told, however many went before it.
    #[test]
    fn a_shell_the_brake_let_go_is_never_a_repeat() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        d.brake = StormBrake::new(0);
        let told = Told::default();
        d.sink = Box::new(told.clone());
        for _ in 0..120 {
            let c = crate::resolve::test_commit(200, "/usr/bin/bash", b"", true);
            d.on_commit(&c, k.as_mut());
        }
        let shells = count_rule(&d, "reverse-shell");
        assert_eq!(shells.len(), 120);
        assert!(shells
            .iter()
            .all(|a| a.outcome == "braked" && a.repeat == 0));
        let told = told.0.lock().unwrap();
        let lines = told.tty.iter().filter(|l| l.contains("reverse-shell"));
        assert_eq!(lines.count(), 120);
    }

    fn exec_event(pid: u32) -> RawEvent {
        let mut h: EventHeader = unsafe { std::mem::zeroed() };
        h.kind = EventKind::Exec as u8;
        h.pid = pid;
        h.ppid = 1;
        h.uid = 1000;
        h.matched_rule = -1;
        RawEvent {
            hdr: h,
            payload: EventPayload {
                exec: ExecPayload {
                    exe: [0; 256],
                    argv: [0; 256],
                    exe_len: 0,
                    argv_len: 0,
                    mnt_id: 0,
                    fs: sentinel_common::wire::FsId::NONE,
                },
            },
        }
    }

    /// pid's exec commit: bash with LD_PRELOAD from /tmp in its environment
    /// and stdio on a TCP socket, which the two-rule pack turns into
    /// ld-preload and reverse-shell.
    fn commit_event(pid: u32) -> sentinel_common::wire::ExecCommit {
        crate::resolve::test_commit(pid, "/usr/bin/bash", b"LD_PRELOAD=/tmp/x.so\0", true)
    }

    /// An event of `pid`, `ms` after the boot.
    fn event_at(kind: EventKind, pid: u32, ms: u64) -> RawEvent {
        // SAFETY: plain data; all-zero is a valid value.
        let mut ev: RawEvent = unsafe { std::mem::zeroed() };
        ev.hdr.kind = kind as u8;
        ev.hdr.pid = pid;
        ev.hdr.uid = 1000;
        ev.hdr.matched_rule = -1;
        ev.hdr.ts_ns = ms * 1_000_000;
        ev
    }

    fn connect_at(pid: u32, ms: u64) -> RawEvent {
        let mut ev = event_at(EventKind::Connect, pid, ms);
        ev.payload.net = NetPayload {
            family: 2,
            proto: 6,
            addr: [203, 0, 113, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            port: 4444,
            _pad: 0,
        };
        ev
    }

    /// The newest alert `rule` raised.
    fn newest(d: &Daemon, rule: &str) -> Alert {
        d.store
            .read_all()
            .unwrap()
            .into_iter()
            .rfind(|a| a.rule == rule)
            .unwrap_or_else(|| panic!("no {rule} alert"))
    }

    /// A bash (200) starts /home/u/x (300) 1.1 s after the boot. It connects out at 2.3 s, and
    /// at 3.2 s it becomes a bash whose input and output are that connection.
    fn reverse_shell(d: &mut Daemon, k: &mut FakeKernel) -> Alert {
        k.pid_cgroups
            .insert(300, "/user.slice/session-2.scope".to_string());
        let mut fork = event_at(EventKind::Fork, 200, 1_000);
        fork.payload.proc_ = ProcPayload {
            child_pid: 300,
            exit_code: 0,
        };
        d.on_event(&fork, k);
        let mut c = crate::resolve::test_commit(300, "/home/u/x", b"", false);
        c.hdr.ts_ns = 1_100_000_000;
        d.on_commit(&c, k);
        d.on_event(&connect_at(300, 2_300), k);
        let mut c = crate::resolve::test_commit(300, "/usr/bin/bash", b"", true);
        c.hdr.ts_ns = 3_200_000_000;
        d.on_commit(&c, k);
        newest(d, "reverse-shell")
    }

    /// Spec 2026-12-23 §3: the alert carries what led to it, in order, with who did it and how
    /// long before; its own event is not repeated.
    #[test]
    fn an_alert_tells_the_story_before_it() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        let a = reverse_shell(&mut d, &mut k);
        let told: Vec<(&str, u64, &str)> = a
            .context
            .iter()
            .map(|e| {
                (
                    e["on"].as_str().unwrap(),
                    e["ago_ms"].as_u64().unwrap(),
                    e["exe"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            told,
            vec![("exec", 2_100, "/home/u/x"), ("connect", 900, "/home/u/x")]
        );
        assert_eq!(a.context[0]["by"], "/usr/bin/bash");
        assert_eq!(a.event["by"], "/home/u/x");
        assert_eq!((a.context_left_out, a.context_incomplete), (0, false));

        // The next alert about it has this start in its story.
        let mut c = crate::resolve::test_commit(300, "/usr/bin/bash", b"", true);
        c.hdr.ts_ns = 4_200_000_000;
        d.on_commit(&c, k.as_mut());
        let last = newest(&d, "reverse-shell").context.pop().unwrap();
        assert_eq!(
            (&last["exe"], &last["ago_ms"]),
            (&"/usr/bin/bash".into(), &1_000.into())
        );
        assert_eq!(last["stdio_socket"], true);
    }

    /// A flood is not silent: the alert says what its context leaves out.
    #[test]
    fn an_alert_says_what_its_context_leaves_out() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        for port in 0..50 {
            let mut ev = connect_at(200, 100);
            // SAFETY: `connect_at` wrote this variant.
            unsafe { &mut ev.payload.net }.port = port;
            d.on_event(&ev, k.as_mut());
        }
        let a = reverse_shell(&mut d, &mut k);
        assert_eq!(a.context.len(), crate::context::MAX_CONTEXT);
        assert_eq!(a.context_left_out, 52 - 20);
    }

    /// Spec 2026-12-23 §3.6, §3.7.
    #[test]
    fn an_alert_names_its_boot_and_its_rules_words() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        d.boot = "0c5bf5a4-boot".to_string();
        let a = reverse_shell(&mut d, &mut k);
        assert_eq!(a.desc, "a shell on a socket");
        assert_eq!(a.boot, "0c5bf5a4-boot");
        let own = d.blank_alert(Builtin::LockdownGap, "critical", "alerted");
        assert_eq!(
            (own.boot.as_str(), own.desc.as_str()),
            ("0c5bf5a4-boot", "")
        );
    }

    /// Spec 2026-12-23 §3.6: a pid with its start names one process. One that started after
    /// the event was given the number later: the alert is not about it.
    #[test]
    fn an_alert_records_when_its_process_started_unless_the_pid_was_reused() {
        // The event is at 3.2 s of the kernel's running time. After an hour asleep, starts
        // are read an hour later than the event's own clock says.
        const HOUR: u64 = 3_600_000_000_000;
        for (slept_ns, start_ns, want) in [
            (0, 1_000_000_000, 1_000_000_000),
            (0, 3_200_000_000, 3_200_000_000),
            (0, 3_210_000_000, 0),
            (HOUR, HOUR + 1_000_000_000, HOUR + 1_000_000_000),
            (HOUR, HOUR + 3_210_000_000, 0),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let (mut d, mut k) = daemon(tmp.path());
            k.slept_ns = slept_ns;
            let mut src = FakeProc::default();
            src.add(p(200, 1, "/usr/bin/bash"));
            src.starts.insert(300, start_ns);
            d.procs = Box::new(src);
            let a = reverse_shell(&mut d, &mut k);
            assert_eq!(a.process.unwrap().started_ns, want);
            assert!(a.ancestors.iter().all(|p| p.started_ns == 0));
        }
    }

    /// A `/proc` whose processes are gone once their start has been read.
    struct GoneAfterOneLook(FakeProc, std::sync::atomic::AtomicBool);

    impl ProcSource for GoneAfterOneLook {
        fn read(&self, pid: u32) -> Option<Proc> {
            self.0.read(pid)
        }
        fn pids(&self) -> Vec<u32> {
            self.0.pids()
        }
        fn start_boot_ns(&self, pid: u32) -> Option<u64> {
            let looked = self.1.swap(true, std::sync::atomic::Ordering::Relaxed);
            (!looked).then(|| self.0.start_boot_ns(pid)).flatten()
        }
    }

    /// Review D: a kill leaves nothing to read a start from, so it is read first.
    #[test]
    fn a_start_is_read_before_the_action_that_may_end_the_process() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        let mut src = FakeProc::default();
        src.add(p(200, 1, "/usr/bin/bash"));
        src.starts.insert(300, 1_000_000_000);
        d.procs = Box::new(GoneAfterOneLook(src, false.into()));
        let a = reverse_shell(&mut d, &mut k);
        assert_eq!(a.process.unwrap().started_ns, 1_000_000_000);
    }

    /// Review E: a busy daemon handles a burst of old records at once. How often a beacon
    /// connects is what the kernel's stamps say.
    #[test]
    fn a_beacons_rhythm_is_the_kernels_not_the_daemons() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        for i in 1..=6 {
            d.on_event(&connect_at(200, i * 60_000), k.as_mut());
        }
        assert_eq!(newest(&d, "beacon").event["interval_ms"], 60_000);
    }

    /// Review C: once exec records were lost, no entry is taken for the system's until
    /// `/proc` has been asked, and that not at every tick of a flood.
    #[test]
    fn lost_starts_are_looked_up_again_and_make_contexts_incomplete() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        let mut src = FakeProc::default();
        src.usr.insert(200);
        src.exes.insert(200, "/usr/bin/bash".to_string());
        d.procs = Box::new(src);
        let system = |d: &Daemon| d.table.get(200).unwrap().system;
        d.check_drops(k.as_mut());
        assert!(!system(&d), "nothing lost, nothing asked");

        k.commit_drops_value = 3;
        d.check_drops(k.as_mut());
        assert!(system(&d), "asked at once");
        let a = reverse_shell(&mut d, &mut k);
        assert!(a.context_incomplete, "what was lost is not in it");

        // The flood goes on: distrusted at every loss, asked again once in a while.
        k.advance_ms(1_000);
        k.commit_drops_value = 9;
        d.check_drops(k.as_mut());
        assert!(!system(&d));
        d.check_drops(k.as_mut());
        assert!(!system(&d), "too soon to ask");
        k.advance_ms(REFRESH_EVERY_NS / 1_000_000);
        d.check_drops(k.as_mut());
        assert!(system(&d), "asked though nothing more was lost");
    }

    /// The daemon's own alerts about a process tell its story as a rule's do.
    #[test]
    fn a_guard_and_a_detector_alert_have_a_context_too() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        d.detectors = crate::engine::Detectors::new(
            &sentinel_rules::config::Beacon {
                min_connects: 3,
                max_cov: 0.2,
                allow: vec![],
                severity: "high".to_string(),
                action: "alert".to_string(),
            },
            &sentinel_rules::config::DnsTunnel::default(),
        );
        let mut src = FakeProc::default();
        src.add(p(200, 1, "/usr/bin/bash"));
        src.starts.insert(200, 1_000);
        d.procs = Box::new(src);
        for i in 1..=3 {
            k.advance_ms(5_000);
            d.on_event(&connect_at(200, i * 5_000), k.as_mut());
        }
        let beacon = newest(&d, "beacon");
        assert_eq!(beacon.context.len(), 1, "{:?}", beacon.context);
        assert_eq!(
            beacon.context[0]["times"], 2,
            "the third is the alert's own"
        );
        assert_eq!(beacon.context[0]["first_ago_ms"], 10_000);

        let mut ev = guard_event(EventKind::Bpf, 200, GuardReason::BpfLoad, true);
        ev.hdr.ts_ns = 16_000_000_000;
        d.on_event(&ev, k.as_mut());
        let guard = newest(&d, "self-guard");
        assert_eq!(guard.context[0]["times"], 3);
        for a in [&beacon, &guard] {
            assert_eq!(a.process.as_ref().unwrap().started_ns, 1_000, "{}", a.rule);
        }
        // And the refusal is part of the next one's.
        ev.hdr.ts_ns += 1_000_000;
        d.on_event(&ev, k.as_mut());
        assert_eq!(newest(&d, "self-guard").context[1]["guard"], "bpf-load");
    }

    fn with_run(d: &mut Daemon, dir: &std::path::Path) {
        d.set_run_dir(crate::rundir::RunDir::open(&dir.join("run")).unwrap());
    }

    const SERVICE: &str = "/sys/fs/cgroup/system.slice/foo.service";

    /// Something of the tree that the freeze missed is taken once the table
    /// tells of it, with an alert; critical, and once, while that fails.
    #[test]
    fn what_runs_on_after_a_freeze_is_taken_and_told_of() {
        for fails in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let (mut d, mut k) = daemon(tmp.path());
            k.advance_ms(1_000);
            d.on_commit(&commit_event(200), k.as_mut());
            let q = d.quarantines.list()[0].clone();
            assert_eq!(q.pids, vec![200]);
            d.look_after_quarantines(k.as_mut(), &mut Vec::new, true);
            let escapes = |d: &Daemon| -> Vec<Alert> {
                let mut all = d.read_view().alerts;
                all.retain(|a| a.rule == "freeze-escaped");
                all
            };
            assert!(escapes(&d).is_empty(), "it holds");

            // The record of a fork made before the freeze comes late.
            d.table.on_fork_at(200, 201, 900_000_000);
            if fails {
                k.fail_on.insert(format!("cgroup_attach {} 201", q.cgroup));
            }
            for _ in 0..3 {
                k.advance_ms(2_000);
                d.look_after_quarantines(k.as_mut(), &mut Vec::new, true);
            }
            let told = escapes(&d);
            assert_eq!(told.len(), 1, "{told:?}");
            let now = d.quarantines.list()[0].clone();
            assert!(now.pids.contains(&200), "what it held stays");
            assert_eq!(now.pids.contains(&201), !fails);
            assert_eq!(told[0].severity, if fails { "critical" } else { "high" });
            assert_eq!(told[0].outcome, if fails { "failed" } else { "frozen" });
        }
    }

    /// The table forgets the start of a long chain, and its end is found all
    /// the same; not before the table is past the freeze, while records are
    /// still queued.
    #[test]
    fn a_long_chain_that_runs_on_after_a_freeze_is_found() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        k.advance_ms(1_000);
        d.on_commit(&commit_event(200), k.as_mut());
        for pid in 200..400 {
            d.table.on_fork_at(pid, pid + 1, 900_000_000);
            d.table.on_exit_at(pid, 900_000_001);
        }
        assert!(d.table.get_any(200).is_none());
        k.pid_cgroups.insert(400, k.pid_cgroups[&200].clone());
        k.advance_ms(1_000);
        d.look_after_quarantines(k.as_mut(), &mut Vec::new, false);
        assert!(!d.quarantines.list()[0].pids.contains(&400));
        d.look_after_quarantines(k.as_mut(), &mut Vec::new, true);
        assert!(d.quarantines.list()[0].pids.contains(&400));
    }

    /// A program can leave the table so many dead processes that it lets go of
    /// the oldest, and with it of what a child of that one does. That child is
    /// taken, as one nobody can account for, and nothing is killed; with a
    /// record lost just before the event it is the same.
    #[test]
    fn a_child_the_table_was_made_to_let_go_of_is_taken() {
        for evicted in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let (mut d, mut k) = daemon(tmp.path());
            let home = k.pid_cgroups[&200].clone();
            k.cgroups.insert(home.clone(), 77);
            k.pid_cgroups.insert(1, "/init.scope".to_string());
            k.pid_cgroups.insert(301, home);
            let mut src = FakeProc::default();
            src.add(p(1, 0, "/usr/lib/systemd/systemd"));
            src.add(p(200, 1, "/usr/bin/bash"));
            src.add(p(301, 1, "/tmp/payload"));
            d.procs = Box::new(src);
            k.advance_ms(1_000);
            if evicted {
                d.table.on_fork_at(200, 300, 1_000);
                d.table.on_fork_at(300, 301, 2_000);
                d.table.on_exit_at(300, 3_000);
                for i in 0..=crate::table::MAX_TOMBSTONES as u32 {
                    let dead = 1_000 + 2 * i;
                    d.table.on_fork_at(200, dead, 4_000);
                    d.table.on_fork_at(dead, dead + 1, 4_000);
                    d.table.on_exit_at(dead, 5_000);
                }
                assert!(!d.table.descendants(200).contains(&301));
            } else {
                // Not noticed yet.
                k.drops_value = 1;
            }
            d.on_commit(&commit_event(200), k.as_mut());
            let q = d.quarantines.list()[0].clone();
            assert!(q.pids.contains(&301), "evicted: {evicted}");
            assert_eq!(q.unsure, vec![301]);
            assert!(!q.killed);
            assert_eq!(q.deadline_ns, None);
            let a = newest(&d, "reverse-shell");
            assert!(a.message.contains("no record says who started 1"), "{a:?}");
        }
    }

    /// What may be somebody else's is no reason for a deadline, nor killed by
    /// one.
    #[test]
    fn a_quarantine_with_a_process_nobody_accounts_for_gets_no_deadline() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        k.pid_cgroups.insert(200, SERVICE.to_string());
        d.on_commit(&commit_event(200), k.as_mut());
        let mut q = d.quarantines.list()[0].clone();
        assert!(q.deadline_ns.is_some());
        q.unsure = vec![999];
        d.give_deadline(&mut q, 1);
        assert_eq!(q.deadline_ns, None);
    }

    /// A program frozen twice goes back to where it was before the first time,
    /// also when that quarantine is gone.
    #[test]
    fn a_program_frozen_twice_can_be_released() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        let home = SERVICE.to_string();
        k.pid_cgroups.insert(200, home.clone());
        d.on_commit(&commit_event(200), k.as_mut());
        let first = d.quarantines.list()[0].clone();
        k.pid_cgroups.insert(200, first.cgroup.clone());
        d.on_commit(&commit_event(200), k.as_mut());
        let all = d.quarantines.list();
        let second = all.iter().find(|q| q.alert_id != first.alert_id).unwrap();
        assert_eq!(second.original[&200], home);
        let first = d.quarantines.get(&first.alert_id).unwrap();
        assert!(second.deadline_ns.is_some(), "a service's, all the same");
        assert!(first.pids.is_empty() && first.deadline_ns.is_none());
    }

    /// A chain of forks whose last process the table knows of has ended: the
    /// next is in the queue.
    #[test]
    fn a_chain_ahead_of_the_table_is_taken_by_its_queued_forks() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        k.advance_ms(1_000);
        d.on_commit(&commit_event(200), k.as_mut());
        d.table.on_fork_at(200, 300, 900_000_000);
        k.pid_cgroups.insert(301, k.pid_cgroups[&200].clone());
        k.advance_ms(1_000);
        let queued = action::Fork {
            parent: 300,
            child: 301,
            ts_ns: 950_000_000,
            cgroup_id: 0,
        };
        d.look_after_quarantines(k.as_mut(), &mut || vec![queued], true);
        assert!(d.quarantines.list()[0].pids.contains(&301));
    }

    /// Records were lost, one of them of an exit: a look that holds all the
    /// tree leads to, and the user's programs, settles what that process may
    /// have left behind. It holds them once, not for a minute, and nothing is
    /// said to have escaped.
    #[test]
    fn an_ended_process_is_not_looked_for_again_and_again() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        k.pid_cgroups.insert(1, "/init.scope".to_string());
        k.advance_ms(1_000);
        d.on_commit(&commit_event(200), k.as_mut());
        k.drops_value = 1;
        d.table.on_fork_at(200, 300, 900_000_000);
        let made = format!("cgroup_create {}", d.quarantines.list()[0].cgroup);
        k.calls.clear();
        let mut look = |d: &mut Daemon, times: usize| {
            for _ in 0..times {
                k.advance_ms(3_000);
                d.look_after_quarantines(k.as_mut(), &mut Vec::new, true);
            }
            k.calls.iter().filter(|c| **c == made).count()
        };
        assert_eq!(look(&mut d, 4), 1);
        // Others, which the looks before knew nothing of.
        for more in 1..=3 {
            d.table.on_fork_at(200, 301 + more, 950_000_000);
            assert_eq!(look(&mut d, 4), 1 + more as usize);
        }
        let told = d.read_view().alerts;
        assert!(told.iter().all(|a| a.rule != "freeze-escaped"), "{told:?}");
    }

    /// A look that could not hold where the tree leads to proves nothing: it is
    /// looked for again, and told of.
    #[test]
    fn a_look_that_did_not_hold_all_settles_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        // PID 1 is in the same cgroup, which is not held for that.
        let (mut d, mut k) = daemon(tmp.path());
        k.advance_ms(1_000);
        d.on_commit(&commit_event(200), k.as_mut());
        k.drops_value = 1;
        d.table.on_fork_at(200, 300, 900_000_000);
        for _ in 0..4 {
            k.advance_ms(3_000);
            d.look_after_quarantines(k.as_mut(), &mut Vec::new, true);
        }
        let a = newest(&d, "freeze-escaped");
        assert_eq!((&*a.severity, &*a.outcome), ("critical", "failed"));
    }

    /// A user has PID 1 move a worker from a system service to a unit of their
    /// own, and its record is lost: nothing leads there, so it is looked for
    /// among all of the user's programs.
    #[test]
    fn a_lost_worker_moved_to_the_users_own_unit_is_taken() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        k.pid_cgroups.insert(1, "/init.scope".to_string());
        k.pid_cgroups.insert(200, SERVICE.to_string());
        let mut src = FakeProc::default();
        src.add(p(1, 0, "/usr/lib/systemd/systemd"));
        src.add(p(200, 1, "/usr/bin/bash"));
        src.add(p(301, 1, "/tmp/payload"));
        d.procs = Box::new(src);
        k.advance_ms(1_000);
        d.on_commit(&commit_event(200), k.as_mut());
        let uid = d.fresh[0].on.unwrap().uid.unwrap();
        let unit = format!("/sys/fs/cgroup/user.slice/user-{uid}.slice/w.service");
        k.pid_cgroups.insert(301, unit);
        k.drops_value = 1;
        d.table.on_fork_at(200, 300, 900_000_000);
        k.advance_ms(3_000);
        d.look_after_quarantines(k.as_mut(), &mut Vec::new, true);
        assert!(d.quarantines.list()[0].pids.contains(&301));
        k.advance_ms(3_000);
        d.look_after_quarantines(k.as_mut(), &mut Vec::new, true);
        assert_eq!(newest(&d, "freeze-escaped").outcome, "frozen");
    }

    /// One that cannot be held does not take the turns of another.
    #[test]
    fn each_quarantine_has_its_turn() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        k.lets_go.set(usize::MAX);
        d.on_commit(&commit_event(200), k.as_mut());
        d.on_commit(&commit_event(200), k.as_mut());
        k.calls.clear();
        for _ in 0..6 {
            k.advance_ms(2_000);
            d.look_after_quarantines(k.as_mut(), &mut Vec::new, true);
        }
        for q in d.quarantines.list() {
            let made = format!("cgroup_create {}", q.cgroup);
            assert_eq!(k.calls.iter().filter(|c| **c == made).count(), 3);
        }
    }

    /// A tree that cannot be held for a minute: the last word is that Sentinel
    /// has stopped trying.
    #[test]
    fn when_it_gives_up_it_says_so() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        k.lets_go.set(usize::MAX);
        d.on_commit(&commit_event(200), k.as_mut());
        for _ in 0..40 {
            k.advance_ms(2_000);
            d.look_after_quarantines(k.as_mut(), &mut Vec::new, true);
        }
        assert!(!d.has_fresh_quarantines());
        let a = newest(&d, "freeze-escaped");
        assert_eq!((&*a.severity, &*a.outcome), ("critical", "failed"));
        assert!(a.message.contains("stopped trying"), "{a:?}");
    }

    /// What may run on is never called frozen.
    #[test]
    fn a_freeze_that_could_not_hold_the_tree_is_a_critical_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        k.lets_go.set(usize::MAX);
        d.on_commit(&commit_event(200), k.as_mut());
        let mut all = d.read_view().alerts;
        all.retain(|a| a.rule == "reverse-shell");
        let a = all.remove(0);
        assert_eq!((&*a.severity, &*a.outcome), ("critical", "failed"));
        let q = d.quarantines.list()[0].clone();
        assert_eq!(q.alert_id, a.id, "what it caught stays caught");

        // A try later holds it, and a look after that finds nothing running.
        k.lets_go.set(0);
        for said in [0, 1] {
            k.advance_ms(3_000);
            d.look_after_quarantines(k.as_mut(), &mut Vec::new, true);
            let mut told = d.read_view().alerts;
            told.retain(|a| a.rule == "freeze-escaped");
            assert_eq!(told.len(), said, "{told:?}");
            assert!(told.iter().all(|a| a.outcome == "frozen"));
        }
    }

    #[test]
    fn a_frozen_service_gets_a_deadline_and_a_record() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        with_run(&mut d, tmp.path());
        k.pid_cgroups.insert(200, SERVICE.to_string());
        k.advance_ms(1_000);
        d.on_commit(&commit_event(200), k.as_mut());
        let q = d.quarantines.list()[0].clone();
        assert_eq!(q.frozen_at_ns, 1_000_000_000);
        assert_eq!(
            q.deadline_ns,
            Some(31_000_000_000),
            "1 s + the 30 s default"
        );
        let (records, warnings) = d.run.as_ref().unwrap().records();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(records[&q.alert_id], q);
    }

    #[test]
    fn a_frozen_session_process_gets_no_deadline() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        with_run(&mut d, tmp.path());
        d.on_commit(&commit_event(200), k.as_mut());
        let q = d.quarantines.list()[0].clone();
        assert_eq!(q.deadline_ns, None, "session-2.scope is not a service");
        assert!(d
            .run
            .as_ref()
            .unwrap()
            .records()
            .0
            .contains_key(&q.alert_id));
    }

    #[test]
    fn a_quarantine_past_its_deadline_is_killed_once_with_an_alert() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        with_run(&mut d, tmp.path());
        k.pid_cgroups.insert(200, SERVICE.to_string());
        d.on_commit(&commit_event(200), k.as_mut());
        let id = d.quarantines.list()[0].alert_id.clone();
        let cgroup = d.quarantines.list()[0].cgroup.clone();

        k.advance_ms(29_999);
        d.expire_quarantines(k.as_mut());
        assert!(!k.killed.contains(&cgroup), "not before the deadline");

        k.advance_ms(1);
        d.expire_quarantines(k.as_mut());
        assert!(k.killed.contains(&cgroup));
        let q = d.quarantines.get(&id).unwrap().clone();
        assert!(q.killed);
        assert_eq!(q.deadline_ns, None);
        assert_eq!(
            d.run.as_ref().unwrap().records().0[&id],
            q,
            "the record says killed"
        );
        let expired: Vec<Alert> = d
            .read_view()
            .alerts
            .into_iter()
            .filter(|a| a.rule == "quarantine-expired")
            .collect();
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].severity, "high");
        assert_eq!(expired[0].outcome, "killed");
        assert_eq!(expired[0].event["quarantine"], id.as_str());

        k.advance_ms(10_000);
        d.expire_quarantines(k.as_mut());
        let again = d
            .read_view()
            .alerts
            .iter()
            .filter(|a| a.rule == "quarantine-expired")
            .count();
        assert_eq!(again, 1, "an expired quarantine is killed once");
    }

    #[test]
    fn a_failed_expiry_kill_is_one_critical_alert() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        k.pid_cgroups.insert(200, SERVICE.to_string());
        d.on_commit(&commit_event(200), k.as_mut());
        let id = d.quarantines.list()[0].alert_id.clone();
        k.fail_all_prefixed = Some("cgroup_kill".to_string());
        k.advance_ms(30_000);
        d.expire_quarantines(k.as_mut());
        d.expire_quarantines(k.as_mut());
        let failed: Vec<Alert> = d
            .read_view()
            .alerts
            .into_iter()
            .filter(|a| a.rule == "quarantine-expired")
            .collect();
        assert_eq!(failed.len(), 1, "a failed kill is not retried every tick");
        assert_eq!(failed[0].severity, "critical");
        assert_eq!(failed[0].outcome, "failed");
        let q = d.quarantines.get(&id).unwrap();
        assert!(!q.killed);
        assert_eq!(q.deadline_ns, None);
    }

    #[test]
    fn a_restart_adopts_a_recorded_quarantine_with_its_deadline() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d1, mut k) = daemon(tmp.path());
        with_run(&mut d1, tmp.path());
        k.pid_cgroups.insert(200, SERVICE.to_string());
        d1.on_commit(&commit_event(200), k.as_mut());
        let q = d1.quarantines.list()[0].clone();
        drop(d1);

        // The next instance: the same kernel and run directory, its own store.
        let tmp2 = tempfile::tempdir().unwrap();
        let (mut d2, _unused) = daemon(tmp2.path());
        with_run(&mut d2, tmp.path());
        k.cgroup_pids.insert(q.cgroup.clone(), q.pids.clone());
        k.calls.clear();
        k.advance_ms(3_000);
        assert_eq!(d2.adopt_quarantines(k.as_mut()), 1);
        let got = d2.quarantines.get(&q.alert_id).expect("adopted");
        assert_eq!(got.pids, q.pids);
        assert_eq!(
            got.deadline_ns, q.deadline_ns,
            "the deadline is kept, not restarted"
        );
        assert_eq!(got.original, q.original);
        assert!(
            k.calls.contains(&format!("cgroup_freeze {} on", q.cgroup)),
            "{:?}",
            k.calls
        );
        assert!(
            k.calls.contains(&format!("quarantine_add {}", q.cgroup_id)),
            "{:?}",
            k.calls
        );
        assert!(!d2
            .read_view()
            .alerts
            .iter()
            .any(|a| a.rule == "quarantine-orphan"));
    }

    #[test]
    fn adoption_takes_a_records_pids_from_the_cgroup() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d1, mut k) = daemon(tmp.path());
        with_run(&mut d1, tmp.path());
        k.pid_cgroups.insert(200, SERVICE.to_string());
        d1.on_commit(&commit_event(200), k.as_mut());
        let q = d1.quarantines.list()[0].clone();
        assert!(q.pids.contains(&200));
        drop(d1);
        // 200 was killed in the freezer while no daemon ran.
        k.cgroup_pids.insert(q.cgroup.clone(), Vec::new());
        let tmp2 = tempfile::tempdir().unwrap();
        let (mut d2, _unused) = daemon(tmp2.path());
        with_run(&mut d2, tmp.path());
        assert_eq!(d2.adopt_quarantines(k.as_mut()), 1);
        let got = d2.quarantines.get(&q.alert_id).expect("adopted").clone();
        assert!(got.pids.is_empty(), "{:?}", got.pids);
        assert_eq!(got.original, q.original, "where they came from is kept");
        assert_eq!(
            d2.run.as_ref().unwrap().records().0[&q.alert_id],
            got,
            "and the record says so"
        );
    }

    #[test]
    fn a_quarantine_cgroup_without_a_record_is_adopted_with_a_fresh_deadline() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        with_run(&mut d, tmp.path());
        let slice = crate::action::QUARANTINE_SLICE;
        let cg = format!("{slice}/q-ORPHAN");
        k.cgroup_create(&cg).unwrap();
        k.cgroup_pids.insert(cg.clone(), vec![300, 301]);
        k.cgroup_create(&format!("{slice}/not-a-quarantine"))
            .unwrap();
        k.advance_ms(5_000);
        assert_eq!(d.adopt_quarantines(k.as_mut()), 1);
        let q = d.quarantines.get("ORPHAN").expect("adopted").clone();
        assert_eq!(q.pids, vec![300, 301]);
        assert_eq!(q.root_pid, 300);
        assert_eq!(q.deadline_ns, Some(35_000_000_000), "now + 30 s");
        assert!(q.original.is_empty());
        let alerts = d.read_view().alerts;
        let a = alerts
            .iter()
            .find(|a| a.rule == "quarantine-orphan")
            .expect("an orphan is news");
        assert_eq!(a.severity, "critical");
        assert!(
            a.message.ends_with(
                "it cannot be released (where its processes came from is unknown) and is \
                 killed at its deadline, in 30s, unless an operator kills it first"
            ),
            "{}",
            a.message
        );
        assert!(!a.message.contains("unless released"), "{}", a.message);
        assert_eq!(
            d.run.as_ref().unwrap().records().0["ORPHAN"],
            q,
            "and now it has a record"
        );
    }

    #[test]
    fn a_record_whose_cgroup_is_gone_is_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        with_run(&mut d, tmp.path());
        k.pid_cgroups.insert(200, SERVICE.to_string());
        d.on_commit(&commit_event(200), k.as_mut());
        let q = d.quarantines.list()[0].clone();
        k.cgroup_remove(&q.cgroup).unwrap();
        let tmp2 = tempfile::tempdir().unwrap();
        let (mut d2, _unused) = daemon(tmp2.path());
        with_run(&mut d2, tmp.path());
        assert_eq!(d2.adopt_quarantines(k.as_mut()), 0);
        assert!(d2.run.as_ref().unwrap().records().0.is_empty());
    }

    #[test]
    fn an_adopted_killed_quarantine_is_not_frozen_again() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        with_run(&mut d, tmp.path());
        k.pid_cgroups.insert(200, SERVICE.to_string());
        d.on_commit(&commit_event(200), k.as_mut());
        k.advance_ms(30_000);
        d.expire_quarantines(k.as_mut());
        let q = d.quarantines.list()[0].clone();
        assert!(q.killed);
        let tmp2 = tempfile::tempdir().unwrap();
        let (mut d2, _unused) = daemon(tmp2.path());
        with_run(&mut d2, tmp.path());
        k.calls.clear();
        assert_eq!(d2.adopt_quarantines(k.as_mut()), 1);
        assert!(d2.quarantines.get(&q.alert_id).unwrap().killed);
        assert!(
            !k.calls.iter().any(|c| c.starts_with("cgroup_freeze")),
            "{:?}",
            k.calls
        );
    }

    #[test]
    fn a_shorter_lockdown_after_is_written_to_the_kernel_at_once() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        let kernel = kernel_arc();
        let changes = d
            .load_generation(
                "gen-0020",
                &same_pack(),
                Some("lockdown_after = \"3s\"\n"),
                None,
                kernel.clone(),
            )
            .unwrap();
        assert_eq!(changes, vec!["[sentinel] lockdown_after 5s → 3s (now)"]);
        assert_eq!(d.config.lockdown_after, "3s");
        assert_eq!(d.lockdown_after_ns, 3_000_000_000);
        assert!(kernel
            .lock()
            .unwrap()
            .recorded()
            .contains(&"set_lockdown_after 3000000000".to_string()));
    }

    #[test]
    fn a_longer_lockdown_after_waits_for_a_reboot() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        let kernel = kernel_arc();
        let changes = d
            .load_generation(
                "gen-0021",
                &same_pack(),
                Some("lockdown_after = \"8s\"\n"),
                None,
                kernel.clone(),
            )
            .unwrap();
        assert_eq!(
            changes,
            vec!["[sentinel] lockdown_after 5s → 8s (after reboot)"]
        );
        assert_eq!(d.config.lockdown_after, "5s");
        assert_eq!(d.config_latest.lockdown_after, "8s");
        assert!(!kernel
            .lock()
            .unwrap()
            .recorded()
            .iter()
            .any(|c| c.starts_with("set_lockdown_after")));
    }

    #[test]
    fn a_deferred_increase_never_loosens_a_later_load() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        d.load_generation(
            "gen-0022",
            &same_pack(),
            Some("lockdown_after = \"8s\"\n"),
            None,
            kernel_arc(),
        )
        .unwrap();
        let kernel = kernel_arc();
        let changes = d
            .load_generation(
                "gen-0023",
                &same_pack(),
                Some("lockdown_after = \"6s\"\n"),
                None,
                kernel.clone(),
            )
            .unwrap();
        // Worded against the latest load (8 s); enforced against what is in
        // force (5 s), which is already stricter than 6 s.
        assert_eq!(changes, vec!["[sentinel] lockdown_after 8s → 6s (now)"]);
        assert_eq!(d.config.lockdown_after, "5s");
        assert!(!kernel
            .lock()
            .unwrap()
            .recorded()
            .iter()
            .any(|c| c.starts_with("set_lockdown_after")));
    }

    #[test]
    fn removing_a_never_act_on_entry_unprotects_it_at_once() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        d.policy = crate::engine::Policy::new(7, Some(JOURNALD), d.config.never_act_on.clone());
        assert!(d.policy.is_protected(500, "dbus-broker.service"));
        let changes = d
            .load_generation(
                "gen-0024",
                &same_pack(),
                Some("never_act_on = [\"systemd-*.service\"]\n"),
                None,
                kernel_arc(),
            )
            .unwrap();
        assert_eq!(
            changes,
            vec!["[sentinel] never_act_on removes \"dbus-broker.service\" (now)"]
        );
        assert!(!d.policy.is_protected(500, "dbus-broker.service"));
        assert!(d.policy.is_protected(500, "systemd-logind.service"));
        let changes = d
            .load_generation(
                "gen-0025",
                &same_pack(),
                Some("never_act_on = [\"systemd-*.service\", \"dbus-broker.service\"]\n"),
                None,
                kernel_arc(),
            )
            .unwrap();
        assert_eq!(
            changes,
            vec!["[sentinel] never_act_on adds \"dbus-broker.service\" (after reboot)"]
        );
        assert!(!d.policy.is_protected(500, "dbus-broker.service"));
    }

    #[test]
    fn removing_a_bpf_loader_revokes_it_in_the_kernel() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        d.config.bpf_loaders = vec!["/usr/bin/a".to_string(), "/usr/bin/b".to_string()];
        d.config_latest = d.config.clone();
        let kernel = kernel_arc();
        let changes = d
            .load_generation(
                "gen-0026",
                &same_pack(),
                Some("bpf_loaders = [\"/usr/bin/a\"]\n"),
                None,
                kernel.clone(),
            )
            .unwrap();
        assert_eq!(
            changes,
            vec!["[sentinel] bpf_loaders removes \"/usr/bin/b\" (now)"]
        );
        assert!(kernel
            .lock()
            .unwrap()
            .recorded()
            .contains(&"revoke_loaders /usr/bin/a".to_string()));
        assert_eq!(d.config.bpf_loaders, vec!["/usr/bin/a".to_string()]);

        let kernel = kernel_arc();
        let changes = d
            .load_generation(
                "gen-0027",
                &same_pack(),
                Some("bpf_loaders = [\"/usr/bin/a\", \"/usr/bin/b\"]\n"),
                None,
                kernel.clone(),
            )
            .unwrap();
        assert_eq!(
            changes,
            vec!["[sentinel] bpf_loaders adds \"/usr/bin/b\" (after reboot)"]
        );
        assert!(!kernel
            .lock()
            .unwrap()
            .recorded()
            .iter()
            .any(|c| c.starts_with("revoke_loaders")));
        assert_eq!(d.config.bpf_loaders, vec!["/usr/bin/a".to_string()]);
    }

    #[test]
    fn a_shorter_service_freeze_timeout_pulls_existing_deadlines_in() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        with_run(&mut d, tmp.path());
        k.pid_cgroups.insert(200, SERVICE.to_string());
        d.on_commit(&commit_event(200), k.as_mut());
        let id = d.quarantines.list()[0].alert_id.clone();
        assert_eq!(
            d.quarantines.get(&id).unwrap().deadline_ns,
            Some(30_000_000_000)
        );
        let changes = d
            .load_generation(
                "gen-0028",
                &same_pack(),
                Some("service_freeze_timeout = \"10s\"\n"),
                None,
                kernel_arc(),
            )
            .unwrap();
        assert_eq!(
            changes,
            vec!["[sentinel] service_freeze_timeout 30s → 10s (now)"]
        );
        assert_eq!(
            d.quarantines.get(&id).unwrap().deadline_ns,
            Some(10_000_000_000)
        );
        assert_eq!(
            d.run.as_ref().unwrap().records().0[&id].deadline_ns,
            Some(10_000_000_000),
            "the record follows"
        );
    }

    #[test]
    fn a_failed_live_write_refuses_the_load_with_the_rules_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        // FakeKernel has private fields: no struct-update literal from here.
        let mut fake = FakeKernel::default();
        fake.fail_all_prefixed = Some("set_lockdown_after".to_string());
        let kernel: std::sync::Arc<std::sync::Mutex<Box<dyn Kernel>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Box::new(fake)));
        let errs = d
            .load_generation(
                "gen-0029",
                &files("p.toml", NEW_PACK),
                Some("lockdown_after = \"3s\"\n"),
                None,
                kernel.clone(),
            )
            .unwrap_err();
        assert!(
            errs[0].starts_with("live config: lockdown_after"),
            "{errs:?}"
        );
        assert_eq!(d.config.lockdown_after, "5s");
        assert_eq!(d.rules.rules.len(), 2, "the rules were not swapped");
        assert!(!kernel
            .lock()
            .unwrap()
            .recorded()
            .iter()
            .any(|c| c.starts_with("swap_rules")));
        assert_ne!(d.generation, "gen-0029");
        let alerts = d.read_view().alerts;
        let a = alerts
            .iter()
            .find(|a| a.rule == "live-config-failed")
            .expect("a failed live write is alerted");
        assert_eq!(a.severity, "critical");
    }

    #[test]
    fn a_live_change_never_raises_what_the_kernel_holds() {
        // After a restart that lost its snapshot the kernel keeps the pinned
        // lockdown_after, shorter than the one the restart was told (S5 §2.4,
        // amendment 4): a later load tightens against the kernel's.
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        d.config.lockdown_after = "30s".into();
        d.config_latest = d.config.clone();
        d.lockdown_after_ns = 10_000_000_000;
        let kernel = kernel_arc();
        let changes = d
            .load_generation(
                "gen-0050",
                &same_pack(),
                Some("lockdown_after = \"20s\"\n"),
                None,
                kernel.clone(),
            )
            .unwrap();
        assert_eq!(changes, vec!["[sentinel] lockdown_after 30s → 20s (now)"]);
        assert!(
            !kernel
                .lock()
                .unwrap()
                .recorded()
                .iter()
                .any(|c| c.starts_with("set_lockdown_after")),
            "20 s would raise the kernel's 10 s"
        );
        assert_eq!(d.lockdown_after_ns, 10_000_000_000);
        let kernel = kernel_arc();
        d.load_generation(
            "gen-0051",
            &same_pack(),
            Some("lockdown_after = \"5s\"\n"),
            None,
            kernel.clone(),
        )
        .unwrap();
        assert!(kernel
            .lock()
            .unwrap()
            .recorded()
            .contains(&"set_lockdown_after 5000000000".to_string()));
        assert_eq!(d.lockdown_after_ns, 5_000_000_000);
    }

    #[test]
    fn a_load_updates_the_restart_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        with_run(&mut d, tmp.path());
        d.snapshot = Some(
            crate::rundir::Snapshot::first(&crate::rundir::test_settings(), "gen-0001").unwrap(),
        );
        d.load_generation(
            "gen-0040",
            &files("p.toml", NEW_PACK),
            Some("lockdown_after = \"3s\"\n"),
            None,
            kernel_arc(),
        )
        .unwrap();
        d.load_generation(
            "gen-0041",
            &files("p.toml", NEW_PACK),
            Some("lockdown_after = \"8s\"\n"),
            None,
            kernel_arc(),
        )
        .unwrap();
        let s = d
            .run
            .as_ref()
            .unwrap()
            .snapshot()
            .expect("saved")
            .expect("valid");
        assert_eq!(s.generation, "gen-0041");
        assert_eq!(s.rules["p.toml"], NEW_PACK);
        assert_eq!(
            s.config.lockdown_after, "3s",
            "the tightened config in force"
        );
        assert_eq!(s.latest.lockdown_after, "8s");
        assert_eq!(
            s.boot,
            crate::rundir::test_settings(),
            "the boot settings never change"
        );
    }

    #[test]
    fn a_restart_told_otherwise_and_a_lost_snapshot_are_critical_alerts() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        d.raise_restart_ignored(&["--no-selfguard", "sentinel.toml"], 1_000);
        d.raise_snapshot_missing("no snapshot", 1_000);
        let alerts = d.read_view().alerts;
        let a = alerts
            .iter()
            .find(|a| a.rule == "restart-config-ignored")
            .expect("alerted");
        assert_eq!(a.severity, "critical");
        assert!(
            a.message.contains("--no-selfguard, sentinel.toml"),
            "{}",
            a.message
        );
        assert_eq!(a.event["ignored"][0], "--no-selfguard");
        let m = alerts
            .iter()
            .find(|a| a.rule == "restart-snapshot-missing")
            .expect("alerted");
        assert_eq!(m.severity, "critical");
        assert!(m.message.contains("no snapshot"), "{}", m.message);
    }

    /// An event the kernel marked as a self-guard event. The zeroed exec
    /// payload reads as an empty open/signal/bpf payload.
    fn guard_event(kind: EventKind, pid: u32, reason: GuardReason, refused: bool) -> RawEvent {
        let mut ev = exec_event(pid);
        ev.hdr.kind = kind as u8;
        ev.hdr.guard = reason as u8;
        ev.hdr.kverdict = if refused { 1 } else { 0 };
        ev
    }

    #[test]
    fn a_guard_refusal_is_a_critical_self_guard_alert_naming_the_actor() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        d.on_event(
            &guard_event(EventKind::Open, 200, GuardReason::File, true),
            k.as_mut(),
        );
        let alerts = d.read_view().alerts;
        let a = alerts
            .iter()
            .find(|a| a.rule == "self-guard")
            .expect("a self-guard alert");
        assert_eq!(a.severity, "critical");
        assert_eq!(a.outcome, "denied");
        assert_eq!(a.action, "deny");
        assert_eq!(a.event["guard"], "file");
        assert_eq!(a.message, guard_message(GuardReason::File));
        assert_eq!(a.process.as_ref().unwrap().pid, 200);
    }

    #[test]
    fn a_reported_mount_is_alerted_not_denied() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        d.on_event(
            &guard_event(EventKind::Open, 200, GuardReason::Mount, false),
            k.as_mut(),
        );
        let alerts = d.read_view().alerts;
        let a = alerts.iter().find(|a| a.rule == "self-guard").unwrap();
        assert_eq!(a.severity, "critical");
        assert_eq!(a.outcome, "alerted");
        assert_eq!(a.action, "alert");
        assert_eq!(a.event["guard"], "mount");
    }

    #[test]
    fn an_event_without_a_guard_reason_raises_no_self_guard_alert() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        d.on_commit(&commit_event(200), k.as_mut());
        assert!(!d.read_view().alerts.iter().any(|a| a.rule == "self-guard"));
    }

    // Gauntlet run 2: systemd-shutdown makes every mount private
    // (`MS_REC|MS_PRIVATE` on `/`) before its SIGTERM broadcast. The kernel
    // lets PID 1 as systemd-shutdown change propagation; the pin watch,
    // which sees the change while the daemon still runs, raises nothing then.
    #[test]
    fn the_pin_watch_raises_nothing_for_the_final_shutdowns_mount_changes() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(dir.path());
        d.on_pin_watch("the mounts Sentinel's pins hang on changed", 1000, true);
        assert!(!d
            .read_view()
            .alerts
            .iter()
            .any(|a| a.rule == "bpffs-tamper"));
        d.on_pin_watch("the mounts Sentinel's pins hang on changed", 2000, false);
        let t: Vec<_> = d
            .read_view()
            .alerts
            .into_iter()
            .filter(|a| a.rule == "bpffs-tamper")
            .collect();
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].severity, "critical");
    }

    #[test]
    fn a_store_whose_path_leads_elsewhere_is_told_once_until_it_is_back() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(dir.path());
        let told = |d: &Daemon| {
            d.read_view()
                .alerts
                .into_iter()
                .filter(|a| a.rule == "store-moved")
                .collect::<Vec<_>>()
        };
        let path = d.store.path().to_path_buf();
        let away = path.with_extension("away");
        d.look_at_store(1000, || false);
        assert!(told(&d).is_empty(), "it is in place");

        std::fs::rename(&path, &away).unwrap();
        d.look_at_store(2000, || true);
        assert!(
            told(&d).is_empty(),
            "the final shutdown unmounts it as well"
        );
        d.look_at_store(3000, || false);
        d.look_at_store(4000, || false);
        assert_eq!(told(&d).len(), 1);
        assert_eq!(told(&d)[0].severity, "critical");
        assert!(told(&d)[0]
            .message
            .contains("no longer leads to the alert store"));

        // Another directory at the path is not the store.
        std::fs::create_dir(&path).unwrap();
        d.look_at_store(5000, || false);
        assert_eq!(told(&d).len(), 1);

        std::fs::remove_dir(&path).unwrap();
        std::fs::rename(&away, &path).unwrap();
        d.look_at_store(6000, || false);
        std::fs::rename(&path, &away).unwrap();
        d.look_at_store(7000, || false);
        assert_eq!(told(&d).len(), 2, "moved again");
    }

    #[test]
    fn a_taken_bpffs_is_a_critical_alert_and_a_decoy_a_medium_one() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(dir.path());
        d.raise_bpffs("the bpffs was taken", 1000);
        d.raise_decoys(&[], 1000);
        d.raise_decoys(&[7, 9], 1000);
        let all = d.read_view().alerts;
        let t = all
            .iter()
            .find(|a| a.rule == "bpffs-tamper")
            .expect("a tamper alert");
        assert_eq!(t.severity, "critical");
        assert_eq!(t.message, "the bpffs was taken");
        let decoys: Vec<_> = all.iter().filter(|a| a.rule == "guard-decoy").collect();
        assert_eq!(decoys.len(), 1, "no alert for no decoy");
        assert_eq!(decoys[0].severity, "medium");
        assert!(decoys[0].message.contains("7, 9"), "{}", decoys[0].message);
    }

    #[test]
    fn every_guard_reason_has_a_message() {
        for v in 1..=19u8 {
            assert!(!guard_message(GuardReason::from_u8(v).unwrap()).is_empty());
        }
        assert!(guard_message(GuardReason::Quarantine).starts_with("refused: "));
        assert!(guard_message(GuardReason::CgroupV1Mount).starts_with("refused: "));
        // A refusal says so; what could not be refused does not.
        assert!(guard_message(GuardReason::Sched).starts_with("refused: "));
        assert!(guard_message(GuardReason::Cgroup).starts_with("refused: "));
        assert!(!guard_message(GuardReason::CgroupV1).starts_with("refused"));
    }

    #[test]
    fn a_move_to_a_cgroup_v1_hierarchy_is_alerted_not_denied() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        d.on_event(
            &guard_event(EventKind::Open, 200, GuardReason::CgroupV1, false),
            k.as_mut(),
        );
        let alerts = d.read_view().alerts;
        let a = alerts.iter().find(|a| a.rule == "self-guard").unwrap();
        assert_eq!(a.severity, "critical");
        assert_eq!(a.outcome, "alerted");
        assert_eq!(a.event["guard"], "cgroup-v1");
        assert_eq!(a.message, guard_message(GuardReason::CgroupV1));
    }

    #[test]
    fn an_unclean_restart_is_a_critical_alert() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        d.raise_unclean_restart(1_500, 1_000);
        let alerts = d.read_view().alerts;
        let a = alerts
            .iter()
            .find(|a| a.rule == "unclean-restart")
            .expect("alerted");
        assert_eq!(a.severity, "critical");
        assert!(a.message.contains("1.5 s"), "{}", a.message);
        assert_eq!(a.event["sinceHeartbeatMs"], 1_500);
    }

    #[test]
    fn starting_with_a_guard_off_is_one_critical_alert_naming_the_flags() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        d.raise_unguarded(false, false, 1000);
        assert!(!d
            .read_view()
            .alerts
            .iter()
            .any(|a| a.rule == "unguarded-start"));
        d.raise_unguarded(true, true, 1000);
        let alerts = d.read_view().alerts;
        let hits: Vec<_> = alerts
            .iter()
            .filter(|a| a.rule == "unguarded-start")
            .collect();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, "critical");
        assert!(
            hits[0].message.contains("--no-enforce"),
            "{}",
            hits[0].message
        );
        assert!(
            hits[0].message.contains("--no-selfguard"),
            "{}",
            hits[0].message
        );
        assert_eq!(hits[0].event["no_selfguard"], true);
    }

    fn kernel_arc() -> std::sync::Arc<std::sync::Mutex<Box<dyn Kernel>>> {
        std::sync::Arc::new(std::sync::Mutex::new(Box::new(FakeKernel::default())))
    }

    const NEW_PACK: &str = r#"
[[rule]]
id = "ld-preload"
on = "exec"
severity = "medium"
action = "alert"
match = { env_ld = true }
"#;

    fn files(name: &str, text: &str) -> RuleSource {
        RuleSource::Files([(name.to_string(), text.to_string())].into())
    }

    #[test]
    fn a_commit_alert_names_the_program_not_the_callers_image() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path()); // the table holds bash for pid 200
        let c = crate::resolve::test_commit(200, "/tmp/marker", b"LD_PRELOAD=/tmp/x.so\0", false);
        d.on_commit(&c, k.as_mut());
        let alerts = d.read_view().alerts;
        let a = alerts.iter().find(|a| a.rule == "ld-preload").unwrap();
        assert_eq!(a.process.as_ref().unwrap().exe, "/tmp/marker");
    }

    #[test]
    fn load_generation_from_files_swaps_and_alerts() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        assert_eq!(d.rules.rules.len(), 2);
        let changes = d
            .load_generation(
                "gen-0002",
                &files("p.toml", NEW_PACK),
                None,
                None,
                kernel_arc(),
            )
            .unwrap();
        assert!(!changes.is_empty(), "the removed rule shows in the diff");
        assert_eq!(d.rules.rules.len(), 1);
        assert_eq!(d.generation, "gen-0002");
        let alerts = d.read_view().alerts;
        assert!(alerts.iter().any(|a| a.rule == "config-changed"));
    }

    /// swap_atomic's two packs (S5 §1.6): the same denials, at kernel
    /// positions 0 and 1 in A and 2 and 3 in B, behind two alert rules.
    const KPACK_A: &str = r#"
[[rule]]
id = "deny-shm"
on = "exec"
severity = "low"
action = "deny"
match = { exe_on = ["/dev/shm"] }

[[rule]]
id = "deny-net"
on = "connect"
severity = "low"
action = "deny"
match = { dest = ["10.0.2.99/32"], port = [9] }
"#;

    const KPACK_B: &str = r#"
[[rule]]
id = "shift-mount"
on = "exec"
severity = "low"
action = "alert"
match = { exe_on = ["/tmp"] }

[[rule]]
id = "shift-net"
on = "connect"
severity = "low"
action = "alert"
match = { dest = ["192.0.2.0/24"], port = [1, 2, 3] }

[[rule]]
id = "deny-shm"
on = "exec"
severity = "low"
action = "deny"
match = { exe_on = ["/dev/shm"] }

[[rule]]
id = "deny-net"
on = "connect"
severity = "low"
action = "deny"
match = { dest = ["10.0.2.99/32"], port = [9] }
"#;

    /// A daemon booted on KPACK_A, which the kernel holds in set 1 since
    /// t = 100 ns; and a kernel whose next swap lands in set 0 at t = 5 ms.
    fn kdaemon(
        dir: &std::path::Path,
    ) -> (Daemon, std::sync::Arc<std::sync::Mutex<Box<dyn Kernel>>>) {
        let (mut d, _) = daemon(dir);
        d.rules = crate::engine::RuleSet::compile(
            sentinel_rules::load_files(&[("a.toml".to_string(), KPACK_A.to_string())].into())
                .unwrap(),
        )
        .unwrap();
        d.kernel_loaded(crate::kernel::ActiveSet {
            set: 1,
            since_ns: 100,
        });
        let mut k = FakeKernel::default();
        k.rules_set = 1;
        k.advance_ms(5);
        (d, std::sync::Arc::new(std::sync::Mutex::new(Box::new(k))))
    }

    /// A denied exec of pid 200, judged by `set` at kernel position `pos`.
    fn kernel_denial(set: u8, pos: i32, ts_ns: u64) -> RawEvent {
        let mut ev = exec_event(200);
        ev.hdr.set = set;
        ev.hdr.matched_rule = pos;
        ev.hdr.ts_ns = ts_ns;
        ev.hdr.kverdict = KVerdict::Denied as u8;
        ev
    }

    fn rule_alerts(d: &Daemon) -> Vec<(String, String, String)> {
        d.read_view()
            .alerts
            .into_iter()
            .filter(|a| a.rule != "config-changed")
            .map(|a| (a.rule, a.severity, a.outcome))
            .collect()
    }

    #[test]
    fn a_denial_judged_by_the_old_set_after_a_swap_names_the_old_rule() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, kernel) = kdaemon(tmp.path());
        d.load_generation(
            "gen-b",
            &files("b.toml", KPACK_B),
            None,
            None,
            kernel.clone(),
        )
        .unwrap();
        // B's kernel positions: the alert rules come first.
        assert_eq!(d.rules.tables.rules.len(), 4);
        let mut k = kernel.lock().unwrap();
        // Judged by A (set 1, position 0: deny-shm) before the swap, drained
        // after it. B's position 0 is shift-mount: the alert must not say so.
        d.on_event(&kernel_denial(1, 0, 1_000), k.as_mut());
        // Judged by B (set 0, position 2: deny-shm).
        d.on_event(&kernel_denial(0, 2, 6_000_000), k.as_mut());
        let deny = (
            "deny-shm".to_string(),
            "low".to_string(),
            "denied".to_string(),
        );
        assert_eq!(rule_alerts(&d), vec![deny.clone(), deny]);
    }

    #[test]
    fn a_denial_whose_position_the_old_set_had_but_the_new_one_lacks_is_kept() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, kernel) = kdaemon(tmp.path());
        // Boot on B this time: deny-shm at position 2, then swap to A, which
        // has no position 2.
        d.rules = crate::engine::RuleSet::compile(
            sentinel_rules::load_files(&[("b.toml".to_string(), KPACK_B.to_string())].into())
                .unwrap(),
        )
        .unwrap();
        d.kernel_rules = crate::engine::KernelGenerations::default();
        d.kernel_loaded(crate::kernel::ActiveSet {
            set: 1,
            since_ns: 100,
        });
        d.load_generation(
            "gen-a",
            &files("a.toml", KPACK_A),
            None,
            None,
            kernel.clone(),
        )
        .unwrap();
        let mut k = kernel.lock().unwrap();
        d.on_event(&kernel_denial(1, 2, 1_000), k.as_mut());
        assert_eq!(
            rule_alerts(&d),
            vec![(
                "deny-shm".to_string(),
                "low".to_string(),
                "denied".to_string()
            )]
        );
    }

    #[test]
    fn a_denial_from_a_set_with_no_known_rules_is_a_critical_alert() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, kernel) = kdaemon(tmp.path());
        let mut k = kernel.lock().unwrap();
        // Set 0 was a previous instance's (a restart): never loaded here.
        d.on_event(&kernel_denial(0, 0, 1_000), k.as_mut());
        // Set 1, but a position A never had.
        d.on_event(&kernel_denial(1, 7, 1_000), k.as_mut());
        let prev = (
            crate::engine::PREVIOUS_GENERATION.to_string(),
            "critical".to_string(),
            "denied".to_string(),
        );
        assert_eq!(rule_alerts(&d), vec![prev.clone(), prev]);
        let alerts = d.read_view().alerts;
        assert!(
            alerts[0].message.contains("set 0, position 0"),
            "{}",
            alerts[0].message
        );
        assert_eq!(alerts[0].action, "deny");
    }

    fn config_alerts(d: &Daemon) -> Vec<Alert> {
        d.read_view()
            .alerts
            .into_iter()
            .filter(|a| a.rule == "config-changed")
            .collect()
    }

    /// The pack the daemon booted with, as a source: no rule changes.
    fn same_pack() -> RuleSource {
        files("p.toml", PACK)
    }

    #[test]
    fn a_load_with_no_change_raises_no_alert_but_records_the_generation() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        let changes = d
            .load_generation("gen-0005", &same_pack(), None, None, kernel_arc())
            .unwrap();
        assert!(changes.is_empty(), "{changes:?}");
        assert!(config_alerts(&d).is_empty());
        assert_eq!(d.generation, "gen-0005");

        // The same config again is no change either.
        let cfg = "storm_brake = 5\n";
        let changes = d
            .load_generation(
                "gen-0006",
                &same_pack(),
                Some(cfg),
                Some("abc"),
                kernel_arc(),
            )
            .unwrap();
        assert!(changes.is_empty(), "{changes:?}");
        assert!(config_alerts(&d).is_empty());
        assert_eq!(d.generation, "gen-0006");
    }

    #[test]
    fn a_config_only_change_alerts_with_the_config_line() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        let changes = d
            .load_generation(
                "gen-0007",
                &same_pack(),
                Some("storm_brake = 9\n"),
                None,
                kernel_arc(),
            )
            .unwrap();
        assert_eq!(changes, vec!["[sentinel] storm_brake 5 → 9 (after reboot)"]);
        let alerts = config_alerts(&d);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, "critical");
        assert_eq!(
            alerts[0].message,
            "Sentinel configuration changed by gen-0007"
        );
        assert_eq!(alerts[0].event["changes"][0], changes[0]);
        // Not applied live: the running config is what the daemon booted with.
        assert_eq!(d.config.storm_brake, 5);
        assert_eq!(d.config_latest.storm_brake, 9);

        // Loading the same config again: nothing to report, no second alert.
        let again = d
            .load_generation(
                "gen-0008",
                &same_pack(),
                Some("storm_brake = 9\n"),
                None,
                kernel_arc(),
            )
            .unwrap();
        assert!(again.is_empty());
        assert_eq!(config_alerts(&d).len(), 1);
    }

    #[test]
    fn disabling_sentinel_shows_as_a_change_that_applies_after_reboot() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        let changes = d
            .load_generation(
                "gen-0009",
                &same_pack(),
                Some("enable = false\n"),
                None,
                kernel_arc(),
            )
            .unwrap();
        assert!(
            changes.contains(&"[sentinel] enable true → false (after reboot)".to_string()),
            "{changes:?}"
        );
        assert_eq!(config_alerts(&d).len(), 1);
    }

    #[test]
    fn an_invalid_config_rejects_the_whole_load() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        for bad in ["storm_brake = 0\n", "nonsense = 1\n", "= = ="] {
            let errs = d
                .load_generation(
                    "gen-0010",
                    &files("p.toml", NEW_PACK),
                    Some(bad),
                    None,
                    kernel_arc(),
                )
                .unwrap_err();
            assert!(
                errs.iter().all(|e| e.starts_with("sentinel.toml:")),
                "{errs:?}"
            );
            assert_eq!(d.rules.rules.len(), 2, "rules unchanged");
            assert_ne!(d.generation, "gen-0010");
            assert_eq!(d.config_latest.storm_brake, 5);
        }
        assert!(config_alerts(&d).is_empty());
    }

    #[test]
    fn the_manifest_commit_appears_in_the_alert() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        d.load_generation(
            "gen-0011",
            &files("p.toml", NEW_PACK),
            None,
            Some("deadbeef"),
            kernel_arc(),
        )
        .unwrap();
        let alerts = config_alerts(&d);
        assert_eq!(
            alerts[0].message,
            "Sentinel configuration changed by gen-0011 (manifest commit deadbeef)"
        );
        assert_eq!(alerts[0].event["commit"], "deadbeef");
    }

    #[test]
    fn a_failed_kernel_swap_keeps_the_recorded_state() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        let mut fake = FakeKernel::default();
        fake.fail_all_prefixed = Some("swap_rules".to_string());
        let kernel: std::sync::Arc<std::sync::Mutex<Box<dyn Kernel>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Box::new(fake)));
        let errs = d
            .load_generation(
                "gen-0012",
                &files("p.toml", NEW_PACK),
                Some("storm_brake = 9\n"),
                None,
                kernel,
            )
            .unwrap_err();
        assert!(!errs.is_empty());
        assert_eq!(d.config_latest.storm_brake, 5);
        assert_ne!(d.generation, "gen-0012");
        assert!(config_alerts(&d).is_empty());
    }

    #[test]
    fn load_generation_from_invalid_files_keeps_the_old_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        let errs = d
            .load_generation(
                "gen-0002",
                &files("p.toml", "= broken"),
                None,
                None,
                kernel_arc(),
            )
            .unwrap_err();
        assert!(errs[0].starts_with("p.toml:"), "{errs:?}");
        assert_eq!(d.rules.rules.len(), 2);
        assert_ne!(d.generation, "gen-0002");
    }

    #[test]
    fn load_generation_dir_fallback_still_works() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        let other = tmp.path().join("other");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("n.toml"), NEW_PACK).unwrap();
        d.load_generation(
            "gen-0003",
            &RuleSource::Dir(other),
            None,
            None,
            kernel_arc(),
        )
        .unwrap();
        assert_eq!(d.rules.rules.len(), 1);
        let errs = d
            .load_generation(
                "gen-0004",
                &RuleSource::Dir(tmp.path().join("missing")),
                None,
                None,
                kernel_arc(),
            )
            .unwrap_err();
        assert!(errs[0].contains("cannot read rules directory"));
    }

    #[test]
    fn an_alert_rule_stores_and_emits_one_alert() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(dir.path());
        d.on_commit(&commit_event(200), k.as_mut());

        let stored = d.store.read_all().unwrap();
        let ld = stored
            .iter()
            .find(|a| a.rule == "ld-preload")
            .expect("stored");
        assert_eq!(ld.outcome, "alerted");
        assert_eq!(ld.severity, "medium");
        assert_eq!(ld.process.as_ref().unwrap().exe, "/usr/bin/bash");
        assert_eq!(
            ld.ancestors.first().map(|a| a.exe.as_str()),
            Some("/usr/lib/systemd/systemd"),
            "the chain is carried into the alert"
        );
        assert!(!ld.id.is_empty(), "every alert gets an id");
    }

    #[test]
    fn a_stored_alert_mirrors_the_chain_it_was_sealed_onto() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(dir.path());
        d.on_commit(&commit_event(200), k.as_mut());
        let stored = d.store.read_all().unwrap();
        assert!(!stored.is_empty());
        for (i, a) in stored.iter().enumerate() {
            let kept = d
                .recent
                .iter()
                .find(|x| x.id == a.id)
                .expect("every stored alert is also in memory");
            assert_eq!(kept.hash, a.hash, "record {i}");
            assert_eq!(kept.prev_hash, a.prev_hash, "record {i}");
        }
    }

    /// Code scanning alert #54: by the time the rule's freeze runs, the pid it
    /// judged may belong to a process started after the event. The freeze leaves
    /// that one alone and says it found nothing to take.
    #[test]
    fn a_freeze_skips_a_pid_reused_after_the_triggering_event() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(dir.path());
        let mut c = commit_event(200);
        c.hdr.ts_ns = 4_000_000_000;
        let mut src = FakeProc::default();
        src.add(p(1, 0, "/usr/lib/systemd/systemd"));
        src.add(p(200, 1, "/usr/bin/bash"));
        src.starts.insert(200, c.hdr.ts_ns + 10_000_000);
        d.procs = Box::new(src);
        d.on_commit(&c, k.as_mut());

        let hit = d
            .store
            .read_all()
            .unwrap()
            .into_iter()
            .find(|a| a.rule == "reverse-shell")
            .expect("reverse-shell alert");
        assert_eq!(hit.outcome, "failed", "{}", hit.message);
        assert!(
            !k.calls.iter().any(|c| c.starts_with("cgroup_attach")),
            "{:?}",
            k.calls
        );
    }

    /// Code scanning alert #81: the shell the rule hit forked and exited
    /// before its record was handled. Its child, given to pid 1, is no
    /// descendant in the table or in `/proc`; the fork queued behind the
    /// record names it, and the freeze takes it.
    #[test]
    fn a_freeze_takes_a_child_whose_fork_is_still_queued() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(dir.path());
        let mut src = FakeProc::default();
        src.add(p(1, 0, "/usr/lib/systemd/systemd"));
        src.add(p(300, 1, "/usr/bin/bash"));
        d.procs = Box::new(src);
        k.pid_cgroups.remove(&200);
        k.pid_cgroups
            .insert(300, "/user.slice/session-2.scope".to_string());
        let c = commit_event(200);
        let queued = vec![action::Fork {
            parent: 200,
            child: 300,
            ts_ns: c.hdr.ts_ns + 1,
            cgroup_id: 0,
        }];
        d.on_record_with(&crate::Record::Commit(c), k.as_mut(), &mut || {
            queued.clone()
        });

        let hit = d
            .store
            .read_all()
            .unwrap()
            .into_iter()
            .find(|a| a.rule == "reverse-shell")
            .expect("reverse-shell alert");
        assert_eq!(hit.outcome, "frozen", "{}", hit.message);
        let q = d.quarantines.get(&hit.id).expect("registered");
        assert_eq!(q.pids, vec![300]);
        assert!(k.frozen.contains(&q.cgroup));
    }

    /// Nothing of the tree is there to be looked up: the record says where it was.
    #[test]
    fn a_freeze_holds_the_cgroup_the_record_names() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(dir.path());
        k.pid_cgroups.clear();
        k.cgroups.insert("/where/it/was".to_string(), 78);
        let mut c = commit_event(200);
        c.hdr.cgroup_id = 78;
        d.on_commit(&c, k.as_mut());
        let held = "cgroup_freeze /where/it/was on".to_string();
        assert!(k.calls.contains(&held), "{:?}", k.calls);
        assert_eq!(newest(&d, "reverse-shell").outcome, "failed", "all gone");
    }

    /// Code scanning alert #96: journald's pid is never acted on while the
    /// journald process found at start holds it. Once another process
    /// holds it -- journald was killed and the pid taken -- that process is
    /// acted on like any other, and the pid stays unprotected.
    #[test]
    fn journalds_pid_protects_only_the_journald_found_at_start() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(dir.path());
        k.pid_cgroups
            .insert(JOURNALD.pid, "/user.slice/session-2.scope".to_string());
        let at = |d: &mut Daemon, start: u64| {
            let mut src = FakeProc::default();
            src.add(p(1, 0, "/usr/lib/systemd/systemd"));
            src.starts.insert(JOURNALD.pid, start);
            d.procs = Box::new(src);
        };
        let mut c = commit_event(JOURNALD.pid);
        c.hdr.ts_ns = 10_000;
        let outcome = |d: &Daemon| {
            d.store
                .read_all()
                .unwrap()
                .into_iter()
                .rev()
                .find(|a| a.rule == "reverse-shell")
                .expect("reverse-shell alert")
                .outcome
        };

        at(&mut d, JOURNALD.start_ns);
        d.on_commit(&c, k.as_mut());
        assert_eq!(outcome(&d), "suppressed", "journald itself");
        assert!(d.quarantines.list().is_empty());

        at(&mut d, 5_000);
        d.on_commit(&c, k.as_mut());
        assert_eq!(outcome(&d), "frozen", "another process on its pid");
        assert_eq!(d.policy.journald(), None);

        at(&mut d, JOURNALD.start_ns);
        assert!(
            !d.policy.is_protected(JOURNALD.pid, ""),
            "forgotten for good"
        );
    }

    #[test]
    fn a_freeze_rule_actually_freezes_and_records_the_quarantine() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(dir.path());
        d.on_commit(&commit_event(200), k.as_mut());

        let frozen = d
            .store
            .read_all()
            .unwrap()
            .into_iter()
            .find(|a| a.rule == "reverse-shell")
            .expect("reverse-shell alert");
        assert_eq!(frozen.outcome, "frozen");
        assert_eq!(d.quarantines.list().len(), 1);
        let q = d
            .quarantines
            .get(&frozen.id)
            .expect("registered by alert id");
        assert_eq!(q.root_pid, 200);
        assert!(k.frozen.contains(&q.cgroup));
        assert!(k.quarantined.contains(&q.cgroup_id));
    }

    #[test]
    fn a_failed_action_becomes_a_critical_alert_and_freezes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(dir.path());
        // The cgroup name carries a generated id, so fail by prefix.
        k.fail_all_prefixed = Some("cgroup_freeze".to_string());

        d.on_commit(&commit_event(200), k.as_mut());

        let stored = d.store.read_all().unwrap();
        let failed = stored
            .iter()
            .find(|a| a.rule == "reverse-shell")
            .expect("alert exists");
        assert_eq!(failed.outcome, "failed");
        assert!(
            failed.message.contains("cgroup_freeze"),
            "the error is named: {}",
            failed.message
        );
        assert_eq!(failed.severity, "critical", "a failed action is critical");
        assert!(d.quarantines.list().is_empty());
        assert!(k.frozen.is_empty(), "nothing is left frozen");
    }

    #[test]
    fn the_storm_brake_downgrades_later_freezes() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(dir.path());
        d.brake = crate::engine::StormBrake::new(1);

        d.on_commit(&commit_event(200), k.as_mut());
        d.on_commit(&commit_event(200), k.as_mut());

        let outcomes: Vec<String> = d
            .store
            .read_all()
            .unwrap()
            .into_iter()
            .filter(|a| a.rule == "reverse-shell")
            .map(|a| a.outcome)
            .collect();
        assert_eq!(outcomes, vec!["frozen", "braked"]);
        assert!(
            d.store
                .read_all()
                .unwrap()
                .iter()
                .any(|a| a.rule == "storm-brake" && a.severity == "critical"),
            "engaging the brake is itself a critical alert"
        );
    }

    /// Code scanning alert #63: a new thread is no new process. A fork
    /// record whose child is the forking process itself -- a CLONE_THREAD
    /// clone, should the kernel side ever report one -- leaves the entry as
    /// it was: its executable and parent are kept, not made its own parent.
    #[test]
    fn a_fork_record_for_a_thread_leaves_the_process_entry_alone() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(dir.path());
        let before = d.table.get(200).cloned().expect("200 is in the table");
        let mut h: EventHeader = unsafe { std::mem::zeroed() };
        h.kind = EventKind::Fork as u8;
        h.pid = 200;
        h.ppid = 1;
        h.matched_rule = -1;
        let ev = RawEvent {
            hdr: h,
            payload: EventPayload {
                proc_: sentinel_common::wire::ProcPayload {
                    child_pid: 200,
                    exit_code: 0,
                },
            },
        };
        d.on_event(&ev, k.as_mut());
        let after = d.table.get(200).expect("200 is still in the table");
        assert_eq!(after.ppid, before.ppid, "not its own parent");
        assert_eq!(after.exe, before.exe);
    }

    #[test]
    fn exit_removes_the_pid_from_the_table() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(dir.path());
        let mut h: EventHeader = unsafe { std::mem::zeroed() };
        h.kind = EventKind::Exit as u8;
        h.pid = 200;
        h.matched_rule = -1;
        let ev = RawEvent {
            hdr: h,
            payload: EventPayload {
                proc_: sentinel_common::wire::ProcPayload {
                    child_pid: 200,
                    exit_code: 0,
                },
            },
        };
        d.on_event(&ev, k.as_mut());
        assert!(d.table.get(200).is_none());
    }

    #[test]
    fn an_exited_ancestor_still_appears_in_the_alert_chain() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(dir.path());
        // 200 forks 201, then 200 exits: 201 is an orphan whose parent is a
        // tombstone. Its alert must still name what that parent was.
        d.table.on_fork(200, 201);
        d.table.on_exit(200);
        let mut c = commit_event(201);
        c.hdr.ppid = 200;
        d.on_commit(&c, k.as_mut());
        let a = d
            .store
            .read_all()
            .unwrap()
            .into_iter()
            .find(|a| a.rule == "reverse-shell")
            .expect("the orphan still matches");
        assert_eq!(
            a.ancestors.first().map(|x| x.exe.as_str()),
            Some("/usr/bin/bash"),
            "the dead parent is in the chain: {:?}",
            a.ancestors
        );
    }

    /// Code scanning alert #77: the orphan execs once its parent is gone, so
    /// `/proc` and the commit record name pid 1 as its parent. The exec's
    /// alert still names the parent that forked it.
    #[test]
    fn an_orphan_that_execs_keeps_its_dead_parent_in_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(dir.path());
        d.table.on_fork(200, 201);
        d.table.on_exit(200);
        let mut src = FakeProc::default();
        src.add(p(1, 0, "/usr/lib/systemd/systemd"));
        src.add(p(201, 1, "/usr/bin/bash"));
        d.procs = Box::new(src);
        let mut c = commit_event(201);
        c.hdr.ppid = 1;
        d.on_commit(&c, k.as_mut());
        let a = d
            .store
            .read_all()
            .unwrap()
            .into_iter()
            .find(|a| a.rule == "reverse-shell")
            .expect("the orphan's exec matches");
        let chain: Vec<(u32, &str)> = a
            .ancestors
            .iter()
            .map(|x| (x.pid, x.exe.as_str()))
            .collect();
        assert_eq!(
            chain,
            vec![(200, "/usr/bin/bash"), (1, "/usr/lib/systemd/systemd")],
            "the reaper does not replace the dead parent"
        );
    }

    #[test]
    fn a_connect_feeds_the_beacon_detector() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(dir.path());
        d.detectors = crate::engine::Detectors::new(
            &sentinel_rules::config::Beacon {
                min_connects: 3,
                max_cov: 0.2,
                allow: vec![],
                severity: "high".to_string(),
                action: "alert".to_string(),
            },
            &sentinel_rules::config::DnsTunnel::default(),
        );
        for i in 0..4u64 {
            let mut h: EventHeader = unsafe { std::mem::zeroed() };
            h.kind = EventKind::Connect as u8;
            h.pid = 200;
            h.matched_rule = -1;
            h.ts_ns = i * 5_000_000_000;
            let ev = RawEvent {
                hdr: h,
                payload: EventPayload {
                    net: NetPayload {
                        family: 2,
                        proto: 6,
                        addr: [10, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        port: 443,
                        _pad: 0,
                    },
                },
            };
            k.advance_ms(5_000);
            d.on_event(&ev, k.as_mut());
        }
        assert!(
            d.store
                .read_all()
                .unwrap()
                .iter()
                .any(|a| a.rule == "beacon"),
            "a periodic connect raises a beacon alert"
        );
    }

    /// Programs that hold up the kernel when it is asked about them can take every thread that
    /// asks. That is told, and again after a while as long as it lasts.
    #[test]
    fn programs_that_keep_the_daemon_waiting_are_told() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(dir.path());
        let told = |d: &Daemon| -> Vec<Alert> {
            let all = d.store.read_all().unwrap();
            all.into_iter()
                .filter(|a| a.rule == "kept-waiting")
                .collect()
        };
        d.check_drops(k.as_mut());
        assert!(told(&d).is_empty());
        d.procs = Box::new(FakeProc {
            stuck: Some(vec![200, 4242]),
            ..FakeProc::default()
        });
        d.check_drops(k.as_mut());
        k.advance_ms(KEPT_WAITING_AFTER_NS / 1_000_000 - 1);
        d.check_drops(k.as_mut());
        assert!(told(&d).is_empty(), "it may be over in a moment");
        for _ in 0..3 {
            k.advance_ms(1);
            d.check_drops(k.as_mut());
        }
        let all = told(&d);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].severity, "high");
        assert!(all[0].message.ends_with("pid 200, 4242"), "{:?}", all[0]);
        assert_eq!(
            all[0].event["programs"],
            serde_json::json!([
                { "pid": 200, "exe": "/usr/bin/bash", "uid": 1000 },
                { "pid": 4242, "exe": "", "uid": null },
            ])
        );
        k.advance_ms(KEPT_WAITING_EVERY_NS / 1_000_000);
        d.check_drops(k.as_mut());
        assert_eq!(told(&d).len(), 2);
        // It is over, and starts again.
        d.procs = Box::new(FakeProc::default());
        k.advance_ms(KEPT_WAITING_EVERY_NS / 1_000_000);
        d.check_drops(k.as_mut());
        d.procs = Box::new(FakeProc {
            stuck: Some(vec![]),
            ..FakeProc::default()
        });
        d.check_drops(k.as_mut());
        assert_eq!(told(&d).len(), 2);
    }

    /// What could not be found out at the start is looked for again.
    #[test]
    fn a_program_without_a_name_is_looked_at_again() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(dir.path());
        let with = |exe: &str| {
            let mut src = FakeProc::default();
            src.add(p(500, 1, ""));
            if !exe.is_empty() {
                src.exes.insert(500, exe.to_string());
            }
            Box::new(src)
        };
        d.procs = with("");
        d.seed_table();
        d.procs = with("/usr/bin/late");
        d.check_drops(k.as_mut());
        assert_eq!(d.table.get(500).unwrap().exe, "/usr/bin/late");
        // With all of them known there is no need.
        d.seed_table();
        d.procs = with("/usr/bin/other");
        k.advance_ms(REFRESH_EVERY_NS / 1_000_000);
        d.check_drops(k.as_mut());
        assert_eq!(d.table.get(500).unwrap().exe, "/usr/bin/late");
    }

    #[test]
    fn a_ring_drop_raises_one_sensor_overflow_alert() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(dir.path());
        k.drops_value = 5;
        d.check_drops(k.as_mut());
        d.check_drops(k.as_mut());
        let overflows = d
            .store
            .read_all()
            .unwrap()
            .into_iter()
            .filter(|a| a.rule == "sensor-overflow")
            .count();
        assert_eq!(overflows, 1, "only an increase alerts");

        k.drops_value = 9;
        d.check_drops(k.as_mut());
        d.check_drops(k.as_mut());
        let overflows = d
            .store
            .read_all()
            .unwrap()
            .into_iter()
            .filter(|a| a.rule == "sensor-overflow")
            .count();
        assert_eq!(overflows, 2);
    }

    /// What ended without a record of it goes from the table, once that is past
    /// the look at `/proc`. A process that took the number stays.
    #[test]
    fn dead_entries_are_swept_out() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(dir.path());
        let mut src = FakeProc::default();
        for (pid, ppid) in [(1, 0), (500, 1)] {
            src.add(Proc {
                pid,
                ppid,
                ..Default::default()
            });
        }
        d.procs = Box::new(src);
        d.seed_table();
        for pid in [600, 601, 602] {
            d.table.on_fork_at(500, pid, 1_000);
        }
        let look = |d: &mut Daemon, k: &mut Box<FakeKernel>| {
            k.advance_ms(REFRESH_EVERY_NS / 1_000_000);
            d.check_drops(k.as_mut());
        };
        look(&mut d, &mut k);
        // A commit alone says nothing of the forks.
        d.handled_ns = u64::MAX;
        look(&mut d, &mut k);
        assert!(d.table.get(600).is_some(), "a fork of it may be queued");
        d.table.on_fork_at(1, 601, 2_000);
        d.events_ns = u64::MAX;
        look(&mut d, &mut k);
        let left: Vec<bool> = [1, 500, 600, 601, 602]
            .iter()
            .map(|pid| d.table.get(*pid).is_some())
            .collect();
        assert_eq!(left, [true, true, false, true, false]);
    }

    #[test]
    fn parse_generation_reads_the_id_in_the_form_apply_sends() {
        let text = "id = 7\nparent = 6\ncreated = \"2026-11-03T21:14:05Z\"\n\
                    manifest_commit = \"3f9c2a1\"\n\
                    kernels = [\"linux-cachyos 7.3.0-4\"]\n\
                    package_set_sha256 = \"ab\"\n";
        assert_eq!(parse_generation(text).unwrap(), "gen-0007");
        assert_eq!(parse_generation("id = 1234\n").unwrap(), "gen-1234");
    }

    #[test]
    fn parse_generation_refuses_what_it_cannot_name() {
        assert!(parse_generation("").is_err());
        assert!(parse_generation("id = \"7\"\n").is_err());
        assert!(parse_generation("id = 0\n").is_err());
        assert!(parse_generation("id = 10000\n").is_err());
        assert!(parse_generation("= broken").is_err());
        assert!(parse_generation("parent = 3\n").is_err());
    }

    #[test]
    fn an_undecodable_event_is_dropped_without_an_alert() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(dir.path());
        let mut ev = exec_event(200);
        ev.hdr.kind = 200;
        d.on_event(&ev, k.as_mut());
        assert!(
            d.store.read_all().unwrap().is_empty(),
            "an unknown kind must not be dispatched as an exec"
        );
    }

    // S5 §2.6 (review): a read method holds the daemon lock only to copy
    // what it needs; the store is read with the lock released, so a big
    // store cannot stall the drain, and with it the heartbeat.
    #[test]
    fn a_read_method_reads_the_store_with_the_daemon_lock_released() {
        let dir = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(dir.path());
        d.raise_unguarded(true, false, 1_700_000_000_000);
        let id = d.store.read_all().unwrap()[0].id.clone();
        let daemon = std::sync::Arc::new(std::sync::Mutex::new(d));
        let handover = crate::handover::Handover::default();
        for (method, params, want) in [
            (
                "ListAlerts",
                serde_json::json!({}),
                "unguarded-start".to_string(),
            ),
            ("GetAlert", serde_json::json!({ "id": id }), id.clone()),
            (
                "VerifyChain",
                serde_json::json!({}),
                r#""ok":true"#.to_string(),
            ),
        ] {
            let free = std::rc::Rc::new(std::cell::Cell::new(None));
            {
                let (free, daemon) = (free.clone(), daemon.clone());
                crate::alert::READ_HOOK.set(Some(Box::new(move || {
                    free.set(Some(daemon.try_lock().is_ok()))
                })));
            }
            let out = crate::varlink::read_reply(method, &params, &daemon, &handover);
            assert_eq!(
                free.get(),
                Some(true),
                "{method}: the store was read under the lock"
            );
            let out = String::from_utf8_lossy(&out);
            assert!(out.contains(&want), "{method}: {out}");
        }
    }

    #[test]
    fn the_quarantine_list_says_when_a_service_is_killed() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        let mut q = action::Quarantine {
            alert_id: "A1".to_string(),
            cgroup: String::new(),
            cgroup_id: 1,
            pids: vec![200],
            original: Default::default(),
            root_pid: 200,
            killed: false,
            frozen_at_ns: 1,
            deadline_ns: None,
            unsure: Vec::new(),
            leaky: false,
            on: None,
        };
        let listed = |d: &Daemon| {
            let source = d.read_source(crate::varlink::StoreRead::Nothing);
            source.quarantines[0].get("deadlineNs").cloned()
        };
        d.quarantines.insert(q.clone());
        assert_eq!(listed(&d), None);
        q.deadline_ns = Some(30_000_000_000);
        d.quarantines.insert(q);
        assert_eq!(listed(&d), Some(30_000_000_000u64.into()));
    }

    #[test]
    fn status_and_the_quarantine_list_read_no_store() {
        let dir = tempfile::tempdir().unwrap();
        let (d, _k) = daemon(dir.path());
        let daemon = std::sync::Mutex::new(d);
        let handover = crate::handover::Handover::default();
        for method in ["Status", "ListQuarantine"] {
            crate::alert::READ_HOOK.set(Some(Box::new(|| panic!("the store was read"))));
            crate::varlink::read_reply(method, &serde_json::json!({}), &daemon, &handover);
            assert!(
                crate::alert::READ_HOOK.take().is_some(),
                "{method} read the store"
            );
        }
    }

    const DL_PACK: &str = r#"
[[rule]]
id = "dl"
on = "exec"
severity = "high"
action = "deny"
match = { exe_on = ["/home/x/dl", "/dev/shm"] }
"#;

    fn dl_daemon(dir: &std::path::Path) -> (Daemon, Box<FakeKernel>) {
        let (mut d, mut k) = daemon(dir);
        let rules =
            sentinel_rules::load_files(&[("dl.toml".to_string(), DL_PACK.to_string())].into())
                .unwrap();
        d.rules = crate::engine::RuleSet::compile(rules).unwrap();
        k.exe_on
            .insert("/home/x/dl".to_string(), crate::plan::ExeOn::NotRoot);
        k.exe_on.insert(
            "/dev/shm".to_string(),
            crate::plan::ExeOn::Fs(sentinel_common::wire::FsId {
                kind: sentinel_common::wire::FILE_ID_DEV,
                dev: 10,
                id: 10,
            }),
        );
        (d, k)
    }

    #[test]
    fn an_exe_on_path_that_is_no_filesystem_root_is_one_critical_alert() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = dl_daemon(tmp.path());
        d.check_exe_on(k.as_mut());
        assert_eq!(k.rule_swaps, 1, "nothing was in force");
        d.check_exe_on(k.as_mut());
        assert_eq!(k.rule_swaps, 1, "the same answer again changes nothing");
        let hits: Vec<_> = d
            .store
            .read_all()
            .unwrap()
            .into_iter()
            .filter(|a| a.rule == "exe-on-not-root")
            .collect();
        assert_eq!(hits.len(), 1, "reported once");
        assert_eq!(hits[0].severity, "critical");
        assert_eq!(hits[0].event["exe_on"], "/home/x/dl");
        assert_eq!(hits[0].event["rules"], serde_json::json!(["dl"]));
        assert!(hits[0].message.contains("not the root of a filesystem"));
    }

    #[test]
    fn a_path_that_becomes_a_root_and_stops_being_one_is_reported_again() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = dl_daemon(tmp.path());
        d.check_exe_on(k.as_mut());
        k.exe_on.insert("/home/x/dl".to_string(), shm(11));
        d.check_exe_on(k.as_mut());
        k.exe_on
            .insert("/home/x/dl".to_string(), crate::plan::ExeOn::NotRoot);
        d.check_exe_on(k.as_mut());
        let n = d
            .store
            .read_all()
            .unwrap()
            .iter()
            .filter(|a| a.rule == "exe-on-not-root")
            .count();
        assert_eq!(n, 2);
    }

    #[test]
    fn an_untrusted_usr_is_a_critical_alert() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        d.raise_usr_identity("/usr is not the root of a filesystem", 1);
        let a = d
            .store
            .read_all()
            .unwrap()
            .into_iter()
            .find(|a| a.rule == "usr-identity")
            .unwrap();
        assert_eq!(a.severity, "critical");
        assert!(a.message.contains("allows exec only from /usr's mount"));
        assert_eq!(a.event["why"], "/usr is not the root of a filesystem");
    }

    #[test]
    fn a_mount_change_that_moves_an_exe_on_path_swaps_the_rules_in_again() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = dl_daemon(tmp.path());
        d.check_exe_on(k.as_mut()); // the start's look
        let swaps = k.rule_swaps;
        d.filesystems_changed(k.as_mut());
        assert_eq!(k.rule_swaps, swaps, "nothing moved: no swap");
        k.exe_on.insert(
            "/home/x/dl".to_string(),
            crate::plan::ExeOn::Fs(sentinel_common::wire::FsId {
                kind: sentinel_common::wire::FILE_ID_DEV,
                dev: 12,
                id: 12,
            }),
        );
        d.filesystems_changed(k.as_mut());
        assert_eq!(k.rule_swaps, swaps + 1, "the planner re-resolves on a swap");
    }

    /// The load could not tell what /dev/shm is, and the first look after it could. Nothing
    /// changed after that, so no rule on /dev/shm was in force for the whole boot.
    #[test]
    fn a_look_that_differs_from_the_loads_swaps_the_rules_in_again() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = dl_daemon(tmp.path());
        k.swap_rules(&d.rules.tables).unwrap();
        k.exe_on_in_force
            .insert("/dev/shm".to_string(), crate::plan::ExeOn::Missing);
        let (swaps, known) = (k.rule_swaps, d.kernel_rules.len());
        d.check_exe_on(k.as_mut());
        assert_eq!(k.rule_swaps, swaps + 1);
        assert_eq!(k.exe_on_in_force["/dev/shm"], shm(10));
        assert_eq!(d.kernel_rules.len(), known + 1, "hits are read by them");
        d.check_exe_on(k.as_mut());
        d.filesystems_changed(k.as_mut());
        assert_eq!(k.rule_swaps, swaps + 1);
    }

    #[test]
    fn a_failed_re_resolve_is_tried_again_at_the_next_change() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = dl_daemon(tmp.path());
        d.check_exe_on(k.as_mut());
        k.exe_on
            .insert("/dev/shm".to_string(), crate::plan::ExeOn::Missing);
        k.fail_all_prefixed = Some("swap_rules".to_string());
        d.filesystems_changed(k.as_mut());
        k.fail_all_prefixed = None;
        let swaps = k.rule_swaps;
        d.filesystems_changed(k.as_mut());
        assert_eq!(k.rule_swaps, swaps + 1);
    }

    #[test]
    fn a_usr_identity_lost_on_a_mount_change_is_a_critical_alert() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = dl_daemon(tmp.path());
        k.usr_alert = Some("/usr is not the root of a filesystem".to_string());
        d.filesystems_changed(k.as_mut());
        d.filesystems_changed(k.as_mut());
        let n = d
            .store
            .read_all()
            .unwrap()
            .iter()
            .filter(|a| a.rule == "usr-identity")
            .count();
        assert_eq!(n, 1, "said once, when it changed");
    }

    const PW_PACK: &str = r#"
[[rule]]
id = "persistence-write"
on = "write_refused"
severity = "medium"
action = "alert"
match = { managed_home = true }
"#;

    fn refused(tid: u32, root: sentinel_common::wire::FileId, ts_ns: u64) -> RawEvent {
        let mut ev = exec_event(200);
        ev.hdr.kind = EventKind::WriteRefused as u8;
        ev.hdr.tid = tid;
        ev.hdr.ts_ns = ts_ns;
        // SAFETY: plain data; the open variant is written whole here.
        unsafe {
            ev.payload.open = std::mem::zeroed();
            ev.payload.open.mount_root = root;
        }
        ev
    }

    #[test]
    fn one_refusal_reported_twice_within_a_millisecond_is_one_alert() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        let rules =
            sentinel_rules::load_files(&[("pw.toml".to_string(), PW_PACK.to_string())].into())
                .unwrap();
        d.rules = crate::engine::RuleSet::compile(rules).unwrap();
        let id = sentinel_common::wire::FileId::dev(0, 40, 7);
        d.binds = crate::resolve::HomeBinds::parse("/home/u/.bashrc\n");
        k.home_binds.insert("/home/u/.bashrc".to_string(), id);
        d.refresh_binds(k.as_mut());
        d.on_event(&refused(200, id, 1_000_000), k.as_mut());
        d.on_event(&refused(200, id, 1_400_000), k.as_mut()); // the same refusal
        d.on_event(&refused(201, id, 1_500_000), k.as_mut()); // another thread
        d.on_event(&refused(200, id, 9_000_000), k.as_mut()); // a later write
        let n = d
            .store
            .read_all()
            .unwrap()
            .iter()
            .filter(|a| a.rule == "persistence-write")
            .count();
        assert_eq!(n, 3);
    }

    #[test]
    fn a_short_lived_exec_is_recorded_from_its_commit() {
        // 300 is gone from /proc when the daemon reads its record: its image
        // and argv come from the record, its parent from the fork.
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        d.table.on_fork(200, 300);
        let mut c = crate::resolve::test_commit(300, "/usr/bin/true", b"PATH=/usr/bin\0", false);
        c.hdr.ppid = 200;
        let argv = b"/usr/bin/true\0marker\0";
        c.argv[..argv.len()].copy_from_slice(argv);
        c.argv_len = argv.len() as u16;
        d.on_commit(&c, k.as_mut());
        let p = d.table.get(300).expect("recorded");
        assert_eq!(p.exe, "/usr/bin/true");
        assert_eq!(p.argv, "/usr/bin/true marker");
        assert_eq!(p.ppid, 200);
    }

    #[test]
    fn a_commit_handled_after_its_exit_alerts_and_leaves_no_entry() {
        // A commit can surface after its pid's exit (table::MAX_RECENT_EXITS).
        // It still alerts, with the chain its fork gave it, and does not
        // leave the pid in the table.
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        d.table.on_fork(200, 300);
        d.table.on_exit(300);
        let mut c = commit_event(300);
        c.hdr.ppid = 200;
        d.on_commit(&c, k.as_mut());
        let a = d
            .store
            .read_all()
            .unwrap()
            .into_iter()
            .find(|a| a.rule == "ld-preload")
            .expect("the commit alerts");
        assert_eq!(a.process.as_ref().unwrap().pid, 300);
        assert!(d.table.get_any(300).is_none(), "the exited pid is gone");
    }

    #[test]
    fn a_kernel_hit_alert_names_the_program_the_exec_named() {
        // The table keeps the caller's image (the exec may never run); the
        // alert of the check record names what was executed.
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        let mut ev = exec_event(200);
        ev.hdr.matched_rule = 0;
        ev.hdr.kverdict = KVerdict::Denied as u8;
        let path = b"/dev/shm/x";
        // SAFETY: exec_event built the exec variant.
        unsafe {
            ev.payload.exec.exe[..path.len()].copy_from_slice(path);
            ev.payload.exec.exe_len = path.len() as u16;
        }
        d.on_event(&ev, k.as_mut());
        let a = d
            .store
            .read_all()
            .unwrap()
            .pop()
            .expect("the kernel hit alerts");
        assert_eq!(a.outcome, "denied");
        assert_eq!(a.process.as_ref().unwrap().exe, "/dev/shm/x");
        assert_eq!(d.table.get(200).unwrap().exe, "/usr/bin/bash");
    }

    /// A flood can cost the daemon the record of a program's start: 12 loops at once left it
    /// 7,922 alerts about nobody, each a first one (spec 2026-12-23 alert grouping §3.3). What
    /// the event itself says names the process then.
    #[test]
    fn a_process_whose_start_was_lost_is_named_by_its_event() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        for (pid, path) in [
            (901, "/dev/shm/x"),
            (902, "/dev/shm/x"),
            (903, "/dev/shm/y"),
        ] {
            let mut ev = exec_event(pid);
            ev.hdr.matched_rule = 0;
            ev.hdr.kverdict = KVerdict::Denied as u8;
            // SAFETY: exec_event built the exec variant.
            unsafe {
                ev.payload.exec.exe[..path.len()].copy_from_slice(path.as_bytes());
                ev.payload.exec.exe_len = path.len() as u16;
            }
            d.on_event(&ev, k.as_mut());
        }
        // An event that names no program still has its process and its user.
        d.on_event(
            &guard_event(EventKind::Signal, 904, GuardReason::Signal, true),
            k.as_mut(),
        );
        let alerts = d.store.read_all().unwrap();
        let told: Vec<(u32, u32, &str, u64)> = alerts
            .iter()
            .map(|a| {
                let p = a.process.as_ref().expect("it names a process");
                (p.pid, p.uid, p.exe.as_str(), a.repeat)
            })
            .collect();
        assert_eq!(
            told,
            [
                (901, 1000, "/dev/shm/x", 0),
                (902, 1000, "/dev/shm/x", 2),
                (903, 1000, "/dev/shm/y", 0),
                (904, 1000, "", 0),
            ]
        );
    }

    #[test]
    fn a_check_record_changes_no_process_image() {
        // An exec that fails after the check never commits (S5 §3.2).
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        let mut ev = exec_event(200);
        let path = b"/tmp/never-ran";
        // SAFETY: exec_event built the exec variant.
        unsafe {
            ev.payload.exec.exe[..path.len()].copy_from_slice(path);
            ev.payload.exec.exe_len = path.len() as u16;
        }
        d.on_event(&ev, k.as_mut());
        assert_eq!(d.table.get(200).unwrap().exe, "/usr/bin/bash");
    }

    #[test]
    fn a_ring_record_is_dispatched_by_its_kind() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        d.on_record(&crate::Record::Commit(commit_event(200)), k.as_mut());
        assert!(d
            .store
            .read_all()
            .unwrap()
            .iter()
            .any(|a| a.rule == "ld-preload"));
    }

    #[test]
    fn a_truncated_environment_is_recorded_in_the_alert() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        let mut c = commit_event(200);
        c.env_total = 9000;
        c.env_incomplete = 1; // the kernel could not keep every LD_ entry
        d.on_commit(&c, k.as_mut());
        let a = d
            .store
            .read_all()
            .unwrap()
            .into_iter()
            .find(|a| a.rule == "ld-preload")
            .unwrap();
        assert_eq!(a.event["env_truncated"], true);
        assert_eq!(a.event["env_bytes"], 9000);
    }

    #[test]
    fn commits_lost_to_a_full_ring_are_a_sensor_overflow_naming_it() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        k.commit_drops_value = 12;
        d.check_drops(k.as_mut());
        d.check_drops(k.as_mut());
        let hits: Vec<_> = d
            .store
            .read_all()
            .unwrap()
            .into_iter()
            .filter(|a| a.rule == "sensor-overflow")
            .collect();
        assert_eq!(hits.len(), 1, "only an increase alerts");
        assert_eq!(hits[0].event["ring"], "commits");
        assert_eq!(hits[0].event["dropped"], 12);
    }

    fn shm(dev: u32) -> crate::plan::ExeOn {
        crate::plan::ExeOn::Fs(sentinel_common::wire::FsId {
            kind: sentinel_common::wire::FILE_ID_DEV,
            dev,
            id: dev as u64,
        })
    }

    fn count_rule(d: &Daemon, rule: &str) -> Vec<crate::alert::Alert> {
        d.store
            .read_all()
            .unwrap()
            .into_iter()
            .filter(|a| a.rule == rule)
            .collect()
    }

    #[test]
    fn a_root_unmounted_after_the_load_is_a_low_alert_not_a_critical_one() {
        // Review F5: tmp.mount stops before the daemon at every shutdown.
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = dl_daemon(tmp.path());
        d.check_exe_on(k.as_mut()); // the start: /home/x/dl is no root
        assert_eq!(count_rule(&d, "exe-on-not-root").len(), 1);
        k.exe_on
            .insert("/dev/shm".to_string(), crate::plan::ExeOn::NotRoot);
        let swaps = k.rule_swaps;
        d.filesystems_changed(k.as_mut());
        assert_eq!(k.rule_swaps, swaps + 1, "the rules are swapped in again");
        assert_eq!(
            count_rule(&d, "exe-on-not-root").len(),
            1,
            "no second critical"
        );
        let gone = count_rule(&d, "exe-on-root-gone");
        assert_eq!(gone.len(), 1);
        assert_eq!(gone[0].severity, "low");
        assert_eq!(gone[0].event["exe_on"], "/dev/shm");
        assert_eq!(gone[0].event["rules"], serde_json::json!(["dl"]));
        assert!(gone[0]
            .message
            .contains("no longer the root of a filesystem"));
        // Mounted again, and unmounted again: low again, never critical.
        k.exe_on.insert("/dev/shm".to_string(), shm(10));
        d.filesystems_changed(k.as_mut());
        k.exe_on
            .insert("/dev/shm".to_string(), crate::plan::ExeOn::NotRoot);
        d.filesystems_changed(k.as_mut());
        assert_eq!(count_rule(&d, "exe-on-root-gone").len(), 2);
        assert_eq!(count_rule(&d, "exe-on-not-root").len(), 1);
    }

    #[test]
    fn a_path_that_never_was_a_root_is_critical_on_a_mount_change_too() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = dl_daemon(tmp.path());
        k.exe_on
            .insert("/dev/shm".to_string(), crate::plan::ExeOn::Missing);
        d.check_exe_on(k.as_mut());
        k.exe_on
            .insert("/dev/shm".to_string(), crate::plan::ExeOn::NotRoot);
        d.filesystems_changed(k.as_mut());
        let crit = count_rule(&d, "exe-on-not-root");
        assert_eq!(crit.len(), 2, "/home/x/dl at the start, /dev/shm now");
        assert_eq!(crit[1].event["exe_on"], "/dev/shm");
        assert!(count_rule(&d, "exe-on-root-gone").is_empty());
    }

    #[test]
    fn a_refused_feature_probe_is_a_low_alert_not_a_critical_self_guard() {
        // systemd --user's libbpf probes at every login (S5 §4 gauntlet, P3).
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        d.on_event(
            &guard_event(EventKind::Bpf, 200, GuardReason::BpfProbe, true),
            k.as_mut(),
        );
        let alerts = d.read_view().alerts;
        assert!(
            alerts.iter().all(|a| a.rule != "self-guard"),
            "no critical self-guard"
        );
        let a = alerts
            .iter()
            .find(|a| a.rule == "bpf-probe-refused")
            .expect("a bpf-probe-refused alert");
        assert_eq!(a.severity, "low");
        assert_eq!(a.outcome, "denied");
        assert_eq!(a.event["guard"], "bpf-probe");
        assert_eq!(a.message, guard_message(GuardReason::BpfProbe));
        assert_eq!(a.process.as_ref().unwrap().pid, 200);
    }
}
