//! Dispatch: which rules a resolved event hits, and what the outcome is
//! before any action runs (spec §5.3, §6).

use std::collections::{HashMap, VecDeque};

use globset::{Glob, GlobSet, GlobSetBuilder};
use ipnet::IpNet;
use sentinel_common::event::{Action, EventKind, Mode};
use sentinel_common::rule::KRule;
use sentinel_common::wire::KVerdict;
use sentinel_detect::beacon::{Beacon, BeaconConfig, BeaconReason};
use sentinel_detect::dns_tunnel::{DnsReason, DnsTunnel, DnsTunnelConfig};
use sentinel_rules::builtin::Builtin;
use sentinel_rules::matcher::{compile_all, UserRule};
use sentinel_rules::model::Rule;
use sentinel_rules::validate::parse_duration_ms;
use sentinel_rules::window::{Recorded, WindowState};
use sentinel_rules::{compile::Tables, RuleError};

use crate::kernel::ActiveSet;
use crate::resolve::Resolved;

/// What happened, or would have happened (spec §6, §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Alerted,
    Denied,
    WouldDeny,
    Frozen,
    WouldFreeze,
    Killed,
    WouldKill,
    /// The target is never acted on (spec §6).
    Suppressed,
    /// The storm brake is engaged (spec §6, Task 11).
    Braked,
    /// The action itself failed (spec §6, §12).
    Failed,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Alerted => "alerted",
            Outcome::Denied => "denied",
            Outcome::WouldDeny => "would-deny",
            Outcome::Frozen => "frozen",
            Outcome::WouldFreeze => "would-freeze",
            Outcome::Killed => "killed",
            Outcome::WouldKill => "would-kill",
            Outcome::Suppressed => "suppressed",
            Outcome::Braked => "braked",
            Outcome::Failed => "failed",
        }
    }
}

/// One rule hit on one event, before any action has run.
#[derive(Debug, Clone)]
pub struct Decision {
    pub rule_index: u32,
    pub rule_id: String,
    pub desc: String,
    pub severity: String,
    pub action: Action,
    pub mode: Mode,
    pub outcome: Outcome,
}

impl Decision {
    /// Does the daemon still have to do something, or is this alert-only?
    pub fn acts(&self) -> bool {
        matches!(self.outcome, Outcome::Frozen | Outcome::Killed)
    }
}

/// The `systemd-journald` process the daemon found at start: its pid, and
/// when the process holding that pid started (`ProcSource::start_boot_ns`).
/// The pid alone names whatever process gets the number next (code
/// scanning alert #96); the pair names this process only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Journald {
    pub pid: u32,
    pub start_ns: u64,
}

/// Where the system manager runs `systemd-journald`: the image and the unit
/// [`find_journald`] takes for it.
pub const JOURNALD_EXE: &str = "/usr/lib/systemd/systemd-journald";
pub const JOURNALD_UNIT: &str = "systemd-journald.service";

/// The running `systemd-journald`: the process that runs [`JOURNALD_EXE`]
/// as the system manager's [`JOURNALD_UNIT`] -- not any image whose name
/// ends in `systemd-journald`, which any user may name a program -- with
/// its start read after that, so the pair is the process seen. `None` when
/// there is none, or it is gone before its start is read.
pub fn find_journald(src: &dyn crate::proc::ProcSource) -> Option<Journald> {
    src.pids().into_iter().find_map(|pid| {
        let p = src.read(pid)?;
        if p.kthread || !p.system_unit || p.unit != JOURNALD_UNIT {
            return None;
        }
        if src.exe_link(pid).unwrap_or(p.exe) != JOURNALD_EXE {
            return None;
        }
        let start_ns = src.start_boot_ns(pid)?;
        Some(Journald { pid, start_ns })
    })
}

/// A detector whose table overflowed with live keys (code scanning alerts
/// #100, #101) says so at this severity, and never acts.
pub const SATURATED_SEVERITY: &str = "medium";

/// Copy every field of the object `src` into the object `dst`.
fn merge_json(dst: &mut serde_json::Value, src: &serde_json::Value) {
    if let (Some(dst), Some(src)) = (dst.as_object_mut(), src.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
}

/// Which processes are never frozen or killed (spec §6).
pub struct Policy {
    /// The daemon's own tgid.
    pub self_tgid: u32,
    /// `systemd-journald`, while the process found at start holds its pid;
    /// `None` once it does not ([`Policy::forget_journald`]), or if none
    /// ran.
    journald: Option<Journald>,
    never_act_on: GlobSet,
}

impl Policy {
    pub fn new(self_tgid: u32, journald: Option<Journald>, never_act_on: Vec<String>) -> Policy {
        let mut b = GlobSetBuilder::new();
        for g in &never_act_on {
            // Validated by `config::validate`; a bad glob here is a bug.
            if let Ok(glob) = Glob::new(g) {
                b.add(glob);
            }
        }
        Policy {
            self_tgid,
            journald,
            never_act_on: b.build().unwrap_or_else(|_| GlobSet::empty()),
        }
    }

    /// PID 1, PID 2, the daemon, journald and `never_act_on` units.
    /// The same daemon and journald pids with another `never_act_on` list
    /// (S5 §2.4: a removed entry is unprotected at once).
    pub fn with_never_act_on(&self, never_act_on: Vec<String>) -> Policy {
        Policy::new(self.self_tgid, self.journald, never_act_on)
    }

    /// The journald process the pid still names, if any.
    pub fn journald(&self) -> Option<Journald> {
        self.journald
    }

    /// The journald process found at start no longer holds its pid (code
    /// scanning alert #96): from now on the number is any process's. A
    /// journald started since is protected by `never_act_on` alone.
    pub fn forget_journald(&mut self) {
        self.journald = None;
    }

    /// The caller has checked, for an event of `pid`, that the journald
    /// process still holds the pid ([`Policy::forget_journald`]).
    pub fn is_protected(&self, pid: u32, unit: &str) -> bool {
        pid <= 2
            || pid == self.self_tgid
            || self.journald.is_some_and(|j| j.pid == pid)
            || (!unit.is_empty() && self.never_act_on.is_match(unit))
    }

    /// The same, plus every kernel thread.
    ///
    /// Kernel threads are never acted on (spec §6) and `pid <= 2` does not
    /// cover them: a kworker is an ordinary pid. It is told by `PF_KTHREAD`
    /// (`Resolved::kthread`), never by an empty `exe` (code scanning alert
    /// #94): a user process's `exe` reads empty too, while it is gone or
    /// unreadable, and exempting that let a process whose main thread had
    /// exited -- its `/proc/<pid>/exe` no longer resolves -- run past every
    /// freeze and kill rule.
    ///
    /// `never_act_on` is matched against the unit only when it is the system
    /// manager's own (`Resolved::system_unit`): a user's `systemd-evil.service`
    /// under `user@<uid>.service` is not exempt (code scanning alert #1).
    pub fn is_protected_event(&self, r: &Resolved) -> bool {
        let unit = if r.system_unit { r.unit.as_str() } else { "" };
        self.is_protected(r.pid, unit) || r.kthread
    }
}

fn action_from_u8(v: u8) -> Action {
    match v {
        1 => Action::Deny,
        2 => Action::Freeze,
        3 => Action::Kill,
        _ => Action::Alert,
    }
}

fn mode_from_u8(v: u8) -> Mode {
    if v == Mode::Audit as u8 {
        Mode::Audit
    } else {
        Mode::Enforce
    }
}

/// The compiled rule set, plus one window counter per windowed rule.
pub struct RuleSet {
    pub rules: Vec<Rule>,
    pub tables: Tables,
    pub user: Vec<UserRule>,
    windows: HashMap<u32, WindowState>,
}

impl RuleSet {
    /// Compile a loaded rule list. Fails with the same errors `aios plan` prints.
    pub fn compile(rules: Vec<Rule>) -> Result<RuleSet, Vec<RuleError>> {
        let (tables, user) = compile_all(&rules)?;
        let mut windows = HashMap::new();
        for u in &user {
            if let Some(w) = &u.window {
                // `within` was validated at load time.
                let ms = parse_duration_ms(&w.within).unwrap_or(60_000);
                windows.insert(u.index, WindowState::new(w.count, ms));
            }
        }
        Ok(RuleSet {
            rules,
            tables,
            user,
            windows,
        })
    }

    /// How many rules of each kind, for `Status` (spec §10.1).
    pub fn counts(&self) -> (usize, usize) {
        (self.tables.rules.len(), self.user.len())
    }

    /// The window key for a hit, per the rule's `by` (spec §5.1).
    fn window_key(by: &str, r: &Resolved) -> String {
        match by {
            "uid" => r.uid.to_string(),
            "unit" => r.unit.clone(),
            "dest" => r
                .net
                .as_ref()
                .map(|(a, p)| format!("{a}:{p}"))
                .unwrap_or_default(),
            // "exe" and anything else
            _ => r.exe.clone(),
        }
    }

    /// Build the outcome for one rule hit, applying audit mode and protection.
    fn outcome_for(action: Action, mode: Mode, protected: bool) -> Outcome {
        if mode == Mode::Audit {
            return match action {
                Action::Alert => Outcome::Alerted,
                Action::Deny => Outcome::WouldDeny,
                Action::Freeze => Outcome::WouldFreeze,
                Action::Kill => Outcome::WouldKill,
            };
        }
        match action {
            Action::Alert => Outcome::Alerted,
            // A user rule can never be `deny` (§5.3), so this arm is only
            // reached for a kernel rule, whose verdict the caller overrides.
            Action::Deny => Outcome::Denied,
            Action::Freeze | Action::Kill if protected => Outcome::Suppressed,
            Action::Freeze => Outcome::Frozen,
            Action::Kill => Outcome::Killed,
        }
    }

    /// A windowed rule's map was full of live keys and some were evicted
    /// for this event's (code scanning alert #103): their counts start over,
    /// so a process spreading its events over enough keys could stay under
    /// the threshold. Reported under the rule's id, alert-only, at
    /// [`SATURATED_SEVERITY`], whatever the rule's action: the event's
    /// process may be a busy one, not the one whose count went.
    fn saturated(&self, idx: u32, mode: Mode, keys: usize) -> Decision {
        let r = &self.rules[idx as usize];
        Decision {
            rule_index: idx,
            rule_id: r.id.clone(),
            desc: format!(
                "{} -- window saturated: {keys} keys inside the window, the least advanced \
                 evicted",
                r.desc
            ),
            severity: SATURATED_SEVERITY.to_string(),
            action: Action::Alert,
            mode,
            outcome: Outcome::Alerted,
        }
    }

    fn decision(&self, idx: u32, action: Action, mode: Mode, outcome: Outcome) -> Decision {
        let r = &self.rules[idx as usize];
        Decision {
            rule_index: idx,
            rule_id: r.id.clone(),
            desc: r.desc.clone(),
            severity: r.severity.clone(),
            action,
            mode,
            outcome,
        }
    }

    /// Every user-space rule this event hits, in source order. The kernel's
    /// own match is named by [`KernelGenerations::decide`]: it was judged by
    /// whichever rules the kernel held then, not necessarily these.
    pub fn decide(&mut self, r: &Resolved, policy: &Policy, now_ms: u64) -> Vec<Decision> {
        // S5 §3.2: a user exec rule runs on the exec's commit record, once;
        // a check record exists only because a kernel rule matched.
        if r.kind == EventKind::Exec && !r.commit {
            return Vec::new();
        }
        let mut out = Vec::new();
        let protected = policy.is_protected_event(r);

        let view = r.as_event();
        let hits: Vec<(u32, Action, Mode, Option<String>)> = self
            .user
            .iter()
            .filter(|u| u.on == r.kind && u.matches(&view))
            .map(|u| {
                (
                    u.index,
                    u.action,
                    u.mode,
                    u.window.as_ref().map(|w| w.by.clone()),
                )
            })
            .collect();

        for (idx, action, mode, by) in hits {
            if let Some(by) = by {
                let key = Self::window_key(&by, r);
                let rec = self
                    .windows
                    .get_mut(&idx)
                    .map(|w| w.observe(&key, now_ms))
                    .unwrap_or(Recorded {
                        fired: true,
                        saturated: None,
                    });
                if let Some(keys) = rec.saturated {
                    out.push(self.saturated(idx, mode, keys));
                }
                if !rec.fired {
                    continue;
                }
            }
            let outcome = Self::outcome_for(action, mode, protected);
            out.push(self.decision(idx, action, mode, outcome));
        }

        out
    }
}

/// The rule id of a kernel hit whose rules user space no longer knows (S5
/// §1.6): a set never loaded by this instance (the previous instance's, after
/// a restart), a generation older than the ones kept, or a position its
/// rules lack. The hit is still reported -- a kernel denial is never dropped
/// for want of a name.
pub const PREVIOUS_GENERATION: &str = Builtin::PreviousGeneration.id();

/// At most this many generations of kernel rules are kept to name hits by.
/// Events can sit in the ring across many quick swaps -- the drain shares the
/// daemon's lock with `LoadGeneration` -- and [`KernelGenerations::drained`]
/// lets go of the ones no unread event can need; this bounds the rest.
pub const MAX_GENERATIONS: usize = 256;

/// One generation's kernel rules, as user space needs them to name a hit:
/// where and since when the kernel held them, the compiled rules by
/// position, and the source rules those name.
#[derive(Debug, Clone)]
struct KernelGeneration {
    at: ActiveSet,
    krules: Vec<KRule>,
    /// `(id, desc, severity)` of source rule `i`, which `KRule::index` names.
    names: Vec<(String, String, String)>,
}

/// The kernel rule generations a hit still in the ring may have been judged
/// by, newest first (S5 §1.6). `matched_rule` is a position in the set the
/// hook read, and an event can be drained after the swap that replaced that
/// set's rules -- or after the next one, which wrote the same set again.
#[derive(Debug, Clone, Default)]
pub struct KernelGenerations {
    gens: VecDeque<KernelGeneration>,
}

impl KernelGenerations {
    /// The kernel now holds `rs`'s tables, as `at` says.
    pub fn loaded(&mut self, at: ActiveSet, rs: &RuleSet) {
        self.gens.push_front(KernelGeneration {
            at,
            krules: rs.tables.rules.clone(),
            names: rs
                .rules
                .iter()
                .map(|r| (r.id.clone(), r.desc.clone(), r.severity.clone()))
                .collect(),
        });
        self.gens.truncate(MAX_GENERATIONS);
    }

    /// An event stamped `ts_ns` came out of the ring: let go of the
    /// generations no event still in it can have been judged by. Let H be
    /// the newest generation in force at `ts_ns`. The hook that stamped it
    /// started after H's first grace-period wait began (else the wait would
    /// have outlasted it, and `ts_ns < since_ns`), and that wait began after
    /// H-1's first wait had outlasted every hook on H-3 and older. So every
    /// event of H-3 and older was reserved before this one, and the ring is
    /// read in reservation order: none is left. H-2 and H-1 are kept.
    pub fn drained(&mut self, ts_ns: u64) {
        if let Some(h) = self.gens.iter().position(|g| g.at.since_ns <= ts_ns) {
            self.gens.truncate(h + 3);
        }
    }

    pub fn len(&self) -> usize {
        self.gens.len()
    }

    pub fn is_empty(&self) -> bool {
        self.gens.is_empty()
    }

    /// The generation that judged an event of `set` stamped at `ts_ns`: the
    /// newest one in that set that was already in force then.
    fn judged_by(&self, set: u8, ts_ns: u64) -> Option<&KernelGeneration> {
        self.gens
            .iter()
            .find(|g| g.at.set == set && g.at.since_ns <= ts_ns)
    }

    /// The decision for the kernel's own match on this event, if it had one
    /// (spec §5.3): named by the rules that judged it, or, when those are no
    /// longer known, as a [`PREVIOUS_GENERATION`] hit -- critical when the
    /// kernel denied.
    pub fn decide(&self, r: &Resolved, protected: bool) -> Option<Decision> {
        if r.matched_rule < 0 {
            return None;
        }
        // `matched_rule` is a position in the kernel's own RULES set, which
        // holds only the kernel-evaluable rules -- not an index into the
        // source list. The compiled `KRule` carries the source index for
        // exactly this reason.
        let hit = self.judged_by(r.set, r.ts_ns).and_then(|g| {
            let kr = g.krules.get(r.matched_rule as usize)?;
            Some((kr, g.names.get(kr.index as usize)?))
        });
        let Some((kr, (id, desc, severity))) = hit else {
            return Some(Self::unnamed(r));
        };
        let (action, mode) = (action_from_u8(kr.action), mode_from_u8(kr.mode));
        // The kernel's verdict wins over our own reading of the rule: it is
        // what actually happened in the hook.
        let outcome = match r.kverdict {
            KVerdict::Denied => Outcome::Denied,
            KVerdict::WouldDeny => Outcome::WouldDeny,
            KVerdict::None => RuleSet::outcome_for(action, mode, protected),
        };
        Some(Decision {
            rule_index: kr.index,
            rule_id: id.clone(),
            desc: desc.clone(),
            severity: severity.clone(),
            action,
            mode,
            outcome,
        })
    }

    /// A kernel hit whose rule is not known here: what the kernel did is.
    fn unnamed(r: &Resolved) -> Decision {
        let (action, mode, outcome, severity) = match r.kverdict {
            KVerdict::Denied => (Action::Deny, Mode::Enforce, Outcome::Denied, "critical"),
            KVerdict::WouldDeny => (Action::Deny, Mode::Audit, Outcome::WouldDeny, "medium"),
            KVerdict::None => (Action::Alert, Mode::Enforce, Outcome::Alerted, "medium"),
        };
        Decision {
            rule_index: u32::MAX,
            rule_id: PREVIOUS_GENERATION.to_string(),
            desc: format!(
                "a kernel rule of a previous generation (rule set {}, position {}) matched; \
                 its rules are no longer known",
                r.set, r.matched_rule
            ),
            severity: severity.to_string(),
            action,
            mode,
            outcome,
        }
    }
}

/// The storm-brake window (spec §6: "within a minute").
pub const BRAKE_WINDOW_MS: u64 = 60_000;

/// Caps automatic freezes and kills (spec §6).
pub struct StormBrake {
    limit: u32,
    acts: VecDeque<u64>,
    engaged: bool,
    reported: bool,
}

impl StormBrake {
    pub fn new(limit: u32) -> StormBrake {
        StormBrake {
            limit,
            acts: VecDeque::new(),
            engaged: false,
            reported: false,
        }
    }

    /// Record one automatic act. Returns true when this one must be braked.
    pub fn trip(&mut self, now_ms: u64) -> bool {
        while let Some(&front) = self.acts.front() {
            if now_ms.saturating_sub(front) > BRAKE_WINDOW_MS {
                self.acts.pop_front();
            } else {
                break;
            }
        }
        if self.acts.len() as u32 >= self.limit {
            // Engaging for the first time in this window is itself a critical
            // alert (spec §6); `just_engaged` reports it exactly once.
            self.engaged = true;
            return true;
        }
        self.acts.push_back(now_ms);
        self.engaged = false;
        self.reported = false;
        false
    }

    pub fn engaged(&self) -> bool {
        self.engaged
    }

    /// True the first time the brake engages, false on every later brake.
    pub fn just_engaged(&mut self) -> bool {
        if self.engaged && !self.reported {
            self.reported = true;
            return true;
        }
        false
    }
}

/// A detector hit, shaped like a rule hit so the daemon handles both the same way.
#[derive(Debug, Clone)]
pub struct DetectorHit {
    pub rule: Builtin,
    pub severity: String,
    pub action: Action,
    pub event: serde_json::Value,
    /// The executable the hit is about, for the alert's process reference.
    pub exe: String,
}

/// The two built-in detectors plus their allow lists (spec §5.4).
pub struct Detectors {
    beacon: Beacon,
    dns: DnsTunnel,
    beacon_nets: Vec<IpNet>,
    beacon_exes: GlobSet,
    beacon_severity: String,
    beacon_action: Action,
    dns_severity: String,
    dns_action: Action,
}

impl Detectors {
    pub fn new(
        b: &sentinel_rules::config::Beacon,
        d: &sentinel_rules::config::DnsTunnel,
    ) -> Detectors {
        let mut nets = Vec::new();
        let mut exes = GlobSetBuilder::new();
        for a in &b.allow {
            // `config::validate` has already checked these are a CIDR or a
            // `/`-prefixed glob.
            if let Ok(n) = a.parse::<IpNet>() {
                nets.push(n);
            } else if let Ok(g) = Glob::new(a) {
                exes.add(g);
            }
        }
        Detectors {
            beacon: Beacon::new(BeaconConfig {
                min_connects: b.min_connects,
                max_cov: b.max_cov,
                ..BeaconConfig::default()
            }),
            dns: DnsTunnel::new(DnsTunnelConfig {
                label_len: d.label_len,
                entropy: d.entropy,
                unique_per_min: d.unique_per_min,
                ..DnsTunnelConfig::default()
            }),
            beacon_nets: nets,
            beacon_exes: exes.build().unwrap_or_else(|_| GlobSet::empty()),
            beacon_severity: b.severity.clone(),
            beacon_action: sentinel_rules::validate::parse_action(&b.action)
                .unwrap_or(Action::Alert),
            dns_severity: d.severity.clone(),
            dns_action: sentinel_rules::validate::parse_action(&d.action).unwrap_or(Action::Alert),
        }
    }

    /// Is this (executable, destination) never reported (spec §5.4 `allow`)?
    pub fn beacon_allowed(&self, exe: &str, dest: &str) -> bool {
        if self.beacon_exes.is_match(exe) {
            return true;
        }
        match dest.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
            Ok(ip) => self.beacon_nets.iter().any(|n| n.contains(&ip)),
            Err(_) => false,
        }
    }

    /// Feed one connect to the beacon detector. A saturation (code scanning
    /// alert #100) only alerts, at [`SATURATED_SEVERITY`], whatever the
    /// detector's own action: the process that filled the table may be a
    /// busy client, not the beacon it pushed out.
    pub fn on_connect(
        &mut self,
        exe: &str,
        dest: &str,
        port: u16,
        now_ms: u64,
    ) -> Option<DetectorHit> {
        if self.beacon_allowed(exe, dest) {
            return None;
        }
        let hit = self.beacon.observe(exe, dest, port, now_ms)?;
        let (severity, action, detail) = match hit.reason {
            BeaconReason::Periodic {
                count,
                interval_ms,
                cov,
            } => (
                self.beacon_severity.clone(),
                self.beacon_action,
                serde_json::json!({ "count": count, "interval_ms": interval_ms, "cov": cov }),
            ),
            BeaconReason::Saturated { keys } => (
                SATURATED_SEVERITY.to_string(),
                Action::Alert,
                serde_json::json!({ "reason": "saturated", "keys": keys }),
            ),
        };
        let mut event = serde_json::json!({
            "on": "connect",
            "detector": "beacon",
            "dest": hit.dest,
            "port": hit.port,
        });
        merge_json(&mut event, &detail);
        Some(DetectorHit {
            rule: Builtin::Beacon,
            severity,
            action,
            event,
            exe: hit.exe,
        })
    }

    /// Feed one resolved query name to the DNS-tunnel detector. A saturation
    /// (code scanning alert #101) only alerts, at [`SATURATED_SEVERITY`].
    pub fn on_dns(&mut self, qname: &str, now_ms: u64) -> Option<DetectorHit> {
        let hit = self.dns.observe(qname, now_ms)?;
        let (mut severity, mut action) = (self.dns_severity.clone(), self.dns_action);
        let reason = match &hit.reason {
            DnsReason::HighEntropy { label, bits } => serde_json::json!({
                "reason": "entropy", "label": label, "bits": bits
            }),
            DnsReason::HighRate { unique } => serde_json::json!({
                "reason": "rate", "unique": unique
            }),
            DnsReason::Saturated { domains } => {
                (severity, action) = (SATURATED_SEVERITY.to_string(), Action::Alert);
                serde_json::json!({ "reason": "saturated", "domains": domains })
            }
        };
        let mut event = serde_json::json!({
            "on": "dns",
            "detector": "dns_tunnel",
            "domain": hit.domain,
        });
        merge_json(&mut event, &reason);
        Some(DetectorHit {
            rule: Builtin::DnsTunnel,
            severity,
            action,
            // Host-level: the alert names the domain, not a process (§5.4).
            event,
            exe: String::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc::{FakeProc, Proc};

    #[test]
    fn a_policy_can_be_rebuilt_with_another_never_act_on() {
        let p = Policy::new(7, Some(JOURNALD), vec!["a.service".to_string()]);
        let q = p.with_never_act_on(vec![]);
        assert!(p.is_protected(500, "a.service"));
        assert!(!q.is_protected(500, "a.service"));
        assert!(q.is_protected(7, ""), "the daemon itself stays protected");
        assert!(q.is_protected(9, ""), "and journald");
    }
    use crate::resolve::{HomeBinds, Resolved};
    use crate::table::Table;
    use sentinel_common::event::EventKind;
    use sentinel_common::wire::{EventHeader, EventPayload, ExecPayload, RawEvent};

    const PACK: &str = r#"
[[rule]]
id = "exec-memfd"
on = "exec"
severity = "critical"
action = "deny"
match = { exe_memfd = true }

[[rule]]
id = "ld-preload"
on = "exec"
severity = "medium"
action = "alert"
match = { env_ld = true }

[[rule]]
id = "reverse-shell"
on = "exec"
severity = "high"
action = "freeze"
match = { exe = ["/usr/bin/bash"], stdio_socket = true }
except = { ancestors = ["/usr/bin/sshd"] }

[[rule]]
id = "any-stdio"
on = "exec"
severity = "high"
action = "freeze"
match = { stdio_socket = true }

[[rule]]
id = "noisy"
on = "exec"
severity = "low"
action = "alert"
match = { exe = ["/usr/bin/noisy"] }
window = { count = 3, within = "60s", by = "exe" }

[[rule]]
id = "audited"
on = "exec"
severity = "medium"
action = "freeze"
mode = "audit"
match = { exe = ["/usr/bin/audited"] }
"#;

    /// A user rule first, then two kernel rules: the kernel reports a position
    /// in its own map, which is not the index of the source rule.
    const PACK_KERNEL_LAST: &str = r#"
[[rule]]
id = "u-first"
on = "exec"
severity = "low"
action = "alert"
match = { env_ld = true }

[[rule]]
id = "k-memfd"
on = "exec"
severity = "critical"
action = "deny"
match = { exe_memfd = true }

[[rule]]
id = "k-deleted"
on = "exec"
severity = "high"
action = "deny"
match = { exe_deleted = true }
"#;

    fn ruleset_from(pack: &str) -> RuleSet {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("pack.toml"), pack).unwrap();
        let rules = sentinel_rules::load_dir(dir.path()).expect("pack is valid");
        RuleSet::compile(rules).expect("pack compiles")
    }

    fn ruleset() -> RuleSet {
        ruleset_from(PACK)
    }

    fn proc_at(pid: u32, ppid: u32, exe: &str, unit: &str) -> Proc {
        Proc {
            pid,
            ppid,
            exe: exe.to_string(),
            argv: exe.to_string(),
            uid: 1000,
            unit: unit.to_string(),
            system_unit: true,
            cgroup_id: 77,
            ..Proc::default()
        }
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

    /// The commit of `pid` running `exe` (LD_PRELOAD from /tmp in its
    /// environment when `env_ld`, stdio on a TCP socket when `stdio`), with
    /// the table and /proc wired to it.
    fn exec_for(pid: u32, exe: &str, unit: &str, env_ld: bool, stdio: bool) -> (Resolved, Table) {
        let mut src = FakeProc::default();
        src.add(proc_at(1, 0, "/usr/lib/systemd/systemd", "init.scope"));
        src.add(proc_at(pid, 1, exe, unit));
        let mut t = Table::default();
        t.seed(&src);
        let env: &[u8] = if env_ld {
            b"LD_PRELOAD=/tmp/x.so\0"
        } else {
            b"PATH=/usr/bin\0"
        };
        let c = crate::resolve::test_commit(pid, exe, env, stdio);
        (Resolved::from_commit(&c, &t, &src), t)
    }

    /// The check record of `pid`, whose table entry runs `exe`: what the
    /// kernel reports when one of its rules matched.
    fn check_for(pid: u32, exe: &str) -> Resolved {
        let mut src = FakeProc::default();
        src.add(proc_at(1, 0, "/usr/lib/systemd/systemd", "init.scope"));
        src.add(proc_at(pid, 1, exe, "session-2.scope"));
        let mut t = Table::default();
        t.seed(&src);
        Resolved::from_raw(&exec_event(pid), &t, &src, &HomeBinds::default()).expect("a known kind")
    }

    const JOURNALD: Journald = Journald {
        pid: 9,
        start_ns: 1_000,
    };

    fn policy() -> Policy {
        Policy::new(7, Some(JOURNALD), vec!["systemd-*.service".to_string()])
    }

    #[test]
    fn a_user_rule_hit_produces_a_decision_naming_the_rule() {
        let mut rs = ruleset();
        let (r, _) = exec_for(200, "/usr/bin/bash", "session-2.scope", true, false);
        let d = rs.decide(&r, &policy(), 0);
        let ids: Vec<&str> = d.iter().map(|x| x.rule_id.as_str()).collect();
        assert_eq!(ids, vec!["ld-preload"]);
        assert_eq!(d[0].action, Action::Alert);
        assert_eq!(d[0].outcome, Outcome::Alerted);
        assert_eq!(d[0].severity, "medium");
    }

    #[test]
    fn except_suppresses_a_rule() {
        let mut rs = ruleset();
        let mut src = FakeProc::default();
        src.add(proc_at(1, 0, "/usr/lib/systemd/systemd", "init.scope"));
        src.add(proc_at(100, 1, "/usr/bin/sshd", "sshd.service"));
        src.add(proc_at(200, 100, "/usr/bin/bash", "session-2.scope"));
        let mut t = Table::default();
        t.seed(&src);
        let c = crate::resolve::test_commit(200, "/usr/bin/bash", b"", true);
        let r = Resolved::from_commit(&c, &t, &src);
        let d = rs.decide(&r, &policy(), 0);
        assert!(
            d.iter().all(|x| x.rule_id != "reverse-shell"),
            "sshd ancestor must suppress it: {:?}",
            d.iter().map(|x| &x.rule_id).collect::<Vec<_>>()
        );
    }

    /// A history holding `rs` alone, as loaded in `set` since `since_ns`.
    fn loaded(rs: &RuleSet, set: u8, since_ns: u64) -> KernelGenerations {
        let mut k = KernelGenerations::default();
        k.loaded(ActiveSet { set, since_ns }, rs);
        k
    }

    /// A kernel hit at `pos`, judged by `set` at `ts_ns`.
    fn kernel_hit(pos: i32, set: u8, ts_ns: u64, v: KVerdict) -> Resolved {
        let mut r = check_for(200, "/usr/bin/x");
        r.matched_rule = pos;
        r.set = set;
        r.ts_ns = ts_ns;
        r.kverdict = v;
        r
    }

    #[test]
    fn a_kernel_matched_event_becomes_a_decision_with_the_kernel_verdict() {
        let k = loaded(&ruleset(), 1, 100);
        // The kernel matched its first rule (exec-memfd) and denied it.
        let d = k
            .decide(&kernel_hit(0, 1, 150, KVerdict::Denied), false)
            .unwrap();
        assert_eq!(d.rule_id, "exec-memfd");
        assert_eq!(d.outcome, Outcome::Denied);
        assert_eq!(d.action, Action::Deny);
    }

    #[test]
    fn an_event_with_no_kernel_hit_has_no_kernel_decision() {
        let k = loaded(&ruleset(), 1, 100);
        assert!(k
            .decide(&kernel_hit(-1, 1, 150, KVerdict::None), false)
            .is_none());
    }

    #[test]
    fn a_kernel_hit_is_named_by_its_source_rule_not_its_map_position() {
        let rs = ruleset_from(PACK_KERNEL_LAST);
        // The kernel reports position 1 in its own RULES map, which holds only
        // the two kernel rules: that is source rule 2, not source rule 1.
        assert_eq!(rs.tables.rules[1].index, 2);
        assert_eq!(rs.rules[1].id, "k-memfd");
        let k = loaded(&rs, 0, 0);
        let d = k
            .decide(&kernel_hit(1, 0, 10, KVerdict::Denied), false)
            .unwrap();
        assert_eq!(d.rule_id, "k-deleted", "named the wrong source rule");
        assert_eq!(d.severity, "high");
    }

    #[test]
    fn a_would_deny_verdict_reports_would_deny() {
        let k = loaded(&ruleset(), 0, 0);
        let d = k
            .decide(&kernel_hit(0, 0, 10, KVerdict::WouldDeny), false)
            .unwrap();
        assert_eq!(d.outcome, Outcome::WouldDeny);
    }

    #[test]
    fn an_event_judged_by_the_old_set_after_a_swap_names_the_old_rule() {
        // Generation A: exec-memfd first. Generation B: k-memfd at position 0
        // is a different rule, k-deleted at position 1.
        let a = ruleset();
        let b = ruleset_from(PACK_KERNEL_LAST);
        let mut k = KernelGenerations::default();
        k.loaded(
            ActiveSet {
                set: 1,
                since_ns: 100,
            },
            &a,
        );
        k.loaded(
            ActiveSet {
                set: 0,
                since_ns: 200,
            },
            &b,
        );
        // Judged by A (set 1) before the swap, drained after it.
        let d = k
            .decide(&kernel_hit(0, 1, 150, KVerdict::Denied), false)
            .unwrap();
        assert_eq!(d.rule_id, "exec-memfd");
        // Judged by B.
        let d = k
            .decide(&kernel_hit(1, 0, 250, KVerdict::Denied), false)
            .unwrap();
        assert_eq!(d.rule_id, "k-deleted");
    }

    #[test]
    fn two_generations_in_one_set_are_told_apart_by_time() {
        // A in set 1, B in set 0, C in set 1 again: an event of set 1 from
        // before C was written is A's, not C's.
        let (a, b, c) = (
            ruleset(),
            ruleset_from(PACK_KERNEL_LAST),
            ruleset_from(PACK_KERNEL_LAST),
        );
        let mut k = KernelGenerations::default();
        k.loaded(
            ActiveSet {
                set: 1,
                since_ns: 100,
            },
            &a,
        );
        k.loaded(
            ActiveSet {
                set: 0,
                since_ns: 200,
            },
            &b,
        );
        k.loaded(
            ActiveSet {
                set: 1,
                since_ns: 300,
            },
            &c,
        );
        let d = k
            .decide(&kernel_hit(0, 1, 150, KVerdict::Denied), false)
            .unwrap();
        assert_eq!(d.rule_id, "exec-memfd", "an A event named by C's rule");
        let d = k
            .decide(&kernel_hit(0, 1, 350, KVerdict::Denied), false)
            .unwrap();
        assert_eq!(d.rule_id, "k-memfd");
    }

    #[test]
    fn a_denial_from_a_set_with_no_known_rules_is_still_a_critical_alert() {
        // After a restart: the previous instance's set, whose rules this
        // instance never had.
        let k = loaded(&ruleset(), 1, 100);
        let d = k
            .decide(&kernel_hit(0, 0, 150, KVerdict::Denied), false)
            .unwrap();
        assert_eq!(d.rule_id, PREVIOUS_GENERATION);
        assert_eq!(d.severity, "critical");
        assert_eq!(d.outcome, Outcome::Denied);
        assert_eq!(d.action, Action::Deny);
        assert!(d.desc.contains("set 0"), "{}", d.desc);
        assert!(!d.acts());
    }

    #[test]
    fn a_denial_older_than_every_known_generation_is_still_reported() {
        let k = loaded(&ruleset(), 1, 100);
        let d = k
            .decide(&kernel_hit(0, 1, 50, KVerdict::Denied), false)
            .unwrap();
        assert_eq!(d.rule_id, PREVIOUS_GENERATION);
        assert_eq!(d.outcome, Outcome::Denied);
    }

    #[test]
    fn an_out_of_range_kernel_position_is_reported_not_dropped() {
        let k = loaded(&ruleset(), 0, 0);
        let d = k
            .decide(&kernel_hit(99, 0, 10, KVerdict::Denied), false)
            .unwrap();
        assert_eq!(d.rule_id, PREVIOUS_GENERATION);
        assert_eq!(d.severity, "critical");
        assert!(d.desc.contains("position 99"), "{}", d.desc);
    }

    #[test]
    fn an_unattributed_alert_only_hit_is_reported_at_medium() {
        let k = KernelGenerations::default();
        let d = k
            .decide(&kernel_hit(0, 1, 10, KVerdict::None), false)
            .unwrap();
        assert_eq!(d.rule_id, PREVIOUS_GENERATION);
        assert_eq!(d.severity, "medium");
        assert_eq!(d.outcome, Outcome::Alerted);
        let d = k
            .decide(&kernel_hit(0, 1, 10, KVerdict::WouldDeny), false)
            .unwrap();
        assert_eq!(d.outcome, Outcome::WouldDeny);
    }

    #[test]
    fn many_quick_swaps_keep_every_generation_an_unread_event_may_need() {
        // swap_atomic: 100 swaps while the drain, which shares the daemon's
        // lock with LoadGeneration, lags behind them.
        let rs = ruleset();
        let mut k = KernelGenerations::default();
        for g in 0..100u64 {
            k.loaded(
                ActiveSet {
                    set: (g % 2) as u8,
                    since_ns: 100 * (g + 1),
                },
                &rs,
            );
        }
        let d = k
            .decide(&kernel_hit(0, 0, 150, KVerdict::Denied), false)
            .unwrap();
        assert_eq!(
            d.rule_id, "exec-memfd",
            "the first generation is still known"
        );
    }

    #[test]
    fn at_most_max_generations_are_kept() {
        let rs = ruleset();
        let mut k = KernelGenerations::default();
        for g in 0..(MAX_GENERATIONS as u64 + 2) {
            k.loaded(
                ActiveSet {
                    set: (g % 2) as u8,
                    since_ns: 100 * (g + 1),
                },
                &rs,
            );
        }
        assert_eq!(k.len(), MAX_GENERATIONS);
        // The first generation (set 0, since 100) is gone; still reported.
        let d = k
            .decide(&kernel_hit(0, 0, 150, KVerdict::Denied), false)
            .unwrap();
        assert_eq!(d.rule_id, PREVIOUS_GENERATION);
    }

    /// Generations A..D, alternating sets 1, 0, 1, 0, from t = 100 to 400.
    fn four_generations() -> KernelGenerations {
        let rs = ruleset();
        let mut k = KernelGenerations::default();
        for (g, set) in [1u8, 0, 1, 0].into_iter().enumerate() {
            k.loaded(
                ActiveSet {
                    set,
                    since_ns: 100 * (g as u64 + 1),
                },
                &rs,
            );
        }
        k
    }

    #[test]
    fn a_drained_event_lets_go_of_generations_no_unread_event_can_name() {
        // An event stamped after D's boundary was reserved after every hook
        // on A had finished (D's first wait outlasted them by two swaps), so
        // nothing of A's is still in the ring. B and C may be.
        let mut k = four_generations();
        k.drained(450);
        assert_eq!(k.len(), 3);
        let d = k
            .decide(&kernel_hit(0, 1, 150, KVerdict::Denied), false)
            .unwrap();
        assert_eq!(d.rule_id, PREVIOUS_GENERATION, "A was let go");
        let d = k
            .decide(&kernel_hit(0, 0, 250, KVerdict::Denied), false)
            .unwrap();
        assert_eq!(d.rule_id, "exec-memfd", "B is kept");
    }

    #[test]
    fn an_old_drained_event_lets_go_of_nothing_still_needed() {
        let mut k = four_generations();
        k.drained(250); // B's: A, B, C and D may all still be in the ring
        assert_eq!(k.len(), 4);
        k.drained(50); // older than every generation
        assert_eq!(k.len(), 4);
    }

    #[test]
    fn an_audit_rule_reports_what_it_would_have_done() {
        let mut rs = ruleset();
        let (r, _) = exec_for(200, "/usr/bin/audited", "session-2.scope", false, false);
        let d = rs.decide(&r, &policy(), 0);
        assert_eq!(d[0].rule_id, "audited");
        assert_eq!(d[0].outcome, Outcome::WouldFreeze);
        assert!(!d[0].acts(), "an audit rule never acts");
    }

    #[test]
    fn a_windowed_rule_fires_only_on_the_nth_event() {
        let mut rs = ruleset();
        let (r, _) = exec_for(200, "/usr/bin/noisy", "session-2.scope", false, false);
        assert!(rs.decide(&r, &policy(), 0).is_empty(), "1st");
        assert!(rs.decide(&r, &policy(), 1000).is_empty(), "2nd");
        let d = rs.decide(&r, &policy(), 2000);
        assert_eq!(d.len(), 1, "3rd fires");
        assert_eq!(d[0].rule_id, "noisy");
    }

    /// Code scanning alert #103: a windowed rule whose map fills with live
    /// keys evicts some, and says so, under its own id, alert-only, however
    /// it acts on a hit.
    #[test]
    fn a_saturated_window_alerts_once_a_window() {
        let mut rs = ruleset_from(
            r#"
[[rule]]
id = "spray"
on = "exec"
severity = "high"
action = "kill"
match = { exe = ["/usr/bin/noisy"] }
window = { count = 3, within = "60s", by = "uid" }
"#,
        );
        let (mut r, _) = exec_for(200, "/usr/bin/noisy", "session-2.scope", false, false);
        let mut saturated = Vec::new();
        for uid in 0..2 * sentinel_rules::window::MAX_KEYS as u32 {
            r.uid = 10_000 + uid;
            saturated.extend(rs.decide(&r, &policy(), u64::from(uid)));
        }
        assert_eq!(saturated.len(), 1, "{saturated:#?}");
        let d = &saturated[0];
        assert_eq!(d.rule_id, "spray");
        assert_eq!(
            (d.action, d.outcome, d.severity.as_str()),
            (Action::Alert, Outcome::Alerted, SATURATED_SEVERITY)
        );
        assert!(d.desc.contains("window saturated"), "{}", d.desc);
        assert!(!d.acts());
    }

    #[test]
    fn a_windowed_rule_forgets_events_outside_the_window() {
        let mut rs = ruleset();
        let (r, _) = exec_for(200, "/usr/bin/noisy", "session-2.scope", false, false);
        rs.decide(&r, &policy(), 0);
        rs.decide(&r, &policy(), 1000);
        // The first two fall outside a 60 s window by now.
        assert!(rs.decide(&r, &policy(), 200_000).is_empty());
    }

    #[test]
    fn protected_processes_are_suppressed_not_acted_on() {
        let mut rs = ruleset();
        // pid 1
        let (r1, _) = exec_for(1, "/usr/bin/bash", "init.scope", false, true);
        // the daemon itself (policy says tgid 7)
        let (r2, _) = exec_for(7, "/usr/bin/bash", "session-2.scope", false, true);
        // journald (policy says pid 9)
        let (r3, _) = exec_for(9, "/usr/bin/bash", "session-2.scope", false, true);
        // a never_act_on unit
        let (r4, _) = exec_for(300, "/usr/bin/bash", "systemd-logind.service", false, true);
        for r in [r1, r2, r3, r4] {
            let d = rs.decide(&r, &policy(), 0);
            let hit = d
                .iter()
                .find(|x| x.rule_id == "reverse-shell")
                .expect("rule hit");
            assert_eq!(
                hit.outcome,
                Outcome::Suppressed,
                "pid {} unit {}",
                r.pid,
                r.unit
            );
            assert!(!hit.acts());
        }
    }

    /// Code scanning alert #1: `never_act_on` names units of the system manager. A user
    /// service of the same name -- `systemd-evil.service` under `user@1000.service` -- is
    /// acted on like any other process.
    #[test]
    fn a_user_unit_named_like_a_never_act_on_unit_is_acted_on() {
        let mut rs = ruleset();
        let (mut r, _) = exec_for(300, "/usr/bin/bash", "systemd-evil.service", false, true);
        r.system_unit = false;
        let d = rs.decide(&r, &policy(), 0);
        let hit = d
            .iter()
            .find(|x| x.rule_id == "reverse-shell")
            .expect("rule hit");
        assert_ne!(hit.outcome, Outcome::Suppressed);
        assert!(hit.acts());
    }

    #[test]
    fn a_kernel_thread_is_protected() {
        let mut rs = ruleset();
        // A kworker: an ordinary pid, no image, PF_KTHREAD. Spec §6 never
        // acts on it, and pid <= 2 does not cover it.
        let (mut r, _) = exec_for(420, "", "", false, true);
        r.kthread = true;
        assert!(
            !policy().is_protected(420, ""),
            "the pid and unit checks alone do not cover a kworker"
        );
        let d = rs.decide(&r, &policy(), 0);
        let hit = d
            .iter()
            .find(|x| x.rule_id == "any-stdio")
            .expect("rule hit");
        assert_eq!(hit.outcome, Outcome::Suppressed);
        assert!(!hit.acts());
    }

    /// Code scanning alert #94: a user process whose image reads empty --
    /// its main thread exited, so `/proc/<pid>/exe` no longer resolves --
    /// is no kernel thread, and is acted on like any process.
    #[test]
    fn a_user_process_with_no_executable_is_acted_on() {
        let mut rs = ruleset();
        let (r, _) = exec_for(420, "", "", false, true);
        assert!(r.exe.is_empty() && !r.kthread);
        let d = rs.decide(&r, &policy(), 0);
        let hit = d
            .iter()
            .find(|x| x.rule_id == "any-stdio")
            .expect("rule hit");
        assert_eq!(hit.outcome, Outcome::Frozen);
        assert!(hit.acts());
    }

    /// Code scanning alert #96: journald is the process found at start,
    /// never just its pid.
    #[test]
    fn journald_is_the_system_units_image_and_its_start() {
        let journald = |pid: u32, exe: &str, unit: &str, system_unit: bool| Proc {
            system_unit,
            ..proc_at(pid, 1, exe, unit)
        };
        let mut src = FakeProc::default();
        // Lower pids that only look like it: any user may name a program
        // systemd-journald, or run the image outside its unit.
        src.add(journald(
            300,
            "/home/u/systemd-journald",
            JOURNALD_UNIT,
            true,
        ));
        src.add(journald(301, JOURNALD_EXE, "session-2.scope", true));
        src.add(journald(302, JOURNALD_EXE, JOURNALD_UNIT, false));
        assert_eq!(find_journald(&src), None, "none of them is journald");
        src.add(journald(400, JOURNALD_EXE, JOURNALD_UNIT, true));
        assert_eq!(find_journald(&src), None, "its start is unreadable: gone");
        src.starts.insert(400, 5_000);
        assert_eq!(
            find_journald(&src),
            Some(Journald {
                pid: 400,
                start_ns: 5_000
            })
        );
    }

    #[test]
    fn a_forgotten_journald_pid_is_any_process() {
        let mut p = policy();
        assert!(p.is_protected(9, ""));
        p.forget_journald();
        assert!(!p.is_protected(9, ""));
        assert_eq!(p.journald(), None);
        assert_eq!(p.with_never_act_on(vec![]).journald(), None);
    }

    #[test]
    fn an_alert_rule_on_a_protected_process_still_alerts() {
        let mut rs = ruleset();
        let (r, _) = exec_for(1, "/usr/bin/bash", "init.scope", true, false);
        let d = rs.decide(&r, &policy(), 0);
        let hit = d.iter().find(|x| x.rule_id == "ld-preload").unwrap();
        assert_eq!(
            hit.outcome,
            Outcome::Alerted,
            "protection only blocks freeze and kill, not alerting"
        );
    }

    #[test]
    fn kernel_threads_are_protected() {
        let p = policy();
        assert!(p.is_protected(2, ""), "kthreadd");
        assert!(p.is_protected(1, ""), "pid 1");
        assert!(!p.is_protected(4242, "session-2.scope"));
    }

    #[test]
    fn the_brake_engages_after_the_configured_count() {
        let mut b = StormBrake::new(2);
        assert!(!b.trip(0), "1st act allowed");
        assert!(!b.trip(100), "2nd act allowed");
        assert!(b.trip(200), "3rd act is braked");
        assert!(b.engaged(), "the brake reports itself engaged");
    }

    #[test]
    fn the_brake_reports_engaging_only_once() {
        let mut b = StormBrake::new(1);
        b.trip(0);
        assert!(b.trip(10) && b.just_engaged(), "first brake reports");
        assert!(b.trip(20) && !b.just_engaged(), "later brakes stay quiet");
    }

    #[test]
    fn the_brake_forgets_acts_older_than_a_minute() {
        let mut b = StormBrake::new(2);
        b.trip(0);
        b.trip(1_000);
        assert!(b.trip(2_000), "braked inside the minute");
        assert!(!b.trip(70_000), "the window has rolled past the old acts");
    }

    #[test]
    fn beacon_allow_list_skips_destinations_and_executables() {
        let d = Detectors::new(
            &sentinel_rules::config::Beacon {
                min_connects: 2,
                max_cov: 1.0,
                allow: vec!["9.9.9.9/32".to_string(), "/usr/bin/chronyd".to_string()],
                severity: "high".to_string(),
                action: "alert".to_string(),
            },
            &sentinel_rules::config::DnsTunnel::default(),
        );
        assert!(d.beacon_allowed("/usr/bin/curl", "9.9.9.9"), "CIDR match");
        assert!(d.beacon_allowed("/usr/bin/chronyd", "1.2.3.4"), "exe match");
        assert!(!d.beacon_allowed("/usr/bin/curl", "1.2.3.4"));
    }

    #[test]
    fn a_periodic_connect_fires_the_beacon_detector() {
        let mut d = Detectors::new(
            &sentinel_rules::config::Beacon {
                min_connects: 3,
                max_cov: 0.2,
                allow: vec![],
                severity: "high".to_string(),
                action: "alert".to_string(),
            },
            &sentinel_rules::config::DnsTunnel::default(),
        );
        let mut fired = None;
        for i in 0..4 {
            // The hit lands on the min_connects-th connect; the ones after it
            // return None because `refire_ms` holds the key quiet for an hour,
            // so keep the fire rather than the last answer.
            fired = fired.or(d.on_connect("/usr/bin/implant", "10.0.2.2", 443, i * 5_000));
        }
        let hit = fired.expect("a perfectly periodic connect is a beacon");
        assert_eq!(hit.rule, Builtin::Beacon);
        assert_eq!(hit.severity, "high");
        assert_eq!(hit.action, Action::Alert);
        assert_eq!(hit.event["dest"], "10.0.2.2");
        assert_eq!(hit.event["interval_ms"], 5_000);
    }

    #[test]
    fn a_detector_action_of_freeze_is_carried_through() {
        let mut d = Detectors::new(
            &sentinel_rules::config::Beacon {
                min_connects: 2,
                max_cov: 0.5,
                allow: vec![],
                severity: "critical".to_string(),
                action: "freeze".to_string(),
            },
            &sentinel_rules::config::DnsTunnel::default(),
        );
        let mut fired = None;
        for i in 0..3 {
            fired = fired.or(d.on_connect("/usr/bin/implant", "10.0.2.2", 443, i * 5_000));
        }
        let hit = fired.expect("beacon fires");
        assert_eq!(hit.action, Action::Freeze);
        assert_eq!(hit.severity, "critical");
    }

    #[test]
    fn high_entropy_subdomains_fire_the_dns_detector() {
        let mut d = Detectors::new(
            &sentinel_rules::config::Beacon::default(),
            &sentinel_rules::config::DnsTunnel {
                label_len: 10,
                entropy: 3.0,
                unique_per_min: 1000,
                severity: "high".to_string(),
                action: "alert".to_string(),
            },
        );
        let hit = d
            .on_dns("a7f3k9x2m4q8w1e5r6t0y.example.com", 0)
            .expect("a high-entropy label is a tunnel");
        assert_eq!(hit.rule, Builtin::DnsTunnel);
        assert_eq!(hit.event["domain"], "example.com");
    }

    #[test]
    fn user_exec_rules_run_on_the_commit_never_on_the_check() {
        let mut rs = ruleset();
        // A check record exists only because a kernel rule matched; the
        // user rule `audited` must not fire on it as well (S5 §3.2).
        assert!(rs
            .decide(&check_for(200, "/usr/bin/audited"), &policy(), 0)
            .is_empty());
        let (r, _) = exec_for(200, "/usr/bin/audited", "session-2.scope", false, false);
        assert_eq!(rs.decide(&r, &policy(), 0)[0].rule_id, "audited");
    }
}
