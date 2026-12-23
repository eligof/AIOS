//! What led to an alert (spec 2026-12-23 §3): the events worth reading, each
//! with its program and its time, kept for five minutes and given to an alert
//! as its `context`.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet, VecDeque};

use sentinel_common::event::EventKind;
use sentinel_common::wire::{GuardReason, KVerdict};
use serde_json::Value;

use crate::resolve::Resolved;

/// Entries per alert (core spec §7).
pub const MAX_CONTEXT: usize = 20;
/// How far back a context goes, on the kernel's own clock (`ts_ns`): neither a
/// busy daemon nor a step of the wall clock moves it.
pub const WINDOW_NS: u64 = 5 * 60 * 1_000_000_000;
/// The most one queue holds, by the size of its events: 32 MiB over all of
/// them (core spec §13).
pub const MAX_QUEUE_BYTES: usize = 4 * 1024 * 1024;
/// What an event costs besides its text and its ancestors: the struct, its
/// place in a queue that may be half empty, and two allocations.
const EVENT_COST: usize = 128;
/// The most different entries of one queue a context weighs, of the process
/// and its ancestors, and as many of the programs it started: it bounds what
/// an alert costs in a flood.
const MAX_LINES: usize = 512;

/// The queues: one per kind of event, so that a flood of one kind pushes out
/// only its own. In the order they give way when a context is over its limit
/// and two hold as many entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    Connect,
    Start,
    Module,
    Listen,
    Ptrace,
    Device,
    HomeWrite,
    Guard,
}

const SLOTS: usize = Slot::Guard as usize + 1;

/// The queue of an event, or `None` for one that does not say what a program
/// did: a fork, an exit, a memfd, an ordinary BPF call (spec §3.1).
fn slot(r: &Resolved, guard: Option<GuardReason>) -> Option<Slot> {
    if guard.is_some_and(|g| g != GuardReason::BpfProbe) {
        return Some(Slot::Guard);
    }
    match r.kind {
        EventKind::Connect => Some(Slot::Connect),
        // A start that happened has its commit; a refused one, only its check
        // record.
        EventKind::Exec if r.commit || r.kverdict == KVerdict::Denied => Some(Slot::Start),
        EventKind::Module => Some(Slot::Module),
        EventKind::Listen => Some(Slot::Listen),
        EventKind::Ptrace => Some(Slot::Ptrace),
        EventKind::Open if r.detail["device"] != "none" => Some(Slot::Device),
        EventKind::WriteRefused if r.managed_home => Some(Slot::HomeWrite),
        _ => None,
    }
}

/// An event as an alert's context shows it, but for its time: who did it, and
/// of its detail what a reader needs.
fn entry(r: &Resolved, guard: Option<GuardReason>) -> Value {
    let mut e = serde_json::json!({ "on": r.detail["on"], "pid": r.pid, "exe": r.exe });
    if r.system {
        e["system"] = true.into();
    }
    let keys: &[&str] = match r.kind {
        EventKind::Exec => &[
            "by",
            "by_system",
            "argv",
            "memfd",
            "deleted",
            "env_ld",
            "stdio_socket",
        ],
        EventKind::Connect | EventKind::Listen => &["addr", "port"],
        EventKind::Open if r.detail["device"] != "none" => &["device"],
        EventKind::WriteRefused => &["bind"],
        EventKind::Ptrace => &["target_pid", "target_exe", "target_system"],
        EventKind::Module => &["name", "source", "outside_usr"],
        _ => &[],
    };
    for key in keys {
        match r.detail.get(*key) {
            // A flag that does not hold.
            None | Some(Value::Null | Value::Bool(false)) => {}
            Some(v) => e[*key] = v.clone(),
        }
    }
    if r.kverdict == KVerdict::Denied {
        e["denied"] = true.into();
    }
    if let Some(g) = guard {
        e["guard"] = g.name().into();
    }
    e
}

/// One event, kept.
#[derive(Debug)]
struct Kept {
    ts_ns: u64,
    /// Whose it is, and which processes were above that one at the time, by
    /// serial: a pid comes round again within the window. Its place in the
    /// family stays known after it has ended, when the process table has
    /// forgotten it.
    serial: u64,
    above: Box<[u64]>,
    /// There may be more above it.
    cut: bool,
    /// [`entry`]'s text: keys sorted, so equal events have equal texts.
    json: Box<str>,
}

impl Kept {
    fn cost(&self) -> usize {
        EVENT_COST + self.json.len() + std::mem::size_of_val(&*self.above)
    }
}

#[derive(Debug, Default)]
struct Queue {
    events: VecDeque<Kept>,
    bytes: usize,
    /// The stamp of the newest event the size bound, not age, took out.
    cut_ns: Option<u64>,
}

impl Queue {
    fn push(&mut self, k: Kept) {
        let now = k.ts_ns;
        self.bytes += k.cost();
        self.events.push_back(k);
        while let Some(front) = self.events.front() {
            let old = now.saturating_sub(front.ts_ns) > WINDOW_NS;
            if !old && self.bytes <= MAX_QUEUE_BYTES {
                break;
            }
            if !old {
                self.cut_ns = self.cut_ns.max(Some(front.ts_ns));
            }
            self.bytes -= front.cost();
            self.events.pop_front();
        }
    }
}

/// An alert's context.
#[derive(Debug, Default, PartialEq)]
pub struct Context {
    /// At most [`MAX_CONTEXT`], in the order they first happened.
    pub entries: Vec<Value>,
    /// How many events the limit left out.
    pub left_out: u64,
    /// Events of the last five minutes may be missing: a flood pushed them
    /// out, the kernel had no room for them, or a program is so deep under
    /// others that nobody can say whose it was.
    pub incomplete: bool,
}

/// Equal events of one process, as one entry.
struct Line<'a> {
    slot: usize,
    /// Of the alert's process or an ancestor of it, not of what it started.
    own: bool,
    first_ns: u64,
    last_ns: u64,
    times: u64,
    json: &'a str,
}

/// The recent events, by kind.
#[derive(Debug, Default)]
pub struct Ring {
    queues: [Queue; SLOTS],
    /// When the kernel was last found to have lost records.
    lost_ns: Option<u64>,
}

impl Ring {
    /// Keep `r` for the alerts to come, if it says what a program did. After
    /// the alerts `r` itself raised: a context is what came before.
    pub fn record(&mut self, r: &Resolved, guard: Option<GuardReason>) {
        let Some(slot) = slot(r, guard) else {
            return;
        };
        self.queues[slot as usize].push(Kept {
            ts_ns: r.ts_ns,
            serial: r.serial,
            above: r.ancestor_serials.clone().into(),
            cut: r.chain_cut,
            json: entry(r, guard).to_string().into(),
        });
    }

    /// Records were found lost at `now_ns` (`CLOCK_MONOTONIC`): the contexts
    /// of the next minutes may miss what they said.
    pub fn lost(&mut self, now_ns: u64) {
        self.lost_ns = Some(now_ns);
    }

    /// What `r`'s process, its ancestors and the programs it started did in
    /// the five minutes before `r`, those that have ended included.
    pub fn before(&self, r: &Resolved) -> Context {
        let mut cx = Context::default();
        let mut lines = self.weigh(r, &mut cx);
        cx.left_out += trim(&mut lines);
        lines.sort_by_key(|l| (l.first_ns, l.last_ns));
        let ago_ms = |ts_ns: u64| r.ts_ns.saturating_sub(ts_ns) / 1_000_000;
        cx.entries = lines
            .iter()
            .map(|l| {
                // Written by `entry`, so it parses.
                let mut e: Value = serde_json::from_str(l.json).unwrap_or_default();
                e["ago_ms"] = ago_ms(l.last_ns).into();
                if l.times > 1 {
                    e["times"] = l.times.into();
                    e["first_ago_ms"] = ago_ms(l.first_ns).into();
                }
                e
            })
            .collect();
        cx
    }

    /// The events a context of `r` has to choose from, equal ones as one, at
    /// most [`MAX_LINES`] of a queue and side. Into `cx` goes what that leaves
    /// out, and whether something may be missing.
    fn weigh(&self, r: &Resolved, cx: &mut Context) -> Vec<Line<'_>> {
        let near: HashSet<u64> = r
            .ancestor_serials
            .iter()
            .copied()
            .chain([r.serial])
            .filter(|s| *s != 0)
            .collect();
        let counts = |ts_ns: u64| r.ts_ns.saturating_sub(ts_ns) <= WINDOW_NS;
        cx.incomplete = r.chain_cut || self.lost_ns.is_some_and(counts);
        let mut lines: Vec<Line> = Vec::new();
        for (slot, q) in self.queues.iter().enumerate() {
            cx.incomplete |= q.cut_ns.is_some_and(counts);
            let mut at: HashMap<(u64, &str), usize> = HashMap::new();
            let mut room = [MAX_LINES; 2];
            let recent = q
                .events
                .iter()
                .filter(|k| k.ts_ns <= r.ts_ns && counts(k.ts_ns));
            // Newest first: what finds no room is the oldest.
            for k in recent.rev() {
                let own = near.contains(&k.serial);
                if !own && !k.above.contains(&r.serial) {
                    // Whose it was cannot be told: perhaps this family's.
                    cx.incomplete |= k.cut;
                    continue;
                }
                if let Some(&i) = at.get(&(k.serial, &*k.json)) {
                    let l = &mut lines[i];
                    l.times += 1;
                    l.first_ns = l.first_ns.min(k.ts_ns);
                    l.last_ns = l.last_ns.max(k.ts_ns);
                } else if room[usize::from(own)] > 0 {
                    room[usize::from(own)] -= 1;
                    at.insert((k.serial, &k.json), lines.len());
                    lines.push(Line {
                        slot,
                        own,
                        first_ns: k.ts_ns,
                        last_ns: k.ts_ns,
                        times: 1,
                        json: &k.json,
                    });
                } else {
                    cx.left_out += 1;
                }
            }
        }
        lines
    }
}

/// Take lines out until [`MAX_CONTEXT`] are left (spec §3.3), and return how
/// many events they stood for. One at a time from the kind with the most, so
/// noise of one kind costs that kind; within it, what the process started
/// goes before what it and its ancestors did, and older before newer.
fn trim(lines: &mut Vec<Line>) -> u64 {
    let mut keep = [0usize; SLOTS];
    for l in lines.iter() {
        keep[l.slot] += 1;
    }
    for _ in MAX_CONTEXT..lines.len() {
        // Of equals, `max_by_key` takes the last: here the first queue.
        if let Some(fullest) = (0..SLOTS).rev().max_by_key(|s| keep[*s]) {
            keep[fullest] -= 1;
        }
    }
    lines.sort_by_key(|l| (!l.own, Reverse(l.last_ns)));
    let mut left_out = 0;
    lines.retain(|l| {
        let stays = keep[l.slot] > 0;
        if stays {
            keep[l.slot] -= 1;
        } else {
            left_out += l.times;
        }
        stays
    });
    left_out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc::FakeProc;
    use crate::resolve::{test_commit, HomeBinds};
    use crate::table::Table;
    use sentinel_common::facts::{F_MEMFD, F_OUTSIDE_USR, G_FLAGS};
    use sentinel_common::wire::{EventPayload, FileId, RawEvent, MODULE_REQUEST};

    /// The root of the home bind these tests know.
    const AUTOSTART: FileId = FileId::dev(3, 41, 77);

    /// A machine: systemd (1), a shell (100), and what the tests start under
    /// it. Every event takes a millisecond.
    struct World {
        table: Table,
        src: FakeProc,
        binds: HomeBinds,
        ring: Ring,
        ms: u64,
    }

    impl World {
        fn new() -> World {
            let mut binds = HomeBinds::parse("/home/u/.config/autostart/");
            binds.set_ids(vec![("/home/u/.config/autostart".to_string(), AUTOSTART)]);
            let mut w = World {
                table: Table::default(),
                src: FakeProc::default(),
                binds,
                ring: Ring::default(),
                ms: 1_000_000,
            };
            for (ppid, pid, exe) in [(0, 1, "/usr/lib/systemd/systemd"), (1, 100, "/usr/bin/zsh")] {
                w.table.on_fork(ppid, pid);
                w.table
                    .on_commit(pid, ppid, &w.src, Some((exe, true)), "", 0);
            }
            w
        }

        /// One event of `pid`, as the daemon resolves it.
        fn resolve(
            &mut self,
            kind: EventKind,
            pid: u32,
            fill: impl FnOnce(&mut RawEvent),
        ) -> Resolved {
            self.ms += 1;
            // SAFETY: plain data; all-zero is a valid value.
            let mut ev: RawEvent = unsafe { std::mem::zeroed() };
            ev.hdr.kind = kind as u8;
            ev.hdr.pid = pid;
            ev.hdr.matched_rule = -1;
            ev.hdr.ts_ns = self.ms * 1_000_000;
            fill(&mut ev);
            Resolved::from_raw(&ev, &self.table, &self.src, &self.binds).expect("a known kind")
        }

        /// The same, kept.
        fn event(&mut self, kind: EventKind, pid: u32, fill: impl FnOnce(&mut RawEvent)) {
            let r = self.resolve(kind, pid, fill);
            self.ring.record(&r, None);
        }

        /// `parent` starts `exe` as `pid`.
        fn start(&mut self, parent: u32, pid: u32, exe: &str) {
            self.ms += 1;
            self.table.on_fork_at(parent, pid, self.ms * 1_000_000);
            self.becomes(pid, exe, exe);
        }

        fn end(&mut self, pid: u32) {
            self.ms += 1;
            self.table.on_exit_at(pid, self.ms * 1_000_000);
        }

        /// `pid` replaces the program it runs with `exe`.
        fn becomes(&mut self, pid: u32, exe: &str, argv: &str) {
            self.ms += 1;
            let mut c = test_commit(pid, exe, b"", false);
            c.hdr.ts_ns = self.ms * 1_000_000;
            c.argv[..argv.len()].copy_from_slice(argv.as_bytes());
            c.argv_len = argv.len() as u16;
            let before = self.table.get_any(pid).map(|p| (p.exe.clone(), p.system));
            let before = before.as_ref().map(|(exe, system)| (exe.as_str(), *system));
            self.table
                .on_commit(pid, 1, &self.src, Some((exe, false)), argv, c.hdr.ts_ns);
            let r = Resolved::from_commit_with(&c, exe, false, before, &self.table);
            self.ring.record(&r, None);
        }

        /// `pid` connects to 203.0.113.`host`, port `port`.
        fn connect(&mut self, pid: u32, host: u8, port: u16) {
            self.event(EventKind::Connect, pid, |ev| {
                // SAFETY: the variant of this kind, over zeroed plain data.
                let n = unsafe { &mut ev.payload.net };
                n.family = 2;
                n.addr[..4].copy_from_slice(&[203, 0, 113, host]);
                n.port = port;
            });
        }

        fn open_device(&mut self, pid: u32, class: u8) {
            self.event(EventKind::Open, pid, |ev| {
                // SAFETY: as above.
                unsafe { &mut ev.payload.open }.dev_class = class;
            });
        }

        /// The context of an alert about `pid` now.
        fn context(&mut self, pid: u32) -> Context {
            let r = self.resolve(EventKind::Listen, pid, |_| {});
            self.ring.before(&r)
        }
    }

    /// The `on` of each entry, in order.
    fn kinds(cx: &Context) -> Vec<&str> {
        cx.entries.iter().filter_map(|e| e["on"].as_str()).collect()
    }

    /// Spec §3.1's table, row by row: a kept event's entry, or `None`.
    #[test]
    fn only_telling_events_are_kept() {
        let kept = |kind: EventKind, fill: fn(&mut EventPayload)| -> Option<Value> {
            let mut w = World::new();
            w.start(100, 200, "/home/u/x");
            let before = w.context(200).entries.len();
            w.event(kind, 200, |ev| fill(&mut ev.payload));
            let mut entries = w.context(200).entries;
            (entries.len() > before).then(|| {
                let mut e = entries.pop().unwrap();
                assert_eq!(e["pid"], 200);
                assert_eq!(e["exe"], "/home/u/x");
                for key in ["pid", "exe", "ago_ms"] {
                    e.as_object_mut().unwrap().remove(key).expect(key);
                }
                e
            })
        };
        // SAFETY (here and below): plain data, the variant of the event's kind.
        let net = |p: &mut EventPayload| {
            let n = unsafe { &mut p.net };
            (n.family, n.port) = (2, 4444);
            n.addr[..4].copy_from_slice(&[203, 0, 113, 7]);
        };
        assert_eq!(
            kept(EventKind::Connect, net),
            Some(serde_json::json!({"on": "connect", "addr": "203.0.113.7", "port": 4444}))
        );
        assert_eq!(
            kept(EventKind::Listen, net),
            Some(serde_json::json!({"on": "listen", "addr": "203.0.113.7", "port": 4444}))
        );
        let keyboard = |p: &mut EventPayload| unsafe { &mut p.open }.dev_class = 3;
        assert_eq!(
            kept(EventKind::Open, keyboard),
            Some(serde_json::json!({"on": "open", "device": "input"}))
        );
        assert_eq!(kept(EventKind::Open, |_| {}), None, "an ordinary file");
        let home = |p: &mut EventPayload| unsafe { &mut p.open }.mount_root = AUTOSTART;
        assert_eq!(
            kept(EventKind::WriteRefused, home),
            Some(serde_json::json!({
                "on": "write_refused", "bind": "/home/u/.config/autostart"
            }))
        );
        let usr = |p: &mut EventPayload| unsafe { &mut p.open }.mount_root = FileId::dev(4, 4, 4);
        assert_eq!(kept(EventKind::WriteRefused, usr), None, "no home bind");
        let debug = |p: &mut EventPayload| unsafe { &mut p.ptrace }.target_pid = 100;
        assert_eq!(
            kept(EventKind::Ptrace, debug),
            Some(serde_json::json!({
                "on": "ptrace", "target_pid": 100, "target_exe": "/usr/bin/zsh",
                "target_system": true
            }))
        );
        let module = |p: &mut EventPayload| {
            let m = unsafe { &mut p.module };
            m.name[..3].copy_from_slice(b"tun");
            m.source = MODULE_REQUEST;
        };
        assert_eq!(
            kept(EventKind::Module, module),
            Some(serde_json::json!({"on": "module", "name": "tun", "source": "request"}))
        );
        for (class, name) in [
            (1, "camera"),
            (2, "mic"),
            (3, "input"),
            (4, "uinput"),
            (5, "hidraw"),
        ] {
            let mut w = World::new();
            w.open_device(100, class);
            assert_eq!(w.context(100).entries[0]["device"], name);
        }
        let elsewhere = {
            let mut w = World::new();
            w.event(EventKind::Module, 100, |ev| {
                ev.hdr.facts[G_FLAGS] |= F_OUTSIDE_USR;
            });
            w.context(100).entries.pop().unwrap()
        };
        assert_eq!(elsewhere["outside_usr"], true);
        for kind in [
            EventKind::Connect,
            EventKind::Listen,
            EventKind::Open,
            EventKind::Ptrace,
        ] {
            let mut w = World::new();
            w.event(kind, 100, |ev| {
                ev.hdr.kverdict = KVerdict::Denied as u8;
                if kind == EventKind::Open {
                    unsafe { &mut ev.payload.open }.dev_class = 1;
                }
            });
            assert_eq!(w.context(100).entries[0]["denied"], true, "{kind:?}");
        }
        for kind in [
            EventKind::Fork,
            EventKind::Exit,
            EventKind::Memfd,
            EventKind::Bpf,
            EventKind::Signal,
            EventKind::Dns,
        ] {
            assert_eq!(kept(kind, |_| {}), None, "{kind:?}");
        }
    }

    #[test]
    fn a_start_says_who_made_it_and_what_is_odd_about_it() {
        let mut w = World::new();
        w.table.on_fork(100, 200);
        w.ms += 1;
        let mut c = test_commit(200, "/dev/fd/7", b"LD_PRELOAD=/tmp/x.so\0", true);
        c.hdr.facts[G_FLAGS] |= F_MEMFD;
        c.hdr.ts_ns = w.ms * 1_000_000;
        c.argv[..4].copy_from_slice(b"x\0-v");
        c.argv_len = 4;
        let by = Some(("/usr/bin/zsh", true));
        let r = Resolved::from_commit_with(&c, "/dev/fd/7", true, by, &w.table);
        w.ring.record(&r, None);
        let mut e = w.context(200).entries.pop().unwrap();
        e.as_object_mut().unwrap().remove("ago_ms");
        assert_eq!(
            e,
            serde_json::json!({
                "on": "exec", "pid": 200, "exe": "/dev/fd/7", "argv": "x -v",
                "by": "/usr/bin/zsh", "by_system": true,
                "memfd": true, "env_ld": true, "stdio_socket": true,
            })
        );
    }

    /// A start that happened has its commit; the check record of an audit
    /// rule would repeat it.
    #[test]
    fn a_refused_start_is_kept_and_an_allowed_check_record_is_not() {
        let mut w = World::new();
        for verdict in [KVerdict::None, KVerdict::WouldDeny, KVerdict::Denied] {
            w.event(EventKind::Exec, 100, |ev| {
                ev.hdr.kverdict = verdict as u8;
                // SAFETY: plain data, the variant of this kind.
                let x = unsafe { &mut ev.payload.exec };
                x.exe[..10].copy_from_slice(b"/dev/shm/x");
                x.exe_len = 10;
            });
        }
        let cx = w.context(100);
        assert_eq!(cx.entries.len(), 1, "{:?}", cx.entries);
        assert_eq!(cx.entries[0]["exe"], "/dev/shm/x");
        assert_eq!(cx.entries[0]["denied"], true);
        assert_eq!(cx.entries[0]["by"], "/usr/bin/zsh");
    }

    #[test]
    fn a_guard_refusal_is_kept_whatever_its_kind_but_a_probe_is_not() {
        let mut w = World::new();
        for (kind, guard) in [
            (EventKind::Bpf, GuardReason::BpfLoad),
            (EventKind::Signal, GuardReason::Signal),
            (EventKind::Bpf, GuardReason::BpfProbe),
            (EventKind::Ptrace, GuardReason::Ptrace),
        ] {
            let r = w.resolve(kind, 100, |ev| ev.hdr.kverdict = KVerdict::Denied as u8);
            w.ring.record(&r, Some(guard));
        }
        let cx = w.context(100);
        let guards: Vec<&Value> = cx.entries.iter().map(|e| &e["guard"]).collect();
        assert_eq!(guards, vec!["bpf-load", "signal", "ptrace"]);
    }

    /// Both ends of an entry's age are kernel stamps.
    #[test]
    fn times_are_the_kernels() {
        let mut w = World::new();
        w.connect(100, 1, 443);
        w.ms += 2_099;
        let cx = w.context(100);
        assert_eq!(cx.entries[0]["ago_ms"], 2_100);
        assert!(cx.entries[0].get("times").is_none(), "it happened once");
    }

    /// The process, its ancestors and what it started, ended or not; no
    /// sibling.
    #[test]
    fn a_context_is_the_familys() {
        let mut w = World::new();
        w.start(100, 200, "/home/u/x");
        w.start(100, 300, "/home/u/sibling");
        w.connect(300, 9, 443);
        // A helper that has ended, with a helper of its own.
        w.start(200, 201, "/usr/bin/curl");
        w.start(201, 202, "/usr/bin/id");
        w.connect(201, 1, 80);
        w.end(202);
        w.end(201);
        assert!(w.table.get_any(201).is_none(), "the table has let go of it");
        // An ancestor's own doing.
        w.connect(100, 2, 443);
        let cx = w.context(200);
        let told: Vec<(&str, u64)> = cx
            .entries
            .iter()
            .map(|e| (e["on"].as_str().unwrap(), e["pid"].as_u64().unwrap()))
            .collect();
        assert_eq!(
            told,
            vec![
                ("exec", 200),
                ("exec", 201),
                ("exec", 202),
                ("connect", 201),
                ("connect", 100)
            ]
        );
        assert_eq!((cx.left_out, cx.incomplete), (0, false));
        // Its sibling sees the shell above them both, and nothing of it.
        assert_eq!(kinds(&w.context(300)), vec!["exec", "connect", "connect"]);
    }

    #[test]
    fn repeats_become_one_entry() {
        let mut w = World::new();
        w.start(100, 200, "/home/u/x");
        for _ in 0..14 {
            w.connect(200, 7, 443);
            w.ms += 9;
        }
        w.connect(200, 7, 80);
        let cx = w.context(200);
        assert_eq!(kinds(&cx), vec!["exec", "connect", "connect"]);
        assert_eq!(cx.entries[1]["times"], 14);
        assert_eq!(cx.entries[1]["port"], 443);
        // One every 10 ms, then 9 idle ms, the other connect and the alert.
        assert_eq!(cx.entries[1]["first_ago_ms"], 141);
        assert_eq!(cx.entries[1]["ago_ms"], 11);
        assert_eq!(cx.entries[2]["ago_ms"], 1);
        assert_eq!(cx.left_out, 0);
    }

    /// A story is told from where each thing began, however long it went on.
    #[test]
    fn entries_are_in_the_order_they_began() {
        let mut w = World::new();
        w.connect(100, 1, 443);
        w.open_device(100, 3);
        w.connect(100, 1, 443);
        assert_eq!(kinds(&w.context(100)), vec!["connect", "open"]);
    }

    /// Noise of one kind costs only that kind.
    #[test]
    fn a_flood_of_connects_does_not_push_out_the_keyboard() {
        let mut w = World::new();
        w.start(100, 200, "/home/u/x");
        w.open_device(200, 3);
        for i in 0..5_000u16 {
            w.connect(200, (i % 250) as u8, 1_000 + i / 250);
        }
        let cx = w.context(200);
        assert_eq!(cx.entries.len(), MAX_CONTEXT);
        assert_eq!(kinds(&cx)[..2], ["exec", "open"]);
        assert!(kinds(&cx)[2..].iter().all(|k| *k == "connect"));
        assert_eq!(cx.entries[19]["ago_ms"], 1, "the newest of the flood stays");
        assert_eq!(cx.left_out, 5_000 - 18);
        assert!(!cx.incomplete);
    }

    /// Starts tell the most, and a script floods them easily.
    #[test]
    fn its_own_start_outlives_those_of_what_it_started() {
        let mut w = World::new();
        w.start(100, 200, "/home/u/x");
        for pid in 1_000..6_000 {
            w.start(200, pid, "/usr/bin/true");
            w.end(pid);
        }
        let cx = w.context(200);
        assert_eq!(cx.entries.len(), MAX_CONTEXT);
        assert_eq!(cx.entries[0]["exe"], "/home/u/x");
        assert_eq!(cx.entries[19]["pid"], 5_999);
        assert_eq!(cx.left_out, 5_000 - 19);
    }

    #[test]
    fn over_the_limit_two_full_kinds_share_and_connections_give_way_first() {
        let mut w = World::new();
        // The oldest entry of its kind stands for three events.
        for _ in 0..3 {
            w.connect(100, 9, 99);
        }
        for i in 0..15 {
            w.connect(100, 1, 1_000 + i);
            w.becomes(100, "/usr/bin/zsh", &format!("zsh {i}"));
        }
        w.open_device(100, 1);
        let cx = w.context(100);
        let count = |on: &str| kinds(&cx).iter().filter(|k| **k == on).count();
        assert_eq!((count("open"), count("exec"), count("connect")), (1, 10, 9));
        assert_eq!(cx.left_out, 5 + 6 + 3, "events, not entries");
    }

    #[test]
    fn events_older_than_five_minutes_are_gone() {
        let mut w = World::new();
        w.connect(100, 1, 443);
        w.open_device(100, 2);
        w.ms += WINDOW_NS / 1_000_000 - 2;
        assert_eq!(
            kinds(&w.context(100)),
            vec!["connect", "open"],
            "five minutes ago still counts"
        );
        assert_eq!(kinds(&w.context(100)), vec!["open"]);
        assert_eq!(kinds(&w.context(100)), Vec::<&str>::new());
        // Age is not a flood.
        w.connect(100, 2, 443);
        assert!(!w.context(100).incomplete);
        assert_eq!(w.ring.queues[Slot::Connect as usize].events.len(), 1);
    }

    #[test]
    fn a_queue_is_bounded_by_size_and_says_when_it_cut() {
        let mut w = World::new();
        w.start(100, 200, "/home/u/x");
        w.connect(200, 250, 1);
        let mut n = 0u32;
        while w.ring.queues[Slot::Connect as usize].cut_ns.is_none() {
            w.connect(200, (n % 250) as u8, (n / 250) as u16 + 2);
            n += 1;
            assert!(n < 100_000, "the bound never came");
        }
        let q = &w.ring.queues[Slot::Connect as usize];
        assert!(q.bytes <= MAX_QUEUE_BYTES, "{}", q.bytes);
        assert_eq!(q.bytes, q.events.iter().map(Kept::cost).sum::<usize>());
        let cx = w.context(200);
        assert!(cx.incomplete, "the first connect is gone, and it says so");
        assert_eq!(kinds(&cx)[0], "exec", "the other queues are untouched");
        // Five minutes on, nothing of the window is missing.
        w.ms += WINDOW_NS / 1_000_000;
        assert!(!w.context(200).incomplete);
    }

    /// What a context weighs is bounded, whatever a flood holds: its own and
    /// what it started, apart.
    #[test]
    fn a_context_weighs_a_bounded_number_of_entries() {
        let mut w = World::new();
        w.start(100, 200, "/home/u/x");
        for i in 0..2_000u32 {
            w.connect(100, (i % 250) as u8, (i / 250) as u16 + 1);
            w.connect(200, (i % 250) as u8, (i / 250) as u16 + 1);
        }
        let r = w.resolve(EventKind::Listen, 100, |_| {});
        let mut cx = Context::default();
        let lines = w.ring.weigh(&r, &mut cx);
        assert_eq!(lines.len(), 2 * MAX_LINES + 1, "and one start");
        assert_eq!(cx.left_out, 4_000 - 2 * MAX_LINES as u64);
        assert_eq!(w.context(100).left_out, 4_001 - MAX_CONTEXT as u64);
    }

    /// Review A: an ancestry is followed 64 deep. What a program buried
    /// deeper did cannot be placed, and the alert says something is missing.
    #[test]
    fn a_program_buried_too_deep_is_not_missed_in_silence() {
        for (depth, found) in [(60, true), (70, false)] {
            let mut w = World::new();
            w.start(100, 200, "/home/u/x");
            let mut parent = 200;
            for pid in 1_000..1_000 + depth {
                w.table.on_fork(parent, pid);
                parent = pid;
            }
            w.open_device(parent, 3);
            let cx = w.context(200);
            assert_eq!(kinds(&cx).contains(&"open"), found, "{depth} deep");
            assert_eq!(cx.incomplete, !found, "{depth} deep");
            // Nor does the buried one know all that is above it.
            assert_eq!(w.context(parent).incomplete, !found, "{depth} deep");
        }
        // Everything on a quiet machine is placed.
        let mut w = World::new();
        w.start(100, 200, "/home/u/x");
        assert!(!w.context(200).incomplete);
    }

    /// Review B: a fork loop brings a pid round again well within the window.
    /// What the process before did is not the new one's, nor its children's
    /// theirs.
    #[test]
    fn a_pid_given_again_brings_no_past() {
        let mut w = World::new();
        w.start(100, 200, "/home/u/x");
        w.connect(200, 7, 4444);
        w.start(200, 201, "/usr/bin/curl");
        w.connect(201, 8, 80);
        w.end(201);
        w.end(200);
        w.start(100, 200, "/home/u/x");
        w.connect(200, 7, 4444);
        let cx = w.context(200);
        assert_eq!(kinds(&cx), vec!["exec", "connect"], "{:?}", cx.entries);
        assert!(cx.entries.iter().all(|e| e.get("times").is_none()));
        // The shell started both, and they are two.
        assert_eq!(w.context(100).entries.len(), 6);
    }

    /// Review F: records of two rings can be handled out of order.
    #[test]
    fn what_happened_after_the_alerts_event_is_not_before_it() {
        let mut w = World::new();
        w.connect(100, 1, 443);
        let r = w.resolve(EventKind::Listen, 100, |_| {});
        w.connect(100, 2, 443);
        assert_eq!(w.ring.before(&r).entries.len(), 1);
    }

    /// Records the kernel had no room for are missing here too.
    #[test]
    fn lost_records_make_a_context_incomplete_for_as_long_as_they_would_count() {
        let mut w = World::new();
        assert!(!w.context(100).incomplete);
        w.ring.lost(w.ms * 1_000_000);
        assert!(w.context(100).incomplete);
        w.ms += WINDOW_NS / 1_000_000;
        assert!(!w.context(100).incomplete);
    }

    /// A process the table never saw start: its events are nobody's.
    #[test]
    fn an_unknown_process_shares_no_events_with_another() {
        let mut w = World::new();
        w.connect(5_000, 1, 443);
        w.connect(6_000, 2, 443);
        let cx = w.context(6_000);
        assert_eq!((cx.entries.len(), cx.incomplete), (0, true));
    }
}
