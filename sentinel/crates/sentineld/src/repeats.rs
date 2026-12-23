//! Which alerts only say again what one raised a moment ago said, and which of
//! a flood of them are stored (spec 2026-12-23 alert grouping §3, §4).

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};

use sentinel_rules::record::ALL_STORED;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::alert::{canonical, Alert};

/// A repeat comes at most so long after the one before it,
const MAX_PAUSE_MS: u64 = 60_000;
/// and so long after the first: what goes on is told again.
const MAX_SPAN_MS: u64 = 600_000;
/// How many groups are followed at once.
const MAX_GROUPS: usize = 1024;
/// How many programs, modules or processes one group may show.
const MAX_SHOWN: usize = 200;

/// The rule of the default pack that is about a library, whatever program that
/// is loaded into.
const LIBRARY_RULE: &str = "ld-preload";

/// Everything the alerts of a group have in common, as one digest: an entry
/// stays small whatever a program puts into its arguments.
type Key = [u8; 32];

/// The alerts of the last minutes, by group.
#[derive(Default)]
pub struct Repeats {
    groups: HashMap<Key, Group>,
    /// Hashes [`shown`]. Its seed is this process's own, so nobody can choose
    /// two names that it takes for one.
    hasher: RandomState,
}

struct Group {
    /// The first alert's id.
    first: String,
    since_ms: u64,
    last_ms: u64,
    /// How many alerts it has, the first included.
    count: u64,
    /// What they have [`shown`], hashed.
    shown: HashSet<u64>,
}

impl Group {
    /// Is it not over at `at_ms`?
    fn goes_on(&self, at_ms: u64) -> bool {
        at_ms.saturating_sub(self.last_ms) <= MAX_PAUSE_MS
            && at_ms.saturating_sub(self.since_ms) <= MAX_SPAN_MS
    }

    /// Does an alert that shows `shown` still find room? What is new after so
    /// much else starts a group of its own: told again, never dropped.
    fn has_room(&self, shown: u64) -> bool {
        self.shown.len() < MAX_SHOWN || self.shown.contains(&shown)
    }

    /// Count one more, and say whether to store it: all up to [`ALL_STORED`],
    /// then twice, four times, eight times that, and what shows something new.
    fn add(&mut self, at_ms: u64, shown: u64) -> bool {
        self.last_ms = at_ms;
        self.count += 1;
        let new = self.shown.insert(shown);
        let doubled =
            self.count.is_multiple_of(ALL_STORED) && (self.count / ALL_STORED).is_power_of_two();
        new || self.count <= ALL_STORED || doubled
    }
}

impl Repeats {
    /// Mark `a`, raised at `at_ms`, when it is a repeat, and say whether to
    /// store it. One that is not stored is counted: a later number tells of
    /// it. `at_ms` is the kernel's clock: root could hold back the wall clock,
    /// and with it the end of a group.
    pub fn mark(&mut self, a: &mut Alert, at_ms: u64) -> bool {
        if !can_repeat(a) {
            return true;
        }
        let shown = self.hasher.hash_one(shown(a));
        let keys = keys(a);
        for key in &keys {
            let group = self.groups.get_mut(key);
            if let Some(g) = group.filter(|g| g.goes_on(at_ms) && g.has_room(shown)) {
                let store = g.add(at_ms, shown);
                a.repeat_of = g.first.clone();
                a.repeat = g.count;
                return store;
            }
        }
        self.make_room(at_ms);
        let first = Group {
            first: a.id.clone(),
            since_ms: at_ms,
            last_ms: at_ms,
            count: 1,
            shown: HashSet::from([shown]),
        };
        self.groups.insert(keys[0], first);
        true
    }

    /// The alert `id`, which was a first, is in no log: whatever comes after it
    /// is not told of as its repeat.
    pub fn forget(&mut self, id: &str) {
        self.groups.retain(|_, g| g.first != id);
    }

    /// Room for one more group: those that are over go, then the one that
    /// repeated longest ago. If it goes on, it is told again.
    fn make_room(&mut self, at_ms: u64) {
        if self.groups.len() < MAX_GROUPS {
            return;
        }
        self.groups.retain(|_, g| g.goes_on(at_ms));
        if self.groups.len() < MAX_GROUPS {
            return;
        }
        let oldest = self.groups.iter().min_by_key(|(_, g)| g.last_ms);
        if let Some(key) = oldest.map(|(key, _)| *key) {
            self.groups.remove(&key);
        }
    }
}

/// Can `a` be the same again (spec §3.3)? Not when Sentinel acted on its
/// process, or should have and did not, or would have if its rule were not on
/// trial: each of those is one to look at. Nor when it does not say which
/// program it is about, but for lost records, which are about none.
fn can_repeat(a: &Alert) -> bool {
    let outcomes = ["alerted", "denied", "would-deny"];
    let program = a.process.as_ref().is_some_and(|p| !p.exe.is_empty());
    outcomes.contains(&a.outcome.as_str()) && (program || a.event["on"] == "sensor")
}

/// Is `a` about a library, and is it certain which, and where it came from?
/// Not when a part of the environment could not be read, nor by a name that is
/// another file for another program: a relative one, one with `$ORIGIN` in it,
/// or `/dev/fd/7`.
fn is_library(a: &Alert) -> bool {
    let one_file = |l: &Value| {
        l.as_str().is_some_and(|l| {
            l.starts_with('/') && !l.contains('$') && !crate::resolve::reader_relative(l)
        })
    };
    let libraries = a.event["ld_libraries"].as_array();
    a.rule == LIBRARY_RULE
        && a.event["env_truncated"] != true
        && !a.ancestors.is_empty()
        && libraries.is_some_and(|l| !l.is_empty() && l.iter().all(one_file))
}

/// What an alert shows that others of its group may not have: the program and
/// its command line, if it is about a library, the module, or the process that
/// was attached to.
fn shown(a: &Alert) -> (String, String) {
    let one = |field: &str| (a.event[field].to_string(), String::new());
    match a.event["on"].as_str() {
        _ if is_library(a) => {
            let p = a.process.as_ref();
            p.map_or_else(Default::default, |p| (p.exe.clone(), p.argv.clone()))
        }
        Some("module") => one("name"),
        Some("ptrace") => one("target_pid"),
        _ => Default::default(),
    }
}

/// The event's fields that may differ in a repeat. What is not named here is
/// compared (spec §3.2).
fn may_differ(a: &Alert) -> &'static [&'static str] {
    match a.event["on"].as_str().unwrap_or("") {
        "exec" if is_library(a) => &[
            "argv",
            "by",
            "by_system",
            "exe_id",
            "outside_usr",
            "env_bytes",
        ],
        "exec" => &["env_bytes"],
        // Another process of the same program, if it is known which that is.
        "ptrace" if a.event["target_exe"].is_string() => &["mode", "target_pid"],
        "ptrace" => &["mode"],
        "bpf" => &["cmd", "prog_type", "id"],
        "module" => &["name"],
        "sensor" => &["dropped", "total"],
        _ => &[],
    }
}

/// The keys of the groups `a` may belong to, its own first. An alert about a
/// library has more: the program it was loaded into may have been started by
/// one the library was loaded into before, so any end of the chain above it
/// may be the whole chain above that one. Nothing at all is not such an end:
/// it would be the end of every chain.
fn keys(a: &Alert) -> Vec<Key> {
    let library = is_library(a);
    // It serialises: see `Alert::compute_hash`.
    let mut v = serde_json::to_value(a).expect("Alert serialises");
    let of_one = [
        "id",
        "ts",
        "context",
        "context_left_out",
        "context_incomplete",
        "prev_hash",
        "hash",
    ];
    without(Some(&mut v), &of_one);
    without(v.get_mut("event"), may_differ(a));
    if a.event["on"] == "sensor" {
        // It says how many were lost.
        without(Some(&mut v), &["message"]);
    }
    let of_a_process = ["pid", "started_ns"];
    without(v.get_mut("process"), &of_a_process);
    if library {
        without(v.get_mut("process"), &["exe", "system", "argv"]);
    }
    let mut above = v["ancestors"].take();
    let rest = digest(&Key::default(), &v);

    // From the outermost program in, each digest covers all that is above.
    let mut end = Key::default();
    let mut ends = vec![end];
    for p in above.as_array_mut().into_iter().flatten().rev() {
        without(Some(p), &of_a_process);
        end = digest(&end, p);
        ends.push(end);
    }
    let candidates = if library { ends.len() - 1 } else { 1 };
    let whole = |end: &Key| Sha256::digest([*end, rest].concat()).into();
    ends.iter().rev().take(candidates).map(whole).collect()
}

/// Take the fields `names` out of `v`, if it is an object.
fn without(v: Option<&mut Value>, names: &[&str]) {
    if let Some(Value::Object(fields)) = v {
        fields.retain(|name, _| !names.contains(&name.as_str()));
    }
}

/// `v` and what is `above` it, as one digest.
fn digest(above: &Key, v: &Value) -> Key {
    let mut h = Sha256::new();
    h.update(above);
    h.update(canonical(v));
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert::ProcRef;
    use serde_json::json;

    /// A record with every field there is.
    fn alert(event: Value) -> Alert {
        let program = |exe: &str, pid: u32| {
            json!({"pid": pid, "exe": exe, "system": true, "argv": format!("{exe} -a"),
                   "uid": 1000, "unit": "u.scope", "started_ns": 5})
        };
        serde_json::from_value(json!({
            "id": "A", "ts": "2026-12-23T14:02:11.123Z", "boot": "b", "rule": "a-rule",
            "desc": "its words",
            "severity": "high", "action": "alert", "mode": "enforce", "outcome": "alerted",
            "message": "2 events dropped", "process": program("/usr/bin/x", 7),
            "ancestors": [program("/usr/bin/sh", 6), program("/usr/lib/systemd/systemd", 1)],
            "event": event, "context": [{"on": "exec"}], "context_left_out": 1,
            "context_incomplete": true, "prev_hash": "p", "hash": "h",
        }))
        .unwrap()
    }

    /// A program start as the commit record tells it, with a library to load.
    fn start() -> Value {
        json!({"on": "exec", "commit": true, "argv": "x -a", "by": "/usr/bin/sh", "by_system": true,
               "exe_id": {"kind": 1, "dev": 2, "id": 3, "ino": 4}, "exe_unresolved": false,
               "memfd": false, "deleted": false, "outside_usr": true, "userns_fs": false,
               "env_ld": true, "foreign_root": false, "ld_libraries": ["/home/u/a.so"],
               "env_truncated": false, "env_bytes": 5000, "stdio_socket": false,
               "stdio_inet_fds": [0]})
    }

    /// What `r` makes of `a`: its number, 0 for a first, and whether it is stored.
    fn mark(r: &mut Repeats, a: &Alert) -> (u64, bool) {
        mark_at(r, a, 0)
    }

    fn mark_at(r: &mut Repeats, a: &Alert, at_ms: u64) -> (u64, bool) {
        let mut a = a.clone();
        let store = r.mark(&mut a, at_ms);
        assert_eq!(a.repeat == 0, a.repeat_of.is_empty(), "{a:?}");
        (a.repeat, store)
    }

    /// Whether `b`, right after `a`, is a repeat of it.
    fn repeats(a: &Alert, b: &Alert) -> bool {
        let mut r = Repeats::default();
        assert_eq!(mark(&mut r, a), (0, true));
        mark(&mut r, b).0 == 2
    }

    /// A JSON pointer to every single value in `v`.
    fn values(v: &Value, at: &str, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => m
                .iter()
                .for_each(|(k, v)| values(v, &format!("{at}/{k}"), out)),
            Value::Array(l) => l
                .iter()
                .enumerate()
                .for_each(|(i, v)| values(v, &format!("{at}/{i}"), out)),
            _ => out.push(at.to_string()),
        }
    }

    /// Spec §3.2. Each value of a full record in turn is another one in the next alert. Only
    /// the listed ones leave that a repeat: a field added later is compared until it is listed.
    #[test]
    fn a_repeat_differs_only_in_what_is_listed() {
        let of_one = [
            "/id",
            "/ts",
            "/context/0/on",
            "/context_left_out",
            "/context_incomplete",
            "/prev_hash",
            "/hash",
            "/process/pid",
            "/process/started_ns",
            "/ancestors/0/pid",
            "/ancestors/0/started_ns",
            "/ancestors/1/pid",
            "/ancestors/1/started_ns",
        ];
        let library = [
            "/process/exe",
            "/process/system",
            "/process/argv",
            "/event/argv",
            "/event/by",
            "/event/by_system",
            "/event/exe_id/kind",
            "/event/exe_id/dev",
            "/event/exe_id/id",
            "/event/exe_id/ino",
            "/event/outside_usr",
            "/event/env_bytes",
        ];
        let ptrace = json!({"on": "ptrace", "target_pid": 9, "target_uid": 0, "mode": 2,
                            "target_exe": "/usr/bin/y", "target_system": true});
        let cases: [(&str, Value, &[&str]); 11] = [
            ("a-rule", start(), &["/event/env_bytes"]),
            ("ld-preload", start(), &library),
            (
                "ptrace-other",
                ptrace,
                &["/event/mode", "/event/target_pid"],
            ),
            // Whose process it is, is not known: another one may be another program.
            (
                "ptrace-other",
                json!({"on": "ptrace", "target_pid": 9, "target_uid": 0, "mode": 2}),
                &["/event/mode"],
            ),
            (
                "self-guard",
                json!({"on": "bpf", "cmd": 13, "prog_type": 2, "id": 42, "guard": "bpf-fd"}),
                &["/event/cmd", "/event/prog_type", "/event/id"],
            ),
            (
                "module-load",
                json!({"on": "module", "name": "m", "read_id": 2, "source": "file",
                       "outside_usr": true, "module_request": false}),
                &["/event/name"],
            ),
            (
                "self-guard",
                json!({"on": "signal", "target_pid": 100, "sig": 9, "guard": "signal"}),
                &[],
            ),
            (
                "a-rule",
                json!({"on": "connect", "family": 2, "addr": "203.0.113.7", "port": 443, "proto": 6}),
                &[],
            ),
            (
                "camera-open",
                json!({"on": "open", "path": "/dev/video0", "device": "camera", "mode": 2}),
                &[],
            ),
            (
                "persistence-write",
                json!({"on": "write_refused", "path": "x", "device": "none", "mode": 1,
                       "mount_root": {"kind": 1}, "bind": "/home/u/.bashrc"}),
                &[],
            ),
            (
                "a-rule",
                json!({"on": "something-new", "mode": 1, "name": "n", "id": 1}),
                &[],
            ),
        ];
        for (rule, event, listed) in cases {
            let mut a = alert(event);
            a.rule = rule.to_string();
            let whole = serde_json::to_value(&a).unwrap();
            let mut all = Vec::new();
            values(&whole, "", &mut all);
            assert!(all.len() > 30, "{all:?}");
            assert!(repeats(&a, &a), "{rule}: the same again");
            for path in &all {
                let mut other = whole.clone();
                let v = other.pointer_mut(path).unwrap();
                *v = match &*v {
                    Value::Bool(b) => (!b).into(),
                    Value::Number(n) => (n.as_u64().unwrap() + 1).into(),
                    Value::String(s) => format!("{s}x").into(),
                    v => panic!("{path}: {v}"),
                };
                let other: Alert = serde_json::from_value(other).unwrap();
                let listed = of_one.contains(&path.as_str()) || listed.contains(&path.as_str());
                assert_eq!(repeats(&a, &other), listed, "{rule} {}: {path}", a.event);
            }
            // Nobody has listed these.
            for place in ["", "/process", "/ancestors/1", "/event"] {
                let mut other = whole.clone();
                other.pointer_mut(place).unwrap()["a_later_field"] = 1.into();
                let other: Alert = serde_json::from_value(other).unwrap();
                assert!(!repeats(&a, &other), "{rule}: a new field in {place:?}");
            }
        }
    }

    /// Spec §3.2: one start of a game loads its library into every program on the way.
    #[test]
    fn a_library_repeats_in_what_its_first_program_starts() {
        let chain = |exes: &[&str]| -> Vec<ProcRef> {
            exes.iter()
                .map(|e| ProcRef {
                    exe: e.to_string(),
                    ..ProcRef::default()
                })
                .collect()
        };
        let into = |exe: &str, above: &[&str]| {
            let mut a = alert(start());
            a.rule = "ld-preload".to_string();
            a.process.as_mut().unwrap().exe = exe.to_string();
            a.ancestors = chain(above);
            a
        };
        let first = into("/reaper", &["/steam", "/systemd"]);
        for (what, above, same) in [
            ("a sibling", &["/steam", "/systemd"][..], true),
            ("its child", &["/reaper", "/steam", "/systemd"], true),
            (
                "deep below",
                &["/a", "/b", "/c", "/steam", "/systemd"],
                true,
            ),
            ("from elsewhere", &["/konsole", "/systemd"], false),
            ("from higher up", &["/systemd"], false),
            ("from nowhere", &[], false),
            (
                "a chain that only holds it",
                &["/steam", "/systemd", "/x"],
                false,
            ),
        ] {
            assert_eq!(repeats(&first, &into("/game", above)), same, "{what}");
        }
        // Under any other rule the alert is about the program, and who started it.
        let other = |exe, above: &[&str]| Alert {
            rule: "exec-tmp".to_string(),
            ..into(exe, above)
        };
        let a = other("/tmp/a", &["/sh", "/systemd"]);
        assert!(repeats(&a, &a));
        assert!(!repeats(&a, &other("/tmp/b", &["/sh", "/systemd"])));
        assert!(!repeats(&a, &other("/tmp/a", &["/x", "/sh", "/systemd"])));
        // A first whose own start was lost has nothing above it, as every chain ends in.
        let lost = into("/reaper", &[]);
        assert!(repeats(&lost, &lost));
        assert!(!repeats(&lost, &into("/game", &["/steam", "/systemd"])));
        assert!(!repeats(&lost, &into("/game", &[])), "from who knows where");
    }

    /// Spec §3.2: that is so only for a library that is certainly the same file.
    #[test]
    fn a_library_that_may_be_another_file_goes_by_its_program() {
        let into = |exe: &str, libraries: Value, unread: bool| {
            let mut a = alert(start());
            a.rule = "ld-preload".to_string();
            a.process.as_mut().unwrap().exe = exe.to_string();
            a.event["ld_libraries"] = libraries;
            a.event["env_truncated"] = unread.into();
            a
        };
        for (libraries, unread, certain) in [
            (json!(["/home/u/a.so", "/home/u/b.so"]), false, true),
            // ld.so may load one that the record does not have.
            (json!(["/home/u/a.so"]), true, false),
            (json!([]), true, false),
            (json!(["a.so"]), false, false),
            (json!(["./a.so"]), false, false),
            (json!(["/home/u/a.so", "$ORIGIN/b.so"]), false, false),
            (json!(["/home/u/${ORIGIN}/b.so"]), false, false),
            (json!(["/dev/fd/7"]), false, false),
            (json!(["/proc/self/fd/7"]), false, false),
        ] {
            let one = into("/usr/bin/a", libraries.clone(), unread);
            let other = into("/usr/bin/b", libraries, unread);
            assert!(repeats(&one, &one), "{}", one.event);
            assert_eq!(repeats(&one, &other), certain, "{}", one.event);
        }
    }

    /// Spec §3.3.
    #[test]
    fn what_waits_for_a_decision_is_never_a_repeat() {
        let told = |outcome: &str| Alert {
            outcome: outcome.to_string(),
            ..alert(json!({"on": "exec"}))
        };
        use crate::engine::Outcome::*;
        for outcome in [
            Alerted,
            Denied,
            WouldDeny,
            Frozen,
            WouldFreeze,
            Killed,
            WouldKill,
            Suppressed,
            Braked,
            Failed,
        ] {
            let again = match outcome {
                Alerted | Denied | WouldDeny => true,
                // It was acted on, or it should have been and runs on.
                Frozen | Killed | Failed | Suppressed | Braked | WouldFreeze | WouldKill => false,
            };
            let a = told(outcome.as_str());
            assert_eq!(repeats(&a, &a), again, "{outcome:?}");
        }
        for outcome in ["released", "", "a later one"] {
            assert!(!repeats(&told(outcome), &told(outcome)), "{outcome}");
        }
        // Nobody knows whether two unknown programs are one.
        let mut unknown = told("denied");
        unknown.process.as_mut().unwrap().exe = String::new();
        assert!(!repeats(&unknown, &unknown));
        // About nobody: only lost records come again and again.
        let host = |on: &str| Alert {
            process: None,
            ancestors: vec![],
            ..alert(json!({"on": on, "ring": "events", "dropped": 2, "total": 5}))
        };
        assert!(!repeats(&host("config"), &host("config")));
        let mut more = host("sensor");
        more.message = "9 events dropped".to_string();
        more.event["dropped"] = 9.into();
        more.event["total"] = 14.into();
        assert!(repeats(&host("sensor"), &more));
        more.event["ring"] = "commits".into();
        assert!(!repeats(&host("sensor"), &more));
    }

    /// Spec §3.2: 60 s after the last, 10 minutes after the first; then it is told again.
    #[test]
    fn a_group_ends_with_a_pause_and_after_ten_minutes() {
        let a = alert(json!({"on": "exec"}));
        let mut r = Repeats::default();
        let mut number = |ms| mark_at(&mut r, &a, ms).0;
        assert_eq!(number(0), 0);
        assert_eq!(number(60_000), 2);
        assert_eq!(number(120_001), 0, "a pause of more than a minute");
        for n in 1..=10 {
            assert_eq!(number(120_001 + n * 60_000), n + 1);
        }
        assert_eq!(number(720_002), 0, "ten minutes after the first");
        assert_eq!(number(720_003), 2);
    }

    /// The terminals may have been told of a first alert that no log has.
    #[test]
    fn what_follows_a_forgotten_first_is_told_again() {
        let a = alert(json!({"on": "exec"}));
        let other = alert(json!({"on": "listen"}));
        let mut r = Repeats::default();
        assert_eq!(mark(&mut r, &a).0, 0);
        assert_eq!(
            mark(
                &mut r,
                &Alert {
                    id: "B".to_string(),
                    ..other.clone()
                }
            )
            .0,
            0
        );
        r.forget("A");
        assert_eq!(mark(&mut r, &a).0, 0);
        assert_eq!(mark(&mut r, &other).0, 2, "of its own group");
    }

    /// Spec §4: all of the first hundred, then ever fewer.
    #[test]
    fn a_flood_is_counted_and_only_some_of_it_stored() {
        let a = alert(json!({"on": "exec"}));
        let mut r = Repeats::default();
        let stored: Vec<u64> = (1..=2_000)
            .filter(|n| {
                let (number, store) = mark(&mut r, &a);
                assert_eq!(number, if *n == 1 { 0 } else { *n });
                store
            })
            .collect();
        let mut want: Vec<u64> = (1..=100).collect();
        want.extend([200, 400, 800, 1_600]);
        assert_eq!(stored, want);
        // Another alert in the middle of it is a first like any other.
        let other = alert(json!({"on": "exec", "memfd": true}));
        assert_eq!(mark(&mut r, &other), (0, true));
        assert_eq!(mark(&mut r, &a), (2_001, false));
        assert_eq!(mark(&mut r, &other), (2, true));
    }

    /// Spec §4: whatever a flood shows for the first time is stored. When it has shown very much
    /// the group ends, and what is new begins another one: it could be hidden otherwise.
    #[test]
    fn what_is_new_amid_a_flood_is_never_dropped() {
        let module = |name: &str| alert(json!({"on": "module", "name": name}));
        let into = |exe: &str| {
            let mut a = alert(start());
            a.rule = "ld-preload".to_string();
            a.process.as_mut().unwrap().exe = exe.to_string();
            a
        };
        let command = |argv: &str| {
            let mut a = into("/usr/bin/bash");
            a.process.as_mut().unwrap().argv = format!("sh -c {argv}");
            a
        };
        let attach = |pid: &str| {
            let pid = pid.bytes().fold(0, |n, b| n * 256 + u64::from(b));
            alert(json!({"on": "ptrace", "target_pid": pid, "target_exe": "/usr/bin/y"}))
        };
        for one in [&module as &dyn Fn(&str) -> Alert, &into, &command, &attach] {
            let mut r = Repeats::default();
            for _ in 0..150 {
                mark(&mut r, &one("noise"));
            }
            assert_eq!(mark(&mut r, &one("new")), (151, true));
            assert_eq!(mark(&mut r, &one("new")), (152, false), "once");
            for n in 0..198 {
                assert_eq!(mark(&mut r, &one(&format!("n{n}"))), (153 + n, true));
            }
            assert_eq!(mark(&mut r, &one("n7")), (351, false), "it is still open");
            assert_eq!(mark(&mut r, &one("telling")), (0, true), "told anew");
            assert_eq!(mark(&mut r, &one("n7")), (2, true), "that is the group now");
        }
    }

    /// Spec §3.4: with no room left the group that repeated longest ago is given up, and told
    /// again when it goes on.
    #[test]
    fn a_full_table_forgets_the_oldest_group() {
        let nth = |n: usize| alert(json!({"on": "exec", "n": n}));
        let mut r = Repeats::default();
        for n in 0..MAX_GROUPS {
            assert_eq!(mark_at(&mut r, &nth(n), n as u64), (0, true));
        }
        assert_eq!(mark_at(&mut r, &nth(0), 2_000).0, 2, "0 is the latest now");
        assert_eq!(mark_at(&mut r, &nth(MAX_GROUPS), 2_000).0, 0);
        assert_eq!(r.groups.len(), MAX_GROUPS);
        assert_eq!(mark_at(&mut r, &nth(0), 2_000).0, 3);
        assert_eq!(mark_at(&mut r, &nth(2), 2_000).0, 2, "still there");
        assert_eq!(mark_at(&mut r, &nth(1), 2_000).0, 0, "told again");
        // Those that are over go first, all at once.
        assert_eq!(mark_at(&mut r, &nth(9_999), 200_000).0, 0);
        assert_eq!(r.groups.len(), 1);
    }

    /// Spec §3.2 leans on the default pack: `ld-preload` is its rule about a library, whatever
    /// program that is loaded into.
    #[test]
    fn the_library_rule_is_the_default_packs() {
        let pack = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../manifest/sentinel/rules");
        let rules = sentinel_rules::load_dir(&pack).unwrap();
        let r = rules.iter().find(|r| r.id == LIBRARY_RULE).unwrap();
        assert_eq!(r.match_.env_ld, Some(true));
        assert!(r.match_.exe.is_none() && r.match_.exe_on.is_none());
    }
}
