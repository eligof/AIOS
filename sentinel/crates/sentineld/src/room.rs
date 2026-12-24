//! How much of the log each kind of alert may take, so that no flood pushes
//! out what the log has (spec 2026-12-24 log room).

use std::collections::HashMap;

use serde_json::Value;

use crate::alert::{Alert, ProcRef};

/// What a kind of alert may take at once,
const AT_ONCE: u64 = 4 * 1024 * 1024;
/// and how much of that comes back in a day.
const A_DAY: f64 = 2.0 * 1024.0 * 1024.0;
const DAY_MS: f64 = 24.0 * 60.0 * 60.0 * 1000.0;
/// A flood that goes on is told again after so long, and is over when nothing
/// was left out for so long.
const TELL_EVERY_MS: u64 = 60 * 60 * 1000;
/// The bytes a string of a shortened alert may take in the log.
const SHORT: usize = 200;
/// No alert takes more: a deep chain of programs with long names would.
pub const LARGEST: usize = 64 * 1024;
/// The programs above, and the entries of a list, that a shortened alert keeps.
const SHORT_LIST: usize = 2;

/// What shares one room.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Kind {
    pub rule: String,
    /// About root's program: a user's flood does not take root's room. Not by
    /// uid: a user has thousands of them.
    pub root: bool,
    /// The storm brake let the program run, which the rule should have
    /// stopped: the others of the rule must not hide it.
    pub let_run: bool,
}

pub struct Room {
    kinds: HashMap<Kind, Share>,
    /// See [`AT_ONCE`]. Tests make it smaller.
    pub at_once: u64,
}

struct Share {
    /// Below zero after an alert that was larger than the rest.
    left: f64,
    at_ms: u64,
    flood: Option<Flood>,
}

struct Flood {
    /// The time of the first alert left out.
    since: String,
    left_out: u64,
    told: u64,
    told_ms: u64,
    last_ms: u64,
    /// Whose alert was left out last.
    process: Option<ProcRef>,
}

/// What there is to tell of a flood.
#[derive(Debug, PartialEq)]
pub struct Told {
    pub kind: Kind,
    pub since: String,
    pub left_out: u64,
    pub process: Option<ProcRef>,
}

impl Default for Room {
    fn default() -> Room {
        Room {
            kinds: HashMap::new(),
            at_once: AT_ONCE,
        }
    }
}

fn kind(a: &Alert) -> Kind {
    Kind {
        rule: a.rule.clone(),
        root: a.process.as_ref().is_some_and(|p| p.uid == 0),
        let_run: a.outcome == "braked",
    }
}

impl Room {
    /// Is there room for `a`? An alert of any size finds it while something is
    /// left: how large the next one is, a program decides.
    pub fn is_there_for(&mut self, a: &Alert, at_ms: u64) -> bool {
        self.share(a, at_ms).left > 0.0
    }

    /// `a` took `bytes` of the log. One stored though there was no room, in
    /// its short form, is not owed: else frozen shells would keep the others of
    /// their rule out for days.
    pub fn take(&mut self, a: &Alert, bytes: u64, at_ms: u64) {
        let share = self.share(a, at_ms);
        if share.left > 0.0 {
            share.left -= bytes as f64;
        }
    }

    /// `a` is only counted.
    pub fn leave_out(&mut self, a: &Alert, at_ms: u64) {
        let flood = self.share(a, at_ms).flood.get_or_insert_with(|| Flood {
            since: a.ts.clone(),
            left_out: 0,
            told: 0,
            told_ms: 0,
            last_ms: at_ms,
            process: None,
        });
        flood.left_out += 1;
        flood.last_ms = at_ms;
        flood.process = a.process.clone();
    }

    /// The floods to tell of now: a new one at once, one that went on since it
    /// was told every hour. Those that are over are forgotten.
    pub fn floods(&mut self, at_ms: u64) -> Vec<Told> {
        let mut out = Vec::new();
        for (kind, share) in &mut self.kinds {
            let Some(f) = &mut share.flood else { continue };
            let rested = at_ms.saturating_sub(f.told_ms) >= TELL_EVERY_MS;
            if f.told == 0 || (f.left_out > f.told && rested) {
                f.told = f.left_out;
                f.told_ms = at_ms;
                out.push(Told {
                    kind: kind.clone(),
                    since: f.since.clone(),
                    left_out: f.left_out,
                    process: f.process.clone(),
                });
            } else if f.left_out == f.told && at_ms.saturating_sub(f.last_ms) >= TELL_EVERY_MS {
                share.flood = None;
            }
        }
        out
    }

    fn share(&mut self, a: &Alert, at_ms: u64) -> &mut Share {
        let all = self.at_once as f64;
        let share = self.kinds.entry(kind(a)).or_insert(Share {
            left: all,
            at_ms,
            flood: None,
        });
        let passed = at_ms.saturating_sub(share.at_ms) as f64;
        share.left = (share.left + passed * A_DAY / DAY_MS).min(all);
        share.at_ms = share.at_ms.max(at_ms);
        share
    }
}

/// Did Sentinel act on its process, or try to? The storm brake bounds how many
/// of these there are; all are stored, without room in a short form.
pub fn acted(a: &Alert) -> bool {
    ["frozen", "killed", "failed"].contains(&a.outcome.as_str())
}

/// `a` with nothing in it that a program can make long. A string that was cut
/// ends in `…`.
pub fn shorten(a: &mut Alert) {
    a.shortened = true;
    a.context.clear();
    a.context_left_out = 0;
    a.ancestors.truncate(SHORT_LIST);
    for p in a.process.iter_mut().chain(&mut a.ancestors) {
        shorten_process(p);
    }
    cut(&mut a.message);
    shorten_value(&mut a.event);
}

pub fn shorten_process(p: &mut ProcRef) {
    cut(&mut p.exe);
    cut(&mut p.argv);
    cut(&mut p.unit);
}

fn shorten_value(v: &mut Value) {
    match v {
        Value::String(s) => cut(s),
        Value::Array(l) => {
            l.truncate(SHORT_LIST);
            l.iter_mut().for_each(shorten_value);
        }
        Value::Object(m) => m.values_mut().for_each(shorten_value),
        _ => {}
    }
}

/// Cut `s` to [`SHORT`] bytes as the log has it, where a control character
/// takes six.
fn cut(s: &mut String) {
    let mut bytes = 0;
    let end = s.char_indices().find_map(|(at, c)| {
        bytes += match c {
            '"' | '\\' => 2,
            c if c < ' ' => 6,
            c => c.len_utf8(),
        };
        (bytes > SHORT).then_some(at)
    });
    if let Some(end) = end {
        s.truncate(end);
        s.push('…');
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const MIB: u64 = 1024 * 1024;
    const HOUR: u64 = TELL_EVERY_MS;

    fn about(rule: &str, uid: u32) -> Alert {
        Alert {
            rule: rule.into(),
            ts: "T".into(),
            process: Some(ProcRef {
                pid: 7,
                uid,
                ..ProcRef::default()
            }),
            ..Alert::default()
        }
    }

    #[test]
    fn each_kind_has_its_own_room() {
        let mut r = Room::default();
        let a = about("exec-tmp", 1000);
        assert!(r.is_there_for(&a, 0));
        r.take(&a, 4 * MIB, 0);
        assert!(!r.is_there_for(&a, 0));
        assert!(
            !r.is_there_for(&about("exec-tmp", 100_007), 0),
            "another uid"
        );
        assert!(r.is_there_for(&about("exec-tmp", 0), 0), "root's");
        assert!(r.is_there_for(&about("reverse-shell", 1000), 0));
        assert!(
            !r.is_there_for(
                &Alert {
                    process: None,
                    ..a.clone()
                },
                0
            ),
            "nobody's"
        );
        let let_run = Alert {
            outcome: "braked".into(),
            ..a
        };
        assert!(r.is_there_for(&let_run, 0), "it still runs");
    }

    #[test]
    fn it_comes_back_slowly_and_never_more_than_all() {
        let mut r = Room::default();
        let a = about("exec-tmp", 1000);
        // One larger than all there is: it is owed.
        r.take(&a, 5 * MIB, 0);
        let half_a_day = DAY_MS as u64 / 2;
        assert!(!r.is_there_for(&a, half_a_day - 1));
        assert!(r.is_there_for(&a, half_a_day + 1));
        let later = 100 * DAY_MS as u64;
        r.take(&a, 4 * MIB, later);
        assert!(!r.is_there_for(&a, later));
        // What is stored without room does not count.
        r.take(&a, 90 * MIB, later);
        assert!(r.is_there_for(&a, later + 1000));
        r.take(&a, 1000, later + 1000);
        let later = later + 1000;
        // A clock that stands still or goes back gives nothing.
        assert!(!r.is_there_for(&a, 0) && !r.is_there_for(&a, later));
    }

    #[test]
    fn a_flood_is_told_at_once_then_every_hour_and_ends() {
        let mut r = Room::default();
        let a = about("exec-tmp", 1000);
        assert!(r.floods(0).is_empty());
        r.leave_out(&a, 5);
        let told = r.floods(5);
        assert_eq!(told.len(), 1);
        assert_eq!((told[0].left_out, told[0].kind.root), (1, false));
        assert_eq!(
            (told[0].kind.rule.as_str(), told[0].since.as_str()),
            ("exec-tmp", "T")
        );
        assert_eq!(told[0].process.as_ref().unwrap().pid, 7);
        for _ in 0..9 {
            r.leave_out(&a, 6);
        }
        assert!(r.floods(5 + HOUR - 1).is_empty());
        assert_eq!(r.floods(5 + HOUR)[0].left_out, 10);
        assert!(r.floods(5 + 3 * HOUR).is_empty(), "over");
        // The next one is a new flood.
        r.leave_out(&a, 6 + 3 * HOUR);
        assert_eq!(r.floods(6 + 3 * HOUR)[0].left_out, 1);
    }

    #[test]
    fn a_shortened_alert_is_small_whatever_a_program_puts_into_it() {
        let long = "\u{1}\"\\é".repeat(100_000);
        let p = ProcRef {
            pid: 7,
            exe: long.clone(),
            argv: long.clone(),
            unit: long.clone(),
            started_ns: 9,
            ..ProcRef::default()
        };
        let mut a = Alert {
            id: "ID".into(),
            outcome: "frozen".into(),
            message: long.clone(),
            process: Some(p.clone()),
            ancestors: vec![p; 500],
            event: json!({"on": "exec", "argv": long, "ld_libraries": vec![long.clone(); 99]}),
            context: vec![json!({"argv": long})],
            ..Alert::default()
        };
        shorten(&mut a);
        let line = serde_json::to_string(&a).unwrap();
        assert!(line.len() < 5_000, "{}", line.len());
        assert!(a.shortened);
        let p = a.process.unwrap();
        assert!(p.exe.ends_with('…'));
        assert_eq!((a.id.as_str(), p.pid, p.started_ns), ("ID", 7, 9));

        let mut s = "x".repeat(SHORT);
        cut(&mut s);
        assert_eq!(s, "x".repeat(SHORT));
        let mut s = "\u{1}".repeat(SHORT);
        cut(&mut s);
        assert_eq!(s.chars().count(), SHORT / 6 + 1);
    }
}
