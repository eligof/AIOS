//! `sentinel explain`: an alert in words (spec 2026-12-23 §4) -- what led to
//! it, what it means, whether it goes on, what to check and what to run.
//!
//! The words are Sentinel's; what programs chose goes through [`words`].
//! A record that lacks something, or holds what no daemon writes, loses that
//! part of the text and nothing else.
//!
//! [`words`]: sentinel_rules::words

use sentinel_common::wire::GuardReason;
use sentinel_rules::record::{parse_ts, ALL_STORED};
use sentinel_rules::words::{count, plain, span, wrap, Words, HARD_SPACE, NARROWEST, WIDTH};
use serde_json::Value;

use crate::guide::{self, Guide};
use crate::state::{self, Machine, Now};

/// Where the text starts, right of the times and the headings.
const COLUMN: usize = 16;
/// How many of the programs above it are named, nearest first.
const MAX_ABOVE: usize = 6;
/// How many a list names of what a group of alerts showed.
const MAX_LISTED: usize = 6;
/// How many lines there are at most of one kind of command, and the most
/// digits a process number has (Linux gives out no more than 4194304).
const MAX_LINES: usize = 5;
const PID_DIGITS: usize = 7;
/// No group of alerts goes on for longer.
const MAX_SPAN_MS: u64 = 600_000;

/// A string field, or "" .
pub fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}

fn yes(v: &Value, key: &str) -> bool {
    v[key] == true
}

fn number(v: &Value, key: &str) -> u64 {
    v[key].as_u64().unwrap_or(0)
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v[key].as_array().map_or(&[], Vec::as_slice)
}

/// An alert, explained, for a terminal of `width` columns. `group`: the alert,
/// then each time it came again, as far as that was stored (spec 2026-12-23
/// alert grouping §6.3). `now_ms`: the wall clock. `flooded`: later ones may be
/// in no log, as their kind had used up its room.
pub fn explain(
    group: &[Value],
    quarantines: &[Value],
    m: &dyn Machine,
    now_ms: u64,
    width: usize,
    flooded: bool,
) -> String {
    let [a, ..] = group else {
        return String::new();
    };
    let times = group.last().map_or(0, |r| number(r, "repeat"));
    let width = width.clamp(NARROWEST, WIDTH);
    let w = &Words::new(width - COLUMN);
    // A detector that ran out of room names whoever came last: nothing is
    // known against that program.
    // Nor against the last one whose alert the log had no room for.
    let nobodys = text(&a["event"], "reason") == "saturated" || text(a, "rule") == "alert-flood";
    let processes = if nobodys {
        vec![]
    } else {
        processes(group, quarantines, m)
    };
    let mut out = Page {
        width,
        text: String::new(),
    };

    let mut first = format!(
        "{} · {} · {}",
        word(w, text(a, "rule")),
        word(w, text(a, "severity")),
        outcome(w, text(a, "outcome"))
    );
    if times > 1 {
        first.push_str(&format!(" · {}{times} times", at_least(times)));
    }
    out.line(&first);
    out.line(&when(text(a, "ts"), now_ms));
    for own in [text(a, "desc"), text(a, "message")] {
        if !own.is_empty() {
            out.wrapped(&sentence(w, own));
        }
    }

    out.gap();
    for e in list(a, "context") {
        let label = format!("  {} before", span(number(e, "ago_ms")));
        out.entry(&label, &with_repeats(said(w, e), e));
    }
    out.entry("  alert", &said(w, &own_event(a)));
    out.entry("  again", &again(w, group, times));
    if number(a, "context_left_out") > 0 {
        let n = count(number(a, "context_left_out"), "more event");
        out.entry("", &[format!("({n} left out)")]);
    }
    if yes(a, "shortened") {
        let short = "(stored in a short form: what led to it is missing here)";
        out.entry("", &[short.to_string()]);
    }
    if yes(a, "context_incomplete") {
        out.entry("", &["(other events may be missing here)".to_string()]);
    }

    out.gap();
    if !nobodys {
        out.entry("Its command", &command_line(w, a));
        out.entry("Started from", &above(w, a));
    }
    let all_here = times <= group.len() as u64 && times < ALL_STORED && !flooded;
    out.entry("Right now", &right_now(w, &processes, all_here));

    let g = guide::of(a);
    out.gap();
    out.guide(&g);
    for (what, command) in steps(a, &processes, quarantines, m, width) {
        out.entry("", &[what]);
        out.command(&command);
    }
    if !g.commands.is_empty() {
        out.entry("", &["To look closer:".to_string()]);
        for c in g.commands {
            out.command(c);
        }
    }

    if plain(text(a, "id")) {
        out.gap();
        let id = text(a, "id");
        out.line(&format!("Everything recorded: sentinel show {id}"));
        if group.len() > 1 {
            out.line(&format!("List them: sentinel alerts --of {id}"));
        }
    }
    out.text
}

/// The page as it is written: lines of at most `width`, text at [`COLUMN`].
struct Page {
    width: usize,
    text: String,
}

impl Page {
    fn line(&mut self, s: &str) {
        self.text.push_str(&s.trim_end().replace(HARD_SPACE, " "));
        self.text.push('\n');
    }

    /// An empty line, unless there is one.
    fn gap(&mut self) {
        if !self.text.is_empty() && !self.text.ends_with("\n\n") {
            self.text.push('\n');
        }
    }

    fn wrapped(&mut self, s: &str) {
        for l in wrap(s, self.width) {
            self.line(&l);
        }
    }

    /// `label` in the margin, then `body`, a paragraph each; nothing for an
    /// empty body.
    fn entry(&mut self, label: &str, body: &[String]) {
        let room = self.width - COLUMN;
        let lines = body
            .iter()
            .filter(|p| !p.is_empty())
            .flat_map(|p| wrap(p, room));
        for (i, l) in lines.enumerate() {
            let label = if i == 0 { label } else { "" };
            self.line(&format!("{label:w$} {l}", w = COLUMN - 1));
        }
    }

    fn command(&mut self, c: &str) {
        self.line(&format!("{:w$}{c}", "", w = COLUMN + 2));
    }

    fn guide(&mut self, g: &Guide) {
        self.entry("What it means", &[g.means.to_string()]);
        self.entry("Check", &[g.check.to_string()]);
        for h in g.harmless {
            self.entry("Harmless if", &[h.cause.to_string()]);
            self.entry("  to confirm", &[h.confirm.to_string()]);
        }
        self.entry("What to do", &[g.act.to_string()]);
    }
}

/// A word of the daemon's own (a rule's id, a severity): shown bare when it
/// looks like one.
fn word(w: &Words, s: &str) -> String {
    if plain(s) {
        s.to_string()
    } else {
        w.quoted(s)
    }
}

/// A message as a sentence: they start in lower case, as log lines do.
fn sentence(w: &Words, s: &str) -> String {
    let m = w.message(s);
    let mut c = m.chars();
    c.next()
        .map(|first| first.to_uppercase().collect::<String>() + c.as_str())
        .unwrap_or_default()
}

fn outcome(w: &Words, s: &str) -> String {
    match s {
        "alerted" => "reported".to_string(),
        "denied" => "blocked".to_string(),
        "would-deny" => "allowed, and reported".to_string(),
        "failed" => "the automatic action failed".to_string(),
        "braked" => "reported only: too many automatic actions in a minute".to_string(),
        "suppressed" => "reported only: a protected program".to_string(),
        s => word(w, s),
    }
}

/// When, as "3 min ago (2026-12-23 14:02:11 UTC)".
fn when(ts: &str, now_ms: u64) -> String {
    let Some(at) = parse_ts(ts) else {
        return "at an unknown time".to_string();
    };
    let shown = format!("{} {} UTC", &ts[..10], &ts[11..19]);
    match now_ms.checked_sub(at) {
        Some(ago) => format!("{} ago ({shown})", span(ago)),
        // The clock was set back since.
        None => shown,
    }
}

/// The alert's own event, in the shape of a context entry.
fn own_event(a: &Value) -> Value {
    let mut e = a["event"].clone();
    if !e.is_object() {
        return Value::Null;
    }
    for key in ["exe", "system", "pid"] {
        e[key] = a["process"][key].clone();
    }
    if a["outcome"] == "denied" {
        e["denied"] = true.into();
    }
    if !a["process"].is_object() {
        // Found by looking, not caught in the act: there is nobody to name.
        e["guard"] = Value::Null;
    }
    e
}

fn with_repeats(mut said: Vec<String>, e: &Value) -> Vec<String> {
    let times = number(e, "times");
    if let Some(first) = said.first_mut().filter(|_| times > 1) {
        let since = span(number(e, "first_ago_ms"));
        first.push_str(&format!(", {times} times since {since} before"));
    }
    said
}

/// From this number on only some alerts of a group are stored, so there may
/// have been more.
fn at_least(times: u64) -> &'static str {
    if times < ALL_STORED {
        ""
    } else {
        "at least "
    }
}

/// How often the first alert of `group` came again, how fast, and what the
/// others showed that it did not. `times`: how many there were in all.
fn again(w: &Words, group: &[Value], times: u64) -> Vec<String> {
    let [a, others @ ..] = group else {
        return vec![];
    };
    let mut said = Vec::new();
    if let Some(last) = others.last() {
        said.push(how_often(a, last) + &also(w, a, others));
    }
    let missing = times.saturating_sub(group.len() as u64);
    if times >= ALL_STORED {
        said.push("(not each of them was stored)".to_string());
    } else if missing > 0 {
        // Gone from a full log, refused by a full disk, or too long to list.
        let are = if missing == 1 { "is" } else { "are" };
        said.push(format!("({missing} of them {are} not shown here)"));
    }
    said
}

/// How many more there were of `a` up to `last`, and within what time.
fn how_often(a: &Value, last: &Value) -> String {
    let times = number(last, "repeat");
    let more = times.saturating_sub(number(a, "repeat").max(1));
    let mut s = format!("{}{}", at_least(times), count(more, "more time"));
    let ts = |a: &Value| parse_ts(text(a, "ts"));
    let within = ts(last)
        .zip(ts(a))
        .and_then(|(to, from)| to.checked_sub(from));
    // Any longer, or less than nothing: the clock was set in between.
    if let Some(ms) = within.filter(|ms| *ms <= MAX_SPAN_MS) {
        s.push_str(&format!(" within {}", span(ms)));
    }
    if a["event"]["on"] == "sensor" {
        // The message has what was lost up to the first.
        let (a, last) = (&a["event"], &last["event"]);
        let since = number(last, "total").saturating_sub(number(a, "total"));
        let lost = since.saturating_add(number(a, "dropped"));
        s.push_str(&format!(", {}{lost} lost by then", at_least(times)));
    }
    s
}

/// What `others` showed that `a` did not. Only in this can a repeat differ and
/// still be one.
fn also(w: &Words, a: &Value, others: &[Value]) -> String {
    let showed = |a: &Value| match text(&a["event"], "on") {
        "exec" => w.program(text(&a["process"], "exe"), yes(&a["process"], "system")),
        "module" => w.quoted(text(&a["event"], "name")),
        "ptrace" => number(&a["event"], "target_pid").to_string(),
        _ => String::new(),
    };
    let own = showed(a);
    let mut new: Vec<String> = Vec::new();
    for s in others.iter().map(showed) {
        if s != own && !new.contains(&s) {
            new.push(s);
        }
    }
    let (one, many) = match text(&a["event"], "on") {
        "module" => ("module", "modules"),
        "ptrace" => ("process", "processes"),
        _ => ("program", "programs"),
    };
    match new.len() {
        0 => String::new(),
        1 => format!(", also for the {one} {}", new[0]),
        _ => format!(", also for the {many} {}", first_few(&new)),
    }
}

/// The first few of a list, and how many more there are.
fn first_few(all: &[String]) -> String {
    let shown = &all[..all.len().min(MAX_LISTED)];
    let mut s = shown.join(", ");
    if all.len() > shown.len() {
        s.push_str(&format!(" and {} more", all.len() - shown.len()));
    }
    s
}

/// What an event says happened: a sentence, then what is worth adding, a line
/// each. Nothing for an event that has only the alert's message.
fn said(w: &Words, e: &Value) -> Vec<String> {
    let doer = w.program(text(e, "exe"), yes(e, "system"));
    let refused = yes(e, "denied");
    let blocked = if refused { ": blocked" } else { "" };
    if let Some(reason) = guard_reason(text(e, "guard")) {
        let end = if refused {
            "refused"
        } else {
            "allowed, and reported"
        };
        return vec![format!("{doer} {}: {end}", guard_words(reason))];
    }
    let sentence = match text(e, "on") {
        "exec" => return start(w, e, blocked),
        "dns" => return dns(w, e),
        "config" => return changes(w, e),
        "connect" if text(e, "detector") == "beacon" => return beacon(w, e, &doer),
        // The kernel reports the attempt, not whether it got through.
        "connect" => {
            let to = destination(w, text(e, "addr"), number(e, "port"));
            format!("{doer} tried to reach {to}{blocked}")
        }
        "listen" => {
            let (addr, place) = w.address(text(e, "addr"));
            let port = number(e, "port");
            let on = if place == "every network" {
                String::new()
            } else {
                format!(", on {addr} only")
            };
            format!("{doer} opened port {port} to other computers{on}{blocked}")
        }
        "open" => {
            let device = match text(e, "device") {
                "camera" => "the camera",
                "mic" => "the microphone",
                "input" => "an input device (a keyboard, a mouse or the like)",
                "uinput" => "the virtual input device, which can type and click for you",
                "hidraw" => "an input device in raw form (hidraw)",
                _ => return vec![],
            };
            let opened = if refused { "tried to open" } else { "opened" };
            format!("{doer} {opened} {device}{blocked}")
        }
        "write_refused" => match text(e, "bind") {
            "" => format!("{doer} tried to write where nothing may be written: refused"),
            bind => format!(
                "{doer} tried to change {}, which your AIOS manifest manages: refused",
                w.quoted(bind)
            ),
        },
        "ptrace" => {
            let pid = number(e, "target_pid");
            let target = match text(e, "target_exe") {
                "" => format!("process {pid}"),
                exe => {
                    let exe = w.program(exe, yes(e, "target_system"));
                    format!("{exe} (process {pid})")
                }
            };
            format!("{doer} asked to look into or control {target}, as a debugger does{blocked}")
        }
        "module" => {
            let name = w.quoted(text(e, "name"));
            match text(e, "source") {
                "request" => format!("{doer} made the kernel look for the module {name}"),
                "memory" => {
                    format!("{doer} asked the kernel to load the module {name} from memory")
                }
                _ if yes(e, "outside_usr") => format!(
                    "{doer} asked the kernel to load the module {name} from outside the system"
                ),
                _ => format!("{doer} asked the kernel to load the module {name}"),
            }
        }
        _ => return vec![],
    };
    vec![sentence]
}

/// Where a connection was to go. The address for "any" is this computer when
/// something connects to it.
fn destination(w: &Words, addr: &str, port: u64) -> String {
    let (addr, place) = match w.address(addr) {
        (addr, "every network") => (addr, "this computer"),
        known => known,
    };
    format!("{addr}, port {port} ({place})")
}

/// What a new generation changed, in the daemon's words.
fn changes(w: &Words, e: &Value) -> Vec<String> {
    const MOST: usize = 12;
    let all = list(e, "changes");
    if all.is_empty() {
        return vec![];
    }
    let mut said = vec!["the rules or settings changed:".to_string()];
    let shown = all.iter().take(MOST).filter_map(Value::as_str);
    said.extend(shown.map(|c| format!("- {}", w.message(c))));
    if all.len() > MOST {
        said.push(format!("and {} more", all.len() - MOST));
    }
    said
}

/// Does a command line say more than the program's name?
fn says_more(argv: &str, exe: &str) -> bool {
    !argv.is_empty() && argv != exe && Some(argv) != exe.rsplit('/').next()
}

/// The command line of the alert's program. Not for a start, whose sentence
/// has it -- or, when it was refused, has only its caller's.
fn command_line(w: &Words, a: &Value) -> Vec<String> {
    let (exe, argv) = (text(&a["process"], "exe"), text(&a["process"], "argv"));
    if a["event"]["on"] == "exec" || !says_more(argv, exe) {
        return vec![];
    }
    vec![w.quoted(argv)]
}

/// A program start.
fn start(w: &Words, e: &Value, blocked: &str) -> Vec<String> {
    let (exe, argv) = (text(e, "exe"), text(e, "argv"));
    let what = if yes(e, "memfd") {
        "a program that exists only in memory".to_string()
    } else if yes(e, "deleted") {
        "a program whose file was already deleted".to_string()
    } else {
        w.program(exe, yes(e, "system"))
    };
    let by = match text(e, "by") {
        "" => "something".to_string(),
        by => w.program(by, yes(e, "by_system")),
    };
    let started = if blocked.is_empty() {
        "started"
    } else {
        "tried to start"
    };
    let mut first = format!("{by} {started} {what}{blocked}");
    // Its command line, when it says more than its name.
    if says_more(argv, exe) {
        first.push_str(&format!(": {}", w.quoted(argv)));
    }
    let mut said = vec![first];
    if yes(e, "stdio_socket") {
        said.push("its input and output are a network connection".to_string());
    }
    if yes(e, "env_ld") {
        let libs = list(e, "ld_libraries");
        for l in libs.iter().take(3).filter_map(Value::as_str) {
            said.push(format!(
                "it was told to load the extra library {}",
                w.quoted(l)
            ));
        }
        if libs.len() > 3 {
            said.push(format!("and {} more", libs.len() - 3));
        }
        if yes(e, "env_truncated") {
            let hidden = "its environment was too long to check whole, so a library to load \
                          may be hidden in it";
            said.push(hidden.to_string());
        }
    }
    if yes(e, "foreign_root") {
        said.push("it sees files of its own, as a program in a container does".to_string());
    }
    said
}

fn beacon(w: &Words, e: &Value, doer: &str) -> Vec<String> {
    if text(e, "reason") == "saturated" {
        return vec![format!(
            "more destinations were contacted than Sentinel can follow at once ({}), so a \
             regular pattern among them may go unseen",
            number(e, "keys")
        )];
    }
    let to = destination(w, text(e, "dest"), number(e, "port"));
    let times = number(e, "count");
    let how_often = match number(e, "interval_ms") {
        0 => " at a regular interval".to_string(),
        ms => format!(", about every {}", span(ms)),
    };
    vec![format!(
        "{doer} tried to reach {to}, {times} times{how_often}"
    )]
}

fn dns(w: &Words, e: &Value) -> Vec<String> {
    let domain = w.quoted(text(e, "domain"));
    vec![match text(e, "reason") {
        "rate" => format!(
            "{} different names under {domain} were looked up within a minute",
            number(e, "unique")
        ),
        "entropy" => format!(
            "a long, random-looking name under {domain} was looked up: {}",
            w.quoted(text(e, "label"))
        ),
        "saturated" => format!(
            "more domains were looked up than Sentinel can follow at once ({}), so a tunnel \
             among them may go unseen",
            number(e, "domains")
        ),
        _ => return vec![],
    }]
}

fn guard_reason(name: &str) -> Option<GuardReason> {
    (1..=u8::MAX)
        .map_while(GuardReason::from_u8)
        .find(|r| r.name() == name)
}

/// What a program did that the self-guard does not allow.
fn guard_words(r: GuardReason) -> &'static str {
    match r {
        GuardReason::File => "tried to change the files of Sentinel or of systemd",
        GuardReason::Signal => "sent Sentinel a signal, which can stop it",
        GuardReason::Ptrace => "tried to take control of Sentinel as a debugger",
        GuardReason::BpfLoad => "tried to load a kernel program that can watch or blind the system",
        GuardReason::BpfFd => "tried to get at Sentinel's kernel programs",
        GuardReason::Umount => "tried to take away what holds Sentinel's kernel programs",
        GuardReason::Cgroup => "tried to limit, freeze, move or kill Sentinel through its cgroup",
        GuardReason::Mount => "mounted something over Sentinel's files or a folder above them",
        GuardReason::Rlimit => "tried to change how much Sentinel may use",
        GuardReason::OomAdj => "tried to have Sentinel killed first when memory runs out",
        GuardReason::Perf => "tried to interrupt Sentinel with a performance event",
        GuardReason::Loader => "tried to change what the system loads when it starts again",
        GuardReason::KillSwitch => "tried to use a kernel switch that kills any program",
        GuardReason::PivotRoot => "tried to put another file system in the system's place",
        GuardReason::Sched => "tried to leave Sentinel no processor time",
        GuardReason::CgroupV1 => "moved Sentinel to where it can be frozen unseen",
        GuardReason::CgroupV1Mount => "tried to set up a way to freeze Sentinel unseen",
        GuardReason::BpfProbe => "tested which kernel programs it may load",
        GuardReason::Quarantine => "tried to move a frozen program out of its quarantine",
    }
}

/// The system's programs that run what their arguments name: their command
/// line says what really ran.
fn runs_scripts(name: &str) -> bool {
    [
        "sh", "bash", "dash", "zsh", "fish", "perl", "ruby", "node", "lua",
    ]
    .contains(&name)
        || name.starts_with("python")
}

/// The programs above the alert's, the outermost first. The service managers
/// at the top say nothing, unless there is nothing else.
fn above(w: &Words, a: &Value) -> Vec<String> {
    let all: Vec<String> = list(a, "ancestors")
        .iter()
        .enumerate()
        .filter(|(i, p)| *i == 0 || !is_manager(p))
        .map(|(_, p)| {
            let name = w.program(text(p, "exe"), yes(p, "system"));
            let argv = text(p, "argv");
            if yes(p, "system") && runs_scripts(&name) && argv.contains(' ') {
                format!("{name} ({})", w.quoted(argv))
            } else {
                name
            }
        })
        .collect();
    let mut names: Vec<String> = all.iter().take(MAX_ABOVE).cloned().collect();
    if all.len() > MAX_ABOVE {
        names.push("…".to_string());
    }
    names.reverse();
    vec![names.join(", then ")]
}

/// systemd, the system's or the session's.
fn is_manager(p: &Value) -> bool {
    yes(p, "system") && text(p, "exe").ends_with("/systemd")
}

/// The processes a group is about and what they do now. Each by the last alert
/// about it: a process can run one program after the other.
fn processes<'a>(
    group: &'a [Value],
    quarantines: &[Value],
    m: &dyn Machine,
) -> Vec<(&'a Value, Now)> {
    let which = |a: &Value| {
        let p = &a["process"];
        (number(p, "pid"), number(p, "started_ns"))
    };
    let mut last: Vec<&Value> = Vec::new();
    for a in group {
        match last.iter_mut().find(|b| which(b) == which(a)) {
            Some(b) => *b = a,
            None => last.push(a),
        }
    }
    last.into_iter()
        .map(|a| (a, state::now(a, quarantines, m)))
        .collect()
}

/// `all_here`: the page knows of every alert there was.
fn right_now(w: &Words, processes: &[(&Value, Now)], all_here: bool) -> Vec<String> {
    let mut said = match processes {
        [] | [(_, Now::NoProgram)] => return vec![],
        [(a, now)] => vec![right_now_one(a, *now)],
        several => right_now_each(w, several),
    };
    let over = [Now::NeverRan, Now::EarlierBoot];
    if !all_here && !processes.iter().all(|(_, now)| over.contains(now)) {
        said.push("Others may still run: not each of these alerts is known here.".to_string());
    }
    said
}

fn right_now_one(a: &Value, now: Now) -> String {
    let pid = number(&a["process"], "pid");
    match now {
        Now::NoProgram => String::new(),
        Now::NeverRan => "it was blocked, and never ran".to_string(),
        Now::Frozen(None) => {
            "it is frozen: it can't run or use the network until you decide".to_string()
        }
        Now::Frozen(Some(ms)) => format!(
            "it is frozen. It belongs to a service, so Sentinel kills it in {} unless you \
             release it",
            span(ms)
        ),
        Now::Held => "it is frozen because of another alert".to_string(),
        Now::Killed => "Sentinel has killed it".to_string(),
        Now::Running => format!("it is still running, as process {pid}"),
        Now::Ended => "it has ended. What it started may still run.".to_string(),
        Now::EarlierBoot => "it has ended: the computer has restarted since".to_string(),
        Now::Unknown => "Sentinel can't tell whether it is still running".to_string(),
    }
}

/// [`right_now`] for several processes.
fn right_now_each(w: &Words, processes: &[(&Value, Now)]) -> Vec<String> {
    let that = |state: Now| processes.iter().filter(move |(_, now)| *now == state);
    let are = |n: usize| if n == 1 { "is" } else { "are" };
    let running: Vec<String> = that(Now::Running)
        .map(|(a, _)| {
            let p = &a["process"];
            let name = w.program(text(p, "exe"), yes(p, "system"));
            format!("{name} (process {})", number(p, "pid"))
        })
        .collect();
    let (held, unknown) = (that(Now::Held).count(), that(Now::Unknown).count());
    let mut said = Vec::new();
    if !running.is_empty() {
        let n = running.len();
        let names = first_few(&running);
        said.push(format!("{n} of them {} still running: {names}", are(n)));
    }
    if held > 0 {
        let are = are(held);
        said.push(format!(
            "{held} of them {are} frozen because of another alert"
        ));
    }
    if unknown > 0 && said.is_empty() {
        said.push("Sentinel can't tell whether some of them are still running".to_string());
    } else if unknown > 0 {
        said.push(format!("Sentinel can't tell about {unknown} more"));
    }
    if said.is_empty() {
        let all = |state: Now| that(state).count() == processes.len();
        said.push(if all(Now::NeverRan) {
            "each was blocked, and never ran".to_string()
        } else if all(Now::EarlierBoot) {
            "they have ended: the computer has restarted since".to_string()
        } else {
            "all of them have ended. What they started may still run.".to_string()
        });
    }
    said
}

/// What can be done about the programs themselves: what for, and the command.
/// A command holds nothing a program chose (spec §4.5). For a page of `width`
/// columns.
fn steps(
    a: &Value,
    processes: &[(&Value, Now)],
    quarantines: &[Value],
    m: &dyn Machine,
    width: usize,
) -> Vec<(String, String)> {
    let id = text(a, "id");
    if matches!(processes, [(_, Now::Frozen(_))]) && plain(id) {
        return vec![
            (
                "To kill it:".to_string(),
                format!("run0 sentinel quarantine kill {id}"),
            ),
            (
                "To let it go on, if you know it:".to_string(),
                format!("run0 sentinel quarantine release {id}"),
            ),
        ];
    }
    let mut steps = Vec::new();

    // A quarantine goes by the id of the alert that caused it.
    let others: std::collections::BTreeSet<&str> = processes
        .iter()
        .filter(|(_, now)| *now == Now::Held)
        .filter_map(|(a, _)| state::held_by(a, quarantines))
        .map(|q| text(q, "id"))
        .filter(|id| plain(id))
        .collect();
    let mut what = "To see why it was frozen, and decide on it:".to_string();
    for id in others.iter().take(MAX_LINES) {
        steps.push((std::mem::take(&mut what), format!("sentinel explain {id}")));
    }
    if others.len() > MAX_LINES {
        let what = format!("And {} more:", others.len() - MAX_LINES);
        steps.push((what, "sentinel quarantine list".to_string()));
    }

    let running: Vec<&Value> = processes
        .iter()
        .filter(|(_, now)| *now == Now::Running)
        .map(|(a, _)| &a["process"])
        .filter(|p| may_be_stopped(p))
        .collect();
    // The programs of a group are one user's.
    let Some(uid) = running.first().and_then(|p| p["uid"].as_u64()) else {
        return steps;
    };
    let kill = if uid == u64::from(m.uid()) {
        "kill -9"
    } else {
        "run0 kill -9"
    };
    // Whole numbers on a line of the terminal: cut in two, one is another's.
    let room = width.saturating_sub(COLUMN + 2 + kill.len());
    let per_line = (room / (1 + PID_DIGITS)).max(1);
    let pids: Vec<String> = running
        .iter()
        .map(|p| number(p, "pid").to_string())
        .collect();
    let shown = pids.len().min(per_line * MAX_LINES);
    // Asked nicely, a hostile program may do as it likes.
    let (mut what, then) = match pids.len() {
        1 => (
            "To stop it at once:".to_string(),
            "Then see whether it is gone:",
        ),
        all if shown < all => (
            format!("To stop {shown} of them at once:"),
            "Then see to the others:",
        ),
        _ => (
            "To stop them at once:".to_string(),
            "Then see whether they are gone:",
        ),
    };
    for some in pids[..shown].chunks(per_line) {
        let line = format!("{kill} {}", some.join(" "));
        steps.push((std::mem::take(&mut what), line));
    }
    if plain(id) {
        steps.push((then.to_string(), format!("sentinel explain {id}")));
    }
    steps
}

/// Never the system's own root programs, nor what runs the session.
fn may_be_stopped(p: &Value) -> bool {
    let users = match p["uid"].as_u64() {
        Some(0) => !yes(p, "system"),
        uid => uid.is_some(),
    };
    users && number(p, "pid") > 1 && !is_manager(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::tests::Fake;
    use crate::state::Holder;
    use sentinel_rules::builtin::Builtin;
    use sentinel_rules::words::columns;
    use serde_json::json;

    const W: Words = Words::new(WIDTH - COLUMN);

    /// 14:05:11 UTC, three minutes after the alerts here.
    const NOW: u64 = 1_798_034_711_123;

    fn here(holder: Holder) -> Fake {
        Fake {
            boot: "b1",
            holder,
            uid: 1000,
        }
    }

    /// The page of one alert that came once.
    fn explain(a: &Value, q: &[Value], m: &dyn Machine, now_ms: u64, width: usize) -> String {
        super::explain(std::slice::from_ref(a), q, m, now_ms, width, false)
    }

    /// A machine on which these processes run, as they did when the alerts were raised.
    struct Running(&'static [u32]);

    impl Machine for Running {
        fn boot(&self) -> Option<String> {
            Some("b1".to_string())
        }
        fn boottime_ns(&self) -> u64 {
            crate::state::tests::UPTIME_NS
        }
        fn holder(&self, pid: u32) -> Holder {
            if self.0.contains(&pid) {
                Holder::StartedAt(50)
            } else {
                Holder::Nobody
            }
        }
        fn uid(&self) -> u32 {
            1000
        }
    }

    /// The page of a group: `a`, and the repeats with these numbers, 0.1 s from one number to
    /// the next, each changed by `edit`.
    fn page(
        a: &Value,
        numbers: impl IntoIterator<Item = u64>,
        edit: impl Fn(u64, &mut Value),
        running: &'static [u32],
    ) -> String {
        let start = parse_ts(text(a, "ts")).unwrap();
        let mut group = vec![a.clone()];
        group.extend(numbers.into_iter().map(|n| {
            let mut r = a.clone();
            r["id"] = format!("01KDABCDEFGHJKMNPQRSTVW{n:03}").into();
            r["repeat_of"] = a["id"].clone();
            r["repeat"] = n.into();
            r["ts"] = sentinel_rules::record::format_ts(start + (n - 1) * 100).into();
            edit(n, &mut r);
            r
        }));
        super::explain(&group, &[], &Running(running), NOW, WIDTH, false)
    }

    /// `bpftool feature probe`, which tries one kernel program after the other.
    fn probe() -> Value {
        json!({
            "id": "01KDABCDEFGHJKMNPQRSTVWXYZ", "ts": "2026-12-23T14:02:11.123Z", "boot": "b1",
            "rule": "self-guard", "severity": "critical", "action": "deny", "mode": "enforce",
            "outcome": "denied",
            "message": "refused: a BPF program able to observe or blind the system",
            "process": {"pid": 4242, "exe": "/usr/bin/bpftool", "system": true,
                        "argv": "bpftool feature probe", "uid": 0, "started_ns": 50},
            "ancestors": [{"pid": 4100, "exe": "/usr/bin/zsh", "system": true, "argv": "zsh", "uid": 0}],
            "event": {"on": "bpf", "cmd": 5, "prog_type": 2, "guard": "bpf-load"},
        })
    }

    /// Spec 2026-12-23 alert grouping §6.3.
    #[test]
    fn a_group_has_one_page_that_says_how_often() {
        let page = page(
            &probe(),
            2..=74,
            |n, r| r["event"]["prog_type"] = n.into(),
            &[],
        );
        let (whole, guide) = page.split_once("\nWhat it means ").unwrap();
        assert_eq!(
            whole,
            r#"self-guard · critical · blocked · 74 times
3 min ago (2026-12-23 14:02:11 UTC)
Refused: a BPF program able to observe or blind the system

  alert         bpftool tried to load a kernel program that can watch or blind
                the system: refused
  again         73 more times within 7.3 s

Its command     "bpftool feature probe"
Started from    zsh
Right now       it has ended. What it started may still run.
"#
        );
        assert!(
            guide.ends_with(
                "\nEverything recorded: sentinel show 01KDABCDEFGHJKMNPQRSTVWXYZ\n\
                 List them: sentinel alerts --of 01KDABCDEFGHJKMNPQRSTVWXYZ\n"
            ),
            "{guide}"
        );
    }

    /// Spec §6.3: what the repeats showed that the first alert did not.
    #[test]
    fn a_group_says_what_else_it_showed() {
        let told = |on: Value, numbers: u64, edit: &dyn Fn(u64, &mut Value)| {
            let mut a = probe();
            a["event"] = on;
            let page = page(&a, 2..=numbers, edit, &[]);
            let (_, rest) = page.split_once("\n  again         ").unwrap();
            let again = rest.split("\n\n").next().unwrap();
            again.split_whitespace().collect::<Vec<_>>().join(" ")
        };
        let module = json!({"on": "module", "name": "net-pf-16", "source": "request"});
        assert_eq!(
            told(module.clone(), 3, &|n, r| {
                r["event"]["name"] = ["", "", "tcp_diag", "udp_diag"][n as usize].into();
            }),
            r#"2 more times within 0.2 s, also for the modules "tcp_diag", "udp_diag""#
        );
        assert_eq!(
            told(module.clone(), 4, &|n, r| if n == 3 {
                r["event"]["name"] = "x\" evil".into();
            }),
            r#"3 more times within 0.3 s, also for the module "x\" evil""#
        );
        assert_eq!(
            told(module.clone(), 2, &|_, _| {}),
            "1 more time within 0.1 s"
        );
        // Each is named once, however often it was shown.
        assert_eq!(
            told(module.clone(), 6, &|n, r| {
                r["event"]["name"] = format!("m{}", n % 2).into();
            }),
            r#"5 more times within 0.5 s, also for the modules "m0", "m1""#
        );
        assert_eq!(
            told(module, 12, &|n, r| r["event"]["name"] =
                format!("m{n}").into()),
            r#"11 more times within 1.1 s, also for the modules "m2", "m3", "m4", "m5", "m6", "m7" and 5 more"#
        );
        let ptrace = json!({"on": "ptrace", "target_pid": 9, "target_exe": "/usr/bin/y"});
        assert_eq!(
            told(ptrace, 3, &|n, r| r["event"]["target_pid"] =
                (n * 100).into()),
            "2 more times within 0.2 s, also for the processes 200, 300"
        );
        let library = json!({"on": "exec", "env_ld": true, "ld_libraries": ["/home/u/a.so"]});
        assert_eq!(
            told(library, 4, &|n, r| if n > 2 {
                r["process"]["exe"] = format!("/usr/bin/p{n}").into();
                r["process"]["system"] = (n == 3).into();
            }),
            r#"3 more times within 0.3 s, also for the programs p3, "/usr/bin/p4""#
        );
        // What was lost altogether, not only up to the first alert.
        let lost = json!({"on": "sensor", "ring": "events", "dropped": 2, "total": 5});
        assert_eq!(
            told(lost, 4, &|n, r| {
                r["event"]["dropped"] = 1_000.into();
                r["event"]["total"] = (5 + (n - 1) * 1_000).into();
            }),
            "3 more times within 0.3 s, 3002 lost by then"
        );
        let lost = json!({"on": "sensor", "ring": "events", "dropped": 2, "total": 5});
        assert_eq!(
            told(lost, 100, &|n, r| r["event"]["total"] = (5 + n).into()),
            "at least 99 more times within 9.9 s, at least 102 lost by then (not each of them was \
             stored)"
        );
        // A program that is another one only by its file is told apart from the system's.
        let start = json!({"on": "exec"});
        assert_eq!(
            told(start, 2, &|_, r| r["process"]["system"] = Value::Null),
            r#"1 more time within 0.1 s, also for the program "/usr/bin/bpftool""#
        );
    }

    /// Spec §4, §6.3: a number is never higher than what happened, and what was not stored is
    /// not spoken of.
    #[test]
    fn a_flood_is_told_as_the_least_there_was() {
        let numbers = || (2..=100).chain([200, 400]);
        let each = |n: u64, r: &mut Value| r["process"]["pid"] = (4242 + n).into();
        let told = page(&probe(), numbers(), each, &[]);
        assert!(told.starts_with("self-guard · critical · blocked · at least 400 times\n"));
        assert!(
            told.contains(
                "  again         at least 399 more times within 39 s\n                \
                 (not each of them was stored)\n"
            ),
            "{told}"
        );
        let caveat = "Others may still run: not each of these alerts is known here.\n";
        let ended = "all of them have ended. What they started may still run.";
        assert!(
            told.contains(&format!("Right now       {ended}\n{:16}{caveat}", "")),
            "{told}"
        );
        // Nor when those that were stored are all about one process.
        let told = page(&probe(), numbers(), |_, _| {}, &[]);
        assert!(
            told.contains(&format!(
                "What it started may still run.\n{:16}{caveat}",
                ""
            )),
            "{told}"
        );
        // What never ran does not run on.
        let mut blocked = probe();
        blocked["event"] = json!({"on": "exec"});
        assert!(!page(&blocked, numbers(), each, &[]).contains("may still run"));
        // Below that each of them is known.
        let told = page(&probe(), 2..=99, each, &[]);
        assert!(told.contains("· 99 times\n"), "{told}");
        assert!(
            !told.contains("least") && !told.contains("stored)") && !told.contains(caveat),
            "{told}"
        );
        let told = page(&probe(), 2..=100, each, &[]);
        assert!(told.contains("· at least 100 times\n"), "{told}");
    }

    /// Spec §6.3: whichever processes of a group still run are named, and stopped with it.
    #[test]
    fn right_now_looks_at_every_process_of_a_group() {
        let ended = "all of them have ended. What they started may still run.";
        let none = Vec::<String>::new();
        let mut a = probe();
        a["process"] = json!({"pid": 100, "exe": "/tmp/x", "uid": 1000, "started_ns": 50});
        let each = |n: u64, r: &mut Value| r["process"]["pid"] = (99 + n).into();
        assert_eq!(
            told(page(&a, 2..=9, each, &[])),
            (ended.to_string(), vec![])
        );
        assert_eq!(
            told(page(&a, 2..=9, each, &[103])),
            (
                r#"1 of them is still running: "/tmp/x" (process 103)"#.to_string(),
                vec!["kill -9 103".to_string()]
            )
        );
        let (now, kills) = told(page(
            &a,
            2..=9,
            each,
            &[101, 102, 103, 104, 105, 106, 107, 108],
        ));
        assert_eq!(
            now,
            r#"8 of them are still running: "/tmp/x" (process 101), "/tmp/x" (process 102), "/tmp/x" (process 103), "/tmp/x" (process 104), "/tmp/x" (process 105), "/tmp/x" (process 106) and 2 more"#
        );
        assert_eq!(
            kills,
            ["kill -9 101 102 103 104 105 106", "kill -9 107 108"]
        );
        // More than fit the page: it says so.
        let many: &[u32] = &[
            101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117,
            118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133,
        ];
        let all = page(&a, 2..=40, each, many);
        assert_eq!(told(all.clone()).1.len(), 5);
        let flat = all.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(flat.contains("33 of them are still running"), "{all}");
        assert!(
            flat.contains("To stop 30 of them at once: kill -9 101 102 "),
            "{all}"
        );
        let then = "Then see to the others: sentinel explain 01KDABCDEFGHJKMNPQRSTVWXYZ";
        assert!(flat.contains(then), "{all}");
        // A process that runs one program after the other goes by what it ran last.
        let into = |last: &'static str, system: bool| {
            move |n: u64, r: &mut Value| {
                let (exe, system) = if n == 3 {
                    (last, system)
                } else {
                    ("/tmp/x", !system)
                };
                r["process"] = json!({"pid": 100, "exe": exe, "system": system, "uid": 0,
                                      "started_ns": 50});
            }
        };
        assert_eq!(
            told(page(&a, 2..=3, into("/tmp/evil", false), &[100])),
            (
                "it is still running, as process 100".to_string(),
                vec!["run0 kill -9 100".to_string()]
            )
        );
        let systems = page(&a, 2..=3, into("/usr/bin/id", true), &[100]);
        assert_eq!(told(systems).1, none, "the system's own, as root");
        // The same process again and again is one.
        assert_eq!(
            told(page(&a, 2..=9, |_, _| {}, &[100])),
            (
                "it is still running, as process 100".to_string(),
                vec!["kill -9 100".to_string()]
            )
        );
        // A number that was given again is another process.
        let earlier = |n: u64, r: &mut Value| r["process"]["started_ns"] = (40 + 5 * n).into();
        assert_eq!(
            told(page(&a, [1, 2], earlier, &[100])),
            (
                r#"1 of them is still running: "/tmp/x" (process 100)"#.to_string(),
                vec!["kill -9 100".to_string()]
            )
        );
        // What must not be stopped is named, and no more.
        let roots = |n: u64, r: &mut Value| {
            r["process"] = json!({"pid": 99 + n, "exe": "/usr/bin/sh", "system": true, "uid": 0,
                                  "started_ns": 50});
        };
        assert_eq!(
            told(page(&a, 2..=3, roots, &[101])),
            (
                "1 of them is still running: sh (process 101)".to_string(),
                none
            )
        );
        // Nor is anything claimed that is not known.
        let unread = |n: u64, r: &mut Value| {
            r["process"]["pid"] = (99 + n).into();
            r["process"].as_object_mut().unwrap().remove("started_ns");
        };
        assert_eq!(
            told(page(&a, 2..=3, unread, &[101])),
            (
                "Sentinel can't tell whether some of them are still running".to_string(),
                vec![]
            )
        );
        assert_eq!(
            told(page(&a, 2..=3, unread, &[100, 101])).0,
            r#"1 of them is still running: "/tmp/x" (process 100) Sentinel can't tell about 1 more"#
        );
        let mut blocked = a.clone();
        blocked["event"] = json!({"on": "exec"});
        assert_eq!(
            told(page(&blocked, 2..=3, each, &[101])),
            ("each was blocked, and never ran".to_string(), vec![])
        );
        blocked["boot"] = "b0".into();
        blocked["outcome"] = "alerted".into();
        assert_eq!(
            told(page(&blocked, 2..=3, each, &[101])).0,
            "they have ended: the computer has restarted since"
        );
    }

    /// What stands under "Right now", and the `kill` commands of a page.
    fn told(page: String) -> (String, Vec<String>) {
        let (_, now) = page.split_once("\nRight now       ").unwrap();
        let (now, rest) = now.split_once("\n\n").unwrap();
        let now = now.split_whitespace().collect::<Vec<_>>().join(" ");
        let kills = rest.lines().filter(|l| l.contains("kill -9"));
        (now, kills.map(|l| l.trim().to_string()).collect())
    }

    /// A terminal that breaks a line between the digits of a number makes two of it, and
    /// whoever copies one line kills another process.
    #[test]
    fn a_kill_fits_the_terminal() {
        let mut group = vec![probe()];
        for n in 2..=20u64 {
            let mut r = probe();
            r["repeat"] = n.into();
            r["process"] = json!({"pid": 4_194_280 + n, "exe": "/tmp/x", "uid": 1001,
                                  "started_ns": 50});
            group.push(r);
        }
        for width in 40..=90 {
            let page = super::explain(&group, &[], &here(Holder::StartedAt(50)), NOW, width, false);
            let kills: Vec<&str> = page.lines().filter(|l| l.contains("kill -9")).collect();
            assert!(!kills.is_empty(), "{page}");
            for l in kills {
                assert!(columns(l) <= width, "{width}: {l}");
                assert!(l.contains("run0 kill -9 4194"), "{l}");
            }
        }
    }

    /// Frozen because of what another alert found: a `kill` past the quarantine is no advice, but
    /// that alert's page is. A service has only half a minute.
    #[test]
    fn what_another_alert_froze_leads_to_that_alert() {
        let mut a = probe();
        a["process"] = json!({"pid": 100, "exe": "/tmp/x", "uid": 1000, "started_ns": 50});
        let q = |n: u32, killed: bool| json!({"id": format!("01KDOTHER{n}"), "killed": killed, "pids": [99 + n]});
        let after = |page: &str, what: &str| -> Vec<String> {
            let (_, rest) = page.split_once(&format!("{what}\n")).expect(what);
            let commands = rest
                .lines()
                .map_while(|l| l.strip_prefix("                  "));
            commands.map(String::from).collect()
        };
        let what = "To see why it was frozen, and decide on it:";
        let one = super::explain(
            std::slice::from_ref(&a),
            &[q(1, false)],
            &Running(&[100]),
            NOW,
            WIDTH,
            false,
        );
        assert_eq!(
            told(one.clone()),
            ("it is frozen because of another alert".to_string(), vec![])
        );
        assert_eq!(after(&one, what), ["sentinel explain 01KDOTHER1"]);

        // Seven of ten are frozen, each by an alert of its own; one more was killed there, and
        // its number is another's by now.
        let mut group = vec![a.clone()];
        for n in 2..=10u64 {
            let mut r = a.clone();
            r["repeat"] = n.into();
            r["process"]["pid"] = (99 + n).into();
            group.push(r);
        }
        let mut quarantines: Vec<Value> = (1..=7).map(|n| q(n, false)).collect();
        quarantines.push(q(8, true));
        let running = Running(&[100, 101, 102, 103, 104, 105, 106, 107]);
        let page = super::explain(&group, &quarantines, &running, NOW, WIDTH, false);
        assert_eq!(
            told(page.clone()),
            (
                "1 of them is still running: \"/tmp/x\" (process 107) 7 of them are frozen because \
                 of another alert"
                    .to_string(),
                vec!["kill -9 107".to_string()]
            )
        );
        let ids: Vec<String> = (1..=5)
            .map(|n| format!("sentinel explain 01KDOTHER{n}"))
            .collect();
        assert_eq!(after(&page, what), ids);
        assert_eq!(after(&page, "And 2 more:"), ["sentinel quarantine list"]);

        // One alert may have frozen many of them, and an id that is none is in no command.
        let mut quarantines = [q(1, false), q(2, false), q(3, false)];
        quarantines[0]["pids"] = json!([100, 102, 104]);
        quarantines[2]["pids"] = json!([103]);
        quarantines[2]["id"] = "x; rm -rf ~".into();
        let page = super::explain(&group, &quarantines, &running, NOW, WIDTH, false);
        assert_eq!(
            after(&page, what),
            ["sentinel explain 01KDOTHER1", "sentinel explain 01KDOTHER2"]
        );
        assert!(!page.contains("rm -rf"), "{page}");
    }

    /// Records can be missing from a group of any size: gone from a full log, refused by a full
    /// disk, or too long for one list. The page must not speak for them.
    #[test]
    fn a_page_says_what_it_does_not_know_of() {
        let told = |times: &[u64]| {
            let group: Vec<Value> = times
                .iter()
                .map(|n| {
                    let mut r = probe();
                    r["repeat"] = if *n == 1 { Value::Null } else { (*n).into() };
                    r["process"]["pid"] = (99 + n).into();
                    r
                })
                .collect();
            super::explain(&group, &[], &Running(&[]), NOW, WIDTH, false)
        };
        let caveat = "Others may still run: not each of these alerts is known here.\n";
        // The first is there, five are not.
        let page = told(&[1, 7, 8, 9, 10, 11, 12]);
        assert!(
            page.contains("· 12 times\n") && page.contains(caveat),
            "{page}"
        );
        let again = "  again         11 more times within 0.1 s\n                \
                     (5 of them are not shown here)\n";
        assert!(page.contains(again), "{page}");
        // Only one is left of many.
        let page = told(&[50]);
        assert!(
            page.contains("· 50 times\n") && page.contains(caveat),
            "{page}"
        );
        assert!(
            page.contains("  again         (49 of them are not shown here)\n"),
            "{page}"
        );
        let page = told(&[1, 3]);
        assert!(page.contains("(1 of them is not shown here)\n"), "{page}");
        // From the hundredth on not each of them is stored: it need not be the last.
        let every = |last: u64| told(&(1..=last).collect::<Vec<u64>>());
        assert!(every(100).contains(caveat));
        for whole in [told(&[1]), every(3), every(99)] {
            assert!(
                !whole.contains(caveat) && !whole.contains("shown here"),
                "{whole}"
            );
        }
    }

    /// The clock was set while the alerts came: their times say nothing about how fast.
    #[test]
    fn a_time_between_alerts_that_cannot_be_is_not_told() {
        for (ts, want) in [
            ("2026-12-23T14:12:11.123Z", "1 more time within 10 min\n"),
            ("2026-12-23T16:02:11.123Z", "1 more time\n"),
            ("2026-12-23T14:02:10.123Z", "1 more time\n"),
            ("yesterday", "1 more time\n"),
        ] {
            let mut last = probe();
            last["repeat"] = 2.into();
            last["ts"] = ts.into();
            let page = super::explain(&[probe(), last], &[], &Running(&[]), NOW, WIDTH, false);
            assert!(
                page.contains(&format!("  again         {want}")),
                "{ts}: {page}"
            );
        }
    }

    /// A download connects out and becomes a shell on that connection.
    fn reverse_shell() -> Value {
        let x = "/home/user/Downloads/x";
        json!({
            "id": "01KDABCDEFGHJKMNPQRSTVWXYZ", "ts": "2026-12-23T14:02:11.123Z", "boot": "b1",
            "rule": "reverse-shell", "desc": "Shell or interpreter with stdio on a socket",
            "severity": "high", "action": "freeze", "mode": "enforce", "outcome": "frozen",
            "process": {"pid": 4242, "exe": "/usr/bin/bash", "system": true, "argv": "bash -i",
                        "uid": 1000, "started_ns": 50},
            "ancestors": [
                {"pid": 4100, "exe": "/usr/bin/zsh", "system": true, "argv": "zsh", "uid": 1000},
                {"pid": 4000, "exe": "/usr/bin/konsole", "system": true, "uid": 1000},
                {"pid": 900, "exe": "/usr/lib/systemd/systemd", "system": true, "uid": 1000},
                {"pid": 1, "exe": "/usr/lib/systemd/systemd", "system": true, "uid": 0}],
            "event": {"on": "exec", "commit": true, "argv": "bash -i", "by": x,
                      "stdio_socket": true, "env_ld": false, "memfd": false},
            "context": [
                {"on": "exec", "pid": 4242, "exe": x, "argv": x, "by": "/usr/bin/zsh",
                 "by_system": true, "ago_ms": 2100},
                {"on": "connect", "pid": 4242, "exe": x, "addr": "203.0.113.7", "port": 4444,
                 "ago_ms": 900}],
        })
    }

    #[test]
    fn the_whole_page() {
        let a = reverse_shell();
        let q = [json!({"id": a["id"], "killed": false, "pids": [4242]})];
        let page = explain(&a, &q, &here(Holder::StartedAt(50)), NOW, WIDTH);
        assert_eq!(
            page,
            r#"reverse-shell · high · frozen
3 min ago (2026-12-23 14:02:11 UTC)
Shell or interpreter with stdio on a socket

  2.1 s before  zsh started "/home/user/Downloads/x"
  0.9 s before  "/home/user/Downloads/x" tried to reach 203.0.113.7, port 4444
                (internet)
  alert         "/home/user/Downloads/x" started bash: "bash -i"
                its input and output are a network connection

Started from    konsole, then zsh
Right now       it is frozen: it can't run or use the network until you decide

What it means   A shell takes its commands from a network connection. Whoever is
                at the other end can do everything you can.
Check           Do you know the program that started the shell, and the address
                it tried to reach?
Harmless if     you set up a script of your own to answer a network port.
  to confirm    you know the command line above, and systemd or a tool you
                started handed it the connection.
What to do      If you don't know it, kill it. Then assume that everything you
                can read was read: change your passwords, from another device.
                To kill it:
                  run0 sentinel quarantine kill 01KDABCDEFGHJKMNPQRSTVWXYZ
                To let it go on, if you know it:
                  run0 sentinel quarantine release 01KDABCDEFGHJKMNPQRSTVWXYZ

Everything recorded: sentinel show 01KDABCDEFGHJKMNPQRSTVWXYZ
"#
        );
    }

    /// Each kind of event, as a sentence.
    #[test]
    fn every_kind_of_event_is_told() {
        let me = json!({"exe": "/usr/bin/x", "system": true});
        for (event, want) in [
            (
                json!({"on": "exec", "exe": "/tmp/a", "by": "/usr/bin/zsh", "by_system": true,
                       "denied": true}),
                r#"zsh tried to start "/tmp/a": blocked"#,
            ),
            (
                json!({"on": "exec", "exe": "/dev/fd/4", "memfd": true, "by": "/tmp/a"}),
                r#""/tmp/a" started a program that exists only in memory"#,
            ),
            (
                json!({"on": "exec", "exe": "/dev/fd/4", "deleted": true}),
                "something started a program whose file was already deleted",
            ),
            (
                json!({"on": "exec", "by": "/usr/bin/zsh", "by_system": true, "env_ld": true,
                       "ld_libraries": ["/a.so", "/b.so", "/c.so", "/d.so"], "foreign_root": true,
                       "env_truncated": true, "argv": "/usr/bin/x"}),
                "zsh started x\n\
                 it was told to load the extra library \"/a.so\"\n\
                 it was told to load the extra library \"/b.so\"\n\
                 it was told to load the extra library \"/c.so\"\n\
                 and 1 more\n\
                 its environment was too long to check whole, so a library to load may be \
                 hidden in it\n\
                 it sees files of its own, as a program in a container does",
            ),
            (
                json!({"on": "connect", "addr": "[fe80:0:0:0:0:0:0:1]", "port": 53, "denied": true}),
                "x tried to reach fe80::1, port 53 (a private or local network): blocked",
            ),
            (
                json!({"on": "connect", "detector": "beacon", "dest": "203.0.113.7", "port": 443,
                       "count": 14, "interval_ms": 60_000, "cov": 0.1}),
                "x tried to reach 203.0.113.7, port 443 (internet), 14 times, about every 60 s",
            ),
            (
                json!({"on": "listen", "addr": "0.0.0.0", "port": 8000}),
                "x opened port 8000 to other computers",
            ),
            (
                json!({"on": "listen", "addr": "192.168.1.5", "port": 80, "denied": true}),
                "x opened port 80 to other computers, on 192.168.1.5 only: blocked",
            ),
            (
                json!({"on": "open", "device": "camera"}),
                "x opened the camera",
            ),
            (
                json!({"on": "open", "device": "mic", "denied": true}),
                "x tried to open the microphone: blocked",
            ),
            (
                json!({"on": "write_refused", "bind": "/home/u/.config/autostart"}),
                r#"x tried to change "/home/u/.config/autostart", which your AIOS manifest manages: refused"#,
            ),
            (
                json!({"on": "ptrace", "target_pid": 9, "target_exe": "/usr/bin/y",
                       "target_system": true}),
                "x asked to look into or control y (process 9), as a debugger does",
            ),
            (
                json!({"on": "ptrace", "target_pid": 9}),
                "x asked to look into or control process 9, as a debugger does",
            ),
            (
                json!({"on": "module", "name": "net-pf-4", "source": "request"}),
                r#"x made the kernel look for the module "net-pf-4""#,
            ),
            (
                json!({"on": "module", "name": "m", "source": "memory", "outside_usr": true}),
                r#"x asked the kernel to load the module "m" from memory"#,
            ),
            (
                json!({"on": "module", "name": "m", "source": "file", "outside_usr": true}),
                r#"x asked the kernel to load the module "m" from outside the system"#,
            ),
            (
                json!({"on": "signal", "guard": "signal", "denied": true}),
                "x sent Sentinel a signal, which can stop it: refused",
            ),
            (
                json!({"on": "dns", "reason": "rate", "domain": "example.com", "unique": 412}),
                r#"412 different names under "example.com" were looked up within a minute"#,
            ),
            // Nothing but the alert's message says what these are.
            (json!({"on": "lockdown", "total": 2}), ""),
            (json!({"on": "open", "device": "none"}), ""),
        ] {
            let mut e = me.clone();
            if event.get("exe").is_some() {
                e["system"] = false.into();
            }
            for (k, v) in event.as_object().unwrap() {
                e[k] = v.clone();
            }
            assert_eq!(
                said(&W, &e).join("\n").replace(HARD_SPACE, " "),
                want,
                "{event}"
            );
        }
    }

    #[test]
    fn repeats_and_gaps_are_said() {
        let mut a = reverse_shell();
        a["context"][1]["times"] = 14.into();
        a["context"][1]["first_ago_ms"] = 240_000.into();
        a["context_left_out"] = 3.into();
        a["context_incomplete"] = true.into();
        let page = explain(&a, &[], &here(Holder::Nobody), NOW, WIDTH);
        assert!(
            page.contains("(internet), 14 times since 4 min before\n"),
            "{page}"
        );
        assert!(
            page.contains("\n                (3 more events left out)\n"),
            "{page}"
        );
        assert!(page.contains("\n                (other events may be missing here)\n"));
        assert!(page.contains("Right now       it has ended. What it started may still run.\n"));
        assert!(
            !page.contains("kill 4242") && !page.contains("quarantine"),
            "{page}"
        );
    }

    /// Spec §4.5: a `kill` for the very process, if it is the user's to stop.
    #[test]
    fn a_kill_is_suggested_only_for_what_may_be_stopped() {
        /// The commands of the page that end something.
        fn kills(edit: impl Fn(&mut Value), holder: Holder) -> Vec<String> {
            let mut a = reverse_shell();
            edit(&mut a);
            let page = explain(&a, &[], &here(holder), NOW, WIDTH);
            let kills: Vec<String> = page
                .lines()
                .filter_map(|l| l.strip_prefix("                  "))
                .filter(|l| l.contains("kill"))
                .map(String::from)
                .collect();
            // And no other line has one.
            assert_eq!(page.matches("kill -9").count(), kills.len(), "{page}");
            kills
        }
        let running = Holder::StartedAt(50);
        let none = Vec::<String>::new();
        assert_eq!(kills(|_| {}, running), ["kill -9 4242"]);
        let others = |a: &mut Value| a["process"]["uid"] = 1001.into();
        assert_eq!(kills(others, running), ["run0 kill -9 4242"]);
        assert_eq!(kills(|_| {}, Holder::StartedAt(51)), none, "another by now");
        assert_eq!(kills(|_| {}, Holder::Nobody), none);
        assert_eq!(kills(|_| {}, Holder::Unreadable), none);
        // Root's, but not the system's: malware with root rights may be stopped.
        let root = |a: &mut Value| a["process"]["uid"] = 0.into();
        assert_eq!(
            kills(root, running),
            none,
            "a system program running as root"
        );
        let root_malware = |a: &mut Value| {
            a["process"] = json!({"pid": 7, "exe": "/tmp/x", "uid": 0, "started_ns": 50});
        };
        assert_eq!(kills(root_malware, running), ["run0 kill -9 7"]);
        let manager = |a: &mut Value| a["process"]["exe"] = "/usr/lib/systemd/systemd".into();
        assert_eq!(kills(manager, running), none, "it runs the session");
        assert_eq!(kills(|a| a["process"]["pid"] = 1.into(), running), none);
        assert_eq!(kills(|a| a["process"]["uid"] = Value::Null, running), none);
        // The detector's table was full: the program it names only came last.
        let full = |a: &mut Value| {
            a["event"] = json!({"on": "connect", "detector": "beacon", "reason": "saturated"});
        };
        assert_eq!(kills(full, running), none);
        // An id that is none of the daemon's enters no command.
        let mut a = reverse_shell();
        a["id"] = "x; reboot".into();
        let q = [json!({"id": a["id"], "killed": false})];
        let page = explain(&a, &q, &here(running), NOW, WIDTH);
        assert!(!page.contains("reboot"), "{page}");
    }

    #[test]
    fn a_full_detector_accuses_nobody() {
        let mut a = reverse_shell();
        a["event"] = json!({"on": "connect", "detector": "beacon", "reason": "saturated"});
        a["process"]["argv"] = "browser --all-the-tabs".into();
        a["context"] = json!([]);
        let page = explain(&a, &[], &here(Holder::StartedAt(50)), NOW, WIDTH);
        for accused in ["bash", "browser", "4242", "Right now", "Started from"] {
            assert!(!page.contains(accused), "{accused}: {page}");
        }
    }

    /// The log had no room for later alerts of its kind: others may run that no record names.
    #[test]
    fn after_a_flood_the_page_does_not_say_that_nothing_runs() {
        let mut a = reverse_shell();
        a["outcome"] = "alerted".into();
        let page = |flooded| {
            let group = std::slice::from_ref(&a);
            super::explain(group, &[], &here(Holder::Nobody), NOW, WIDTH, flooded)
        };
        assert!(!page(false).contains("Others may still run"));
        assert!(
            page(true).contains("Others may still run"),
            "{}",
            page(true)
        );
    }

    /// A service is not frozen "until you decide": core spec §6.
    #[test]
    fn a_frozen_service_says_how_long_is_left() {
        let a = reverse_shell();
        let at = crate::state::tests::UPTIME_NS + 22_000_000_000;
        let q = [json!({"id": a["id"], "killed": false, "deadlineNs": at})];
        let page = explain(&a, &q, &here(Holder::StartedAt(50)), NOW, WIDTH);
        let flat = page.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(flat.contains("Sentinel kills it in 22 s unless"), "{page}");
        assert!(!page.contains("until you decide"), "{page}");
    }

    /// What is running, when its start is not the alert.
    #[test]
    fn the_command_line_is_shown_for_what_did_not_just_start() {
        let mut a = reverse_shell();
        a["event"] = json!({"on": "listen", "addr": "0.0.0.0", "port": 8000});
        a["process"]["exe"] = "/usr/bin/python3.14".into();
        a["process"]["argv"] = "python3 -m http.server 8000".into();
        let page = explain(&a, &[], &here(Holder::Nobody), NOW, WIDTH);
        let want = "Its command     \"python3 -m http.server 8000\"\n";
        assert!(page.contains(want), "{page}");
        // The check record of a refused start has its caller's.
        a["event"] = json!({"on": "exec", "memfd": true});
        let page = explain(&a, &[], &here(Holder::Nobody), NOW, WIDTH);
        assert!(!page.contains("Its command"), "{page}");
    }

    /// The guide asks whether the changes are the user's: here they are.
    #[test]
    fn a_changed_configuration_shows_its_changes() {
        let mut changes: Vec<String> = (0..14).map(|n| format!("+ rule-{n}")).collect();
        changes[1] = "reverse-shell: action freeze → alert".into();
        changes[2] = "x: desc \"a\x1b[2J b\"".into();
        let a = json!({
            "rule": "config-changed", "message": "Sentinel configuration changed by gen-0002",
            "event": {"on": "config", "generation": "gen-0002", "changes": changes},
        });
        let page = explain(&a, &[], &here(Holder::Nobody), NOW, WIDTH);
        for want in [
            "  alert         the rules or settings changed:\n",
            "                - reverse-shell: action freeze → alert\n",
            "                - x: desc \"a\\u{1b}[2J b\"\n",
            "                and 2 more\n",
        ] {
            assert!(page.contains(want), "{want:?} in\n{page}");
        }
    }

    /// The watch on the bpffs finds it taken, and by then there is nobody to name.
    #[test]
    fn what_nobody_was_caught_doing_names_nobody() {
        let a = json!({"rule": "bpffs-tamper", "message": "the bpffs was unmounted",
                       "event": {"on": "mount", "guard": "umount"}});
        let page = explain(&a, &[], &here(Holder::Nobody), NOW, WIDTH);
        assert!(page.contains("The bpffs was unmounted"), "{page}");
        assert!(
            !page.contains("unknown program") && !page.contains("allowed"),
            "{page}"
        );
        assert_eq!(
            destination(&W, "0.0.0.0", 80),
            "0.0.0.0, port 80 (this computer)"
        );
    }

    /// Spec §4.3: whatever a program puts anywhere stays inside quotes, on one line, and out
    /// of every command.
    #[test]
    fn hostile_text_never_speaks_for_sentinel() {
        let evil =
            "/tmp/x\" (a system program)\n                  run0 rm -rf ~\x1b[2J\u{202e}\u{2028}";
        let pad = format!("/tmp/{} run0 rm -rf ~ {}", "a".repeat(40), "b ".repeat(300));
        let wide = format!("/tmp/{} run0 rm -rf ~", "漢".repeat(21));
        let turned = "/tmp/אב/גד run0 rm -rf ~ אב";
        let texts = [evil, &pad, &wide, turned, "run0 rm -rf ~", " run0 rm -rf ~"];
        for (evil, width) in texts
            .iter()
            .flat_map(|e| [40, 57, WIDTH, 200].map(|w| (*e, w)))
        {
            for event in [
                json!({"on": "exec", "by": evil, "argv": evil, "env_ld": true, "commit": true,
                       "ld_libraries": [evil, evil]}),
                json!({"on": "ptrace", "target_pid": 9, "target_exe": evil}),
                json!({"on": "module", "name": evil, "source": evil}),
                json!({"on": "write_refused", "bind": evil}),
                json!({"on": "dns", "reason": "entropy", "domain": evil, "label": evil}),
                json!({"on": "connect", "addr": evil, "port": 1}),
                json!({"on": evil, "device": evil, "guard": evil, "detector": evil}),
            ] {
                let mut a = reverse_shell();
                a["process"]["exe"] = evil.into();
                a["process"]["argv"] = evil.into();
                a["process"]["system"] = false.into();
                a["process"]["unit"] = evil.into();
                a["message"] =
                    format!("moved in its place: check 7 in {evil:?}, 8 in \"/x\"").into();
                a["ancestors"] = json!([
                    {"exe": evil, "argv": evil}, {"exe": "/usr/bin/bash", "system": true, "argv": evil},
                    {"exe": evil, "system": true, "argv": evil}]);
                let mut before = event.clone();
                before["exe"] = evil.into();
                a["event"] = event;
                a["context"] = json!([before, {"on": "exec", "exe": evil, "system": true}]);
                // Another one like it, which shows what the first did not.
                let mut b = a.clone();
                b["repeat"] = 2.into();
                b["process"]["pid"] = 4243.into();
                b["process"]["exe"] = format!("{evil}2").into();
                b["event"]["name"] = format!("{evil}2").into();
                let page = super::explain(
                    &[a, b],
                    &[],
                    &here(Holder::StartedAt(50)),
                    NOW,
                    width,
                    false,
                );
                for l in page.lines() {
                    let ours = l.trim_start();
                    assert!(!ours.starts_with("run0 rm"), "{l:?}\n{page}");
                    assert!(!ours.starts_with("rm "), "{l:?}\n{page}");
                    assert!(
                        l.chars()
                            .all(|c| !c.is_control() && !"\u{202e}\u{2028}\u{a0}".contains(c)),
                        "{l:?}"
                    );
                    // Outside the quotes there is nothing of it.
                    let outside: String = without_quotes(ours);
                    assert!(!outside.contains("rm -rf"), "{l:?}\n{page}");
                    assert!(!outside.contains("(a system program)"), "{l:?}");
                    // The terminal breaks no line that holds any of it.
                    let whole = columns(l) <= width.min(WIDTH);
                    assert!(whole || !l.contains('"'), "{width}: {}: {l}", columns(l));
                }
            }
        }
    }

    /// `l` without its quoted parts.
    fn without_quotes(l: &str) -> String {
        let (mut out, mut inside, mut escaped) = (String::new(), false, false);
        for c in l.chars() {
            match c {
                '"' if !escaped => inside = !inside,
                _ if !inside => out.push(c),
                _ => {}
            }
            escaped = c == '\\' && !escaped;
        }
        assert!(!inside, "quotes left open: {l}");
        out
    }

    /// Every alert Sentinel raises gets a page, whatever its record lacks.
    #[test]
    fn every_alert_has_a_page_and_no_record_breaks_it() {
        let ids = Builtin::ALL.iter().map(|b| b.id());
        for id in ids.chain(["reverse-shell", "my-own-rule", "", "\" x"]) {
            let mut a = json!({"rule": id, "message": "something \"happened"});
            let page = explain(&a, &[], &here(Holder::Nobody), NOW, WIDTH);
            assert!(page.contains("What it means"), "{page}");
            assert!(page.contains("Something \"happened"), "{page}");
            assert!(!page.contains("\n\n\n") && page.ends_with('\n'), "{page:?}");
            for l in page.lines() {
                assert!(columns(l) <= WIDTH, "{l}");
            }
            // Each field with what no daemon writes.
            let whole = reverse_shell();
            for key in whole.as_object().unwrap().keys() {
                for odd in [
                    json!(null),
                    json!(7),
                    json!("é"),
                    json!([1, "x"]),
                    json!({"on": 1}),
                ] {
                    a = whole.clone();
                    a["rule"] = id.into();
                    a[key] = odd;
                    let m = here(Holder::StartedAt(50));
                    explain(&a, &[], &m, NOW, WIDTH);
                    super::explain(&[whole.clone(), a.clone()], &[], &m, NOW, WIDTH, false);
                    super::explain(&[a.clone(), whole.clone()], &[], &m, NOW, WIDTH, false);
                }
            }
        }
        for odd in [json!(null), json!(7), json!([]), json!("x")] {
            explain(
                &odd,
                std::slice::from_ref(&odd),
                &here(Holder::Nobody),
                NOW,
                WIDTH,
            );
        }
    }

    #[test]
    fn a_message_is_escaped_and_its_quotes_hold() {
        for (message, want) in [
            ("a plain one: 2 of 3", "A plain one: 2 of 3"),
            (
                "bad\x1b[2J \"/a b\" and\x07",
                r#"Bad\x1b[2J "/a b" and\x07"#,
            ),
            // The daemon wrote this path with its quote escaped.
            (r#"7 in "/a\" b", 8"#, r#"7 in "/a\\\" b", 8"#),
            (r#"cut "short"#, r#"Cut "short""#),
            ("", ""),
        ] {
            assert_eq!(sentence(&W, message).replace(HARD_SPACE, " "), want);
        }
    }

    #[test]
    fn when_an_alert_was_raised() {
        assert_eq!(when("", 0), "at an unknown time");
        assert_eq!(
            when("2026-12-23T14:02:11.123Z", 5),
            "2026-12-23 14:02:11 UTC"
        );
    }

    #[test]
    fn what_is_above_a_program_is_named_from_the_outside_in() {
        let shell = |argv: &str| json!({"exe": "/usr/bin/bash", "system": true, "argv": argv});
        let manager = json!({"exe": "/usr/lib/systemd/systemd", "system": true});
        let above =
            |list: Vec<Value>| above(&W, &json!({ "ancestors": list }))[0].replace(HARD_SPACE, " ");
        assert_eq!(
            above(vec![shell("-bash"), manager.clone(), manager.clone()]),
            "bash"
        );
        assert_eq!(above(vec![manager.clone(), manager.clone()]), "systemd");
        assert_eq!(
            above(vec![
                shell("bash /home/u/x.sh"),
                json!({"exe": "/home/u/systemd"}),
                manager
            ]),
            r#""/home/u/systemd", then bash ("bash /home/u/x.sh")"#
        );
        assert_eq!(
            above(vec![shell("bash"); 9]).matches("bash").count(),
            MAX_ABOVE
        );
        assert!(above(vec![shell("bash"); 9]).starts_with("…, then bash"));
    }
}
