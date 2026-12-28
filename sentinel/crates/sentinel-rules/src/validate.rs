//! Validate parsed rules. Every §5.1 error class, with file+id locations.

use globset::Glob;
use sentinel_common::EventKind;

use crate::classify::{classify, Kind};
use crate::model::{Match, PortSpec, Rule, UidItem};
use crate::RuleError;

/// Map the 8 valid `on` strings to an `EventKind` (the subset rules may fire on).
pub fn parse_on(s: &str) -> Option<EventKind> {
    Some(match s {
        "exec" => EventKind::Exec,
        "connect" => EventKind::Connect,
        "listen" => EventKind::Listen,
        "open" => EventKind::Open,
        "write_refused" => EventKind::WriteRefused,
        "memfd" => EventKind::Memfd,
        "ptrace" => EventKind::Ptrace,
        "module" => EventKind::Module,
        _ => return None,
    })
}

pub fn parse_severity(s: &str) -> Option<sentinel_common::Severity> {
    use sentinel_common::Severity::*;
    Some(match s {
        "info" => Info,
        "low" => Low,
        "medium" => Medium,
        "high" => High,
        "critical" => Critical,
        _ => return None,
    })
}

pub fn parse_action(s: &str) -> Option<sentinel_common::Action> {
    use sentinel_common::Action::*;
    Some(match s {
        "alert" => Alert,
        "deny" => Deny,
        "freeze" => Freeze,
        "kill" => Kill,
        _ => return None,
    })
}

pub fn parse_mode(s: &str) -> Option<sentinel_common::Mode> {
    use sentinel_common::Mode::*;
    Some(match s {
        "enforce" => Enforce,
        "audit" => Audit,
        _ => return None,
    })
}

/// Why a rule `on` this kind can never deny (S5 §3.2): its kernel hook only
/// observes. `None` for the kinds whose hook decides (exec, connect, listen,
/// open, ptrace).
pub fn observe_only(on: EventKind) -> Option<&'static str> {
    match on {
        EventKind::Memfd => Some("is seen at a tracepoint, which cannot refuse"),
        EventKind::WriteRefused => Some("is seen after the kernel refused the write"),
        EventKind::Module => Some("is observed, never refused (S5 §3.5)"),
        _ => None,
    }
}

/// The problem with a rule's `action = "deny"`, if it has one (S5 §3.2):
/// its kind is only observed, or a predicate needs user space, which judges
/// after the kernel let the event through. Shared by `validate` and both
/// compilers.
pub fn deny_problem(r: &Rule) -> Option<String> {
    if r.action.as_deref().and_then(parse_action) != Some(sentinel_common::Action::Deny) {
        return None;
    }
    let on = parse_on(&r.on)?;
    if let Some(why) = observe_only(on) {
        return Some(format!(
            "action \"deny\" needs a hook that can refuse, but on = {:?} {why}",
            r.on
        ));
    }
    let (kind, offending) = classify(&r.match_, &r.except, r.window.is_some());
    (kind == Kind::User).then(|| {
        format!(
            "action \"deny\" must be decided in the kernel, but predicate {:?} needs user space",
            offending.unwrap_or("window")
        )
    })
}

/// Parse a duration like `"60s"`, `"5s"`, `"2m"` into milliseconds.
pub fn parse_duration_ms(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let (num, unit) = s.split_at(
        s.find(|c: char| c.is_ascii_alphabetic())
            .ok_or_else(|| format!("{s:?} has no unit"))?,
    );
    let n: u64 = num
        .trim()
        .parse()
        .map_err(|_| format!("{s:?} has a bad number"))?;
    let mult = match unit {
        "ms" => 1,
        "s" => 1000,
        "m" => 60_000,
        "h" => 3_600_000,
        _ => return Err(format!("{s:?} has an unknown unit")),
    };
    Ok(n * mult)
}

/// The longest id, and the longest description, of a rule: every alert of it
/// carries both.
const LONGEST_ID: usize = 64;
const LONGEST_DESC: usize = 500;

fn id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= LONGEST_ID
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn validate(rules: &[Rule]) -> Vec<RuleError> {
    let mut errors = Vec::new();
    let mut seen: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();

    for r in rules {
        let err = |message: String| RuleError {
            file: r.source.clone(),
            rule: Some(r.id.clone()),
            message,
        };

        if !id_ok(&r.id) {
            errors.push(err(format!(
                "id {:?} must match [a-z0-9-]+, at most {LONGEST_ID} characters",
                r.id
            )));
        }
        if r.desc.len() > LONGEST_DESC {
            errors.push(err(format!("desc is longer than {LONGEST_DESC} bytes")));
        }
        if let Some(_prev) = seen.insert(r.id.as_str(), 0) {
            errors.push(err(format!("duplicate rule id {:?}", r.id)));
        }

        let on = match parse_on(&r.on) {
            Some(k) => k,
            None => {
                errors.push(err(format!(
                    "unknown event {:?} (exec|connect|listen|open|write_refused|memfd|ptrace|module)",
                    r.on
                )));
                continue;
            }
        };
        if parse_severity(&r.severity).is_none() {
            errors.push(err(format!("unknown severity {:?}", r.severity)));
        }
        if let Some(a) = &r.action {
            if parse_action(a).is_none() {
                errors.push(err(format!("unknown action {:?}", a)));
            }
        }
        if let Some(m) = &r.mode {
            if parse_mode(m).is_none() {
                errors.push(err(format!("unknown mode {:?}", m)));
            }
        }

        validate_match(&r.match_, on, false, &err, &mut errors);
        validate_match(&r.except, on, true, &err, &mut errors);

        if is_empty(&r.match_) {
            errors.push(err(
                "match has no predicates (use any = true to match every event)".into(),
            ));
        }

        if let Some(m) = deny_problem(r) {
            errors.push(err(m));
        }

        if let Some(w) = &r.window {
            if w.count == 0 {
                errors.push(err("window.count must be >= 1".into()));
            }
            if let Err(m) = parse_duration_ms(&w.within) {
                errors.push(err(format!("window.within: {m}")));
            }
            if !matches!(w.by.as_str(), "exe" | "uid" | "unit" | "dest") {
                errors.push(err(format!(
                    "window.by {:?} must be exe|uid|unit|dest",
                    w.by
                )));
            }
        }
    }
    errors
}

/// Is this match empty (no predicate at all)?
pub fn is_empty(m: &Match) -> bool {
    let Match {
        exe_memfd,
        exe_deleted,
        exe_outside_usr,
        exe_userns_fs,
        stdio_socket,
        env_ld,
        exe_on,
        uid,
        dest,
        port,
        listen_scope,
        device,
        ptrace_target,
        any,
        module_outside_usr,
        module_request,
        managed_home,
        exe,
        argv,
        parent,
        ancestors,
        unit,
        path,
    } = m;
    exe_memfd.is_none()
        && exe_deleted.is_none()
        && exe_outside_usr.is_none()
        && exe_userns_fs.is_none()
        && stdio_socket.is_none()
        && env_ld.is_none()
        && exe_on.is_none()
        && uid.is_none()
        && dest.is_none()
        && port.is_none()
        && listen_scope.is_none()
        && device.is_none()
        && ptrace_target.is_none()
        && any.is_none()
        && module_outside_usr.is_none()
        && module_request.is_none()
        && managed_home.is_none()
        && exe.is_none()
        && argv.is_none()
        && parent.is_none()
        && ancestors.is_none()
        && unit.is_none()
        && path.is_none()
}

/// Which event kinds a predicate applies to; `None` = all 8.
fn applies_to(pred: &str) -> Option<&'static [EventKind]> {
    use EventKind::*;
    Some(match pred {
        "exe_memfd" | "exe_deleted" | "exe_outside_usr" | "exe_userns_fs" | "stdio_socket"
        | "env_ld" | "exe_on" | "argv" => &[Exec],
        "dest" => &[Connect],
        "port" => &[Connect, Listen],
        "listen_scope" => &[Listen],
        "device" => &[Open],
        "ptrace_target" => &[Ptrace],
        "path" => &[Open, WriteRefused],
        "managed_home" => &[WriteRefused],
        "module_outside_usr" | "module_request" => &[Module],
        // uid, exe, parent, ancestors, unit, any apply to all
        _ => return None,
    })
}

/// The lowercase `on` name for a kind, matching the TOML spelling.
fn on_name(k: EventKind) -> &'static str {
    use EventKind::*;
    match k {
        Exec => "exec",
        Connect => "connect",
        Listen => "listen",
        Open => "open",
        WriteRefused => "write_refused",
        Memfd => "memfd",
        Ptrace => "ptrace",
        Module => "module",
        _ => "?",
    }
}

fn check_applies(
    pred: &str,
    on: EventKind,
    except: bool,
    err: &dyn Fn(String) -> RuleError,
    out: &mut Vec<RuleError>,
) {
    if let Some(kinds) = applies_to(pred) {
        if !kinds.contains(&on) {
            let where_ = if except { "except" } else { "match" };
            out.push(err(format!(
                "{where_} predicate {pred:?} does not apply to on = {}",
                on_name(on)
            )));
        }
    }
}

fn check_globs(
    pred: &str,
    v: &crate::model::OneOrMany<String>,
    err: &dyn Fn(String) -> RuleError,
    out: &mut Vec<RuleError>,
) {
    for g in v.to_vec() {
        if Glob::new(&g).is_err() {
            out.push(err(format!("{pred}: glob {g:?} does not compile")));
        }
    }
}

fn validate_match(
    m: &Match,
    on: EventKind,
    except: bool,
    err: &dyn Fn(String) -> RuleError,
    out: &mut Vec<RuleError>,
) {
    // applicability for every set predicate
    macro_rules! appl {
        ($field:ident, $name:literal) => {
            if m.$field.is_some() {
                check_applies($name, on, except, err, out);
            }
        };
    }
    appl!(exe_memfd, "exe_memfd");
    appl!(exe_deleted, "exe_deleted");
    appl!(exe_outside_usr, "exe_outside_usr");
    appl!(exe_userns_fs, "exe_userns_fs");
    appl!(module_outside_usr, "module_outside_usr");
    appl!(module_request, "module_request");
    appl!(stdio_socket, "stdio_socket");
    appl!(env_ld, "env_ld");
    appl!(exe_on, "exe_on");
    appl!(dest, "dest");
    appl!(port, "port");
    appl!(listen_scope, "listen_scope");
    appl!(device, "device");
    appl!(ptrace_target, "ptrace_target");
    appl!(managed_home, "managed_home");
    appl!(argv, "argv");
    appl!(path, "path");

    // value checks
    if let Some(v) = &m.exe {
        check_globs("exe", v, err, out);
    }
    if let Some(v) = &m.exe_on {
        for p in v.to_vec() {
            if let Some(problem) = exe_on_path_problem(&p) {
                out.push(err(problem));
            }
        }
    }
    for (name, opt) in [
        ("argv", &m.argv),
        ("parent", &m.parent),
        ("ancestors", &m.ancestors),
        ("unit", &m.unit),
        ("path", &m.path),
    ] {
        if let Some(v) = opt {
            check_globs(name, v, err, out);
        }
    }
    if let Some(v) = &m.dest {
        for c in v.to_vec() {
            if c.parse::<ipnet::IpNet>().is_err() {
                out.push(err(format!("dest: {c:?} is not a CIDR")));
            }
        }
    }
    if let Some(v) = &m.port {
        for p in v.to_vec() {
            match p {
                PortSpec::Num(n) => {
                    if !(1..=65535).contains(&n) {
                        out.push(err(format!("port: {n} out of range 1..=65535")));
                    }
                }
                PortSpec::Range(s) => {
                    if parse_port_range(&s).is_none() {
                        out.push(err(format!(
                            "port: range {s:?} is not start-end in 1..=65535"
                        )));
                    }
                }
            }
        }
    }
    if let Some(v) = &m.uid {
        let mut n = 0;
        for it in v.to_vec() {
            match it {
                UidItem::Num(x) => {
                    if !(0..=u32::MAX as i64).contains(&x) {
                        out.push(err(format!("uid: {x} out of range")));
                    }
                    n += 1;
                }
                UidItem::Kw(k) if k == "user" || k == "system" => {}
                UidItem::Kw(k) => out.push(err(format!(
                    "uid: {k:?} must be a number, \"user\" or \"system\""
                ))),
            }
        }
        if n > sentinel_common::MAX_UID_LITERALS {
            out.push(err(format!(
                "uid: at most {} literal uids",
                sentinel_common::MAX_UID_LITERALS
            )));
        }
    }
    if let Some(v) = &m.device {
        for d in v.to_vec() {
            if !matches!(d.as_str(), "camera" | "mic" | "input" | "uinput" | "hidraw") {
                out.push(err(format!(
                    "device: {d:?} is not camera|mic|input|uinput|hidraw"
                )));
            }
        }
    }
    if let Some(s) = &m.listen_scope {
        if s != "non-loopback" {
            out.push(err(format!("listen_scope: {s:?} must be \"non-loopback\"")));
        }
    }
    if let Some(s) = &m.ptrace_target {
        if !matches!(s.as_str(), "other-uid" | "non-descendant" | "any") {
            out.push(err(format!(
                "ptrace_target: {s:?} must be other-uid|non-descendant|any"
            )));
        }
    }
}

/// Parse `"start-end"` into an inclusive port range.
pub fn parse_port_range(s: &str) -> Option<(u16, u16)> {
    let (a, b) = s.split_once('-')?;
    let a: u32 = a.trim().parse().ok()?;
    let b: u32 = b.trim().parse().ok()?;
    if (1..=65535).contains(&a) && (1..=65535).contains(&b) && a <= b {
        Some((a as u16, b as u16))
    } else {
        None
    }
}

/// The problem with an `exe_on` path the compiler can see without the
/// machine it will run on (S5 §3.1): it must be absolute, with no empty,
/// `.` or `..` component and no trailing `/`. Whether it is the root of a
/// filesystem is the daemon's to check, at every load: `aios bootstrap`
/// validates inside the ISO, which is not the target.
pub fn exe_on_path_problem(p: &str) -> Option<String> {
    let normal = p == "/"
        || (p.starts_with('/')
            && p[1..]
                .split('/')
                .all(|c| !c.is_empty() && c != "." && c != ".."));
    (!normal).then(|| {
        format!(
            "exe_on: {p:?} must be an absolute path with no empty, \".\" or \"..\" component \
             and no trailing \"/\""
        )
    })
}
