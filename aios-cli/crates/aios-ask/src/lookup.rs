//! What each topic runs and reads. The commands are fixed: the question only chooses which
//! packages `software` shows, by comparing names here.

use crate::{hardware, programs, sockets, Found, Report, Section, Topic};
use aios_exec::{Cmd, CommandRunner};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// A command that takes longer is given up.
const SECONDS: &str = "20";

/// The computer a lookup is about.
pub struct Machine<'a> {
    pub runner: &'a dyn CommandRunner,
    /// Where `proc`, `sys` and `etc` are: `/`.
    pub root: &'a Path,
    /// The home directory of the user who asks.
    pub home: PathBuf,
    pub uid: u32,
    /// How long the processor is watched.
    pub pause: Duration,
}

pub fn look(m: &Machine, topic: Topic, question: &[String]) -> Report {
    let (sections, mut notes) = match topic {
        Topic::Storage => storage(m),
        Topic::Activity => activity(m),
        Topic::Service => service(m),
        Topic::Log => log(m),
        Topic::Security => security(m),
        Topic::Logins => logins(m),
        Topic::Listening => listening(m),
        Topic::Connections => connections(m),
        Topic::Network => network(m),
        Topic::Software => software(m, question),
        Topic::System => system(m),
        Topic::Devices => devices(m),
    };
    let more = match topic {
        Topic::Storage => "looks at every home, the logs and /persist",
        Topic::Listening | Topic::Connections => "names the programs of other users too",
        Topic::Activity => "checks the names of other users' programs too",
        _ => "",
    };
    if m.uid != 0 && !more.is_empty() {
        notes.push(format!("`run0 aios ask {}` {more}.", topic.name()));
    }
    Report {
        topic,
        sections,
        notes,
    }
}

type Answer = (Vec<Section>, Vec<String>);

fn section(heading: &'static str, max: usize, found: Found) -> Section {
    Section {
        heading,
        max,
        found,
    }
}

fn notes(lines: &[&str]) -> Vec<String> {
    lines.iter().map(|l| l.to_string()).collect()
}

/// Run a command: the lines it printed, and what went wrong if anything did.
fn run(m: &Machine, argv: &[&str]) -> Found {
    let (found, _) = run_status(
        m,
        Cmd::new("timeout").arg(SECONDS).args(argv.iter().copied()),
        argv[0],
    );
    found
}

fn run_status(m: &Machine, cmd: Cmd, program: &str) -> (Found, i32) {
    let out = match m.runner.run(&cmd.env("LC_ALL", "C.UTF-8")) {
        Ok(out) => out,
        Err(e) => return (Found::failed(e.to_string()), -1),
    };
    let stderr = out.stderr_text();
    let problem = match (out.signal, out.status) {
        (None, 0) => None,
        (None, 124) => Some(format!("{program} took longer than {SECONDS} s")),
        (None, 127) => Some(format!("{program} is not installed")),
        _ => Some(match stderr.lines().rfind(|l| !l.trim().is_empty()) {
            Some(line) => line.trim().to_string(),
            None => format!("{program} failed"),
        }),
    };
    let text = out.stdout_text();
    let lines = text.lines().filter(|l| !l.trim().is_empty());
    let found = Found {
        lines: lines.map(str::to_string).collect(),
        problem,
    };
    // So does Sentinel's that it left some out.
    if stderr.contains("older alerts are not listed") && found.problem.is_none() {
        let problem = Some("older alerts are left out".to_string());
        return (Found { problem, ..found }, out.status);
    }
    // journalctl's warning that it shows only a part comes with status 0.
    let partial = stderr.contains("not seeing messages from other users");
    match (partial, found.problem.is_none()) {
        (true, true) => {
            let why = "only root and administrators (wheel) may read the whole log";
            let problem = Some(why.to_string());
            (Found { problem, ..found }, out.status)
        }
        _ => (found, out.status),
    }
}

/// `journalctl` with these arguments.
fn journal(m: &Machine, args: &[&str]) -> Found {
    let cmd = Cmd::new("timeout")
        .args([SECONDS, "journalctl", "--no-pager", "--output=short-iso"])
        .args(args.iter().copied());
    let (mut found, status) = run_status(m, cmd, "journalctl");
    // "-- No entries --", "-- Boot … --"; an entry starts with its time.
    let said_none = found.lines.iter().any(|l| l == "-- No entries --");
    found.lines.retain(|l| !l.starts_with("-- "));
    // An entry can come without a text: it counts, and nothing is printed for it.
    if status == 0 && !said_none && found.lines.is_empty() && found.problem.is_none() {
        found.problem = Some("there are entries, but without a text".to_string());
    }
    // A pattern that matches nothing ends with 1, and says so.
    if status == 1 && said_none && found.problem.as_deref() == Some("journalctl failed") {
        found.problem = None;
    }
    found
}

/// How many entries are looked at to find the last ones of one kind.
const LOOKED_AT: usize = 500;

/// The last `last` entries that match `args` and one of `fields`: those only the system can have
/// written, and the others. A sender chooses its name, facility and priority itself, but not the
/// fields that start with `_`. So a flood of made-up entries cannot push out the system's own, and
/// what a program of a user says (a screen lock reports a wrong password that way) is still shown.
/// Each list says when there are older ones, or may be.
fn journal_by_writer(m: &Machine, last: usize, args: &[&str], fields: &[&str]) -> (Found, Found) {
    let lines = format!("--lines={LOOKED_AT}");
    let args = [args, &[&lines]].concat();
    let mut only_system = args.clone();
    for (i, writer) in ["_UID=0", "_SYSTEMD_SLICE=system.slice", "_TRANSPORT=kernel"]
        .iter()
        .enumerate()
    {
        if i > 0 {
            only_system.push("+");
        }
        only_system.extend(fields);
        only_system.push(writer);
    }
    let system = journal(m, &only_system);
    // journalctl can only ask for all, so the system's own are among them.
    let mut others = journal(m, &[&args, fields].concat());
    let not_all = others.lines.len() >= LOOKED_AT;
    others.lines.retain(|l| !system.lines.contains(l));
    if not_all && others.lines.len() <= last && others.problem.is_none() {
        let why = format!("only the last {LOOKED_AT} entries were looked at");
        others.problem = Some(why);
    }
    // Of what it searches for, journalctl prints the newest first.
    let newest_first = args.iter().any(|a| a.starts_with("--grep="));
    (
        cut(system, last, newest_first),
        cut(others, last, newest_first),
    )
}

/// The `last` newest lines, and one that says so if there were more.
fn cut(mut found: Found, last: usize, newest_first: bool) -> Found {
    if found.lines.len() > last {
        let said = "(only the last; there are older ones)".to_string();
        if newest_first {
            found.lines.truncate(last);
            found.lines.push(said);
        } else {
            found.lines.drain(..found.lines.len() - last);
            found.lines.insert(0, said);
        }
    }
    found
}

/// Said where [`journal_by_writer`]'s second part is shown.
const OTHERS: &str = "Any program can write what `other programs` say, true or not.";

fn storage(m: &Machine) -> Answer {
    let mut space = run(
        m,
        &[
            "df",
            "--human-readable",
            "--output=target,size,used,avail,pcent",
            "--exclude-type=tmpfs",
            "--exclude-type=devtmpfs",
            "--exclude-type=efivarfs",
            // The system's own images are always exactly full.
            "--exclude-type=erofs",
            "--exclude-type=squashfs",
            "--exclude-type=overlay",
        ],
    );
    // The subvolumes of a btrfs file system share its space: one line for all.
    let mut seen: Vec<String> = Vec::new();
    space.lines.retain(|line| {
        let numbers = line
            .split_whitespace()
            .rev()
            .take(4)
            .collect::<Vec<_>>()
            .join(" ");
        let new = !seen.contains(&numbers);
        seen.push(numbers);
        new
    });
    let home = m.home.display().to_string();
    let mut big = Found::default();
    let homes = match m.uid {
        0 => homes(m.root).unwrap_or_else(|e| {
            big.problem = Some(e);
            vec![]
        }),
        _ => vec![home.clone()],
    };
    let others: &[&str] = if m.uid == 0 {
        &["/persist", "/var/log"]
    } else {
        &[]
    };
    // One at a time, so a home that takes too long costs only itself.
    let mut rows = String::new();
    for place in homes
        .iter()
        .map(String::as_str)
        .chain(others.iter().copied())
    {
        let du = [
            "du",
            "--all",
            "--one-file-system",
            "--block-size=1K",
            "--null",
            "--threshold=100M",
            "--",
            place,
        ];
        let found = run(m, &du);
        rows += &found.lines.join("\n");
        rows.push('\0');
        let problem = found.problem.map(|p| format!("{place}: {p}"));
        big.problem = big.problem.or(problem);
    }
    // Your own home is no news; whose home is big is.
    let known = if m.uid == 0 { others } else { &[home.as_str()] };
    big.lines = biggest(&rows, known);
    let sections = vec![
        section("Space", 12, space),
        section("Biggest folders and files, from 100 MiB", 20, big),
    ];
    (sections, vec![])
}

/// The directories in `/home`.
fn homes(root: &Path) -> Result<Vec<String>, String> {
    let all = root.join("home");
    let fail = |e: std::io::Error| format!("{}: {e}", all.display());
    let mut homes = Vec::new();
    for entry in std::fs::read_dir(&all).map_err(fail)? {
        let entry = entry.map_err(fail)?;
        if entry.file_type().map_err(fail)?.is_dir() {
            homes.push(entry.path().to_string_lossy().into_owned());
        }
    }
    homes.sort();
    Ok(homes)
}

/// `du`'s `SIZE\tPATH\0` rows, biggest first, without `places` themselves and without a folder
/// that is little more than one thing in it.
fn biggest(du: &str, places: &[&str]) -> Vec<String> {
    let mut rows: Vec<(u64, &str)> = du
        .split('\0')
        .filter_map(|row| {
            let (kb, path) = row.trim_start_matches('\n').split_once('\t')?;
            Some((kb.parse().ok()?, path))
        })
        .filter(|(_, path)| !places.contains(path))
        .collect();
    rows.sort_by_key(|&(kb, _)| std::cmp::Reverse(kb));
    rows.truncate(1000);
    let mostly_one = |&(kb, path): &(u64, &str)| {
        rows.iter().any(|(inner_kb, inner)| {
            let inside = inner.strip_prefix(path).is_some_and(|r| r.starts_with('/'));
            inside && inner_kb * 10 >= kb * 9
        })
    };
    rows.iter()
        .filter(|row| !mostly_one(row))
        .map(|&(kb, path)| format!("{:>9}  {path}", programs::size(kb)))
        .collect()
}

fn activity(m: &Machine) -> Answer {
    let processor = programs::read(m.root).and_then(|before| {
        std::thread::sleep(m.pause);
        Ok(programs::processor(&before, &programs::read(m.root)?))
    });
    let sections = vec![
        section(
            "Processor, over one second",
            11,
            processor.unwrap_or_else(Found::failed),
        ),
        section("Memory", 2, programs::memory(m.root)),
        section(
            "Programs that hold most memory",
            10,
            programs::biggest(m.root),
        ),
        section("Temperature", 10, hardware::temperature(m.root)),
    ];
    let lines = [
        "Memory that processes of a program share is counted for each of them.",
        "A program chooses its name itself. `its own word`: the file it runs could not be checked.",
    ];
    (sections, notes(&lines))
}

/// Services people ask about.
const COMMON: &[&str] = &[
    "NetworkManager.service",
    "systemd-resolved.service",
    "nftables.service",
    "usbguard.service",
    "aios-sentinel.service",
    "bluetooth.service",
    "cups.service",
    "sshd.service",
    "fwupd.service",
];
const COMMON_USER: &[&str] = &[
    "pipewire.service",
    "pipewire-pulse.service",
    "wireplumber.service",
];

/// `systemctl` for the system, or for the services of the user who asks.
fn systemctl(m: &Machine, user: bool, args: &[&str]) -> Found {
    let mut cmd = Cmd::new("timeout").args([SECONDS, "systemctl", "--no-pager"]);
    if user {
        cmd = cmd
            .env("XDG_RUNTIME_DIR", format!("/run/user/{}", m.uid))
            .arg("--user");
    }
    run_status(m, cmd.args(args.iter().copied()), "systemctl").0
}

fn failed_units(m: &Machine, user: bool) -> Found {
    systemctl(
        m,
        user,
        &["list-units", "--failed", "--plain", "--no-legend"],
    )
}

fn unit_states(m: &Machine, user: bool, units: &[&str]) -> Found {
    let mut args = vec!["show", "--property=Id,LoadState,ActiveState,SubState"];
    args.extend(units);
    let mut found = systemctl(m, user, &args);
    let value = |line: &str, key: &str| line.strip_prefix(key).map(str::to_string);
    let (mut lines, mut id, mut there, mut active) = (vec![], String::new(), false, String::new());
    // The properties come in systemd's order, which is Id, LoadState, ActiveState, SubState.
    for line in &found.lines {
        if let Some(v) = value(line, "Id=") {
            id = v;
        } else if let Some(v) = value(line, "LoadState=") {
            there = v != "not-found";
        } else if let Some(v) = value(line, "ActiveState=") {
            active = v;
        } else if let (Some(sub), true) = (value(line, "SubState="), there) {
            lines.push(format!("{id}: {active} ({sub})"));
        }
    }
    found.lines = lines;
    found
}

fn service(m: &Machine) -> Answer {
    let failed = failed_units(m, false);
    let mut logs = Found::default();
    for unit in failed.lines.iter().take(5) {
        let Some(unit) = unit.split_whitespace().next() else {
            continue;
        };
        let end = journal(m, &["--boot", "--lines=10", &format!("--unit={unit}")]);
        logs.lines.extend(end.lines);
        logs.problem = logs.problem.or(end.problem);
    }
    let any_failed = !failed.lines.is_empty();
    let mut sections = vec![section("Failed system services", 20, failed)];
    if any_failed {
        sections.push(section("The end of their logs", 50, logs));
    }
    if m.uid != 0 {
        sections.push(section(
            "Your own failed services",
            20,
            failed_units(m, true),
        ));
    }
    sections.push(section(
        "Common system services",
        20,
        unit_states(m, false, COMMON),
    ));
    if m.uid != 0 {
        sections.push(section("Sound", 5, unit_states(m, true, COMMON_USER)));
    }
    (sections, vec![])
}

fn log(m: &Machine) -> Answer {
    let disk = "i/o error|medium error|nvme.*(error|timeout|reset)|ata[0-9.]+: .*(error|failed)\
                |btrfs.*(error|corrupt)";
    let of = |last, args: &[&str]| journal_by_writer(m, last, args, &[]);
    let (system, others) = of(30, &["--boot", "--priority=err"]);
    let (system_before, others_before) = of(20, &["--boot=-1"]);
    let sections = vec![
        section("Errors since the start, the system's last 30", 31, system),
        section("Errors since the start, other programs", 31, others),
        section(
            "Disk errors since the start, the last 20",
            20,
            journal(m, &["--dmesg", "--lines=20", &format!("--grep={disk}")]),
        ),
        section(
            "The end of the log before this start, the system's last 20",
            21,
            system_before,
        ),
        section(
            "The end of the log before this start, other programs",
            21,
            others_before,
        ),
    ];
    let note = "Many errors here are harmless. After a crash the log before this start ends \
                without a shutdown.";
    (sections, notes(&[note, OTHERS]))
}

fn security(m: &Machine) -> Answer {
    // The serious ones by themselves: any program can raise enough of the others to fill a list.
    let mut serious = run(m, &["sentinel", "alerts", "--since", "7d", "--min", "high"]);
    let mut alerts = run(m, &["sentinel", "alerts", "--since", "7d"]);
    let mut frozen = run(m, &["sentinel", "quarantine", "list"]);
    // `sentinel alerts` ends with the newest.
    serious.lines.reverse();
    alerts.lines.reverse();
    for found in [&mut serious, &mut alerts, &mut frozen] {
        found
            .lines
            .retain(|l| l != "no alerts" && l != "no quarantines");
    }
    let sections = vec![
        section("Sentinel", 30, run(m, &["sentinel", "status"])),
        section(
            "High and critical alerts of the last 7 days, newest first",
            30,
            serious,
        ),
        section("All alerts of the last 7 days, newest first", 15, alerts),
        section("Frozen programs", 10, frozen),
    ];
    let lines = [
        "Sentinel sees much, not everything: no alert does not prove that nothing happened.",
        "`sentinel explain` tells what the newest alert means, `sentinel explain ID` another one.",
    ];
    (sections, notes(&lines))
}

fn logins(m: &Machine) -> Answer {
    // Both facilities of login programs; a filter on program names would miss some.
    // Only from the start of a message, after what the programs themselves put there: polkitd
    // quotes the command line of whoever asks it, and sshd the name someone tried to log in with.
    let of = |pattern: &str| {
        let before = "(error: |fatal: )?(PAM:? )?(pam_[a-z0-9_]+\\([^)]*\\): )?([0-9]+ more )?";
        let pattern = format!("--grep=^{before}({pattern})").to_lowercase();
        let both = ["SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"];
        journal_by_writer(m, 30, &["--since=-7d", &pattern], &both)
    };
    let (refused, others_refused) = of(
        "failed password|authentication failure|invalid user|failed login|failed su\
         |too many login tries|password check failed|access denied|maximum authentication attempts",
    );
    let (logins, others_logins) = of("new session|accepted (password|publickey|keyboard)");
    let sections = vec![
        section(
            "Logged in now",
            20,
            run(
                m,
                &["loginctl", "list-sessions", "--no-legend", "--no-pager"],
            ),
        ),
        section(
            "Refused in the last 7 days, the system's last 30",
            31,
            refused,
        ),
        section(
            "Refused in the last 7 days, say other programs",
            31,
            others_refused,
        ),
        section(
            "Logins of the last 7 days, the system's last 30",
            31,
            logins,
        ),
        section(
            "Logins of the last 7 days, say other programs",
            31,
            others_logins,
        ),
    ];
    let note = "A refused password is often your own typing mistake: look at the time. \
                A screen lock is one of the other programs.";
    (sections, notes(&[note, OTHERS]))
}

/// Said of every list of sockets.
const CONTAINERS: &str = "Programs in containers with a network of their own are not listed.";

fn socket_notes(m: &Machine, note: &str) -> Vec<String> {
    let mut all = notes(&[note, CONTAINERS]);
    all.extend(sockets::silent(m.root, m.uid));
    all
}

fn listening(m: &Machine) -> Answer {
    let sections = vec![
        section(
            "Open to other computers, unless the firewall stops them",
            30,
            sockets::waiting(m.root, false),
        ),
        section(
            "Open to this computer only",
            30,
            sockets::waiting(m.root, true),
        ),
        section("Firewall", 1, unit_states(m, false, &["nftables.service"])),
    ];
    let note = "The firewall AIOS comes with drops every connection from outside. Its rules are \
                in the manifest's files/nftables.conf.";
    (sections, socket_notes(m, note))
}

fn connections(m: &Machine) -> Answer {
    let sections = vec![section(
        "Connected to other computers now",
        60,
        sockets::connected(m.root),
    )];
    let note = "This is one moment: a program that calls out now and then may be missing. \
                Port 443 is encrypted web traffic, 853 encrypted DNS.";
    (sections, socket_notes(m, note))
}

fn network(m: &Machine) -> Answer {
    let mut routes = run(m, &["ip", "-4", "route", "show", "default"]);
    let v6 = run(m, &["ip", "-6", "route", "show", "default"]);
    routes.lines.extend(v6.lines);
    routes.problem = routes.problem.or(v6.problem);
    let warnings = [
        "--boot",
        "--lines=15",
        "--priority=warning",
        "--unit=NetworkManager.service",
        "--unit=systemd-resolved.service",
        "--unit=wpa_supplicant.service",
        "--unit=iwd.service",
    ];
    let sections = vec![
        section(
            "Devices",
            20,
            run(m, &["nmcli", "--colors", "no", "device", "status"]),
        ),
        section("Addresses", 20, run(m, &["ip", "-brief", "address"])),
        section("Way to the internet", 5, routes),
        section(
            "DNS servers",
            10,
            run(m, &["resolvectl", "--no-pager", "dns"]),
        ),
        section(
            "Warnings since the start, the last 15",
            15,
            journal(m, &warnings),
        ),
    ];
    let lines = [
        "Nothing was sent to test the connection: `ping 9.9.9.9` does.",
        "On a network with a login page, `run0 aios-portal` lets the page open.",
    ];
    (sections, notes(&lines))
}

/// `word` names the package: its whole name, or a part of it between dashes.
fn names(package: &str, word: &str) -> bool {
    let package = package.to_lowercase();
    package == word
        || package.split(['-', '_']).any(|part| part == word)
        || (word.chars().count() >= 4 && package.starts_with(word))
}

fn software(m: &Machine, question: &[String]) -> Answer {
    let words: Vec<String> = question
        .iter()
        .flat_map(|w| w.split(|c: char| !(c.is_alphanumeric() || "+-_.".contains(c))))
        .map(|w| w.trim_matches('.').to_lowercase())
        .filter(|w| w.chars().count() >= 3)
        .collect();
    let mut sections = Vec::new();
    if !words.is_empty() {
        let mut named = run(m, &["pacman", "--query"]);
        named.lines.retain(|line| {
            let package = line.split_whitespace().next().unwrap_or_default();
            words.iter().any(|w| names(package, w))
        });
        sections.push(section(
            "Packages with a word of your question in the name",
            30,
            named,
        ));
    }
    let chosen = run(m, &["pacman", "--query", "--explicit"]);
    sections.push(section("Packages chosen in the manifest", 60, chosen));
    let apps = run(
        m,
        &[
            "flatpak",
            "list",
            "--app",
            "--columns=name,application,version",
        ],
    );
    sections.push(section("Flatpak apps", 60, apps));
    let lines = [
        "Programs in your home folder that no package manager put there are not listed.",
        "Everything is updated together: `run0 aios apply --upgrade`, then a restart.",
    ];
    (sections, notes(&lines))
}

fn system(m: &Machine) -> Answer {
    let read = |path: &str| {
        let path = m.root.join(path);
        std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
    };
    let generation = read("proc/cmdline").and_then(|cmdline| {
        let gen = aios_gen::gen_from_cmdline(&cmdline);
        gen.map(|g| vec![format!("gen-{g}")])
            .ok_or_else(|| "the kernel was not started by AIOS".to_string())
    });
    let kernel = read("proc/sys/kernel/osrelease").map(|k| vec![k.trim().to_string()]);
    let up = read("proc/uptime").and_then(|text| {
        let seconds = text.split('.').next().and_then(|s| s.parse::<u64>().ok());
        let seconds = seconds.ok_or("proc/uptime: not understood")?;
        let (days, hours, minutes) = (seconds / 86400, seconds / 3600 % 24, seconds / 60 % 60);
        Ok(vec![format!(
            "{days} days, {hours} hours, {minutes} minutes"
        )])
    });
    let found = |r: Result<Vec<String>, String>| r.map_or_else(Found::failed, Found::all);
    let sections = vec![
        section("Running generation", 1, found(generation)),
        section("Kernel", 1, found(kernel)),
        section("Running for", 1, found(up)),
    ];
    let lines = [
        "`run0 aios gen list` lists the generations with their dates, `run0 aios status` shows \
         which one starts next and which failed.",
        "`run0 aios rollback N` goes back to generation N at the next start.",
    ];
    (sections, notes(&lines))
}

fn devices(m: &Machine) -> Answer {
    let sections = vec![
        section("USB devices", 40, hardware::usb(m.root)),
        section("Battery", 5, hardware::battery(m.root)),
        section("Graphics", 5, hardware::graphics(m.root)),
    ];
    let note = "USBGuard blocks USB devices it does not know. `run0 usbguard list-devices` gives \
                their numbers, `run0 usbguard allow-device NUMBER` allows one.";
    (sections, notes(&[note]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aios_exec::{FakeRunner, Output};
    use tempfile::TempDir;

    fn ask(fake: &FakeRunner, topic: Topic, question: &str) -> Report {
        ask_as(fake, topic, question, 1000)
    }

    fn ask_as(fake: &FakeRunner, topic: Topic, question: &str, uid: u32) -> Report {
        let root = TempDir::new().unwrap();
        let m = Machine {
            runner: fake,
            root: root.path(),
            home: "/home/eli".into(),
            uid,
            pause: Duration::ZERO,
        };
        let words: Vec<String> = question.split_whitespace().map(str::to_string).collect();
        look(&m, topic, &words)
    }

    fn found<'a>(report: &'a Report, heading: &str) -> &'a Found {
        let section = report
            .sections
            .iter()
            .find(|s| s.heading.starts_with(heading));
        &section
            .unwrap_or_else(|| panic!("no {heading:?} in\n{report}"))
            .found
    }

    const T: [&str; 2] = ["timeout", "20"];

    #[test]
    fn no_word_of_the_question_reaches_a_command() {
        for topic in Topic::ALL {
            let (plain, asked) = (FakeRunner::new(), FakeRunner::new());
            ask(&plain, topic, "");
            ask(&asked, topic, "zqx --help ; $(reboot) /etc/zqx");
            let calls = asked.calls();
            assert!(
                !calls
                    .iter()
                    .any(|c| c.contains("zqx") || c.contains("reboot")),
                "{calls:?}"
            );
            if topic != Topic::Software {
                assert_eq!(plain.calls(), calls);
            }
        }
    }

    #[test]
    fn every_command_has_a_time_limit() {
        for topic in Topic::ALL {
            let fake = FakeRunner::new();
            ask(&fake, topic, "firefox");
            for cmd in fake.commands() {
                assert_eq!(cmd.argv().take(2).collect::<Vec<_>>(), T, "{cmd}");
            }
        }
    }

    /// A false "none" is the one answer that must never come.
    #[test]
    fn nothing_that_fails_is_shown_as_none() {
        for topic in Topic::ALL {
            for (status, stderr) in [(127, ""), (124, ""), (1, ""), (1, "Error: refused\n")] {
                let mut fake = FakeRunner::new();
                fake.respond(&T, Output::failed(status, stderr));
                let report = ask(&fake, topic, "firefox");
                for s in &report.sections {
                    assert!(s.found.problem.is_some(), "{status} {stderr:?}: {s}");
                }
                assert!(!report.shows_something(), "{report}");
            }
        }
    }

    #[test]
    fn a_log_without_a_match_is_none_and_one_that_is_closed_is_not() {
        let mut fake = FakeRunner::new();
        let nothing = Output {
            status: 1,
            stdout: b"-- No entries --\n".to_vec(),
            ..Output::default()
        };
        fake.respond(&["timeout", "20", "journalctl"], nothing.clone());
        assert_eq!(
            found(&ask(&fake, Topic::Logins, ""), "Refused"),
            &Found::all(vec![])
        );
        for status in [0, 1] {
            let mut fake = FakeRunner::new();
            let hint =
                "Hint: You are currently not seeing messages from other users and the system.\n";
            let closed = Output {
                status,
                stderr: hint.into(),
                ..nothing.clone()
            };
            fake.respond(&["timeout", "20", "journalctl"], closed);
            assert!(found(&ask(&fake, Topic::Logins, ""), "Refused")
                .problem
                .is_some());
        }
    }

    #[test]
    fn made_up_entries_neither_hide_nor_pass_for_the_systems() {
        let mut fake = FakeRunner::new();
        let t = [
            "timeout",
            "20",
            "journalctl",
            "--no-pager",
            "--output=short-iso",
        ];
        let system = [
            &t[..],
            &["--boot", "--priority=err", "--lines=500", "_UID=0"],
        ]
        .concat();
        let all = [&t[..], &["--boot", "--priority=err", "--lines=500"]].concat();
        fake.respond(&all, Output::ok("1 kernel: real\n2 kernel: made up\n"));
        fake.respond(&system, Output::ok("0 sshd: old\n1 kernel: real\n"));
        let report = ask(&fake, Topic::Log, "");
        let shown = |heading| found(&report, heading).lines.clone();
        assert_eq!(
            shown("Errors since the start, the system"),
            ["0 sshd: old", "1 kernel: real"]
        );
        assert_eq!(
            shown("Errors since the start, other"),
            ["2 kernel: made up"]
        );
        // `+` starts anew, so each part repeats the facilities.
        let calls = {
            ask(&fake, Topic::Logins, "");
            fake.calls()
        };
        let both = "SYSLOG_FACILITY=4 SYSLOG_FACILITY=10";
        let wanted = format!(
            "{both} _UID=0 + {both} _SYSTEMD_SLICE=system.slice + {both} _TRANSPORT=kernel"
        );
        assert_eq!(calls.iter().filter(|c| c.ends_with(&wanted)).count(), 2);
    }

    #[test]
    fn a_home_that_takes_too_long_costs_only_itself() {
        let root = TempDir::new().unwrap();
        let home = |user: &str| root.path().join("home").join(user).display().to_string();
        for user in ["a", "b"] {
            std::fs::create_dir_all(home(user)).unwrap();
        }
        let (a, b) = (home("a"), home("b"));
        let du = |place| {
            let mut argv = vec!["timeout", "20", "du", "--all", "--one-file-system"];
            argv.extend(["--block-size=1K", "--null", "--threshold=100M", "--", place]);
            argv
        };
        let mut fake = FakeRunner::new();
        fake.respond(&du(&a), Output::failed(124, ""));
        let big = format!("204800\t{}\0", home("b"));
        fake.respond(&du(&b), Output::ok(big));
        let m = Machine {
            runner: &fake,
            root: root.path(),
            home: "/root".into(),
            uid: 0,
            pause: Duration::ZERO,
        };
        let report = look(&m, Topic::Storage, &[]);
        let big = found(&report, "Biggest");
        assert_eq!(big.lines, [format!("  200 MiB  {}", home("b"))]);
        let problem = big.problem.clone().unwrap();
        assert_eq!(problem, format!("{}: du took longer than 20 s", home("a")));
    }

    #[test]
    fn storage_shows_each_disk_once_and_the_folder_that_matters() {
        let mut fake = FakeRunner::new();
        fake.respond(
            &["timeout", "20", "df"],
            Output::ok("Mounted on Size Used Avail Use%\n/ 473G 385G 86G 82%\n/home 473G 385G 86G 82%\n/efi 2.0G 300M 1.7G 15%\n"),
        );
        fake.respond(
            &["timeout", "20", "du"],
            Output::ok(
                "204800\t/home/eli/a b\0\
                        9000000\t/home/eli/.local/share/Steam\09100000\t/home/eli/.local/share\0\
                        9200000\t/home/eli/.local\09500000\t/home/eli\0",
            ),
        );
        let report = ask(&fake, Topic::Storage, "");
        assert_eq!(found(&report, "Space").lines.len(), 3);
        assert_eq!(
            found(&report, "Biggest").lines,
            [
                "  8.6 GiB  /home/eli/.local/share/Steam",
                "  200 MiB  /home/eli/a b"
            ]
        );
        assert!(report
            .notes
            .iter()
            .any(|n| n.contains("run0 aios ask storage")));
        assert!(ask_as(&fake, Topic::Storage, "", 0).notes.is_empty());
    }

    #[test]
    fn a_folder_that_cannot_be_read_makes_the_list_incomplete() {
        let mut fake = FakeRunner::new();
        let partly = Output {
            status: 1,
            stdout: b"204800\t/home/eli/a\0".to_vec(),
            stderr: b"du: cannot read directory '/home/eli/x': Permission denied\n".to_vec(),
            ..Output::default()
        };
        fake.respond(&["timeout", "20", "du"], partly);
        let report = ask(&fake, Topic::Storage, "");
        let big = found(&report, "Biggest");
        assert_eq!((big.lines.len(), big.problem.is_some()), (1, true));
    }

    #[test]
    fn a_failed_service_comes_with_the_end_of_its_log() {
        let mut fake = FakeRunner::new();
        let list = ["timeout", "20", "systemctl", "--no-pager", "list-units"];
        fake.respond(
            &list,
            Output::ok("cups.service loaded failed failed CUPS\n"),
        );
        let show = ["timeout", "20", "systemctl", "--no-pager", "show"];
        fake.respond(
            &show,
            Output::ok(
                "Id=cups.service\nLoadState=loaded\nActiveState=failed\nSubState=failed\n\n\
                 Id=sshd.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\n",
            ),
        );
        fake.respond(
            &["timeout", "20", "journalctl"],
            Output::ok("2026-12-26 cupsd: no\n"),
        );
        let report = ask(&fake, Topic::Service, "");
        assert_eq!(found(&report, "The end").lines, ["2026-12-26 cupsd: no"]);
        assert_eq!(
            found(&report, "Common").lines,
            ["cups.service: failed (failed)"]
        );
        assert!(fake
            .calls()
            .iter()
            .any(|c| c.contains("--unit=cups.service")));
    }

    #[test]
    fn sentinel_that_does_not_answer_is_not_a_quiet_week() {
        let mut fake = FakeRunner::new();
        fake.respond(
            &["timeout", "20", "sentinel", "alerts"],
            Output::ok("no alerts\n"),
        );
        assert_eq!(
            found(&ask(&fake, Topic::Security, ""), "All alerts"),
            &Found::all(vec![])
        );
        fake.fail_on(&["timeout", "20", "sentinel"]);
        fake.fail_on(&["timeout", "20", "sentinel", "alerts"]);
        let shown = ask(&fake, Topic::Security, "").to_string();
        assert!(!shown.contains(": none"), "{shown}");
        assert!(
            shown.contains("could not check: injected failure"),
            "{shown}"
        );
    }

    /// The last 500 were all the system's, which says nothing about older ones of others; and an
    /// entry without a text is one too.
    #[test]
    fn a_none_that_is_not_known_is_not_said() {
        let journal: String = (0..500).map(|i| format!("{i} system\n")).collect();
        let mut fake = FakeRunner::new();
        fake.respond(&["timeout", "20", "journalctl"], Output::ok(journal));
        let shown = ask(&fake, Topic::Logins, "").to_string();
        assert!(
            shown.contains("say other programs: could not check: only the last 500 entries"),
            "{shown}"
        );
        let mut fake = FakeRunner::new();
        fake.respond(&["timeout", "20", "journalctl"], Output::ok(""));
        let shown = ask(&fake, Topic::Logins, "").to_string();
        assert_eq!(shown.matches("but without a text").count(), 4, "{shown}");
    }

    /// `sentinel alerts` ends with the newest.
    #[test]
    fn the_newest_alerts_are_the_ones_shown() {
        let mut fake = FakeRunner::new();
        let alerts: String = (0..40).map(|n| format!("alert {n}\n")).collect();
        fake.respond(&["timeout", "20", "sentinel", "alerts"], Output::ok(alerts));
        let shown = ask(&fake, Topic::Security, "").to_string();
        for heading in ["High and critical", "All alerts"] {
            let list = shown.split(heading).nth(1).unwrap();
            assert!(
                list.lines().nth(1).unwrap().ends_with("alert 39"),
                "{shown}"
            );
        }
        assert!(!shown.contains("alert 0\n"), "{shown}");
    }

    /// Any program can raise enough medium alerts to fill the list of all.
    #[test]
    fn serious_alerts_have_a_list_of_their_own() {
        let mut fake = FakeRunner::new();
        let all = ["timeout", "20", "sentinel", "alerts", "--since", "7d"];
        let many: String = (0..40).map(|n| format!("alert {n} medium\n")).collect();
        let left_out = Output {
            stderr: b"(older alerts are not listed: --since and --min ask for fewer)\n".to_vec(),
            ..Output::ok(many)
        };
        fake.respond(&all, left_out);
        fake.respond(
            &[&all[..], &["--min", "high"]].concat(),
            Output::ok("the one that matters  critical\n"),
        );
        let report = ask(&fake, Topic::Security, "");
        assert_eq!(
            found(&report, "High and critical").lines,
            ["the one that matters  critical"]
        );
        let shown = report.to_string();
        assert!(
            shown.contains("(not complete: older alerts are left out)"),
            "{shown}"
        );
    }

    #[test]
    fn a_list_of_the_last_entries_says_when_there_are_older_ones() {
        let journal = |n: usize| -> String { (0..n).map(|i| format!("{i} x\n")).collect() };
        for (n, first, len) in [
            (20, "0 x", 20),
            (21, "(only the last; there are older ones)", 21),
        ] {
            let mut fake = FakeRunner::new();
            fake.respond(&["timeout", "20", "journalctl"], Output::ok(journal(n)));
            let report = ask(&fake, Topic::Log, "");
            let end = found(&report, "The end of the log before this start, the system");
            assert_eq!((end.lines[0].as_str(), end.lines.len()), (first, len));
            assert_eq!(end.lines.last().unwrap(), &format!("{} x", n - 1));
            assert!(!report.to_string().contains("more\n  "), "{report}");
        }
    }

    /// Of what it searches for, journalctl prints the newest first.
    #[test]
    fn the_newest_logins_are_kept() {
        let mut fake = FakeRunner::new();
        let newest_first: String = (0..31).rev().map(|i| format!("{i} x\n")).collect();
        fake.respond(&["timeout", "20", "journalctl"], Output::ok(newest_first));
        let report = ask(&fake, Topic::Logins, "");
        let lines = &found(&report, "Refused").lines;
        assert_eq!(lines.len(), 31);
        assert_eq!((lines[0].as_str(), lines[29].as_str()), ("30 x", "1 x"));
        assert!(lines[30].contains("there are older ones"));
    }

    /// polkitd quotes a command line, sshd the name of whoever tries to log in.
    #[test]
    fn logins_are_found_by_how_a_message_starts() {
        let fake = FakeRunner::new();
        ask(&fake, Topic::Logins, "");
        let calls = fake.calls();
        let patterns: Vec<&str> = calls
            .iter()
            .filter_map(|c| c.split_once("--grep="))
            .map(|(_, p)| p)
            .collect();
        assert_eq!(patterns.len(), 4);
        assert!(
            patterns
                .iter()
                .all(|p| p.starts_with("^(error: |fatal: )?(pam:? )?(pam_")),
            "{patterns:?}"
        );
    }

    #[test]
    fn software_finds_the_package_the_question_names() {
        let mut fake = FakeRunner::new();
        let all = "firefox 146.0-1\nfile 5.46-1\nlib32-mesa 1\nqt6-base 6\nthe-silver 2\n";
        fake.respond(&["timeout", "20", "pacman", "--query"], Output::ok(all));
        let named = |q: &str| {
            found(&ask(&fake, Topic::Software, q), "Packages with")
                .lines
                .clone()
        };
        assert_eq!(named("which version of Firefox?"), ["firefox 146.0-1"]);
        assert_eq!(named("is mesa here"), ["lib32-mesa 1"]);
        assert!(named("blender").is_empty());
        let report = ask(&fake, Topic::Software, "");
        assert!(!report
            .sections
            .iter()
            .any(|s| s.heading.starts_with("Packages with")));
    }

    #[test]
    fn system_reads_the_generation_from_the_kernel_command_line() {
        let root = TempDir::new().unwrap();
        std::fs::create_dir_all(root.path().join("proc/sys/kernel")).unwrap();
        std::fs::write(root.path().join("proc/cmdline"), "quiet aios.gen=0007\n").unwrap();
        std::fs::write(root.path().join("proc/sys/kernel/osrelease"), "7.4.0\n").unwrap();
        std::fs::write(root.path().join("proc/uptime"), "93780.12 1.0\n").unwrap();
        let fake = FakeRunner::new();
        let m = Machine {
            runner: &fake,
            root: root.path(),
            home: "/root".into(),
            uid: 0,
            pause: Duration::ZERO,
        };
        let report = look(&m, Topic::System, &[]);
        assert_eq!(found(&report, "Running gen").lines, ["gen-0007"]);
        assert_eq!(found(&report, "Kernel").lines, ["7.4.0"]);
        assert_eq!(
            found(&report, "Running for").lines,
            ["1 days, 2 hours, 3 minutes"]
        );
    }
}
