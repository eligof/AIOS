//! Processor and memory use, from `/proc`.

use crate::Found;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// In a process's flags: `include/linux/sched.h`.
const PF_KTHREAD: u64 = 0x0020_0000;

/// One reading of `/proc`.
#[derive(Debug, Default)]
pub struct Reading {
    /// Clock ticks since the start: all, and those spent idle.
    total: u64,
    idle: u64,
    /// By process number.
    processes: BTreeMap<u32, Process>,
}

#[derive(Debug)]
struct Process {
    name: String,
    ticks: u64,
    /// Tells a process from a later one with the same number.
    started: u64,
    /// A thread of the kernel, which runs no file.
    kernel: bool,
}

/// What to call a process: a process chooses its name itself, so the name stands alone only
/// if the system's own file of that name runs.
fn label(name: &str, runs: Option<String>) -> String {
    let Some(runs) = runs else {
        return format!("{name}  (its own word)");
    };
    let file = runs.rsplit('/').next().unwrap_or_default();
    let installed = runs.starts_with("/usr/") || runs.starts_with("/opt/");
    // The kernel cuts a name after 15 bytes; a marked path has a space.
    if installed && !runs.contains(' ') && file.starts_with(name) {
        file.to_string()
    } else {
        format!("{name}  ({runs})")
    }
}

pub fn read(root: &Path) -> Result<Reading, String> {
    let path = root.join("proc/stat");
    let stat = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    // user nice system idle iowait irq softirq steal; guest time is in user already.
    let cpu: Vec<u64> = stat
        .lines()
        .next()
        .and_then(|l| l.strip_prefix("cpu "))
        .map(|l| {
            l.split_whitespace()
                .take(8)
                .map_while(|n| n.parse().ok())
                .collect()
        })
        .unwrap_or_default();
    if cpu.len() < 5 {
        return Err(format!("{}: not understood", path.display()));
    }
    let mut reading = Reading {
        total: cpu.iter().sum(),
        idle: cpu[3] + cpu[4],
        ..Reading::default()
    };
    for (pid, dir) in crate::sockets::processes(root) {
        // One that ended since is not there any more.
        if let Some(mut p) = fs::read(dir.join("stat")).ok().and_then(|s| process(&s)) {
            if !p.kernel {
                p.name = label(&p.name, crate::sockets::program(&dir));
            }
            reading.processes.insert(pid, p);
        }
    }
    Ok(reading)
}

/// `PID (NAME) STATE …`; NAME may hold spaces and parentheses.
fn process(stat: &[u8]) -> Option<Process> {
    let stat = String::from_utf8_lossy(stat);
    let (before, after) = stat.rsplit_once(')')?;
    let fields: Vec<&str> = after.split_whitespace().collect();
    let number = |at: usize| fields.get(at)?.parse::<u64>().ok();
    Some(Process {
        name: before.split_once('(')?.1.to_string(),
        ticks: number(11)? + number(12)?,
        started: number(19)?,
        kernel: number(6)? & PF_KTHREAD != 0,
    })
}

/// How busy the processor was between two readings, and the programs that kept it so. 100 %
/// is the whole processor.
pub fn processor(before: &Reading, after: &Reading) -> Found {
    let total = after.total.saturating_sub(before.total);
    if total == 0 {
        return Found::failed("no time passed between the two readings");
    }
    let percent = |ticks: u64| ticks as f64 * 100.0 / total as f64;
    let mut by_name: BTreeMap<&str, u64> = BTreeMap::new();
    for (pid, p) in &after.processes {
        let earlier = before.processes.get(pid);
        let earlier = earlier.filter(|q| q.started == p.started);
        *by_name.entry(&p.name).or_default() +=
            p.ticks.saturating_sub(earlier.map_or(0, |q| q.ticks));
    }
    let mut rows: Vec<(&str, u64)> = by_name.into_iter().collect();
    rows.sort_by_key(|&(_, ticks)| std::cmp::Reverse(ticks));
    let busy = total.saturating_sub(after.idle.saturating_sub(before.idle));
    let mut lines = vec![format!("{:5.1} %  in all", percent(busy))];
    lines.extend(
        rows.into_iter()
            .filter(|&(_, ticks)| percent(ticks) >= 0.5)
            .map(|(name, ticks)| format!("{:5.1} %  {name}", percent(ticks))),
    );
    Found::all(lines)
}

/// Memory in use, of how much.
pub fn memory(root: &Path) -> Found {
    let path = root.join("proc/meminfo");
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) => return Found::failed(format!("{}: {e}", path.display())),
    };
    let kb = |key: &str| -> Option<u64> {
        let line = text.lines().find_map(|l| l.strip_prefix(key))?;
        line.strip_prefix(':')?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    };
    let (Some(total), Some(free)) = (kb("MemTotal"), kb("MemAvailable")) else {
        return Found::failed(format!("{}: not understood", path.display()));
    };
    let mut lines = vec![format!(
        "{} of {} in use, {} free",
        size(total.saturating_sub(free)),
        size(total),
        size(free)
    )];
    if let (Some(total), Some(free)) = (kb("SwapTotal"), kb("SwapFree")) {
        lines.push(format!(
            "{} of {} swap in use",
            size(total.saturating_sub(free)),
            size(total)
        ));
    }
    Found::all(lines)
}

/// The programs that hold most memory, all processes of one name together.
pub fn biggest(root: &Path) -> Found {
    let mut by_name: BTreeMap<String, (u64, u32)> = BTreeMap::new();
    for (_, dir) in crate::sockets::processes(root) {
        let Ok(status) = fs::read(dir.join("status")) else {
            continue;
        };
        let status = String::from_utf8_lossy(&status);
        let value = |key: &str| status.lines().find_map(|l| l.strip_prefix(key));
        // A kernel thread has no VmRSS.
        let (Some(name), Some(kb)) = (value("Name:"), value("VmRSS:")) else {
            continue;
        };
        let kb = kb.split_whitespace().next().and_then(|n| n.parse().ok());
        let name = label(name.trim(), crate::sockets::program(&dir));
        let entry = by_name.entry(name).or_default();
        entry.0 += kb.unwrap_or(0);
        entry.1 += 1;
    }
    if by_name.is_empty() {
        return Found::failed("no process can be read");
    }
    let mut rows: Vec<_> = by_name.into_iter().collect();
    rows.sort_by_key(|(_, (kb, _))| std::cmp::Reverse(*kb));
    let lines = rows.into_iter().take(10).map(|(name, (kb, count))| {
        let count = if count == 1 {
            String::new()
        } else {
            format!("  ({count} processes)")
        };
        format!("{:>9}  {name}{count}", size(kb))
    });
    Found::all(lines.collect())
}

/// A size given in KiB.
pub fn size(kb: u64) -> String {
    match kb {
        0..=1023 => format!("{kb} KiB"),
        1024..=1_048_575 => format!("{:.0} MiB", kb as f64 / 1024.0),
        _ => format!("{:.1} GiB", kb as f64 / 1_048_576.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn stat(pid: u32, name: &str, ticks: u64, started: u64) -> String {
        let flags = PF_KTHREAD;
        format!(
            "{pid} ({name}) I 2 0 0 0 -1 {flags} 0 0 0 0 {ticks} 0 0 0 20 0 1 0 {started} 0 0\n"
        )
    }

    fn machine(cpu: &str, processes: &[(u32, &str, u64, u64, &str)]) -> TempDir {
        let d = TempDir::new().unwrap();
        fs::create_dir_all(d.path().join("proc")).unwrap();
        fs::write(d.path().join("proc/stat"), format!("cpu  {cpu}\n")).unwrap();
        for (pid, name, ticks, started, rss) in processes {
            let dir = d.path().join(format!("proc/{pid}"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("stat"), stat(*pid, name, *ticks, *started)).unwrap();
            fs::write(dir.join("status"), format!("Name:\t{name}\n{rss}")).unwrap();
        }
        d
    }

    #[test]
    fn the_processor_is_shared_out_by_program() {
        let a = machine(
            "100 0 0 900 0 0 0 0",
            &[(5, "a) (b", 10, 7, ""), (6, "old", 90, 7, "")],
        );
        // Process 6 is another program by now: its 20 ticks are its own.
        let b = machine(
            "150 0 0 950 0 0 0 0",
            &[
                (5, "a) (b", 40, 7, ""),
                (6, "new", 20, 99, ""),
                (8, "idle", 0, 9, ""),
            ],
        );
        let found = processor(&read(a.path()).unwrap(), &read(b.path()).unwrap());
        assert_eq!(
            found,
            Found::all(vec![
                " 50.0 %  in all".into(),
                " 30.0 %  a) (b".into(),
                " 20.0 %  new".into(),
            ])
        );
    }

    #[test]
    fn a_name_stands_alone_only_for_the_systems_own_file() {
        let runs = |path: &str| Some(path.to_string());
        assert_eq!(
            label("NetworkManager-", runs("/usr/bin/NetworkManager-x")),
            "NetworkManager-x"
        );
        for (name, path) in [
            ("systemd", "/home/eli/.cache/systemd"),
            ("systemd", "/usr/bin/python3.13"),
            ("systemd", "/usr/bin/systemd (in a container)"),
        ] {
            assert_eq!(label(name, runs(path)), format!("systemd  ({path})"));
        }
        assert_eq!(label("systemd", None), "systemd  (its own word)");
        // A program that may be read is not taken at its word.
        let user = process(b"5 (kworker) S 1 1 1 0 -1 4194304 0 0 0 0 1 0 0 0 20 0 1 0 7 0 0");
        assert!(!user.unwrap().kernel);
    }

    #[test]
    fn an_unreadable_proc_is_a_failure_not_an_idle_machine() {
        let d = TempDir::new().unwrap();
        assert!(read(d.path()).is_err());
        assert!(memory(d.path()).problem.is_some());
        assert!(biggest(d.path()).problem.is_some());
        let m = machine("1 1 1 1 1 1 1 1", &[]);
        let r = read(m.path()).unwrap();
        assert!(processor(&r, &r).problem.is_some());
    }

    #[test]
    fn memory_adds_up_the_processes_of_a_program() {
        let m = machine(
            "1 1 1 1 1 1 1 1",
            &[
                (5, "brave", 0, 1, "VmRSS:\t 1048576 kB\n"),
                (6, "brave", 0, 1, "VmRSS:\t 524288 kB\n"),
                (7, "zsh", 0, 1, "VmRSS:\t 5120 kB\n"),
                (2, "kthreadd", 0, 1, ""),
            ],
        );
        assert_eq!(
            biggest(m.path()).lines,
            [
                "  1.5 GiB  brave  (its own word)  (2 processes)",
                "    5 MiB  zsh  (its own word)"
            ]
        );
        let meminfo = "MemTotal: 16777216 kB\nMemFree: 1 kB\nMemAvailable: 4194304 kB\n\
                       SwapTotal: 0 kB\nSwapFree: 0 kB\n";
        fs::write(m.path().join("proc/meminfo"), meminfo).unwrap();
        assert_eq!(
            memory(m.path()).lines[0],
            "12.0 GiB of 16.0 GiB in use, 4.0 GiB free"
        );
    }
}
