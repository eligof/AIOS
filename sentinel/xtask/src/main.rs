use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const USAGE: &str = "usage: xtask vmtest <scenario>\n       xtask vmtest all [--keep-going]";

/// How long a scenario may take under `--keep-going`, in `timeout`'s words: one
/// that hangs must not keep the rest from running.
const LONGEST: &str = "15m";

#[derive(Debug, PartialEq)]
enum Vmtest {
    One(String),
    All { keep_going: bool },
}

/// What the arguments ask for (the program's own name left out).
fn parse(args: &[String]) -> Option<Vmtest> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["vmtest", "all"] => Some(Vmtest::All { keep_going: false }),
        ["vmtest", "all", "--keep-going"] => Some(Vmtest::All { keep_going: true }),
        ["vmtest", name] if !name.starts_with('-') => Some(Vmtest::One(name.into())),
        _ => None,
    }
}

/// Run the harness for one scenario; true when it exited 0, within `longest` if
/// there is one.
fn run_scenario(sentinel: &Path, scenario: &str, longest: Option<&str>) -> bool {
    let mut command = Command::new("bash");
    if let Some(longest) = longest {
        // timeout ends its whole process group, the VM and its file server with it. As a
        // group of its own it hears no Ctrl-C and must not read the terminal, so it is told
        // when xtask ends, and reads nothing.
        command = Command::new("setpriv");
        command
            .args([
                "--pdeathsig",
                "TERM",
                "timeout",
                "--kill-after=30",
                longest,
                "bash",
            ])
            .stdin(Stdio::null());
    }
    let code = command
        // Resolve the harness absolutely so the caller's cwd does not matter.
        .arg(sentinel.join("tests/vm/harness.sh"))
        .arg(scenario)
        .current_dir(sentinel)
        .status()
        .ok()
        .and_then(|s| s.code());
    if let (Some(longest), Some(124)) = (longest, code) {
        eprintln!("FAIL: {scenario} had not ended after {longest}");
    }
    code == Some(0)
}

/// Every `tests/vm/scenarios/*.sh` (extension stripped). The cheap smoke
/// scenarios run first so a broken object fails fast; the rest are alphabetical.
fn list_scenarios(sentinel: &Path) -> Vec<String> {
    let dir = sentinel.join("tests/vm/scenarios");
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let p = e.path();
            (p.extension().and_then(|x| x.to_str()) == Some("sh"))
                .then(|| p.file_stem().unwrap().to_string_lossy().into_owned())
        })
        .collect();
    names.sort();
    // Stable sort: false (first-priority) sorts before true.
    names.sort_by_key(|n| !matches!(n.as_str(), "selftest" | "maps"));
    names
}

/// Run them in this order, up to the first that fails unless `keep_going`:
/// those that ran, and whether each passed.
fn run_scenarios(
    names: &[String],
    keep_going: bool,
    mut run: impl FnMut(&str) -> bool,
) -> Vec<(String, bool)> {
    let mut results = Vec::new();
    for name in names {
        eprintln!("=== vmtest {name} ({}/{})", results.len() + 1, names.len());
        let ok = run(name);
        results.push((name.clone(), ok));
        if !ok && !keep_going {
            break;
        }
    }
    results
}

/// One line for each scenario, and how many passed.
fn summary(names: &[String], results: &[(String, bool)]) -> String {
    let mut lines = String::new();
    for (name, ok) in results {
        lines += &format!("{} {name}\n", if *ok { "PASS" } else { "FAIL" });
    }
    for name in &names[results.len()..] {
        lines += &format!("SKIP {name}\n");
    }
    let passed = results.iter().filter(|(_, ok)| *ok).count();
    lines + &format!("{passed}/{} scenarios passed\n", names.len())
}

/// Run all scenarios and print a summary; true when every one passed.
fn run_all(sentinel: &Path, keep_going: bool) -> bool {
    let names = list_scenarios(sentinel);
    let longest = keep_going.then_some(LONGEST);
    let results = run_scenarios(&names, keep_going, |name| {
        run_scenario(sentinel, name, longest)
    });
    eprint!("\n=== vmtest summary\n{}", summary(&names, &results));
    results.len() == names.len() && results.iter().all(|(_, ok)| *ok)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(what) = parse(&args) else {
        eprintln!("{USAGE}");
        std::process::exit(2);
    };
    // xtask lives at <sentinel>/xtask.
    let sentinel = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("sentinel dir")
        .to_path_buf();
    let ok = match what {
        Vmtest::One(scenario) => run_scenario(&sentinel, &scenario, None),
        Vmtest::All { keep_going } => run_all(&sentinel, keep_going),
    };
    std::process::exit(if ok { 0 } else { 1 });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|n| n.to_string()).collect()
    }

    /// The scenarios that ran when `b` fails.
    fn ran(keep_going: bool) -> Vec<String> {
        let mut ran = Vec::new();
        run_scenarios(&names(&["a", "b", "c"]), keep_going, |name| {
            ran.push(name.to_string());
            name != "b"
        });
        ran
    }

    #[test]
    fn all_of_them_stop_at_the_first_that_fails() {
        assert_eq!(ran(false), names(&["a", "b"]));
    }

    #[test]
    fn with_keep_going_a_failure_stops_nothing() {
        assert_eq!(ran(true), names(&["a", "b", "c"]));
    }

    /// A directory with a harness of its own, to be called with a file it can write to.
    fn harness(body: &str) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("tests/vm")).unwrap();
        std::fs::write(dir.path().join("tests/vm/harness.sh"), body).unwrap();
        let out = dir.path().join("out").to_str().unwrap().to_string();
        (dir, out)
    }

    #[test]
    fn a_scenario_passes_when_its_harness_does() {
        let (dir, out) = harness("echo ran >\"$1\"\n");
        assert!(run_scenario(dir.path(), &out, None) && run_scenario(dir.path(), &out, Some("1m")));
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "ran\n");
        let (dir, out) = harness("exit 3\n");
        assert!(
            !run_scenario(dir.path(), &out, None) && !run_scenario(dir.path(), &out, Some("1m"))
        );
    }

    #[test]
    fn one_that_hangs_is_ended_with_all_it_started() {
        let (dir, out) = harness("sleep 1000 &\necho $! >\"$1\"\nwait\n");
        assert!(!run_scenario(dir.path(), &out, Some("1")));
        let child = std::fs::read_to_string(&out).unwrap();
        // Gone, or dead and not yet waited for by whoever inherited it.
        let state = std::fs::read_to_string(format!("/proc/{}/stat", child.trim()));
        assert!(
            state.is_err() || state.unwrap().contains(") Z "),
            "{child} still runs"
        );
    }

    #[test]
    fn the_summary_names_what_failed_and_what_never_ran() {
        let results = [("a".to_string(), true), ("b".to_string(), false)];
        assert_eq!(
            summary(&names(&["a", "b", "c"]), &results),
            "PASS a\nFAIL b\nSKIP c\n1/3 scenarios passed\n"
        );
    }

    #[test]
    fn a_command_line_is_read_whole_or_not_at_all() {
        let parse = |line: &str| parse(&names(&line.split(' ').collect::<Vec<_>>()));
        assert_eq!(parse("vmtest exec"), Some(Vmtest::One("exec".into())));
        assert_eq!(parse("vmtest all"), Some(Vmtest::All { keep_going: false }));
        assert_eq!(
            parse("vmtest all --keep-going"),
            Some(Vmtest::All { keep_going: true })
        );
        for wrong in [
            "vmtest",
            "test all",
            "vmtest all --keepgoing",
            "vmtest all --keep-going exec",
            "vmtest exec --keep-going",
            "vmtest --keep-going",
        ] {
            assert_eq!(parse(wrong), None, "{wrong}");
        }
    }
}
