//! Is the program an alert is about still there (spec 2026-12-23 §4.4)?

use serde_json::Value;

/// What an alert's program is doing now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Now {
    /// The alert is about no program.
    NoProgram,
    /// Its start was refused.
    NeverRan,
    /// In quarantine. Sentinel kills it in so many ms when nobody decides, if
    /// it holds a service's process (core spec §6).
    Frozen(Option<u64>),
    /// In a quarantine that another alert is the cause of.
    Held,
    /// In quarantine, and killed there.
    Killed,
    Running,
    Ended,
    /// The computer has restarted since.
    EarlierBoot,
    /// The alert does not say enough, or `/proc` cannot be read.
    Unknown,
}

/// Which process holds a pid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder {
    /// One that started then, in `CLOCK_BOOTTIME` ns as the daemon counts it.
    StartedAt(u64),
    /// None, or only a zombie.
    Nobody,
    Unreadable,
}

/// The machine `explain` runs on.
pub trait Machine {
    /// This boot's id, if it can be read.
    fn boot(&self) -> Option<String>;
    fn holder(&self, pid: u32) -> Holder;
    /// `CLOCK_BOOTTIME`, which a quarantine's deadline is on.
    fn boottime_ns(&self) -> u64;
    /// The user who asks.
    fn uid(&self) -> u32;
}

/// This one.
pub struct ThisMachine {
    /// Whether a pid means the same process here as to the daemon: not in a
    /// container.
    pub same_pids: bool,
}

impl Machine for ThisMachine {
    fn boot(&self) -> Option<String> {
        let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
        Some(id.trim().to_string()).filter(|id| !id.is_empty())
    }

    fn boottime_ns(&self) -> u64 {
        let mut t = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `t` is a valid out-pointer.
        unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) };
        let (s, ns) = (u64::try_from(t.tv_sec), u64::try_from(t.tv_nsec));
        s.unwrap_or(0)
            .saturating_mul(1_000_000_000)
            .saturating_add(ns.unwrap_or(0))
    }

    fn holder(&self, pid: u32) -> Holder {
        if !self.same_pids {
            return Holder::Unreadable;
        }
        // SAFETY: sysconf has no preconditions.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        match (
            std::fs::read(format!("/proc/{pid}/stat")),
            u64::try_from(hz),
        ) {
            // Its name need not be text.
            (Ok(stat), Ok(hz)) if hz > 0 => holder_from_stat(&String::from_utf8_lossy(&stat), hz),
            // Nobody has it -- if /proc is there and shows other users'
            // processes at all, as pid 1's.
            (Err(e), _)
                if e.kind() == std::io::ErrorKind::NotFound
                    && std::path::Path::new("/proc/1/stat").exists() =>
            {
                Holder::Nobody
            }
            _ => Holder::Unreadable,
        }
    }

    fn uid(&self) -> u32 {
        // SAFETY: getuid has no preconditions.
        unsafe { libc::getuid() }
    }
}

/// The process a `/proc/<pid>/stat` line describes. Its command name (field 2)
/// is any user's choice, parentheses included, so the fields count from the
/// last `)`: `state` is the first after it, `num_threads` the eighteenth,
/// `starttime` the twentieth.
fn holder_from_stat(stat: &str, hz: u64) -> Holder {
    let mut fields = stat
        .rsplit_once(')')
        .map_or("", |(_, r)| r)
        .split_whitespace();
    let state = fields.next();
    let mut number = |skip: usize| fields.nth(skip).and_then(|n| n.parse::<u64>().ok());
    let (threads, ticks) = (number(16), number(1));
    match (state, ticks) {
        // `state` is the main thread's, and others may run on without it.
        (Some("Z" | "X" | "x"), _) if threads.is_none_or(|n| n < 2) => Holder::Nobody,
        // As `sentineld` turns ticks into `started_ns`: the two are compared.
        (Some(_), Some(ticks)) => Holder::StartedAt(ticks.saturating_mul(1_000_000_000 / hz)),
        _ => Holder::Unreadable,
    }
}

/// The state of alert `a`'s program. `quarantines`: `ListQuarantine`'s.
pub fn now(a: &Value, quarantines: &[Value], m: &dyn Machine) -> Now {
    let process = &a["process"];
    if !process.is_object() {
        return Now::NoProgram;
    }
    // Before the outcome: a freeze that was refused later is not one.
    if let Some(q) = quarantines.iter().find(|q| q["id"] == a["id"]) {
        if q["killed"] == true {
            return Now::Killed;
        }
        let left = |at: u64| at.saturating_sub(m.boottime_ns()) / 1_000_000;
        return Now::Frozen(q["deadlineNs"].as_u64().map(left));
    }
    if a["outcome"] == "denied" && a["event"]["on"] == "exec" {
        return Now::NeverRan;
    }
    match (a["boot"].as_str().filter(|b| !b.is_empty()), m.boot()) {
        (Some(then), Some(now)) if then == now => {}
        (Some(_), Some(_)) => return Now::EarlierBoot,
        _ => return Now::Unknown,
    }
    let pid = process["pid"].as_u64().and_then(|p| u32::try_from(p).ok());
    let Some(pid) = pid else {
        return Now::Unknown;
    };
    match (m.holder(pid), process["started_ns"].as_u64()) {
        // Also when it ended before the daemon could note its start.
        (Holder::Nobody, _) => Now::Ended,
        (Holder::StartedAt(at), Some(started)) if at == started => {
            if held_by(a, quarantines).is_some() {
                Now::Held
            } else {
                Now::Running
            }
        }
        // The number is another process's by now.
        (Holder::StartedAt(_), Some(_)) => Now::Ended,
        (Holder::StartedAt(_), None) | (Holder::Unreadable, _) => Now::Unknown,
    }
}

/// The quarantine that holds the process alert `a` is about. One that was
/// killed stays on the list, with numbers that other processes have by now.
pub fn held_by<'a>(a: &Value, quarantines: &'a [Value]) -> Option<&'a Value> {
    let pid = &a["process"]["pid"];
    quarantines.iter().find(|q| {
        let pids = q["pids"].as_array();
        q["killed"] != true && pids.is_some_and(|p| p.contains(pid))
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    pub(crate) struct Fake {
        /// "" when it cannot be read.
        pub boot: &'static str,
        pub holder: Holder,
        pub uid: u32,
    }

    /// The fake's `CLOCK_BOOTTIME`.
    pub(crate) const UPTIME_NS: u64 = 60_000_000_000;

    impl Machine for Fake {
        fn boot(&self) -> Option<String> {
            Some(self.boot.to_string()).filter(|b| !b.is_empty())
        }
        fn boottime_ns(&self) -> u64 {
            UPTIME_NS
        }
        fn holder(&self, _pid: u32) -> Holder {
            self.holder
        }
        fn uid(&self) -> u32 {
            self.uid
        }
    }

    fn alert(outcome: &str) -> Value {
        json!({
            "id": "A1", "boot": "b1", "outcome": outcome, "event": {"on": "listen"},
            "process": {"pid": 7, "exe": "/x", "uid": 1000, "started_ns": 50},
        })
    }

    #[test]
    fn every_state_is_told_apart() {
        let here = |holder| Fake {
            boot: "b1",
            holder,
            uid: 1000,
        };
        let same = Holder::StartedAt(50);
        let a = alert("alerted");
        assert_eq!(now(&a, &[], &here(same)), Now::Running);
        assert_eq!(now(&a, &[], &here(Holder::Nobody)), Now::Ended);
        // The pid went to a later process.
        assert_eq!(now(&a, &[], &here(Holder::StartedAt(60))), Now::Ended);
        assert_eq!(now(&a, &[], &here(Holder::Unreadable)), Now::Unknown);
        // Another boot's process may well have the same pid and start.
        let later = Fake {
            boot: "b2",
            holder: same,
            uid: 1000,
        };
        assert_eq!(now(&a, &[], &later), Now::EarlierBoot);
        // Which boot this is cannot be read: that is not another one.
        let blind = Fake {
            boot: "",
            holder: same,
            uid: 1000,
        };
        assert_eq!(now(&a, &[], &blind), Now::Unknown);

        // Records that do not say enough.
        for missing in ["boot", "process"] {
            let mut a = a.clone();
            a.as_object_mut().unwrap().remove(missing);
            let want = if missing == "process" {
                Now::NoProgram
            } else {
                Now::Unknown
            };
            assert_eq!(now(&a, &[], &here(same)), want, "{missing}");
        }
        let mut old = a.clone();
        old["process"].as_object_mut().unwrap().remove("started_ns");
        assert_eq!(now(&old, &[], &here(same)), Now::Unknown);
        // Nobody has its number, so it has ended, whenever it started.
        assert_eq!(now(&old, &[], &here(Holder::Nobody)), Now::Ended);
        assert_eq!(now(&old, &[], &here(Holder::Unreadable)), Now::Unknown);

        // A refused start never ran; a refused connection's program did.
        let mut start = alert("denied");
        start["event"]["on"] = "exec".into();
        assert_eq!(now(&start, &[], &here(same)), Now::NeverRan);
        assert_eq!(now(&alert("denied"), &[], &here(same)), Now::Running);
    }

    #[test]
    fn a_quarantine_says_more_than_the_outcome() {
        let m = Fake {
            boot: "b1",
            holder: Holder::StartedAt(50),
            uid: 1000,
        };
        let q = |id: &str, killed: bool| json!({"id": id, "killed": killed, "pids": [7]});
        let a = alert("frozen");
        assert_eq!(
            now(&a, &[q("A0", false), q("A1", false)], &m),
            Now::Frozen(None)
        );
        assert_eq!(now(&a, &[q("A1", true)], &m), Now::Killed);
        // A service's has a deadline, which may have just passed.
        let mut service = q("A1", false);
        for (at, left) in [(UPTIME_NS + 22_000_000_000, 22_000), (UPTIME_NS - 1, 0)] {
            service["deadlineNs"] = at.into();
            let q = std::slice::from_ref(&service);
            assert_eq!(now(&a, q, &m), Now::Frozen(Some(left)));
        }
        // Released since; and frozen, but by what another alert found.
        let mut other = q("A0", false);
        assert_eq!(now(&a, std::slice::from_ref(&other), &m), Now::Held);
        other["pids"] = json!([8]);
        assert_eq!(now(&a, &[other], &m), Now::Running);
        // Its number was one of a process that was killed in there.
        assert_eq!(now(&a, &[q("A0", true)], &m), Now::Running);
    }

    #[test]
    fn a_stat_line_names_the_process_whatever_it_calls_itself() {
        let line = |comm: &str, state: &str| {
            format!("7 ({comm}) {state} 1 7 7 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0 1234 9 9")
        };
        assert_eq!(
            holder_from_stat(&line("x", "S"), 100),
            Holder::StartedAt(12_340_000_000)
        );
        assert_eq!(
            holder_from_stat(&line("a) Z 1 (b", "R"), 100),
            Holder::StartedAt(12_340_000_000)
        );
        assert_eq!(holder_from_stat(&line("x", "Z"), 100), Holder::Nobody);
        let threads = line("x", "Z").replace(" 20 0 1 0 1234", " 20 0 2 0 1234");
        assert_eq!(
            holder_from_stat(&threads, 100),
            Holder::StartedAt(12_340_000_000)
        );
        assert_eq!(holder_from_stat("", 100), Holder::Unreadable);
        assert_eq!(holder_from_stat("7 (x) S 1 2", 100), Holder::Unreadable);
    }

    /// The state letter in the `/proc` entry of `pid`, once it is `want`.
    fn wait_for_state(pid: u32, want: &str) {
        let begun = std::time::Instant::now();
        loop {
            let stat = std::fs::read(format!("/proc/{pid}/stat")).unwrap();
            let stat = String::from_utf8_lossy(&stat).into_owned();
            let (_, rest) = stat.rsplit_once(')').unwrap();
            if rest.trim_start().starts_with(want) {
                return;
            }
            assert!(
                begun.elapsed() < std::time::Duration::from_secs(10),
                "{stat}"
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }

    /// A program can end its main thread and go on in another one. `/proc` then has a `Z` for
    /// it, and the page said it was no longer running.
    #[test]
    fn a_program_without_its_main_thread_still_runs() {
        extern "C" fn linger(_: *mut libc::c_void) -> *mut libc::c_void {
            // SAFETY: sleep and _exit are async-signal-safe.
            unsafe {
                libc::sleep(30);
                libc::_exit(0)
            }
        }
        let here = ThisMachine { same_pids: true };
        // SAFETY: the child calls only pthread_create, which glibc's fork leaves usable, then
        // ends its main thread; it never returns here.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork");
        if child == 0 {
            // SAFETY: a valid out-pointer and a thread entry point.
            unsafe {
                let mut t: libc::pthread_t = 0;
                libc::pthread_create(&mut t, std::ptr::null(), linger, std::ptr::null_mut());
                libc::syscall(libc::SYS_exit, 0);
                libc::_exit(1);
            }
        }
        let pid = child as u32;
        wait_for_state(pid, "Z");
        let holder = here.holder(pid);
        // SAFETY: our own child.
        unsafe { libc::kill(child, libc::SIGKILL) };
        assert!(matches!(holder, Holder::StartedAt(_)), "{holder:?}");
        // Killed, and waiting to be reaped, it has ended.
        let begun = std::time::Instant::now();
        while here.holder(pid) != Holder::Nobody {
            assert!(begun.elapsed() < std::time::Duration::from_secs(10));
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        // SAFETY: our own child.
        unsafe { libc::waitpid(child, std::ptr::null_mut(), 0) };
        assert_eq!(here.holder(pid), Holder::Nobody);
    }

    /// Nor need its name be text: a file name in Hebrew is not, once the kernel has cut it at 15
    /// bytes. The page could not tell whether such a program ran, and suggested no `kill`.
    #[test]
    fn a_program_whose_name_is_no_text_is_found() {
        for name in [c"x\xff", c"שלוםעולם"] {
            // SAFETY: the child makes only system calls, and never returns here.
            let child = unsafe { libc::fork() };
            assert!(child >= 0, "fork");
            if child == 0 {
                // SAFETY: a name that ends in a NUL, as PR_SET_NAME wants it.
                unsafe {
                    libc::prctl(libc::PR_SET_NAME, name.as_ptr());
                    libc::sleep(30);
                    libc::_exit(0)
                }
            }
            let pid = child as u32;
            let begun = std::time::Instant::now();
            let odd = loop {
                let stat = std::fs::read(format!("/proc/{pid}/stat")).unwrap();
                if std::str::from_utf8(&stat).is_err() {
                    break true;
                }
                if begun.elapsed() > std::time::Duration::from_secs(10) {
                    break false;
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            };
            let holder = ThisMachine { same_pids: true }.holder(pid);
            // SAFETY: our own child, killed and reaped.
            unsafe {
                libc::kill(child, libc::SIGKILL);
                libc::waitpid(child, std::ptr::null_mut(), 0);
            }
            assert!(odd, "its name is in there: {name:?}");
            assert!(
                matches!(holder, Holder::StartedAt(_)),
                "{name:?}: {holder:?}"
            );
        }
    }

    #[test]
    fn this_process_is_running() {
        let me = std::process::id();
        let here = ThisMachine { same_pids: true };
        let Holder::StartedAt(started) = here.holder(me) else {
            panic!("own /proc entry");
        };
        let mut a = alert("alerted");
        a["boot"] = here.boot().into();
        a["process"]["pid"] = me.into();
        a["process"]["started_ns"] = started.into();
        assert_eq!(now(&a, &[], &here), Now::Running);
        assert_eq!(here.holder(u32::MAX), Holder::Nobody);
        assert!(here.boottime_ns() >= started, "both on the same clock");
        // In a container the same number is another process, or none.
        let elsewhere = ThisMachine { same_pids: false };
        assert_eq!(now(&a, &[], &elsewhere), Now::Unknown);
    }
}
