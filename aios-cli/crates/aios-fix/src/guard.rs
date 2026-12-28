//! The guard (spec §4, §6): one request, checked, approved, done and written down.

use crate::log::{Entry, Event, Log};
use crate::repair::{carry_out, offer, possible, Offer};
use crate::{started, Repair, Reply, Request};
use aios_exec::{rfc3339_utc, Cmd, CommandRunner};
use std::io::Read;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

/// Longest request, in bytes.
const REQUEST_MAX: usize = 4096;
/// How long the password prompt waits, in seconds.
const ANSWER: &str = "120";

/// The process that asks.
pub struct Peer {
    pid: u32,
    uid: u32,
    started: u64,
}

impl Peer {
    /// The process the kernel names for the connection.
    pub fn new(pid: rustix::process::Pid, uid: rustix::process::Uid) -> Result<Peer, String> {
        let pid = pid.as_raw_nonzero().get().unsigned_abs();
        Ok(Peer {
            pid,
            uid: uid.as_raw(),
            started: started(pid).ok_or("whoever asked is gone")?,
        })
    }
}

pub struct Guard<'a> {
    pub runner: &'a dyn CommandRunner,
    pub log: &'a Path,
    pub now: fn() -> SystemTime,
    /// How long a refusal takes, and how long a repair waits for another one to end.
    pub pause: Duration,
}

/// The one line a client sends, if it is here within `patience`.
pub fn read_request(mut stream: &UnixStream, patience: Duration) -> Result<Request, String> {
    let failed = |e: std::io::Error| format!("the request could not be read: {e}");
    let end = Instant::now() + patience;
    let (mut line, mut buffer) = (Vec::new(), [0; 512]);
    while !line.contains(&b'\n') && line.len() < REQUEST_MAX {
        // For the whole line: byte by byte, a client could keep the guard for long.
        let left = end.saturating_duration_since(Instant::now());
        let left = left.max(Duration::from_millis(1));
        stream.set_read_timeout(Some(left)).map_err(failed)?;
        match stream.read(&mut buffer).map_err(failed)? {
            0 => break,
            n => line.extend_from_slice(&buffer[..n]),
        }
    }
    let line = line.split(|b| *b == b'\n').next().unwrap_or_default();
    serde_json::from_slice(line).map_err(|_| "there is no such repair".to_string())
}

impl Guard<'_> {
    pub fn answer(&self, peer: &Peer, request: Request) -> Reply {
        match request {
            Request::List => {
                let (offers, problems) = possible(self.runner);
                Reply::Possible { offers, problems }
            }
            Request::Do(repair) => self.repair(peer, repair),
        }
    }

    fn repair(&self, peer: &Peer, repair: Repair) -> Reply {
        // Held to the end: one repair at a time.
        let end = Instant::now() + self.pause;
        let mut opened = Log::open(self.log);
        while matches!(opened, Ok(None)) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(50));
            opened = Log::open(self.log);
        }
        let mut log = match opened {
            Ok(Some(log)) => log,
            Ok(None) => {
                return Reply::Refused("another repair is waiting for its answer".to_string())
            }
            Err(e) => {
                let why = format!("the log of repairs cannot be opened: {e}");
                eprintln!("{why}");
                return Reply::Refused(why);
            }
        };
        let entry = |event: Event, what: &str, detail: &str| {
            let entry = Entry {
                at: rfc3339_utc((self.now)()),
                uid: peer.uid,
                event,
                what: what.to_string(),
                detail: detail.to_string(),
            };
            // The journal's copy. Debug escapes what could forge a line.
            eprintln!("{entry:?}");
            entry
        };
        let mut write = |event: Event, what: &str, detail: &str| {
            let entry = entry(event, what, detail);
            if event == Event::Refused && log.is_full() {
                return Ok(());
            }
            log.append(&entry).map_err(|e| {
                let why = format!("the log of repairs cannot be written: {e}");
                eprintln!("{why}");
                why
            })
        };
        // Nobody was asked: the journal is enough, or whoever asks for what cannot be done again
        // and again would fill the log.
        let unasked = |why: String| {
            entry(Event::Refused, &repair.words(), &why);
            why
        };
        let approved = match offer(self.runner, repair) {
            Ok(offer) => match self.approve(peer, &offer) {
                Ok(()) => Ok(offer),
                Err(NotApproved::Refused(why)) => {
                    // Refused either way, whether it could be written down or not.
                    let _ = write(Event::Refused, &offer.what, &why);
                    Err(why)
                }
                Err(NotApproved::NobodyAsked(why)) => Err(unasked(why)),
            },
            Err(no) => Err(unasked(no.why())),
        };
        let approved = match approved {
            Ok(offer) => offer,
            Err(why) => {
                // The pause is for whoever asked, not for the next one.
                drop(log);
                std::thread::sleep(self.pause);
                return Reply::Refused(why);
            }
        };
        if let Err(why) = write(Event::Approved, &approved.what, "") {
            return Reply::Refused(why);
        }
        // The answer took a while. What was approved must still be what is there.
        let result = match offer(self.runner, repair) {
            Ok(now) if now == approved => carry_out(self.runner, repair),
            Ok(_) => Err("it changed while the password was asked for; nothing was done".into()),
            Err(no) => Err(format!("{}; nothing was done", no.why())),
        };
        let (event, text) = match &result {
            Ok(text) => (Event::Done, text),
            Err(text) => (Event::Failed, text),
        };
        let written = write(event, &approved.what, text);
        match (result, written) {
            (Ok(text), Ok(())) => Reply::Done(text),
            (Ok(text), Err(why)) => Reply::Failed(format!("{text}, but {why}")),
            (Err(text), _) => Reply::Failed(text),
        }
    }

    /// Have an administrator approve it, with the password.
    fn approve(&self, peer: &Peer, offer: &Offer) -> Result<(), NotApproved> {
        let process = format!("{},{},{}", peer.pid, peer.started, peer.uid);
        let cmd = Cmd::new("timeout")
            .args([ANSWER, "pkcheck", "--action-id", offer.repair.action()])
            .args(["--process", &process, "--allow-user-interaction"])
            .args(["--detail", "polkit.message", &offer.prompt()]);
        let out = self
            .runner
            .run(&cmd)
            .map_err(|e| NotApproved::NobodyAsked(e.to_string()))?;
        let refused = |why: &str| Err(NotApproved::Refused(why.to_string()));
        match (out.signal, out.status) {
            (None, 0) => Ok(()),
            (None, 1) => refused("it was not approved"),
            (None, 2) => Err(NotApproved::NobodyAsked(
                "nobody could be asked for the password: run this on the desktop or in a terminal"
                    .into(),
            )),
            (None, 3) => refused("the password prompt was closed"),
            (None, 124) => refused("nobody answered the password prompt"),
            _ => {
                let why: String = out.stderr_text().trim().chars().take(300).collect();
                refused(&format!("the approval could not be asked for: {why}"))
            }
        }
    }
}

/// Why there is no approval.
enum NotApproved {
    Refused(String),
    NobodyAsked(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::{check, FULL};
    use crate::Service;
    use aios_exec::{FakeRunner, Output};
    use std::fs;
    use std::io::Write;
    use tempfile::TempDir;

    const CUPS: Repair = Repair::Restart(Service::Cups);
    const PKCHECK: [&str; 3] = ["timeout", "120", "pkcheck"];
    const SHOW: &str = "timeout 60 systemctl show --property=LoadState,ActiveState cups.service";

    fn cups(state: &str) -> FakeRunner {
        let mut fake = FakeRunner::new();
        let show: Vec<&str> = SHOW.split(' ').collect();
        let answer = format!("LoadState=loaded\nActiveState={state}\n");
        fake.respond(&show, Output::ok(answer));
        fake
    }

    fn ask(fake: &FakeRunner, log: &Path) -> Reply {
        let guard = Guard {
            runner: fake,
            log,
            now: || SystemTime::UNIX_EPOCH,
            pause: Duration::ZERO,
        };
        let peer = Peer {
            pid: 42,
            uid: 1000,
            started: 777,
        };
        guard.answer(&peer, Request::Do(CUPS))
    }

    fn events(log: &Path) -> Vec<Event> {
        let (entries, problems) = check(&fs::read_to_string(log).unwrap());
        assert!(problems.is_empty());
        entries.iter().map(|e| e.event).collect()
    }

    fn restarted(fake: &FakeRunner) -> bool {
        fake.calls().iter().any(|c| c.contains("systemctl restart"))
    }

    #[test]
    fn the_prompt_says_what_was_asked_for_and_for_whom() {
        let d = TempDir::new().unwrap();
        let log = d.path().join("log");
        let fake = cups("failed");
        // The scripted service stays failed, so the restart does not count as one that helped.
        assert!(matches!(ask(&fake, &log), Reply::Failed(_)));
        assert_eq!(
            fake.calls()[1],
            "timeout 120 pkcheck --action-id org.aios.fix.restart-service --process 42,777,1000 \
             --allow-user-interaction --detail polkit.message \
             'Restart the service cups, which failed.'"
        );
        assert!(restarted(&fake));
        assert_eq!(events(&log), [Event::Approved, Event::Failed]);
    }

    #[test]
    fn without_a_yes_nothing_is_done() {
        let d = TempDir::new().unwrap();
        for (at, status) in [1, 2, 3, 124, 127].into_iter().enumerate() {
            let log = d.path().join(at.to_string());
            let mut fake = cups("failed");
            fake.respond(&PKCHECK, Output::failed(status, "no"));
            assert!(matches!(ask(&fake, &log), Reply::Refused(_)), "{status}");
            assert!(!restarted(&fake));
            // 2: nobody could be asked. Only the journal has that.
            let written: &[Event] = if status == 2 { &[] } else { &[Event::Refused] };
            assert_eq!(events(&log), written);
        }
        let log = d.path().join("killed");
        let mut fake = cups("failed");
        let killed = Output {
            signal: Some(9),
            ..Output::default()
        };
        fake.respond(&PKCHECK, killed);
        assert!(matches!(ask(&fake, &log), Reply::Refused(_)));
        assert!(!restarted(&fake));
    }

    #[test]
    fn what_needs_no_repair_asks_for_no_password() {
        let d = TempDir::new().unwrap();
        let fake = cups("active");
        let log = d.path().join("log");
        assert_eq!(
            ask(&fake, &log),
            Reply::Refused("cups has not failed, it is active".into())
        );
        assert_eq!(fake.calls(), [SHOW]);
        // Asked again and again it must not fill the log: only the journal has it.
        assert_eq!(fs::read_to_string(&log).unwrap(), "");
    }

    #[test]
    fn a_device_that_changed_meanwhile_is_not_allowed() {
        // The second look finds another device under the number that was approved.
        struct Swaps(FakeRunner, std::cell::Cell<bool>);
        impl CommandRunner for Swaps {
            fn run(&self, cmd: &Cmd) -> Result<Output, aios_exec::ExecError> {
                let out = self.0.run(cmd)?;
                if cmd.argv().any(|a| a == "pkcheck") {
                    self.1.set(true);
                }
                if cmd.argv().any(|a| a == "list-devices") {
                    let id = if self.1.get() {
                        "6666:6666"
                    } else {
                        "046d:c31c"
                    };
                    let line = format!("3: block id {id} name \"K\" with-interface 03:01:01\n");
                    return Ok(Output::ok(line));
                }
                Ok(out)
            }
            fn is_subvolume_root(&self, meta: &fs::Metadata) -> bool {
                self.0.is_subvolume_root(meta)
            }
            fn sync_dir(&self, dir: &Path) -> Result<(), aios_exec::ExecError> {
                self.0.sync_dir(dir)
            }
            fn tpm_transmit(&self, d: &Path, c: &[u8]) -> Result<Vec<u8>, aios_exec::ExecError> {
                self.0.tpm_transmit(d, c)
            }
        }
        let d = TempDir::new().unwrap();
        let log = d.path().join("log");
        let runner = Swaps(FakeRunner::new(), Default::default());
        let guard = Guard {
            runner: &runner,
            log: &log,
            now: SystemTime::now,
            pause: Duration::ZERO,
        };
        let peer = Peer {
            pid: 1,
            uid: 0,
            started: 1,
        };
        let reply = guard.answer(&peer, Request::Do(Repair::Usb(3)));
        assert!(matches!(&reply, Reply::Failed(why) if why.contains("changed")));
        assert!(!runner.0.calls().iter().any(|c| c.contains("allow-device")));
        assert_eq!(events(&log), [Event::Approved, Event::Failed]);
    }

    #[test]
    fn what_cannot_be_written_down_is_not_done() {
        let d = TempDir::new().unwrap();
        let fake = cups("failed");
        let nowhere = d.path().join("missing/log");
        assert!(matches!(ask(&fake, &nowhere), Reply::Refused(_)));
        assert!(matches!(
            ask(&fake, Path::new("/dev/zero")),
            Reply::Refused(_)
        ));
        assert!(fake.calls().is_empty(), "nobody is asked for nothing");
        // A regular file that opens and locks, but takes nothing except a number.
        let stubborn = Path::new("/proc/self/oom_score_adj");
        assert!(matches!(ask(&fake, stubborn), Reply::Refused(_)));
        assert!(fake.calls().iter().any(|c| c.contains("pkcheck")));
        assert!(!restarted(&fake));
    }

    #[test]
    fn a_second_repair_waits_for_its_turn() {
        let d = TempDir::new().unwrap();
        let log = d.path().join("log");
        let _first = Log::open(&log).unwrap().unwrap();
        let fake = cups("failed");
        assert!(matches!(ask(&fake, &log), Reply::Refused(why) if why.contains("another")));
        assert!(fake.calls().is_empty());
    }

    #[test]
    fn refusals_do_not_fill_the_disk_and_repairs_are_still_written() {
        let d = TempDir::new().unwrap();
        let log = d.path().join("log");
        fs::File::create(&log).unwrap().set_len(FULL).unwrap();
        let size = || fs::metadata(&log).unwrap().len();
        ask(&cups("active"), &log);
        assert_eq!(size(), FULL);
        ask(&cups("failed"), &log);
        assert!(size() > FULL);
    }

    /// What the guard reads when a client sends `parts`, one every 20 ms, and stays.
    fn read(parts: &[&[u8]]) -> Result<Request, String> {
        let (guard, mut client) = UnixStream::pair().unwrap();
        std::thread::scope(|scope| {
            let reading = scope.spawn(move || read_request(&guard, Duration::from_millis(300)));
            for part in parts {
                std::thread::sleep(Duration::from_millis(20));
                // The guard may have given up already.
                let _ = client.write_all(part);
            }
            reading.join().unwrap()
        })
    }

    #[test]
    fn only_a_request_of_the_list_is_read() {
        assert_eq!(read(&[b"\"li", b"st\"\n"]), Ok(Request::List));
        assert_eq!(
            read(&[b"{\"do\":\"network\"}\nmore"]),
            Ok(Request::Do(Repair::Network))
        );
        let long = format!("{}\"list\"\n", " ".repeat(5000));
        for bad in [
            "",
            "\n",
            "reboot\n",
            "{\"do\":{\"restart\":\"nftables\"}}\n",
            "{\"do\":{\"usb\":\"1; reboot\"}}\n",
            &long,
        ] {
            assert!(read(&[bad.as_bytes()]).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_request_that_trickles_in_is_given_up() {
        let start = Instant::now();
        assert!(read(&[&b" "[..]; 40]).is_err());
        assert!(start.elapsed() < Duration::from_secs(5));
        // 40 parts take 800 ms: with a limit for each part alone they would all be read.
        let slow: Vec<&[u8]> = [&[&b" "[..]; 39][..], &[b"\"list\"\n"]].concat();
        assert!(read(&slow).is_err());
    }
}
