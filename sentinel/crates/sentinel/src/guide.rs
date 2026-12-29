//! What each alert means, how to tell an attack from a false alarm, and what
//! to do (spec 2026-12-23 §4.6).
//!
//! Two promises hold these texts to the truth, and tests keep them:
//! - A harmless cause is here only if the test it names raises that alert in
//!   that way, with the real program and the real daemon.
//! - A command is here only if it is in `guide-commands.txt`, which the e2e
//!   suite runs on an installed system.
//!
//! The built-in alerts are matched exhaustively, so one without a guide does
//! not compile; a test asks for one for every rule of the default pack.

use sentinel_common::wire::GuardReason;
use sentinel_rules::builtin::Builtin;
use serde_json::Value;

use crate::explain::text;

/// What to say about one kind of alert.
#[derive(Debug, Clone, Copy)]
pub struct Guide {
    /// The worst it realistically is.
    pub means: &'static str,
    /// What tells an attack from a false alarm.
    pub check: &'static str,
    /// Everyday causes.
    pub harmless: &'static [Harmless],
    /// What to do when it is not one of them.
    pub act: &'static str,
    /// Fixed commands that show more.
    pub commands: &'static [&'static str],
}

/// An everyday cause of an alert, and how to tell that it is the one.
#[derive(Debug, Clone, Copy)]
pub struct Harmless {
    pub cause: &'static str,
    pub confirm: &'static str,
    /// The case that raised this alert this way: `CASE name` in
    /// `sentinel/tests/vm/scenarios/harmless.sh`, or a test of
    /// `tests/e2e/test_sentinel.py`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub proof: &'static str,
}

/// The guide for alert `a`.
pub fn of(a: &Value) -> Guide {
    let id = text(a, "rule");
    if text(&a["event"], "reason") == "saturated" {
        return SATURATED;
    }
    if text(&a["event"], "guard") == GuardReason::BpfLoad.name() {
        return KERNEL_PROGRAM;
    }
    if id == Builtin::QuarantineExpired.id() && text(a, "outcome") == "failed" {
        return STILL_FROZEN;
    }
    match Builtin::from_id(id) {
        Some(b) => builtin(b),
        None => rule(id).unwrap_or_else(|| any_rule(text(&a["event"], "on"))),
    }
}

/// A detector whose table is full.
const SATURATED: Guide = Guide {
    means: "Sentinel follows a limited number of destinations and domains at once, and that \
            many are in use. Someone may be filling the list to hide among it.",
    check: "Is a program running that contacts very many places, such as a file-sharing program \
            or a network scanner?",
    harmless: &[],
    act: "If not, look at which programs use the network, and stop the ones you don't know.",
    commands: &["sentinel alerts --since 1h"],
};

/// `self-guard` for the one thing it refuses that ordinary tools do as well.
const KERNEL_PROGRAM: Guide = Guide {
    means: "A program with root rights tried to load a program into the kernel that can watch \
            or blind the whole system. Rootkits do that. It was refused.",
    check: "Did you just run a tool that looks into the kernel?",
    harmless: &[Harmless {
        cause: "you ran a tool that looks into the kernel, such as bpftool.",
        confirm: "it is one of the system's programs, named above without quotes, and you \
                  started it just then. It may raise many of these at once.",
        proof: "inspects_the_kernel",
    }],
    act: "If you didn't, treat this computer as taken over: disconnect it from the network, and \
          don't trust it until you have set it up again.",
    commands: &["sentinel status", "sentinel verify"],
};

/// `quarantine-expired` when the kill did not work.
const STILL_FROZEN: Guide = Guide {
    means: "A background service was frozen, nobody decided in time, and Sentinel could not end \
            it. It is still frozen, and may hold up the rest of the system.",
    check: "The line above says why it failed. The alert that froze the service says what it did.",
    harmless: &[],
    act: "Kill it with run0 sentinel quarantine kill and its ID, which the list shows. If that \
          fails too, restart the computer.",
    commands: &["sentinel quarantine list"],
};

/// The guides for the rules of the default pack.
pub fn rule(id: &str) -> Option<Guide> {
    Some(match id {
        "exec-memfd" => Guide {
            means: "Something tried to start a program straight from memory, without a file on disk. Malware \
                    does that so there is nothing left to find.",
            check: "What started it? A program you don't know, or one with no reason to start \
                    others, such as a document viewer, points to an attack.",
            harmless: &[],
            act: "Don't use the program that started it again until you know where it comes \
                  from.",
            commands: &[],
        },
        "exec-deleted" => Guide {
            means: "Something tried to start a program from a file that was already deleted. Malware deletes \
                    its own file so that nobody finds it.",
            check: "What started it? A program you don't know points to an attack.",
            harmless: &[],
            act: "Don't use the program that started it again until you know where it comes \
                  from.",
            commands: &[],
        },
        "exec-shm" => Guide {
            means: "Something tried to start a program from shared memory (/dev/shm). Nothing there survives \
                    a restart and few people look there, which suits malware.",
            check: "What started it? Programs have no business there: one you can't explain is \
                    an attack.",
            harmless: &[],
            act: "Don't use the program that started it again until you know where it comes \
                  from.",
            commands: &[],
        },
        "exec-tmp" => Guide {
            means: "A program was started from a folder for temporary files. Every program may \
                    write there, so malware often starts there.",
            check: "Is it something you just built, unpacked or downloaded? The lines above \
                    show what started it.",
            harmless: &[
                Harmless {
                    cause: "you just built it, or wrote it, in that folder.",
                    confirm: "your own shell or build tool started it, and you know the file.",
                    proof: "build_in_tmp",
                },
                Harmless {
                    cause: "git ran a hook of a repository that lies there.",
                    confirm: "git started it, and the hook is one you know.",
                    proof: "git_hook_in_tmp",
                },
            ],
            act: "If you don't know it, stop it and delete the file.",
            commands: &[],
        },
        "reverse-shell" => Guide {
            means: "A shell takes its commands from a network connection. Whoever is at the \
                    other end can do everything you can.",
            check: "Do you know the program that started the shell, and the address it tried to \
                    reach?",
            harmless: &[Harmless {
                cause: "you set up a script of your own to answer a network port.",
                confirm: "you know the command line above, and systemd or a tool you started \
                          handed it the connection.",
                proof: "shell_script_on_a_port",
            }],
            act: "If you don't know it, kill it. Then assume that everything you can read was \
                  read: change your passwords, from another device.",
            commands: &[],
        },
        // Steam's overlay raises this for every game. No harmless cause says so:
        // its library lies where any program of the user can write, so nothing
        // here could tell it from a planted one.
        "ld-preload" => Guide {
            means: "A program was started with an extra library that is not the system's, or \
                    that can't be checked. It sees and can change all the program does, \
                    passwords included.",
            check: "Did you expect this program to load anything extra? Any program you run can \
                    put such a library into your home folder.",
            harmless: &[],
            act: "If you didn't, stop the program, and find out what set LD_PRELOAD or LD_AUDIT \
                  before you start it again.",
            commands: &[],
        },
        "ptrace-other" => Guide {
            means: "A program asked for the control a debugger has over another one. With it, it \
                    can read the other's memory, passwords included, and change what it does.",
            check: "What was the target? A browser, a password manager or a part of the system \
                    is what an attacker goes for.",
            harmless: &[Harmless {
                cause: "a browser or one of its tabs crashed, and its crash reporter looks at \
                        what is left.",
                confirm: "the program is chrome_crashpad_handler, and it and its target lie in \
                          the browser's own folder, which only root can write to.",
                proof: "browser_crash_reporter",
            }],
            act: "If you don't know the program, stop it, and change the passwords its target \
                  was using.",
            commands: &[],
        },
        "camera-open" => Guide {
            means: "A program can see what the camera sees.",
            check: "Did you just start a call, or a program that takes pictures?",
            harmless: &[Harmless {
                cause: "you use a program that shows or records video.",
                confirm: "it is the program named above, and you started it.",
                proof: "takes_a_picture",
            }],
            act: "If you don't know the program, stop it, and cover the camera until you do.",
            commands: &[],
        },
        "mic-open" => Guide {
            means: "A program can hear what the microphone hears.",
            check: "Did you just start a call, or a program that records sound?",
            harmless: &[Harmless {
                cause: "you use a program that records sound.",
                confirm: "it is the program named above, and you started it.",
                proof: "records_sound",
            }],
            act: "If you don't know the program, stop it.",
            commands: &[],
        },
        "input-read" => Guide {
            means: "A program reads an input device directly. From a keyboard it gets everything \
                    you type, in every program, passwords included.",
            check: "Is it a tool for game controllers or special keys that you installed? An \
                    ordinary program never needs this.",
            harmless: &[],
            act: "If you don't know it, stop it now. Then change the passwords you typed since \
                  it started, from another device.",
            commands: &[],
        },
        "uinput-open" => Guide {
            means: "A program can now act as a keyboard and mouse of its own: it can type and \
                    click as if it were you.",
            check: "Is it a tool for remote control, automation or remapping keys that you \
                    installed?",
            harmless: &[],
            act: "If you don't know it, stop it.",
            commands: &[],
        },
        "module-load" => Guide {
            means: "The kernel was asked to load a module that is not part of the system. Code \
                    in the kernel can do anything, and hide it.",
            check: "Did you just install or build a driver yourself?",
            harmless: &[],
            act: "If not, someone with root rights did. Disconnect this computer from the \
                  network, and don't trust it until you have set it up again.",
            commands: &["sentinel status"],
        },
        "module-autoload-user" => Guide {
            means: "An ordinary program made the kernel look for a module it had not loaded \
                    yet. Attackers do that to reach old, little-tested parts of the kernel.",
            check: "Does the module's name fit something you just did, such as using a new \
                    device or a network tool?",
            harmless: &[Harmless {
                cause: "you used a tool that needs that part of the kernel for the first time \
                        since the start, such as ss, which lists connections.",
                confirm: "the program is one of the system's, and you started it just then.",
                proof: "lists_connections",
            }],
            act: "If you don't know the program, stop it.",
            commands: &[],
        },
        "user-listener" => Guide {
            means: "A program waits for other computers to connect to it, as a back door does. \
                    The firewall turns them away, unless you opened the port.",
            check: "Did you start something that serves files, pages or games to others?",
            harmless: &[Harmless {
                cause: "you started a server yourself, such as one for web development.",
                confirm: "you know the command line above, and the port is the one you expect.",
                proof: "web_server",
            }],
            act: "If you don't know the program, stop it.",
            commands: &[],
        },
        "persistence-write" => Guide {
            means: "A program tried to change a file in your home that your AIOS manifest \
                    manages, such as what starts when you log in. Malware does that to come \
                    back after a restart.",
            check: "Did you just change a setting of that program, such as starting at login?",
            harmless: &[Harmless {
                cause: "a program or command of yours saves to a file the manifest manages.",
                confirm: "you started it just then. To make the change, put it in the manifest.",
                proof: "test_211_a_write_through_a_symlink_into_a_home_bind_alerts",
            }],
            act: "The write was refused, so nothing changed. If you don't know the program, \
                  find out what it is before you use it again.",
            commands: &[],
        },
        _ => return None,
    })
}

/// A rule that is not in the default pack: its description, shown above, says
/// what it is for.
fn any_rule(on: &str) -> Guide {
    Guide {
        means: match on {
            "exec" => "A program started in a way that a rule of your own watches for.",
            "connect" => {
                "A program used the network in a way that a rule of your own watches \
                          for."
            }
            "listen" => {
                "A program waits for other computers to connect, in a way that a rule \
                         of your own watches for."
            }
            "open" => "A program opened a device that a rule of your own watches.",
            _ => "Something happened that a rule of your own watches for.",
        },
        check: "Did you start the program yourself, and is this something it should do?",
        harmless: &[],
        act: "If not, stop it. If it is fine, add an exception to the rule in your manifest.",
        commands: &["sentinel rules list"],
    }
}

/// The guides for the alerts of the daemon's own.
fn builtin(b: Builtin) -> Guide {
    match b {
        Builtin::Beacon => Guide {
            means: "A program contacts the same place again and again, evenly spaced. Malware \
                    does that to ask its owner for orders.",
            check: "Do you know the program and the address? An address on the internet that \
                    you can't explain points to an attack.",
            harmless: &[Harmless {
                cause: "a script or program of yours checks something on a timer.",
                confirm: "you know the command line above, and you set the interval.",
                proof: "polls_on_a_timer",
            }],
            act: "If you don't know the program, stop it.",
            commands: &[],
        },
        Builtin::DnsTunnel => Guide {
            means: "Very many, or very long, random names were looked up under one domain. Data \
                    can leave this computer that way, hidden in the names.",
            check: "Do you know the domain? Sentinel can't see which program asked.",
            harmless: &[],
            act: "If you don't know it, disconnect from the network, and look at what was \
                  started around that time.",
            commands: &["sentinel alerts --since 1h"],
        },
        Builtin::SelfGuard => Guide {
            means: "Something tried to stop, change or blind Sentinel. That is what an attacker \
                    who already has root rights does first.",
            check: "Did you, or an administration tool you started, just try to stop or change \
                    Sentinel?",
            harmless: &[],
            act: "If not, treat this computer as taken over: disconnect it from the network, \
                  and don't trust it until you have set it up again.",
            commands: &["sentinel status", "sentinel verify"],
        },
        Builtin::BpfProbeRefused => Guide {
            means: "A program tested which kernel programs it may load, and was told no. The \
                    test itself can neither watch nor change anything.",
            check: "Is the program one of the system's?",
            harmless: &[Harmless {
                cause: "a system tool looks at what the kernel can do before it uses it.",
                confirm: "the program is one of the system's: it is named above without quotes.",
                proof: "probes_bpf_features",
            }],
            act: "If you don't know the program, find out what it is.",
            commands: &[],
        },
        Builtin::BpffsTamper => Guide {
            means: "The place where Sentinel's kernel programs are kept was taken away or \
                    covered. That is an attempt to switch Sentinel off.",
            check: "Is Sentinel still working? Its state should say ok.",
            harmless: &[],
            act: "Treat this computer as taken over: disconnect it from the network, and don't \
                  trust it until you have set it up again.",
            commands: &["sentinel status", "sentinel verify"],
        },
        Builtin::StoreMoved => Guide {
            means: "The folder with Sentinel's alerts is no longer where it was: the disk it is \
                    on was unmounted, or something was put in its place. Sentinel still writes \
                    to it, but after a restart it would begin a new, empty list.",
            check: "Did you, or an administration tool you started, just unmount /var/log or \
                    mount something over it?",
            harmless: &[],
            act: "If not, someone with root rights is hiding alerts. Read them now, before you \
                  restart, and treat this computer as taken over.",
            commands: &["sentinel alerts --since 1h", "sentinel verify"],
        },
        Builtin::GuardDecoy => Guide {
            means: "Someone with root rights made a copy of one of Sentinel's kernel tables, to \
                    confuse it. Sentinel ignored it.",
            check: "Were there other alerts around the same time?",
            harmless: &[],
            act: "Only root can do this. If it wasn't you, treat this computer as taken over.",
            commands: &["sentinel alerts --since 1h"],
        },
        Builtin::UnguardedStart => Guide {
            means: "Sentinel was started with part of its protection switched off. That is meant \
                    for tests only.",
            check: "Did you change how Sentinel is started?",
            harmless: &[],
            act: "If not, someone with root rights did. Look at how the service is started, and \
                  restart the computer.",
            commands: &["systemctl cat aios-sentinel.service"],
        },
        Builtin::Degraded => Guide {
            means: "Not all of Sentinel's kernel programs could be started, so it sees and \
                    refuses less than it should.",
            check: "Did this begin with a new kernel or a new generation?",
            harmless: &[],
            act: "If it began with a new generation, start the one before: run0 aios rollback NUMBER, then restart. If not, the log says what failed.",
            commands: &["sentinel status", "journalctl -b -t sentineld -n 50", "run0 aios gen list"],
        },
        Builtin::UncleanRestart => Guide {
            means: "Sentinel stopped without being asked to, and was started again. It may have \
                    crashed, or something may have killed it.",
            check: "Were there other alerts just before? If it was gone for more than a few seconds, the kernel kept unknown programs and the network blocked.",
            harmless: &[],
            act: "If there were none, keep an eye on it: one crash is a fault, several are an \
                  attack or a broken update.",
            commands: &[
                "sentinel alerts --since 1h",
                "journalctl -b -t sentineld -n 50",
            ],
        },
        Builtin::LockdownGap => Guide {
            means: "Sentinel was not running for a while. In that time the kernel let only the \
                    system's own programs start, and nothing reach the network.",
            check: "How long was it, and what was blocked? A few blocked attempts are normal \
                    programs that kept trying.",
            harmless: &[],
            act: "Find out why Sentinel stopped: look for an alert about an unclean restart.",
            commands: &["sentinel alerts --since 1h"],
        },
        Builtin::RestartConfigIgnored => Guide {
            means: "Sentinel was started again with other settings than at the last start of the \
                    computer. It ignored them, because an attacker could weaken it that way.",
            check: "Did you change its settings by hand?",
            harmless: &[],
            act: "If you did, restart the computer to use them. If not, someone with root \
                  rights did.",
            commands: &["systemctl cat aios-sentinel.service"],
        },
        Builtin::RestartSnapshotMissing => Guide {
            means: "Sentinel was started again and did not find what it had noted at the first \
                    start. It uses its settings from the disk instead, no weaker than before.",
            check: "Did something clean up the folder /run?",
            harmless: &[],
            act: "Restart the computer to be sure that the settings are the right ones.",
            commands: &["sentinel status"],
        },
        Builtin::ConfigChanged => Guide {
            means: "Sentinel's rules or settings are different now. Whoever can change them can \
                    make it look away.",
            check: "Are the changes listed above the ones you made?",
            harmless: &[Harmless {
                cause: "you just ran aios apply.",
                confirm: "the changes above are yours, and so is the time.",
                proof: "test_306_live_config_tightens_now_and_loosens_after_reboot",
            }],
            act: "If they aren't yours, someone with root rights made them: treat this computer as taken over. run0 aios rollback NUMBER starts an earlier generation next time.",
            commands: &["sentinel status", "run0 aios gen list"],
        },
        Builtin::LiveConfigFailed => Guide {
            means: "A stricter setting of Sentinel could not be put to use, so the old, weaker \
                    one still counts.",
            check: "The line above says what failed.",
            harmless: &[],
            act: "Restart the computer: the setting is used from the start then.",
            commands: &["sentinel status"],
        },
        Builtin::PreviousGeneration => Guide {
            means: "A rule caught something in the moment the rules were being replaced, so \
                    Sentinel no longer knows which rule it was.",
            check: "Look at what happened, above, as you would for any other alert.",
            harmless: &[],
            act: "If you don't know the program, stop it.",
            commands: &["sentinel alerts --since 1h"],
        },
        Builtin::SensorOverflow => Guide {
            means: "So much happened at once that the kernel had no room to report all of it. \
                    Sentinel missed something, and an attacker can cause this on purpose.",
            check: "Was the computer very busy, for example building a large program?",
            harmless: &[],
            act: "If not, look at the other alerts from that time.",
            commands: &["sentinel alerts --since 1h"],
        },
        Builtin::KeptWaiting => Guide {
            means: "A program can hold up the kernel when Sentinel asks about it. So many do \
                    now that Sentinel cannot ask about others. It still sees what they do, but \
                    a rule that goes by a program's name can miss one. An attacker can cause \
                    this on purpose.",
            check: "Does a network drive, or another folder that is not on this computer, hang? \
                    Then the programs that use it hang as well.",
            harmless: &[],
            act: "If not, stop those programs: whoever started them wants something hidden.",
            commands: &["sentinel alerts --since 1h"],
        },
        Builtin::AlertFlood => Guide {
            means: "One rule raised so many alerts that they have used up their room in the log. \
                    Until there is room again, more of them are mostly counted, not stored. A \
                    program can do this on purpose, to hide one alert among many.",
            check: "Do you run something that starts thousands of programs? Look at the alerts \
                    from before: they are still in the log.",
            harmless: &[],
            act: "If you don't know the program, stop it, and look at everything its user runs.",
            commands: &["sentinel alerts --since 1h"],
        },
        Builtin::StormBrake => Guide {
            means: "Sentinel froze or killed so many programs within a minute that it stopped \
                    doing so by itself. New alerts are only reported for now.",
            check: "Are the programs in the alerts before this one alike? Then either one \
                    attack or one wrong rule is behind them.",
            harmless: &[],
            act: "Look at those alerts now, and stop what you don't know by hand.",
            commands: &["sentinel alerts --since 1h", "sentinel quarantine list"],
        },
        Builtin::FreezeEscaped => Guide {
            means: "Sentinel froze a program, but part of it ran on for a while. This can happen \
                    when the computer is very busy, and an attacker can cause that on purpose. \
                    The alert says whether that part is frozen now.",
            check: "Which program is it? The alert that froze it says so.",
            harmless: &[],
            act: "If you don't know it, end what is frozen. If the alert says part of it may still \
                  run, disconnect from the network and restart the computer.",
            commands: &["sentinel quarantine list", "sentinel alerts --since 1h"],
        },
        Builtin::QuarantineExpired => Guide {
            means: "A background service was frozen and nobody decided in time, so Sentinel \
                    ended it. It would have blocked the system otherwise.",
            check: "The alert that froze it says why.",
            harmless: &[],
            act: "Look at that alert, and decide whether you want the service back.",
            commands: &["sentinel alerts --since 1h"],
        },
        Builtin::QuarantineOrphan => Guide {
            means: "Sentinel found a frozen program that it has no record of freezing. The \
                    record may be lost, or someone made up the quarantine.",
            check: "Was Sentinel restarted just before?",
            harmless: &[],
            act: "It can't be released, only killed, and is killed by itself after a while.",
            commands: &["sentinel quarantine list"],
        },
        Builtin::QuarantineReleaseRace => Guide {
            means: "A program ended while you were releasing it, and another one may have been \
                    moved in its place. That one's owner could now freeze or stop it.",
            check: "Do the programs named above belong where they are?",
            harmless: &[],
            act: "If one behaves oddly, restart it. Restarting the computer clears it all.",
            commands: &["sentinel quarantine list"],
        },
        Builtin::StoreRecovered => Guide {
            means: "For a while Sentinel could not write its alert log, for example because the \
                    disk was full. It can again.",
            check: "Is the disk nearly full? Alerts from that time are only in the system's \
                    journal.",
            harmless: &[],
            act: "Make room if it is. If it isn't, find out what stopped the log: an attacker \
                  gains from alerts that nobody keeps.",
            commands: &["df -h /var/log", "journalctl -b -t sentineld -n 50"],
        },
        Builtin::AlertStoreLinks => Guide {
            means: "Sentinel's alert log has a second name in the file system, through which \
                    others may read it. Writing through it is refused.",
            check: "Did a backup or a tool of yours make the link?",
            harmless: &[],
            act: "Remove the other name. If you don't know who made it, only root could have.",
            commands: &["sentinel verify"],
        },
        Builtin::UsrIdentity => Guide {
            means: "Sentinel can't be sure which file system holds the system's own programs. If \
                    it stops, the kernel's emergency block is less exact than it should be.",
            check: "Was something mounted over /usr?",
            harmless: &[],
            act: "Restart the computer. If the alert comes back, start an earlier generation: run0 aios rollback NUMBER, then restart.",
            commands: &["findmnt /usr", "run0 aios gen list"],
        },
        Builtin::ExeOnNotRoot => Guide {
            means: "A rule names a folder that is not a file system of its own, so the kernel \
                    can't apply it. What the rule should stop is not stopped.",
            check: "Did you write or change that rule?",
            harmless: &[],
            act: "Name a mounted folder in the rule, such as /tmp, and apply your manifest \
                  again.",
            commands: &["sentinel rules list"],
        },
        Builtin::ExeOnRootGone => Guide {
            means: "A folder that a rule watches is no longer mounted. The rule does nothing \
                    there until it is again.",
            check: "Did you, or the shutdown of the computer, just unmount it?",
            harmless: &[Harmless {
                cause: "the folder was unmounted, as every shutdown does with /tmp.",
                confirm: "the computer was shutting down, or you unmounted it yourself.",
                proof: "unmounts_a_watched_folder",
            }],
            act: "If you didn't, find out what did: the rule is off meanwhile.",
            commands: &["findmnt"],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every guide there is, by the alert it is for.
    fn all() -> Vec<(String, Guide)> {
        let pack = include_str!("../../../../manifest/sentinel/rules/default.toml");
        let rules = pack
            .lines()
            .filter_map(|l| l.strip_prefix("id ")?.split('"').nth(1));
        let mut all: Vec<(String, Guide)> = rules
            .map(|id| {
                let g = rule(id).unwrap_or_else(|| panic!("no guide for the rule {id}"));
                (id.to_string(), g)
            })
            .collect();
        assert_eq!(all.len(), 15, "the default pack");
        all.extend(
            Builtin::ALL
                .iter()
                .map(|b| (b.id().to_string(), builtin(*b))),
        );
        all.push(("saturated".to_string(), SATURATED));
        all.push(("self-guard".to_string(), KERNEL_PROGRAM));
        all.push(("quarantine-expired".to_string(), STILL_FROZEN));
        for on in ["exec", "connect", "listen", "open", "module"] {
            all.push((format!("any rule on {on}"), any_rule(on)));
        }
        all
    }

    #[test]
    fn every_guide_is_whole_and_short() {
        for (id, g) in all() {
            for (what, s, most) in [
                ("means", g.means, 260),
                ("check", g.check, 200),
                ("act", g.act, 200),
            ] {
                assert!(
                    !s.is_empty() && s.len() <= most,
                    "{id}: {what}: {}",
                    s.len()
                );
                assert!(s.ends_with(['.', '?']), "{id}: {what}: {s}");
                assert!(!s.contains("  "), "{id}: {what}: {s}");
            }
            assert!(g.harmless.len() <= 2, "{id}");
        }
    }

    /// What was refused decides: loading a kernel program is also what ordinary tools try.
    #[test]
    fn a_refused_kernel_program_has_a_guide_of_its_own() {
        let of = |guard: &str| {
            let a = serde_json::json!({"rule": "self-guard", "event": {"guard": guard}});
            of(&a).harmless.len()
        };
        assert_eq!(
            (of("bpf-load"), of("signal"), of("file"), of("")),
            (1, 0, 0, 0)
        );
    }

    /// A kill that failed is not one that worked.
    #[test]
    fn an_expiry_that_failed_says_the_service_is_still_there() {
        let of = |outcome: &str| {
            of(&serde_json::json!({"rule": "quarantine-expired", "outcome": outcome})).means
        };
        assert!(of("killed").contains("Sentinel ended it"));
        assert!(of("failed").contains("still frozen"));
    }

    /// The page can't tell a planted library from a launcher's: it must not try.
    #[test]
    fn a_library_anyone_can_plant_is_no_harmless_cause() {
        assert!(rule("ld-preload").unwrap().harmless.is_empty());
    }

    /// A cause nobody has seen is a reason to look away that nobody has
    /// checked.
    #[test]
    fn every_harmless_cause_has_a_test_that_did_it() {
        let vm = include_str!("../../../tests/vm/scenarios/harmless.sh");
        let e2e = include_str!("../../../../tests/e2e/test_sentinel.py");
        for (id, g) in all() {
            for h in g.harmless {
                let case = format!("CASE {} {id}\n", h.proof);
                let test = format!("def {}(", h.proof);
                assert!(
                    vm.contains(&case) || e2e.contains(&test),
                    "{id}: {} is no case of harmless.sh, nor a test of the gauntlet",
                    h.proof
                );
                assert!(h.cause.ends_with('.') && h.confirm.ends_with('.'), "{id}");
            }
        }
    }

    /// The e2e suite runs what is in the file, so what is not is not here.
    #[test]
    fn every_command_is_one_the_e2e_suite_runs() {
        let listed: std::collections::BTreeSet<&str> = include_str!("guide-commands.txt")
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        let used: std::collections::BTreeSet<&str> = all()
            .iter()
            .flat_map(|(_, g)| g.commands.iter().copied())
            .collect();
        assert_eq!(used, listed);
    }
}
