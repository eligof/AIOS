//! `aios fix` (spec 2026-12-27): repairs that need an administrator's yes. The guard, a root
//! process started for each request, knows the repairs, asks for the approval, does them and
//! writes them down. The client is trusted with nothing.

pub mod client;
pub mod guard;
pub mod log;
pub mod repair;

pub use repair::{Offer, Repair, Service};

use serde::{Deserialize, Serialize};

/// Where the guard listens (`aios-guard.socket`).
pub const SOCKET: &str = "/run/aios-guard.sock";
/// The log of repairs, which only root may read.
pub const LOG: &str = "/var/log/aios-guard/repairs.log";

/// What a client may ask for: one line of JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Request {
    /// What is possible now.
    List,
    Do(Repair),
}

/// The guard's answer: one line of JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reply {
    Possible {
        offers: Vec<Offer>,
        /// What could not be checked, and why.
        problems: Vec<String>,
    },
    Done(String),
    /// Nothing was done.
    Refused(String),
    /// It was approved and did not work.
    Failed(String),
}

/// When process `pid` started, in clock ticks since the boot: with it a process number cannot
/// be mistaken for a later process of the same number.
pub fn started(pid: u32) -> Option<u64> {
    let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    let stat = String::from_utf8_lossy(&stat);
    // `PID (NAME) STATE …`; NAME may hold spaces and parentheses. The start is field 22.
    let (_, after) = stat.rsplit_once(')')?;
    after.split_whitespace().nth(19)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_process_has_a_start() {
        assert!(started(std::process::id()).unwrap() > 0);
        assert_eq!(started(u32::MAX), None);
    }

    #[test]
    fn requests_look_like_this() {
        for (request, json) in [
            (Request::List, r#""list""#),
            (Request::Do(Repair::Network), r#"{"do":"network"}"#),
            (Request::Do(Repair::Usb(13)), r#"{"do":{"usb":13}}"#),
            (
                Request::Do(Repair::Restart(Service::SystemdResolved)),
                r#"{"do":{"restart":"systemd-resolved"}}"#,
            ),
        ] {
            assert_eq!(serde_json::to_string(&request).unwrap(), json);
            assert_eq!(serde_json::from_str::<Request>(json).unwrap(), request);
        }
    }
}
