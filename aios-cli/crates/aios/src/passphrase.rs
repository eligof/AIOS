//! The signing passphrase (spec 2026-12-18 §3.2): read from the terminal with echo off,
//! or, when standard input is not a terminal (automation, the e2e test), its next line.

use crate::failure::Failure;
use aios_exec::keystore::Passphrase;
use rustix::termios::{self, LocalModes, OptionalActions};
use std::io::{self, BufRead, Write};
use std::os::fd::AsFd;

/// The next line of standard input, without its line ending. Every read of standard input
/// goes through here (and so through its one shared buffer), so a passphrase on the line
/// after a confirmation is not lost.
pub fn stdin_line() -> io::Result<String> {
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    if line.ends_with('\n') {
        line.pop();
        if line.ends_with('\r') {
            line.pop();
        }
    }
    Ok(line)
}

/// Ask for the signing passphrase. On a terminal the prompt goes to stderr and nothing
/// typed is echoed; the terminal's settings come back even when the read fails.
pub fn read(prompt: &str) -> Result<Passphrase, Failure> {
    let stdin = io::stdin();
    let fd = stdin.as_fd();
    let line = if termios::isatty(fd) {
        eprint!("{prompt}");
        io::stderr().flush().ok();
        let saved = termios::tcgetattr(fd)
            .map_err(|e| Failure::op(format!("aios: reading the terminal settings: {e}")))?;
        let mut quiet = saved.clone();
        quiet.local_modes.remove(LocalModes::ECHO);
        termios::tcsetattr(fd, OptionalActions::Now, &quiet)
            .map_err(|e| Failure::op(format!("aios: turning off the terminal echo: {e}")))?;
        let line = stdin_line();
        let _ = termios::tcsetattr(fd, OptionalActions::Now, &saved);
        eprintln!();
        line
    } else {
        stdin_line()
    }
    .map_err(|e| Failure::op(format!("aios: reading the signing passphrase: {e}")))?;
    Passphrase::new(line.into_bytes()).map_err(|_| Failure::op("aios: no signing passphrase"))
}
