//! `aios`: the one way to change an AIOS system (spec §4.2).
//!
//! Exit codes: 0 success, 1 operational error (including usage errors), 2 invalid manifest.

mod choose;
mod cli;
mod commands;
mod context;
mod failure;
mod lock;
mod passphrase;

use clap::Parser;
use rustix::fs::Mode;
use std::process::ExitCode;

fn main() -> ExitCode {
    // What aios creates (directories under /persist, the candidate tree, files in /etc)
    // never inherits a looser umask from whoever started it.
    rustix::process::umask(Mode::WGRP | Mode::WOTH);
    let cli = match cli::Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            // Help and version go to stdout and exit 0; usage errors exit 1, because 2
            // means "invalid manifest".
            let _ = e.print();
            return if e.use_stderr() {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            };
        }
    };
    match commands::run(cli.command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("{failure}");
            ExitCode::from(failure.code)
        }
    }
}
