//! `aios-guard`: answers the one request on the connection systemd hands it as standard input
//! (`aios-guard@.service`).

use aios_exec::RealRunner;
use aios_fix::guard::{read_request, Guard, Peer};
use aios_fix::{Reply, LOG};
use std::io::Write;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

fn main() -> ExitCode {
    match serve() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn serve() -> Result<(), String> {
    let io = |e: std::io::Error| format!("the connection: {e}");
    let connection = std::io::stdin().as_fd().try_clone_to_owned().map_err(io)?;
    // Who connected, as the kernel saw it; this also fails if standard input is no socket.
    let peer = rustix::net::sockopt::socket_peercred(&connection).map_err(|e| io(e.into()))?;
    let mut stream = UnixStream::from(connection);
    // Before anything is read, so that no later process can have the number by then.
    let peer = Peer::new(peer.pid, peer.uid)?;
    let guard = Guard {
        runner: &RealRunner,
        log: Path::new(LOG),
        now: SystemTime::now,
        pause: Duration::from_secs(2),
    };
    let reply = match read_request(&stream, Duration::from_secs(5)) {
        Ok(request) => guard.answer(&peer, request),
        Err(why) => Reply::Refused(why),
    };
    let mut line = serde_json::to_vec(&reply).map_err(|e| e.to_string())?;
    line.push(b'\n');
    // Whoever asked may be gone by now; what was done is in the log.
    stream.write_all(&line).map_err(io)
}
