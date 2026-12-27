//! The side of the user who asks: sends the request and shows polkit's prompt on a terminal.

use crate::{started, Reply, Request};
use rustix::process::{kill_process, Pid, Signal};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// Longest reply, in bytes.
const REPLY_MAX: u64 = 1 << 20;
/// Longer than the guard waits for the password and works.
const PATIENCE: Duration = Duration::from_secs(660);

#[derive(Debug, PartialEq)]
pub enum NoGuard {
    /// Nothing listens: it is not turned on.
    Off,
    /// This user may not ask.
    Refused,
    Failed(String),
}

/// Send `request` to the guard and wait for its reply.
pub fn ask(socket: &Path, request: Request) -> Result<Reply, NoGuard> {
    let mut stream = UnixStream::connect(socket).map_err(|e| match e.kind() {
        ErrorKind::NotFound | ErrorKind::ConnectionRefused => NoGuard::Off,
        ErrorKind::PermissionDenied => NoGuard::Refused,
        _ => NoGuard::Failed(format!("{}: {e}", socket.display())),
    })?;
    let failed = |e: String| NoGuard::Failed(format!("the guard did not answer: {e}"));
    let line = serde_json::to_string(&request).map_err(|e| failed(e.to_string()))?;
    let mut reply = Vec::new();
    stream
        .set_read_timeout(Some(PATIENCE))
        .and_then(|()| stream.write_all(format!("{line}\n").as_bytes()))
        .and_then(|()| stream.take(REPLY_MAX).read_to_end(&mut reply))
        .map_err(|e| failed(e.to_string()))?;
    serde_json::from_slice(&reply).map_err(|_| {
        failed("it may be busy; `journalctl _UID=0 -t aios-guard` may tell why".into())
    })
}

/// polkit's password prompt on this terminal, for as long as this lives. A desktop's own prompt
/// goes first.
pub struct Prompt(Child);

impl Prompt {
    /// `None` if it cannot be started; the guard then says that nobody could be asked.
    pub fn start() -> Option<Prompt> {
        let pid = std::process::id();
        // Without CLOEXEC: the agent closes its end once it is ready.
        let (ready, theirs) = rustix::pipe::pipe().ok()?;
        rustix::io::fcntl_setfd(&ready, rustix::io::FdFlags::CLOEXEC).ok()?;
        let child = Command::new("/usr/bin/pkttyagent")
            .args(["--process", &format!("{pid},{}", started(pid)?)])
            .args(["--notify-fd", &theirs.as_raw_fd().to_string(), "--fallback"])
            .stdin(Stdio::inherit())
            .spawn()
            .ok()?;
        drop(theirs);
        // Ends when the agent is ready, or gone.
        let _ = std::fs::File::from(ready).read_to_end(&mut Vec::new());
        Some(Prompt(child))
    }
}

impl Drop for Prompt {
    fn drop(&mut self) {
        // Not SIGKILL: on SIGTERM it turns the terminal's echo back on.
        if let Some(pid) = Pid::from_raw(self.0.id() as i32) {
            let _ = kill_process(pid, Signal::TERM);
        }
        let _ = self.0.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Repair;
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixListener;
    use tempfile::TempDir;

    fn answered(reply: &'static str) -> Result<Reply, NoGuard> {
        let d = TempDir::new().unwrap();
        let socket = d.path().join("s");
        let listener = UnixListener::bind(&socket).unwrap();
        let guard = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            stream.write_all(reply.as_bytes()).unwrap();
            line
        });
        let got = ask(&socket, Request::Do(Repair::Usb(13)));
        assert_eq!(guard.join().unwrap(), "{\"do\":{\"usb\":13}}\n");
        got
    }

    #[test]
    fn a_request_gets_its_reply() {
        assert_eq!(
            answered("{\"done\":\"it works\"}\n"),
            Ok(Reply::Done("it works".into()))
        );
        for bad in ["", "{\"done\"", "ok\n"] {
            assert!(matches!(answered(bad), Err(NoGuard::Failed(_))), "{bad}");
        }
    }

    #[test]
    fn no_socket_means_it_is_off() {
        let d = TempDir::new().unwrap();
        assert_eq!(ask(&d.path().join("s"), Request::List), Err(NoGuard::Off));
    }
}
