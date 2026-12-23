//! A varlink client for `io.aios.Sentinel` (spec §10.2, amendment §17.9).
//!
//! The wire format lives here, not in a caller: `aios apply` and the
//! `sentinel` CLI both speak it, and a change to the framing that reached only
//! one of them would be a protocol split between a daemon and its own tools.
//! Error replies are returned, not interpreted: each caller words them for
//! its own reader.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

use anyhow::{bail, Result};
use serde_json::Value;

pub const INTERFACE: &str = "io.aios.Sentinel";
pub const SOCKET_PATH: &str = "/run/aios-sentinel/io.aios.Sentinel";

/// One call, NUL-terminated.
pub fn encode_call(method: &str, parameters: Value, more: bool) -> Vec<u8> {
    let mut v = serde_json::json!({
        "method": format!("{INTERFACE}.{method}"),
        "parameters": parameters,
    });
    if more {
        v["more"] = true.into();
    }
    let mut out = serde_json::to_vec(&v).unwrap_or_default();
    out.push(0);
    out
}

/// The short name of an error reply (the last `.` component of `"error"`),
/// or `None` if the reply is not an error.
pub fn reply_error_name(v: &Value) -> Option<String> {
    let name = v.get("error")?.as_str()?;
    Some(name.rsplit('.').next().unwrap_or(name).to_string())
}

/// Whether `e` is a socket read/write timeout set by [`Client::set_timeout`]
/// (`WouldBlock` on Linux, `TimedOut` elsewhere).
pub fn is_timeout(e: &anyhow::Error) -> bool {
    e.downcast_ref::<std::io::Error>().is_some_and(|io| {
        matches!(
            io.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        )
    })
}

/// The largest reply frame the client reads (S5 §3.7, review finding F10).
/// A reply that grows past it without its NUL is an error of its own, not a
/// wait until the timeout. The daemon caps requests at 1 MiB; no reply it
/// builds comes near this.
pub const MAX_REPLY: usize = 16 << 20;

/// A reply that arrived but cannot be used (review finding F10): the daemon
/// is there and answered, so this is neither "not running" nor "no answer".
#[derive(Debug)]
pub enum BadReply {
    /// No NUL within the limit, in bytes.
    TooLarge(usize),
    /// The frame is not JSON.
    Malformed(String),
}

impl std::fmt::Display for BadReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BadReply::TooLarge(limit) => {
                write!(f, "the reply grew past {limit} bytes without ending")
            }
            BadReply::Malformed(e) => write!(f, "the reply is not valid JSON: {e}"),
        }
    }
}

impl std::error::Error for BadReply {}

/// Is `e` a reply that arrived but cannot be used?
pub fn is_bad_reply(e: &anyhow::Error) -> bool {
    e.downcast_ref::<BadReply>().is_some()
}

/// The rule files directly in `dir` (not recursive), name -> contents: the `files` parameter
/// of `LoadGeneration`. The same predicate `load_dir` applies
/// ([`sentinel_rules::is_rule_file_name`]).
pub fn read_rule_files(dir: &std::path::Path) -> Result<BTreeMap<String, String>> {
    let mut files = BTreeMap::new();
    let rd = std::fs::read_dir(dir)
        .map_err(|e| anyhow::anyhow!("cannot read rules directory {}: {e}", dir.display()))?;
    for entry in rd {
        let path = entry?.path();
        let Some(name) = path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| sentinel_rules::is_rule_file_name(n))
            .map(str::to_string)
        else {
            continue;
        };
        if !path.is_file() {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?;
        files.insert(name, text);
    }
    Ok(files)
}

/// A connected client.
pub struct Client {
    sock: UnixStream,
    pending: Vec<u8>,
}

impl std::os::fd::AsFd for Client {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.sock.as_fd()
    }
}

impl Client {
    pub fn connect(path: &str) -> Result<Client> {
        let sock = UnixStream::connect(path)
            .map_err(|e| anyhow::anyhow!("cannot reach sentineld at {path}: {e}"))?;
        Ok(Client {
            sock,
            pending: Vec::new(),
        })
    }

    /// Bound every read and write on this connection (`None` = block forever, the default).
    pub fn set_timeout(&self, t: Option<std::time::Duration>) -> Result<()> {
        self.sock.set_read_timeout(t)?;
        self.sock.set_write_timeout(t)?;
        Ok(())
    }

    /// One call, one reply: the whole reply frame as received. An error
    /// reply is `Ok`; `Err` means I/O, framing, or a peer that closed.
    pub fn call_raw(&mut self, method: &str, parameters: Value) -> Result<Value> {
        self.sock
            .write_all(&encode_call(method, parameters, false))?;
        self.read_frame()
    }

    /// A streaming call: `f` sees every whole reply frame until one lacks
    /// `"continues": true`. A read error means the peer closed: `Ok(())`.
    pub fn call_more_raw(
        &mut self,
        method: &str,
        parameters: Value,
        mut f: impl FnMut(&Value) -> Result<()>,
    ) -> Result<()> {
        self.sock
            .write_all(&encode_call(method, parameters, true))?;
        loop {
            let v = match self.read_frame() {
                Ok(v) => v,
                Err(_) => return Ok(()),
            };
            f(&v)?;
            if v.get("continues").and_then(|c| c.as_bool()) != Some(true) {
                return Ok(());
            }
        }
    }

    fn read_frame(&mut self) -> Result<Value> {
        let mut buf = [0u8; 8192];
        // Bytes already searched for the NUL: each read is searched once.
        let mut scanned = 0;
        loop {
            if let Some(i) = self.pending[scanned..].iter().position(|b| *b == 0) {
                let frame: Vec<u8> = self.pending.drain(..=scanned + i).collect();
                return serde_json::from_slice(&frame[..frame.len() - 1])
                    .map_err(|e| anyhow::Error::new(BadReply::Malformed(e.to_string())));
            }
            scanned = self.pending.len();
            if scanned > MAX_REPLY {
                return Err(anyhow::Error::new(BadReply::TooLarge(MAX_REPLY)));
            }
            let n = self.sock.read(&mut buf)?;
            if n == 0 {
                bail!("sentineld closed the connection");
            }
            self.pending.extend_from_slice(&buf[..n]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    /// Bind first, then serve `replies` (each NUL-terminated) to one client.
    fn serve(dir: &std::path::Path, replies: Vec<&'static str>) -> String {
        let path = dir.join("s.sock");
        let l = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0u8; 4096];
            let _ = s.read(&mut b);
            for r in replies {
                s.write_all(r.as_bytes()).unwrap();
                s.write_all(&[0]).unwrap();
            }
        });
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn read_rule_files_takes_the_toml_files_directly_in_the_directory() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.toml"), "A").unwrap();
        std::fs::write(dir.path().join("b.toml"), "B").unwrap();
        std::fs::write(dir.path().join("notes.txt"), "no").unwrap();
        std::fs::write(dir.path().join(".hidden.toml"), "no").unwrap();
        std::fs::write(dir.path().join(".toml"), "no").unwrap();
        std::fs::create_dir(dir.path().join("sub.toml")).unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/c.toml"), "C").unwrap();
        let got = read_rule_files(dir.path()).unwrap();
        let want: BTreeMap<String, String> = [("a.toml", "A"), ("b.toml", "B")]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        assert_eq!(got, want);
        assert!(read_rule_files(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn a_call_is_nul_terminated_and_names_the_interface() {
        let out = encode_call("Status", serde_json::json!({}), false);
        assert_eq!(out.last(), Some(&0u8));
        let v: serde_json::Value = serde_json::from_slice(&out[..out.len() - 1]).unwrap();
        assert_eq!(v["method"], "io.aios.Sentinel.Status");
        assert!(v.get("more").is_none());

        let out = encode_call("WatchAlerts", serde_json::json!({}), true);
        let v: serde_json::Value = serde_json::from_slice(&out[..out.len() - 1]).unwrap();
        assert_eq!(v["more"], true);
    }

    #[test]
    fn the_error_name_is_the_last_component() {
        let v = serde_json::json!({
            "error": "io.aios.Sentinel.InvalidRules",
            "parameters": {"errors": ["x"]}
        });
        assert_eq!(reply_error_name(&v), Some("InvalidRules".to_string()));
        assert_eq!(
            reply_error_name(&serde_json::json!({"parameters": {}})),
            None
        );
    }

    #[test]
    fn call_raw_returns_an_error_reply_as_ok_with_the_frame_intact() {
        let d = tempfile::tempdir().unwrap();
        let p = serve(
            d.path(),
            vec![r#"{"error":"io.aios.Sentinel.InvalidRules","parameters":{"errors":["x"]}}"#],
        );
        let mut c = Client::connect(&p).unwrap();
        let v = c.call_raw("LoadGeneration", serde_json::json!({})).unwrap();
        assert_eq!(v["error"], "io.aios.Sentinel.InvalidRules");
        assert_eq!(v["parameters"]["errors"][0], "x");
    }

    #[test]
    fn call_raw_on_a_peer_that_closes_without_replying_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let p = serve(d.path(), vec![]);
        let mut c = Client::connect(&p).unwrap();
        assert!(c.call_raw("Status", serde_json::json!({})).is_err());
    }

    #[test]
    fn a_timeout_bounds_a_call_to_a_peer_that_never_replies() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("s.sock");
        let l = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            let (_s, _) = l.accept().unwrap();
            std::thread::sleep(std::time::Duration::from_secs(10));
        });
        let mut c = Client::connect(&path.to_string_lossy()).unwrap();
        c.set_timeout(Some(std::time::Duration::from_millis(100)))
            .unwrap();
        let t = std::time::Instant::now();
        assert!(c.call_raw("Status", serde_json::json!({})).is_err());
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn call_more_raw_delivers_frames_until_one_lacks_continues() {
        let d = tempfile::tempdir().unwrap();
        let p = serve(
            d.path(),
            vec![
                r#"{"parameters":{"n":1},"continues":true}"#,
                r#"{"parameters":{"n":2},"continues":true}"#,
                r#"{"parameters":{"n":3}}"#,
                r#"{"parameters":{"n":4}}"#,
            ],
        );
        let mut c = Client::connect(&p).unwrap();
        let mut seen = Vec::new();
        c.call_more_raw("WatchAlerts", serde_json::json!({}), |f| {
            seen.push(f["parameters"]["n"].as_u64().unwrap());
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, vec![1, 2, 3]);
    }

    #[test]
    fn a_malformed_reply_is_a_bad_reply() {
        let d = tempfile::tempdir().unwrap();
        let path = serve(d.path(), vec!["{not json"]);
        let mut c = Client::connect(&path).unwrap();
        let e = c.call_raw("Status", serde_json::json!({})).unwrap_err();
        assert!(is_bad_reply(&e), "{e}");
        assert!(!is_timeout(&e));
    }

    #[test]
    fn an_endless_reply_is_a_bad_reply_not_a_hang() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("s.sock");
        let l = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0u8; 4096];
            let _ = s.read(&mut b);
            let chunk = vec![b'x'; 1 << 20];
            for _ in 0..=(MAX_REPLY >> 20) {
                if s.write_all(&chunk).is_err() {
                    return;
                }
            }
        });
        let mut c = Client::connect(&path.to_string_lossy()).unwrap();
        c.set_timeout(Some(std::time::Duration::from_secs(20)))
            .unwrap();
        let e = c.call_raw("Status", serde_json::json!({})).unwrap_err();
        assert!(
            matches!(e.downcast_ref::<BadReply>(), Some(BadReply::TooLarge(_))),
            "{e}"
        );
    }
}
