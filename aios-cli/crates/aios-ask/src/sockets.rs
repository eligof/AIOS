//! Open sockets, from `/proc/net`. Not `ss`: run by a user it makes the kernel load modules,
//! which raises three Sentinel alerts.

use crate::Found;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const ESTABLISHED: u8 = 0x01;
const UNCONNECTED: u8 = 0x07;
const LISTEN: u8 = 0x0a;

/// What a TCP connection in this state is called, if it is one: `Some("")` for a whole one.
/// One side may close its half and the other go on sending for as long as it likes, so a list
/// of the established ones alone would miss a program that sends files out.
fn connection(state: u8) -> Option<&'static str> {
    match state {
        ESTABLISHED => Some(""),
        // SYN_SENT, SYN_RECV
        0x02 | 0x03 => Some(" (connecting)"),
        // FIN_WAIT1, FIN_WAIT2, CLOSE_WAIT, LAST_ACK, CLOSING
        0x04 | 0x05 | 0x08 | 0x09 | 0x0b => Some(" (half closed)"),
        // TIME_WAIT is over, and what else there is never was one.
        _ => None,
    }
}

/// How long the look at `/proc` may take. A program can run from a file system that answers
/// when it likes, and to ask for the file it runs waits for that.
pub const PATIENCE: Duration = Duration::from_secs(20);

/// `look` at the computer, for as long as [`PATIENCE`]. A thread that still waits then ends
/// with this process.
pub fn in_time<T: Send + 'static>(
    root: &Path,
    patience: Duration,
    look: impl FnOnce(&Path) -> T + Send + 'static,
) -> Result<T, String> {
    let (tell, told) = std::sync::mpsc::channel();
    let root = root.to_path_buf();
    std::thread::spawn(move || tell.send(look(&root)));
    told.recv_timeout(patience)
        .map_err(|_| "a program runs from a file system that does not answer".to_string())
}

fn found_in_time(root: &Path, look: impl FnOnce(&Path) -> Found + Send + 'static) -> Found {
    in_time(root, PATIENCE, look).unwrap_or_else(Found::failed)
}

#[derive(Debug, PartialEq)]
struct Socket {
    protocol: &'static str,
    local: SocketAddr,
    remote: SocketAddr,
    state: u8,
    uid: u32,
    inode: u64,
}

/// Every process: its number and its directory below `root`.
pub fn processes(root: &Path) -> Vec<(u32, PathBuf)> {
    let entries = fs::read_dir(root.join("proc")).into_iter().flatten();
    entries
        .flatten()
        .filter_map(|e| Some((e.file_name().to_str()?.parse().ok()?, e.path())))
        .collect()
}

/// The file a process runs, as a process can call itself anything; `None` if this user may not
/// see it. In a container of its own a program can give its file any path, so the path is
/// marked unless it leads to the same file here.
pub fn program(process: &Path) -> Option<String> {
    let exe = process.join("exe");
    let path = fs::read_link(&exe).ok()?;
    let shown = path.to_string_lossy().into_owned();
    let same = match (fs::metadata(&exe), fs::metadata(&path)) {
        (Ok(runs), Ok(here)) => (runs.dev(), runs.ino()) == (here.dev(), here.ino()),
        _ => false,
    };
    Some(if same {
        shown
    } else {
        format!("{shown} (in a container, or replaced since)")
    })
}

/// The address `/proc/net` writes as 32-bit words in the byte order of the machine, in hex.
fn address(text: &str) -> Option<SocketAddr> {
    let (ip, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let words: Vec<u8> = (0..ip.len())
        .step_by(8)
        .map(|at| u32::from_str_radix(ip.get(at..at + 8)?, 16).ok())
        .collect::<Option<Vec<u32>>>()?
        .into_iter()
        .flat_map(u32::to_ne_bytes)
        .collect();
    let ip = match words.len() {
        4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(words).ok()?)),
        16 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(words).ok()?)).to_canonical(),
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

fn socket(protocol: &'static str, line: &str) -> Option<Socket> {
    let f: Vec<&str> = line.split_whitespace().collect();
    Some(Socket {
        protocol,
        local: address(f.get(1)?)?,
        remote: address(f.get(2)?)?,
        state: u8::from_str_radix(f.get(3)?, 16).ok()?,
        uid: f.get(7)?.parse().ok()?,
        inode: f.get(9)?.parse().ok()?,
    })
}

/// The open sockets, and why there may be more.
fn sockets(root: &Path) -> (Vec<Socket>, Option<String>) {
    let (mut all, mut problem) = (Vec::new(), None);
    for (file, protocol) in [
        ("tcp", "tcp"),
        ("tcp6", "tcp"),
        ("udp", "udp"),
        ("udp6", "udp"),
    ] {
        let path = root.join("proc/net").join(file);
        match fs::read_to_string(&path) {
            Ok(text) => {
                for line in text.lines().skip(1) {
                    match socket(protocol, line) {
                        Some(s) => all.push(s),
                        None => problem = Some(format!("{}: not understood", path.display())),
                    }
                }
            }
            // A kernel started without IPv6 has no such files.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && file.ends_with('6') => {}
            Err(e) => problem = Some(format!("{}: {e}", path.display())),
        }
    }
    (all, problem)
}

/// The programs that hold each socket, by inode, as far as this user may see. A socket passes
/// to the programs a process starts, so there may be several.
fn holders(root: &Path) -> BTreeMap<u64, BTreeSet<String>> {
    let mut found: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
    for (pid, dir) in processes(root) {
        let Ok(fds) = fs::read_dir(dir.join("fd")) else {
            continue;
        };
        let inodes: Vec<u64> = fds
            .flatten()
            .filter_map(|fd| {
                let target = fs::read_link(fd.path()).ok()?;
                let target = target.to_str()?;
                target
                    .strip_prefix("socket:[")?
                    .strip_suffix(']')?
                    .parse()
                    .ok()
            })
            .collect();
        if inodes.is_empty() {
            continue;
        }
        let name = program(&dir).unwrap_or_else(|| format!("process {pid}"));
        for inode in inodes {
            found.entry(inode).or_default().insert(name.clone());
        }
    }
    found
}

fn user(root: &Path, uid: u32) -> String {
    let passwd = fs::read_to_string(root.join("etc/passwd")).unwrap_or_default();
    let name = passwd.lines().find_map(|l| {
        let mut f = l.split(':');
        let name = f.next()?;
        (f.nth(1)?.parse() == Ok(uid)).then(|| name.to_string())
    });
    name.unwrap_or_else(|| format!("user {uid}"))
}

/// One line for each different one, with how often.
fn rows(root: &Path, line: impl Fn(&Socket) -> Option<String>) -> Found {
    let (sockets, problem) = sockets(root);
    let holders = holders(root);
    let mut rows: BTreeMap<String, u32> = BTreeMap::new();
    for s in &sockets {
        if let Some(what) = line(s) {
            let who = match holders.get(&s.inode) {
                Some(programs) => Vec::from_iter(programs.iter().cloned()).join(" and "),
                None => format!("a program of {}", user(root, s.uid)),
            };
            *rows.entry(format!("{who}  {what}")).or_default() += 1;
        }
    }
    let lines = rows.into_iter().map(|(row, times)| match times {
        1 => row,
        _ => format!("{row}  ×{times}"),
    });
    Found {
        lines: lines.collect(),
        problem,
    }
}

/// Sockets that wait for others; `local` picks those only this computer reaches.
pub fn waiting(root: &Path, local: bool) -> Found {
    found_in_time(root, move |root| {
        rows(root, |s| {
            let waits = match s.protocol {
                "tcp" => s.state == LISTEN,
                _ => s.state == UNCONNECTED,
            };
            (waits && s.local.ip().is_loopback() == local)
                .then(|| format!("{} port {} on {}", s.protocol, s.local.port(), s.local.ip()))
        })
    })
}

/// Connections to other computers.
pub fn connected(root: &Path) -> Found {
    found_in_time(root, |root| {
        rows(root, |s| {
            let state = match s.protocol {
                "tcp" => connection(s.state)?,
                _ => (s.state == ESTABLISHED).then_some("")?,
            };
            // Without an inode no program holds it any more: the kernel says goodbye.
            let held = s.state == ESTABLISHED || s.inode != 0;
            (held && !s.remote.ip().is_loopback() && s.remote.ip() != s.local.ip())
                .then(|| format!("{} {}{state}", s.protocol, s.remote))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    const HEAD: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

    fn row(local: &str, remote: &str, state: &str, uid: u32, inode: u64) -> String {
        format!("   0: {local} {remote} {state} 00000000:00000000 00:00000000 00000000  {uid}        0 {inode} 1 0 100\n")
    }

    fn machine(tcp: &str, tcp6: &str, udp: &str) -> TempDir {
        let d = TempDir::new().unwrap();
        fs::create_dir_all(d.path().join("proc/net")).unwrap();
        fs::create_dir_all(d.path().join("proc/77/fd")).unwrap();
        fs::create_dir_all(d.path().join("etc")).unwrap();
        for (file, rows) in [("tcp", tcp), ("tcp6", tcp6), ("udp", udp)] {
            fs::write(
                d.path().join("proc/net").join(file),
                format!("{HEAD}{rows}"),
            )
            .unwrap();
        }
        fs::write(d.path().join("etc/passwd"), "root:x:0:0::/root:/bin/sh\n").unwrap();
        fs::write(d.path().join("brave"), "").unwrap();
        symlink(d.path().join("brave"), d.path().join("proc/77/exe")).unwrap();
        symlink("socket:[501]", d.path().join("proc/77/fd/3")).unwrap();
        symlink("socket:[502]", d.path().join("proc/77/fd/4")).unwrap();
        symlink("/dev/null", d.path().join("proc/77/fd/0")).unwrap();
        d
    }

    /// A server that closes its half at once leaves the program free to send without end, and
    /// the socket is no longer "established".
    #[test]
    fn a_half_closed_connection_is_listed_and_says_so() {
        let to = "0A00020A:C350";
        let far = "08080808:01BB";
        let tcp = row(to, far, "08", 1000, 501)
            + &row(to, "09090909:01BB", "05", 1000, 502)
            + &row(to, "07070707:01BB", "02", 1000, 502)
            // Over, or nobody's any more.
            + &row(to, "06060606:01BB", "06", 0, 0)
            + &row(to, "05050505:01BB", "05", 0, 0);
        let d = machine(&tcp, "", "");
        let found = connected(d.path());
        assert_eq!(found.problem, None);
        let brave = d.path().join("brave").display().to_string();
        assert_eq!(
            found.lines,
            [
                format!("{brave}  tcp 7.7.7.7:443 (connecting)"),
                format!("{brave}  tcp 8.8.8.8:443 (half closed)"),
                format!("{brave}  tcp 9.9.9.9:443 (half closed)"),
            ]
        );
    }

    #[test]
    fn a_socket_two_programs_hold_names_both() {
        let d = machine(
            &row("0A00020A:C350", "08080808:01BB", "01", 1000, 501),
            "",
            "",
        );
        fs::create_dir_all(d.path().join("proc/78/fd")).unwrap();
        fs::write(d.path().join("sleeper"), "").unwrap();
        symlink(d.path().join("sleeper"), d.path().join("proc/78/exe")).unwrap();
        symlink("socket:[501]", d.path().join("proc/78/fd/3")).unwrap();
        let line = &connected(d.path()).lines[0];
        assert!(
            line.contains("brave and ") && line.contains("sleeper  tcp"),
            "{line}"
        );
    }

    #[test]
    fn a_look_that_never_ends_is_given_up() {
        let slow = |_: &Path| std::thread::sleep(Duration::from_secs(60));
        let got = in_time(Path::new("/"), Duration::from_millis(50), slow);
        assert!(got.unwrap_err().contains("does not answer"));
        assert_eq!(in_time(Path::new("/"), PATIENCE, |_| 7), Ok(7));
    }

    #[test]
    fn listeners_are_split_by_who_can_reach_them() {
        let tcp = row("0100007F:0277", "00000000:0000", "0A", 0, 9)
            + &row("00000000:1F90", "00000000:0000", "0A", 1000, 501);
        let any6 = "0".repeat(32);
        let tcp6 = row(
            &format!("{any6}:0016"),
            &format!("{any6}:0000"),
            "0A",
            0,
            10,
        );
        let udp = row("00000000:14E9", "00000000:0000", "07", 5, 11);
        let m = machine(&tcp, &tcp6, &udp);
        assert_eq!(
            waiting(m.path(), true),
            Found::all(vec!["a program of root  tcp port 631 on 127.0.0.1".into(),])
        );
        assert_eq!(
            waiting(m.path(), false),
            Found::all(vec![
                format!("{}/brave  tcp port 8080 on 0.0.0.0", m.path().display()),
                "a program of root  tcp port 22 on ::".into(),
                "a program of user 5  udp port 5353 on 0.0.0.0".into(),
            ])
        );
    }

    #[test]
    fn connections_are_counted_and_local_ones_left_out() {
        let there = "0A0000CB:01BB"; // 203.0.0.10:443
        let tcp = row("0500A8C0:9C40", there, "01", 1000, 501)
            + &row("0500A8C0:9C41", there, "01", 1000, 502)
            + &row("0100007F:9C42", "0100007F:0277", "01", 1000, 12)
            + &row("0500A8C0:9C43", there, "06", 0, 0);
        // An IPv4 connection of an IPv6 socket.
        let mapped = |v4: &str| format!("0000000000000000FFFF0000{v4}");
        let tcp6 = row(&mapped("0500A8C0:9C44"), &mapped(there), "01", 0, 13);
        let m = machine(&tcp, &tcp6, "");
        assert_eq!(
            connected(m.path()),
            Found::all(vec![
                format!("{}/brave  tcp 203.0.0.10:443  ×2", m.path().display()),
                "a program of root  tcp 203.0.0.10:443".into(),
            ])
        );
    }

    #[test]
    fn a_path_that_leads_to_another_file_here_is_marked() {
        let d = TempDir::new().unwrap();
        assert_eq!(program(d.path()), None);
        symlink("/usr/bin/no such file", d.path().join("exe")).unwrap();
        let shown = program(d.path()).unwrap();
        assert!(
            shown.starts_with("/usr/bin/no such file (in a container"),
            "{shown}"
        );
    }

    #[test]
    fn what_cannot_be_read_is_a_problem() {
        let none = TempDir::new().unwrap();
        assert!(connected(none.path()).problem.is_some());
        let m = machine("garbage\n", "", "");
        assert!(waiting(m.path(), true).problem.is_some());
    }
}
