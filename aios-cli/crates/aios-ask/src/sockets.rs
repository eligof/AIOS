//! Open sockets, from `/proc/net`. Not `ss`: run by a user it makes the kernel load modules,
//! which raises three Sentinel alerts.

use crate::Found;
use rustix::fd::AsFd;
use rustix::fs::{openat2, statx, AtFlags, Mode, OFlags, ResolveFlags, StatxFlags, CWD};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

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

#[derive(Debug, PartialEq)]
struct Socket {
    protocol: &'static str,
    local: SocketAddr,
    remote: SocketAddr,
    state: u8,
    uid: u32,
    inode: u64,
    /// Something still waits to be sent.
    unsent: bool,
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
///
/// A file system can be a program of a user's, which answers when it likes, and whoever waits
/// for one cannot even be killed. So nothing here asks one: about the file that runs, only what
/// the kernel has at hand, and about the path only if a file system of the kernel's own has it.
pub fn program(process: &Path) -> Option<String> {
    let exe = process.join("exe");
    let path = fs::read_link(&exe).ok()?;
    let shown = path.to_string_lossy().into_owned();
    let runs = file_id(CWD, &exe, AtFlags::empty());
    let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    if !kernels_own(&mounts, &path) {
        return Some(format!("{shown} (its file system was not asked)"));
    }
    // A path the kernel gave has no symlinks; one here could lead anywhere.
    let how = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let only = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    let here = openat2(CWD, &path, how, Mode::empty(), only)
        .ok()
        .and_then(|fd| file_id(&fd, Path::new(""), AtFlags::EMPTY_PATH));
    Some(if runs.is_some() && runs == here {
        shown
    } else {
        format!("{shown} (in a container, or replaced since)")
    })
}

/// Device and inode, without asking the file system.
fn file_id(dir: impl AsFd, path: &Path, flags: AtFlags) -> Option<(u32, u32, u64)> {
    let flags = flags | AtFlags::STATX_DONT_SYNC;
    let s = statx(dir, path, flags, StatxFlags::INO).ok()?;
    Some((s.stx_dev_major, s.stx_dev_minor, s.stx_ino))
}

/// Is `path` on a file system the kernel runs itself, by the mounts of `mountinfo`?
fn kernels_own(mountinfo: &str, path: &Path) -> bool {
    const OWN: [&str; 12] = [
        "btrfs", "erofs", "ext2", "ext3", "ext4", "f2fs", "overlay", "ramfs", "squashfs", "tmpfs",
        "vfat", "xfs",
    ];
    // "ID PARENT DEV ROOT MOUNTPOINT OPTIONS [FIELD ...] - TYPE SOURCE OPTIONS"
    let over = mountinfo.lines().filter_map(|line| {
        let (before, after) = line.split_once(" - ")?;
        let point = before.split(' ').nth(4)?;
        let point = [
            ("\\040", " "),
            ("\\011", "\t"),
            ("\\012", "\n"),
            ("\\134", "\\"),
        ]
        .iter()
        .fold(point.to_string(), |p, (code, c)| p.replace(code, c));
        path.starts_with(&point)
            .then(|| (point.len(), after.split(' ').next().unwrap_or("")))
    });
    // The longest mount point, and of several there the last.
    over.max_by_key(|(len, _)| *len)
        .is_some_and(|(_, kind)| OWN.contains(&kind))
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
        unsent: f.get(4)?.split(':').next()?.bytes().any(|b| b != b'0'),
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

/// The programs that hold each socket, by inode, as far as this user may see. A socket passes to
/// the programs a process starts, so several may hold it.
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

/// What a process of `uid` calls itself.
fn own_word(process: &Path, uid: u32) -> Option<String> {
    let status = fs::read(process.join("status")).ok()?;
    let status = String::from_utf8_lossy(&status);
    let value = |key: &str| status.lines().find_map(|l| l.strip_prefix(key));
    let theirs: u32 = value("Uid:")?.split_whitespace().next()?.parse().ok()?;
    (theirs == uid).then(|| value("Name:").unwrap_or("?").trim().to_string())
}

/// A few of `names`, those that are not the system's first: a program can have any number of
/// the system's hold its socket as well.
fn some(names: &BTreeSet<String>) -> String {
    const SHOWN: usize = 3;
    let (system, others): (Vec<_>, Vec<_>) = names.iter().partition(|n| n.starts_with("/usr/"));
    let all: Vec<&str> = others
        .into_iter()
        .chain(system)
        .map(String::as_str)
        .collect();
    match all.len().saturating_sub(SHOWN) {
        0 => all.join(" and "),
        more => format!("{} and {more} more", all[..SHOWN].join(", ")),
    }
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

/// One line for each different one, with how often: what it is, then whose, as a name can be
/// so long that the end of the line is cut.
fn rows(root: &Path, line: impl Fn(&Socket) -> Option<String>) -> Found {
    let (sockets, problem) = sockets(root);
    let holders = holders(root);
    let mut rows: BTreeMap<(String, String), u32> = BTreeMap::new();
    for s in &sockets {
        if let Some(what) = line(s) {
            let who = match holders.get(&s.inode) {
                Some(programs) => some(programs),
                None if s.inode == 0 => "its program is gone, the rest is still being sent".into(),
                None => format!("a program of {}", user(root, s.uid)),
            };
            *rows.entry((who, what)).or_default() += 1;
        }
    }
    let lines = rows.into_iter().map(|((who, what), times)| match times {
        1 => format!("{what}  {who}"),
        _ => format!("{what}  {who}  ×{times}"),
    });
    Found {
        lines: lines.collect(),
        problem,
    }
}

/// A note about `uid`'s own programs that do not show what they hold. The kernel lists every
/// socket all the same, so this is no reason to doubt a list, or a "none": only a name may be
/// missing. Every login has such a program, systemd's `(sd-pam)`.
pub fn silent(root: &Path, uid: u32) -> Option<String> {
    let names: BTreeSet<String> = processes(root)
        .into_iter()
        .filter(|(_, dir)| fs::read_dir(dir.join("fd")).is_err())
        .filter_map(|(_, dir)| own_word(&dir, uid))
        .collect();
    (!names.is_empty()).then(|| {
        format!(
            "These programs of yours do not show what they hold, so their names may be missing: {}.",
            some(&names)
        )
    })
}

/// Sockets that wait for others; `local` picks those only this computer reaches.
pub fn waiting(root: &Path, local: bool) -> Found {
    rows(root, |s| {
        let waits = match s.protocol {
            "tcp" => s.state == LISTEN,
            _ => s.state == UNCONNECTED,
        };
        (waits && s.local.ip().is_loopback() == local)
            .then(|| format!("{} port {} on {}", s.protocol, s.local.port(), s.local.ip()))
    })
}

/// Connections to other computers.
pub fn connected(root: &Path) -> Found {
    rows(root, |s| {
        let state = match s.protocol {
            "tcp" => connection(s.state)?,
            _ => (s.state == ESTABLISHED).then_some("")?,
        };
        // Without an inode no program holds it any more. What it wrote before may still go out.
        let alive = s.inode != 0 || s.unsent;
        (alive && !s.remote.ip().is_loopback() && s.remote.ip() != s.local.ip())
            .then(|| format!("{} {}{state}", s.protocol, s.remote))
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
                format!("tcp 7.7.7.7:443 (connecting)  {brave}"),
                format!("tcp 8.8.8.8:443 (half closed)  {brave}"),
                format!("tcp 9.9.9.9:443 (half closed)  {brave}"),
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
            line.starts_with("tcp 8.8.8.8:443  ")
                && line.contains("brave and ")
                && line.ends_with("sleeper"),
            "{line}"
        );
    }

    #[test]
    fn only_the_kernels_own_file_systems_are_asked() {
        let mounts = "1 0 0:1 / / rw shared:1 - btrfs /dev/x rw\n\
                      2 1 0:2 / /home/eli/far rw - fuse.sshfs eli@far:/ rw\n\
                      3 1 0:3 / /home/eli/far/near rw - tmpfs t rw\n";
        let own = |path| kernels_own(mounts, Path::new(path));
        assert!(own("/usr/bin/true") && own("/home/eli/farther") && own("/home/eli/far/near/x"));
        assert!(!own("/home/eli/far/x"));
        assert!(!kernels_own("", Path::new("/usr/bin/true")));
        // A name with a space in it.
        let odd = format!("{mounts}4 1 0:4 / /home/eli/a\\040b/long/enough rw - fuse f rw\n");
        assert!(!kernels_own(&odd, Path::new("/home/eli/a b/long/enough/x")));
        assert!(kernels_own(&odd, Path::new("/usr/bin/true")));
    }

    #[test]
    fn a_crowd_of_the_systems_programs_does_not_hide_another() {
        let mut names: BTreeSet<String> = (0..20).map(|n| format!("/usr/bin/a{n}")).collect();
        names.insert("/var/tmp/x".into());
        assert_eq!(
            some(&names),
            "/var/tmp/x, /usr/bin/a0, /usr/bin/a1 and 18 more"
        );
        let two = BTreeSet::from(["/usr/bin/a".to_string(), "/b".to_string()]);
        assert_eq!(some(&two), "/b and /usr/bin/a");
    }

    #[test]
    fn a_program_that_hides_what_it_holds_is_named_and_a_none_stays_a_none() {
        let d = machine("", "", "");
        fs::create_dir_all(d.path().join("proc/79")).unwrap();
        fs::write(
            d.path().join("proc/79/status"),
            "Name:\t(sd-pam)\nUid:\t1000\t1000\n",
        )
        .unwrap();
        assert!(silent(d.path(), 1000)
            .unwrap()
            .ends_with("missing: (sd-pam)."));
        assert_eq!(silent(d.path(), 1001), None, "those of others never do");
        assert_eq!(connected(d.path()), Found::all(vec![]));
        assert_eq!(waiting(d.path(), false), Found::all(vec![]));
    }

    #[test]
    fn what_a_program_left_to_be_sent_is_listed() {
        let far = row("0A00020A:C350", "08080808:01BB", "04", 0, 0);
        let sending = far.replacen("00000000:00000000", "00261801:00000000", 1);
        let d = machine(&(far + &sending), "", "");
        assert_eq!(
            connected(d.path()).lines,
            ["tcp 8.8.8.8:443 (half closed)  its program is gone, the rest is still being sent"]
        );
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
            Found::all(vec!["tcp port 631 on 127.0.0.1  a program of root".into(),])
        );
        assert_eq!(
            waiting(m.path(), false),
            Found::all(vec![
                format!("tcp port 8080 on 0.0.0.0  {}/brave", m.path().display()),
                "tcp port 22 on ::  a program of root".into(),
                "udp port 5353 on 0.0.0.0  a program of user 5".into(),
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
                format!("tcp 203.0.0.10:443  {}/brave  ×2", m.path().display()),
                "tcp 203.0.0.10:443  a program of root".into(),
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
