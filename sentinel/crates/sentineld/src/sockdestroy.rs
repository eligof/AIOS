//! `SOCK_DESTROY` over `NETLINK_SOCK_DIAG`, the user-space half of freeze
//! (spec §6, amendment 2 of §17).

use std::collections::HashSet;
use std::time::{Duration, Instant};

use crate::kernel::KernelError;

/// `sock_diag` message types (`linux/sock_diag.h`).
pub const SOCK_DIAG_BY_FAMILY: u16 = 20;
pub const SOCK_DESTROY: u16 = 21;

pub const NLM_F_REQUEST: u16 = 0x01;
/// Ask for an acknowledgement: without it the kernel answers a request that
/// succeeded with nothing at all.
pub const NLM_F_ACK: u16 = 0x04;
/// `NLM_F_ROOT | NLM_F_MATCH`, as `linux/netlink.h` defines it.
pub const NLM_F_DUMP: u16 = 0x300;

/// `nlmsghdr.nlmsg_type` of a dump's end and of an error or acknowledgement.
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

/// The longest one destroy pass may take in all, from reading the pids' fds
/// to the last acknowledgement (code scanning alert #74). It runs inside a
/// freeze, which the drain performs holding both the daemon and the kernel
/// lock, and the heartbeat waits on the drain: a pass must end well inside
/// the shortest `lockdown_after` (2 s).
pub const PASS_DEADLINE: Duration = Duration::from_millis(500);

/// `NETLINK_SOCK_DIAG`.
const NETLINK_SOCK_DIAG: libc::c_int = 4;

/// `inet_diag_sockid` plus the inode, as the kernel reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockId {
    pub sport: u16,
    pub dport: u16,
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub iface: u32,
    pub cookie: [u32; 2],
    pub family: u8,
    pub inode: u32,
}

/// The inode out of a `/proc/<pid>/fd/<n>` link target.
pub fn socket_inode(target: &str) -> Option<u32> {
    target
        .strip_prefix("socket:[")
        .and_then(|r| r.strip_suffix(']'))
        .and_then(|n| n.parse().ok())
}

/// `nlmsghdr` + `inet_diag_req_v2`, 16 + 56 bytes.
fn request(
    nlmsg_type: u16,
    flags: u16,
    seq: u32,
    family: u8,
    protocol: u8,
    states: u32,
    id: Option<&SockId>,
) -> Vec<u8> {
    let mut m = Vec::with_capacity(72);
    // struct nlmsghdr
    m.extend_from_slice(&72u32.to_ne_bytes()); // nlmsg_len
    m.extend_from_slice(&nlmsg_type.to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
                                              // struct inet_diag_req_v2
    m.push(family); // sdiag_family
    m.push(protocol); // sdiag_protocol
    m.push(0); // idiag_ext
    m.push(0); // pad
    m.extend_from_slice(&states.to_ne_bytes()); // idiag_states
                                                // struct inet_diag_sockid (48 bytes)
    match id {
        Some(s) => {
            m.extend_from_slice(&s.sport.to_be_bytes());
            m.extend_from_slice(&s.dport.to_be_bytes());
            m.extend_from_slice(&s.src);
            m.extend_from_slice(&s.dst);
            m.extend_from_slice(&s.iface.to_ne_bytes());
            m.extend_from_slice(&s.cookie[0].to_ne_bytes());
            m.extend_from_slice(&s.cookie[1].to_ne_bytes());
        }
        None => m.extend_from_slice(&[0u8; 48]),
    }
    debug_assert_eq!(m.len(), 72);
    m
}

/// Ask for every socket of this family and protocol.
pub fn dump_request(family: u8, protocol: u8, seq: u32) -> Vec<u8> {
    request(
        SOCK_DIAG_BY_FAMILY,
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
        family,
        protocol,
        u32::MAX, // every TCP state
        None,
    )
}

/// Destroy exactly this socket, and say so: the kernel acknowledges a
/// destroy that succeeded only when asked (code scanning alert #74).
pub fn destroy_request(id: &SockId, protocol: u8, seq: u32) -> Vec<u8> {
    request(
        SOCK_DESTROY,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        id.family,
        protocol,
        u32::MAX,
        Some(id),
    )
}

/// Every socket inode held by these pids, read while `in_time` holds: a
/// process may hold a million descriptors. By a thread that runs: a main one
/// that has ended holds none any more.
fn socket_inodes_of(pids: &[u32], in_time: impl Fn() -> bool) -> HashSet<u32> {
    let mut out = HashSet::new();
    for pid in pids {
        let Some(tid) = crate::proc::living_thread(*pid) else {
            continue;
        };
        let Ok(rd) = std::fs::read_dir(format!("/proc/{pid}/task/{tid}/fd")) else {
            continue;
        };
        for ent in rd.flatten() {
            if !in_time() {
                return out;
            }
            if let Ok(target) = std::fs::read_link(ent.path()) {
                if let Some(ino) = socket_inode(&target.to_string_lossy()) {
                    out.insert(ino);
                }
            }
        }
    }
    out
}

/// Parse one `inet_diag_msg` out of a dump reply body (after the nlmsghdr).
/// Layout: family, state, timer, retrans (4 bytes), then the 48-byte sockid,
/// then expires, rqueue, wqueue, uid, inode (5 x u32).
fn parse_diag_msg(body: &[u8]) -> Option<SockId> {
    if body.len() < 72 {
        return None;
    }
    let family = body[0];
    let sport = u16::from_be_bytes(body[4..6].try_into().ok()?);
    let dport = u16::from_be_bytes(body[6..8].try_into().ok()?);
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    src.copy_from_slice(&body[8..24]);
    dst.copy_from_slice(&body[24..40]);
    let iface = u32::from_ne_bytes(body[40..44].try_into().ok()?);
    let cookie = [
        u32::from_ne_bytes(body[44..48].try_into().ok()?),
        u32::from_ne_bytes(body[48..52].try_into().ok()?),
    ];
    let inode = u32::from_ne_bytes(body[68..72].try_into().ok()?);
    Some(SockId {
        sport,
        dport,
        src,
        dst,
        iface,
        cookie,
        family,
        inode,
    })
}

/// One `NETLINK_SOCK_DIAG` conversation: what a destroy pass needs of its
/// socket, so the pass can be tested without `CAP_NET_ADMIN`.
pub trait DiagSocket {
    /// Send one request to the kernel.
    fn send(&mut self, msg: &[u8]) -> std::io::Result<()>;
    /// One datagram into `buf`, waiting at most `wait` for it; an error when
    /// none came in that time.
    fn recv(&mut self, buf: &mut [u8], wait: Duration) -> std::io::Result<usize>;
    /// How long since the pass began.
    fn elapsed(&self) -> Duration;
}

/// The address families and protocols a pass dumps and destroys.
const FAMILIES: [(u8, u8); 4] = [
    (libc::AF_INET as u8, libc::IPPROTO_TCP as u8),
    (libc::AF_INET6 as u8, libc::IPPROTO_TCP as u8),
    (libc::AF_INET as u8, libc::IPPROTO_UDP as u8),
    (libc::AF_INET6 as u8, libc::IPPROTO_UDP as u8),
];

/// Time left of the pass's [`PASS_DEADLINE`]; `None` once it is spent.
fn left(conn: &dyn DiagSocket) -> Option<Duration> {
    PASS_DEADLINE
        .checked_sub(conn.elapsed())
        .filter(|d| !d.is_zero())
}

/// The netlink messages in one datagram, as `(type, seq, body)`; ends at the
/// first malformed one.
fn messages(buf: &[u8]) -> impl Iterator<Item = (u16, u32, &[u8])> {
    let mut off = 0usize;
    std::iter::from_fn(move || {
        let hdr = buf.get(off..off + 16)?;
        let len = u32::from_ne_bytes(hdr[0..4].try_into().ok()?) as usize;
        let ty = u16::from_ne_bytes(hdr[4..6].try_into().ok()?);
        let seq = u32::from_ne_bytes(hdr[8..12].try_into().ok()?);
        if len < 16 {
            return None;
        }
        let body = buf.get(off + 16..off.checked_add(len)?)?;
        off += (len + 3) & !3; // NLMSG_ALIGN
        Some((ty, seq, body))
    })
}

/// The wanted sockets the dump numbered `seq` lists, read until its end, an
/// error, or the deadline. A reply to an earlier request -- one the deadline
/// or an error cut short -- is skipped by its number.
fn read_dump(
    conn: &mut dyn DiagSocket,
    buf: &mut [u8],
    seq: u32,
    wanted: &HashSet<u32>,
) -> Vec<SockId> {
    let mut found = Vec::new();
    loop {
        let Some(wait) = left(conn) else {
            return found;
        };
        let n = match conn.recv(buf, wait) {
            Ok(0) | Err(_) => return found,
            Ok(n) => n,
        };
        for (ty, s, body) in messages(&buf[..n]) {
            if s != seq {
                continue;
            }
            if ty == NLMSG_DONE || ty == NLMSG_ERROR {
                return found;
            }
            if let Some(id) = parse_diag_msg(body) {
                if wanted.contains(&id.inode) {
                    found.push(id);
                }
            }
        }
    }
}

/// The answer to the destroy numbered `seq`: 0 for done, else the negative
/// errno; `None` when none came by the deadline or the socket failed.
fn read_ack(conn: &mut dyn DiagSocket, buf: &mut [u8], seq: u32) -> Option<i32> {
    loop {
        let n = conn.recv(buf, left(conn)?).ok()?;
        if n == 0 {
            return None;
        }
        for (ty, s, body) in messages(&buf[..n]) {
            if s == seq && ty == NLMSG_ERROR {
                return Some(i32::from_ne_bytes(body.get(0..4)?.try_into().ok()?));
            }
        }
    }
}

/// Destroy every socket of `wanted` (by inode) that the kernel's dumps list,
/// over `conn`. Returns how many it destroyed.
///
/// Every destroy asks for its acknowledgement (`NLM_F_ACK`), so a success is
/// answered at once instead of costing a wait for a reply the kernel never
/// sends; and the whole pass, however many sockets there are, ends by
/// [`PASS_DEADLINE`] (code scanning alert #74). What it leaves undestroyed
/// is still cut off: the quarantine's `connect` and `sendmsg` deny holds.
pub fn destroy_with(conn: &mut dyn DiagSocket, wanted: &HashSet<u32>) -> usize {
    let mut destroyed = 0usize;
    let mut seq = 0u32;
    let mut buf = vec![0u8; 64 * 1024];
    for (family, protocol) in FAMILIES {
        if left(conn).is_none() {
            break;
        }
        seq += 1;
        if conn.send(&dump_request(family, protocol, seq)).is_err() {
            continue;
        }
        for id in read_dump(conn, &mut buf, seq, wanted) {
            if left(conn).is_none() {
                return destroyed;
            }
            seq += 1;
            if conn.send(&destroy_request(&id, protocol, seq)).is_err() {
                continue;
            }
            if read_ack(conn, &mut buf, seq) == Some(0) {
                destroyed += 1;
            }
        }
    }
    destroyed
}

/// The kernel's end of a [`DiagSocket`]: a `NETLINK_SOCK_DIAG` socket.
struct NetlinkDiag {
    fd: std::os::fd::OwnedFd,
    start: Instant,
}

impl NetlinkDiag {
    fn open(start: Instant) -> Result<NetlinkDiag, KernelError> {
        use std::os::fd::FromRawFd;
        // SAFETY: a plain socket(2) call; the fd is adopted below and closed on drop.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_SOCK_DIAG,
            )
        };
        if fd < 0 {
            return Err(KernelError(format!(
                "sock_diag socket: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(NetlinkDiag {
            // SAFETY: fd is a fresh, valid descriptor nothing else owns.
            fd: unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) },
            start,
        })
    }
}

impl DiagSocket for NetlinkDiag {
    fn send(&mut self, msg: &[u8]) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;
        // SAFETY: msg is a valid buffer of msg.len() bytes; an unconnected
        // netlink socket sends to the kernel.
        let n = unsafe { libc::send(self.fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if n as usize != msg.len() {
            return Err(std::io::Error::from(std::io::ErrorKind::WriteZero));
        }
        Ok(())
    }

    fn recv(&mut self, buf: &mut [u8], wait: Duration) -> std::io::Result<usize> {
        use std::os::fd::AsRawFd;
        let mut p = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // Rounded up, so a wait under a millisecond still waits.
        let ms = wait.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
        // SAFETY: one initialised pollfd for a descriptor this owns.
        let ready = unsafe { libc::poll(&mut p, 1, ms) };
        if ready < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if ready == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
        }
        // SAFETY: buf is a valid, writable buffer of buf.len() bytes.
        let n = unsafe {
            libc::recv(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(n as usize)
    }

    fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }
}

/// Destroy every TCP and UDP socket belonging to `pids`, within
/// [`PASS_DEADLINE`] from the first `/proc` read. Returns the count.
///
/// A failure to destroy one socket is not a failure of the freeze: the LSM
/// hooks already deny the cgroup's `connect` and `sendmsg`, so the worst case
/// is one connection that stays open until its peer gives up.
pub fn destroy_for_pids(pids: &[u32]) -> Result<usize, KernelError> {
    if pids.is_empty() {
        return Ok(0);
    }
    let start = Instant::now();
    let wanted = socket_inodes_of(pids, || start.elapsed() < PASS_DEADLINE);
    if wanted.is_empty() {
        return Ok(0);
    }
    let mut conn = NetlinkDiag::open(start)?;
    let n = destroy_with(&mut conn, &wanted);
    if conn.elapsed() >= PASS_DEADLINE {
        eprintln!(
            "sentineld: socket destroy stopped at its {} ms deadline with {n} destroyed; \
             the quarantine's deny holds the rest",
            PASS_DEADLINE.as_millis()
        );
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_inodes_are_parsed_from_fd_targets() {
        assert_eq!(socket_inode("socket:[12345]"), Some(12345));
        assert_eq!(socket_inode("socket:[0]"), Some(0));
        assert_eq!(socket_inode("/dev/null"), None);
        assert_eq!(socket_inode("pipe:[99]"), None);
        assert_eq!(socket_inode("socket:[nope]"), None);
    }

    #[test]
    fn a_dump_request_is_a_well_formed_netlink_message() {
        let msg = dump_request(libc::AF_INET as u8, libc::IPPROTO_TCP as u8, 1);
        // nlmsghdr is 16 bytes, inet_diag_req_v2 is 56; total 72.
        assert_eq!(msg.len(), 72);
        assert_eq!(u32::from_ne_bytes(msg[0..4].try_into().unwrap()), 72);
        assert_eq!(
            u16::from_ne_bytes(msg[4..6].try_into().unwrap()),
            SOCK_DIAG_BY_FAMILY
        );
        let flags = u16::from_ne_bytes(msg[6..8].try_into().unwrap());
        assert!(flags & NLM_F_DUMP != 0, "a dump sets NLM_F_DUMP");
        assert_eq!(msg[16], libc::AF_INET as u8, "sdiag_family");
        assert_eq!(msg[17], libc::IPPROTO_TCP as u8, "sdiag_protocol");
    }

    #[test]
    fn a_destroy_request_targets_one_socket_and_is_not_a_dump() {
        let id = SockId {
            sport: 1234,
            dport: 443,
            src: [10, 0, 2, 15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            dst: [10, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            iface: 0,
            cookie: [7, 9],
            family: libc::AF_INET as u8,
            inode: 4242,
        };
        let msg = destroy_request(&id, libc::IPPROTO_TCP as u8, 2);
        assert_eq!(msg.len(), 72);
        assert_eq!(
            u16::from_ne_bytes(msg[4..6].try_into().unwrap()),
            SOCK_DESTROY
        );
        let flags = u16::from_ne_bytes(msg[6..8].try_into().unwrap());
        assert!(flags & NLM_F_DUMP == 0, "a destroy is not a dump");
        assert!(flags & NLM_F_REQUEST != 0);
        assert!(
            flags & NLM_F_ACK != 0,
            "a destroy asks for its acknowledgement (code scanning alert #74)"
        );
        // inet_diag_req_v2 is family, protocol, ext, pad, then idiag_states,
        // so its sockid starts 8 bytes in -- offset 24 of the message. The
        // ports are the first two fields of the id, big-endian.
        assert_eq!(u16::from_be_bytes(msg[24..26].try_into().unwrap()), 1234);
        assert_eq!(u16::from_be_bytes(msg[26..28].try_into().unwrap()), 443);
    }

    #[test]
    fn a_destroy_request_carries_the_cookie() {
        let id = SockId {
            sport: 1,
            dport: 2,
            src: [0; 16],
            dst: [0; 16],
            iface: 0,
            cookie: [0xAA, 0xBB],
            family: libc::AF_INET as u8,
            inode: 1,
        };
        let msg = destroy_request(&id, libc::IPPROTO_TCP as u8, 1);
        // The cookie is the last 8 bytes of the 48-byte sockid, which runs
        // from offset 24 to 72.
        assert_eq!(u32::from_ne_bytes(msg[64..68].try_into().unwrap()), 0xAA);
        assert_eq!(u32::from_ne_bytes(msg[68..72].try_into().unwrap()), 0xBB);
    }

    #[test]
    fn a_dump_reply_round_trips_through_the_parser() {
        // An inet_diag_msg carries inet_diag_sockid four bytes in, the same
        // layout the request uses: build one and read it back, so encoder and
        // parser stay pinned to the offsets in the kernel header.
        let mut body = vec![libc::AF_INET as u8, 1, 0, 0];
        body.extend_from_slice(&4321u16.to_be_bytes()); // sport
        body.extend_from_slice(&80u16.to_be_bytes()); // dport
        body.extend_from_slice(&[10, 0, 2, 15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // src
        body.extend_from_slice(&[1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // dst
        body.extend_from_slice(&3u32.to_ne_bytes()); // iface
        body.extend_from_slice(&0xC0u32.to_ne_bytes()); // cookie[0]
        body.extend_from_slice(&0xDEu32.to_ne_bytes()); // cookie[1]
        body.extend_from_slice(&0u32.to_ne_bytes()); // expires
        body.extend_from_slice(&0u32.to_ne_bytes()); // rqueue
        body.extend_from_slice(&0u32.to_ne_bytes()); // wqueue
        body.extend_from_slice(&1000u32.to_ne_bytes()); // uid
        body.extend_from_slice(&9999u32.to_ne_bytes()); // inode
        assert_eq!(body.len(), 72);

        let id = parse_diag_msg(&body).expect("parses");
        assert_eq!(id.sport, 4321);
        assert_eq!(id.dport, 80);
        assert_eq!(id.iface, 3);
        assert_eq!(id.cookie, [0xC0, 0xDE]);
        assert_eq!(id.inode, 9999, "the inode is what a quarantine matches on");
        assert!(
            parse_diag_msg(&body[..40]).is_none(),
            "a short body is not a socket"
        );
    }

    #[test]
    fn destroying_no_pids_does_nothing() {
        assert_eq!(destroy_for_pids(&[]).unwrap(), 0);
    }

    /// `inet_diag_msg` for `s`, as a dump reply carries it.
    fn diag_body(s: &SockId) -> Vec<u8> {
        let mut body = vec![s.family, 1, 0, 0];
        body.extend_from_slice(&s.sport.to_be_bytes());
        body.extend_from_slice(&s.dport.to_be_bytes());
        body.extend_from_slice(&s.src);
        body.extend_from_slice(&s.dst);
        body.extend_from_slice(&s.iface.to_ne_bytes());
        body.extend_from_slice(&s.cookie[0].to_ne_bytes());
        body.extend_from_slice(&s.cookie[1].to_ne_bytes());
        for _ in 0..4 {
            body.extend_from_slice(&0u32.to_ne_bytes()); // expires, queues, uid
        }
        body.extend_from_slice(&s.inode.to_ne_bytes());
        body
    }

    /// One netlink message: header, then `body`, padded to 4 bytes.
    fn nlmsg(ty: u16, seq: u32, body: &[u8]) -> Vec<u8> {
        let len = 16 + body.len();
        let mut m = Vec::with_capacity((len + 3) & !3);
        m.extend_from_slice(&(len as u32).to_ne_bytes());
        m.extend_from_slice(&ty.to_ne_bytes());
        m.extend_from_slice(&0u16.to_ne_bytes());
        m.extend_from_slice(&seq.to_ne_bytes());
        m.extend_from_slice(&0u32.to_ne_bytes());
        m.extend_from_slice(body);
        m.resize((len + 3) & !3, 0);
        m
    }

    /// A loopback TCP socket, told apart by its cookie and inode.
    fn loopback(i: u32) -> SockId {
        let mut lo = [0u8; 16];
        lo[..4].copy_from_slice(&[127, 0, 0, 1]);
        SockId {
            sport: 40_000 + i as u16,
            dport: 4444,
            src: lo,
            dst: lo,
            iface: 0,
            cookie: [i, 0],
            family: libc::AF_INET as u8,
            inode: 10_000 + i,
        }
    }

    /// The kernel's end of `NETLINK_SOCK_DIAG`, on a virtual clock. A dump
    /// lists `socks` as TCP. A destroy succeeds -- `refuse` fails it with
    /// `EPERM` -- and, as the kernel does, answers a success only when asked
    /// for an acknowledgement (`NLM_F_ACK`), a failure always; `mute` answers
    /// no destroy at all. Waiting for a datagram that never comes moves the
    /// clock on by the whole wait.
    #[derive(Default)]
    struct FakeDiag {
        socks: Vec<SockId>,
        refuse: bool,
        mute: bool,
        queue: std::collections::VecDeque<Vec<u8>>,
        clock: Duration,
        destroyed: Vec<u32>,
    }

    impl DiagSocket for FakeDiag {
        fn send(&mut self, msg: &[u8]) -> std::io::Result<()> {
            let ty = u16::from_ne_bytes(msg[4..6].try_into().unwrap());
            let flags = u16::from_ne_bytes(msg[6..8].try_into().unwrap());
            let seq = u32::from_ne_bytes(msg[8..12].try_into().unwrap());
            let (family, protocol) = (msg[16], msg[17]);
            match ty {
                SOCK_DIAG_BY_FAMILY => {
                    let mut d = Vec::new();
                    if protocol == libc::IPPROTO_TCP as u8 {
                        for s in self.socks.iter().filter(|s| s.family == family) {
                            d.extend(nlmsg(SOCK_DIAG_BY_FAMILY, seq, &diag_body(s)));
                        }
                    }
                    d.extend(nlmsg(NLMSG_DONE, seq, &0i32.to_ne_bytes()));
                    self.queue.push_back(d);
                }
                SOCK_DESTROY if !self.mute => {
                    let cookie = u32::from_ne_bytes(msg[64..68].try_into().unwrap());
                    let err = if self.refuse {
                        -libc::EPERM
                    } else {
                        let s = self.socks.iter().find(|s| s.cookie[0] == cookie);
                        self.destroyed.push(s.expect("a dumped socket").inode);
                        0
                    };
                    if err != 0 || flags & NLM_F_ACK != 0 {
                        let mut body = err.to_ne_bytes().to_vec();
                        body.extend_from_slice(&msg[..16]);
                        self.queue.push_back(nlmsg(NLMSG_ERROR, seq, &body));
                    }
                }
                _ => {}
            }
            Ok(())
        }

        fn recv(&mut self, buf: &mut [u8], wait: Duration) -> std::io::Result<usize> {
            match self.queue.pop_front() {
                Some(d) => {
                    let n = d.len().min(buf.len());
                    buf[..n].copy_from_slice(&d[..n]);
                    Ok(n)
                }
                None => {
                    self.clock += wait;
                    Err(std::io::ErrorKind::TimedOut.into())
                }
            }
        }

        fn elapsed(&self) -> Duration {
            self.clock
        }
    }

    fn fake_with(n: u32) -> (FakeDiag, HashSet<u32>) {
        let socks: Vec<SockId> = (0..n).map(loopback).collect();
        let wanted = socks.iter().map(|s| s.inode).collect();
        (
            FakeDiag {
                socks,
                ..FakeDiag::default()
            },
            wanted,
        )
    }

    /// Code scanning alert #74: a destroy that succeeded is answered only when
    /// it asked for an acknowledgement. Without one, every socket of a tree
    /// holding hundreds of loopback connections cost a 500 ms wait for a reply
    /// that never came, with the daemon and kernel locks held throughout.
    #[test]
    fn a_pass_over_hundreds_of_sockets_never_waits_on_a_success() {
        let (mut k, wanted) = fake_with(300);
        assert_eq!(destroy_with(&mut k, &wanted), 300);
        assert_eq!(k.destroyed.len(), 300, "every socket was destroyed");
        assert_eq!(
            k.elapsed(),
            Duration::ZERO,
            "the pass waited for replies the kernel never sends"
        );
    }

    /// Code scanning alert #74: however many sockets go unanswered, the whole
    /// pass ends by its deadline -- not 500 ms per socket.
    #[test]
    fn a_pass_the_kernel_stops_answering_ends_by_its_deadline() {
        let (mut k, wanted) = fake_with(300);
        k.mute = true;
        destroy_with(&mut k, &wanted);
        assert!(
            k.elapsed() <= PASS_DEADLINE,
            "the pass took {:?}",
            k.elapsed()
        );
    }

    /// A refused destroy (no `CAP_NET_ADMIN`, a socket gone) is answered at
    /// once, and is not counted.
    #[test]
    fn a_refused_destroy_is_answered_at_once_and_not_counted() {
        let (mut k, wanted) = fake_with(50);
        k.refuse = true;
        assert_eq!(destroy_with(&mut k, &wanted), 0);
        assert_eq!(k.elapsed(), Duration::ZERO);
    }

    /// The real `NETLINK_SOCK_DIAG`: a dump lists this process's own loopback
    /// connection, and its destroy is answered -- done (`CAP_NET_ADMIN`) or
    /// refused (`EPERM`) -- at once, never left to time out. Only that one
    /// socket, by its inode, is ever named.
    #[test]
    fn the_kernel_answers_a_destroy_of_our_own_loopback_socket() {
        use std::os::unix::fs::MetadataExt;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().unwrap();
        let ino = {
            use std::os::fd::AsRawFd;
            let fd = s.as_raw_fd();
            std::fs::metadata(format!("/proc/self/fd/{fd}"))
                .unwrap()
                .ino() as u32
        };
        let wanted = HashSet::from([ino]);
        let mut conn = NetlinkDiag::open(Instant::now()).unwrap();
        let mut buf = vec![0u8; 64 * 1024];
        let tcp = libc::IPPROTO_TCP as u8;
        conn.send(&dump_request(libc::AF_INET as u8, tcp, 1))
            .unwrap();
        let found = read_dump(&mut conn, &mut buf, 1, &wanted);
        if found.is_empty() {
            eprintln!("no inet_diag here: the dump listed nothing");
            return;
        }
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].inode, ino);
        conn.send(&destroy_request(&found[0], tcp, 2)).unwrap();
        let answer = read_ack(&mut conn, &mut buf, 2);
        assert!(
            answer == Some(0) || answer == Some(-libc::EPERM),
            "{answer:?} after {:?}",
            conn.elapsed()
        );
        assert!(conn.elapsed() < PASS_DEADLINE, "{:?}", conn.elapsed());
    }

    /// Only the sockets the pids hold are destroyed.
    #[test]
    fn a_pass_destroys_only_the_wanted_sockets() {
        let (mut k, _) = fake_with(10);
        let wanted: HashSet<u32> = [10_003, 10_007].into();
        assert_eq!(destroy_with(&mut k, &wanted), 2);
        k.destroyed.sort_unstable();
        assert_eq!(k.destroyed, vec![10_003, 10_007]);
    }
}
