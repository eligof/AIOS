//! Reading /proc, behind a trait (spec §7, §17.7).

use std::collections::{HashMap, HashSet};

/// One process as the daemon knows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    pub exe: String,
    pub argv: String,
    pub uid: u32,
    pub unit: String,
    pub cgroup_id: u64,
}

/// Everything the daemon reads out of `/proc`.
pub trait ProcSource: Send {
    /// A full snapshot of one process, or `None` if it is already gone.
    fn read(&self, pid: u32) -> Option<Proc>;
    /// Every pid currently alive (the start-up scan).
    fn pids(&self) -> Vec<u32>;
    /// `LD_PRELOAD` or `LD_AUDIT` naming a library outside `/usr` (`F_ENV_LD`, S5 §3.2).
    fn has_env_ld(&self, pid: u32) -> bool;
    /// fd 0, 1 or 2 is a NETWORK (inet/inet6, TCP or UDP) socket
    /// (`F_STDIO_SOCKET`). AF_UNIX (journald's stream, which systemd hands
    /// to every service), netlink and the like are not. A reverse shell
    /// relayed over a local AF_UNIX socket is out of scope: this fact is
    /// about a shell wired straight to the network.
    fn has_stdio_socket(&self, pid: u32) -> bool;
    /// The canonical form of an absolute path (symlinks and `..` resolved),
    /// or `None` if it cannot be resolved (gone, unreadable). Exec rules
    /// match on this, so `/bin/sh` and `/usr/bin/../bin/bash` cannot dodge a
    /// rule written for `/usr/bin/bash`.
    fn canonical_path(&self, _path: &str) -> Option<String> {
        None
    }
    /// The process's current directory (`/proc/<pid>/cwd`), best effort:
    /// `None` when the process is gone or unreadable.
    fn cwd(&self, _pid: u32) -> Option<String> {
        None
    }
}

/// The cgroup v2 (unified-hierarchy) line out of the full contents of
/// `/proc/<pid>/cgroup` -- the one line starting `0::`. This project is
/// cgroup-v2-only by design (`sentinel-ebpf`'s `guard.rs` keys off
/// `bpf_get_current_cgroup_id()`'s v2 id). On a hybrid host that still has
/// legacy v1 controllers mounted, earlier lines look like
/// `7:memory:/user.slice`: no `::` in them at all. Blindly taking the
/// first line (rather than picking out the `0::` one) would hand a v1
/// line to `rsplit("::")`, which returns the whole line unchanged -- a
/// bogus path that silently resolves to nothing. Returns `""` when there
/// is no `0::` line (not a cgroup v2 host, or the file was empty):
/// callers must treat that as "unknown", not fall back to the root path.
pub fn cgroup_v2_line(contents: &str) -> &str {
    contents
        .lines()
        .find(|l| l.starts_with("0::"))
        .unwrap_or("")
}

/// The systemd unit is the last unit-like component of the cgroup v2 path,
/// read out of the full contents of `/proc/<pid>/cgroup`.
pub fn unit_from_cgroup(contents: &str) -> String {
    let path = cgroup_v2_line(contents).strip_prefix("0::").unwrap_or("");
    path.rsplit('/')
        .find(|c| {
            c.ends_with(".service")
                || c.ends_with(".scope")
                || c.ends_with(".slice")
                || c.ends_with(".socket")
                || c.ends_with(".mount")
        })
        .unwrap_or("")
        .to_string()
}

/// `/proc/<pid>/cmdline` is NUL-separated; join with spaces.
///
/// Known lossy edge case, left as-is: a NUL or empty `argv[0]` (a known
/// process-identity-spoofing trick) collapses indistinguishably into
/// whatever argv would look like without it, since empty elements are
/// filtered out below. Acceptable here because `argv` is a display and
/// glob-match string, not an identity field -- `Proc.exe` carries that.
pub fn argv_from_cmdline(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw)
        .split('\0')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The libraries an environment asks the dynamic loader to load into the
/// process (S5 §3.2): every entry of `LD_PRELOAD=` (separated by spaces or
/// colons) and of `LD_AUDIT=` (colons), in order. The variable is matched
/// at the start of a NUL-separated entry only.
pub fn ld_libraries(env: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for e in env.split(|b| *b == 0) {
        let (val, seps): (&[u8], &[u8]) = if let Some(v) = e.strip_prefix(b"LD_PRELOAD=") {
            (v, b" :")
        } else if let Some(v) = e.strip_prefix(b"LD_AUDIT=") {
            (v, b":")
        } else {
            continue;
        };
        out.extend(
            val.split(|b| seps.contains(b))
                .filter(|l| !l.is_empty())
                .map(|l| String::from_utf8_lossy(l).into_owned()),
        );
    }
    out
}

/// `LD_LIBRARY_PATH`'s directories, if the environment sets it; an empty
/// entry is the current directory.
fn ld_library_path(env: &[u8]) -> Option<Vec<String>> {
    env.split(|b| *b == 0)
        .find_map(|e| e.strip_prefix(b"LD_LIBRARY_PATH="))
        .map(|v| {
            v.split(|b| *b == b':' || *b == b';')
                .map(|d| String::from_utf8_lossy(d).into_owned())
                .collect()
        })
}

/// Is `p` an absolute path under `/usr/` once `.` and `..` are resolved
/// lexically (the generation's read-only `/usr`: nothing can be planted
/// there)?
fn under_usr(p: &str) -> bool {
    if !p.starts_with('/') {
        return false;
    }
    let mut parts: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    parts.len() >= 2 && parts[0] == "usr"
}

/// Does an environment make the dynamic loader load a library from outside
/// `/usr` (S5 §3.2, `env_ld`)? A name with a `/` does unless it is under
/// `/usr/` (a relative or `$ORIGIN` name does); a bare name is searched
/// for, so it does when an `LD_LIBRARY_PATH` directory lies outside `/usr`.
/// `LD_LIBRARY_PATH` alone loads nothing. fakeroot, gamemode and MangoHud
/// preload from `/usr`: quiet. The input is any NUL-separated environment
/// block: `/proc/<pid>/environ`'s first 4 KiB today, the exec-commit
/// record's window once that lands (S5 §3.2).
pub fn ld_outside_usr(env: &[u8]) -> bool {
    let libs = ld_libraries(env);
    if libs.is_empty() {
        return false;
    }
    let search_outside =
        ld_library_path(env).is_some_and(|dirs| dirs.iter().any(|d| !under_usr(&format!("{d}/x"))));
    libs.iter().any(|l| {
        if l.contains('/') {
            !under_usr(l)
        } else {
            search_outside
        }
    })
}

/// The slice of `raw` to hand to [`ld_outside_usr`] for the "first 4 KiB
/// of environ" scan the spec describes (§4). A raw byte-offset cut at
/// `window` would slice straight through whichever entry happens to sit
/// on the boundary, e.g. turning a real `LD_PRELOAD=/tmp/evil.so` into a
/// truncated `LD_PRELOA` with no `=` -- a false negative on exactly the
/// thing this flag exists to catch. Instead: include every COMPLETE
/// entry that STARTS before `window` (even one that extends past it),
/// and exclude any entry that starts at or after `window`. If the naive
/// `window`-byte prefix contains no `\0` at all, there is not even one
/// entry boundary to trust, so the result is empty.
pub fn environ_window(raw: &[u8], window: usize) -> &[u8] {
    let cap = raw.len().min(window);
    if !raw[..cap].contains(&0) {
        return &[];
    }
    let mut end = 0usize;
    let mut next_start = 0usize;
    for entry in raw.split(|&b| b == 0) {
        if next_start >= window {
            break;
        }
        end = next_start + entry.len();
        next_start = end + 1;
    }
    &raw[..end.min(raw.len())]
}

/// The real `/proc`.
#[derive(Default)]
pub struct RealProc;

impl RealProc {
    fn read_bytes(pid: u32, what: &str) -> Option<Vec<u8>> {
        std::fs::read(format!("/proc/{pid}/{what}")).ok()
    }
}

impl ProcSource for RealProc {
    fn read(&self, pid: u32) -> Option<Proc> {
        use std::os::unix::fs::MetadataExt;
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let mut ppid = 0u32;
        let mut uid = 0u32;
        for line in status.lines() {
            if let Some(v) = line.strip_prefix("PPid:") {
                ppid = v.trim().parse().unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("Uid:") {
                // "Uid:\treal\teffective\tsaved\tfs"
                uid = v
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
            }
        }
        let cgroup_file =
            std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
        let unit = unit_from_cgroup(&cgroup_file);
        // The cgroup id is the inode of the cgroup directory, which is what
        // bpf_get_current_cgroup_id() returns on the kernel side -- but
        // only for the cgroup v2 (unified-hierarchy) line. `cgroup_v2_line`
        // is what finds that line rather than just taking the first one.
        let v2_line = cgroup_v2_line(&cgroup_file);
        let cgroup_id = if v2_line.is_empty() {
            // Not a cgroup v2 host (or /proc/<pid>/cgroup was unreadable):
            // there is no unified-hierarchy path to resolve, and the eBPF
            // side only ever reports a v2 id, so there is nothing to
            // compare against. This 0 is a deliberate "unknown", not an
            // accidental fallback from a bad path string.
            0
        } else {
            let rel = v2_line.strip_prefix("0::").unwrap_or("/");
            std::fs::metadata(format!("/sys/fs/cgroup{rel}"))
                .map(|m| m.ino())
                .unwrap_or(0)
        };
        Some(Proc {
            pid,
            ppid,
            exe: std::fs::read_link(format!("/proc/{pid}/exe"))
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            argv: argv_from_cmdline(&Self::read_bytes(pid, "cmdline").unwrap_or_default()),
            uid,
            unit,
            cgroup_id,
        })
    }

    fn pids(&self) -> Vec<u32> {
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir("/proc") {
            for ent in rd.flatten() {
                if let Ok(pid) = ent.file_name().to_string_lossy().parse::<u32>() {
                    out.push(pid);
                }
            }
        }
        out.sort_unstable();
        out
    }

    fn has_env_ld(&self, pid: u32) -> bool {
        // Only the first 4 KiB, as the spec's env_ld flag describes (§4);
        // `environ_window` keeps that bound without chopping an entry
        // that straddles it.
        match Self::read_bytes(pid, "environ") {
            Some(raw) => ld_outside_usr(environ_window(&raw, 4096)),
            None => false,
        }
    }

    fn cwd(&self, pid: u32) -> Option<String> {
        std::fs::read_link(format!("/proc/{pid}/cwd"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }

    fn canonical_path(&self, path: &str) -> Option<String> {
        std::fs::canonicalize(path)
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }

    fn has_stdio_socket(&self, pid: u32) -> bool {
        let inodes: HashSet<u64> = (0..3)
            .filter_map(|fd| std::fs::read_link(format!("/proc/{pid}/fd/{fd}")).ok())
            .filter_map(|t| socket_inode(&t.to_string_lossy()))
            .collect();
        if inodes.is_empty() {
            return false;
        }
        // The pid's own network namespace tables, not ours.
        ["tcp", "tcp6", "udp", "udp6"].iter().any(|t| {
            std::fs::read_to_string(format!("/proc/{pid}/net/{t}"))
                .map(|text| inet_inodes(&text).iter().any(|i| inodes.contains(i)))
                .unwrap_or(false)
        })
    }
}

/// The inode out of an fd symlink target such as `socket:[21577]`.
/// Anything else (`/dev/null`, `pipe:[..]`, `anon_inode:..`) is `None`.
pub fn socket_inode(target: &str) -> Option<u64> {
    target
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// The socket inodes listed in a `/proc/net/{tcp,tcp6,udp,udp6}` table.
/// The first line is a header; `inode` is the 10th whitespace-separated
/// column (`sl local rem st tx:rx tr:when retrnsmt uid timeout inode ..`).
/// Malformed lines are skipped.
pub fn inet_inodes(table_text: &str) -> HashSet<u64> {
    table_text
        .lines()
        .skip(1)
        .filter_map(|l| l.split_whitespace().nth(9)?.parse().ok())
        .collect()
}

/// A `ProcSource` built from literals, for tests.
#[derive(Default)]
pub struct FakeProc {
    pub procs: HashMap<u32, Proc>,
    pub env_ld: HashSet<u32>,
    pub stdio_socket: HashSet<u32>,
    /// Spelling -> canonical path, for `canonical_path`.
    pub canonical: HashMap<String, String>,
    /// pid -> current directory, for `cwd`.
    pub cwds: HashMap<u32, String>,
}

impl FakeProc {
    pub fn add(&mut self, p: Proc) {
        self.procs.insert(p.pid, p);
    }
}

impl ProcSource for FakeProc {
    fn read(&self, pid: u32) -> Option<Proc> {
        self.procs.get(&pid).cloned()
    }
    fn pids(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self.procs.keys().copied().collect();
        v.sort_unstable();
        v
    }
    fn has_env_ld(&self, pid: u32) -> bool {
        self.env_ld.contains(&pid)
    }
    fn has_stdio_socket(&self, pid: u32) -> bool {
        self.stdio_socket.contains(&pid)
    }
    fn canonical_path(&self, path: &str) -> Option<String> {
        self.canonical.get(path).cloned()
    }
    fn cwd(&self, pid: u32) -> Option<String> {
        self.cwds.get(&pid).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_is_the_last_unit_like_component() {
        assert_eq!(
            unit_from_cgroup("0::/user.slice/user-1000.slice/session-2.scope"),
            "session-2.scope"
        );
        assert_eq!(
            unit_from_cgroup("0::/system.slice/sshd.service"),
            "sshd.service"
        );
        assert_eq!(
            unit_from_cgroup("0::/system.slice/system-getty.slice/getty@tty1.service"),
            "getty@tty1.service"
        );
        assert_eq!(unit_from_cgroup("0::/"), "");
        assert_eq!(unit_from_cgroup(""), "");
    }

    #[test]
    fn argv_joins_nul_separated_cmdline() {
        assert_eq!(argv_from_cmdline(b"bash\0-i\0"), "bash -i");
        assert_eq!(argv_from_cmdline(b"/usr/bin/true\0"), "/usr/bin/true");
        assert_eq!(argv_from_cmdline(b""), "");
    }

    #[test]
    fn a_preload_or_audit_library_outside_usr_is_env_ld() {
        assert!(ld_outside_usr(b"PATH=/usr/bin\0LD_PRELOAD=/tmp/x.so\0"));
        assert!(ld_outside_usr(b"LD_AUDIT=/home/u/a.so\0"));
        assert!(
            ld_outside_usr(b"LD_PRELOAD=/usr/lib/a.so /tmp/b.so\0"),
            "the second"
        );
        assert!(
            ld_outside_usr(b"LD_PRELOAD=/usr/lib/a.so:./b.so\0"),
            "relative"
        );
        assert!(ld_outside_usr(b"LD_PRELOAD=$ORIGIN/x.so\0"));
        assert!(
            ld_outside_usr(b"LD_PRELOAD=/usr/../tmp/x.so\0"),
            "resolved lexically"
        );
        assert!(
            ld_outside_usr(b"LD_LIBRARY_PATH=/tmp/l\0LD_PRELOAD=libx.so\0"),
            "a bare name searched for outside /usr"
        );
    }

    #[test]
    fn what_fakeroot_gamemode_and_mangohud_set_is_quiet() {
        assert!(!ld_outside_usr(
            b"LD_LIBRARY_PATH=/usr/lib/libfakeroot:/usr/lib64/libfakeroot\0LD_PRELOAD=libfakeroot.so\0"
        ));
        assert!(!ld_outside_usr(b"LD_PRELOAD=libgamemodeauto.so.0\0"));
        assert!(!ld_outside_usr(
            b"LD_PRELOAD=/usr/$LIB/mangohud/libMangoHud_shim.so\0"
        ));
        assert!(
            !ld_outside_usr(b"LD_LIBRARY_PATH=/tmp\0"),
            "a search path alone loads nothing"
        );
        assert!(!ld_outside_usr(b"PATH=/usr/bin\0HOME=/root\0"));
        // The variable name, at the start of an entry, never inside a value.
        assert!(!ld_outside_usr(b"NOTE=see LD_PRELOAD=/tmp/x docs\0"));
        assert!(!ld_outside_usr(b"MY_LD_PRELOAD=/tmp/x.so\0"));
    }

    #[test]
    fn the_libraries_are_split_as_the_loader_splits_them() {
        assert_eq!(
            ld_libraries(b"LD_PRELOAD=a.so b.so:c.so\0LD_AUDIT=d.so:e.so\0X=1\0"),
            vec!["a.so", "b.so", "c.so", "d.so", "e.so"]
        );
        assert!(ld_libraries(b"LD_PRELOAD=\0").is_empty());
    }

    #[test]
    fn fake_proc_answers_every_field() {
        let mut p = FakeProc::default();
        p.add(Proc {
            pid: 4242,
            ppid: 4100,
            exe: "/usr/bin/bash".to_string(),
            argv: "bash -i".to_string(),
            uid: 1000,
            unit: "session-2.scope".to_string(),
            cgroup_id: 77,
        });
        assert_eq!(p.read(4242).unwrap().exe, "/usr/bin/bash");
        assert!(p.read(9999).is_none());
        assert_eq!(p.pids(), vec![4242]);
    }

    #[test]
    fn fake_proc_reports_the_configured_facts() {
        let mut p = FakeProc::default();
        p.env_ld.insert(7);
        p.stdio_socket.insert(7);
        assert!(p.has_env_ld(7));
        assert!(p.has_stdio_socket(7));
        assert!(!p.has_env_ld(8));
        assert!(!p.has_stdio_socket(8));
    }

    #[test]
    fn real_proc_reads_this_process() {
        let me = std::process::id();
        let p = RealProc.read(me).expect("own /proc entry");
        assert_eq!(p.pid, me);
        assert!(!p.exe.is_empty(), "exe should resolve for the test binary");
        assert!(RealProc.pids().contains(&me));
    }

    // Review finding 1: a hard byte cut at the window boundary can chop a
    // genuine LD_PRELOAD entry in half, producing a false negative. Pin
    // that it survives intact when it straddles the boundary: a filler
    // entry ending at offset 4090, then the real entry running from 4091
    // to past 4096.
    #[test]
    fn environ_window_completes_an_entry_that_straddles_the_boundary() {
        let mut raw = vec![b'A'; 4090];
        raw.push(0); // filler entry ends at offset 4090
        raw.extend_from_slice(b"LD_PRELOAD=/tmp/evil.so"); // starts at 4091
        raw.push(0);
        assert!(
            ld_outside_usr(environ_window(&raw, 4096)),
            "an entry starting before the window must be seen in full, even past it"
        );
    }

    // Complement of the above: an entry that begins entirely after the
    // window must stay out of scope, since the spec deliberately bounds
    // the scan to the first 4 KiB.
    #[test]
    fn environ_window_excludes_an_entry_that_starts_after_the_boundary() {
        let mut raw = vec![b'A'; 4090];
        raw.push(0); // filler #1 ends at offset 4090
        raw.extend_from_slice(&[b'B'; 10]); // filler #2: 4091..4101
        raw.push(0); // filler #2 ends at offset 4101
        raw.extend_from_slice(b"LD_PRELOAD=/tmp/x.so"); // starts at 4102
        raw.push(0);
        assert!(
            !ld_outside_usr(environ_window(&raw, 4096)),
            "an entry starting at or after the window must not be seen at all"
        );
    }

    // Review finding 2: a hybrid host's legacy v1 cgroup lines
    // (`N:controller:path`) have no "::" at all. Taking the first line
    // blindly would feed one of those to the v2 path logic; selecting the
    // "0::" line explicitly must skip them and find the unified line
    // wherever it sits.
    #[test]
    fn cgroup_v2_line_skips_legacy_v1_lines() {
        let body = "12:pids:/user.slice\n\
                     7:memory:/user.slice/user-1000.slice\n\
                     0::/user.slice/user-1000.slice/session-2.scope\n";
        assert_eq!(
            cgroup_v2_line(body),
            "0::/user.slice/user-1000.slice/session-2.scope"
        );
        assert_eq!(unit_from_cgroup(body), "session-2.scope");
    }

    #[test]
    fn cgroup_v2_line_is_empty_when_there_is_no_unified_hierarchy_line() {
        assert_eq!(
            cgroup_v2_line("12:pids:/user.slice\n7:memory:/user.slice\n"),
            ""
        );
        assert_eq!(unit_from_cgroup("12:pids:/user.slice\n"), "");
    }

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 010B4D0A:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 21577 1 0000000000000000 100 0 0 10 5
   1: 0100007F:8427 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 59712 1 0000000000000000 100 0 0 10 0
";
    const TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 01C7062A003197724B0294DBB3E31BBC:E732 D04C0120002A00BC00000000DA010000:01BB 01 00000000:00000000 02:00000FAD 00000000  1000        0 2636916 2 0000000000000000 21 4 0 10 -1
";

    #[test]
    fn inet_inodes_reads_the_inode_column_of_tcp_and_tcp6() {
        assert_eq!(inet_inodes(TCP), HashSet::from([21577, 59712]));
        assert_eq!(inet_inodes(TCP6), HashSet::from([2636916]));
    }

    #[test]
    fn inet_inodes_skips_the_header_and_junk() {
        assert!(inet_inodes("").is_empty());
        assert!(inet_inodes("  sl  local_address rem_address st\n").is_empty());
        assert!(inet_inodes("hdr\n   0: short line\n").is_empty());
    }

    #[test]
    fn socket_inode_parses_only_socket_targets() {
        assert_eq!(socket_inode("socket:[21577]"), Some(21577));
        assert_eq!(socket_inode("pipe:[21577]"), None);
        assert_eq!(socket_inode("/dev/null"), None);
        assert_eq!(socket_inode("socket:[x]"), None);
        assert_eq!(socket_inode("socket:[12"), None);
    }

    #[test]
    fn an_af_unix_stdio_socket_is_not_in_the_inet_tables() {
        // journald's stream: a socket inode that no tcp/udp table lists.
        let unix_inode = socket_inode("socket:[88888]").unwrap();
        assert!(!inet_inodes(TCP).contains(&unix_inode));
        assert!(!inet_inodes(TCP6).contains(&unix_inode));
        let tcp_inode = socket_inode("socket:[59712]").unwrap();
        assert!(inet_inodes(TCP).contains(&tcp_inode));
    }

    #[test]
    fn real_proc_canonicalizes_symlinked_and_dotdot_spellings() {
        let dir = std::env::temp_dir().join(format!("sentineld-canon-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("usr/bin")).unwrap();
        std::fs::write(dir.join("usr/bin/bash"), b"").unwrap();
        std::os::unix::fs::symlink("bash", dir.join("usr/bin/sh")).unwrap();
        std::os::unix::fs::symlink("usr/bin", dir.join("bin")).unwrap();
        let real = std::fs::canonicalize(&dir).unwrap();
        let want = real.join("usr/bin/bash").to_string_lossy().into_owned();
        for spelling in ["bin/sh", "bin/bash", "usr/bin/../bin/bash", "usr/bin/sh"] {
            let got = RealProc.canonical_path(&dir.join(spelling).to_string_lossy());
            assert_eq!(got.as_deref(), Some(want.as_str()), "{spelling}");
        }
        assert_eq!(RealProc.canonical_path("/nonexistent/sentineld/x"), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn real_proc_reads_its_own_cwd() {
        let want = std::env::current_dir().unwrap();
        assert_eq!(
            RealProc.cwd(std::process::id()).as_deref(),
            Some(want.to_string_lossy().as_ref())
        );
        assert_eq!(RealProc.cwd(u32::MAX), None);
    }

    #[test]
    fn real_proc_stdio_socket_is_false_for_a_plain_process() {
        // The test harness's own stdio is a pipe or a tty, never an inet socket.
        assert!(!RealProc.has_stdio_socket(std::process::id()));
    }

    #[test]
    fn real_proc_env_ld_is_the_narrowed_fact() {
        // Today's exec event reads /proc/<pid>/environ (S5 §3.2): a preload
        // outside /usr is env_ld, one under /usr or a search path alone is
        // not. The loader skips a library it cannot find; sleep runs on.
        // A cleared environment keeps the variable inside the 4 KiB window.
        let env_ld = |k: &str, v: &str| {
            let mut c = std::process::Command::new("/usr/bin/sleep")
                .arg("5")
                .env_clear()
                .env(k, v)
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            // spawn returns once the exec began, before the new image's
            // environment is in place (the race S5 §3.2's commit event
            // removes): wait until /proc shows it.
            for _ in 0..200 {
                if RealProc::read_bytes(c.id(), "environ").is_some_and(|e| !e.is_empty()) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let got = RealProc.has_env_ld(c.id());
            let _ = c.kill();
            let _ = c.wait();
            got
        };
        assert!(env_ld("LD_PRELOAD", "/nonexistent/x.so"));
        assert!(!env_ld("LD_PRELOAD", "/usr/lib/nonexistent-x.so"));
        assert!(!env_ld("LD_LIBRARY_PATH", "/tmp"));
    }
}
