//! Fixed-size events on the ring buffer (§4), shared by the kernel programs and
//! the userspace reader. `repr(C)`, POD, no padding surprises (asserted below).

use crate::facts::NGROUPS;

pub const EXE_LEN: usize = 256;
pub const ARGV_LEN: usize = 256;
pub const PATH_LEN: usize = 256;
pub const NAME_LEN: usize = 64;

/// Kernel verdict carried on the event. User space derives the full outcome.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KVerdict {
    None = 0,
    Denied = 1,
    WouldDeny = 2,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EventHeader {
    pub kind: u8,     // EventKind discriminant
    pub kverdict: u8, // KVerdict
    /// `GuardReason` when the self-guard refused this (or, for `Mount`,
    /// reported it); 0 for every other event (S5 §1).
    pub guard: u8,
    pub _pad0: u8,
    pub matched_rule: i32, // index of the matched kernel rule, -1 if none
    pub pid: u32,          // tgid (userspace pid)
    pub tid: u32,          // kernel pid (thread id)
    pub ppid: u32,
    pub uid: u32, // real uid
    pub euid: u32,
    pub _pad1: u32,
    pub cgroup_id: u64,
    pub ts_ns: u64, // bpf_ktime_get_ns
    pub facts: [u32; NGROUPS],
    pub _pad2: u32, // pad header to an 8-byte multiple (80 bytes)
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ExecPayload {
    pub exe: [u8; EXE_LEN],
    pub argv: [u8; ARGV_LEN],
    pub exe_len: u16,
    pub argv_len: u16,
    pub mnt_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NetPayload {
    pub family: u16,
    pub proto: u16,
    pub addr: [u8; 16],
    pub port: u16,
    pub _pad: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenPayload {
    pub path: [u8; PATH_LEN],
    pub path_len: u16,
    pub dev_class: u8, // 0 none,1 camera,2 mic,3 input,4 uinput,5 hidraw
    pub _pad: u8,
    pub mode: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PtracePayload {
    pub target_pid: u32,
    pub target_uid: u32,
    pub mode: u32,
    pub _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProcPayload {
    // fork / exit
    pub child_pid: u32,
    pub exit_code: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ModulePayload {
    pub name: [u8; NAME_LEN],
    pub read_id: u32,
    pub _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BpfPayload {
    pub cmd: u32,
    pub prog_type: u32,
    /// The object a `*_GET_FD_BY_ID` command, or a backstop hook, asked for
    /// (S5 §1.2); 0 otherwise.
    pub id: u32,
    pub _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SignalPayload {
    pub target_pid: u32,
    pub sig: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MemfdPayload {
    pub name: [u8; NAME_LEN],
    pub flags: u32,
    pub _pad: u32,
}

/// Fixed-size payload union; the reader switches on `hdr.kind`.
#[repr(C)]
#[derive(Clone, Copy)]
pub union EventPayload {
    pub exec: ExecPayload,
    pub net: NetPayload,
    pub open: OpenPayload,
    pub ptrace: PtracePayload,
    pub proc_: ProcPayload,
    pub module: ModulePayload,
    pub bpf: BpfPayload,
    pub signal: SignalPayload,
    pub memfd: MemfdPayload,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RawEvent {
    pub hdr: EventHeader,
    pub payload: EventPayload,
}

// ---- map value types (shared so the loader fills them identically) ----

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct CidrEntry {
    pub addr: [u8; 16],
    pub prefix: u8,
    pub family: u8,
    pub slot: u8,
    pub used: u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PortRange {
    pub lo: u16,
    pub hi: u16,
    pub slot: u8,
    pub used: u8,
    pub _pad: [u8; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KConfig {
    pub lockdown_after_ns: u64,
    /// The daemon's tgid, for protection only -- never for trust, which is
    /// the TRUST mark (S5 §1.1): writes to its `oom_score_adj`/`oom_adj` and
    /// perf events aimed at its threads are refused to unmarked tasks. A
    /// trust-mark lookup needs a trusted task pointer, and the task a procfs
    /// inode or a perf event names is not one. 0 = not set.
    pub daemon_tgid: u32,
    pub flags: u32,
    /// mnt_id of the read-only /usr mount (lockdown allows exec only from it).
    pub usr_mnt_id: u32,
    /// nsfs inode of the daemon's mount namespace -- PID 1's (S5 §1.2): a
    /// mount moved within it may carry the pins' bpffs away. 0 = not set.
    pub mnt_ns_inum: u32,
}

/// Identity of a self-guarded directory: the id of the mount that holds it and
/// its inode number there. An inode number alone names a different object on
/// every filesystem (and every btrfs subvolume), so it cannot be the key.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardKey {
    pub mnt_id: u32,
    pub _pad: u32,
    pub ino: u64,
}

/// `statx` mask bits `GuardKey::from_statx` needs (stable kernel ABI values).
pub const STATX_INO: u32 = 0x0000_0100;
pub const STATX_MNT_ID: u32 = 0x0000_1000;

impl GuardKey {
    pub const fn new(mnt_id: u32, ino: u64) -> GuardKey {
        GuardKey {
            mnt_id,
            _pad: 0,
            ino,
        }
    }

    /// Build the key from the fields of a `statx` result. `None` when the
    /// kernel did not report both the inode number and the mount id (an old
    /// kernel clears the bit instead of failing).
    pub const fn from_statx(stx_mask: u32, stx_mnt_id: u64, stx_ino: u64) -> Option<GuardKey> {
        if stx_mask & (STATX_INO | STATX_MNT_ID) != (STATX_INO | STATX_MNT_ID) {
            return None;
        }
        Some(GuardKey::new(stx_mnt_id as u32, stx_ino))
    }
}

/// Filesystem identity of a file (S5 §1.1): stable across mount namespaces
/// and bind mounts, which a mount id is not. `dev` is the device the inode
/// numbers belong to, in the kernel's `s_dev` encoding (`major << 20 |
/// minor`): on btrfs the subvolume's anonymous device
/// (`BTRFS_I(inode)->root->anon_dev`, what `statx` reports as `stx_dev`),
/// elsewhere the superblock's `s_dev`. On btrfs `id` is the subvolume id
/// (every subvolume restarts inode numbers); elsewhere it repeats `dev`. A
/// subvolume id alone is no identity — every btrfs filesystem has subvolume 5
/// and gives inode 257 to its first file — so equality takes every field. The
/// struct has no padding: the kernel compares and hashes it byte for byte.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileId {
    pub kind: u32,
    pub dev: u32,
    pub id: u64,
    pub ino: u64,
}

/// `FileId.kind`: `id` is a btrfs subvolume id (`BTRFS_I(inode)->root->root_key.objectid`,
/// `statx` `stx_subvol`).
pub const FILE_ID_BTRFS: u32 = 1;
/// `FileId.kind`: `id` is `inode->i_sb->s_dev` (`statx` `MKDEV(stx_dev_major, stx_dev_minor)`).
pub const FILE_ID_DEV: u32 = 2;
/// `super_block.s_magic` / `statfs.f_type` of btrfs.
pub const BTRFS_SUPER_MAGIC: u64 = 0x9123_683E;
/// `statx` mask bit for `stx_subvol` (kernel 6.10 and later).
pub const STATX_SUBVOL: u32 = 0x0000_8000;

impl FileId {
    /// No identity: `kind == 0` never equals a real file's.
    pub const NONE: FileId = FileId {
        kind: 0,
        dev: 0,
        id: 0,
        ino: 0,
    };

    /// A btrfs file: the subvolume's device (`stx_dev`), its id and the inode.
    pub const fn btrfs(dev_major: u32, dev_minor: u32, subvol: u64, ino: u64) -> FileId {
        FileId {
            kind: FILE_ID_BTRFS,
            dev: FileId::kernel_dev(dev_major, dev_minor) as u32,
            id: subvol,
            ino,
        }
    }

    pub const fn dev(major: u32, minor: u32, ino: u64) -> FileId {
        FileId {
            kind: FILE_ID_DEV,
            dev: FileId::kernel_dev(major, minor) as u32,
            id: FileId::kernel_dev(major, minor),
            ino,
        }
    }

    /// The kernel's `MKDEV(major, minor)`: `major << 20 | minor`.
    pub const fn kernel_dev(major: u32, minor: u32) -> u64 {
        ((major as u64) << 20) | minor as u64
    }

    /// The identity `statfs` and `statx` describe. `None` when `statx` did
    /// not report what the kind needs (an inode number always; on btrfs the
    /// subvolume id, which kernels before 6.10 do not return).
    pub const fn from_statx(
        fs_magic: u64,
        stx_mask: u32,
        stx_subvol: u64,
        dev_major: u32,
        dev_minor: u32,
        stx_ino: u64,
    ) -> Option<FileId> {
        if stx_mask & STATX_INO == 0 {
            return None;
        }
        if fs_magic == BTRFS_SUPER_MAGIC {
            if stx_mask & STATX_SUBVOL == 0 {
                return None;
            }
            return Some(FileId::btrfs(dev_major, dev_minor, stx_subvol, stx_ino));
        }
        Some(FileId::dev(dev_major, dev_minor, stx_ino))
    }

    pub const fn is_set(&self) -> bool {
        self.kind != 0
    }
}

/// `TRUST` task-storage value bits (S5 §1.1, §1.3): set at exec commit for
/// the image that earns them, copied to children, cleared by any other exec.
pub const MARK_DAEMON: u32 = 1 << 0;
pub const MARK_LOADER: u32 = 1 << 1;

/// `GUARDED_SYSFILES` value bits (S5 §1.2), by the file's `FileId`.
/// A kernel interface that kills processes outside task_kill: write-opens
/// refused.
pub const SYSFILE_KILL_SWITCH: u32 = 1 << 0;
/// `/etc`: no `ld.so.preload`, `ld.so.cache` or `systemd` made, written,
/// linked or renamed into it.
pub const SYSFILE_ETC: u32 = 1 << 1;
/// An existing file PID 1 reads on a re-exec -- `ld.so.preload`,
/// `ld.so.cache`, `system.conf`, a `system.conf.d` entry -- through any
/// hardlink: write-opens refused.
pub const SYSFILE_LOADER: u32 = 1 << 2;
/// `/etc/systemd` or `/run/systemd`: no `system.conf` or `system.conf.d`
/// made, written, linked or renamed into it.
pub const SYSFILE_SYSTEMD: u32 = 1 << 3;
/// A `system.conf.d` directory: nothing made, written, linked or renamed
/// into it (a drop-in can set `ManagerEnvironment=LD_PRELOAD=`).
pub const SYSFILE_CONFD: u32 = 1 << 4;
/// `/run`: no `systemd` made in it (before PID 1 makes its own).
pub const SYSFILE_RUN: u32 = 1 << 5;
/// A directory above: itself not renamed, replaced or mounted over.
pub const SYSFILE_KEEP: u32 = 1 << 6;
/// `/usr`: nothing mounted on it or anywhere under it where PID 1 would see
/// it -- `/usr/lib/systemd/systemd`, its libraries and systemd-shutdown are
/// what PID 1 runs when it starts again.
pub const SYSFILE_USR: u32 = 1 << 7;
/// Capacity of `GUARDED_SYSFILES`.
pub const MAX_GUARDED_SYSFILES: usize = 128;
/// Name classes the guard reads from a dentry: `ld.so.preload` or
/// `ld.so.cache`; `system.conf` or `system.conf.d`; `systemd`.
pub const NAME_LD: u32 = 1 << 0;
pub const NAME_SYSCONF: u32 = 1 << 1;
pub const NAME_SYSTEMD: u32 = 1 << 2;
/// `nextroot`: `/run/nextroot` is the root a soft-reboot switches to.
pub const NAME_NEXTROOT: u32 = 1 << 3;

/// Is a name of class `class` (`NAME_*`) in a directory with `SYSFILE_*`
/// bits `dir` one of PID 1's loader or manager files?
pub const fn guarded_name(dir: u32, class: u32) -> bool {
    dir & SYSFILE_CONFD != 0
        || (dir & SYSFILE_ETC != 0 && class & (NAME_LD | NAME_SYSTEMD) != 0)
        || (dir & SYSFILE_SYSTEMD != 0 && class & NAME_SYSCONF != 0)
        || (dir & SYSFILE_RUN != 0 && class & (NAME_SYSTEMD | NAME_NEXTROOT) != 0)
}

/// `GUARDED_BPF` key kinds (S5 §1.2): each kind is its own id space.
pub const BPF_KIND_MAP: u32 = 1;
pub const BPF_KIND_PROG: u32 = 2;
pub const BPF_KIND_LINK: u32 = 3;
/// A mount (by its unique, never reused id) whose unmount or move would take
/// the pins' bpffs with it: the bpffs mount and every mount it hangs under,
/// in the daemon's mount namespace.
pub const BPF_KIND_MOUNT: u32 = 4;

/// Capacity of `GUARDED_BPF`.
pub const MAX_GUARDED_BPF: usize = 256;
/// Capacity of `BPF_LOADERS` (`[sentinel] bpf_loaders`, S5 §1.3).
pub const MAX_BPF_LOADERS: usize = 16;

/// The `bpf_prog_type`s a `bpf_loaders` executable may load (S5 §1.3):
/// kprobe (2), tracepoint (5), perf event (7) and raw tracepoint (17).
/// Never tracing (fentry, fexit and fmod_ret can override Sentinel's
/// verdicts), LSM, extension, or writable raw tracepoints.
pub const fn loader_prog_type(t: u32) -> bool {
    matches!(t, 2 | 5 | 7 | 17)
}

/// Helpers no program a loader loads may call (plan amendment 15), each
/// able to kill, fail or blind the daemon without passing task_kill:
/// `bpf_probe_write_user` (36, also refused by `lockdown=integrity`),
/// `bpf_override_return` (58, fails its system calls), `bpf_send_signal`
/// (109) and `bpf_send_signal_thread` (117).
pub const LOADER_REFUSED_HELPERS: [i32; 4] = [36, 58, 109, 117];

/// Is `raw` -- one `struct bpf_insn` as the kernel holds it, read as a
/// little-endian u64 (code, dst_reg in the low nibble and src_reg in the
/// high nibble of byte 1, off, imm) -- an instruction no program a loader
/// loads may contain (plan amendment 15)? A call (the `BPF_CALL` op of the
/// `BPF_JMP` or `BPF_JMP32` class) of a helper in `LOADER_REFUSED_HELPERS`,
/// or of any kfunc (`BPF_PSEUDO_KFUNC_CALL`: `bpf_send_signal_task`
/// signals any task), or with a source the verifier would reject. A
/// bpf-to-bpf call (`BPF_PSEUDO_CALL`) and every other instruction pass.
pub const fn loader_insn_refused(raw: u64) -> bool {
    const BPF_JMP: u8 = 0x05;
    const BPF_JMP32: u8 = 0x06;
    const BPF_CALL: u8 = 0x80;
    const BPF_PSEUDO_CALL: u8 = 1;
    let code = (raw & 0xff) as u8;
    let class = code & 0x07;
    if !((class == BPF_JMP || class == BPF_JMP32) && code & 0xf0 == BPF_CALL) {
        return false;
    }
    let src = ((raw >> 12) & 0x0f) as u8;
    let imm = (raw >> 32) as u32 as i32;
    match src {
        0 => {
            let mut i = 0;
            while i < LOADER_REFUSED_HELPERS.len() {
                if LOADER_REFUSED_HELPERS[i] == imm {
                    return true;
                }
                i += 1;
            }
            false
        }
        BPF_PSEUDO_CALL => false,
        _ => true,
    }
}
/// `BpfPayload.cmd` of a refusal by the `bpf_map` / `bpf_prog` backstop
/// hooks, which see an fd being made rather than a command.
pub const BPF_CMD_MAP_FD_HOOK: u32 = 1000;
pub const BPF_CMD_PROG_FD_HOOK: u32 = 1001;

/// Bits of a `GUARDED_BPF` key that carry the id; the kind is above them.
pub const BPF_GUARD_ID_BITS: u32 = 56;

/// The `GUARDED_BPF` key of one of Sentinel's objects. Unique mount ids are
/// 64-bit counters well below 2^56.
pub const fn bpf_guard_key(kind: u32, id: u64) -> u64 {
    ((kind as u64) << BPF_GUARD_ID_BITS) | (id & ((1 << BPF_GUARD_ID_BITS) - 1))
}

/// Why the self-guard refused something — or, for `Mount`, reported it
/// without refusing. Carried in `EventHeader.guard`; 0 is "not a guard event".
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardReason {
    /// A write, create, rename, link, truncate or unlink of Sentinel's files.
    File = 1,
    /// A signal aimed at the daemon.
    Signal = 2,
    /// An attach-mode ptrace access check of the daemon (`ptrace(2)`,
    /// `/proc/<pid>/mem`, `process_vm_*`, `pidfd_getfd`); read-mode checks
    /// (`/proc/<pid>/exe`, `cmdline`, `fd`) pass (plan amendment 14).
    Ptrace = 3,
    /// A BPF program load able to observe or blind the system.
    BpfLoad = 4,
    /// An fd to one of Sentinel's BPF objects, or any `BPF_OBJ_GET`.
    BpfFd = 5,
    /// Taking the bpffs that holds Sentinel's pins away: unmounting it, a
    /// mount it hangs under, or a peer of either; moving one of them; or
    /// changing their propagation.
    Umount = 6,
    /// A write to the daemon's cgroup, or `cgroup.kill`/`cgroup.freeze` of an ancestor.
    Cgroup = 7,
    /// A mount over a guarded directory or one of its ancestors (reported, not refused).
    Mount = 8,
    /// A change to the daemon's resource limits by anyone but the daemon.
    Rlimit = 9,
    /// A write-open of the daemon's `/proc/<pid>/oom_score_adj` or
    /// `oom_adj` by anyone but the daemon: raising it lets the OOM killer
    /// take the daemon, whose SIGKILL never passes task_kill.
    OomAdj = 10,
    /// A perf event aimed at one of the daemon's threads by anyone but the
    /// daemon: a `sigtrap` event's SIGTRAP never passes task_kill.
    Perf = 11,
    /// A write of `/etc/ld.so.preload` or `/etc/ld.so.cache` (or a name
    /// made for one), a rename of or mount over `/etc`: code the dynamic
    /// loader would run inside PID 1 on its next re-exec.
    Loader = 12,
    /// A write-open of a kernel interface that kills processes outside
    /// task_kill: `/proc/sysrq-trigger`, `hard_offline_page`,
    /// `soft_offline_page`.
    KillSwitch = 13,
}

impl GuardReason {
    pub const fn from_u8(v: u8) -> Option<GuardReason> {
        match v {
            1 => Some(GuardReason::File),
            2 => Some(GuardReason::Signal),
            3 => Some(GuardReason::Ptrace),
            4 => Some(GuardReason::BpfLoad),
            5 => Some(GuardReason::BpfFd),
            6 => Some(GuardReason::Umount),
            7 => Some(GuardReason::Cgroup),
            8 => Some(GuardReason::Mount),
            9 => Some(GuardReason::Rlimit),
            10 => Some(GuardReason::OomAdj),
            11 => Some(GuardReason::Perf),
            12 => Some(GuardReason::Loader),
            13 => Some(GuardReason::KillSwitch),
            _ => None,
        }
    }

    /// The name an alert's `event.guard` carries.
    pub const fn name(self) -> &'static str {
        match self {
            GuardReason::File => "file",
            GuardReason::Signal => "signal",
            GuardReason::Ptrace => "ptrace",
            GuardReason::BpfLoad => "bpf-load",
            GuardReason::BpfFd => "bpf-fd",
            GuardReason::Umount => "umount",
            GuardReason::Cgroup => "cgroup",
            GuardReason::Mount => "mount",
            GuardReason::Rlimit => "rlimit",
            GuardReason::OomAdj => "oom-adj",
            GuardReason::Perf => "perf",
            GuardReason::Loader => "loader",
            GuardReason::KillSwitch => "kill-switch",
        }
    }
}

pub const CFG_ENFORCE: u32 = 1 << 0;
pub const CFG_SELFGUARD: u32 = 1 << 1;

// ---- compile-time ABI guards (kernel <-> user) ----
const fn assert_copy<T: Copy>() {}
const _: () = {
    assert_copy::<EventHeader>();
    assert_copy::<ExecPayload>();
    assert_copy::<NetPayload>();
    assert_copy::<OpenPayload>();
    assert_copy::<PtracePayload>();
    assert_copy::<ProcPayload>();
    assert_copy::<ModulePayload>();
    assert_copy::<BpfPayload>();
    assert_copy::<SignalPayload>();
    assert_copy::<MemfdPayload>();
    assert_copy::<EventPayload>();
    assert_copy::<RawEvent>();
    assert_copy::<CidrEntry>();
    assert_copy::<PortRange>();
    assert_copy::<KConfig>();
    assert_copy::<GuardKey>();
    assert_copy::<FileId>();

    use core::mem::size_of;
    assert!(size_of::<EventHeader>() == 80);
    assert!(size_of::<RawEvent>() % 8 == 0);
    assert!(size_of::<KConfig>() == 24);
    assert!(size_of::<GuardKey>() == 16);
    assert!(core::mem::align_of::<GuardKey>() == 8);
    assert!(size_of::<FileId>() == 24);
    assert!(core::mem::align_of::<FileId>() == 8);
    let m = size_of::<ExecPayload>();
    assert!(size_of::<NetPayload>() <= m);
    assert!(size_of::<OpenPayload>() <= m);
    assert!(size_of::<PtracePayload>() <= m);
    assert!(size_of::<ProcPayload>() <= m);
    assert!(size_of::<ModulePayload>() <= m);
    assert!(size_of::<BpfPayload>() <= m);
    assert!(size_of::<SignalPayload>() <= m);
    assert!(size_of::<MemfdPayload>() <= m);
    assert!(size_of::<EventPayload>() <= m);
};

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, size_of};

    #[test]
    fn header_is_80_bytes_8_aligned() {
        assert_eq!(size_of::<EventHeader>(), 80);
        assert_eq!(size_of::<RawEvent>() % 8, 0);
        assert!(align_of::<RawEvent>() <= 8);
    }
    #[test]
    fn exec_is_the_largest_payload() {
        let m = size_of::<ExecPayload>();
        assert!(size_of::<NetPayload>() <= m);
        assert!(size_of::<OpenPayload>() <= m);
        assert!(size_of::<EventPayload>() <= m);
    }
    #[test]
    fn guard_key_is_16_bytes_8_aligned_and_unpadded() {
        assert_eq!(size_of::<GuardKey>(), 16);
        assert_eq!(align_of::<GuardKey>(), 8);
        // The map key is compared byte for byte, so the pad must be zero.
        assert_eq!(GuardKey::new(7, 9)._pad, 0);
    }
    #[test]
    fn guard_key_from_statx_needs_both_fields() {
        let both = STATX_INO | STATX_MNT_ID | 0x7ff;
        assert_eq!(
            GuardKey::from_statx(both, 42, 267),
            Some(GuardKey::new(42, 267))
        );
        assert_eq!(GuardKey::from_statx(STATX_INO, 42, 267), None);
        assert_eq!(GuardKey::from_statx(STATX_MNT_ID, 42, 267), None);
        assert_eq!(GuardKey::from_statx(0, 0, 0), None);
    }
    #[test]
    fn guard_keys_on_different_mounts_differ() {
        assert_ne!(GuardKey::new(1, 267), GuardKey::new(2, 267));
    }
    #[test]
    fn kverdict_discriminants_are_stable() {
        assert_eq!(KVerdict::None as u8, 0);
        assert_eq!(KVerdict::Denied as u8, 1);
        assert_eq!(KVerdict::WouldDeny as u8, 2);
    }
    #[test]
    fn raw_event_is_pod_copy() {
        fn is_copy<T: Copy>() {}
        is_copy::<RawEvent>();
    }

    #[test]
    fn file_id_is_24_bytes_8_aligned_and_unpadded() {
        assert_eq!(size_of::<FileId>(), 24);
        assert_eq!(align_of::<FileId>(), 8);
        assert_eq!(core::mem::offset_of!(FileId, dev), 4);
        assert_eq!(core::mem::offset_of!(FileId, id), 8);
        assert_eq!(core::mem::offset_of!(FileId, ino), 16);
    }

    #[test]
    fn the_device_is_in_the_kernel_encoding() {
        assert_eq!(FileId::btrfs(0, 45, 256, 9).dev, 45);
        let d = FileId::dev(8, 1, 9);
        assert_eq!(d.dev, (8 << 20) | 1);
        assert_eq!(d.id, d.dev as u64);
    }

    #[test]
    fn on_btrfs_the_identity_is_the_subvolume_and_the_inode() {
        assert_eq!(
            FileId::from_statx(
                BTRFS_SUPER_MAGIC,
                STATX_INO | STATX_SUBVOL,
                256,
                0,
                41,
                1234
            ),
            Some(FileId {
                kind: FILE_ID_BTRFS,
                dev: 41,
                id: 256,
                ino: 1234
            })
        );
        // Every subvolume restarts inode numbers.
        assert_ne!(FileId::btrfs(0, 41, 256, 5), FileId::btrfs(0, 41, 257, 5));
    }

    #[test]
    fn the_same_subvolume_and_inode_on_another_btrfs_is_another_file() {
        // Every btrfs filesystem has subvolume 5 and hands out inode 257
        // first; only the subvolume's device tells two of them apart.
        assert_ne!(FileId::btrfs(0, 66, 5, 257), FileId::btrfs(0, 68, 5, 257));
    }

    #[test]
    fn on_btrfs_the_subvolume_id_is_required() {
        assert_eq!(
            FileId::from_statx(BTRFS_SUPER_MAGIC, STATX_INO, 0, 0, 41, 1234),
            None
        );
    }

    #[test]
    fn elsewhere_the_identity_is_the_kernel_device_and_the_inode() {
        const TMPFS_MAGIC: u64 = 0x0102_1994;
        assert_eq!(
            FileId::from_statx(TMPFS_MAGIC, STATX_INO, 0, 8, 1, 77),
            Some(FileId {
                kind: FILE_ID_DEV,
                dev: (8 << 20) | 1,
                id: (8 << 20) | 1,
                ino: 77
            })
        );
        assert_eq!(FileId::kernel_dev(0, 45), 45);
        assert_eq!(FileId::kernel_dev(259, 3), (259 << 20) | 3);
    }

    #[test]
    fn the_inode_number_is_always_required() {
        assert_eq!(FileId::from_statx(0x0102_1994, 0, 0, 8, 1, 77), None);
    }

    #[test]
    fn an_unset_identity_matches_nothing_real() {
        assert!(!FileId::NONE.is_set());
        assert!(FileId::dev(0, 1, 2).is_set());
    }

    #[test]
    fn guard_reasons_round_trip_and_are_named() {
        for v in 1..=13u8 {
            let r = GuardReason::from_u8(v).expect("a reason");
            assert_eq!(r as u8, v);
            assert!(!r.name().is_empty());
        }
        assert_eq!(GuardReason::from_u8(0), None);
        assert_eq!(GuardReason::from_u8(14), None);
        assert_eq!(GuardReason::Loader.name(), "loader");
        assert_eq!(GuardReason::KillSwitch.name(), "kill-switch");
        assert_eq!(GuardReason::OomAdj.name(), "oom-adj");
        assert_eq!(GuardReason::Perf.name(), "perf");
        assert_eq!(GuardReason::Rlimit.name(), "rlimit");
        assert_eq!(GuardReason::BpfFd.name(), "bpf-fd");
        assert_eq!(GuardReason::Mount.name(), "mount");
    }

    #[test]
    fn the_guard_byte_keeps_the_header_at_80_bytes() {
        assert_eq!(size_of::<EventHeader>(), 80);
        assert_eq!(core::mem::offset_of!(EventHeader, guard), 2);
    }

    #[test]
    fn pid_1s_loader_and_manager_files_are_guarded_by_name_in_their_directory() {
        assert!(guarded_name(SYSFILE_ETC, NAME_LD));
        assert!(guarded_name(SYSFILE_ETC, NAME_SYSTEMD));
        assert!(!guarded_name(SYSFILE_ETC, NAME_SYSCONF));
        assert!(guarded_name(SYSFILE_SYSTEMD, NAME_SYSCONF));
        assert!(!guarded_name(SYSFILE_SYSTEMD, NAME_LD));
        assert!(guarded_name(SYSFILE_RUN, NAME_SYSTEMD));
        assert!(guarded_name(SYSFILE_RUN, NAME_NEXTROOT));
        assert!(!guarded_name(SYSFILE_ETC, NAME_NEXTROOT));
        assert!(!guarded_name(SYSFILE_RUN, NAME_LD));
        // Every entry of a system.conf.d, whatever its name.
        assert!(guarded_name(SYSFILE_CONFD, 0));
        assert!(!guarded_name(
            SYSFILE_KEEP,
            NAME_LD | NAME_SYSCONF | NAME_SYSTEMD
        ));
        assert!(!guarded_name(0, NAME_LD));
    }

    #[test]
    fn guarded_bpf_keys_keep_the_id_spaces_apart() {
        assert_ne!(
            bpf_guard_key(BPF_KIND_MAP, 7),
            bpf_guard_key(BPF_KIND_PROG, 7)
        );
        assert_ne!(
            bpf_guard_key(BPF_KIND_PROG, 7),
            bpf_guard_key(BPF_KIND_LINK, 7)
        );
        assert_ne!(
            bpf_guard_key(BPF_KIND_LINK, 7),
            bpf_guard_key(BPF_KIND_MOUNT, 7)
        );
        assert_eq!(bpf_guard_key(BPF_KIND_LINK, 7) & 0xffff_ffff, 7);
        assert_eq!(bpf_guard_key(BPF_KIND_LINK, 7) >> 56, BPF_KIND_LINK as u64);
        // A unique mount id keeps all of its (sub-2^56) bits.
        let unique = (1u64 << 31) + 12345;
        assert_eq!(
            bpf_guard_key(BPF_KIND_MOUNT, unique) & ((1 << 56) - 1),
            unique
        );
    }

    #[test]
    fn the_bpf_payload_carries_an_id_and_still_fits() {
        assert_eq!(size_of::<BpfPayload>(), 16);
        assert!(size_of::<BpfPayload>() <= size_of::<ExecPayload>());
        assert_eq!(core::mem::offset_of!(BpfPayload, id), 8);
        assert_eq!(size_of::<KConfig>(), 24);
        assert_eq!(core::mem::offset_of!(KConfig, mnt_ns_inum), 20);
    }

    #[test]
    fn the_trust_marks_are_distinct_bits() {
        assert_eq!(MARK_DAEMON & MARK_LOADER, 0);
        assert_ne!(MARK_DAEMON, 0);
        assert_ne!(MARK_LOADER, 0);
    }

    /// A `struct bpf_insn` as the kernel holds it, read as a little-endian
    /// u64: code, dst_reg (low nibble) and src_reg (high nibble), off, imm.
    fn insn(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> u64 {
        let mut b = [0u8; 8];
        b[0] = code;
        b[1] = (dst & 0xf) | (src << 4);
        b[2..4].copy_from_slice(&off.to_le_bytes());
        b[4..8].copy_from_slice(&imm.to_le_bytes());
        u64::from_le_bytes(b)
    }
    const JMP_CALL: u8 = 0x05 | 0x80;
    const JMP32_CALL: u8 = 0x06 | 0x80;

    #[test]
    fn a_loader_loads_kprobe_tracepoint_perf_event_and_raw_tracepoint_only() {
        for t in [2, 5, 7, 17] {
            assert!(loader_prog_type(t), "type {t}");
        }
        // socket filter, tracing (fentry), raw_tp writable, ext, lsm, syscall
        for t in [0, 1, 24, 26, 28, 29, 31] {
            assert!(!loader_prog_type(t), "type {t}");
        }
    }

    #[test]
    fn a_loader_program_calls_no_helper_that_kills_or_fails_the_daemon() {
        for helper in [36, 58, 109, 117] {
            assert!(
                loader_insn_refused(insn(JMP_CALL, 0, 0, 0, helper)),
                "{helper}"
            );
        }
        // bpf_map_lookup_elem, ktime_get_ns, trace_printk, get_current_pid_tgid
        for helper in [1, 5, 6, 14] {
            assert!(
                !loader_insn_refused(insn(JMP_CALL, 0, 0, 0, helper)),
                "{helper}"
            );
        }
    }

    #[test]
    fn a_loader_program_calls_no_kfunc_but_may_call_its_own_functions() {
        // BPF_PSEUDO_KFUNC_CALL, whatever the BTF id (and module fd in off).
        assert!(loader_insn_refused(insn(JMP_CALL, 0, 2, 0, 80767)));
        assert!(loader_insn_refused(insn(JMP_CALL, 0, 2, 3, 12)));
        // BPF_PSEUDO_CALL: a bpf-to-bpf call, by relative offset.
        assert!(!loader_insn_refused(insn(JMP_CALL, 0, 1, 0, 109)));
        assert!(!loader_insn_refused(insn(JMP_CALL, 0, 1, 0, -4)));
        // Any other source the verifier would reject is refused, not trusted.
        for src in 3..16 {
            assert!(
                loader_insn_refused(insn(JMP_CALL, 0, src, 0, 5)),
                "src {src}"
            );
        }
    }

    #[test]
    fn only_calls_are_examined() {
        // A JMP32-class call is a reserved encoding: refused like a call.
        assert!(loader_insn_refused(insn(JMP32_CALL, 0, 0, 0, 109)));
        // The same immediates elsewhere are data: mov r1, 109; exit; ja;
        // jeq r1, 117; the second half of an ld_imm64 (code 0).
        assert!(!loader_insn_refused(insn(0x07 | 0xb0, 1, 0, 0, 109)));
        assert!(!loader_insn_refused(insn(0x05 | 0x90, 0, 0, 0, 109)));
        assert!(!loader_insn_refused(insn(0x05, 0, 0, 2, 109)));
        assert!(!loader_insn_refused(insn(0x05 | 0x10, 1, 0, 1, 117)));
        assert!(!loader_insn_refused(insn(0x18, 1, 2, 0, 58)));
        assert!(!loader_insn_refused(insn(0, 0, 0, 0, 36)));
        // A call with the BPF_X source bit is still a call.
        assert!(loader_insn_refused(insn(JMP_CALL | 0x08, 0, 0, 0, 109)));
    }
}
