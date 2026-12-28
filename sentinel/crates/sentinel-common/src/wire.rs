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
    /// The rule-table set (0 or 1) this event was evaluated against: the
    /// hook reads `ACTIVE_SET` once, in `fill_header` (S5 §1.6).
    pub set: u8,
    pub matched_rule: i32, // position of the matched rule within `set`, -1 if none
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
    /// The mount the image was reached through: the lockdown's check until
    /// the daemon trusts `/usr`'s filesystem (S5 §3.1), and the detail.
    pub mnt_id: u32,
    /// The image's filesystem (S5 §3.1): what `exe_on` matches.
    pub fs: FsId,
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
    pub dev_class: u8, // DEV_*: 0 none,1 camera,2 mic,3 input,4 uinput,5 hidraw
    pub _pad: u8,
    pub mode: u32,
    /// A refused write's refusing mount, by the `FileId` of its root (S5
    /// §3.3): set by `write_refused_open` and `write_refused_want`,
    /// `FileId::NONE` on every other record.
    pub mount_root: FileId,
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
    /// Where the module comes from: `MODULE_FROM_FILE`, `MODULE_FROM_MEMORY`
    /// or `MODULE_REQUEST` (S5 §3.5).
    pub source: u32,
}

/// `ModulePayload.source` (S5 §3.5): `kernel_read_file` (`finit_module`).
pub const MODULE_FROM_FILE: u32 = 1;
/// `kernel_load_data` (`init_module`): no file, so never from `/usr`.
pub const MODULE_FROM_MEMORY: u32 = 2;
/// `kernel_module_request`: a module autoload was asked for.
pub const MODULE_REQUEST: u32 = 3;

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

/// Bytes of the exec-commit event's environment window (S5 §3.2).
pub const ENV_WINDOW: usize = 4096;

/// The exec-commit event (S5 §3.2): one per exec that happened, emitted at
/// `sched_process_exec` in the new image's context once its arguments and
/// environment are in place, on the `COMMITS` ring. Not a `RawEvent`
/// variant: its environment window would make every event 4 KiB larger.
/// Bytes past `exe_len`, `argv_len` and `env_len` are unspecified.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ExecCommit {
    pub hdr: EventHeader,
    /// `bprm->filename`: the path `execve` was given.
    pub exe: [u8; EXE_LEN],
    /// The start of the argument block, NUL-separated, read no further than
    /// `arg_end`.
    pub argv: [u8; ARGV_LEN],
    /// Every `LD_*` entry of the environment, in order, each with its NUL
    /// (code scanning alert #85: the kernel walks the whole block, so no
    /// padding before an `LD_PRELOAD` pushes it out of the window).
    pub env: [u8; ENV_WINDOW],
    /// The image that runs (`bprm->file`: the interpreter, for a script).
    pub exe_id: FileId,
    pub exe_len: u16,
    pub argv_len: u16,
    pub env_len: u32,
    /// `env_end - env_start`: the whole environment.
    pub env_total: u64,
    /// Bit i set: fd i (0..=2) is an `AF_INET` or `AF_INET6` socket.
    pub stdio_inet: u32,
    /// Nonzero: `env` may lack an `LD_*` entry -- the walk did not finish
    /// (unreadable, or more than `MAX_ENV_STEPS` steps), or there were more
    /// `LD_*` entries, or longer ones, than the window takes. User space
    /// fails closed: `env_ld` (code scanning alert #85).
    pub env_incomplete: u32,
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
    /// The mount `/usr` is reached through (S5 §3.1): what the lockdown and
    /// the module source check compare when `usr_fs` is `FsId::NONE`.
    pub usr_mnt_id: u32,
    /// nsfs inode of the daemon's mount namespace -- PID 1's (S5 §1.2): a
    /// mount moved within it may carry the pins' bpffs away, and a mount
    /// over Sentinel's files that reaches it is reported (S5 §1.4). 0 = not
    /// set.
    pub mnt_ns_inum: u32,
    /// `/usr`'s filesystem (S5 §3.1): the lockdown allows exec only from
    /// it, a namespace copy and a bind included. `FsId::NONE`: the daemon
    /// did not trust it, and `usr_mnt_id` decides, as before §3.
    pub usr_fs: FsId,
    /// The unique id (`mnt_id_unique`) of the mount PID 1's root directory
    /// is the root of: a process whose root is anything else -- a chroot, a
    /// mount namespace of its own -- sees another file tree, where
    /// `/usr/...` is not the system's (code scanning alert #99). 0 = not set,
    /// or PID 1's root is no mount's root: every process counts as foreign.
    pub root_mnt_id: u64,
}

/// `statx` mask bit for `stx_ino` (stable kernel ABI value).
pub const STATX_INO: u32 = 0x0000_0100;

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

    /// The filesystem this file is on (S5 §3.1).
    pub const fn fs(&self) -> FsId {
        FsId {
            kind: self.kind,
            dev: self.dev,
            id: self.id,
        }
    }
}

/// A filesystem's identity (S5 §3.1): a `FileId` without the inode. On
/// btrfs the subvolume's anonymous device and its id, elsewhere the
/// superblock's `s_dev` (twice). Every mount-namespace copy and every bind
/// mount of a filesystem keep it; a fresh mount of a new one gets another
/// `dev`. `exe_on` and the lockdown's `/usr` check compare this, never a
/// mount id. No padding: the kernel hashes it byte for byte.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FsId {
    pub kind: u32,
    pub dev: u32,
    pub id: u64,
}

impl FsId {
    /// No filesystem: `kind == 0` never equals a real one.
    pub const NONE: FsId = FsId {
        kind: 0,
        dev: 0,
        id: 0,
    };

    pub const fn is_set(&self) -> bool {
        self.kind != 0
    }
}

/// `FILESYSTEMS` key (S5 §3.1): a rule-table set (§1.6) and a filesystem.
/// `_pad` is always 0, written by both sides: the kernel hashes every byte.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FsKey {
    pub set: u32,
    pub _pad: u32,
    pub fs: FsId,
}

/// `TRUST` task-storage value bits (S5 §1.1, §1.3): set at exec commit for
/// the image that earns them, copied to children, cleared by any other exec.
pub const MARK_DAEMON: u32 = 1 << 0;
pub const MARK_LOADER: u32 = 1 << 1;
/// A fork PID 1 made as systemd-shutdown (S5 §1.2), and its forks, until one
/// execs: systemd 262 unmounts from such a fork, `(sd-umount)`. Set at fork,
/// not at exec commit.
pub const MARK_SHUTDOWN: u32 = 1 << 2;

/// Bits 8..31 of a loader mark hold the `LOADER_GEN` it was made under (S5
/// §2.4); bits 0..7 are the marks themselves.
pub const LOADER_GEN_SHIFT: u32 = 8;
/// The generation bits a mark has room for.
pub const LOADER_GEN_MASK: u32 = 0x00ff_ffff;

/// The `TRUST` bits a `bpf_loaders` image gets at exec commit while
/// `LOADER_GEN[0]` is `gen`.
pub const fn loader_mark(gen: u32) -> u32 {
    MARK_LOADER | ((gen & LOADER_GEN_MASK) << LOADER_GEN_SHIFT)
}

/// Whether `marks` hold a loader mark that still counts while
/// `LOADER_GEN[0]` is `gen`: a `LoadGeneration` that removes a loader bumps
/// the generation, and every loader mark made before it stops counting.
pub const fn loader_mark_counts(marks: u32, gen: u32) -> bool {
    marks & MARK_LOADER != 0 && (marks >> LOADER_GEN_SHIFT) == (gen & LOADER_GEN_MASK)
}

/// The generation after `gen`, within the bits a mark has room for.
pub const fn next_loader_gen(gen: u32) -> u32 {
    gen.wrapping_add(1) & LOADER_GEN_MASK
}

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
/// `/`: the entries PID 1's next exec goes through (`NAME_ROOT`) are
/// neither made, removed, renamed nor replaced.
pub const SYSFILE_ROOT: u32 = 1 << 8;
/// Capacity of `GUARDED_SYSFILES`.
pub const MAX_GUARDED_SYSFILES: usize = 128;
/// Name classes the guard reads from a dentry: `ld.so.preload` or
/// `ld.so.cache`; `system.conf` or `system.conf.d`; `systemd`.
pub const NAME_LD: u32 = 1 << 0;
pub const NAME_SYSCONF: u32 = 1 << 1;
pub const NAME_SYSTEMD: u32 = 1 << 2;
/// `nextroot`: `/run/nextroot` is the root a soft-reboot switches to.
pub const NAME_NEXTROOT: u32 = 1 << 3;
/// `lib64`, `lib`, `bin`, `sbin`, `usr`, `etc` or `run`: in `/`, the path
/// to PID 1's ELF interpreter (`/lib64/ld-linux-x86-64.so.2`; `lib64`,
/// `lib`, `bin` and `sbin` are symlinks into `usr` on AIOS), its binary and
/// what it reads when it starts again.
pub const NAME_ROOT: u32 = 1 << 4;

/// Is a name of class `class` (`NAME_*`) in a directory with `SYSFILE_*`
/// bits `dir` one of PID 1's loader or manager files?
pub const fn guarded_name(dir: u32, class: u32) -> bool {
    dir & SYSFILE_CONFD != 0
        || (dir & SYSFILE_ETC != 0 && class & (NAME_LD | NAME_SYSTEMD) != 0)
        || (dir & SYSFILE_SYSTEMD != 0 && class & NAME_SYSCONF != 0)
        || (dir & SYSFILE_RUN != 0 && class & (NAME_SYSTEMD | NAME_NEXTROOT) != 0)
        || (dir & SYSFILE_ROOT != 0 && class & NAME_ROOT != 0)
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

/// Capacity of `HOME_BINDS` (S5 §3.3): the home binds watched by identity.
pub const MAX_HOME_BINDS: usize = 64;

/// `OpenPayload::dev_class` codes, and `DEV_CLASSES` values.
pub const DEV_NONE: u8 = 0;
pub const DEV_CAMERA: u8 = 1;
pub const DEV_MIC: u8 = 2;
pub const DEV_INPUT: u8 = 3;
pub const DEV_UINPUT: u8 = 4;
pub const DEV_HIDRAW: u8 = 5;

/// Capacity of `DEV_CLASSES` (code scanning alert #105): the char devices
/// classed by number -- every ALSA node, uinput, and one entry per hidraw
/// major.
pub const MAX_DEV_CLASSES: usize = 1024;

/// The minor of a `DEV_CLASSES` key that stands for every minor of its major
/// (the kernel's `MINORMASK`): hidraw's major is dynamic, its minors too.
pub const DEV_MINOR_ANY: u32 = 0xf_ffff;

/// A `DEV_CLASSES` key: the kernel's own `dev_t` encoding, as `i_rdev`
/// holds it (`major << 20 | minor`).
pub const fn dev_key(major: u32, minor: u32) -> u32 {
    major << 20 | (minor & DEV_MINOR_ANY)
}

/// The `bpf_prog_type`s a `bpf_loaders` executable may load (S5 §1.3):
/// kprobe (2), tracepoint (5), perf event (7) and raw tracepoint (17).
/// Never tracing (fentry, fexit and fmod_ret can override Sentinel's
/// verdicts), LSM, extension, or writable raw tracepoints.
pub const fn loader_prog_type(t: u32) -> bool {
    matches!(t, 2 | 5 | 7 | 17)
}

/// Helpers no program but the daemon's may call (plan amendment 15), each
/// able to kill, fail or blind the daemon without passing task_kill:
/// `bpf_probe_write_user` (36, also refused by `lockdown=integrity`),
/// `bpf_override_return` (58, fails its system calls), `bpf_send_signal`
/// (109) and `bpf_send_signal_thread` (117).
pub const REFUSED_HELPERS: [i32; 4] = [36, 58, 109, 117];

/// Capacity of `DENY_KFUNCS`: the ids of `DENY_KFUNC_NAMES` and
/// `DENY_STRUCT_OPS_NAMES`, and the resolved marker.
pub const MAX_DENY_KFUNCS: usize = 32;

/// The `DENY_KFUNCS` key that says the daemon has resolved the deny set in
/// the kernel's BTF. BTF id 0 is `void`, never a function. Until it is
/// there, every kfunc call is refused to all but the daemon and PID 1.
pub const DENY_KFUNCS_RESOLVED: u32 = 0;

/// vmlinux kfuncs no program but the daemon's may call (plan amendment 15),
/// by name; the daemon resolves their BTF ids at start. Each kills, stops
/// or signals a task it names, runs code as that task, or changes what an
/// exec runs -- the daemon's included -- none of it passing task_kill:
/// - `bpf_send_signal_task`: any signal to any task;
/// - `bpf_task_work_schedule_signal`, `bpf_task_work_schedule_resume`: a
///   BPF callback run as any task (the first interrupts it to do so);
/// - `crash_kexec`: the whole system, as SysRq-c would;
/// - `bpf_binprm_set_interp`, `bpf_binprm_set_interp_arg`,
///   `bpf_binprm_select_interp`, `bpf_binprm_set_flags`: a BPF binfmt_misc
///   handler (struct_ops) choosing what any exec runs.
///
/// Reading kfuncs stay allowed: `lockdown=integrity` allows reads.
pub const DENY_KFUNC_NAMES: [&str; 8] = [
    "bpf_send_signal_task",
    "bpf_task_work_schedule_signal",
    "bpf_task_work_schedule_resume",
    "crash_kexec",
    "bpf_binprm_set_interp",
    "bpf_binprm_set_interp_arg",
    "bpf_binprm_select_interp",
    "bpf_binprm_set_flags",
];

/// `bpf_prog_type` of a struct_ops program.
pub const BPF_PROG_TYPE_STRUCT_OPS: u32 = 27;

/// vmlinux struct_ops types no program but the daemon's may be loaded for
/// (plan amendment 15b), by name; the daemon resolves their BTF ids into
/// `DENY_KFUNCS` with the kfuncs' (a struct's id is never a function's). A
/// sched_ext scheduler -- either flavour -- can starve the daemon's threads
/// while it stays under the 30 s watchdog. The accepted cost: no sched_ext
/// scheduler while the guard is on (AIOS ships none). tcp_congestion_ops
/// and every other struct_ops type stay allowed.
pub const DENY_STRUCT_OPS_NAMES: [&str; 2] = ["sched_ext_ops", "sched_ext_ops_cid"];

/// Is a load of a `prog_type` program attaching to the vmlinux BTF type
/// `attach_btf_id` refused (plan amendment 15b)? A struct_ops program for a
/// type `denied` holds; while the deny set is not known, every struct_ops
/// program. The resolved marker is no type. Split (module) BTF ids never
/// equal a vmlinux id, so naming the struct through a BTF fd changes nothing.
pub fn struct_ops_refused(
    prog_type: u32,
    attach_btf_id: u32,
    deny_set_known: bool,
    denied: impl Fn(u32) -> bool,
) -> bool {
    prog_type == BPF_PROG_TYPE_STRUCT_OPS
        && (!deny_set_known || (attach_btf_id != DENY_KFUNCS_RESOLVED && denied(attach_btf_id)))
}

/// Is a program the verifier let write its context refused (plan amendment
/// 15b)? On 7.x a kprobe-type program attached as a uprobe may write its
/// pt_regs (`bpf_prog_aux.kprobe_write_ctx`) -- zeroing ip and sp in the
/// daemon's own functions crashes it. `writes` is that flag, `None` when
/// the kernel has none or it cannot be read: then refused to a loader,
/// which may load kprobe programs, and not to anyone else, whose every
/// kprobe-type load the bpf hook refuses.
pub const fn ctx_write_refused(writes: Option<bool>, loader: bool) -> bool {
    match writes {
        Some(w) => w,
        None => loader,
    }
}

/// Is `raw` -- one `struct bpf_insn` as the kernel holds it, read as a
/// little-endian u64 (code, dst_reg in the low nibble and src_reg in the
/// high nibble of byte 1, off, imm) -- an instruction a program loaded by
/// anyone but the daemon may not contain (plan amendment 15)? A call (the
/// `BPF_CALL` op of the `BPF_JMP` or `BPF_JMP32` class) of:
/// - a helper in `REFUSED_HELPERS`;
/// - a kfunc (`BPF_PSEUDO_KFUNC_CALL`), when `all_kfuncs`;
/// - a vmlinux kfunc (`off` 0; a module's is never one of the set) whose
///   BTF id `kfunc_denied` holds;
/// - anything with a source the verifier would reject.
///
/// A bpf-to-bpf call (`BPF_PSEUDO_CALL`) and every other instruction pass.
pub fn prog_insn_refused(raw: u64, all_kfuncs: bool, kfunc_denied: impl Fn(u32) -> bool) -> bool {
    const BPF_JMP: u8 = 0x05;
    const BPF_JMP32: u8 = 0x06;
    const BPF_CALL: u8 = 0x80;
    const BPF_PSEUDO_CALL: u8 = 1;
    const BPF_PSEUDO_KFUNC_CALL: u8 = 2;
    let code = (raw & 0xff) as u8;
    let class = code & 0x07;
    if !((class == BPF_JMP || class == BPF_JMP32) && code & 0xf0 == BPF_CALL) {
        return false;
    }
    let src = ((raw >> 12) & 0x0f) as u8;
    let off = (raw >> 16) as u16;
    let imm = (raw >> 32) as u32;
    match src {
        0 => REFUSED_HELPERS.contains(&(imm as i32)),
        BPF_PSEUDO_CALL => false,
        BPF_PSEUDO_KFUNC_CALL => all_kfuncs || (off == 0 && kfunc_denied(imm)),
        _ => true,
    }
}

/// Is every kfunc call refused to this load, not only the deny set's? To a
/// loader loading one of its own types (`loader_prog_type`: no kfunc at
/// all, S5 §1.3), and -- failing closed -- to everyone but PID 1 while the
/// deny set is not known.
pub const fn all_kfuncs_refused(
    loader_type_by_loader: bool,
    deny_set_known: bool,
    pid1: bool,
) -> bool {
    loader_type_by_loader || (!deny_set_known && !pid1)
}
/// `BpfPayload.cmd` of a refusal by the `bpf_map` / `bpf_prog` backstop
/// hooks, which see an fd being made rather than a command.
pub const BPF_CMD_MAP_FD_HOOK: u32 = 1000;
pub const BPF_CMD_PROG_FD_HOOK: u32 = 1001;
/// `BpfPayload.cmd` of a refusal by the `bpf_prog_load` scan (plan
/// amendment 15), which sees a program's instructions rather than a
/// command; `id` is the index of the first instruction it did not find
/// clean.
pub const BPF_CMD_PROG_LOAD_HOOK: u32 = 1002;

/// Bits of a `GUARDED_BPF` key that carry the id; the kind is above them.
pub const BPF_GUARD_ID_BITS: u32 = 56;

/// The `GUARDED_BPF` key of one of Sentinel's objects. Unique mount ids are
/// 64-bit counters well below 2^56.
pub const fn bpf_guard_key(kind: u32, id: u64) -> u64 {
    ((kind as u64) << BPF_GUARD_ID_BITS) | (id & ((1 << BPF_GUARD_ID_BITS) - 1))
}

/// `GUARD_IDS` value bits (S5 §1.4, §1.5), by the inode's `FileId`.
/// This inode and everything below it is Sentinel's: write-opens, creates,
/// renames, links, truncates, attribute changes and unlinks are refused.
pub const GM_GUARD: u32 = 1 << 0;
/// An ancestor of a guarded directory: a mount over it raises an alert.
pub const GM_ANCESTOR: u32 = 1 << 1;
/// What no one but the daemon and PID 1 writes (S5 §1.5): the daemon's own
/// cgroup directory and, when it is the daemon's parent, its dedicated
/// `DAEMON_SLICE` -- every write-open under them is refused -- and, by
/// their own identity, every file in them and `cgroup.kill` and
/// `cgroup.freeze` of each other ancestor, so a handle or clone3's
/// `CLONE_INTO_CGROUP`, which walk no path, find it too. PID 1 keeps the
/// writes systemd's realize and daemon-reload make (limits,
/// `cgroup.procs`), not `GM_CG_CTL`. Besides a write-open, only `mkdir` is
/// refused under it -- a child cgroup would take processes spawned into it,
/// charged to the daemon's limits; unlike `GM_GUARD`, nothing else (unlink,
/// rename, setattr) is.
pub const GM_CG_SELF: u32 = 1 << 2;
/// An ancestor of the daemon's cgroup: `cgroup.kill` and `cgroup.freeze`
/// directly in it are refused, by name; its other files stay writable.
pub const GM_CG_ANCESTOR: u32 = 1 << 3;
/// `cgroup.kill` or `cgroup.freeze` of a guarded cgroup (with `GM_CG_SELF`):
/// refused to PID 1 too unless it runs systemd-shutdown, as task_kill is --
/// systemd writes them only when asked (`systemctl kill -s KILL`,
/// `systemctl freeze`), which would make PID 1 the deputy that stops the
/// daemon.
pub const GM_CG_CTL: u32 = 1 << 4;
/// Every cgroup guard bit.
pub const GM_CG: u32 = GM_CG_SELF | GM_CG_ANCESTOR | GM_CG_CTL;
/// The slice the daemon runs in (packaging/aios-sentinel), which holds
/// nothing else: as the daemon's parent it is guarded whole (S5 §1.5), so
/// its limits (`memory.max`, `cpu.max`, `pids.max`, `io.max`) are the
/// daemon's own. No dash: systemd reads each dash of a slice name as a
/// level of the tree, which would put implicit parent slices -- stopped at
/// shutdown, with limits of their own -- above it; this one sits directly
/// under `-.slice`.
pub const DAEMON_SLICE: &str = "aios_sentinel.slice";
/// The daemon's unit (packaging/aios-sentinel), whose cgroup sits directly
/// in `DAEMON_SLICE`: the one cgroup systemd's executor may attach itself to
/// at a restart (`executor_may_attach`).
pub const DAEMON_SERVICE: &str = "aios-sentinel.service";

/// How old the heartbeat is when no daemon beats any more (S5 §4 gauntlet,
/// P1): the daemon beats every 500 ms, and the unit restarts it
/// `RestartSec=1` after it died, so the restart always finds the beat
/// older than this. Keep it between the two.
pub const DAEMON_GONE_NS: u64 = 750_000_000;

/// Does a daemon beat (`HEARTBEAT[0]` is `hb_ns`, the clock `now_ns`)? Never
/// beaten: no daemon.
pub const fn daemon_beating(hb_ns: u64, now_ns: u64) -> bool {
    hb_ns != 0 && now_ns.saturating_sub(hb_ns) <= DAEMON_GONE_NS
}

/// Is the writer systemd's executor placing the daemon at a restart (S5 §4
/// gauntlet, P1)? systemd 262 starts a unit by posix-spawning
/// `systemd-executor` from PID 1 -- into the unit's cgroup with
/// `CLONE_INTO_CGROUP` where it can -- and the executor then writes its own
/// pid to the unit's `cgroup.procs` (`cg_attach`, `exec_invoke`). Without
/// this, a dead daemon's marks refused that write and the unit could never
/// start again (status 219/CGROUP). Only a direct child of PID 1 running
/// `systemd-executor` (by `FileId`), and only while no daemon beats: the
/// live daemon's cgroup stays its own.
pub const fn executor_attach(ppid: u32, exe_is_executor: bool, daemon_beating: bool) -> bool {
    ppid == 1 && exe_is_executor && !daemon_beating
}

/// May a write the cgroup guard would refuse go through as the executor's
/// attach (`executor_attach`): `marks` met, the file being the service's
/// own `cgroup.procs` (`<DAEMON_SLICE>/<DAEMON_SERVICE>/cgroup.procs`) --
/// never another cgroup of the slice, another file, or `cgroup.kill` and
/// `cgroup.freeze`.
pub const fn executor_may_attach(marks: u32, executor_attach: bool, service_procs: bool) -> bool {
    marks & GM_CG_CTL == 0 && executor_attach && service_procs
}

/// The cgroup guard's verdict on a write in a cgroup that met the marks
/// `marks` (S5 §1.5): refused under `GM_CG_SELF` -- to PID 1 only for
/// `cgroup.kill` and `cgroup.freeze` (`GM_CG_CTL`), and not while it runs
/// systemd-shutdown. The daemon is let through before this is asked.
pub const fn cgroup_write_refused(marks: u32, pid1: bool, pid1_shutting_down: bool) -> bool {
    if marks & GM_CG_SELF == 0 {
        return false;
    }
    if !pid1 {
        return true;
    }
    marks & GM_CG_CTL != 0 && !pid1_shutting_down
}

/// Why a write to `cgroup.procs` or `cgroup.threads` that names a task is
/// refused, if it is. Nobody but the daemon moves one of its own tasks while
/// the guard is on (S5 §1.5), nor a quarantined one, ever: out of the
/// quarantine it would run again, and use the network. Not PID 1 either.
/// systemd places a new process before it execs (clone3 `CLONE_INTO_CGROUP`,
/// else `cg_attach`), and moves a running one only when asked
/// (`AttachProcessesToUnit`): for a user, any process of their own.
pub const fn cgroup_move_refused(
    guarded_daemon: bool,
    quarantined: bool,
    writer_is_daemon: bool,
) -> Option<GuardReason> {
    if writer_is_daemon {
        None
    } else if guarded_daemon {
        Some(GuardReason::Cgroup)
    } else if quarantined {
        Some(GuardReason::Quarantine)
    } else {
        None
    }
}

/// `CGROUP_SUPER_MAGIC` (`include/uapi/linux/magic.h`): a cgroup v1
/// hierarchy's superblock; cgroup2's is `CGROUP2_SUPER_MAGIC`.
pub const CGROUP_SUPER_MAGIC: u64 = 0x27e0eb;

/// Is a superblock's `s_magic` a cgroup v1 hierarchy's -- whose
/// `cgroup.procs` and `tasks` writes pass no LSM hook, so the daemon could be
/// moved there and frozen (S5 §1.5)?
pub const fn cgroup_v1_superblock(magic: u64) -> bool {
    magic == CGROUP_SUPER_MAGIC
}

/// Is a `BPF_PROG_LOAD` the self-guard refuses by type only a feature probe
/// (S5 §4 gauntlet, P3): at most two instructions of a kprobe (2),
/// tracepoint (5) or perf event (7) program? libbpf probes with exactly
/// these -- `r0 = 0; exit` (the perf link probe, a tracepoint) or one call
/// and `exit` (bpf_cookie, a kprobe). Such a program can neither observe
/// nor blind: its return value only filters the perf event it is attached
/// to; a helper call in it gets the context in r1 and nothing else (r2-r5
/// unset, which the verifier refuses to read), so no map, no output and no
/// `bpf_override_return` (two arguments), and `bpf_send_signal` would get a
/// pointer for a signal number; the kfuncs that act on the system are
/// refused to every program (`DENY_KFUNCS`). Not raw tracepoints, tracing
/// (`fmod_ret`), extension or LSM programs: their return value alone acts.
/// The insn count is the kernel's own copy, so no user write races it.
pub const fn bpf_feature_probe(prog_type: u32, insn_cnt: u32) -> bool {
    insn_cnt <= 2 && matches!(prog_type, 2 | 5 | 7)
}
/// Capacity of `GUARD_IDS` (`core.c` sizes the map with the same number).
pub const MAX_GUARD_IDS: usize = 1024;

/// Why the self-guard refused something — or, for `Mount`, reported it
/// without refusing. Carried in `EventHeader.guard`; 0 is "not a guard event".
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardReason {
    /// A write, create, rename, link, truncate, attribute change or unlink
    /// of Sentinel's files, its executable or PID 1's code (S5 §1.4).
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
    /// A write in the daemon's cgroup or a child cgroup made under it,
    /// `cgroup.kill`/`cgroup.freeze` of an ancestor, spawning into it
    /// (`CLONE_INTO_CGROUP`), or a move of the daemon to another cgroup (S5
    /// §1.5).
    Cgroup = 7,
    /// A mount where it reaches the daemon's mount namespace (S5 §1.4):
    /// directly on a guarded inode -- refused -- or on anything else under a
    /// guarded directory, or over an ancestor of one -- reported, not
    /// refused.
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
    /// task_kill, or switches Sentinel's programs off: `/proc/sysrq-trigger`,
    /// `hard_offline_page`, `soft_offline_page`, `kernel.ftrace_enabled`.
    KillSwitch = 13,
    /// `pivot_root(2)` in PID 1's mount namespace by anyone but the daemon
    /// and PID 1 as systemd-shutdown: it re-roots PID 1 and the daemon onto
    /// a tree its caller built (another `/etc`, `lib64` or `nextroot`).
    PivotRoot = 14,
    /// A change to the daemon's scheduling by anyone but the daemon: its
    /// policy or priority, CPU affinity, nice value or I/O priority (plan
    /// amendment 12), or a write-open of its `/proc/<pid>/autogroup` or
    /// `timerslack_ns` -- `SCHED_IDLE`, one CPU or autogroup nice 19 starve
    /// it as surely as a signal stops it.
    Sched = 15,
    /// The daemon moved to a cgroup v1 hierarchy: that write passes no LSM
    /// hook, so it is reported, not refused. With `CgroupV1Mount` only a
    /// hierarchy mounted before the guard was up is left (S5 §1.8).
    CgroupV1 = 16,
    /// Mounting a cgroup v1 hierarchy (`mount(2)` or `fsconfig(2)`) while
    /// the guard is up, in any mount namespace: a v1 freezer would stop
    /// the daemon through writes no hook sees.
    CgroupV1Mount = 17,
    /// A `BpfLoad` refusal of what can only be a feature probe
    /// (`bpf_feature_probe`): libbpf's, made by `systemd --user` at every
    /// login. Refused all the same, and a low alert, not a critical one.
    BpfProbe = 18,
    /// Moving a quarantined process to another cgroup, where it would run
    /// again, by anyone but the daemon. Refused with the guard off too: it
    /// protects the quarantine, not the daemon.
    Quarantine = 19,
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
            14 => Some(GuardReason::PivotRoot),
            15 => Some(GuardReason::Sched),
            16 => Some(GuardReason::CgroupV1),
            17 => Some(GuardReason::CgroupV1Mount),
            18 => Some(GuardReason::BpfProbe),
            19 => Some(GuardReason::Quarantine),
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
            GuardReason::PivotRoot => "pivot-root",
            GuardReason::Sched => "sched",
            GuardReason::CgroupV1 => "cgroup-v1",
            GuardReason::CgroupV1Mount => "cgroup-v1-mount",
            GuardReason::BpfProbe => "bpf-probe",
            GuardReason::Quarantine => "quarantine",
        }
    }
}

/// `MAY_*` bits of an inode permission check (`include/linux/fs.h`).
pub const MAY_WRITE: u32 = 0x2;
pub const MAY_ACCESS: u32 = 0x10;
pub const MAY_OPEN: u32 = 0x20;

/// Is an `inode_permission` mask a write check the kernel makes without an
/// open: the one `cgroup_may_write` makes of a migration's common ancestor
/// and of clone3(`CLONE_INTO_CGROUP`)'s destination (S5 §1.5)? An open --
/// which `file_open` judges, with the name -- and access(2) carry
/// `MAY_OPEN` and `MAY_ACCESS`.
pub const fn write_check_without_open(mask: u32) -> bool {
    mask & MAY_WRITE != 0 && mask & (MAY_OPEN | MAY_ACCESS) == 0
}

/// Is a pointer a kernel function returned an `ERR_PTR` (the top 4095
/// addresses)? Never a task, whatever its type says.
pub const fn is_err_ptr(p: u64) -> bool {
    p >= (-4095i64) as u64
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
    assert_copy::<ExecCommit>();
    assert_copy::<CidrEntry>();
    assert_copy::<PortRange>();
    assert_copy::<KConfig>();
    assert_copy::<FileId>();
    assert_copy::<FsId>();
    assert_copy::<FsKey>();

    use core::mem::size_of;
    assert!(size_of::<EventHeader>() == 80);
    assert!(size_of::<RawEvent>() % 8 == 0);
    assert!(size_of::<ExecCommit>() == 4736);
    assert!(size_of::<ExecCommit>() % 8 == 0);
    assert!(size_of::<KConfig>() == 48);
    assert!(size_of::<FileId>() == 24);
    assert!(size_of::<FsId>() == 16);
    assert!(size_of::<FsKey>() == 24);
    assert!(core::mem::offset_of!(ExecPayload, fs) == 520);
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
    fn the_header_records_the_rule_set() {
        assert_eq!(core::mem::offset_of!(EventHeader, guard), 2);
        assert_eq!(core::mem::offset_of!(EventHeader, set), 3);
        assert_eq!(core::mem::offset_of!(EventHeader, matched_rule), 4);
        assert_eq!(size_of::<EventHeader>(), 80);
    }
    #[test]
    fn a_refused_write_carries_the_refusing_mounts_root() {
        assert_eq!(core::mem::offset_of!(OpenPayload, mount_root), 264);
        assert_eq!(size_of::<OpenPayload>(), 288);
        assert!(size_of::<OpenPayload>() <= size_of::<ExecPayload>());
        // The exec variant stays the largest: RawEvent does not grow.
        assert_eq!(
            size_of::<RawEvent>(),
            size_of::<EventHeader>() + size_of::<ExecPayload>()
        );
    }
    #[test]
    fn exec_is_the_largest_payload() {
        let m = size_of::<ExecPayload>();
        assert!(size_of::<NetPayload>() <= m);
        assert!(size_of::<OpenPayload>() <= m);
        assert!(size_of::<EventPayload>() <= m);
    }
    #[test]
    fn the_guard_marks_are_distinct_bits() {
        let all = [GM_GUARD, GM_ANCESTOR, GM_CG_SELF, GM_CG_ANCESTOR, GM_CG_CTL];
        for (i, a) in all.iter().enumerate() {
            assert_eq!(a.count_ones(), 1);
            for b in &all[i + 1..] {
                assert_eq!(a & b, 0);
            }
        }
        assert_eq!(core::mem::offset_of!(KConfig, mnt_ns_inum), 20);
    }
    #[test]
    fn the_c_shim_sizes_and_reads_guard_ids_as_the_abi_says() {
        // GUARD_IDS is defined in core.c (S5 §1.4): its size and the bits
        // its walk tests are this file's. 1024 holds the pins (two levels:
        // ~55), the alert store (a file per 64 MiB rotation), their
        // ancestors, PID 1's mapped files (~60 for a dynamic systemd), the
        // few guarded executables and the daemon's cgroup (S5 §1.5: ~70
        // files with every controller on, its parents, their cgroup.kill
        // and cgroup.freeze; a restart takes the previous cgroup's off),
        // with room left.
        let c = include_str!("../../sentinel-ebpf/c/core.c");
        let defined = |name: &str| {
            c.lines().find_map(|l| {
                let mut w = l.split_whitespace();
                (w.next() == Some("#define") && w.next() == Some(name))
                    .then(|| w.next()?.trim_end_matches('u').parse::<u32>().ok())
                    .flatten()
            })
        };
        assert_eq!(
            defined("SENTINEL_MAX_GUARD_IDS"),
            Some(MAX_GUARD_IDS as u32)
        );
        assert_eq!(defined("SENTINEL_GM_GUARD"), Some(GM_GUARD));
        assert_eq!(defined("SENTINEL_GM_ANCESTOR"), Some(GM_ANCESTOR));
        assert_eq!(defined("SENTINEL_GM_CG_SELF"), Some(GM_CG_SELF));
        assert_eq!(defined("SENTINEL_GM_CG_ANCESTOR"), Some(GM_CG_ANCESTOR));
        assert_eq!(defined("SENTINEL_GM_CG_CTL"), Some(GM_CG_CTL));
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
        for v in 1..=19u8 {
            let r = GuardReason::from_u8(v).expect("a reason");
            assert_eq!(r as u8, v);
            assert!(!r.name().is_empty());
        }
        assert_eq!(GuardReason::from_u8(0), None);
        assert_eq!(GuardReason::from_u8(20), None);
        assert_eq!(GuardReason::Quarantine.name(), "quarantine");
        assert_eq!(GuardReason::BpfProbe.name(), "bpf-probe");
        assert_eq!(GuardReason::CgroupV1Mount.name(), "cgroup-v1-mount");
        assert_eq!(GuardReason::Cgroup.name(), "cgroup");
        assert_eq!(GuardReason::Sched.name(), "sched");
        assert_eq!(GuardReason::CgroupV1.name(), "cgroup-v1");
        assert_eq!(GuardReason::PivotRoot.name(), "pivot-root");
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
        assert!(guarded_name(SYSFILE_ROOT, NAME_ROOT));
        assert!(!guarded_name(SYSFILE_ROOT, NAME_SYSTEMD));
        assert!(!guarded_name(SYSFILE_ETC | SYSFILE_RUN, NAME_ROOT));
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
        assert_eq!(size_of::<KConfig>(), 48);
        assert_eq!(core::mem::offset_of!(KConfig, mnt_ns_inum), 20);
    }

    #[test]
    fn the_trust_marks_are_distinct_bits() {
        assert_eq!(MARK_DAEMON & MARK_LOADER, 0);
        assert_eq!((MARK_DAEMON | MARK_LOADER) & MARK_SHUTDOWN, 0);
        for m in [MARK_DAEMON, MARK_LOADER, MARK_SHUTDOWN] {
            assert_ne!(m, 0);
            assert!(
                m < 1 << LOADER_GEN_SHIFT,
                "{m:#x} overlaps the loader generation"
            );
        }
    }

    #[test]
    fn the_shutdown_mark_is_no_loader_mark() {
        assert!(!loader_mark_counts(MARK_SHUTDOWN, 0));
        assert!(loader_mark_counts(loader_mark(5) | MARK_SHUTDOWN, 5));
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

    /// No kfunc denied: what a deny set without the id looks like.
    fn none(_: u32) -> bool {
        false
    }
    /// The deny set holding only `bpf_send_signal_task`'s id on 7.3.
    fn send_task(id: u32) -> bool {
        id == 80767
    }

    #[test]
    fn no_program_calls_a_helper_that_kills_or_fails_the_daemon() {
        for helper in [36, 58, 109, 117] {
            for all in [false, true] {
                assert!(
                    prog_insn_refused(insn(JMP_CALL, 0, 0, 0, helper), all, none),
                    "{helper}"
                );
            }
        }
        // bpf_map_lookup_elem, ktime_get_ns, trace_printk, get_current_pid_tgid
        for helper in [1, 5, 6, 14] {
            assert!(
                !prog_insn_refused(insn(JMP_CALL, 0, 0, 0, helper), false, send_task),
                "{helper}"
            );
        }
    }

    #[test]
    fn a_kfunc_of_the_deny_set_is_refused_to_everyone() {
        // A vmlinux kfunc (off 0) in the deny set; one that is not.
        assert!(prog_insn_refused(
            insn(JMP_CALL, 0, 2, 0, 80767),
            false,
            send_task
        ));
        assert!(!prog_insn_refused(
            insn(JMP_CALL, 0, 2, 0, 78788),
            false,
            send_task
        ));
        // A module kfunc (off: its BTF's fd_array slot) is never vmlinux's
        // bpf_send_signal_task, whatever its id.
        assert!(!prog_insn_refused(
            insn(JMP_CALL, 0, 2, 3, 80767),
            false,
            send_task
        ));
    }

    #[test]
    fn every_kfunc_is_refused_when_all_are() {
        for (off, id) in [(0, 80767), (0, 78788), (3, 12)] {
            assert!(prog_insn_refused(insn(JMP_CALL, 0, 2, off, id), true, none));
        }
    }

    #[test]
    fn a_program_may_call_its_own_functions_but_no_reserved_source() {
        // BPF_PSEUDO_CALL: a bpf-to-bpf call, by relative offset.
        for all in [false, true] {
            assert!(!prog_insn_refused(
                insn(JMP_CALL, 0, 1, 0, 109),
                all,
                send_task
            ));
            assert!(!prog_insn_refused(
                insn(JMP_CALL, 0, 1, 0, -4),
                all,
                send_task
            ));
        }
        // Any other source the verifier would reject is refused, not trusted.
        for src in 3..16 {
            assert!(
                prog_insn_refused(insn(JMP_CALL, 0, src, 0, 5), false, none),
                "src {src}"
            );
        }
    }

    #[test]
    fn only_calls_are_examined() {
        let r = |raw| prog_insn_refused(raw, true, send_task);
        // A JMP32-class call is a reserved encoding: refused like a call.
        assert!(r(insn(JMP32_CALL, 0, 0, 0, 109)));
        // The same immediates elsewhere are data: mov r1, 109; exit; ja;
        // jeq r1, 117; ld_imm64 and its second half (code 0).
        assert!(!r(insn(0x07 | 0xb0, 1, 0, 0, 109)));
        assert!(!r(insn(0x05 | 0x90, 0, 0, 0, 109)));
        assert!(!r(insn(0x05, 0, 0, 2, 109)));
        assert!(!r(insn(0x05 | 0x10, 1, 0, 1, 117)));
        assert!(!r(insn(0x18, 1, 2, 0, 80767)));
        assert!(!r(insn(0, 0, 0, 0, 36)));
        // A call with the BPF_X source bit is still a call.
        assert!(r(insn(JMP_CALL | 0x08, 0, 0, 0, 109)));
    }

    #[test]
    fn every_kfunc_is_refused_to_a_loader_and_before_the_deny_set_is_known() {
        // (a loader loading a loader type, deny set known, PID 1)
        assert!(all_kfuncs_refused(true, true, false));
        assert!(all_kfuncs_refused(true, true, true));
        assert!(all_kfuncs_refused(false, false, false));
        // PID 1 keeps its kfuncs while the set is unknown; nobody else does.
        assert!(!all_kfuncs_refused(false, false, true));
        assert!(!all_kfuncs_refused(false, true, false));
        assert!(!all_kfuncs_refused(false, true, true));
    }

    #[test]
    fn each_hook_that_refuses_bpf_has_its_own_command_code() {
        let codes = [
            BPF_CMD_MAP_FD_HOOK,
            BPF_CMD_PROG_FD_HOOK,
            BPF_CMD_PROG_LOAD_HOOK,
        ];
        for (i, c) in codes.iter().enumerate() {
            assert!(!codes[i + 1..].contains(c));
            // Above every real `enum bpf_cmd` value.
            assert!(*c >= 1000);
        }
    }

    #[test]
    fn the_deny_set_names_the_kfuncs_that_signal_or_hijack_a_task() {
        assert!(DENY_KFUNC_NAMES.contains(&"bpf_send_signal_task"));
        assert!(DENY_KFUNC_NAMES.contains(&"bpf_task_work_schedule_signal"));
        assert!(DENY_KFUNC_NAMES.contains(&"bpf_binprm_set_interp"));
        // Every name once, and room for the resolved marker.
        for (i, a) in DENY_KFUNC_NAMES.iter().enumerate() {
            assert!(!DENY_KFUNC_NAMES[i + 1..].contains(a), "{a} twice");
        }
        assert!(DENY_KFUNC_NAMES.len() < MAX_DENY_KFUNCS);
        // BTF id 0 is void: never a function, so free for the marker.
        assert_eq!(DENY_KFUNCS_RESOLVED, 0);
    }

    /// sched_ext_ops's id on 7.3, and tcp_congestion_ops's.
    const SCX: u32 = 125828;
    const TCP_CA: u32 = 132644;
    fn scx(id: u32) -> bool {
        id == DENY_KFUNCS_RESOLVED || id == SCX
    }

    #[test]
    fn no_sched_ext_scheduler_is_loaded_but_other_struct_ops_are() {
        assert!(struct_ops_refused(BPF_PROG_TYPE_STRUCT_OPS, SCX, true, scx));
        assert!(!struct_ops_refused(
            BPF_PROG_TYPE_STRUCT_OPS,
            TCP_CA,
            true,
            scx
        ));
        // The marker key is no struct: an attach id of 0 is not "denied".
        assert!(!struct_ops_refused(BPF_PROG_TYPE_STRUCT_OPS, 0, true, scx));
        // Other types are not this rule's business, whatever their id.
        for t in [1, 2, 26, 29, 31] {
            assert!(!struct_ops_refused(t, SCX, true, scx), "type {t}");
        }
    }

    #[test]
    fn every_struct_ops_load_is_refused_while_the_deny_set_is_unknown() {
        for id in [SCX, TCP_CA, 0] {
            assert!(struct_ops_refused(BPF_PROG_TYPE_STRUCT_OPS, id, false, scx));
        }
        assert!(!struct_ops_refused(2, SCX, false, scx));
    }

    #[test]
    fn a_program_that_writes_its_context_is_refused() {
        // (writes: Some(flag) or None when unknown, loader-marked caller)
        assert!(ctx_write_refused(Some(true), false));
        assert!(ctx_write_refused(Some(true), true));
        assert!(!ctx_write_refused(Some(false), true));
        assert!(!ctx_write_refused(Some(false), false));
        // Unknown: closed for a loader, which may load kprobes; open for
        // the rest, refused every kprobe-type load at the bpf hook.
        assert!(ctx_write_refused(None, true));
        assert!(!ctx_write_refused(None, false));
    }

    #[test]
    fn the_deny_set_holds_the_sched_ext_struct_ops_too() {
        assert!(DENY_STRUCT_OPS_NAMES.contains(&"sched_ext_ops"));
        assert!(DENY_STRUCT_OPS_NAMES.contains(&"sched_ext_ops_cid"));
        assert!(!DENY_STRUCT_OPS_NAMES.contains(&"tcp_congestion_ops"));
        assert!(DENY_KFUNC_NAMES.len() + DENY_STRUCT_OPS_NAMES.len() < MAX_DENY_KFUNCS);
        assert_eq!(BPF_PROG_TYPE_STRUCT_OPS, 27);
    }

    #[test]
    fn only_a_write_check_made_without_an_open_is_the_cgroup_permission_check() {
        // cgroup_may_write(): a migration's common ancestor, and the
        // destination of clone3(CLONE_INTO_CGROUP).
        assert!(write_check_without_open(MAY_WRITE));
        // may_create()/may_delete() on a directory pass MAY_EXEC too.
        assert!(write_check_without_open(MAY_WRITE | 1));
        // An open (file_open judges it, with the name) and access(2) do not.
        assert!(!write_check_without_open(MAY_WRITE | MAY_OPEN));
        assert!(!write_check_without_open(MAY_WRITE | MAY_OPEN | 8));
        assert!(!write_check_without_open(MAY_WRITE | MAY_ACCESS));
        // Not a write at all.
        assert!(!write_check_without_open(4));
        assert!(!write_check_without_open(1));
    }

    #[test]
    fn pid_1_writes_the_daemon_s_cgroup_but_kills_or_freezes_it_only_as_systemd_shutdown() {
        // (marks, PID 1, PID 1 runs systemd-shutdown)
        let ctl = GM_CG_SELF | GM_CG_CTL;
        // Anyone else: every write in a guarded cgroup.
        assert!(cgroup_write_refused(GM_CG_SELF, false, false));
        assert!(cgroup_write_refused(ctl, false, false));
        // PID 1: limits and cgroup.procs (realize, daemon-reload) ...
        assert!(!cgroup_write_refused(GM_CG_SELF, true, false));
        // ... but cgroup.kill/cgroup.freeze only at the end of a shutdown.
        assert!(cgroup_write_refused(ctl, true, false));
        assert!(!cgroup_write_refused(ctl, true, true));
        // Nothing guarded, nothing refused.
        assert!(!cgroup_write_refused(GM_CG_ANCESTOR, false, false));
        assert!(!cgroup_write_refused(GM_GUARD, false, false));
        assert!(!cgroup_write_refused(0, false, false));
        assert_eq!(GM_CG, GM_CG_SELF | GM_CG_ANCESTOR | GM_CG_CTL);
    }

    #[test]
    fn nobody_but_the_daemon_moves_it_or_what_it_quarantined() {
        // (the task is the daemon's, it is quarantined, the writer is the
        // daemon); PID 1 has no say of its own: AttachProcessesToUnit would
        // make it a deputy.
        let (ours, held) = (Some(GuardReason::Cgroup), Some(GuardReason::Quarantine));
        assert_eq!(cgroup_move_refused(true, false, false), ours);
        assert_eq!(cgroup_move_refused(false, true, false), held);
        assert_eq!(cgroup_move_refused(false, false, false), None);
        for (daemon, quarantined) in [(true, false), (false, true), (false, false)] {
            assert_eq!(cgroup_move_refused(daemon, quarantined, true), None);
        }
    }

    #[test]
    fn the_daemon_s_slice_is_the_unit_s_and_sits_under_the_root_slice() {
        let unit = include_str!("../../../../packaging/aios-sentinel/aios-sentinel.service");
        let slice = unit
            .lines()
            .find_map(|l| l.strip_prefix("Slice="))
            .expect("Slice= in the unit");
        assert_eq!(slice, DAEMON_SLICE);
        assert!(!DAEMON_SLICE.contains('-'), "a dash makes a parent slice");
        assert!(DAEMON_SLICE.ends_with(".slice"));
    }

    #[test]
    fn the_daemon_s_service_cgroup_is_the_unit_s() {
        // The executor's cg_attach names <slice>/<unit>/cgroup.procs: the unit
        // file's own name (this include fails to build without it).
        let unit = include_str!("../../../../packaging/aios-sentinel/aios-sentinel.service");
        assert!(unit.contains("ExecStart=/usr/bin/sentineld"));
        assert_eq!(DAEMON_SERVICE, "aios-sentinel.service");
    }

    #[test]
    fn a_daemon_is_beating_only_with_a_fresh_heartbeat() {
        // (heartbeat, now): beats every 500 ms; gone past DAEMON_GONE_NS, which
        // stays below the unit's RestartSec (1 s), so the restart finds it gone.
        let s = 1_000_000_000u64;
        assert!(daemon_beating(10 * s, 10 * s + 500_000_000));
        assert!(daemon_beating(10 * s, 10 * s + DAEMON_GONE_NS));
        assert!(!daemon_beating(10 * s, 10 * s + DAEMON_GONE_NS + 1));
        assert!(
            !daemon_beating(10 * s, 11 * s),
            "the restart, RestartSec after"
        );
        assert!(!daemon_beating(0, 10 * s), "never beat: no daemon");
        const _: () = assert!(DAEMON_GONE_NS > 500_000_000 && DAEMON_GONE_NS < 1_000_000_000);
    }

    #[test]
    fn systemd_s_executor_may_attach_itself_to_the_service_only_while_no_daemon_beats() {
        // (writer's parent tgid, writer runs systemd-executor, a daemon beats)
        assert!(executor_attach(1, true, false));
        assert!(
            !executor_attach(1, true, true),
            "the live daemon's cgroup is its own"
        );
        assert!(
            !executor_attach(2, true, false),
            "not PID 1's child: not its spawn"
        );
        assert!(!executor_attach(1, false, false), "another image");
        // (marks, the executor attaching, the file is the service's cgroup.procs)
        assert!(executor_may_attach(GM_CG_SELF, true, true));
        assert!(
            !executor_may_attach(GM_CG_SELF, true, false),
            "another file or cgroup"
        );
        assert!(!executor_may_attach(GM_CG_SELF, false, true));
        assert!(
            !executor_may_attach(GM_CG_SELF | GM_CG_CTL, true, true),
            "never cgroup.kill or cgroup.freeze"
        );
    }

    #[test]
    fn only_the_cgroup_v1_superblock_is_refused_a_mount() {
        assert!(cgroup_v1_superblock(0x27e0eb));
        assert!(!cgroup_v1_superblock(0x6367_7270)); // cgroup2
        assert!(!cgroup_v1_superblock(0x0102_1994)); // tmpfs
    }

    #[test]
    fn an_error_pointer_is_never_taken_for_a_task() {
        assert!(is_err_ptr(-1i64 as u64));
        assert!(is_err_ptr(-4095i64 as u64));
        assert!(!is_err_ptr(-4096i64 as u64));
        assert!(!is_err_ptr(0xffff_8880_0000_0000));
        // NULL is not an error pointer; the caller checks it on its own.
        assert!(!is_err_ptr(0));
    }

    #[test]
    fn a_loader_mark_counts_only_under_its_own_generation() {
        let m = loader_mark(7);
        assert_ne!(m & MARK_LOADER, 0);
        assert_eq!(m & MARK_DAEMON, 0);
        assert!(loader_mark_counts(m, 7));
        assert!(!loader_mark_counts(m, 8));
        assert!(loader_mark_counts(loader_mark(0), 0));
        assert!(
            !loader_mark_counts(MARK_DAEMON, 0),
            "no loader bit, no loader"
        );
        assert!(!loader_mark_counts(0, 0));
        assert!(
            loader_mark_counts(loader_mark(3) | MARK_DAEMON, 3),
            "the daemon bit beside it changes nothing"
        );
    }

    #[test]
    fn the_loader_generation_wraps_inside_the_mark() {
        assert_eq!(next_loader_gen(0), 1);
        assert_eq!(next_loader_gen(LOADER_GEN_MASK), 0);
        let top = loader_mark(LOADER_GEN_MASK);
        assert!(loader_mark_counts(top, LOADER_GEN_MASK));
        assert_eq!(
            top & (MARK_DAEMON | MARK_LOADER),
            MARK_LOADER,
            "the generation stays out of the mark bits"
        );
    }

    #[test]
    fn a_filesystem_is_a_file_id_without_its_inode() {
        let f = FileId::btrfs(0, 45, 256, 9);
        assert_eq!(
            f.fs(),
            FsId {
                kind: FILE_ID_BTRFS,
                dev: 45,
                id: 256
            }
        );
        // Another file of the same subvolume: the same filesystem.
        assert_eq!(FileId { ino: 10, ..f }.fs(), f.fs());
        // The same subvolume id on another btrfs (another anon_dev): another one.
        assert_ne!(FileId { dev: 46, ..f }.fs(), f.fs());
        // Another subvolume of the same btrfs is another filesystem too.
        assert_ne!(FileId { id: 257, ..f }.fs(), f.fs());
        assert!(!FsId::NONE.is_set());
        assert!(!FileId::NONE.fs().is_set());
    }

    #[test]
    fn the_filesystem_key_is_unpadded() {
        assert_eq!(size_of::<FsId>(), 16);
        assert_eq!(size_of::<FsKey>(), 24);
        assert_eq!(core::mem::offset_of!(FsKey, _pad), 4);
        assert_eq!(core::mem::offset_of!(FsKey, fs), 8);
        assert_eq!(core::mem::offset_of!(FsId, id), 8);
    }

    #[test]
    fn the_exec_payload_carries_the_images_filesystem() {
        assert_eq!(core::mem::offset_of!(ExecPayload, fs), 520);
        assert_eq!(size_of::<ExecPayload>(), 536);
        assert_eq!(size_of::<RawEvent>(), 616);
    }

    #[test]
    fn the_config_carries_usrs_filesystem() {
        assert_eq!(core::mem::offset_of!(KConfig, usr_mnt_id), 16);
        assert_eq!(core::mem::offset_of!(KConfig, mnt_ns_inum), 20);
        assert_eq!(core::mem::offset_of!(KConfig, usr_fs), 24);
        assert_eq!(core::mem::offset_of!(KConfig, root_mnt_id), 40);
        assert_eq!(size_of::<KConfig>(), 48);
    }

    #[test]
    fn the_exec_commit_record_is_4736_unpadded_bytes() {
        assert_eq!(size_of::<ExecCommit>(), 4736);
        assert_eq!(core::mem::offset_of!(ExecCommit, exe), 80);
        assert_eq!(core::mem::offset_of!(ExecCommit, env), 592);
        assert_eq!(core::mem::offset_of!(ExecCommit, exe_id), 4688);
        assert_eq!(core::mem::offset_of!(ExecCommit, env_total), 4720);
        assert_eq!(core::mem::offset_of!(ExecCommit, env_incomplete), 4732);
        assert_eq!(ENV_WINDOW, 4096);
    }

    #[test]
    fn only_a_two_instruction_tracing_program_is_a_feature_probe() {
        // (prog_type, insn_cnt): libbpf's probes -- perf link (tracepoint),
        // bpf_cookie (kprobe) -- are r0 = 0; exit, or one call and exit.
        for t in [2, 5, 7] {
            assert!(bpf_feature_probe(t, 2), "{t}");
            assert!(bpf_feature_probe(t, 1), "{t}");
            assert!(
                !bpf_feature_probe(t, 3),
                "{t}: three instructions are a program"
            );
        }
        // Raw tracepoints (writable), tracing (fmod_ret), extension and LSM
        // programs act through their return value alone: never a probe.
        for t in [17, 24, 26, 28, 29] {
            assert!(!bpf_feature_probe(t, 2), "{t}");
        }
        assert!(!bpf_feature_probe(5, u32::MAX), "unreadable");
    }
}
