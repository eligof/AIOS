use crate::storage::TaskStorage;
use aya_ebpf::{
    btf_maps,
    macros::{btf_map, map},
    maps::{Array, HashMap, PerCpuArray, RingBuf},
};
use sentinel_common::rule::{
    KRule, MAX_CIDRS, MAX_MOUNTS, MAX_PORT_SETS, MAX_RULES, MAX_UID_LITERALS, NSETS,
};
use sentinel_common::wire::{
    CidrEntry, FileId, FsKey, KConfig, PortRange, MAX_BPF_LOADERS, MAX_DENY_KFUNCS,
    MAX_DEV_CLASSES, MAX_GUARDED_BPF, MAX_GUARDED_SYSFILES, MAX_HOME_BINDS,
};

pub const RING_BYTES: u32 = 8 * 1024 * 1024;
/// The exec-commit ring's size (S5 §3.2): ≈ 880 records of 4736 bytes.
pub const COMMIT_RING_BYTES: u32 = 4 * 1024 * 1024;
pub const NHOOKS: u32 = 8;

#[map]
pub static EVENTS: RingBuf = RingBuf::with_byte_size(RING_BYTES, 0);
/// The exec-commit events (S5 §3.2), on a ring of their own: an exec storm
/// fills this one, never EVENTS, whose kernel-rule and guard records stay.
#[map]
pub static COMMITS: RingBuf = RingBuf::with_byte_size(COMMIT_RING_BYTES, 0);
/// Records lost to a full ring: slot 0 `EVENTS`, slot 1 `COMMITS` (S5 §3.2).
#[map]
pub static DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(2, 0);
#[map]
pub static HEARTBEAT: Array<u64> = Array::with_max_entries(1, 0);
#[map]
pub static LOCKDOWN_COUNTS: Array<u64> = Array::with_max_entries(NHOOKS, 0);
// The rule tables, two sets of each (S5 §1.6): set `s`'s entries sit at
// `rule_slot(s, i)` and the like, its `FILESYSTEMS` keys `fs_key(s, fs)`.
#[map]
pub static RULES: Array<KRule> = Array::with_max_entries((MAX_RULES * NSETS) as u32, 0);
#[map]
pub static RULE_COUNT: Array<u32> = Array::with_max_entries(NSETS as u32, 0);
/// `exe_on` slot bits by filesystem, per set (S5 §3.1): the identity a
/// mount-namespace copy or a bind mount keeps.
#[map]
pub static FILESYSTEMS: HashMap<FsKey, u32> =
    HashMap::with_max_entries((MAX_MOUNTS * NSETS) as u32, 0);
#[map]
pub static CIDRS: Array<CidrEntry> = Array::with_max_entries((MAX_CIDRS * NSETS) as u32, 0);
#[map]
pub static PORTS: Array<PortRange> = Array::with_max_entries((MAX_PORT_SETS * NSETS) as u32, 0);
#[map]
pub static UID_LITERALS: Array<u32> =
    Array::with_max_entries((MAX_UID_LITERALS * NSETS) as u32, 0);
/// The rule-table set the hooks read: 0 or 1 (S5 §1.6). `fill_header`
/// reads it once per event; a swap writes the other set, then flips this.
#[map]
pub static ACTIVE_SET: Array<u32> = Array::with_max_entries(1, 0);
/// The swap's grace-period wait (S5 §1.6). No program reads either map:
/// user space sets `RCU_BARRIER[0]` to `RCU_INNER`, and the kernel returns
/// from an update of a map-in-map only after `synchronize_rcu()` -- so every
/// hook that read the old `ACTIVE_SET` has finished. Defined here rather
/// than made at run time, they are pinned, guarded and reopened by a restart
/// with every other map.
#[btf_map]
pub static RCU_BARRIER: btf_maps::ArrayOfMaps<btf_maps::Array<u32, 1>, 1> =
    btf_maps::ArrayOfMaps::new();
#[btf_map]
pub static RCU_INNER: btf_maps::Array<u32, 1> = btf_maps::Array::new();
#[map]
pub static QUARANTINE: HashMap<u64, u8> = HashMap::with_max_entries(1024, 0);
#[map]
pub static CONFIG: Array<KConfig> = Array::with_max_entries(1, 0);

/// Trust marks (S5 §1.1): `MARK_DAEMON` on the daemon's threads,
/// `MARK_LOADER` on `bpf_loaders` (§1.3) -- set at exec commit -- and
/// `MARK_SHUTDOWN` on the forks PID 1 makes as systemd-shutdown (§1.2), set
/// at fork. Copied at fork, cleared by any exec that earns none, gone with
/// the task — never a tgid.
#[btf_map]
pub static TRUST: TaskStorage<u32> = TaskStorage::new();
/// The daemon's executable, recorded by its first start.
#[map]
pub static SENTINEL_EXE: Array<FileId> = Array::with_max_entries(1, 0);
/// `/etc`, the loader files in it, and the kernel's kill switches, by
/// `FileId`, with `SYSFILE_*` bits (S5 §1.2): code in PID 1 would inherit
/// what PID 1 may do, and these kill the daemon past task_kill.
#[map]
pub static GUARDED_SYSFILES: HashMap<FileId, u32> =
    HashMap::with_max_entries(MAX_GUARDED_SYSFILES as u32, 0);
/// systemd-shutdown, recorded by every start (S5 §1.2): PID 1 signals the
/// daemon only once it has exec'd that, at the very end of a shutdown.
#[map]
pub static SHUTDOWN_EXE: Array<FileId> = Array::with_max_entries(1, 0);
/// systemd-executor, recorded by every start (S5 §4 gauntlet, P1): what
/// systemd 262 runs to place a unit's process in its cgroup, a restart of
/// the daemon included.
#[map]
pub static EXECUTOR_EXE: Array<FileId> = Array::with_max_entries(1, 0);

/// Sentinel's own maps, programs and links, and the mounts its pins hang on,
/// as `bpf_guard_key(kind, id)` (S5 §1.2): fds to the objects are refused to
/// everyone but PID 1 and the daemon, and unmounting the mounts to everyone
/// but PID 1.
#[map]
pub static GUARDED_BPF: HashMap<u64, u8> = HashMap::with_max_entries(MAX_GUARDED_BPF as u32, 0);
/// The inodes the mounts the pins hang on are mounted on (the bpffs's
/// directory in sysfs, sysfs's in the root filesystem), by `FileId` (S5
/// §1.2): a mount there under a shared parent is a peer's copy of one of
/// them, and unmounting it propagates to the daemon's.
#[map]
pub static GUARDED_MNTPTS: HashMap<FileId, u8> = HashMap::with_max_entries(8, 0);
// GUARD_IDS, the file guard's marks by FileId (S5 §1.4), is defined in
// c/core.c: the dentry walk that reads it is C.
/// `[sentinel] bpf_loaders` by `FileId` (S5 §1.3): exec commit gives a
/// matching image `MARK_LOADER`.
#[map]
pub static BPF_LOADERS: HashMap<FileId, u8> = HashMap::with_max_entries(MAX_BPF_LOADERS as u32, 0);
/// The home binds in place, by the `FileId` of each bind's root -- its
/// source (S5 §3.3): a write the mount refuses is reported as
/// `write_refused` whatever path, symlink or namespace led there.
#[map]
pub static HOME_BINDS: HashMap<FileId, u8> = HashMap::with_max_entries(MAX_HOME_BINDS as u32, 0);
/// Char devices' classes by number (code scanning alert #105), as the
/// kernel's own names in sysfs give them, written by the daemon at start and
/// whenever they change: key `wire::dev_key(major, minor)` (minor
/// `DEV_MINOR_ANY` for a whole major), value a `wire::DEV_*` code, 0 for
/// none. A node's own name is anyone's to choose -- a root `mknod` gives
/// any device any name -- so it is only the fallback for a device not in
/// the map yet.
#[map]
pub static DEV_CLASSES: HashMap<u32, u8> = HashMap::with_max_entries(MAX_DEV_CLASSES as u32, 0);
/// vmlinux BTF ids of the kfuncs no program but the daemon's may call
/// (`DENY_KFUNC_NAMES`, plan amendment 15), resolved by the daemon at
/// start; `DENY_KFUNCS_RESOLVED` says it did. Until then every kfunc call
/// is refused to all but the daemon and PID 1.
#[map]
pub static DENY_KFUNCS: HashMap<u32, u8> = HashMap::with_max_entries(MAX_DENY_KFUNCS as u32, 0);
/// The thread whose write to a `cgroup.procs` or `cgroup.threads` is a move
/// to refuse, by `pid_tgid`, from the kernel's parse of the write to its
/// permission check (S5 §1.5); 0 for none. Then why, a `GuardReason`. One
/// slot each: the kernel holds `cgroup_mutex` across both, so no two such
/// writes overlap.
#[map]
pub static CGROUP_MOVE: Array<u64> = Array::with_max_entries(2, 0);

/// How many ids of tasks `TOLD` keeps apart, for each of the three events.
pub const TOLD_IDS: u32 = 1 << 16;
/// The last fork, exit and exec of each id that a record was made of
/// (`observe::first_to_tell`).
#[map]
pub static TOLD: Array<u64> = Array::with_max_entries(3 * TOLD_IDS, 0);

/// How many forks, exits and execs (`TOLD`'s order) the second program of each
/// saw that the first did not.
#[map]
pub static COVERED: PerCpuArray<u64> = PerCpuArray::with_max_entries(3, 0);

/// The generation of loader marks (S5 §2.4): `exec_commit` folds it into a
/// loader mark, the loader checks count a mark only under the same value,
/// and the daemon bumps it when a loader is removed.
#[map]
pub static LOADER_GEN: Array<u32> = Array::with_max_entries(1, 0);
