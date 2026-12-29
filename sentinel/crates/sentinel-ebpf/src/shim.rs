use aya_ebpf::helpers::{bpf_get_current_cgroup_id, bpf_get_current_task};
use core::ffi::c_void;
use sentinel_common::wire::{FileId, FsId};

#[repr(C)]
pub struct TaskCore {
    pub pid: u32,
    pub tid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub euid: u32,
    pub cgroup_id: u64,
}

#[repr(C)]
pub struct ExecInfo {
    /// The image's filesystem (S5 §3.1).
    pub fs: FsId,
    /// The mount it was reached through.
    pub mnt_id: u32,
    pub nlink: i32,
    pub is_memfd: i32,
    /// Its superblock was mounted in a user namespace other than the
    /// initial one (S5 §3.1, `exe_userns_fs`).
    pub userns: i32,
    /// The image's dentry (`f_path.dentry`): where the subvolume walk starts
    /// (S5 §3.1, review F1).
    pub dentry: u64,
}

#[repr(C)]
pub struct FileDev {
    pub mode: u32,
    pub rdev: u32,
    pub name_len: i32,
    pub name: [u8; 64],
}

/// One step of a walk over a mount subtree (S5 §1.2).
#[repr(C)]
pub struct MountWalk {
    /// The `struct mount *` to examine next; 0 once the walk is done.
    pub cur: u64,
    pub root: u64,
    /// The examined mount's mountpoint inode.
    pub mp: FileId,
    /// Its parent is in a peer group.
    pub parent_shared: u32,
    pub _pad: u32,
}

/// The argument and environment block bounds of a task's mm (S5 §3.2).
#[repr(C)]
pub struct ExecMm {
    pub arg_start: u64,
    pub arg_end: u64,
    pub env_start: u64,
    pub env_end: u64,
}

#[repr(C)]
pub struct SockAddr {
    pub family: u16,
    pub port_be: u16,
    pub addr: [u8; 16],
}

/// Run `f` without letting another task onto the processor: the kernel would
/// skip the same program for it (`shim_stay` in core.c). For the tracing
/// programs whose records nothing else gives.
#[inline(always)]
pub unsafe fn undisturbed(f: impl FnOnce()) {
    shim_stay();
    f();
    shim_stay_end();
}

unsafe extern "C" {
    pub fn shim_untold(exit: i32);
    fn shim_stay();
    fn shim_stay_end();
    fn shim_sockaddr(address: *const c_void, out: *mut SockAddr) -> i32;
    fn shim_sock_laddr(sock: *const c_void, out: *mut SockAddr) -> i32;
    fn shim_sock_type(sock: *const c_void, out: *mut u16) -> i32;
    fn shim_sock_family(sock: *const c_void, out: *mut u16) -> i32;
    fn shim_msg_dest(msg: *const c_void, out: *mut SockAddr) -> i32;
    fn shim_current_core(task: *const c_void, out: *mut TaskCore) -> i32;
    fn shim_exec_info(bprm: *const c_void, out: *mut ExecInfo) -> i32;
    fn shim_file_fs(file: *const c_void, fs: *mut FsId, mnt_id: *mut u32) -> i32;
    fn shim_file_dev(file: *const c_void, out: *mut FileDev) -> i32;
    fn shim_refuses_write(path: *const c_void, file: *const c_void) -> i32;
    fn shim_path_parts(
        path: *const c_void,
        mnt: *mut *const c_void,
        dentry: *mut *const c_void,
    ) -> i32;
    fn shim_file_path(
        file: *const c_void,
        mnt: *mut *const c_void,
        dentry: *mut *const c_void,
        fmode: *mut u32,
    ) -> i32;
    fn shim_dentry_step(dentry: *const c_void, ino: *mut u64, parent: *mut *const c_void) -> i32;
    fn shim_file_name(file: *const c_void, out: *mut u8, cap: i32) -> i32;
    fn shim_exec_path(bprm: *const c_void, out: *mut u8, cap: i32) -> i32;
    fn shim_nd_filename(nd: *const c_void, out: *mut u8, cap: i32) -> i32;
    fn shim_open_flag(op: *const c_void, out: *mut i32) -> i32;
    fn shim_ptrace(child: *const c_void, tgid: *mut u32, uid: *mut u32) -> i32;
    fn shim_is_descendant(child: *const c_void, ancestor_tgid: u32) -> i32;
    fn shim_bpf_prog_type(attr: *const c_void, out: *mut u32) -> i32;
    fn shim_task_tgid(task: *const c_void, out: *mut u32) -> i32;
    fn shim_task_moment(task: *const c_void, exec: i32, pid: *mut u32, out: *mut u64) -> i32;
    fn shim_task_cgroup_id(task: *const c_void, out: *mut u64) -> i32;
    fn shim_live_cgroup_id(task: *const c_void, out: *mut u64) -> i32;
    fn shim_task_exit_code(task: *const c_void, out: *mut i32) -> i32;
    fn shim_task_is_leader(task: *const c_void) -> i32;
    fn shim_task_group_dead(task: *const c_void) -> i32;
    fn shim_exec_file_id(bprm: *const c_void, out: *mut FileId) -> i32;
    fn shim_file_id(file: *const c_void, out: *mut FileId) -> i32;
    fn shim_inode_file_id(inode: *const c_void, out: *mut FileId) -> i32;
    fn shim_exec_untrusted(bprm: *const c_void) -> i32;
    fn shim_bpf_map_id(map: *const c_void, id: *mut u32) -> i32;
    fn shim_bpf_prog_id(prog: *const c_void, id: *mut u32) -> i32;
    fn shim_prog_len(prog: *const c_void, len: *mut u32) -> i32;
    fn shim_bpf_attach_btf_id(attr: *const c_void, out: *mut u32) -> i32;
    fn shim_prog_writes_ctx(prog: *const c_void) -> i32;
    fn shim_prog_insn(prog: *const c_void, i: u32, raw: *mut u64) -> i32;
    fn shim_mount_unique_id(vfsmnt: *const c_void, id: *mut u64) -> i32;
    fn shim_mount_walk_start(vfsmnt: *const c_void, w: *mut MountWalk);
    fn shim_mount_walk_step(w: *mut MountWalk) -> i32;
    fn shim_path_mount_root(path: *const c_void, mnt: *mut *const c_void) -> i32;
    fn shim_current_mnt_ns_inum(task: *const c_void, inum: *mut u32) -> i32;
    fn shim_task_sees_system_root(task: *const c_void, root_mnt_id: u64) -> i32;
    fn shim_current_exe_file_id(out: *mut FileId) -> i32;
    fn shim_proc_task_knob(file: *const c_void, tgid: *mut u32) -> i32;
    fn shim_kill_switch(file: *const c_void) -> i32;
    fn shim_perf_target_tgid(event: *const c_void, tgid: *mut u32) -> i32;
    fn shim_dentry_file_id(dentry: *const c_void, out: *mut FileId) -> i32;
    fn shim_dentry_name_class(dentry: *const c_void) -> i32;
    fn shim_mount_group(vfsmnt: *const c_void, group: *mut u32) -> i32;
    fn shim_dentry_marks(dentry: *const c_void) -> i32;
    fn shim_open_marks(dentry: *const c_void) -> i32;
    fn shim_inode_cg_self(inode: *const c_void) -> i32;
    fn shim_cg_service_procs(dentry: *const c_void) -> i32;
    fn shim_bpf_prog_insn_cnt(attr: *const c_void, out: *mut u32) -> i32;
    fn shim_sb_magic(sb: *const c_void, magic: *mut u64) -> i32;
    fn shim_path_marks(path: *const c_void) -> i32;
    fn shim_path_own_marks(path: *const c_void) -> i32;
    fn shim_dentry_own_marks(dentry: *const c_void) -> i32;
    fn shim_mount_root_id(vfsmnt: *const c_void, out: *mut FileId) -> i32;
    fn shim_exec_mm(task: *const c_void, out: *mut ExecMm) -> i32;
    fn shim_stdio_inet(task: *const c_void, mask: *mut u32) -> i32;
}

/// Core ids of the current task (pid/tid/ppid/uid/euid + cgroup id).
pub unsafe fn current_core() -> Option<TaskCore> {
    let task = bpf_get_current_task() as *const c_void;
    let mut o: TaskCore = core::mem::zeroed();
    if shim_current_core(task, &mut o) == 0 {
        o.cgroup_id = bpf_get_current_cgroup_id();
        Some(o)
    } else {
        None
    }
}

/// Core ids of an arbitrary `task_struct*`: a guard report about a task
/// other than the current one (plan amendment 13).
pub unsafe fn task_core(task: *const c_void) -> Option<TaskCore> {
    let mut o: TaskCore = core::mem::zeroed();
    if shim_current_core(task, &mut o) == 0 && shim_task_cgroup_id(task, &mut o.cgroup_id) == 0 {
        Some(o)
    } else {
        None
    }
}

/// The cgroup v2 id of what runs of `task`'s process: `Ok(None)` when all of
/// it has exited, an error when that cannot be told.
pub unsafe fn live_cgroup_id(task: *const c_void) -> Result<Option<u64>, ()> {
    let mut id = 0u64;
    match shim_live_cgroup_id(task, &mut id) {
        0 => Ok(Some(id)),
        1 => Ok(None),
        _ => Err(()),
    }
}

/// Exec-file facts of a `linux_binprm*`.
pub unsafe fn exec_info(bprm: *const c_void) -> Option<ExecInfo> {
    let mut o: ExecInfo = core::mem::zeroed();
    if shim_exec_info(bprm, &mut o) == 0 {
        Some(o)
    } else {
        None
    }
}

/// The filesystem and mount id of a `struct file*` (S5 §3.5).
pub unsafe fn file_fs(file: *const c_void) -> Option<(FsId, u32)> {
    let mut fs = FsId::NONE;
    let mut mnt_id = 0u32;
    (shim_file_fs(file, &mut fs, &mut mnt_id) == 0 && fs.is_set()).then_some((fs, mnt_id))
}

/// Thread-group id of an arbitrary `task_struct*`.
/// `task`'s thread id, and a number for its fork and its end, or for its last
/// `exec`, that no other task's has.
pub unsafe fn task_moment(task: *const c_void, exec: bool) -> Option<(u32, u64)> {
    let (mut pid, mut moment) = (0u32, 0u64);
    (shim_task_moment(task, i32::from(exec), &mut pid, &mut moment) == 0).then_some((pid, moment))
}

pub unsafe fn task_tgid(task: *const c_void) -> Option<u32> {
    let mut v: u32 = 0;
    if shim_task_tgid(task, &mut v) == 0 {
        Some(v)
    } else {
        None
    }
}

/// Whether `task` leads its thread group (a process), not a thread
/// (code scanning alert #63); `None` when unread.
pub unsafe fn task_is_leader(task: *const c_void) -> Option<bool> {
    match shim_task_is_leader(task) {
        r if r < 0 => None,
        r => Some(r == 1),
    }
}

/// Whether the exiting `task` was its group's last live thread: the process
/// is gone (code scanning alert #63); `None` when unread.
pub unsafe fn task_group_dead(task: *const c_void) -> Option<bool> {
    match shim_task_group_dead(task) {
        r if r < 0 => None,
        r => Some(r == 1),
    }
}

/// `task->exit_code` of an arbitrary `task_struct*`.
pub unsafe fn task_exit_code(task: *const c_void) -> Option<i32> {
    let mut v: i32 = 0;
    if shim_task_exit_code(task, &mut v) == 0 {
        Some(v)
    } else {
        None
    }
}

/// Family, raw address and big-endian port of a kernel `sockaddr*`.
pub unsafe fn sockaddr(address: *const c_void) -> Option<SockAddr> {
    let mut o: SockAddr = core::mem::zeroed();
    if shim_sockaddr(address, &mut o) == 0 {
        Some(o)
    } else {
        None
    }
}

/// The destination a send names (`struct msghdr*`): `Ok(None)` for a
/// connected socket's send, which names none; `Err` when it cannot be read.
/// An IPv4-mapped address comes back as the IPv4 one, as `sockaddr`'s does.
pub unsafe fn msg_dest(msg: *const c_void) -> Result<Option<SockAddr>, ()> {
    let mut o: SockAddr = core::mem::zeroed();
    match shim_msg_dest(msg, &mut o) {
        0 => Ok(Some(o)),
        1 => Ok(None),
        _ => Err(()),
    }
}

/// Bound local family/address/big-endian port of a `struct socket*`.
/// `struct socket`'s type: `SOCK_STREAM` 1, `SOCK_DGRAM` 2, ...
pub unsafe fn sock_type(sock: *const c_void) -> Option<u16> {
    let mut t = 0u16;
    if shim_sock_type(sock, &mut t) == 0 {
        Some(t)
    } else {
        None
    }
}

/// The family the socket itself has, not the one an address claims.
pub unsafe fn sock_family(sock: *const c_void) -> Option<u16> {
    let mut f = 0u16;
    if shim_sock_family(sock, &mut f) == 0 {
        Some(f)
    } else {
        None
    }
}

pub unsafe fn sock_laddr(sock: *const c_void) -> Option<SockAddr> {
    let mut o: SockAddr = core::mem::zeroed();
    if shim_sock_laddr(sock, &mut o) == 0 {
        Some(o)
    } else {
        None
    }
}

/// Mode, raw `i_rdev` and dentry name (first 64 bytes) of a `struct file*`.
pub unsafe fn file_dev(file: *const c_void) -> Option<FileDev> {
    let mut o: FileDev = core::mem::zeroed();
    if shim_file_dev(file, &mut o) == 0 {
        Some(o)
    } else {
        None
    }
}

/// `(mnt, dentry)` of a `struct path*`.
pub unsafe fn path_parts(path: *const c_void) -> Option<(*const c_void, *const c_void)> {
    let (mut mnt, mut dentry): (*const c_void, *const c_void) =
        (core::ptr::null(), core::ptr::null());
    if shim_path_parts(path, &mut mnt, &mut dentry) == 0 && !mnt.is_null() && !dentry.is_null() {
        Some((mnt, dentry))
    } else {
        None
    }
}

/// Whether the mount of a `struct path*` refuses to have its file opened for
/// writing, as a `struct file*` asks.
pub unsafe fn refuses_write(path: *const c_void, file: *const c_void) -> bool {
    shim_refuses_write(path, file) == 1
}

/// `(f_path.mnt, f_path.dentry, f_mode)` of a `struct file*`.
pub unsafe fn file_path(file: *const c_void) -> Option<(*const c_void, *const c_void, u32)> {
    let (mut mnt, mut dentry): (*const c_void, *const c_void) =
        (core::ptr::null(), core::ptr::null());
    let mut mode = 0u32;
    if shim_file_path(file, &mut mnt, &mut dentry, &mut mode) == 0
        && !mnt.is_null()
        && !dentry.is_null()
    {
        Some((mnt, dentry, mode))
    } else {
        None
    }
}

/// `(i_ino, d_parent)` of a `struct dentry*`; the parent is null at the root
/// of the mount.
pub unsafe fn dentry_step(dentry: *const c_void) -> Option<(u64, *const c_void)> {
    let mut ino = 0u64;
    let mut parent: *const c_void = core::ptr::null();
    if shim_dentry_step(dentry, &mut ino, &mut parent) == 0 {
        Some((ino, parent))
    } else {
        None
    }
}

/// Target `(tgid, uid)` of a ptrace `child` task.
pub unsafe fn ptrace_target(child: *const c_void) -> Option<(u32, u32)> {
    let (mut tgid, mut uid) = (0u32, 0u32);
    if shim_ptrace(child, &mut tgid, &mut uid) == 0 {
        Some((tgid, uid))
    } else {
        None
    }
}

/// True if `ancestor_tgid` is on `child`'s real_parent chain (bounded walk).
pub unsafe fn is_descendant(child: *const c_void, ancestor_tgid: u32) -> bool {
    shim_is_descendant(child, ancestor_tgid) == 1
}

/// Copy the dentry name of a `struct file*` into `out` (NUL-terminated).
pub unsafe fn file_name(file: *const c_void, out: *mut u8, cap: i32) -> bool {
    shim_file_name(file, out, cap) == 0
}

/// `attr->prog_type` of a kernel `union bpf_attr*` (BPF_PROG_LOAD layout).
pub unsafe fn bpf_prog_type(attr: *const c_void) -> Option<u32> {
    let mut v: u32 = 0;
    if shim_bpf_prog_type(attr, &mut v) == 0 {
        Some(v)
    } else {
        None
    }
}

/// Copy `bprm->filename` -- the path execve was given -- into `out`, and
/// return its length without the NUL.
///
/// This hook runs before the new image is installed, so `/proc/<pid>/exe`
/// still names the caller's old image; the path has to come from here if an
/// `exe` rule is to match the program actually being executed.
pub unsafe fn exec_path(bprm: *const c_void, out: *mut u8, cap: i32) -> u16 {
    let n = shim_exec_path(bprm, out, cap);
    // bpf_core_read_str counts the NUL; the wire length does not.
    if n > 1 {
        (n - 1) as u16
    } else {
        0
    }
}

/// `op->open_flag` of a `struct open_flags*`.
pub unsafe fn open_flag(op: *const c_void) -> Option<i32> {
    let mut v: i32 = 0;
    if shim_open_flag(op, &mut v) == 0 {
        Some(v)
    } else {
        None
    }
}

/// Copy `nd->name->name` of a `struct nameidata*` into `out` (NUL-terminated).
pub unsafe fn nd_filename(nd: *const c_void, out: *mut u8, cap: i32) -> bool {
    shim_nd_filename(nd, out, cap) == 0
}

/// Whether the exec now committing must earn no trust mark: traced, sharing
/// its fs_struct, or under seccomp (S5 §1.1). True when unreadable.
pub unsafe fn exec_untrusted(bprm: *const c_void) -> bool {
    shim_exec_untrusted(bprm) != 0
}

/// `FileId` of the image an exec installs (`bprm->file`).
pub unsafe fn exec_file_id(bprm: *const c_void) -> Option<FileId> {
    let mut o = FileId::NONE;
    if shim_exec_file_id(bprm, &mut o) == 0 && o.is_set() {
        Some(o)
    } else {
        None
    }
}

/// `FileId` of a `struct file*`.
pub unsafe fn file_id(file: *const c_void) -> Option<FileId> {
    let mut o = FileId::NONE;
    if shim_file_id(file, &mut o) == 0 && o.is_set() {
        Some(o)
    } else {
        None
    }
}

/// `FileId` of a `struct inode*` (S5 §3).
#[allow(dead_code)]
pub unsafe fn inode_file_id(inode: *const c_void) -> Option<FileId> {
    let mut o = FileId::NONE;
    if shim_inode_file_id(inode, &mut o) == 0 && o.is_set() {
        Some(o)
    } else {
        None
    }
}

/// `map->id` of a `struct bpf_map*`.
pub unsafe fn bpf_map_id(map: *const c_void) -> Option<u32> {
    let mut v = 0u32;
    if shim_bpf_map_id(map, &mut v) == 0 {
        Some(v)
    } else {
        None
    }
}

/// `prog->aux->id` of a `struct bpf_prog*`.
pub unsafe fn bpf_prog_id(prog: *const c_void) -> Option<u32> {
    let mut v = 0u32;
    if shim_bpf_prog_id(prog, &mut v) == 0 {
        Some(v)
    } else {
        None
    }
}

/// `attr->attach_btf_id` of a kernel `union bpf_attr*` (BPF_PROG_LOAD).
pub unsafe fn bpf_attach_btf_id(attr: *const c_void) -> Option<u32> {
    let mut v = 0u32;
    if shim_bpf_attach_btf_id(attr, &mut v) == 0 {
        Some(v)
    } else {
        None
    }
}

/// `prog->aux->kprobe_write_ctx` of a `struct bpf_prog*`; `None` when the
/// kernel has no such field or it cannot be read.
pub unsafe fn prog_writes_ctx(prog: *const c_void) -> Option<bool> {
    match shim_prog_writes_ctx(prog) {
        r if r >= 0 => Some(r == 1),
        _ => None,
    }
}

/// `prog->len` of a `struct bpf_prog*` being loaded (S5 §1.3).
pub unsafe fn prog_len(prog: *const c_void) -> Option<u32> {
    let mut v = 0u32;
    if shim_prog_len(prog, &mut v) == 0 {
        Some(v)
    } else {
        None
    }
}

/// Instruction `i` of a `struct bpf_prog*` being loaded, as the raw 8 bytes
/// of its `struct bpf_insn` (S5 §1.3).
pub unsafe fn prog_insn(prog: *const c_void, i: u32) -> Option<u64> {
    let mut v = 0u64;
    if shim_prog_insn(prog, i, &mut v) == 0 {
        Some(v)
    } else {
        None
    }
}

/// `mount.mnt_id_unique` of the mount behind a `struct vfsmount*`.
pub unsafe fn mount_unique_id(vfsmnt: *const c_void) -> Option<u64> {
    let mut v = 0u64;
    if shim_mount_unique_id(vfsmnt, &mut v) == 0 {
        Some(v)
    } else {
        None
    }
}

/// A walk over the subtree of the mount behind a `struct vfsmount*`.
pub unsafe fn mount_walk_start(vfsmnt: *const c_void) -> MountWalk {
    let mut w: MountWalk = core::mem::zeroed();
    shim_mount_walk_start(vfsmnt, &mut w);
    w
}

/// Examine `w.cur` and step to the next mount; false when unreadable.
pub unsafe fn mount_walk_step(w: &mut MountWalk) -> bool {
    shim_mount_walk_step(w) == 0
}

/// `(path->mnt, whether path is that mount's root)` of a `struct path*`.
pub unsafe fn path_mount_root(path: *const c_void) -> Option<(*const c_void, bool)> {
    let mut mnt: *const c_void = core::ptr::null();
    match shim_path_mount_root(path, &mut mnt) {
        r if r >= 0 && !mnt.is_null() => Some((mnt, r == 1)),
        _ => None,
    }
}

/// nsfs inode number of the current task's mount namespace.
pub unsafe fn current_mnt_ns_inum() -> Option<u32> {
    let task = bpf_get_current_task() as *const c_void;
    let mut v = 0u32;
    if shim_current_mnt_ns_inum(task, &mut v) == 0 {
        Some(v)
    } else {
        None
    }
}

/// Whether `task` sees the system's file tree: its root directory is the
/// root of the mount `root_mnt_id` names, PID 1's root -- not a chroot, nor
/// a mount namespace's copy (code scanning alert #99). `None` when it cannot
/// be read.
pub unsafe fn task_sees_system_root(task: *const c_void, root_mnt_id: u64) -> Option<bool> {
    match shim_task_sees_system_root(task, root_mnt_id) {
        1 => Some(true),
        0 => Some(false),
        _ => None,
    }
}

/// `FileId` of the current task's executable.
pub unsafe fn current_exe_file_id() -> Option<FileId> {
    let mut o = FileId::NONE;
    if shim_current_exe_file_id(&mut o) == 0 && o.is_set() {
        Some(o)
    } else {
        None
    }
}

/// A `/proc/<pid>/` file whose write changes that task rather than its
/// writer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ProcKnob {
    /// `oom_score_adj`, `oom_adj`: the OOM killer's choice (S5 §1.2).
    Oom,
    /// `autogroup`, `timerslack_ns`: its scheduling (S5 §1.5).
    Sched,
}

/// For one of those files: `Some((class, Some(tgid)))` of its task, or
/// `Some((class, None))` when the task cannot be read; `None` for any other
/// file.
pub unsafe fn proc_task_knob(file: *const c_void) -> Option<(ProcKnob, Option<u32>)> {
    let mut v = 0u32;
    let r = shim_proc_task_knob(file, &mut v);
    let class = match r.abs() {
        1 => ProcKnob::Oom,
        2 => ProcKnob::Sched,
        _ => return None,
    };
    Some((class, (r > 0).then_some(v)))
}

/// Is a `struct file*` one of the kernel's kill switches, in whichever mount of procfs or
/// sysfs (S5 §1.2)?
pub unsafe fn kill_switch(file: *const c_void) -> bool {
    shim_kill_switch(file) == 1
}

/// A perf event's target task's tgid: `Some(None)` for an event with none,
/// `None` when unreadable.
pub unsafe fn perf_target_tgid(event: *const c_void) -> Option<Option<u32>> {
    let mut v = 0u32;
    match shim_perf_target_tgid(event, &mut v) {
        1 => Some(Some(v)),
        0 => Some(None),
        _ => None,
    }
}

/// `FileId` of a `struct dentry*`'s inode.
pub unsafe fn dentry_file_id(dentry: *const c_void) -> Option<FileId> {
    let mut o = FileId::NONE;
    if shim_dentry_file_id(dentry, &mut o) == 0 && o.is_set() {
        Some(o)
    } else {
        None
    }
}

/// `FileId` of the root of the mount behind a `struct vfsmount*` (S5 §3.3).
pub unsafe fn mount_root_id(vfsmnt: *const c_void) -> Option<FileId> {
    let mut o = FileId::NONE;
    (shim_mount_root_id(vfsmnt, &mut o) == 0 && o.is_set()).then_some(o)
}

/// The `NAME_*` classes of a dentry's name; `None` when unreadable.
pub unsafe fn dentry_name_class(dentry: *const c_void) -> Option<u32> {
    match shim_dentry_name_class(dentry) {
        c if c >= 0 => Some(c as u32),
        _ => None,
    }
}

/// The shared peer group of the mount behind a `struct vfsmount*`; 0 when
/// it is not shared.
pub unsafe fn mount_group(vfsmnt: *const c_void) -> Option<u32> {
    let mut v = 0u32;
    if shim_mount_group(vfsmnt, &mut v) == 0 {
        Some(v)
    } else {
        None
    }
}

/// The file guard's marks (`GUARD_IDS`, S5 §1.4) on a `struct dentry*` and
/// up to seven of its ancestors, OR-ed.
pub unsafe fn dentry_marks(dentry: *const c_void) -> u32 {
    shim_dentry_marks(dentry) as u32
}

/// The marks a write-open of a `struct dentry*` meets: `dentry_marks`, with
/// `GM_CG_SELF | GM_CG_CTL` added for `cgroup.kill` or `cgroup.freeze`
/// directly in a guarded cgroup or a parent of one (S5 §1.5).
pub unsafe fn open_marks(dentry: *const c_void) -> u32 {
    shim_open_marks(dentry) as u32
}

/// Is a `struct inode*` a regular file that itself carries `GM_CG_SELF` --
/// one of the daemon's cgroup's files (S5 §1.5)?
pub unsafe fn inode_cg_self(inode: *const c_void) -> bool {
    shim_inode_cg_self(inode) == 1
}

/// Is a `struct dentry*` the daemon's unit's own `cgroup.procs`
/// (`DAEMON_SLICE/DAEMON_SERVICE/cgroup.procs`, S5 §4 gauntlet P1)?
pub unsafe fn cg_service_procs(dentry: *const c_void) -> bool {
    shim_cg_service_procs(dentry) == 1
}

/// `BPF_PROG_LOAD`'s `insn_cnt` from a `union bpf_attr*` (the kernel's
/// copy); `None` when unreadable.
pub unsafe fn bpf_prog_insn_cnt(attr: *const c_void) -> Option<u32> {
    let mut n = 0u32;
    (shim_bpf_prog_insn_cnt(attr, &mut n) == 0).then_some(n)
}

/// `s_magic` of a `struct super_block*`; `None` when unreadable.
pub unsafe fn sb_magic(sb: *const c_void) -> Option<u64> {
    let mut m = 0u64;
    (shim_sb_magic(sb, &mut m) == 0).then_some(m)
}

/// The same from a `struct path*`'s dentry.
pub unsafe fn path_marks(path: *const c_void) -> u32 {
    shim_path_marks(path) as u32
}

/// The marks on a `struct path*`'s own inode only; `None` when unreadable.
pub unsafe fn path_own_marks(path: *const c_void) -> Option<u32> {
    match shim_path_own_marks(path) {
        m if m >= 0 => Some(m as u32),
        _ => None,
    }
}

/// The marks on a `struct dentry*`'s own inode only; 0 when it has none or it cannot be read.
pub unsafe fn dentry_own_marks(dentry: *const c_void) -> u32 {
    shim_dentry_own_marks(dentry).max(0) as u32
}

/// The argument and environment bounds of `task`'s mm (S5 §3.2).
pub unsafe fn exec_mm(task: *const c_void) -> Option<ExecMm> {
    let mut o: ExecMm = core::mem::zeroed();
    (shim_exec_mm(task, &mut o) == 0).then_some(o)
}

/// fds 0..=2 of `task` that are `AF_INET`/`AF_INET6` sockets, as bits
/// (S5 §3.2); 0 when the fd table cannot be read.
pub unsafe fn stdio_inet(task: *const c_void) -> u32 {
    let mut m = 0u32;
    if shim_stdio_inet(task, &mut m) == 0 {
        m
    } else {
        0
    }
}
