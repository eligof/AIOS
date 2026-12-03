# sentinel-ebpf: the kernel ABI `sentineld` loads

This crate is the eBPF object (Aya, `no_std`, target `bpfel-unknown-none`) plus a C CO-RE shim (`c/core.c`, `c/vmlinux_min.h`, `c/shim_types.h`). `sentineld` embeds the built object and loads, configures, attaches and pins it (`sentinel/crates/sentineld/src/loader.rs`, `RealKernel::load`). `ebpf-loadtest` is the stand-in many VM scenarios load: the same object, a subset of the programs, no pins; the others run `sentineld` itself.

The shared types live in `sentinel-common` (`wire.rs`, `rule.rs`, `facts.rs`, `event.rs`); both sides compile against them, and `wire.rs` asserts at compile time that `EventHeader` is 80 bytes, `KConfig` and `FileId` 24, and `RawEvent` a multiple of 8. The loader lists (`MAP_NAMES`, `LSM_PROGRAMS`, `OTHER_PROGRAMS`, `TRACING_PROGRAMS`, `PINNED_LINKS`) are in `loader.rs`, kept consistent by its unit tests; a start fails if the object lacks a name they hold. Design: S5 spec §1 (`docs/superpowers/specs/2026-12-02-sentinel-s5-design.md`), its known limits in §1.8; core design §8 and §17.7–§17.10.

## Maps

25 maps (`MAP_NAMES`). Every one is pinned at `/sys/fs/bpf/aios-sentinel/maps/<NAME>` and every one is in `GUARDED_BPF`: no process but the daemon gets an fd to one. `bpf` refuses `BPF_MAP_GET_FD_BY_ID` of a guarded id and every `BPF_OBJ_GET` but PID 1's, and `bpf_map` refuses every new fd to a guarded map, PID 1's included.

| Name | Type | Key → value | Entries | Written by | Purpose |
|---|---|---|---|---|---|
| `EVENTS` | ring buffer | `RawEvent` records | 8 MiB | kernel | the event stream; the daemon's drain thread reads it |
| `DROPS` | per-CPU array | `u32` → `u64` | 1 | kernel | events lost to a full ring; the daemon raises `sensor-overflow` (high) |
| `HEARTBEAT` | array | `u32` → `u64` | 1 | daemon | `CLOCK_MONOTONIC` ns of the last beat; 0 = never started |
| `LOCKDOWN_COUNTS` | array | `u32` → `u64` | 8 (`NHOOKS`) | kernel | denials per hook while locked down or quarantined (slots below) |
| `RULES` | array | `u32` → `KRule` | 128 (`MAX_RULES` × `NSETS`) | daemon | compiled kernel rules; rule `i` of set `s` at `rule_slot(s, i)` |
| `RULE_COUNT` | array | `u32` → `u32` | 2 | daemon | valid rules per set |
| `ACTIVE_SET` | array | `u32` → `u32` | 1 | daemon | the set the hooks read (0/1) |
| `MOUNTS` | hash | `mount_key(set, mnt_id)` `u64` → `u32` | 64 | daemon | `exe_on` slot bits by mount id, per set |
| `CIDRS` | array | `u32` → `CidrEntry` | 64 | daemon | destination prefixes, set `s` at `cidr_slot(s, i)` |
| `PORTS` | array | `u32` → `PortRange` | 64 | daemon | port ranges, set `s` at `port_slot(s, i)` |
| `UID_LITERALS` | array | `u32` → `u32` | 60 | daemon | uid literals, set `s` at `uid_slot(s, i)`; unused = `u32::MAX` (0 would match root) |
| `RCU_BARRIER` | array of maps (BTF) | `u32` → inner map fd | 1 | daemon | the swap's grace-period wait; no program reads it |
| `RCU_INNER` | array (BTF) | `u32` → `u32` | 1 | daemon | the inner map the wait stores into `RCU_BARRIER[0]` |
| `QUARANTINE` | hash | cgroup id `u64` → `u8` | 1024 | daemon | cgroups whose `connect`/`sendmsg` are refused |
| `CONFIG` | array | `u32` → `KConfig` | 1 | daemon, every start | flags, lockdown threshold, ids (below) |
| `TRUST` | task storage (BTF, `src/storage.rs`) | task → `u32` marks | — | kernel; daemon once | `MARK_DAEMON`, `MARK_LOADER` (below) |
| `SENTINEL_EXE` | array | `u32` → `FileId` | 1 | daemon, first start | the executable `exec_commit` trusts |
| `SHUTDOWN_EXE` | array | `u32` → `FileId` | 1 | daemon, every start | systemd-shutdown: PID 1 running it is exempt where noted |
| `GUARDED_SYSFILES` | hash | `FileId` → `u32` `SYSFILE_*` | 128 | daemon, every start | PID 1's loader and manager files, `/`, `/etc`, `/run`, `/usr`, the kill switches |
| `GUARDED_BPF` | hash | `bpf_guard_key(kind, id)` `u64` → `u8` | 256 | daemon | Sentinel's maps, programs, links, the mounts its pins hang on and the own mounts of `/usr`, `/etc`, `/run` |
| `GUARDED_MNTPTS` | hash | `FileId` → `u8` | 8 | daemon | the inodes those mounts sit on (a peer's copy of one is found by its mountpoint) |
| `GUARD_IDS` | hash, defined in `c/core.c` | `FileId` → `u32` `GM_*` | 1024 (`MAX_GUARD_IDS`) | daemon | the file guard's and the cgroup guard's marks |
| `BPF_LOADERS` | hash | `FileId` → `u8` | 16 | daemon, every start | `[sentinel] bpf_loaders` |
| `DENY_KFUNCS` | hash | BTF id `u32` → `u8` | 32 | daemon, every start | kfuncs and struct_ops types no program but the daemon's may use; key 0 = resolved |
| `CGROUP_MOVE` | array | `u32` → `u64` `pid_tgid` | 1 | kernel | the thread whose `cgroup.procs`/`cgroup.threads` write names one of the daemon's tasks |

- `GUARD_IDS` is C because the dentry walk that reads it is C. It is `const` (else bpf-linker puts it in a second `.maps` section aya never reads) and `build.rs` passes `--export=GUARD_IDS` (else its relocations name the section symbol and aya binds another map).
- aya 0.16 opens `TRUST` only as `Map::Unsupported` (`EbpfLoader::allow_unsupported_maps`); user space reads and writes it with raw pidfd-keyed `BPF_MAP_*_ELEM` (`sentinel-sys::bpfsys::task_storage_{get,set}`).
- Loader newtypes (`PodConfig`, `PodRule`, `PodFileId`, …) implement `aya::Pod` for the foreign wire types.

### Map keys and value bits

- `GUARDED_BPF` key: `bpf_guard_key(kind, id) = kind << 56 | id`. Kinds: `BPF_KIND_MAP` 1, `BPF_KIND_PROG` 2, `BPF_KIND_LINK` 3 (each its own id space), `BPF_KIND_MOUNT` 4 (a mount's never-reused 64-bit unique id).
- `GUARD_IDS` value: `GM_GUARD` 1 (Sentinel's: no write-open, create, rename, link, truncate, attribute change or unlink at or under it), `GM_ANCESTOR` 2 (a parent of a guarded directory: a mount over it is reported), `GM_CG_SELF` 4 (the daemon's cgroup or its slice, every file in them), `GM_CG_ANCESTOR` 8 (a parent cgroup: its `cgroup.kill`/`cgroup.freeze` refused by name), `GM_CG_CTL` 16 (a guarded `cgroup.kill`/`cgroup.freeze`: refused to PID 1 too, unless it runs systemd-shutdown).
- `GUARDED_SYSFILES` value: `SYSFILE_KILL_SWITCH` 1, `SYSFILE_ETC` 2, `SYSFILE_LOADER` 4, `SYSFILE_SYSTEMD` 8, `SYSFILE_CONFD` 16, `SYSFILE_RUN` 32, `SYSFILE_KEEP` 64, `SYSFILE_USR` 128, `SYSFILE_ROOT` 256. Names are classed in the kernel (`NAME_LD`, `NAME_SYSCONF`, `NAME_SYSTEMD`, `NAME_NEXTROOT`, `NAME_ROOT`) and judged by `guarded_name(dir_bits, class)`.
- `LOCKDOWN_COUNTS` slots: 0 `connect` (lockdown, and a quarantined connect), 1 `exec` (lockdown), 2 `sendmsg` (quarantine), 3–6 unused, 7 `probe` (the `probe` tracepoint's heartbeat self-test, `ebpf-loadtest` only). Names: `sentineld/src/lockdown.rs` `HOOK_NAMES`.
- `DENY_KFUNCS`: the vmlinux BTF ids of `DENY_KFUNC_NAMES` (`bpf_send_signal_task`, `bpf_task_work_schedule_signal`, `bpf_task_work_schedule_resume`, `crash_kexec`, `bpf_binprm_set_interp`, `bpf_binprm_set_interp_arg`, `bpf_binprm_select_interp`, `bpf_binprm_set_flags`) and of `DENY_STRUCT_OPS_NAMES` (`sched_ext_ops`, `sched_ext_ops_cid`), resolved from `/sys/kernel/btf/vmlinux` at every start, plus key `DENY_KFUNCS_RESOLVED` (0, BTF `void`). The list is tied to the kernel version: re-audit it on every kernel bump.

## Programs

48 programs are loaded by the daemon: 39 LSM, 2 BTF tracepoints, 6 fexit, 1 tracepoint. 47 links are pinned at `/sys/fs/bpf/aios-sentinel/links/<program>` (`PINNED_LINKS`) and held by the daemon for its lifetime; `memfd` attaches through a perf event, which has no `FdLink`, so every start (first or restart) attaches it again. Every link, its program and `memfd`'s program are in `GUARDED_BPF`; `bpf_prog` refuses every new fd to a guarded program. A link fd passes no LSM hook: only `bpf`'s refusals (by id, and `BPF_OBJ_GET` but PID 1's) keep Sentinel's links from other processes. `probe` (tracepoint) is loaded only by `ebpf-loadtest`'s heartbeat self-test.

### LSM programs (`LSM_PROGRAMS`, attach order)

`Lsm::load` takes the **kernel hook name**. "ret@N": the chained verdict is `ctx.arg::<i64>(N)` (N = the hook's argument count); a non-zero one is returned as is. `exec_commit` and `task_alloc` attach first (a thread spawned before `task_alloc` attached would carry no mark); `bpf` attaches last, so the loader's own setup calls are not observed. If an LSM program fails to attach the daemon stops there and runs degraded (tracing only, spec §12).

| # | Program | Hook | ret@ | Does |
|---|---|---|---|---|
| 1 | `exec_commit` | `bprm_committed_creds` | void | sets the TRUST marks the new image earns, clears the rest (below) |
| 2 | `task_alloc` | `task_alloc` | 2 | copies the creator's marks to the new task; -ENOMEM if a marked task's child cannot carry them |
| 3 | `exec` | `bprm_check_security` | 1 | Exec event; kernel exec rules; lockdown: exec only from `CONFIG.usr_mnt_id` |
| 4 | `connect` | `socket_connect` | 3 | quarantine; Connect event (not loopback, not `AF_UNIX`); rules; lockdown |
| 5 | `sendmsg` | `socket_sendmsg` | 3 | quarantine only |
| 6 | `listen` | `socket_listen` | 2 | Listen event (not loopback); rules |
| 7 | `open` | `file_open` | 1 | write-opens: daemon's `oom_score_adj`/`oom_adj`/`autogroup`/`timerslack_ns`, kill switches, PID 1's loader files, the file guard, the cgroup guard; device-node Open events and rules |
| 8 | `ptrace` | `ptrace_access_check` | 2 | attach-mode checks of the daemon or PID 1 refused; read-mode checks pass unreported; Ptrace event; rules |
| 9 | `module_read` | `kernel_read_file` | 3 | Module event (`READING_MODULE` 2, `READING_MODULE_COMPRESSED` 7) |
| 10 | `module_data` | `kernel_load_data` | 2 | Module event (`init_module` from memory) |
| 11 | `signal` | `task_kill` | 4 | signals to the daemon: reported, refused to all but the daemon and PID 1 as systemd-shutdown |
| 12 | `guard_sigio` | `file_send_sigiotask` | 3 | `F_SETOWN`/`F_SETSIG` signals to the daemon refused; reported as a Signal event about the target |
| 13 | `guard_rlimit` | `task_setrlimit` | 3 | the daemon's limits: only the daemon |
| 14 | `guard_sched` | `task_setscheduler` | 1 | the daemon's policy, priority, affinity: only the daemon |
| 15 | `guard_nice` | `task_setnice` | 2 | the daemon's nice value: only the daemon |
| 16 | `guard_ioprio` | `task_setioprio` | 2 | the daemon's I/O priority: only the daemon |
| 17 | `guard_perf` | `perf_event_alloc` | 1 | per-task perf events aimed at the daemon (`CONFIG.daemon_tgid`): only the daemon |
| 18 | `guard_unlink` | `path_unlink` | 2 | file guard; PID 1's loader names |
| 19 | `guard_rmdir` | `path_rmdir` | 2 | the same |
| 20 | `guard_rename` | `path_rename` | 5 | file guard on both names; loader names on both |
| 21 | `guard_truncate` | `path_truncate` | 1 | file guard |
| 22 | `guard_setattr` | `inode_setattr` | 3 | file guard (mode, owner, times, size; `ftruncate`, `O_RDONLY\|O_TRUNC`) |
| 23 | `guard_fileattr` | `inode_file_setattr` | 2 | file guard (`chattr` flags) |
| 24 | `guard_setxattr` | `inode_setxattr` | 6 | file guard |
| 25 | `guard_removexattr` | `inode_removexattr` | 3 | file guard |
| 26 | `guard_link` | `path_link` | 3 | file guard on source and destination; loader names |
| 27 | `guard_mkdir` | `path_mkdir` | 3 | file guard; loader names; a child cgroup of the daemon's |
| 28 | `guard_mknod` | `path_mknod` | 4 | file guard (also `open(O_CREAT)`); loader names |
| 29 | `guard_symlink` | `path_symlink` | 3 | file guard; loader names |
| 30 | `guard_bpf_map` | `bpf_map` | 2 | backstop: any new fd to a guarded map |
| 31 | `guard_bpf_prog` | `bpf_prog` | 1 | backstop: any new fd to a guarded program; a program that writes its context (`kprobe_write_ctx`) |
| 32 | `guard_umount` | `sb_umount` | 2 | unmounting a mount the pins hang on or an own mount of `/usr`, `/etc`, `/run`, or a peer's copy of one: only PID 1 as systemd-shutdown (not the daemon either); a subtree too large to walk |
| 33 | `guard_move_mount` | `move_mount` | 2 | moving or covering such a mount; mounts over PID 1's files or `/usr`; the file guard's mount rule |
| 34 | `guard_sb_mount` | `sb_mount` | 5 | `MS_MOVE` in PID 1's namespace, propagation changes of guarded mounts, mounts over the pins or PID 1's files; the file guard's mount rule |
| 35 | `guard_prog_load` | `bpf_prog_load` | 4 | the instruction scan of every load but the daemon's; sched_ext struct_ops |
| 36 | `guard_pivotroot` | `sb_pivotroot` | 2 | `pivot_root(2)` in PID 1's mount namespace |
| 37 | `guard_cgroup_move` | `inode_permission` | 2 | the write check without an open: a move of the daemon (`CGROUP_MOVE`), `CLONE_INTO_CGROUP` into its cgroup |
| 38 | `guard_cgroup_v1` | `sb_set_mnt_opts` | 4 | a cgroup v1 superblock, by `mount(2)` or `fsconfig(2)` |
| 39 | `bpf` | `bpf` | 4 | Bpf event; hostile program types, `BPF_OBJ_GET`, `*_GET_FD_BY_ID` of guarded ids |

### Tracing programs

| Program | Kind | Attach point | Does |
|---|---|---|---|
| `fork` | BTF tracepoint | `sched_process_fork` | Fork event |
| `exit` | BTF tracepoint | `sched_process_exit` | Exit event |
| `write_refused` | fexit | `path_openat` | WriteRefused event on `-EROFS` (`do_filp_open` is not in this kernel's BTF; a read-only mount fails before `file_open`) |
| `cgroup_move_start` | fexit | `cgroup_procs_write_start` | the task a `cgroup.procs`/`cgroup.threads` write names; sets or clears `CGROUP_MOVE` |
| `cgroup_move_procs` | fexit | `cgroup_procs_write` | end of a cgroup2 move: the writer's own slot cleared (`cgroup_procs_write_finish` is inlined on 7.3) |
| `cgroup_move_threads` | fexit | `cgroup_threads_write` | the same for `cgroup.threads` |
| `cgroup_move_v1_procs` | fexit | `cgroup1_procs_write` | the same on v1; a move of the daemon is reported (`cgroup-v1`) |
| `cgroup_move_v1_tasks` | fexit | `cgroup1_tasks_write` | the same for v1 `tasks` |
| `memfd` | tracepoint | `syscalls/sys_enter_memfd_create` | Memfd event (not pinnable) |

## `RawEvent` wire layout (`sentinel-common/src/wire.rs`)

`RawEvent { hdr: EventHeader, payload: EventPayload }`, `repr(C)`, 600 bytes (80 + the 520-byte union, sized to `ExecPayload`). Read ring items with `read_unaligned` after checking `len >= size_of::<RawEvent>()`.

`EventHeader`, 80 bytes:

| Offset | Field | Type | Meaning |
|---|---|---|---|
| 0 | `kind` | `u8` | `EventKind` |
| 1 | `kverdict` | `u8` | `KVerdict`: None 0, Denied 1, WouldDeny 2 |
| 2 | `guard` | `u8` | `GuardReason`; 0 = not a self-guard event |
| 3 | `set` | `u8` | the rule set (0/1) the event was judged by: `fill_header` reads `ACTIVE_SET` once and the facts and the rule walk use this copy |
| 4 | `matched_rule` | `i32` | position of the matched rule within `set`; -1 none |
| 8 | `pid` | `u32` | tgid |
| 12 | `tid` | `u32` | thread id |
| 16 | `ppid` | `u32` | real parent's tgid |
| 20 | `uid` | `u32` | real uid |
| 24 | `euid` | `u32` | effective uid |
| 28 | `_pad1` | `u32` | 0 |
| 32 | `cgroup_id` | `u64` | cgroup v2 id |
| 40 | `ts_ns` | `u64` | `bpf_ktime_get_ns` (`CLOCK_MONOTONIC`) |
| 48 | `facts` | `[u32; 7]` | fact groups: `G_FLAGS` 0, `G_UID` 1, `G_MOUNT` 2, `G_DEST` 3, `G_PORT` 4, `G_DEVICE` 5, `G_PTRACE` 6 |
| 76 | `_pad2` | `u32` | 0 |

The header describes the current task, except a `guard_sigio` refusal, which describes its target (the daemon): `file_send_sigiotask` may run in interrupt context, where the current task is a bystander.

`EventKind`: Exec 0, Fork 1, Exit 2, Connect 3, Listen 4, Open 5, WriteRefused 6, Memfd 7, Ptrace 8, Module 9, Bpf 10, Signal 11 (Dns 12 is made in user space; no program emits it).

Payloads by kind:

- Exec → `ExecPayload { exe [256], argv [256], exe_len u16, argv_len u16, mnt_id u32 }`. `exe` is `bprm->filename` as the caller spelled it (the hook runs before the new image is installed, so `/proc/<pid>/exe` is still the caller's); `argv` is not filled (`argv_len` 0), user space reads `/proc/<pid>/cmdline`.
- Fork, Exit → `ProcPayload { child_pid u32, exit_code i32 }`.
- Connect, Listen → `NetPayload { family u16 (2/10), proto u16, addr [16], port u16, _pad u16 }`.
- Open, WriteRefused → `OpenPayload { path [256], path_len u16, dev_class u8 (0 none, 1 camera, 2 mic, 3 input, 4 uinput, 5 hidraw), _pad u8, mode u32 }`. A self-guard report that is an Open event has an empty payload.
- Memfd → `MemfdPayload { name [64], flags u32, _pad u32 }`.
- Ptrace → `PtracePayload { target_pid, target_uid, mode, _pad }` (`u32` each).
- Module → `ModulePayload { name [64], read_id u32, _pad u32 }`.
- Bpf → `BpfPayload { cmd, prog_type, id, _pad }` (`u32` each). `cmd` is the `bpf(2)` command, or 1000 (`BPF_CMD_MAP_FD_HOOK`, `guard_bpf_map`), 1001 (`BPF_CMD_PROG_FD_HOOK`, `guard_bpf_prog`), 1002 (`BPF_CMD_PROG_LOAD_HOOK`, the instruction scan). `id`: the object a `*_GET_FD_BY_ID` (13, 14, 30) or a backstop asked for; for 1002 the index of the first refused instruction; for a refused struct_ops load (cmd 5) its `attach_btf_id`; else 0.
- Signal → `SignalPayload { target_pid u32, sig u32 }`.

## Self-guard events

A self-guard event carries `hdr.guard`; the daemon raises a critical `self-guard` alert for each, `event.guard` the reason's name. `kverdict` Denied marks a refusal; a reason reported without one (Mount over an ancestor, CgroupV1) is `alerted`. Every guard decides before it reserves a ring slot: a full ring loses the report, never the refusal.

| Value | `GuardReason` | `event.guard` | Event kind | What |
|---|---|---|---|---|
| 1 | `File` | `file` | Open | a write, create, rename, link, truncate, attribute or xattr change, or unlink of Sentinel's files, its executable or PID 1's code |
| 2 | `Signal` | `signal` | Signal | a signal to the daemon (`task_kill`; `file_send_sigiotask`, about the target) |
| 3 | `Ptrace` | `ptrace` | Ptrace (Open if the target is unreadable) | an attach-mode check of the daemon or PID 1 |
| 4 | `BpfLoad` | `bpf-load` | Bpf | a hostile program type, a refused helper or kfunc, a sched_ext struct_ops, a context-writing program |
| 5 | `BpfFd` | `bpf-fd` | Bpf | an fd to one of Sentinel's objects; any `BPF_OBJ_GET` but PID 1's |
| 6 | `Umount` | `umount` | Open | unmounting, moving, covering or changing the propagation of a mount the pins hang on, or of an own mount of `/usr`, `/etc`, `/run` |
| 7 | `Cgroup` | `cgroup` | Open | a write in the daemon's cgroup or slice, `cgroup.kill`/`cgroup.freeze` of a parent, a child cgroup, `CLONE_INTO_CGROUP` into it, a move of the daemon |
| 8 | `Mount` | `mount` | Open | a mount on a guarded inode (refused) or over an ancestor of one (reported) |
| 9 | `Rlimit` | `rlimit` | Open | a change to the daemon's resource limits |
| 10 | `OomAdj` | `oom-adj` | Open | a write-open of the daemon's `oom_score_adj` or `oom_adj` |
| 11 | `Perf` | `perf` | Open | a perf event aimed at one of the daemon's threads |
| 12 | `Loader` | `loader` | Open | a change to what PID 1 reads or runs when it starts again |
| 13 | `KillSwitch` | `kill-switch` | Open | a write-open of `/proc/sysrq-trigger`, `hard_offline_page`, `soft_offline_page` |
| 14 | `PivotRoot` | `pivot-root` | Open | `pivot_root(2)` in PID 1's mount namespace |
| 15 | `Sched` | `sched` | Open | a change to the daemon's scheduling, or a write-open of its `autogroup`/`timerslack_ns` |
| 16 | `CgroupV1` | `cgroup-v1` | Open | the daemon moved into a v1 hierarchy mounted before the guard (reported only) |
| 17 | `CgroupV1Mount` | `cgroup-v1-mount` | Open | mounting a cgroup v1 hierarchy |

### What a program load may not do

- `bpf` refuses hostile types to all but the daemon, PID 1 included: kprobe 2, tracepoint 5, perf_event 7, raw_tracepoint 17, raw_tracepoint_writable 24, tracing 26, ext 28, lsm 29. A `MARK_LOADER` task may load 2, 5, 7 and 17 (`loader_prog_type`).
- `guard_prog_load` walks every load but the daemon's, of every type, in the kernel's copy of the instructions (before the verifier rewrites calls), with `bpf_loop` up to 8 Mi instructions; an unreadable instruction or an incomplete walk refuses. Refused: helper calls 36 (`bpf_probe_write_user`), 58 (`bpf_override_return`), 109 (`bpf_send_signal`), 117 (`bpf_send_signal_thread`); a vmlinux kfunc call (`off` 0) in `DENY_KFUNCS`; any kfunc call by a loader loading one of its own types, and by anyone but PID 1 while the set is unresolved; any call with a source the verifier would reject. A struct_ops program for `sched_ext_ops`/`sched_ext_ops_cid` is refused, and every struct_ops program while the set is unresolved. bpf-to-bpf calls pass.
- `guard_bpf_prog` (after the verifier) refuses a program with `bpf_prog_aux.kprobe_write_ctx` set (a kprobe-type program attached as a uprobe may write pt_regs); where the field is missing or unreadable it refuses a loader's program.

## `CONFIG` (`KConfig`, 24 bytes)

| Offset | Field | Type | Meaning |
|---|---|---|---|
| 0 | `lockdown_after_ns` | `u64` | heartbeat staleness after which the kernel locks down (`lockdown_after`, 2–30 s, default 5 s) |
| 8 | `daemon_tgid` | `u32` | the daemon's tgid, for protection only, never trust: refuses write-opens of its `/proc` knobs and perf events aimed at it, where the task is named by a procfs inode or a perf event rather than a trusted pointer. 0 = unset |
| 12 | `flags` | `u32` | `CFG_ENFORCE` 1 (kernel deny rules deny; else WouldDeny), `CFG_SELFGUARD` 2 (every self-guard) |
| 16 | `usr_mnt_id` | `u32` | mount id of `/usr`: the lockdown allows exec only from it |
| 20 | `mnt_ns_inum` | `u32` | nsfs inode of PID 1's mount namespace (the daemon runs only there): `MS_MOVE`, `pivot_root` and the mount rules judge by it. 0 = unset |

Every start writes `CONFIG` whole. `--no-enforce` and `--no-selfguard` clear the flags and raise a critical `unguarded-start` alert.

## `FileId`

The filesystem identity of an inode, the same through every bind mount, mount namespace and hardlink (a mount id is not): `FileId { kind u32, dev u32, id u64, ino u64 }`, 24 bytes, no padding (the kernel hashes it byte for byte); equality takes every field.

- `kind` 1 (`FILE_ID_BTRFS`): `dev` is the subvolume's anonymous device (`BTRFS_I(inode)->root->anon_dev`, `statx` `stx_dev`), `id` the subvolume id (`root->root_key.objectid`, `statx` `stx_subvol`, kernel 6.10+).
- `kind` 2 (`FILE_ID_DEV`): `dev` and `id` are both the superblock's `s_dev`.
- `dev` is in the kernel's encoding, `major << 20 | minor`. `kind` 0 is `FileId::NONE`.
- Kernel: `shim_file_id`, `shim_inode_file_id`, `shim_dentry_file_id`, `shim_exec_file_id` (`c/core.c`). User space: `sentinel-sys::fileid::{of_fd, of_path}`.
- On overlayfs a regular file's kernel `FileId` (the backing layer's) is not the one `statx` reports: nothing that must match the kernel's identity may live there (spike row f; dev and VM only, production `/usr` is btrfs). `fileid::on_overlayfs` tells.

## TRUST marks and exec safety

`TRUST` holds `MARK_DAEMON` (1) and `MARK_LOADER` (2) per task. Trust is never a tgid.

- `exec_commit` (`bprm_committed_creds`, after the point of no return) gives the new image `MARK_DAEMON` if its `FileId` is `SENTINEL_EXE`, `MARK_LOADER` if it is in `BPF_LOADERS`, and clears every other mark.
- No mark for an exec someone else can drive (`shim_exec_untrusted`, fails closed): `bprm->unsafe` has `LSM_UNSAFE_PTRACE` or `LSM_UNSAFE_SHARE`, or the task runs under seccomp (`seccomp.mode != 0`). `sentineld` is linked statically, so no dynamic loader runs code before its own in a marked exec. The unit installs no seccomp filter (a bats test forbids the directives that would).
- `task_alloc` copies the marks to every new thread and process; they die with the task.
- The first start marks itself through a pidfd-keyed update while still single-threaded. A restart is marked at exec commit; one that is not is refused, except from overlayfs, where it marks itself (`restart_needs_self_mark`).
- Exempt from a guard means `MARK_DAEMON` (`exempt()`), except the unmount guard, which exempts only PID 1 as systemd-shutdown. PID 1 is not exempt, except: as systemd-shutdown (`SHUTDOWN_EXE`, `shutdown_exempt()`) for signals, unmounts, moves, `pivot_root` and `cgroup.kill`/`cgroup.freeze`; as the manager for `BPF_OBJ_GET`, kfunc calls while `DENY_KFUNCS` is unresolved, and the cgroup writes systemd's realize makes. PID 1 loads no hostile program type once the guard is up.

## Load sequence (`RealKernel::load`)

Common: refuse unless in the initial pid namespace and PID 1's mount namespace; `FileId` of `/proc/self/exe` and whether it is on overlayfs; `FileId` of systemd-shutdown; build `CONFIG`; create `maps/` and `links/` under the pin root; collect the guarded files (this executable, systemd-shutdown, the ELF interpreter, every file PID 1 maps). A complete pin set (every `MAP_NAMES` and `PINNED_LINKS` pin) means restart; anything else a first start.

First start (`first_start`):

1. Refuse if another kernel side is live: a `GUARDED_BPF`-shaped map that a loaded LSM program named `guard_umount` uses. A shaped map that holds objects and no such program uses is a decoy (`guard-decoy`, medium).
2. Take the single-instance `flock` on the pin root; remove a partial pin set.
3. Load the object (`allow_unsupported_maps`); write `SENTINEL_EXE`; mark this process `MARK_DAEMON` through a pidfd.
4. Write `CONFIG`, `SHUTDOWN_EXE`, `GUARDED_SYSFILES`.
5. Rule tables: `ACTIVE_SET` is 0 in a fresh object, so they go to set 1, which the flip makes live (the swap below).
6. `GUARD_IDS`: the alert store and pin directories (`GM_GUARD`, entries two levels down one by one, `GM_ANCESTOR` up to `/`), the guarded files, the daemon's cgroup; an fd held to each marked inode.
7. `BPF_LOADERS`, `DENY_KFUNCS`.
8. `GUARDED_BPF`: every map, the mounts the pins will hang on and the own mounts of `/usr`, `/etc`, `/run`; `GUARDED_MNTPTS`.
9. Attach `fork`, `exit`, the six fexit programs, `memfd`, each guarded as it attaches; take `EVENTS` for the drain; then `LSM_PROGRAMS` in order, each link guarded as it attaches.
10. Pin every map and link; mark the pins; make `GUARDED_BPF` exactly this instance's maps, links, programs and mounts, and log the ids.

Restart (`restart`):

1. `BPF_OBJ_GET` the pinned `GUARDED_BPF` (an unmarked process is refused here) and the anchor link `guard_umount`; the pins must be the live kernel side: the anchor's program uses that map.
2. The pinned `SENTINEL_EXE` must be this executable; another binary takes effect after a reboot.
3. Take the single-instance `flock`.
4. `TRUST`: marked at exec, or self-marked from overlayfs, or refused.
5. Load the object onto the pinned maps; reopen the 47 pinned links and hold them.
6. Write `CONFIG`, `SHUTDOWN_EXE`, `GUARDED_SYSFILES`; swap the rules in; OR this start's marks into `GUARD_IDS` (the cgroup marks are made for this instance's cgroup and taken off any other); `BPF_LOADERS`, `DENY_KFUNCS`; attach `memfd`; make `GUARDED_BPF` this instance's.

Then (`main.rs`): read a stale heartbeat as a lockdown gap (a critical `lockdown-gap` alert with `LOCKDOWN_COUNTS`), before the first beat; start the heartbeat, pin-watch and drain threads. The pin watch wakes on every mount-table change (`POLLPRI` on `/proc/self/mountinfo`) and every 5 s: a mount over the pin directory is unmounted, a lost bpffs is replaced and every pin made again from the held fds, and mounts whose propagation changed (`mount_setattr(2)` has no LSM hook) are guarded as they are now, each a critical `bpffs-tamper` alert.

## Heartbeat and lockdown

- The daemon writes `HEARTBEAT[0] = CLOCK_MONOTONIC` ns every 500 ms (the clock `bpf_ktime_get_ns` reads).
- The kernel is locked down while `HEARTBEAT[0] != 0` and `now - HEARTBEAT[0] > CONFIG.lockdown_after_ns`. Then `exec` refuses every exec not from the `/usr` mount (`LOCKDOWN_COUNTS[1]`) and `connect` every non-loopback, non-`AF_UNIX` connect (`LOCKDOWN_COUNTS[0]`). Both decide after their ring reservation: with the ring full the call is allowed (core §8, carried to S5 §2).
- The pinned programs keep every self-guard while no daemon runs; the lockdown is what answers a dead daemon.

## Rule tables and the swap

`RULES`, `RULE_COUNT`, `MOUNTS`, `CIDRS`, `PORTS` and `UID_LITERALS` hold two sets. A hook reads `ACTIVE_SET` once (`fill_header`) into `hdr.set`; the facts and the `bpf_loop` rule walk read that set only. `LoadGeneration` and every start (`plan::apply_tables`):

1. Plan the whole set (every check before the first write).
2. Wait for an RCU grace period: the inactive set was active before the previous flip, and a hook from then may still walk it.
3. Note `since_ns` (`CLOCK_MONOTONIC`).
4. Write the inactive set: `RULE_COUNT` 0, stale `MOUNTS` keys out, new keys, CIDRs, ports, uids, rules, then `RULE_COUNT`.
5. Flip `ACTIVE_SET` (one 4-byte update).
6. Wait again, so every hook uses the new set when the call returns; a failure here is logged, the new set stays.

The wait is an update of `RCU_BARRIER[0]` with `RCU_INNER`'s fd: the kernel returns from a map-in-map update only after `synchronize_rcu()`. A planning, first-wait or write error leaves the old set active. User space names a kernel hit by the generation in force for `(hdr.set, hdr.ts_ns)` (`ActiveSet { set, since_ns }`, `engine::KernelGenerations`); a set this instance never loaded is a `previous-generation` hit.

## Implementation gotchas

- The rule walk, the instruction scan, the dentry walk to `/usr` and the mount-subtree walk use `bpf_loop`; an inlined matcher over `MAX_RULES` exceeded the verifier's instruction limit.
- `TaskStorage<T>` (`src/storage.rs`) hand-writes the BTF map layout aya-ebpf 0.3 lacks; `#[btf_map]` places it in `.maps`.
- `GUARD_IDS`, not inode storage: on 7.3 the verifier treats `file->f_path.dentry` as untrusted, so `bpf_inode_storage_get` cannot be called on the dentries a walk reaches (spike row c); a `FileId` needs only scalar CO-RE reads. The walk covers the target and seven ancestors on its filesystem; a negative dentry's parent is checked.
- Every guard decides before it reserves a ring slot and refuses even when the report cannot be emitted.
- `exe_on` needs an exact mount-point match; longest-prefix would map `/`.
- `.ko.zst` module loads report `READING_MODULE_COMPRESSED` (7).
- The `bpf` hook reads `*_GET_FD_BY_ID` ids from offset 0 of the kernel's copy of `bpf_attr`: no user-memory race.
- Mount walks give up past 512 mounts or 32 levels and refuse (fail closed): `sb_umount` walks the subtree of every unmount that is not itself of a guarded mount, in any namespace.
