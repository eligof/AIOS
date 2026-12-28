# sentinel-ebpf: the kernel ABI `sentineld` loads

This crate is the eBPF object (Aya, `no_std`, target `bpfel-unknown-none`) plus a C CO-RE shim (`c/core.c`, `c/vmlinux_min.h`, `c/shim_types.h`). `sentineld` embeds the built object and loads, configures, attaches and pins it (`sentinel/crates/sentineld/src/loader.rs`, `RealKernel::load`). `ebpf-loadtest` is the stand-in many VM scenarios load: the same object, a subset of the programs, no pins; the others run `sentineld` itself.

The shared types live in `sentinel-common` (`wire.rs`, `rule.rs`, `facts.rs`, `event.rs`); both sides compile against them, and `wire.rs` asserts at compile time that `EventHeader` is 80 bytes, `KConfig` 48, `FileId` 24, `FsId` 16, `FsKey` 24, `ExecCommit` 4736, and `RawEvent` (616) a multiple of 8. The loader lists (`MAP_NAMES`, `LSM_PROGRAMS`, `OTHER_PROGRAMS`, `TRACING_PROGRAMS`, `PINNED_LINKS`) are in `loader.rs`, kept consistent by its unit tests; a start fails if the object lacks a name they hold. Design: S5 spec §1, §2 and §3 (`docs/superpowers/specs/2026-12-02-sentinel-s5-design.md`), their known limits in §1.8, §2.8 and §3.9; core design §8 and §17.7–§17.10.

S5 §2 changed no layout: `EventHeader`, `RawEvent`, `KConfig` and `FileId` keep their sizes. `wire.rs` gained the loader-mark generation (`LOADER_GEN_SHIFT`, `LOADER_GEN_MASK`, `loader_mark`, `loader_mark_counts`, `next_loader_gen`), `vmlinux_min.h` `struct msghdr { msg_name }` for `shim_msg_dest`. What changed is what the hooks decide and record: below, under the header, the payloads, `LOCKDOWN_COUNTS`, `TRUST`, `CONFIG` and the lockdown.

S5 §3 changed the layout:

- Filesystem identity (§3.1): `FsId { kind, dev, id }` (`FileId` without the inode, `FileId::fs`) and `FsKey { set, _pad, fs }`. `FILESYSTEMS` replaces `MOUNTS` (`rule::fs_key` replaces `mount_key`); `ExecPayload` gains `fs` (`RawEvent` 600 → 616 bytes); `KConfig` gains `usr_fs` (24 → 40 bytes); `G_FLAGS` bit 7 `F_USERNS_FS`, and bit 2 `F_OUTSIDE_USR` is now set by the kernel.
- The exec-commit record (§3.2): `ExecCommit` (4736 bytes) on a ring of its own, `COMMITS`; `EventKind::ExecCommit` 13; `DROPS` has 2 slots; the `process_exec` program. The exec check records only a kernel hit.
- Refused writes (§3.3): `OpenPayload` gains `mount_root` (288 bytes, `RawEvent` unchanged); the `HOME_BINDS` map; the `write_refused_open` and `write_refused_want` programs.
- Modules (§3.5): `ModulePayload._pad` is `source`; `G_FLAGS` bit 6 `F_MODULE_REQUEST`; the `module_request` program. Module events judge the effective uid.
- `vmlinux_min.h`: `mm_struct { arg_start, arg_end, env_start, env_end }`, `files_struct`/`fdtable`, `file.private_data`, `super_block.s_user_ns`, `user_namespace.level`. The Rust `shim::filename` wrapper is gone (the C `shim_filename` stays, for `shim_nd_filename`).
- No new `GuardReason`. The build (§3.6): `sentineld` and `ebpf-loadtest` build the object through one helper crate, `sentinel-ebpf-build` (aya-build, the pinned toolchain, an offline inner build); the release profile's `trim-paths = "all"` and the shim's `-ffile-prefix-map` keep build-host paths out of the object (`the_embedded_object_names_no_build_host_path`).

## Maps

30 maps (`MAP_NAMES`). Every one is pinned at `/sys/fs/bpf/aios-sentinel/maps/<NAME>` and every one is in `GUARDED_BPF`: no process but the daemon gets an fd to one. `bpf` refuses `BPF_MAP_GET_FD_BY_ID` of a guarded id and every `BPF_OBJ_GET` but PID 1's, and `bpf_map` refuses every new fd to a guarded map, PID 1's included.

| Name | Type | Key → value | Entries | Written by | Purpose |
|---|---|---|---|---|---|
| `EVENTS` | ring buffer | `RawEvent` records | 8 MiB | kernel | the event stream; the daemon's drain thread reads it, merged with `COMMITS` by timestamp |
| `COMMITS` | ring buffer | `ExecCommit` records | 4 MiB | `process_exec` | the exec-commit records (about 880 of 4736 bytes each), apart from `EVENTS`: an exec storm drops commits, counted in `DROPS[1]`, never a kernel-rule or guard record (S5 §3.2) |
| `DROPS` | per-CPU array | `u32` → `u64` | 2 | kernel | records lost to a full ring: slot 0 `EVENTS`, slot 1 `COMMITS`; the daemon raises `sensor-overflow` (high) naming the ring |
| `HEARTBEAT` | array | `u32` → `u64` | 1 | daemon (heartbeat thread, own fd) | `CLOCK_MONOTONIC` ns of the last beat; 0 = never started |
| `LOCKDOWN_COUNTS` | array | `u32` → `u64` | 8 (`NHOOKS`) | kernel | denials per hook while locked down or quarantined (slots below) |
| `RULES` | array | `u32` → `KRule` | 128 (`MAX_RULES` × `NSETS`) | daemon | compiled kernel rules; rule `i` of set `s` at `rule_slot(s, i)` |
| `RULE_COUNT` | array | `u32` → `u32` | 2 | daemon | valid rules per set |
| `ACTIVE_SET` | array | `u32` → `u32` | 1 | daemon | the set the hooks read (0/1) |
| `FILESYSTEMS` | hash | `FsKey { set, _pad, fs: FsId }` → `u32` | 64 (`MAX_MOUNTS` × `NSETS`) | daemon | `exe_on` slot bits by filesystem identity `(kind, dev, id)`, per set; a mount-namespace copy or a bind keeps it (S5 §3.1) |
| `CIDRS` | array | `u32` → `CidrEntry` | 64 | daemon | destination prefixes, set `s` at `cidr_slot(s, i)` |
| `PORTS` | array | `u32` → `PortRange` | 64 | daemon | port ranges, set `s` at `port_slot(s, i)` |
| `UID_LITERALS` | array | `u32` → `u32` | 60 | daemon | uid literals, set `s` at `uid_slot(s, i)`; unused = `u32::MAX` (0 would match root) |
| `RCU_BARRIER` | array of maps (BTF) | `u32` → inner map fd | 1 | daemon | the swap's grace-period wait; no program reads it |
| `RCU_INNER` | array (BTF) | `u32` → `u32` | 1 | daemon | the inner map the wait stores into `RCU_BARRIER[0]` |
| `QUARANTINE` | hash | cgroup id `u64` → `u8` | 1024 | daemon | cgroups whose `connect`/`sendmsg` are refused |
| `CONFIG` | array | `u32` → `KConfig` | 1 | daemon, every start; `LoadGeneration` | flags, lockdown threshold, ids (below) |
| `TRUST` | task storage (BTF, `src/storage.rs`) | task → `u32` marks | — | kernel; daemon once | `MARK_DAEMON`, a loader mark with its `LOADER_GEN` (below) |
| `SENTINEL_EXE` | array | `u32` → `FileId` | 1 | daemon, first start | the executable `exec_commit` trusts |
| `SHUTDOWN_EXE` | array | `u32` → `FileId` | 1 | daemon, every start | systemd-shutdown: PID 1 running it is exempt where noted |
| `GUARDED_SYSFILES` | hash | `FileId` → `u32` `SYSFILE_*` | 128 | daemon, every start | PID 1's loader and manager files, `/`, `/etc`, `/run`, `/usr`, the kill switches |
| `GUARDED_BPF` | hash | `bpf_guard_key(kind, id)` `u64` → `u8` | 256 | daemon | Sentinel's maps, programs, links, the mounts its pins hang on and the own mounts of `/usr`, `/etc`, `/run` |
| `GUARDED_MNTPTS` | hash | `FileId` → `u8` | 8 | daemon | the inodes those mounts sit on (a peer's copy of one is found by its mountpoint) |
| `GUARD_IDS` | hash, defined in `c/core.c` | `FileId` → `u32` `GM_*` | 1024 (`MAX_GUARD_IDS`) | daemon | the file guard's and the cgroup guard's marks |
| `BPF_LOADERS` | hash | `FileId` → `u8` | 16 | daemon, every start; `LoadGeneration` removes | `[sentinel] bpf_loaders` |
| `LOADER_GEN` | array | `u32` → `u32` | 1 | daemon | the generation loader marks are made under; a bump revokes every loader mark already given (S5 §2.4) |
| `HOME_BINDS` | hash | `FileId` → `u8` | 64 (`MAX_HOME_BINDS`) | daemon: start, `LoadGeneration`, every mount-table change | the root identity of each home bind in place (its source); a `-EROFS` from a mount with that root is a `write_refused` (S5 §3.3) |
| `DEV_CLASSES` | hash | `dev_key(major, minor)` `u32` → `u8` `DEV_*` | 1024 (`MAX_DEV_CLASSES`) | daemon: start (before `open` attaches), and each 500 ms tick when sysfs changed | char devices' classes by number, from the kernel's names in sysfs (`sentinel_sys::devclass::scan`): every ALSA node (`pcmC*D*c` a microphone, the rest none), each hidraw major (minor `DEV_MINOR_ANY`), uinput (code scanning alert #105) |
| `DENY_KFUNCS` | hash | BTF id `u32` → `u8` | 32 | daemon, every start | kfuncs and struct_ops types no program but the daemon's may use; key 0 = resolved |
| `CGROUP_MOVE` | array | `u32` → `u64` `pid_tgid` | 1 | kernel | the thread whose `cgroup.procs`/`cgroup.threads` write names one of the daemon's tasks |

- `GUARD_IDS` is C because the dentry walk that reads it is C. It is `const` (else bpf-linker puts it in a second `.maps` section aya never reads) and `build.rs` passes `--export=GUARD_IDS` (else its relocations name the section symbol and aya binds another map).
- aya 0.16 opens `TRUST` only as `Map::Unsupported` (`EbpfLoader::allow_unsupported_maps`); user space reads and writes it with raw pidfd-keyed `BPF_MAP_*_ELEM` (`sentinel-sys::bpfsys::task_storage_{get,set}`).
- Loader newtypes (`PodConfig`, `PodRule`, `PodFileId`, …) implement `aya::Pod` for the foreign wire types.

### Map keys and value bits

- `FILESYSTEMS` key: `fs_key(set, fs) = FsKey { set, _pad: 0, fs }`, 24 bytes. Both sides write `_pad` as 0 (the kernel builds the key on the stack and hashes every byte). An `FsId` is `(kind, dev, id)`: `(kind, id)` alone is no identity, as every btrfs has subvolume 5.
- `DROPS` slots: 0 `EVENTS`, 1 `COMMITS`; the daemon sums each over the CPUs.
- `G_FLAGS` bits (`facts.rs`): 0 `F_MEMFD`, 1 `F_DELETED`, 2 `F_OUTSIDE_USR` (an exec's image, or a module, not on `/usr`'s filesystem; set by the kernel since S5 §3), 3 `F_STDIO_SOCKET` (the commit's), 4 `F_ENV_LD` (user space, from the commit's environment), 5 `F_LISTEN_NON_LOOPBACK`, 6 `F_MODULE_REQUEST`, 7 `F_USERNS_FS`, 8 `F_FOREIGN_ROOT` (an exec commit whose process's root is not PID 1's: a mount namespace of its own or a chroot; the daemon then counts every `LD_*` library it names as outside `/usr`, code scanning alert #99), 9 `F_MOUNT_UNKNOWN` (the image's btrfs subvolume walk did not finish: every `G_MOUNT` slot is set and `eval` ignores `except` over `G_MOUNT`, code scanning alert #104).
- `GUARDED_BPF` key: `bpf_guard_key(kind, id) = kind << 56 | id`. Kinds: `BPF_KIND_MAP` 1, `BPF_KIND_PROG` 2, `BPF_KIND_LINK` 3 (each its own id space), `BPF_KIND_MOUNT` 4 (a mount's never-reused 64-bit unique id).
- `GUARD_IDS` value: `GM_GUARD` 1 (Sentinel's: no write-open, create, rename, link, truncate, attribute change or unlink at or under it), `GM_ANCESTOR` 2 (a parent of a guarded directory: a mount over it is reported), `GM_CG_SELF` 4 (the daemon's cgroup or its slice, every file in them), `GM_CG_ANCESTOR` 8 (a parent cgroup: its `cgroup.kill`/`cgroup.freeze` refused by name), `GM_CG_CTL` 16 (a guarded `cgroup.kill`/`cgroup.freeze`: refused to PID 1 too, unless it runs systemd-shutdown).
- `GUARDED_SYSFILES` value: `SYSFILE_KILL_SWITCH` 1, `SYSFILE_ETC` 2, `SYSFILE_LOADER` 4, `SYSFILE_SYSTEMD` 8, `SYSFILE_CONFD` 16, `SYSFILE_RUN` 32, `SYSFILE_KEEP` 64, `SYSFILE_USR` 128, `SYSFILE_ROOT` 256. Names are classed in the kernel (`NAME_LD`, `NAME_SYSCONF`, `NAME_SYSTEMD`, `NAME_NEXTROOT`, `NAME_ROOT`) and judged by `guarded_name(dir_bits, class)`.
- `TRUST` value: bit 0 `MARK_DAEMON`, bit 1 `MARK_LOADER`, bits 8–31 the `LOADER_GEN` a loader mark was made under (`LOADER_GEN_SHIFT` 8, `LOADER_GEN_MASK` `0x00ff_ffff`; `loader_mark(gen)`, `loader_mark_counts(marks, gen)`; `next_loader_gen` wraps within the 24 bits).
- `LOCKDOWN_COUNTS` slots: 0 `connect` (lockdown, and a quarantined connect), 1 `exec` (lockdown), 2 `sendmsg` (a quarantined send, and a send refused by the lockdown), 3–6 unused, 7 `probe` (the `probe` tracepoint's heartbeat self-test, `ebpf-loadtest` only). Names: `sentineld/src/lockdown.rs` `HOOK_NAMES`.
- `DENY_KFUNCS`: the vmlinux BTF ids of `DENY_KFUNC_NAMES` (`bpf_send_signal_task`, `bpf_task_work_schedule_signal`, `bpf_task_work_schedule_resume`, `crash_kexec`, `bpf_binprm_set_interp`, `bpf_binprm_set_interp_arg`, `bpf_binprm_select_interp`, `bpf_binprm_set_flags`) and of `DENY_STRUCT_OPS_NAMES` (`sched_ext_ops`, `sched_ext_ops_cid`), resolved from `/sys/kernel/btf/vmlinux` at every start, plus key `DENY_KFUNCS_RESOLVED` (0, BTF `void`). The list is tied to the kernel version: re-audit it on every kernel bump.

## Programs

52 programs are loaded by the daemon: 40 LSM (`LSM_PROGRAMS`), and the 12 of `OTHER_PROGRAMS` — 3 BTF tracepoints, 8 fexit (`TRACING_PROGRAMS`), 1 tracepoint. 51 links (fewer for a degraded instance, below) are pinned at `/sys/fs/bpf/aios-sentinel/links/<program>` (`PINNED_LINKS`) and held by the daemon for its lifetime; `memfd` attaches through a perf event, which has no `FdLink`, so every start (first or restart) attaches it again. Every link, its program and `memfd`'s program are in `GUARDED_BPF`; `bpf_prog` refuses every new fd to a guarded program. A link fd passes no LSM hook: only `bpf`'s refusals (by id, and `BPF_OBJ_GET` but PID 1's) keep Sentinel's links from other processes. `probe` (tracepoint) is loaded only by `ebpf-loadtest`'s heartbeat self-test.

### LSM programs (`LSM_PROGRAMS`, attach order)

`Lsm::load` takes the **kernel hook name**. "ret@N": the chained verdict is `ctx.arg::<i64>(N)` (N = the hook's argument count); a non-zero one is returned as is. `exec_commit` and `task_alloc` attach first (a thread spawned before `task_alloc` attached would carry no mark); `bpf` attaches last, so the loader's own setup calls are not observed. If an LSM program fails to load or attach the daemon stops attaching there and runs degraded (spec §12): the LSM programs attached before it keep enforcing, only the links it holds are pinned, and a critical `degraded` alert names the missing and the attached programs. A restart drives such a pin set as it is, degraded too (S5 §2 review).

| # | Program | Hook | ret@ | Does |
|---|---|---|---|---|
| 1 | `exec_commit` | `bprm_committed_creds` | void | sets the TRUST marks the new image earns, clears the rest (below) |
| 2 | `task_alloc` | `task_alloc` | 2 | copies the creator's marks to the new task; -ENOMEM if a marked task's child cannot carry them |
| 3 | `exec` | `bprm_check_security` | 1 | the check: lockdown, exec only from `/usr`'s filesystem (`CONFIG.usr_fs`), or its mount when `usr_fs` is unset (PID 1 as systemd-shutdown exempt); kernel exec rules over the image's facts (`exe_on` by filesystem, memfd, deleted, `F_OUTSIDE_USR`, `F_USERNS_FS`); an Exec record only for a kernel hit or a lockdown refusal (S5 §3.1, §3.2) |
| 4 | `connect` | `socket_connect` | 3 | quarantine; not loopback, not `AF_UNIX`: lockdown (PID 1 as systemd-shutdown exempt); rules; Connect event |
| 5 | `sendmsg` | `socket_sendmsg` | 3 | quarantine; a send that names an IPv4 or IPv6 destination is judged as a connect to it (lockdown, connect rules) and recorded as a Connect event when refused or matched; an unreadable destination is refused |
| 6 | `listen` | `socket_listen` | 2 | not loopback: rules; Listen event |
| 6b | `bind` | `socket_bind` | 3 | a datagram socket (`SOCK_DGRAM`) bound to an IPv4 or IPv6 address, not loopback, on a port it names (not 0: the kernel's pick, after this hook, and the same socket a first `sendto` makes with no bind; the firewall is that socket's boundary, code scanning alert #109): judged and recorded as a listen, by the listen rules (code scanning alert #102: UDP never calls listen(2)) |
| 7 | `open` | `file_open` | 1 | write-opens: daemon's `oom_score_adj`/`oom_adj`/`autogroup`/`timerslack_ns`, kill switches, PID 1's loader files, the file guard, the cgroup guard; device-node Open events and rules, the device classed by its number first (`DEV_CLASSES`, then V4L 81, input 13, uinput 10:223), by the opened name only for a device the map lacks yet (code scanning alert #105: a renamed node or a `mknod` alias opened the device unclassed) |
| 8 | `ptrace` | `ptrace_access_check` | 2 | attach-mode checks of the daemon or PID 1 refused; read-mode checks pass unreported; Ptrace event; rules |
| 9 | `module_read` | `kernel_read_file` | 3 | Module event (`READING_MODULE` 2, `READING_MODULE_COMPRESSED` 7), `source` `MODULE_FROM_FILE`; `F_OUTSIDE_USR` unless the file's filesystem is `/usr`'s (`engine::on_usr`); observe only (S5 §3.5) |
| 10 | `module_data` | `kernel_load_data` | 2 | Module event (`init_module` from memory), `source` `MODULE_FROM_MEMORY`, always `F_OUTSIDE_USR`; observe only (S5 §3.5) |
| 11 | `module_request` | `kernel_module_request` | 1 | Module event for an autoload request (`request_module`, in the requester's context): the module name, `source` `MODULE_REQUEST`, `F_MODULE_REQUEST`; observe only (S5 §3.5) |
| 12 | `signal` | `task_kill` | 4 | signals to the daemon: reported, refused to all but the daemon and PID 1 as systemd-shutdown |
| 13 | `guard_sigio` | `file_send_sigiotask` | 3 | `F_SETOWN`/`F_SETSIG` signals to the daemon refused; reported as a Signal event about the target |
| 14 | `guard_rlimit` | `task_setrlimit` | 3 | the daemon's limits: only the daemon |
| 15 | `guard_sched` | `task_setscheduler` | 1 | the daemon's policy, priority, affinity: only the daemon |
| 16 | `guard_nice` | `task_setnice` | 2 | the daemon's nice value: only the daemon |
| 17 | `guard_ioprio` | `task_setioprio` | 2 | the daemon's I/O priority: only the daemon |
| 18 | `guard_perf` | `perf_event_alloc` | 1 | per-task perf events aimed at the daemon (`CONFIG.daemon_tgid`): only the daemon |
| 19 | `guard_unlink` | `inode_unlink` | 2 | file guard; PID 1's loader names |
| 20 | `guard_rmdir` | `inode_rmdir` | 2 | the same |
| 21 | `guard_rename` | `inode_rename` | 4 | file guard on both names; loader names on both |
| 22 | `guard_truncate` | `path_truncate` | 1 | file guard |
| 23 | `guard_setattr` | `inode_setattr` | 3 | file guard (mode, owner, times, size; `ftruncate`, `O_RDONLY\|O_TRUNC`) |
| 24 | `guard_fileattr` | `inode_file_setattr` | 2 | file guard (`chattr` flags) |
| 25 | `guard_setxattr` | `inode_setxattr` | 6 | file guard |
| 26 | `guard_removexattr` | `inode_removexattr` | 3 | file guard |
| 27 | `guard_link` | `inode_link` | 4 (before 7.4 `guard_link_old`, 3) | file guard on source and destination; loader names |
| 28 | `guard_mkdir` | `inode_mkdir` | 4 (before 7.4 `guard_mkdir_old`, 3) | file guard; loader names; a child cgroup of the daemon's |
| 29 | `guard_create` | `inode_create` | 4 (before 7.4 `guard_create_old`, 3) | file guard (`open(O_CREAT)`); loader names |
| 30 | `guard_mknod` | `inode_mknod` | 5 (before 7.4 `guard_mknod_old`, 4) | file guard; loader names |
| 31 | `guard_symlink` | `inode_symlink` | 4 (before 7.4 `guard_symlink_old`, 3) | file guard; loader names |
| 32 | `guard_bpf_map` | `bpf_map` | 2 | backstop: any new fd to a guarded map |
| 33 | `guard_bpf_prog` | `bpf_prog` | 1 | backstop: any new fd to a guarded program; a program that writes its context (`kprobe_write_ctx`) |
| 34 | `guard_umount` | `sb_umount` | 2 | unmounting a mount the pins hang on or an own mount of `/usr`, `/etc`, `/run`, or a peer's copy of one: only PID 1 as systemd-shutdown (not the daemon either); a subtree too large to walk |
| 35 | `guard_move_mount` | `move_mount` | 2 | moving or covering such a mount; mounts over PID 1's files or `/usr`; the file guard's mount rule |
| 36 | `guard_sb_mount` | `sb_mount` | 5 | `MS_MOVE` in PID 1's namespace, propagation changes of guarded mounts, mounts over the pins or PID 1's files; the file guard's mount rule |
| 37 | `guard_prog_load` | `bpf_prog_load` | 4 | the instruction scan of every load but the daemon's; sched_ext struct_ops |
| 38 | `guard_pivotroot` | `sb_pivotroot` | 2 | `pivot_root(2)` in PID 1's mount namespace |
| 39 | `guard_cgroup_move` | `inode_permission` | 3 | the write check without an open: a move of the daemon (`CGROUP_MOVE`), `CLONE_INTO_CGROUP` into its cgroup. Before Linux 7.4 the hook has no `idmap`, so ret@2: `guard_cgroup_move_old` is loaded instead, when the verifier refuses the first (`loader::OLD_PROGRAMS`) |
| 40 | `guard_cgroup_v1` | `sb_set_mnt_opts` | 4 | a cgroup v1 superblock, by `mount(2)` or `fsconfig(2)` |
| 41 | `bpf` | `bpf` | 4 | Bpf event; hostile program types, `BPF_OBJ_GET`, `*_GET_FD_BY_ID` of guarded ids |

### Tracing programs

| Program | Kind | Attach point | Does |
|---|---|---|---|
| `fork` | BTF tracepoint | `sched_process_fork` | Fork event |
| `exit` | BTF tracepoint | `sched_process_exit` | Exit event |
| `process_exec` | BTF tracepoint | `sched_process_exec` | the exec-commit record on `COMMITS`, one per exec that happened (below; S5 §3.2) |
| `write_refused` | fexit | `path_openat` | WriteRefused event on `-EROFS` with the path (`do_filp_open` is not in this kernel's BTF; a read-only mount fails before `file_open`); for `path` rules and the alert context, no longer for `managed_home` (S5 §3.3) |
| `write_refused_open` | fexit | `vfs_open` | WriteRefused event when it returns `-EROFS` (`do_dentry_open`'s write access: a write-open of an existing file) and the root of `path->mnt` (`OpenPayload.mount_root`) is in `HOME_BINDS` (S5 §3.3). Not `mnt_get_write_access`, which `touch_atime` asks on every read. Since Linux 7.4 `do_open` calls `vfs_open_consume` instead, which gives the path away: there `write_refused_consume` is loaded in its place (`loader::NEW_TRACING_PROGRAMS`), an fentry that reports what the read-only mount is about to refuse |
| `write_refused_want` | fexit | `mnt_want_write` | the same for every other modification (create, mkdir, unlink, rmdir, rename, chmod, chown, xattrs, truncate, utimes, the write-open of an uncached name); the daemon merges a thread's two records for one mount within 1 ms |
| `cgroup_move_start` | fexit | `cgroup_procs_write_start` | the task a `cgroup.procs`/`cgroup.threads` write names; sets or clears `CGROUP_MOVE` |
| `cgroup_move_procs` | fexit | `cgroup_procs_write` | end of a cgroup2 move: the writer's own slot cleared (`cgroup_procs_write_finish` is inlined on 7.3) |
| `cgroup_move_threads` | fexit | `cgroup_threads_write` | the same for `cgroup.threads` |
| `cgroup_move_v1_procs` | fexit | `cgroup1_procs_write` | the same on v1; a move of the daemon is reported (`cgroup-v1`) |
| `cgroup_move_v1_tasks` | fexit | `cgroup1_tasks_write` | the same for v1 `tasks` |
| `memfd` | tracepoint | `syscalls/sys_enter_memfd_create` | Memfd event (not pinnable) |

## `RawEvent` wire layout (`sentinel-common/src/wire.rs`)

`RawEvent { hdr: EventHeader, payload: EventPayload }`, `repr(C)`, 616 bytes (80 + the 536-byte union, sized to `ExecPayload`), on `EVENTS`. The exec-commit record is not a `RawEvent` (its 4 KiB environment window would grow every event): it is `ExecCommit`, on `COMMITS` (below). The daemon reads ring items with `read_unaligned` after checking the length exactly: an `EVENTS` item must be `size_of::<RawEvent>()` long and not of kind 13, a `COMMITS` item `size_of::<ExecCommit>()` long and of kind 13 (`sentineld::{event_from, commit_from}`); anything else is skipped.

`EventHeader`, 80 bytes:

| Offset | Field | Type | Meaning |
|---|---|---|---|
| 0 | `kind` | `u8` | `EventKind` |
| 1 | `kverdict` | `u8` | `KVerdict`: None 0, Denied 1, WouldDeny 2 |
| 2 | `guard` | `u8` | `GuardReason`; 0 = not a self-guard event |
| 3 | `set` | `u8` | the rule set (0/1) the event was judged by: read from `ACTIVE_SET` once (by `judge()` in a hook that decides, by `fill_header` in one that only records), and the facts, the rule walk and the header use this copy |
| 4 | `matched_rule` | `i32` | position of the matched rule within `set`; -1 none (always for a lockdown or quarantine refusal, decided before the rules) |
| 8 | `pid` | `u32` | tgid |
| 12 | `tid` | `u32` | thread id |
| 16 | `ppid` | `u32` | real parent's tgid |
| 20 | `uid` | `u32` | real uid |
| 24 | `euid` | `u32` | effective uid |
| 28 | `_pad1` | `u32` | 0 |
| 33 | `cgroup_id` | `u64` | cgroup v2 id |
| 41 | `ts_ns` | `u64` | `bpf_ktime_get_ns` (`CLOCK_MONOTONIC`) |
| 49 | `facts` | `[u32; 7]` | fact groups: `G_FLAGS` 0, `G_UID` 1, `G_MOUNT` 2, `G_DEST` 3, `G_PORT` 4, `G_DEVICE` 5, `G_PTRACE` 6; in a judged event the facts that decided, in a lockdown or quarantine refusal the uid facts only. `G_UID` is built from the real uid, except on Module events, which judge the effective uid (S5 §3 review, F6: a setuid-root helper's request is root's) |
| 77 | `_pad2` | `u32` | 0 |

The header describes the current task, except a `guard_sigio` refusal, which describes its target (the daemon): `file_send_sigiotask` may run in interrupt context, where the current task is a bystander.

A hook that decides (S5 §2.5) builds its facts on the stack and decides before it reserves; `fill_header_judged` then reads the task again for the header and writes over it the set and the facts that judged. A task it cannot read loses the record, never the verdict.

`EventKind`: Exec 0, Fork 1, Exit 2, Connect 3, Listen 4, Open 5, WriteRefused 6, Memfd 7, Ptrace 8, Module 9, Bpf 10, Signal 11 (Dns 12 is made in user space; no program emits it), ExecCommit 13 (only on `COMMITS`, as `ExecCommit`; rules say `on = "exec"`, S5 §3.2).

Payloads by kind:

- Exec (the check record, written only for a kernel rule hit or a lockdown refusal) → `ExecPayload { exe [256], argv [256], exe_len u16, argv_len u16, mnt_id u32, fs FsId }`, 536 bytes, `fs` at offset 520. `exe` is `bprm->filename` as the caller spelled it (the hook runs before the new image is installed, so `/proc/<pid>/exe` is still the caller's); `argv` is not filled (`argv_len` 0): the exec-commit record carries it. `mnt_id` is the mount the image was reached through (the lockdown's comparison when `usr_fs` is unset, and the alert detail), `fs` its filesystem (S5 §3.1).
- Fork, Exit → `ProcPayload { child_pid u32, exit_code i32 }`.
- Connect, Listen → `NetPayload { family u16 (2/10), proto u16, addr [16], port u16, _pad u16 }`. An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is reported as IPv4 (family 2, the four bytes in `addr[0..4]`), as the hooks judge it (S5 §2 review). A send `sendmsg` refused or matched a rule on is a Connect event to its destination; a quarantined connect or send is a Connect event with family 0 and a zeroed address.
- Open, WriteRefused → `OpenPayload { path [256], path_len u16, dev_class u8 (0 none, 1 camera, 2 mic, 3 input, 4 uinput, 5 hidraw), _pad u8, mode u32, mount_root FileId }`, 288 bytes, `mount_root` at offset 264. `mount_root` is the refusing mount's root, set only by `write_refused_open` and `write_refused_want` (whose records have an empty path); `FileId::NONE` on every other record (S5 §3.3). A self-guard report that is an Open event has an empty payload.
- Memfd → `MemfdPayload { name [64], flags u32, _pad u32 }`.
- Ptrace → `PtracePayload { target_pid, target_uid, mode, _pad }` (`u32` each).
- Module → `ModulePayload { name [64], read_id u32, source u32 }`. `source` (S5 §3.5): `MODULE_FROM_FILE` 1 (`module_read`; `name` is the file's), `MODULE_FROM_MEMORY` 2 (`module_data`; no name), `MODULE_REQUEST` 3 (`module_request`; `name` is the requested alias, e.g. `net-pf-38`, `read_id` 0).
- Bpf → `BpfPayload { cmd, prog_type, id, _pad }` (`u32` each). `cmd` is the `bpf(2)` command, or 1000 (`BPF_CMD_MAP_FD_HOOK`, `guard_bpf_map`), 1001 (`BPF_CMD_PROG_FD_HOOK`, `guard_bpf_prog`), 1002 (`BPF_CMD_PROG_LOAD_HOOK`, the instruction scan). `id`: the object a `*_GET_FD_BY_ID` (13, 14, 30) or a backstop asked for; for 1002 the index of the first refused instruction; for a refused struct_ops load (cmd 5) its `attach_btf_id`; else 0.
- Signal → `SignalPayload { target_pid u32, sig u32 }`.

### `ExecCommit` (the `COMMITS` ring, 4736 bytes, S5 §3.2)

`process_exec` (BTF tracepoint `sched_process_exec`) writes one per exec that happened, in the new image's context once `begin_new_exec` and `create_elf_tables` are done: an exec that failed never fires it, and a script fires it once, with the interpreter as `bprm->file`. Observe only, and a program of its own: the record lives in the ring, not on the stack. No padding; bytes past `exe_len`, `argv_len` and `env_len` are unspecified.

| Offset | Field | Type | Meaning |
|---|---|---|---|
| 0 | `hdr` | `EventHeader` | `kind = 13`; `matched_rule` -1, `kverdict` 0; the uid facts (real uid), the image's facts (`facts_kern::exec_file_facts`, shared with the check: memfd or deleted, `F_OUTSIDE_USR`, `F_USERNS_FS`, the `FILESYSTEMS` slots, nested subvolumes included) and `F_STDIO_SOCKET` |
| 81 | `exe` | `[u8; 256]` | `bprm->filename`: the path `execve` was given |
| 337 | `argv` | `[u8; 256]` | the argument block from `mm->arg_start`, NUL-separated, read no further than `arg_end` |
| 593 | `env` | `[u8; 4096]` | every `LD_*` entry of the environment, in order, each with its NUL (`ENV_WINDOW`; code scanning alert #85) |
| 4689 | `exe_id` | `FileId` | `bprm->file` (the interpreter, for a script); `FileId::NONE` if unreadable |
| 4712 | `exe_len`, `argv_len` | `u16` × 2 | bytes of `exe` and `argv` |
| 4717 | `env_len` | `u32` | bytes of `env` written |
| 4721 | `env_total` | `u64` | `env_end - env_start` |
| 4729 | `stdio_inet` | `u32` | bit i: fd i (0–2) is an `AF_INET`/`AF_INET6` socket (`shim_stdio_inet`: `S_IFSOCK`, then `sock->sk->skc_family`; `AF_UNIX` is not) |
| 4733 | `env_incomplete` | `u32` | 1: `env` may lack an `LD_*` entry (below); `env_truncated`, and `env_ld`, in user space |

- The argv read is clamped (`read_user_window`): at most the field's size and never past `arg_end`. A fixed read would run past the stack top, fail with `-EFAULT` and zero the buffer (the Critic's `env -i LD_PRELOAD=x`). A range that cannot be read gives 0 bytes.
- The environment is walked whole (`env_ld_entries`, code scanning alert #85: the first 4 KiB alone let padding hide an `LD_PRELOAD` past them). A `bpf_loop` of at most `MAX_ENV_STEPS` (128 Ki) steps reads each entry up to 127 bytes at a time with `bpf_probe_read_user_str`, on the callback's stack, and records where the entries starting with `LD_` start, at most `MAX_LD_ENTRIES` (8). Each is then copied into `env` at an offset below 2 KiB, at most 2 KiB long, so the verifier sees the write inside the window. `env_incomplete` is set when the walk did not reach `env_end` (unreadable, or out of steps), there was a ninth `LD_*` entry, or one did not fit; user space fails closed on it.
- A full `COMMITS` drops the record and counts it in `DROPS[1]` (`emit::reserve_commit`); `EVENTS` keeps its space. 4 MiB holds about 880 records.
- The daemon (`sentineld`) polls both rings and merges them by `hdr.ts_ns`, reading one record ahead on each (`Heads`): the older goes first, `EVENTS` on a tie (S5 §3 plan amendment 12, which replaced "`EVENTS` first in every batch"). An exec's commit thus comes before the events its new image raises, which are judged against the new image, and before its exit. A commit storm delays a kernel-rule or guard record by at most the older commits `COMMITS` holds, and never drops one. A commit still being written hides the records behind it on its ring (§3.9).
- `Daemon::on_commit`: the table takes the image and argv (`Table::on_commit`, ordered against forks and exits by the stamps); the user exec rules run on the commit and only there (`RuleSet::decide`); `env_ld` is `proc::ld_outside_usr` over the window. The executable is resolved in the process's context, not the daemon's (review F3): the name of the image the process runs (`proc::exe_name`: what `/proc/<pid>/exe` shows when, canonical in the daemon's namespace, it is that file; else the file's own name there, by its file handle -- code scanning alert #87, a bind mount in a namespace of the process's own names the image anything), else the spelled path unless it names the reader's own files (`/dev/fd`, `/proc/self`, `/proc/thread-self`, `/dev/std*`), else the image the table held (what `/proc/self/exe` re-runs), each checked against `exe_id` (on overlayfs by inode); otherwise `exe_unresolved`.

## Self-guard events

A self-guard event carries `hdr.guard`; the daemon raises a critical `self-guard` alert for each, `event.guard` the reason's name. `kverdict` Denied marks a refusal; a reason reported without one (Mount over an ancestor, CgroupV1) is `alerted`. Every guard decides before it reserves a ring slot: a full ring loses the report, never the refusal. S5 §3 added no reason.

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
| 19 | `Quarantine` | `quarantine` | Open | a move of a quarantined process to another cgroup, with the guard off too |

### What a program load may not do

- `bpf` refuses hostile types to all but the daemon, PID 1 included: kprobe 2, tracepoint 5, perf_event 7, raw_tracepoint 17, raw_tracepoint_writable 24, tracing 26, ext 28, lsm 29. A task whose loader mark counts (`current_is_loader`: `MARK_LOADER` made under the `LOADER_GEN` now in force) may load 2, 5, 7 and 17 (`loader_prog_type`).
- `guard_prog_load` walks every load but the daemon's, of every type, in the kernel's copy of the instructions (before the verifier rewrites calls), with `bpf_loop` up to 8 Mi instructions; an unreadable instruction or an incomplete walk refuses. Refused: helper calls 36 (`bpf_probe_write_user`), 58 (`bpf_override_return`), 109 (`bpf_send_signal`), 117 (`bpf_send_signal_thread`); a vmlinux kfunc call (`off` 0) in `DENY_KFUNCS`; any kfunc call by a loader loading one of its own types, and by anyone but PID 1 while the set is unresolved; any call with a source the verifier would reject. A struct_ops program for `sched_ext_ops`/`sched_ext_ops_cid` is refused, and every struct_ops program while the set is unresolved. bpf-to-bpf calls pass.
- `guard_bpf_prog` (after the verifier) refuses a program with `bpf_prog_aux.kprobe_write_ctx` set (a kprobe-type program attached as a uprobe may write pt_regs); where the field is missing or unreadable it refuses a loader's program.

## `CONFIG` (`KConfig`, 48 bytes)

| Offset | Field | Type | Meaning |
|---|---|---|---|
| 0 | `lockdown_after_ns` | `u64` | heartbeat staleness after which the kernel locks down (`lockdown_after`, 2–30 s, default 5 s; `LoadGeneration` may lower it at once, never below 1 s) |
| 8 | `daemon_tgid` | `u32` | the daemon's tgid, for protection only, never trust: refuses write-opens of its `/proc` knobs and perf events aimed at it, where the task is named by a procfs inode or a perf event rather than a trusted pointer. 0 = unset |
| 12 | `flags` | `u32` | `CFG_ENFORCE` 1 (kernel deny rules deny; else WouldDeny), `CFG_SELFGUARD` 2 (every self-guard) |
| 16 | `usr_mnt_id` | `u32` | the mount `/usr` is reached through: what the lockdown and the module source check compare when `usr_fs` is unset (`FsId::NONE`), as before S5 §3 |
| 20 | `mnt_ns_inum` | `u32` | nsfs inode of PID 1's mount namespace (the daemon runs only there): `MS_MOVE`, `pivot_root` and the mount rules judge by it. 0 = unset |
| 24 | `usr_fs` | `FsId` | `/usr`'s filesystem (S5 §3.1): the lockdown allows exec only from it (a namespace copy and a bind of it included), and a module file on it raises no `F_OUTSIDE_USR`. `FsId::NONE` when the daemon does not trust it (below): `usr_mnt_id` decides, and a critical `usr-identity` says why |
| 41 | `root_mnt_id` | `u64` | `mnt_id_unique` of the mount PID 1's root directory is the root of (`mounts::root_mount_id(1)`): an exec commit whose process's root is anything else gets `F_FOREIGN_ROOT` (code scanning alert #99). 0 = unset, or PID 1's root is no mount's root: every commit gets it |

`usr_fs` and `usr_mnt_id` come from `loader::read_usr_check` (`--usr-dir`, debug builds only, names a stand-in for the VM scenarios; default `/usr`). `/usr`'s filesystem is trusted when `/usr` is the root of a filesystem identity (`fileid::fs_root`) and the directory holding PID 1's executable (`dirname(readlink /proc/1/exe)`; a directory's `statx` identity is the kernel's even on overlayfs) is on it. A PID 1 outside `/usr` vouches for nothing (only the VM's virtme-ng-init): the filesystem check stands and the start logs one line. A `/usr` that is no filesystem root, or a mismatch, keeps the mount-id check. The pin watch re-reads both on every mount-table change and rewrites the two fields, read-modify-write (`Kernel::refresh_usr`).

A first start writes `CONFIG` whole. A restart writes it never looser than the pinned one (`restart_config`: a set `CFG_SELFGUARD`/`CFG_ENFORCE` stays set, `lockdown_after_ns` never rises; S5 §2.4). `LoadGeneration` rewrites `lockdown_after_ns` alone, read-modify-write, and only ever lower. `--no-enforce` and `--no-selfguard` clear the flags on a first start; a critical `unguarded-start` alert follows what `CONFIG` holds, not what the start was told.

## `FileId`

The filesystem identity of an inode, the same through every bind mount, mount namespace and hardlink (a mount id is not): `FileId { kind u32, dev u32, id u64, ino u64 }`, 24 bytes, no padding (the kernel hashes it byte for byte); equality takes every field.

- `kind` 1 (`FILE_ID_BTRFS`): `dev` is the subvolume's anonymous device (`BTRFS_I(inode)->root->anon_dev`, `statx` `stx_dev`), `id` the subvolume id (`root->root_key.objectid`, `statx` `stx_subvol`, kernel 6.10+).
- `kind` 2 (`FILE_ID_DEV`): `dev` and `id` are both the superblock's `s_dev`.
- `dev` is in the kernel's encoding, `major << 20 | minor`. `kind` 0 is `FileId::NONE`.
- Kernel: `shim_file_id`, `shim_inode_file_id`, `shim_dentry_file_id`, `shim_exec_file_id` (`c/core.c`). User space: `sentinel-sys::fileid::{of_fd, of_path}`.
- On overlayfs a regular file's kernel `FileId` (the backing layer's) is not the one `statx` reports: nothing that must match the kernel's identity may live there (spike row f; dev and VM only, production `/usr` is btrfs). `fileid::on_overlayfs` tells.

## Filesystem identity: `exe_on`, `/usr`, modules (S5 §3.1, §3.5)

`FsId { kind u32, dev u32, id u64 }` is a `FileId` without its inode (`FileId::fs`), 16 bytes, no padding: on btrfs a subvolume (its anonymous device and id), elsewhere a superblock (`s_dev` twice). Every mount-namespace copy and every bind mount of a filesystem keep it; a fresh mount of a new filesystem gets another `dev`. `exe_on` and the lockdown's `/usr` check compare it, never a mount id.

- Kernel: `file_fs_of` in `c/core.c`, behind `shim_exec_info` (`bprm->file`: `fs`, `mnt_id`, `nlink`, memfd by the name's first six bytes, `userns`, and the dentry for the walk below; the 64-byte name copy is gone) and `shim_file_fs` (a module file). `userns` is `s_user_ns->level != 0`: the superblock was mounted in a user namespace other than the initial one, `F_USERNS_FS` (`exe_userns_fs`), a fact for rules only.
- `facts_kern::exec_file_facts`, shared by the check and the commit: `F_MEMFD` or `F_DELETED`; `F_OUTSIDE_USR` when `engine::on_usr(fs, mnt_id)` is false; `F_USERNS_FS`; the `FILESYSTEMS` slot bits of `fs_key(set, fs)`; and, on btrfs, the slots of every subvolume the image is nested in (review F1: any user can create a subvolume inside an `exe_on` root, with an identity of its own). That walk climbs `d_parent` from the image's dentry with `bpf_loop`, at most 1024 dentries (`MAX_SUBVOL_WALK`); at each subvolume root (inode 256) it adds the slots of the parent dentry's filesystem. A walk that cannot finish (deeper, or unreadable) fails closed: every slot is set, so a deny on any `exe_on` root holds, and so is `F_MOUNT_UNKNOWN`, which makes `rule::eval` read no `except` over `G_MOUNT`, so an `exe_on` exception does not spare it (code scanning alert #104: with every slot set, it used to).
- `engine::on_usr`: `fs == CONFIG.usr_fs` when `usr_fs` is set, else `mnt_id == CONFIG.usr_mnt_id` (non-zero); false before `CONFIG` is written. The lockdown, `F_OUTSIDE_USR` on an exec and the module source check all use it.
- User space: `fileid::fs_root(path)` is the identity `path` is the root of, or none. On btrfs the path must be a subvolume root (`stx_ino == 256`), mounted or nested, as `/var/tmp` is (§3.4). Elsewhere it must be a mount root (`STATX_ATTR_MOUNT_ROOT`) whose mountinfo line shows its superblock's root (field 4 is `/`): a bind of a subdirectory is a mount root but would widen to its whole filesystem, so it is none. `loader::resolve_exe_on_path` gives `ExeOn::{Fs, NotRoot, Missing}`; the planner writes `FILESYSTEMS` for `Fs` only.
- The daemon looks at every `exe_on` path at start, on `LoadGeneration` and on every pin-watch wake-up (each mount-table change, and every 5 s): a path that newly names no filesystem root raises a critical `exe-on-not-root`, once; a root that disappears after a mount-table change (`tmp.mount` stops before the daemon at shutdown) raises a low `exe-on-root-gone` (review F5; low: every clean shutdown unmounts `/tmp` first). A missing path is logged and matches nothing. When anything moved, the same rules are swapped in again (`Daemon::filesystems_changed`).
- The compiler checks an `exe_on` path lexically only (`validate::exe_on_path_problem`: absolute, no empty, `.` or `..` component, no trailing `/`): `aios bootstrap` validates the manifest inside the ISO, whose filesystems are not the target's.

## TRUST marks and exec safety

`TRUST` holds `MARK_DAEMON` (1) and `MARK_LOADER` (2) per task; a loader mark also carries, in bits 8–31, the `LOADER_GEN` it was made under. Trust is never a tgid.

- `exec_commit` (`bprm_committed_creds`, after the point of no return) gives the new image `MARK_DAEMON` if its `FileId` is `SENTINEL_EXE`, a loader mark if it is in `BPF_LOADERS`, and clears every other mark. A loader mark is `MARK_LOADER` with the `LOADER_GEN` value of the moment in bits 8–31 (`loader_mark`); the loader checks (`bpf_refusal`, `guard_prog_load`, `guard_bpf_prog`) count it only while `LOADER_GEN[0]` still holds that value (`current_is_loader`, S5 §2.4).
- Revoking a loader (`LoadGeneration`, or a start whose list drops one): the daemon removes it from `BPF_LOADERS`, then bumps `LOADER_GEN`. `exec_commit` reads the generation before the list, so a mark made from a list that still held the removed loader carries the generation the bump invalidates. A bump invalidates every loader mark, those of loaders that stay listed too, until they exec again.
- No mark for an exec someone else can drive (`shim_exec_untrusted`, fails closed): `bprm->unsafe` has `LSM_UNSAFE_PTRACE` or `LSM_UNSAFE_SHARE`, or the task runs under seccomp (`seccomp.mode != 0`). `sentineld` is linked statically, so no dynamic loader runs code before its own in a marked exec. The unit installs no seccomp filter (a bats test forbids the directives that would).
- `task_alloc` copies the marks to every new thread and process; they die with the task.
- The first start marks itself through a pidfd-keyed update while still single-threaded. A restart is marked at exec commit; one that is not is refused, except from overlayfs, where it marks itself (`restart_needs_self_mark`).
- Exempt from a guard means `MARK_DAEMON` (`exempt()`), except the unmount guard, which exempts only PID 1 as systemd-shutdown. PID 1 is not exempt, except: as systemd-shutdown (`SHUTDOWN_EXE`, `shutdown_exempt()`) for signals, unmounts, moves, `pivot_root` and `cgroup.kill`/`cgroup.freeze`; as the manager for `BPF_OBJ_GET`, kfunc calls while `DENY_KFUNCS` is unresolved, and the cgroup writes systemd's realize makes. PID 1 loads no hostile program type once the guard is up.

## Load sequence (`RealKernel::load`)

Before it (`main.rs`, S5 §2.3–§2.4): the run directory `/run/aios-sentinel` (`rundir::SENTINEL_RUN`, a constant) is made `0755` and held open, with its `quarantine/` and `live/`; it is guarded with the alert store and the pin root. The start plan (`rundir::plan_start`) picks what this start runs from: a first start from its flags and `/etc`, a restart from the snapshot (below).

Common: refuse unless in the initial pid namespace and PID 1's mount namespace; `FileId` of `/proc/self/exe` and whether it is on overlayfs; `FileId` of systemd-shutdown; the `/usr` check (`read_usr_check`, above); build `CONFIG`; create `maps/` and `links/` under the pin root; collect the guarded files (this executable, systemd-shutdown, the ELF interpreter, every file PID 1 maps). Every map and the anchor link `guard_umount` pinned (`pins_reusable`) means a restart, of a whole or a degraded instance; anything else a first start, which replaces a set without the anchor (S5 §2 review).

First start (`first_start`):

1. Refuse if another kernel side is live: a `GUARDED_BPF`-shaped map that a loaded LSM program named `guard_umount` uses. A shaped map that holds objects and no such program uses is a decoy (`guard-decoy`, medium).
2. Take the single-instance `flock` on the pin root; remove a partial pin set.
3. Load the object (`allow_unsupported_maps`); write `SENTINEL_EXE`; mark this process `MARK_DAEMON` through a pidfd.
4. Write `CONFIG`, `SHUTDOWN_EXE`, `GUARDED_SYSFILES`.
5. Rule tables: `ACTIVE_SET` is 0 in a fresh object, so they go to set 1, which the flip makes live (the swap below).
6. `GUARD_IDS`: the alert store, pin and run directories (`GM_GUARD`, entries two levels down one by one, `GM_ANCESTOR` up to `/`), the guarded files, the daemon's cgroup; an fd held to each marked inode.
7. `BPF_LOADERS`, `DENY_KFUNCS`.
8. `GUARDED_BPF`: every map, the mounts the pins will hang on and the own mounts of `/usr`, `/etc`, `/run`; `GUARDED_MNTPTS`.
9. Attach the BTF tracepoints `fork`, `exit` and `process_exec`, the eight fexit programs of `TRACING_PROGRAMS` (the two write-access fexits among them), `memfd`, each guarded as it attaches; take `EVENTS` and `COMMITS` for the drain; then `LSM_PROGRAMS` in order, each link guarded as it attaches; one that fails to load or attach ends the attaching (degraded).
10. Pin every map and every link it holds; mark the pins; make `GUARDED_BPF` exactly this instance's maps, links, programs and mounts, and log the ids.

Restart (`restart`):

1. `BPF_OBJ_GET` the pinned `GUARDED_BPF` (an unmarked process is refused here) and the anchor link `guard_umount`; the pins must be the live kernel side: the anchor's program uses that map.
2. The pinned `SENTINEL_EXE` must be this executable; another binary takes effect after a reboot.
3. Take the single-instance `flock`.
4. `TRUST`: marked at exec, or self-marked from overlayfs, or refused.
5. Load the object onto the pinned maps; reopen the pinned links and hold them (`split_pinned_links`). A link that is not pinned (a degraded previous instance) makes this one degraded too, with the same `degraded` alert.
6. Write `CONFIG`, never looser than the pinned one (`restart_config`: `CFG_SELFGUARD`/`CFG_ENFORCE` kept, `lockdown_after_ns` never raised; S5 §2.4), `SHUTDOWN_EXE`, `GUARDED_SYSFILES`; swap the rules in; OR this start's marks into `GUARD_IDS` (the cgroup marks are made for this instance's cgroup and taken off any other); `BPF_LOADERS` (an entry dropped bumps `LOADER_GEN`), `DENY_KFUNCS`; attach `memfd`; make `GUARDED_BPF` this instance's.

Then (`main.rs`), before the first beat: read a stale heartbeat as a lockdown gap (a critical `lockdown-gap` alert with `LOCKDOWN_COUNTS`) and, on reused pins, any non-zero heartbeat as a critical `unclean-restart` (S5 §2.2: the final SIGTERM restarts nothing, so a heartbeat left in the pins is a crash or a kill). Adopt every `aios-sentinel.slice/q-*` quarantine, from its record in the run directory or, with none, as a critical `quarantine-orphan` (S5 §2.3). Look at the `exe_on` paths (`Daemon::check_exe_on`: a critical `exe-on-not-root` per path that is no filesystem root), write `HOME_BINDS` (`Daemon::refresh_binds`), and raise a critical `usr-identity` if `/usr`'s identity was not trusted. Start the heartbeat, upkeep, pin-watch, drain (both rings) and DNS threads. The pin watch wakes on every mount-table change (`POLLPRI` on `/proc/self/mountinfo`) and every 5 s: a mount over the pin directory is unmounted, a lost bpffs is replaced and every map and every link this instance holds pinned again from the held fds (`pins_hold`), and mounts whose propagation changed (`mount_setattr(2)` has no LSM hook) are guarded as they are now, each a critical `bpffs-tamper` alert. The same wake-ups re-resolve the `exe_on` paths and `/usr` and rewrite `HOME_BINDS` (S5 §3.1, §3.3).

What a start runs from (S5 §2.4 (A)): the first start of a boot from its command line and `/etc`, kept in `/run/aios-sentinel/live/snapshot.json` once its kernel side is up; a restart from that snapshot, whatever it was told (`restart-config-ignored`). `LoadGeneration` keeps the snapshot current. A restart with no usable snapshot runs from its own settings, raises a critical `restart-snapshot-missing` and writes a fresh snapshot; its `CONFIG` write is still never looser than the pin.

## Heartbeat and lockdown

- The daemon's heartbeat thread writes `HEARTBEAT[0] = CLOCK_MONOTONIC` ns (the clock `bpf_ktime_get_ns` reads) every 500 ms through its own fd on the map (a dup of this instance's, `RealKernel::heartbeat_writer`), taking no lock, and only while the drain thread made progress since its last tick; its first tick always beats (S5 §2.6). A wedged daemon lets the lockdown arm.
- The kernel is locked down while `HEARTBEAT[0] != 0` and `now - HEARTBEAT[0] > CONFIG.lockdown_after_ns`. Then `exec` refuses every exec whose filesystem is not `/usr`'s (`CONFIG.usr_fs`; a namespace copy or a bind of `/usr` included), or not from `/usr`'s mount when the daemon did not trust that identity (`LOCKDOWN_COUNTS[1]`), `connect` every non-loopback, non-`AF_UNIX` connect (`LOCKDOWN_COUNTS[0]`) and `sendmsg` every send that names a non-loopback IPv4 or IPv6 destination (`LOCKDOWN_COUNTS[2]`) — except PID 1 while it runs `SHUTDOWN_EXE` (`guard::pid1_shutting_down`: tgid 1 and PID 1's `mm->exe_file` `FileId`; systemd-shutdown, the exitrd's shutdown exec and the network unmounts, S5 §2.1), evaluated only once the lockdown holds. The exec check needs the image's file (`shim::exec_info`): an exec it cannot read is judged by the rules alone. `LoadGeneration` may lower `lockdown_after_ns` at once (never below 1 s), never raise it (S5 §2.4).
- Every hook that can deny — exec, connect, sendmsg, listen, device open, ptrace, bpf, task_kill — decides before it reserves ring space: the self-guards and the lockdown, then the rules over 28 bytes of facts built on the BPF stack (`facts_kern::judge`: one `ACTIVE_SET` read, the task's uid and tgid; `dest_facts`, `port_facts` and the hook's flag, device and ptrace bits), `engine::evaluate` and `engine::deny_of`, with no per-CPU scratch. The reservation only records (`fill_header_judged`, `engine::record_verdict`): a full ring loses the record (counted in `DROPS`), never the verdict (S5 §2.5). The observe-only programs (memfd, module_read, module_data, module_request, write_refused, write_refused_open, write_refused_want, process_exec, fork, exit) still reserve first; they never deny, and the compiler refuses `action = "deny"` on their kinds and on a rule a user-space predicate decides (`validate::deny_problem`, S5 §3.2). A full ring is counted in `DROPS[0]`, a full `COMMITS` in `DROPS[1]`.
- The pinned programs keep every self-guard while no daemon runs; the lockdown is what answers a dead daemon. The final SIGTERM (PID 1 as systemd-shutdown) makes the daemon `cgroup.kill` every quarantine, write `stopped` and `_exit(0)` (S5 §2.2).

## Rule tables and the swap

`RULES`, `RULE_COUNT`, `FILESYSTEMS`, `CIDRS`, `PORTS` and `UID_LITERALS` hold two sets. A hook reads `ACTIVE_SET` once (`judge`, or `fill_header` in a hook that only records); the facts, the `bpf_loop` rule walk and `hdr.set` use that set only. `LoadGeneration` and every start (`plan::apply_tables`):

1. Plan the whole set (every check before the first write).
2. Wait for an RCU grace period: the inactive set was active before the previous flip, and a hook from then may still walk it.
3. Note `since_ns` (`CLOCK_MONOTONIC`).
4. Write the inactive set: `RULE_COUNT` 0, stale `FILESYSTEMS` keys out, new keys, CIDRs, ports, uids, rules, then `RULE_COUNT`.
5. Flip `ACTIVE_SET` (one 4-byte update).
6. Wait again, so every hook uses the new set when the call returns; a failure here is logged, the new set stays.

The wait is an update of `RCU_BARRIER[0]` with `RCU_INNER`'s fd: the kernel returns from a map-in-map update only after `synchronize_rcu()`. A planning, first-wait or write error leaves the old set active. User space names a kernel hit by the generation in force for `(hdr.set, hdr.ts_ns)` (`ActiveSet { set, since_ns }`, `engine::KernelGenerations`); a set this instance never loaded is a `previous-generation` hit.

An `exe_on` path resolves, at planning time, to the filesystem identity it is the root of (`fileid::fs_root`: a btrfs subvolume root, or a mount of a superblock's root); any other path is left out of `FILESYSTEMS` (a critical `exe-on-not-root`), never widened. The pin watch re-resolves on every mount-table change and swaps the same rules in again when a path moved; a failed swap keeps the old tables (S5 §3.1).

## Implementation gotchas

- The rule walk, the instruction scan, the dentry walk to `/usr`, the mount-subtree walk and the subvolume walk of an exec's image use `bpf_loop`; an inlined matcher over `MAX_RULES` exceeded the verifier's instruction limit.
- `TaskStorage<T>` (`src/storage.rs`) hand-writes the BTF map layout aya-ebpf 0.3 lacks; `#[btf_map]` places it in `.maps`.
- `GUARD_IDS`, not inode storage: on 7.3 the verifier treats `file->f_path.dentry` as untrusted, so `bpf_inode_storage_get` cannot be called on the dentries a walk reaches (spike row c); a `FileId` needs only scalar CO-RE reads. The walk covers the target and seven ancestors on its filesystem; a negative dentry's parent is checked.
- Every guard, the lockdown and every rule deny decide before the hook reserves a ring slot, and refuse even when the record cannot be emitted. The facts, the verdict and the lockdown decision live on the BPF stack: the 7.3 cachyos-bore kernel is fully preemptible, and a preempted program would share a per-CPU scratch with the next task on its CPU (S5 §2.5).
- The stack budget is 512 bytes for a program's whole call chain, a `bpf_loop` callback included. `Judge` holds the set, the uid, the tgid and the facts, not the whole task core (the header reads it again), and `set_uid_facts` ORs into the header in place: before those two, `file_open` failed to load at 528 bytes (`open` → `guard::refuse` → `fill_header`). The verifier's figures (16-byte frames) after S5 §2: `open` 464, `connect` 400, `sendmsg` 400, `listen` 352, `exec` 320, `ptrace` 320, `bpf` 240, `signal` 224. After S5 §3, computed from the built object as the verifier computes them (each function's deepest stack offset rounded up to 16, summed along the deepest chain of bpf-to-bpf calls and `bpf_loop` callbacks; the same method gives §2's figures for the hooks §3 left alone): `open` 464 (`open` 288 → `refuse` 64 → `fill_header` 112), `connect` 400, `sendmsg` 400, `listen` 352, `ptrace` 320, `process_exec` 304 (176 → `shim_exec_info` 128), `exec` 288 (160 → `shim_exec_info` 128; the subvolume walk's callback chain is 80), `write_refused_open` 304 (16 → `report_refusal` 176 → `fill_header` 112), `write_refused_want` 288, `module_read` and `module_data` 272, `bpf` 240, `module_request` 224, `write_refused` 224, `signal` 224, `memfd` 224.
- `shim_sockaddr`, `shim_sock_laddr` and `shim_msg_dest` report an IPv4-mapped IPv6 address as IPv4 (`unmap_v4`), so the rules' IPv4 CIDRs, the lockdown and its loopback exemption judge the host it reaches; `is_loopback` also knows `::ffff:127.0.0.0/104`. The daemon compiles a CIDR inside `::ffff:0:0/96` (a prefix of 96 or longer) as the IPv4 CIDR it names (`plan::cidr_entry`).
- `exe_on` matches a filesystem identity exactly, plus the btrfs subvolumes the image is nested in; a path inside a filesystem is never matched by prefix (longest-prefix would map `/`).
- `process_exec` is a program of its own so that its 4736-byte record lives in the ring, not on the stack; its `argv` read masks the clamped length into `1..=cap` (`read_user_window`), and the `LD_*` copies their offset below half the window, which the verifier needs.
- The write-access fexits read the `int` return as `i32`: x86-64 zero-extends `eax` into the 64-bit slot, so `-30` read as `i64` is 4294967266. `shim_mount_root_id` is the `FileId` of `vfsmount.mnt_root`'s inode: for a bind mount, its source, the same in every namespace's copy.
- `HOME_BINDS` holds what `fileid::bind_root` reads for each `--home-binds` target: `statx` with `AT_SYMLINK_NOFOLLOW` must show a mount root (the bind in place, never what a planted symlink names), then the target's `FileId`, which is the source's. Refreshed at start, on `LoadGeneration` and on every pin-watch wake-up; at most 64 (`MAX_HOME_BINDS`). A refused write's `managed_home` comes from the `mount_root` records alone; the daemon treats a thread's second record for the same `mount_root` within 1 ms as the same refusal (`Daemon::repeated_refusal`), since an `O_WRONLY` open of an existing file is refused once by each hook.
- `.ko.zst` module loads report `READING_MODULE_COMPRESSED` (7).
- The `bpf` hook reads `*_GET_FD_BY_ID` ids from offset 0 of the kernel's copy of `bpf_attr`: no user-memory race.
- Mount walks give up past 512 mounts or 32 levels and refuse (fail closed): `sb_umount` walks the subtree of every unmount that is not itself of a guarded mount, in any namespace.
