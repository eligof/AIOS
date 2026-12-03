# Sentinel S5 §1 — Kernel Self-Protection Implementation Plan

> **Status (2026-12-03): complete.** Tasks 1–14 are done; every step below is ticked. The code is at `8d7af2a` (branch `s5/1-t14`, on the §1 implementation `5754646`): `MAP_NAMES` 25, `LSM_PROGRAMS` 39, `PINNED_LINKS` 47, 42 VM scenarios. The text below predates about 40 commits of review fixes; where it differs, the code, `sentinel/crates/sentinel-ebpf/README.md` and the spec's *As built* notes (§1.1–§1.6) and §1.8 are current.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the kernel self-protection gaps of S5 §1: trust that survives a restart (an exec-time task-storage mark keyed on the daemon's filesystem identity, never a tgid), Sentinel's BPF objects and its bpffs out of root's reach, `bpf_loaders` consumed, a file guard keyed by inode storage that hardlinks, bind mounts and mount namespaces cannot dodge, the daemon's cgroup guarded, and an atomic double-buffered rule swap — each proven by a VM scenario that fails on the old code.

**Architecture:** The eBPF object gains a BTF task-storage map `TRUST` (hand-written BTF map definition in Rust — aya-ebpf 0.3 has none) set by an LSM program on `bprm_committed_creds` when the new image's `FileId` equals `SENTINEL_EXE`, copied at `task_alloc`, and written once from user space through a pidfd-keyed `bpf()` update when the daemon first starts. Every self-guard exemption (`task_kill`, `ptrace_access_check`, `bpf`, the file hooks, the new `bpf_map`/`bpf_prog`/`sb_umount`/cgroup checks) reads that mark. The file guard moves from the `(mnt_id, ino)` hash to a C-defined inode-storage map `GUARD_MARKS`, walked with typed CO-RE loads in the C shim so the storage helper accepts the pointers; the daemon marks the inodes it holds open with fd-keyed updates and does its own file I/O through held directory fds. The rule tables are doubled; hooks read `ACTIVE_SET` once (in `fill_header`), the walk carries the set number, and `LoadGeneration` writes the inactive set, flips one word, and waits for an RCU grace period through a dummy `ARRAY_OF_MAPS` update. A new crate `sentinel-sys` holds the raw `bpf(2)`, `statx` and `*at` plumbing shared by `sentineld` and `ebpf-loadtest`.

**Tech Stack:** Rust (sentinel workspace, nightly-2026-11-03; aya 0.16, aya-ebpf 0.3, libc 0.2.191), C CO-RE shim (clang, libbpf headers, bpf-linker 0.9.13 `--btf`), kernel 7.3 BPF-LSM (task/inode storage, `bpf_loop`), virtme-ng VM scenarios, libbpf 1.8 + bpftool for the throwaway kernel spike, bats for the PKGBUILD check.

**Spec:** `docs/superpowers/specs/2026-12-02-sentinel-s5-design.md` §1 (1.1–1.7). Background: `docs/superpowers/specs/2026-11-12-sentinel-core-design.md` §8, §17.7, §17.8, §17.10. Read §1 in full before Task 1.

**Controller amendment (2026-12-02, binding):** executable identities — `SENTINEL_EXE` (1.1) and `bpf_loaders` (1.3) — are a filesystem identity `FileId { kind, id, ino }`, never `(mnt_id, ino)`: mount ids change in every mount-namespace copy (`unshare -m`, systemd `ProtectSystem=`/`PrivateTmp=`, bwrap). `kind = 1` (btrfs): `id` = subvolume root objectid, read in the kernel via CO-RE from `BTRFS_I(inode)->root->root_key.objectid` and in user space from `statx(STATX_SUBVOL).stx_subvol`; `kind = 2` (any other fs): `id` = the superblock's `s_dev` (kernel encoding `major << 20 | minor`, from `stx_dev_major/minor`). `FileId` lives in `sentinel-common`; the C shim exports `shim_file_id(file, out)` and `shim_inode_file_id(inode, out)` for S5 §3 to reuse.

**Spike amendments (2026-12-02, binding — from `2026-12-02-sentinel-s5-1-spike-notes.md`, commit 5811307; they override the task text below where they conflict):**

1. **Row c FAILED** — on 7.3 the verifier treats `file->f_path.dentry` as untrusted, so `shim_file_marks`' inode-storage walk cannot load in `file_open`. **Task 10 takes its `GUARD_IDS` fallback** (a hash keyed by `FileId`), which passed every c-* check (hardlink, bind mount, mount namespace, btrfs, cgroupfs, a second cgroup2 mount, `drop_caches`). **Task 11's cgroup marks ride on the same `FileId`-keyed `GUARD_IDS` mechanism** — not inode storage (Task 11's sentence saying row c confirmed inode-storage marks on cgroupfs is wrong).
2. **aya refuses the task-storage map by default.** Load the object with `EbpfLoader::new().allow_unsupported_maps()…load(…)` in `sentinel/crates/sentineld/src/loader.rs` (~L203) and in **every** `Ebpf::load` call in `sentinel/crates/ebpf-loadtest/src/main.rs` (Task 5).
3. **C-defined maps** (`GUARD_IDS`, and Task 5's C fallback for `TRUST` if ever used) must be declared `const` (else they land in a second `.maps` section and aya cannot find the symbol), **and** `sentinel-ebpf/build.rs` must pass `--export=<NAME>` to bpf-linker for each C map (else aya binds the wrong map — a debug-build panic, a silent mis-binding in release).
4. **Row f FAILED on overlayfs only** (tmpfs, btrfs, bind mount and `unshare -m` pass). Production `/usr` is btrfs, so the primary design holds; in VM scenarios the VM's `/tmp`, the shared repo and `/usr` are all overlayfs, so any scenario that needs a trusted or loader-marked binary copies it onto a **freshly mounted tmpfs** (`mount -t tmpfs none "$D/fs"`), never `/tmp` (Tasks 5 and 8).
5. VM scenarios must require every expected result line, not only the exit code (the spike's toolchain run once exited 0 after a crash).
6. **`FileId` has a `dev` field (Task 5 review, commit ea35f7c).** `_pad` became `dev: u32`: on btrfs the per-subvolume `anon_dev`, elsewhere `s_dev`; equality compares `(kind, dev, id, ino)`. The btrfs `(subvol id, ino)` pair alone collides across filesystems. Every later task that builds, compares or keys on a `FileId` (Task 8 loader identities, Task 10 `GUARD_IDS`, Task 11 cgroup marks) uses all four fields.
7. **No trust for a driven exec (ea35f7c).** `exec_commit` grants no mark when `bprm->unsafe` has `LSM_UNSAFE_PTRACE`/`LSM_UNSAFE_SHARE` or the task has a seccomp filter; a restart carries the exec mark and self-marks only from overlayfs (`restart_needs_self_mark`). Task 8's loader mark must apply the same exec-safety condition.
8. **Kill paths beyond `task_kill` (ea35f7c):** `file_send_sigiotask` and `task_setrlimit` are guarded (`GuardReason::Rlimit = 9`); `LSM_PROGRAMS` is 22 and `PINNED_LINKS` 25 after Task 5 — later tasks add to those counts, not the plan's originals. OOM via `oom_score_adj` is a documented known limit for §1.8.
9. **Task 10 hardening (review):** add `SENTINEL_EXE`'s own `FileId` to `GUARD_IDS` as a guarded *file*, so root cannot remount `/usr` read-write and rewrite the binary in place while keeping its identity.
10. **Task 6 (Task 5 re-review, Important):** until `sentineld` is static, a clean exec of the trusted file can be driven by `LD_PRELOAD` or by `unshare -m` + a bind-mounted `ld-linux-x86-64.so.2` (no env needed), and the injected code runs marked. Task 6 must land before the PR and add VM negative checks for both routes (each must leave the daemon unkillable by the injected code). Task 6 also adds a bats test that forbids seccomp-installing directives in `aios-sentinel.service` (`SystemCallFilter=`, `MemoryDenyWriteExecute=`, `RestrictNamespaces=`, `LockPersonality=`, `ProtectKernel*=`, `RestrictRealtime=`, `SystemCallArchitectures=`): a seccomp'd restart is never marked, so such a directive would turn every restart into a lockdown.
11. **Task 7 decisions (re-review):** refusing `BPF_OBJ_GET` to unmarked callers stops an overlayfs (dev/VM-only) restart from opening its pins — accepted: on overlayfs a restart is not supported with the guard on; scenarios that restart from overlayfs run `--no-selfguard` or from tmpfs/btrfs. A trusted exec inside a private mount namespace with a fresh bpffs would take the first-start path and load a second kernel side: refuse a first start when another instance's `SENTINEL_EXE`/`TRUST` already exist (BPF object ids in `GUARDED_BPF` non-empty) or document it as a DoS-only limit in §1.8.
12. **Task 11 (re-review):** also guard `task_setscheduler`, `task_setnice` and `task_setioprio` for marked targets (decide-first, fail-closed, critical alert), same shape as `task_setrlimit`.
13. **Task 14 cleanups (re-review):** a SIGIO refusal raised in interrupt context names whatever task was running — report the target instead; `fileid.rs` test `a_tmpfs_or_btrfs_file_is_not_on_overlayfs` must skip when TMPDIR is on overlayfs; record in §1.8 the OOM limit, the overlayfs restart limit and the first-start-under-seccomp asymmetry.
14. **Ptrace self-guard: refuse attach only (found by the §4 plan writer, confirmed at `observe.rs` `try_ptrace`).** Today a `PTRACE_MODE_READ` check against the daemon from anyone but PID 1 is refused *and*, since Task 4, raised as a critical alert. journald reads `/proc/<sentineld>/{exe,cmdline,comm,…}` for every message the daemon logs, and `ps`/`htop`/`lsof` as root do the same, so every boot would raise a stream of critical alerts and the journal would lose the daemon's metadata. Fix (own commit, before Task 8): read-mode checks against the daemon are allowed for everyone and not reported; attach-mode checks (`ptrace(2)`, `/proc/<pid>/mem`, `process_vm_*`, `pidfd_getfd`, which uses `PTRACE_MODE_ATTACH_REALCREDS`) stay refused for everyone but marked tasks. VM checks: root `readlink /proc/<daemon>/exe` and `cat /proc/<daemon>/cmdline` succeed with no alert; `ptrace(PTRACE_ATTACH)`, `pidfd_getfd` and reopening a map handle through `/proc/<daemon>/fd/N` all fail.
15. **Task 8: a loader's program is checked instruction by instruction (controller).** As planned, a listed loader could load a kprobe/tracepoint/perf_event/raw_tp program calling `bpf_send_signal` (109) or `bpf_send_signal_thread` (117) — a kill with no task_kill — or `bpf_override_return` (58), which fails the daemon's syscalls; and the kfunc `bpf_send_signal_task` signals any task. Listing bpftool would hand every root user a way to kill the daemon. A new LSM program `guard_prog_load` on `bpf_prog_load(prog, attr, token, kernel)` — which on 7.x runs after `prog->insnsi` is copied in and before `bpf_check` — walks `prog->len` instructions with `bpf_loop`, reading the kernel's copy (no user-memory TOCTOU), whenever a loader-marked caller loads one of the four loader types. It refuses (`GuardReason::BpfLoad`, critical alert, decided before the ring reserve, fail closed on a failed read or an incomplete walk) any `BPF_JMP|BPF_CALL` with `src_reg == 0` and imm in {36, 58, 109, 117}, or with `src_reg == BPF_PSEUDO_KFUNC_CALL` (no kfuncs for loaders), or with any other source the verifier would reject; bpf-to-bpf calls (`src_reg == 1`) pass. A loader's program of any other type is not walked: it loads as anyone else's would. `LSM_PROGRAMS` becomes 29 and `PINNED_LINKS` 32. VM checks: the listed loader's kprobe calling `bpf_send_signal` and its program calling a kfunc are refused (each loads before Sentinel starts), a plain kprobe loads.
    - **15a (controller, follow-up): the scan covers every program load** but the daemon's, of every type (SYSCALL, SCHED_CLS, XDP, CGROUP_*, STRUCT_OPS, SOCKET_FILTER included) — a VM probe showed a root `BPF_PROG_TYPE_SYSCALL` program run through `BPF_PROG_TEST_RUN` (`bpf_task_from_pid` + `bpf_send_signal_task`) killing the daemon with every guard on. Everyone is refused helpers 36, 58, 109, 117 and any vmlinux kfunc (`off == 0`) in `DENY_KFUNCS`, whose BTF ids the daemon resolves at every start from `/sys/kernel/btf/vmlinux` (`DENY_KFUNC_NAMES`: `bpf_send_signal_task`, `bpf_task_work_schedule_signal`, `bpf_task_work_schedule_resume`, `crash_kexec`, and the BPF binfmt_misc setters `bpf_binprm_set_interp`, `bpf_binprm_set_interp_arg`, `bpf_binprm_select_interp`, `bpf_binprm_set_flags`; read-only kfuncs stay allowed). Until the set is resolved (key 0) every kfunc call is refused to all but the daemon and PID 1; a loader loading its own types still gets no kfunc at all. A scan refusal is a Bpf event with `cmd` `BPF_CMD_PROG_LOAD_HOOK` (1002) and `id` the refused instruction's index. `MAP_NAMES` becomes 21. VM scenario `guard_bpf_calls`.
    - **15b (Task 8 review, NEEDS-FIX):** two more kill routes, closed. (F1) On 7.x a kprobe-type program attached as a uprobe may write its pt_regs (`bpf_prog_aux.kprobe_write_ctx`): a listed loader's uprobe_multi on the static `sentineld` zeroing ip/sp crashed it. `guard_bpf_prog` (the `bpf_prog` hook, at `bpf_prog_new_fd`, after the verifier set the flag) refuses every non-daemon caller a program with the flag set; the field is read behind a CO-RE field-exists check, and when it is missing or unreadable a loader-marked caller is refused (anyone else cannot load a kprobe-type program at all — the bpf hook refuses it, PID 1 included). No other context-write flag is reachable from the loader types (tracepoint, raw_tp and perf_event contexts are read-only; raw_tp writable is refused). (F2) A root sched_ext scheduler (STRUCT_OPS, unrefused) starved the daemon's threads under the 30 s watchdog. `guard_prog_load` refuses a STRUCT_OPS load whose `attach_btf_id` is `struct sched_ext_ops` or `struct sched_ext_ops_cid` to everyone but the daemon — the ids resolved at every start into `DENY_KFUNCS` (`DENY_STRUCT_OPS_NAMES`; a struct's id is never a function's), every STRUCT_OPS load refused while the set is unresolved. Naming the struct through a vmlinux BTF fd (`attach_btf_obj_fd`) changes no id. A struct_ops map registers no BPF code but such programs (the map update takes program fds whose `attach_btf_id` must match). tcp_congestion_ops and the other struct_ops types stay allowed. **Task 14 records in §1.8: no sched_ext scheduler while the guard is on** (AIOS ships none), and one loaded before the guard came up is not taken down. VM checks in `bpf_loaders` and `guard_bpf_calls`.

---

## Shared contract reference

Verified against the tree at `2e62148` (branch `s5/1-self-protection`) and the host kernel `7.3.5-1-cachyos-bore` (the VM runs the same kernel). Quote these rather than guessing.

### Where the tgid exemption lives today (every site Task 5 replaces)

| Site | Code |
|---|---|
| `sentinel/crates/sentinel-ebpf/src/guard.rs:11-13` | `daemon_tgid()` reads `CONFIG.sentineld_tgid` |
| `sentinel/crates/sentinel-ebpf/src/guard.rs:23-43` | `deny_guarded()`: file guard, exempts `daemon_tgid()` and PID 1; **returns `None` (allows) when the ring is full** |
| `sentinel/crates/sentinel-ebpf/src/observe.rs:361-367` | ptrace guard target `tgid == daemon_tgid()` |
| `sentinel/crates/sentinel-ebpf/src/observe.rs:496-501` | `bpf` prog-load guard exempts `daemon_tgid()` and PID 1 |
| `sentinel/crates/sentinel-ebpf/src/observe.rs:539-566` | `task_kill`: reports only signals to `sentineld_tgid`, refuses unless sender is it or PID 1 |
| `sentinel/crates/sentineld/src/loader.rs:184-198` | `KConfig { sentineld_tgid: std::process::id(), .. }` |
| `sentinel/crates/ebpf-loadtest/src/main.rs:337,402,643` | the same, three times |

Every one of the three event-building guards (`ptrace`, `bpf`, `task_kill`) and `deny_guarded` reserve a ring slot **before** deciding, and `return Ok(0)` when `emit::reserve()` fails — a flooded ring turns a refusal into an allow. Task 5 decides first and reports best-effort.

### Kernel hook prototypes on 7.3 (from `bpftool btf dump file /sys/kernel/btf/vmlinux`)

The chained verdict of an LSM program is `ctx.arg::<i64>(N)` where N is the hook's argument count (§17.7).

| Hook | Arguments | Verdict at |
|---|---|---|
| `bprm_committed_creds` | `(const struct linux_binprm *bprm)` — returns `void` | none |
| `task_alloc` | `(struct task_struct *task, unsigned long clone_flags)` | `arg(2)` |
| `bpf` | `(int cmd, union bpf_attr *attr, unsigned int size, bool kernel)` | `arg(4)` |
| `bpf_map` | `(struct bpf_map *map, fmode_t fmode)` | `arg(2)` |
| `bpf_prog` | `(struct bpf_prog *prog)` | `arg(1)` |
| `sb_umount` | `(struct vfsmount *mnt, int flags)` | `arg(2)` |
| `sb_mount` | `(const char *dev_name, const struct path *path, const char *type, unsigned long flags, void *data)` | `arg(5)` |
| `move_mount` | `(const struct path *from_path, const struct path *to_path)` | `arg(2)` |
| `path_link` | `(struct dentry *old_dentry, const struct path *new_dir, struct dentry *new_dentry)` | `arg(3)` |
| `file_open` | `(struct file *file)` | `arg(1)` |
| `task_kill` | `(struct task_struct *p, struct kernel_siginfo *info, int sig, const struct cred *cred)` | `arg(4)` |

vmlinux BTF has `struct btrfs_inode { root @0, vfs_inode @bit 3008 }`, `struct btrfs_root { root_key @bit 4024 }` (btrfs is built in, `CONFIG_BTRFS_FS=y`), `bpf_map.id`, `bpf_prog.aux`, `bpf_prog_aux.id`, `super_block.{s_dev,s_magic}`, `task_struct.nsproxy`, `nsproxy.mnt_ns`, `mnt_namespace.ns`, `ns_common.inum`.

`enum bpf_cmd` values used: `MAP_LOOKUP_ELEM 1`, `MAP_UPDATE_ELEM 2`, `PROG_LOAD 5`, `OBJ_GET 7`, `PROG_GET_FD_BY_ID 13`, `MAP_GET_FD_BY_ID 14`, `LINK_GET_FD_BY_ID 30`. In the kernel's copy of `bpf_attr` the id of every `*_GET_FD_BY_ID` command is the `u32` at offset 0 (UAPI, fixed). `enum bpf_prog_type`: kprobe 2, tracepoint 5, perf_event 7, raw_tracepoint 17, raw_tracepoint_writable 24, tracing 26, ext 28, lsm 29. Map types: `ARRAY_OF_MAPS 12`, `INODE_STORAGE 28`, `TASK_STORAGE 29`; `BPF_F_NO_PREALLOC 1`; `BPF_LOCAL_STORAGE_GET_F_CREATE 1`.

### aya, aya-ebpf and libc facts

- `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/aya-ebpf-0.3.0/src/btf_maps/mod.rs`: `btf_map_def!` lays a map out as `#[repr(C)] struct { r#type: *const [i32; TYPE], key: *const K, value: *const V, max_entries: *const [i32; N], map_flags: *const [i32; F] }`; `#[btf_map]` (aya-ebpf-macros 0.4 `btf_map.rs`) only adds `#[unsafe(link_section = ".maps")] #[unsafe(export_name = NAME)]`. `btf_maps::InodeStorage<T>` exists; **no `TaskStorage`** anywhere in aya-ebpf or aya. Helpers `bpf_task_storage_get`, `bpf_task_storage_delete`, `bpf_get_current_task_btf` are in `aya_ebpf::helpers::generated`.
- aya 0.16: `Map::from_map_data` maps `BPF_MAP_TYPE_TASK_STORAGE` to `Map::Unsupported(MapData)` (`maps/mod.rs:504`), which can still be pinned and whose fd is `MapData::fd() -> &MapFd` (`MapFd: AsFd`). `aya::maps::InodeStorage<T, V>` (`maps/inode_storage.rs`) has `get(&impl AsRawFd, flags)`, `insert(&impl AsRawFd, &V, flags)`, `remove`. `MapInfo::from_pin(path)?.id()`, `Program::info()?.id()`, `FdLink::info()?.{id(), program_id()}`, `FdLink::pin(path) -> PinnedLink`, `PinnedLink::from_pin(path)`, `impl From<PinnedLink> for FdLink`.
- `aya-build 0.2.1` sets `CARGO_ENCODED_RUSTFLAGS` for the inner eBPF build (`lib.rs:183-197`), so an outer `RUSTFLAGS=-C target-feature=+crt-static` cannot leak into the `bpfel` build.
- libc 0.2.191 has `statx.stx_subvol`, `STATX_SUBVOL = 0x8000`, `BTRFS_SUPER_MAGIC = 0x9123683e`.

### The daemon's file I/O in guarded directories

Only the alert store writes there: `sentinel/crates/sentineld/src/alert.rs:166` `Store::open`, `:363` `append` (`OpenOptions::append` on `dir/alerts.jsonl`), `:402` `rotate` (`rename`), `:222` torn-tail truncation, `:290` `rotated` (`read_dir`). All are path-based today. Pins are written once by aya (`BPF_OBJ_PIN` by path) at first start.

### VM scenario conventions (copy them)

- Harness: `cargo run -q -p xtask -- vmtest <name>` runs `sentinel/tests/vm/scenarios/<name>.sh` as root in a virtme-ng VM on the host kernel; `vmtest all` runs every `*.sh`. The VM root is read-only except `/tmp`; the repository is shared at its host path; `cc`/`clang`, `bpftool`, `unshare`, `python3` come from the host.
- Every scenario: `set -eu`, `HERE`/`SENTINEL`/`. lib.sh`/`cd "$SENTINEL"`, `mount -t bpf bpffs /sys/fs/bpf` when absent, payloads compiled in-VM from `tests/vm/payloads/*.c`, blocking commands under `timeout`, `echo "ASSERT FAIL: …"; exit 1` on failure, `echo "<name>: PASS"` last.
- A self-guarded daemon cannot be signalled from the scenario; scenarios leave it for VM teardown (`guard_kill.sh`: "Do NOT kill/wait the loader").
- `sentinel alerts --json` prints **pretty** JSON (`serde_json::to_string_pretty`, `sentinel/crates/sentinel/src/main.rs:140`): assert `'"rule": "self-guard"'` (space after the colon). The store file itself (`alerts.jsonl`) is compact: `"guard":"mount"`.
- The default rule pack denies exec from `/tmp` (`exec-tmp`). Scenarios that exec binaries from `/tmp` use a one-rule pack (below) instead of copying `manifest/sentinel/rules`.

```toml
# the minimal pack several new scenarios write to $D/rules/min.toml
[[rule]]
id       = "module-load"
desc     = "a kernel module was loaded"
on       = "module"
severity = "medium"
action   = "alert"
match    = { any = true }
```

---

## File Structure

| File | Task | Responsibility |
|---|---|---|
| `docs/superpowers/plans/2026-12-02-sentinel-s5-1-spike-notes.md` (create) | 1 | What the spike proved on 7.3, and which primary/fallback path each later task takes |
| `sentinel/crates/sentinel-common/src/wire.rs` (modify) | 2, 5, 7, 8, 10, 12 | `FileId`, `MARK_*`, `GuardReason`, `EventHeader.guard`/`.set`, `KConfig.bpffs_dev`/`.mnt_ns_inum`, `BpfPayload.id`, `GM_*`, guarded-BPF keys; `GuardKey` removed |
| `sentinel/crates/sentinel-common/src/rule.rs` (modify) | 12 | `NSETS` and the per-set slot functions |
| `sentinel/crates/sentinel-common/src/lib.rs` (modify) | 2 | re-exports |
| `sentinel/crates/sentinel-sys/` (create: `Cargo.toml`, `src/lib.rs`, `src/bpfsys.rs`, `src/fileid.rs`, `src/dirfd.rs`, `src/marks.rs`) | 3, 7, 9, 10, 11, 13 | raw `bpf(2)` (pidfd task storage, `RcuBarrier`), `FileId` of a path/fd, `Dir` (`*at` I/O), the inodes the guards mark and the fds that keep them alive |
| `sentinel/Cargo.toml` (modify) | 3 | workspace member and dependency `sentinel-sys` |
| `sentinel/crates/sentinel-ebpf/src/storage.rs` (create) | 5 | `TaskStorage<T>`, the BTF task-storage map definition aya-ebpf lacks |
| `sentinel/crates/sentinel-ebpf/src/{main,maps,guard,observe,engine,facts_kern,shim}.rs` (modify) | 5, 7, 8, 10, 11, 12 | trust mark programs, every exemption on the mark, fail-closed guards, BPF-object/umount/mount/cgroup guards, double-buffered tables |
| `sentinel/crates/sentinel-ebpf/c/{core.c,shim_types.h,vmlinux_min.h}` (modify) | 5, 7, 10, 11 | `FileId` CO-RE reads, object ids, `GUARD_MARKS` and its typed dentry walk, mount namespace, cgroup control names |
| `sentinel/crates/sentinel-ebpf/README.md` (modify) | 14 | the kernel ABI after §1 |
| `sentinel/crates/sentineld/src/loader.rs` (modify) | 5, 7, 8, 10, 11, 12, 13 | exe identity + self-mark, held link fds, `GUARDED_BPF`, loaders, inode marks, cgroup marks, two-set sinks + barrier |
| `sentinel/crates/sentineld/src/daemon.rs` (modify) | 4 | the critical `self-guard` and `unguarded-start` alerts |
| `sentinel/crates/sentineld/src/main.rs` (modify) | 4, 8, 10 | startup alert, `bpf_loaders`, the store's file marker |
| `sentinel/crates/sentineld/src/alert.rs` (modify) | 9, 10 | the store on a held directory fd; marks files it creates |
| `sentinel/crates/sentineld/src/plan.rs`, `kernel.rs` (modify) | 13 | write the inactive set, flip, wait |
| `sentinel/crates/sentineld/src/resolve.rs` (modify) | 7 | the object id of a refused `*_GET_FD_BY_ID` |
| `sentinel/crates/sentineld/Cargo.toml`, `sentinel/crates/ebpf-loadtest/{Cargo.toml,src/main.rs}` (modify) | 2, 5, 7, 8, 10, 12 | the loadtest stand-in follows every ABI change |
| `sentinel/crates/sentinel-rules/src/config.rs`, `tests/config.rs` (modify) | 8 | `bpf_loaders` validated |
| `packaging/aios-sentinel/PKGBUILD` (modify), `tests/bats/sentinel-pkgbuild.bats` (create), `Makefile` (modify `BATS_FILES`) | 6 | static `sentineld`, enforced by `check()` |
| `sentinel/tests/vm/scenarios/{restart_trusted,guard_bpf_fd,bpf_loaders,guard_hardlink,guard_bindmount,guard_mountns,guard_cgroup,swap_atomic}.sh` (create) | 5, 7, 8, 10, 11, 13 | one scenario per §1.7 item |
| `sentinel/tests/vm/payloads/{bpf_ops,handle_open,exec_loop,connect_loop}.c` (create) | 7, 10, 13 | the in-VM probes |
| `sentinel/tests/vm/README.md`, `scenarios/signal.sh` (modify) | 5–13 | a row per scenario |
| `docs/superpowers/specs/2026-12-02-sentinel-s5-design.md` (modify) | 14 | §1.8 implementation notes |

Throwaway (Task 1, worktree branch `s5/1-spike` only, never merged): `sentinel/tests/vm/spike/{spike.bpf.c,spike.c,idle.c}`, `sentinel/tests/vm/scenarios/{spike_kernel,spike_toolchain}.sh`, and spike-only additions to `sentinel-ebpf` and `ebpf-loadtest`.

---
## Task 1: Spike — prove every risky mechanism on 7.3 before building on it

**Files (worktree `../AIOS-s5-spike`, branch `s5/1-spike`, never merged):**
- Create: `sentinel/tests/vm/spike/spike.bpf.c`, `sentinel/tests/vm/spike/spike.c`, `sentinel/tests/vm/spike/idle.c`, `sentinel/tests/vm/scenarios/spike_kernel.sh`, `sentinel/tests/vm/scenarios/spike_toolchain.sh`, `sentinel/crates/sentinel-ebpf/src/storage.rs`, `sentinel/crates/sentinel-ebpf/src/spike.rs`
- Modify (worktree only): `sentinel/crates/sentinel-ebpf/src/{main.rs,maps.rs}`, `sentinel/crates/sentinel-ebpf/c/core.c`, `sentinel/crates/ebpf-loadtest/src/main.rs`
- Create on the real branch: `docs/superpowers/plans/2026-12-02-sentinel-s5-1-spike-notes.md`

Two halves. **1A (kernel)** answers the kernel questions with a libbpf C object loaded by a small C tool, so a toolchain problem cannot hide a kernel answer. **1B (toolchain)** proves our own stack — a Rust BTF task-storage map definition through bpf-linker into aya, and the C-defined inode-storage map walked from a Rust LSM program — accepts the same mechanisms. Nothing from the worktree is merged; the notes file is the deliverable, and Tasks 5, 7, 10 and 13 read it to pick their primary or fallback path.

Sub-spikes, pass criteria and fallbacks:

| # | Question | PASS when | Fallback if FAIL (taken in) |
|---|---|---|---|
| a | Task storage usable from LSM programs; `bprm_committed_creds` and `task_alloc` attach; exec mark set/cleared; mark copied to a forked child | every `SPIKE a-*` line PASS (1A) and `SPIKE toolchain-trust-map`, `-attach-spike_task_alloc`, `-fork-copy` PASS (1B) | Rust def rejected by aya/bpf-linker: define `TRUST` in `core.c` as a libbpf-style BTF map with C accessors (code in Task 5, "If spike row a failed"). Task storage unusable at all: stop and report — there is no §1 design without it |
| b | User space sets a task's mark through a pidfd-keyed `BPF_MAP_UPDATE_ELEM` | `SPIKE b-pidfd` PASS and `SPIKE toolchain-pidfd-update` PASS | Self-mark by re-exec: on first start the daemon writes `SENTINEL_EXE`, attaches and pins everything, then `execv("/proc/self/exe", argv)`; the new image is marked at exec commit and takes the pin-reuse path (Task 5, "If spike row b failed") |
| c | Inode storage: fd-keyed update from user space (O_PATH fds), typed dentry walk in `path_mknod`/`file_open`; marks reached via old hardlink, bind mount, `unshare -m`, on btrfs, on cgroupfs incl. a second cgroup2 mount in a new cgroup namespace; survive `drop_caches` while an fd is held | every `SPIKE c-*` PASS (1A) and `SPIKE toolchain-inode-storage-update`, `-walk-refuses` PASS (1B) | `GUARD_IDS: HashMap<FileId, u32>` keyed by filesystem identity, looked up per walk level with scalar CO-RE reads (Task 10, "If spike row c failed") |
| d | An `ARRAY_OF_MAPS` update from user space returns only after in-flight LSM (trampoline) programs finish | `SPIKE d-rcu` PASS: all 5 rounds print `returned after` | `RcuBarrier::wait` = 50 ms sleep, and the swap re-reads `ACTIVE_SET` after it (Task 13, "If spike row d failed"); record the known limit in the spec |
| e | Which hooks see `BPF_OBJ_GET` (map/prog/link pins) and `*_GET_FD_BY_ID`; `sb_umount` of a bpffs reports the `s_dev` `statx` gives | `SPIKE e-bpf-hooks` and `SPIKE e-umount-dev` PASS | `cmd 30` not seen by `security_bpf`: refuse `BPF_LINK_GET_FD_BY_ID` outright for untrusted callers. `s_dev` mismatch: compare `mnt->mnt_sb->s_magic == 0xcafe4a11` (BPF_FS_MAGIC) instead (Task 7, "If spike row e failed") |
| f | Kernel `FileId` of an exec'd image equals user-space `statx` `FileId`: tmpfs, the shared build tree, a btrfs subvolume, the same file through a bind mount and inside `unshare -m`; `/usr` overlay informational | every `SPIKE f-*` PASS except `f-usr-overlay` (INFO, recorded either way) | A filesystem that disagrees cannot host `sentineld`: Task 5's restart check names it; VM scenarios run the binary from a filesystem that agrees (Task 5, "If spike row f failed") |
| g | Harness: the kernel's OOM SIGKILL reaches a guarded task (bypasses `task_kill`); `ns_last_pid` hands a dead task's pid to a new process | `SPIKE g-oom-kill` and `SPIKE g-pid-reuse` PASS | OOM: run the daemon as pid 2 of `unshare -p -f sh -c '… & wait'` and kill that `sh` (namespace teardown sends SIGKILL with `SEND_SIG_PRIV`, which also skips `task_kill`) (Task 5, "If spike row g failed") |

- [x] **Step 1: Create the throwaway worktree**

```bash
cd /home/eli/Development/AIOS
git worktree add ../AIOS-s5-spike -b s5/1-spike HEAD
cd ../AIOS-s5-spike
```

Steps 2–8 run in `../AIOS-s5-spike`.

- [x] **Step 2: Write the 1A BPF object**

Create `sentinel/tests/vm/spike/spike.bpf.c`:

```c
// SPDX-License-Identifier: GPL-2.0
/* S5 §1 kernel spike, BPF side. Throwaway: s5/1-spike worktree only. */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

struct file_id { __u32 kind; __u32 _pad; __u64 id; __u64 ino; };

/* HITS: 0..39 security_bpf by cmd; 40 bpf_map hook; 41 bpf_prog hook;
 * 42 sb_umount calls; 43 last sb_umount s_dev; 44 marks copied at fork;
 * 45 write-opens refused; 46 creates refused; 47 signals refused;
 * 48 exec marks set. */
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 64); __type(key, __u32); __type(value, __u64); } HITS SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct file_id); } EXE SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096); __type(key, __u32); __type(value, struct file_id); } SEEN SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_TASK_STORAGE); __uint(map_flags, BPF_F_NO_PREALLOC); __type(key, int); __type(value, __u32); } TS SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_INODE_STORAGE); __uint(map_flags, BPF_F_NO_PREALLOC); __type(key, int); __type(value, __u32); } IS SEC(".maps");
/* SPIN: 0 start ns, 1 end ns, 2 armed tgid */
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 4); __type(key, __u32); __type(value, __u64); } SPIN SEC(".maps");

static __always_inline void hit(__u32 slot)
{
	__u64 *v = bpf_map_lookup_elem(&HITS, &slot);

	if (v)
		__sync_fetch_and_add(v, 1);
}

/* The same identity Task 5 puts in core.c. */
static __always_inline void file_id_of(struct inode *inode, struct file_id *o)
{
	struct super_block *sb = BPF_CORE_READ(inode, i_sb);

	o->_pad = 0;
	o->ino = BPF_CORE_READ(inode, i_ino);
	if (BPF_CORE_READ(sb, s_magic) == 0x9123683E) {
		struct btrfs_inode *bi = container_of(inode, struct btrfs_inode, vfs_inode);

		o->kind = 1;
		o->id = BPF_CORE_READ(bi, root, root_key.objectid);
	} else {
		o->kind = 2;
		o->id = BPF_CORE_READ(sb, s_dev);
	}
}

SEC("lsm/bprm_committed_creds")
int BPF_PROG(exec_commit, struct linux_binprm *bprm)
{
	struct file_id id = {}, *want;
	__u32 tgid = bpf_get_current_pid_tgid() >> 32, zero = 0, *m;
	struct task_struct *t = bpf_get_current_task_btf();

	file_id_of(BPF_CORE_READ(bprm, file, f_inode), &id);
	bpf_map_update_elem(&SEEN, &tgid, &id, BPF_ANY);
	want = bpf_map_lookup_elem(&EXE, &zero);
	if (want && want->kind && want->kind == id.kind && want->id == id.id && want->ino == id.ino) {
		m = bpf_task_storage_get(&TS, t, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
		if (m) {
			*m = 1;
			hit(48);
		}
	} else {
		m = bpf_task_storage_get(&TS, t, 0, 0);
		if (m)
			*m = 0;
	}
	return 0;
}

SEC("lsm/task_alloc")
int BPF_PROG(task_alloc, struct task_struct *task, unsigned long clone_flags, int ret)
{
	__u32 *pm, *cm;

	if (ret)
		return ret;
	pm = bpf_task_storage_get(&TS, bpf_get_current_task_btf(), 0, 0);
	if (pm && *pm) {
		cm = bpf_task_storage_get(&TS, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
		if (cm) {
			*cm = *pm;
			hit(44);
		}
	}
	return 0;
}

SEC("lsm/task_kill")
int BPF_PROG(task_kill, struct task_struct *p, struct kernel_siginfo *info, int sig,
	     const struct cred *cred, int ret)
{
	__u32 *tm, *sm;

	if (ret)
		return ret;
	tm = bpf_task_storage_get(&TS, p, 0, 0);
	if (!tm || !*tm)
		return 0;
	sm = bpf_task_storage_get(&TS, bpf_get_current_task_btf(), 0, 0);
	if (sm && *sm)
		return 0;
	hit(47);
	return -1;
}

/* Typed (direct CO-RE) loads, so the storage helper gets BTF pointers. */
static __always_inline __u32 walk(struct dentry *d)
{
	__u32 acc = 0;

	for (int i = 0; i < 8; i++) {
		struct dentry *p;
		struct inode *inode;
		__u32 *m;

		if (!d)
			break;
		inode = d->d_inode;
		if (inode) {
			m = bpf_inode_storage_get(&IS, inode, 0, 0);
			if (m)
				acc |= *m;
		}
		p = d->d_parent;
		if (p == d)
			break;
		d = p;
	}
	return acc;
}

SEC("lsm/file_open")
int BPF_PROG(file_open, struct file *f, int ret)
{
	if (ret)
		return ret;
	if (!(f->f_mode & 0x2)) /* FMODE_WRITE */
		return 0;
	if (walk(f->f_path.dentry) & 1) {
		hit(45);
		return -1;
	}
	return 0;
}

SEC("lsm/path_mknod")
int BPF_PROG(path_mknod, const struct path *dir, struct dentry *dentry, umode_t mode,
	     unsigned int dev, int ret)
{
	if (ret)
		return ret;
	if (walk(dentry) & 1) {
		hit(46);
		return -1;
	}
	return 0;
}

SEC("lsm/bpf")
int BPF_PROG(bpf_cmd, int cmd, union bpf_attr *attr, unsigned int size, bool kernel, int ret)
{
	if (ret)
		return ret;
	if (cmd >= 0 && cmd < 40)
		hit(cmd);
	return 0;
}

SEC("lsm/bpf_map")
int BPF_PROG(bpf_map_fd, struct bpf_map *map, fmode_t fmode, int ret)
{
	if (ret)
		return ret;
	hit(40);
	return 0;
}

SEC("lsm/bpf_prog")
int BPF_PROG(bpf_prog_fd, struct bpf_prog *prog, int ret)
{
	if (ret)
		return ret;
	hit(41);
	return 0;
}

SEC("lsm/sb_umount")
int BPF_PROG(umount, struct vfsmount *mnt, int flags, int ret)
{
	__u32 slot = 43;
	__u64 dev;

	if (ret)
		return ret;
	dev = BPF_CORE_READ(mnt, mnt_sb, s_dev);
	bpf_map_update_elem(&HITS, &slot, &dev, BPF_ANY);
	hit(42);
	return 0;
}

static long spin_cb(__u64 i, void *ctx)
{
	return 0;
}

/* A trampoline (LSM) program that runs for tens of ms when armed: the RCU
 * flavour Sentinel's hooks run under. getsid(pid != 0) reaches this hook. */
SEC("lsm/task_getsid")
int BPF_PROG(spin, struct task_struct *p, int ret)
{
	__u32 k0 = 0, k1 = 1, k2 = 2;
	__u64 *armed, t;

	if (ret)
		return ret;
	armed = bpf_map_lookup_elem(&SPIN, &k2);
	if (!armed || *armed != (bpf_get_current_pid_tgid() >> 32))
		return 0;
	t = bpf_ktime_get_ns();
	bpf_map_update_elem(&SPIN, &k0, &t, BPF_ANY);
	bpf_loop(1 << 23, spin_cb, NULL, 0);
	t = bpf_ktime_get_ns();
	bpf_map_update_elem(&SPIN, &k1, &t, BPF_ANY);
	return 0;
}
```

- [x] **Step 3: Write the 1A user tool and the idle payload**

Create `sentinel/tests/vm/spike/spike.c`:

```c
// SPDX-License-Identifier: GPL-2.0
/* S5 §1 kernel spike, user side. Throwaway: s5/1-spike worktree only.
 *   spike load OBJ          load, attach and pin everything under /sys/fs/bpf/sp
 *   spike set-exe PATH      EXE[0] = user-space FileId of PATH
 *   spike fid PATH          print the user-space FileId of PATH
 *   spike seen PID          print the FileId the kernel computed at PID's last exec
 *   spike mark-pid PID VAL  TS[pidfd(PID)] = VAL
 *   spike get-pid PID       print TS[pidfd(PID)] or "none"
 *   spike mark-hold VAL PATH...  IS[O_PATH fd] = VAL for each PATH, then hold the fds
 *   spike hit SLOT          print HITS[SLOT]
 *   spike kdev PATH         print MKDEV(stx_dev_major, stx_dev_minor) of PATH
 *   spike rcu               does a map-in-map update wait for a running LSM program?
 *   spike bpf-hooks         which hooks see BPF_OBJ_GET and *_GET_FD_BY_ID */
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define PIN "/sys/fs/bpf/sp"

struct file_id { uint32_t kind, _pad; uint64_t id, ino; };

static int pinned(const char *name)
{
	char p[128];
	int fd;

	snprintf(p, sizeof p, PIN "/%s", name);
	fd = bpf_obj_get(p);
	if (fd < 0) {
		fprintf(stderr, "bpf_obj_get %s: %s\n", p, strerror(errno));
		exit(2);
	}
	return fd;
}

static uint64_t now_ns(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}

/* The user-space half of FileId, exactly as sentinel-sys computes it. */
static int fid(const char *path, struct file_id *o)
{
	struct statfs sf;
	struct statx sx;

	if (statfs(path, &sf) || statx(AT_FDCWD, path, 0, STATX_INO | STATX_SUBVOL, &sx))
		return -1;
	o->_pad = 0;
	o->ino = sx.stx_ino;
	if ((uint32_t)sf.f_type == 0x9123683Eu) {
		if (!(sx.stx_mask & STATX_SUBVOL))
			return -2;
		o->kind = 1;
		o->id = sx.stx_subvol;
	} else {
		o->kind = 2;
		o->id = ((uint64_t)sx.stx_dev_major << 20) | sx.stx_dev_minor;
	}
	return 0;
}

static void print_fid(const struct file_id *f)
{
	printf("%u %llu %llu\n", f->kind, (unsigned long long)f->id, (unsigned long long)f->ino);
}

static int pidfd(int pid)
{
	return (int)syscall(SYS_pidfd_open, pid, 0);
}

static int cmd_load(const char *path)
{
	struct bpf_object *obj = bpf_object__open_file(path, NULL);
	struct bpf_program *p;

	if (!obj || bpf_object__load(obj)) {
		fprintf(stderr, "load %s failed: %s\n", path, strerror(errno));
		return 1;
	}
	mkdir(PIN, 0700);
	if (bpf_object__pin_maps(obj, PIN)) {
		fprintf(stderr, "pin maps failed: %s\n", strerror(errno));
		return 1;
	}
	bpf_object__for_each_program(p, obj) {
		struct bpf_link *l = bpf_program__attach(p);
		char lp[160];

		if (!l) {
			fprintf(stderr, "attach %s failed: %s\n", bpf_program__name(p), strerror(errno));
			return 1;
		}
		snprintf(lp, sizeof lp, PIN "/link_%s", bpf_program__name(p));
		if (bpf_link__pin(l, lp)) {
			fprintf(stderr, "pin %s failed: %s\n", lp, strerror(errno));
			return 1;
		}
		printf("attached %s\n", bpf_program__name(p));
	}
	return 0;
}

static int cmd_set_exe(const char *path)
{
	struct file_id f;
	uint32_t k = 0;

	if (fid(path, &f)) {
		perror(path);
		return 1;
	}
	return bpf_map_update_elem(pinned("EXE"), &k, &f, BPF_ANY) ? 1 : 0;
}

static int cmd_fid(const char *path)
{
	struct file_id f;

	if (fid(path, &f)) {
		perror(path);
		return 1;
	}
	print_fid(&f);
	return 0;
}

static int cmd_seen(int pid)
{
	struct file_id f;
	uint32_t k = (uint32_t)pid;

	if (bpf_map_lookup_elem(pinned("SEEN"), &k, &f)) {
		printf("none\n");
		return 1;
	}
	print_fid(&f);
	return 0;
}

static int cmd_mark_pid(int pid, uint32_t v)
{
	int k = pidfd(pid);

	if (k < 0 || bpf_map_update_elem(pinned("TS"), &k, &v, BPF_ANY)) {
		fprintf(stderr, "mark %d: %s\n", pid, strerror(errno));
		return 1;
	}
	return 0;
}

static int cmd_get_pid(int pid)
{
	int k = pidfd(pid);
	uint32_t v;

	if (k < 0) {
		perror("pidfd_open");
		return 1;
	}
	if (bpf_map_lookup_elem(pinned("TS"), &k, &v)) {
		printf("none\n");
		return 0;
	}
	printf("%u\n", v);
	return 0;
}

static int cmd_mark_hold(uint32_t v, int n, char **paths)
{
	int is = pinned("IS");

	for (int i = 0; i < n; i++) {
		int fd = open(paths[i], O_PATH | O_CLOEXEC);

		if (fd < 0 || bpf_map_update_elem(is, &fd, &v, BPF_ANY)) {
			fprintf(stderr, "mark %s: %s\n", paths[i], strerror(errno));
			return 1;
		}
	}
	printf("held\n");
	fflush(stdout);
	for (;;)
		pause();
}

static int cmd_hit(uint32_t slot)
{
	uint64_t v = 0;

	bpf_map_lookup_elem(pinned("HITS"), &slot, &v);
	printf("%llu\n", (unsigned long long)v);
	return 0;
}

static int cmd_kdev(const char *path)
{
	struct statx sx;

	if (statx(AT_FDCWD, path, 0, STATX_BASIC_STATS, &sx)) {
		perror(path);
		return 1;
	}
	printf("%llu\n", ((unsigned long long)sx.stx_dev_major << 20) | sx.stx_dev_minor);
	return 0;
}

static void *spinner(void *arg)
{
	(void)arg;
	syscall(SYS_getsid, getpid());
	return NULL;
}

static int cmd_rcu(void)
{
	int spin = pinned("SPIN"), fails = 0;
	uint32_t k0 = 0, k1 = 1, k2 = 2, key = 0, zero32 = 0;
	uint64_t me = (uint64_t)getpid(), zero = 0;
	int inner = bpf_map_create(BPF_MAP_TYPE_ARRAY, "sp_inner", 4, 4, 1, NULL);
	LIBBPF_OPTS(bpf_map_create_opts, o, .inner_map_fd = inner);
	int outer = bpf_map_create(BPF_MAP_TYPE_ARRAY_OF_MAPS, "sp_outer", 4, 4, 1, &o);
	int plain = bpf_map_create(BPF_MAP_TYPE_ARRAY, "sp_plain", 4, 4, 1, NULL);

	if (inner < 0 || outer < 0 || plain < 0) {
		perror("bpf_map_create");
		return 1;
	}
	bpf_map_update_elem(spin, &k2, &me, BPF_ANY);
	for (int round = 0; round < 5; round++) {
		pthread_t t;
		uint64_t start = 0, end = 0, t0, t1, t2;

		bpf_map_update_elem(spin, &k0, &zero, BPF_ANY);
		bpf_map_update_elem(spin, &k1, &zero, BPF_ANY);
		pthread_create(&t, NULL, spinner, NULL);
		while (!start)
			bpf_map_lookup_elem(spin, &k0, &start);
		t0 = now_ns();
		bpf_map_update_elem(plain, &key, &zero32, BPF_ANY);
		t1 = now_ns();
		bpf_map_update_elem(outer, &key, &inner, BPF_ANY);
		t2 = now_ns();
		bpf_map_lookup_elem(spin, &k1, &end);
		pthread_join(t, NULL);
		printf("rcu round %d: program ran %lluus; plain update %lluus; "
		       "map-in-map update %lluus and returned %s the program ended\n",
		       round, (unsigned long long)((end ? end : now_ns()) - start) / 1000,
		       (unsigned long long)(t1 - t0) / 1000, (unsigned long long)(t2 - t1) / 1000,
		       end && t2 >= end ? "after" : "BEFORE");
		if (!end || t2 < end)
			fails++;
	}
	bpf_map_update_elem(spin, &k2, &zero, BPF_ANY);
	return fails ? 1 : 0;
}

static uint64_t slot(int hits, uint32_t s)
{
	uint64_t v = 0;

	bpf_map_lookup_elem(hits, &s, &v);
	return v;
}

static int do_obj_get(const void *path) { int fd = bpf_obj_get(path); if (fd >= 0) close(fd); return fd; }
static int do_map_id(const void *id) { int fd = bpf_map_get_fd_by_id(*(const uint32_t *)id); if (fd >= 0) close(fd); return fd; }
static int do_prog_id(const void *id) { int fd = bpf_prog_get_fd_by_id(*(const uint32_t *)id); if (fd >= 0) close(fd); return fd; }
static int do_link_id(const void *id) { int fd = bpf_link_get_fd_by_id(*(const uint32_t *)id); if (fd >= 0) close(fd); return fd; }

static int cmd_bpf_hooks(void)
{
	struct bpf_insn insns[2] = {
		{ .code = BPF_ALU64 | BPF_MOV | BPF_K },
		{ .code = BPF_JMP | BPF_EXIT },
	};
	int hits = pinned("HITS"), bad = 0;
	int prog = bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER, "sp_sf", "GPL", insns, 2, NULL);
	int link = bpf_obj_get(PIN "/link_spin");
	struct bpf_map_info mi = {};
	struct bpf_prog_info pi = {};
	struct bpf_link_info li = {};
	uint32_t ml = sizeof mi, pl = sizeof pi, ll = sizeof li, map_id, prog_id, link_id;

	if (prog < 0 || link < 0 || bpf_obj_pin(prog, PIN "/prog_sf")) {
		perror("setup");
		return 1;
	}
	bpf_map_get_info_by_fd(hits, &mi, &ml);
	bpf_prog_get_info_by_fd(prog, &pi, &pl);
	bpf_link_get_info_by_fd(link, &li, &ll);
	map_id = mi.id;
	prog_id = pi.id;
	link_id = li.id;
	struct {
		const char *what;
		uint32_t cmd;
		int hook; /* 40 bpf_map, 41 bpf_prog, -1 neither */
		int (*fn)(const void *);
		const void *arg;
	} ops[] = {
		{ "BPF_OBJ_GET map", 7, 40, do_obj_get, PIN "/HITS" },
		{ "BPF_OBJ_GET prog", 7, 41, do_obj_get, PIN "/prog_sf" },
		{ "BPF_OBJ_GET link", 7, -1, do_obj_get, PIN "/link_spin" },
		{ "MAP_GET_FD_BY_ID", 14, 40, do_map_id, &map_id },
		{ "PROG_GET_FD_BY_ID", 13, 41, do_prog_id, &prog_id },
		{ "LINK_GET_FD_BY_ID", 30, -1, do_link_id, &link_id },
	};
	for (unsigned i = 0; i < sizeof ops / sizeof ops[0]; i++) {
		uint64_t before[42], dmap, dprog;
		int rc, e, ok, seen;

		for (uint32_t s = 0; s < 42; s++)
			before[s] = slot(hits, s);
		rc = ops[i].fn(ops[i].arg);
		e = errno;
		dmap = slot(hits, 40) - before[40];
		dprog = slot(hits, 41) - before[41];
		seen = slot(hits, ops[i].cmd) > before[ops[i].cmd];
		ok = rc >= 0 && seen &&
		     (ops[i].hook == 40 ? dmap && !dprog : ops[i].hook == 41 ? dprog && !dmap : !dmap && !dprog);
		printf("%-18s rc=%d cmd%u:%s bpf_map:%llu bpf_prog:%llu -> %s\n", ops[i].what,
		       rc < 0 ? -e : 0, ops[i].cmd, seen ? "seen" : "NOT SEEN",
		       (unsigned long long)dmap, (unsigned long long)dprog,
		       ok ? "as expected" : "UNEXPECTED");
		bad += !ok;
	}
	return bad ? 1 : 0;
}

int main(int argc, char **argv)
{
	if (argc == 3 && !strcmp(argv[1], "load"))
		return cmd_load(argv[2]);
	if (argc == 3 && !strcmp(argv[1], "set-exe"))
		return cmd_set_exe(argv[2]);
	if (argc == 3 && !strcmp(argv[1], "fid"))
		return cmd_fid(argv[2]);
	if (argc == 3 && !strcmp(argv[1], "seen"))
		return cmd_seen(atoi(argv[2]));
	if (argc == 4 && !strcmp(argv[1], "mark-pid"))
		return cmd_mark_pid(atoi(argv[2]), (uint32_t)atoi(argv[3]));
	if (argc == 3 && !strcmp(argv[1], "get-pid"))
		return cmd_get_pid(atoi(argv[2]));
	if (argc >= 4 && !strcmp(argv[1], "mark-hold"))
		return cmd_mark_hold((uint32_t)atoi(argv[2]), argc - 3, argv + 3);
	if (argc == 3 && !strcmp(argv[1], "hit"))
		return cmd_hit((uint32_t)atoi(argv[2]));
	if (argc == 3 && !strcmp(argv[1], "kdev"))
		return cmd_kdev(argv[2]);
	if (argc == 2 && !strcmp(argv[1], "rcu"))
		return cmd_rcu();
	if (argc == 2 && !strcmp(argv[1], "bpf-hooks"))
		return cmd_bpf_hooks();
	fprintf(stderr, "usage: see the header comment of spike.c\n");
	return 2;
}
```

Create `sentinel/tests/vm/spike/idle.c`:

```c
/* idle SECS [fork]: sleep; with "fork", first fork a child that sleeps too,
 * without exec'ing anything, and print "child=PID". */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	int secs = argc > 1 ? atoi(argv[1]) : 30;

	if (argc > 2 && !strcmp(argv[2], "fork")) {
		pid_t c = fork();

		if (c == 0) {
			sleep(secs);
			return 0;
		}
		printf("child=%d\n", c);
		fflush(stdout);
	}
	sleep(secs);
	return 0;
}
```

- [x] **Step 4: Write the 1A scenario**

Create `sentinel/tests/vm/scenarios/spike_kernel.sh`:

```sh
#!/bin/sh
# S5 §1 spike, kernel half. Throwaway (s5/1-spike only). Prints one
# "SPIKE <id>: PASS|FAIL -- detail" line per question; exits 1 if any failed.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
cd "$SENTINEL"
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf
S=/tmp/sp
mkdir -p $S
FAILS=0
result() { echo "SPIKE $1: $2 -- $3"; [ "$2" = PASS ] || FAILS=$((FAILS + 1)); }
eperm() { # id desc cmd...
    id=$1; desc=$2; shift 2
    rc=0; timeout 5 "$@" >/dev/null 2>$S/err || rc=$?
    if [ "$rc" -ne 0 ] && grep -qi "not permitted" $S/err; then result "$id" PASS "$desc refused"
    else result "$id" FAIL "$desc not refused (rc=$rc: $(cat $S/err))"; fi
}

bpftool btf dump file /sys/kernel/btf/vmlinux format c >$S/vmlinux.h
clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -I$S -c tests/vm/spike/spike.bpf.c -o $S/spike.bpf.o \
    || { echo "SPIKE build: FAIL -- spike.bpf.c"; exit 1; }
cc -O2 -o $S/spike tests/vm/spike/spike.c -lbpf -lpthread || { echo "SPIKE build: FAIL -- spike.c"; exit 1; }
cc -O2 -o $S/idle tests/vm/spike/idle.c
SP=$S/spike
$SP load $S/spike.bpf.o || { echo "SPIKE a-attach: FAIL -- see above"; exit 1; }
result a-attach PASS "bprm_committed_creds, task_alloc, task_kill, file_open, path_mknod, bpf, bpf_map, bpf_prog, sb_umount, task_getsid attached"

# (a) exec-time mark on the recorded identity, its effect, its copy, its clearing
cp $S/idle $S/victim
$SP set-exe $S/victim
$S/victim 120 & V=$!
sleep 0.3
mk=$($SP get-pid $V)
[ "$mk" = 1 ] && result a-exec-mark PASS "exec of the recorded FileId set the mark" || result a-exec-mark FAIL "mark=$mk"
rc=0; kill -TERM $V 2>/dev/null || rc=$?
if [ "$rc" -ne 0 ] && [ -d /proc/$V ]; then result a-mark-guards PASS "root's signal to the marked task refused"
else result a-mark-guards FAIL "rc=$rc"; fi
$S/victim 60 fork >$S/fork.out &
sleep 0.3
C=$(sed -n 's/child=//p' $S/fork.out)
[ "$($SP get-pid "$C")" = 1 ] && result a-fork-copy PASS "forked child (no exec) carries the mark" \
    || result a-fork-copy FAIL "child $C mark=$($SP get-pid "$C")"
sh -c "sleep 0.5; exec $S/idle 30" & N=$!
$SP mark-pid $N 1   # marked, then it execs idle (not the recorded identity)
sleep 1
case "$($SP get-pid $N)" in 0|none) result a-exec-clears PASS "exec of another image cleared the mark" ;;
    *) result a-exec-clears FAIL "mark survived an exec of another image" ;; esac

# (b) user space sets a mark through a pidfd
sleep 60 & P=$!
if $SP mark-pid $P 1 && [ "$($SP get-pid $P)" = 1 ]; then
    rc=0; kill -TERM $P 2>/dev/null || rc=$?
    [ "$rc" -ne 0 ] && result b-pidfd PASS "pidfd-keyed update marks the task" || result b-pidfd FAIL "mark set but signal allowed"
else result b-pidfd FAIL "pidfd-keyed update failed"; fi

# (g) the harness kill: the OOM killer's SIGKILL is not a user signal
echo 1000 >/proc/$V/oom_score_adj
echo f >/proc/sysrq-trigger
st=0; wait $V || st=$?
[ "$st" -eq 137 ] && result g-oom-kill PASS "OOM SIGKILL reached a marked task" || result g-oom-kill FAIL "exit status $st"
echo $((V - 1)) >/proc/sys/kernel/ns_last_pid
sh -c 'echo $$' >$S/np
[ "$(cat $S/np)" = "$V" ] && result g-pid-reuse PASS "ns_last_pid gave pid $V to a new process" \
    || result g-pid-reuse FAIL "got $(cat $S/np), wanted $V"

# (f) kernel FileId at exec == user-space FileId, per filesystem
fidcheck() { # id file
    id=$1; f=$2
    "$f" 5 & Q=$!
    sleep 0.3
    k=$($SP seen $Q); u=$($SP fid "$f")
    [ "$k" = "$u" ] && result "$id" PASS "kernel and statx agree ($k) on $(stat -f -c %T "$f")" \
        || result "$id" FAIL "kernel '$k' vs statx '$u' on $(stat -f -c %T "$f")"
}
cp $S/idle $S/idle-fid
fidcheck f-tmpfs $S/idle-fid
cp $S/idle "$SENTINEL/target/idle-fid" 2>/dev/null && fidcheck f-buildtree "$SENTINEL/target/idle-fid"
modprobe loop 2>/dev/null || true
if truncate -s 256M $S/b.img && mkfs.btrfs -q $S/b.img && mkdir -p $S/b && mount -o loop $S/b.img $S/b \
    && btrfs -q subvolume create $S/b/sv && cp $S/idle $S/b/sv/idle-fid; then
    fidcheck f-btrfs $S/b/sv/idle-fid
    mkdir -p $S/bind && mount --bind $S/b/sv $S/bind
    "$S/bind/idle-fid" 5 & Q=$!; sleep 0.3
    [ "$($SP seen $Q)" = "$($SP fid $S/b/sv/idle-fid)" ] && result f-bind PASS "same identity through a bind mount" \
        || result f-bind FAIL "kernel '$($SP seen $Q)' via bind vs '$($SP fid $S/b/sv/idle-fid)'"
    unshare -m sh -c "exec $S/b/sv/idle-fid 5" & Q=$!; sleep 0.3
    [ "$($SP seen $Q)" = "$($SP fid $S/b/sv/idle-fid)" ] && result f-mountns PASS "same identity inside unshare -m" \
        || result f-mountns FAIL "kernel '$($SP seen $Q)' in a new mount ns vs '$($SP fid $S/b/sv/idle-fid)'"
else
    result f-btrfs FAIL "could not build a btrfs subvolume in the VM"
fi
if cp $S/idle /usr/bin/idle-fid 2>/dev/null; then
    /usr/bin/idle-fid 5 & Q=$!; sleep 0.3
    echo "SPIKE f-usr-overlay: INFO -- kernel '$($SP seen $Q)' statx '$($SP fid /usr/bin/idle-fid)' on $(stat -f -c %T /usr/bin/idle-fid)"
fi

# (c) inode storage marks: hardlink, bind mount, mount ns, btrfs, cgroupfs
mkdir -p $S/g $S/out && echo keep >$S/g/f && ln $S/g/f $S/out/oldlink
$SP mark-hold 1 $S/g $S/g/f >$S/hold1 &
sleep 0.3
grep -q held $S/hold1 && result c-update PASS "fd-keyed (O_PATH) update accepted" || result c-update FAIL "$(cat $S/hold1)"
eperm c-file "write to a marked file" sh -c "echo x >> $S/g/f"
eperm c-create "create under a marked dir" sh -c ": > $S/g/new"
eperm c-oldlink "write through an old hardlink" sh -c "echo x >> $S/out/oldlink"
mkdir -p $S/gview && mount --bind $S/g $S/gview
eperm c-bind "write through a bind mount" sh -c "echo x >> $S/gview/f"
eperm c-mountns "write inside unshare -m" unshare -m sh -c "echo x >> $S/g/f"
if [ -d $S/b/sv ]; then
    mkdir -p $S/b/sv/g && $SP mark-hold 1 $S/b/sv/g >$S/hold2 &
    sleep 0.3
    eperm c-btrfs "create on btrfs under a marked dir" sh -c ": > $S/b/sv/g/new"
fi
mkdir -p /sys/fs/cgroup/sp && $SP mark-hold 1 /sys/fs/cgroup/sp >$S/hold3 &
sleep 0.3
eperm c-cgroup "cgroup.freeze in a marked cgroup dir" sh -c "echo 1 > /sys/fs/cgroup/sp/cgroup.freeze"
mkdir -p $S/cg2
eperm c-cgroupns "the same file through a second cgroup2 mount in a new cgroup ns" \
    unshare -C -m sh -c "mount -t cgroup2 none $S/cg2 && echo 1 > $S/cg2/sp/cgroup.freeze"
echo 3 >/proc/sys/vm/drop_caches
eperm c-dropcaches "write after drop_caches (the held fd keeps the inode)" sh -c "echo x >> $S/g/f"

# (d) RCU: a map-in-map update waits for a running LSM program
if $SP rcu >$S/rcu.out; then result d-rcu PASS "$(tail -1 $S/rcu.out)"; else result d-rcu FAIL "see rounds"; fi
cat $S/rcu.out

# (e) bpf hooks and the bpffs s_dev
if $SP bpf-hooks >$S/hooks.out; then result e-bpf-hooks PASS "every row as expected"; else result e-bpf-hooks FAIL "see table"; fi
cat $S/hooks.out
mkdir -p $S/bpffs2 && mount -t bpf none $S/bpffs2
d=$($SP kdev $S/bpffs2)
umount $S/bpffs2
[ "$($SP hit 43)" = "$d" ] && result e-umount-dev PASS "sb_umount s_dev $d == statx dev" \
    || result e-umount-dev FAIL "sb_umount saw $($SP hit 43), statx $d"

echo "SPIKE summary: $FAILS failed"
[ "$FAILS" -eq 0 ]
```

- [x] **Step 5: Run 1A**

Run: `cd sentinel && cargo run -q -p xtask -- vmtest spike_kernel 2>&1 | tee /tmp/spike_kernel.log`
Expected: one `SPIKE …` line per row of the table above, `SPIKE f-usr-overlay: INFO …` when `/usr` is writable in the VM, and `SPIKE summary: 0 failed`. Any FAIL is a finding, not a bug to fix in the spike: record it (Step 9); that row's fallback becomes the path for the later task.

- [x] **Step 6: Write the 1B toolchain probe (eBPF side)**

Create `sentinel/crates/sentinel-ebpf/src/storage.rs` with exactly the content of Task 5 Step 4 (it is the file this probe validates).

Append to `sentinel/crates/sentinel-ebpf/src/maps.rs`:

```rust
#[aya_ebpf::macros::btf_map]
pub static TRUST: crate::storage::TaskStorage<u32> = crate::storage::TaskStorage::new();
```

Append to `sentinel/crates/sentinel-ebpf/c/core.c` exactly the "file and cgroup guard marks" block of Task 10 Step 4 (the `GM_*` defines, the `GUARD_MARKS` map, `marks_of`, `walk_marks` and the four exported `shim_*_marks` functions).

Create `sentinel/crates/sentinel-ebpf/src/spike.rs`:

```rust
//! Toolchain probe for the S5 §1 spike. Throwaway.
use crate::maps::TRUST;
use aya_ebpf::bindings::task_struct;
use aya_ebpf::helpers::generated::bpf_get_current_task_btf;
use aya_ebpf::{macros::lsm, programs::LsmContext};
use core::ffi::c_void;

unsafe extern "C" {
    fn shim_dentry_marks(dentry: *const c_void) -> u32;
}

#[lsm(hook = "task_alloc")]
pub fn spike_task_alloc(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(2);
        if ret != 0 {
            return ret as i32;
        }
        let parent = TRUST.get(bpf_get_current_task_btf());
        if parent.is_null() || *parent == 0 {
            return 0;
        }
        let child: *mut task_struct = ctx.arg(0);
        let mut init = *parent;
        let c = TRUST.get_or_insert(child, &mut init);
        if !c.is_null() {
            *c = init;
        }
        0
    }
}

#[lsm(hook = "path_mknod")]
pub fn spike_mknod(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(4);
        if ret != 0 {
            return ret as i32;
        }
        if shim_dentry_marks(ctx.arg::<*const c_void>(1)) & 1 != 0 {
            -1
        } else {
            0
        }
    }
}
```

In `sentinel/crates/sentinel-ebpf/src/main.rs` add `mod spike;` and `mod storage;` beside the other `mod` lines.

- [x] **Step 7: Write the 1B toolchain probe (loader side) and its scenario**

In `sentinel/crates/ebpf-loadtest/src/main.rs`, add a variant to `enum Cmd`:

```rust
    /// S5 §1 spike: our toolchain and aya accept task and inode storage.
    SpikeToolchain {
        #[arg(long)]
        dir: std::path::PathBuf,
    },
```

the arm `Cmd::SpikeToolchain { dir } => spike_toolchain(dir),` in `main`, and these two functions:

```rust
/// Read (`set == None`) or write a task-storage value keyed by `pid`'s pidfd.
fn spike_ts(map: std::os::fd::BorrowedFd<'_>, pid: u32, set: Option<u32>) -> Result<Option<u32>> {
    use std::os::fd::AsRawFd;
    #[repr(C)]
    struct Attr {
        map_fd: u32,
        _pad: u32,
        key: u64,
        value: u64,
        flags: u64,
    }
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) } as i32;
    anyhow::ensure!(pidfd >= 0, "pidfd_open {pid}: {}", std::io::Error::last_os_error());
    let mut value = set.unwrap_or(0);
    let attr = Attr {
        map_fd: map.as_raw_fd() as u32,
        _pad: 0,
        key: &pidfd as *const i32 as u64,
        value: &mut value as *mut u32 as u64,
        flags: 0,
    };
    let cmd: libc::c_long = if set.is_some() { 2 } else { 1 }; // UPDATE_ELEM : LOOKUP_ELEM
    let rc = unsafe {
        libc::syscall(libc::SYS_bpf, cmd, &attr as *const Attr, size_of::<Attr>() as u32)
    };
    let err = std::io::Error::last_os_error();
    unsafe { libc::close(pidfd) };
    if rc < 0 {
        if set.is_none() && err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        anyhow::bail!("bpf({cmd}) on task storage: {err}");
    }
    Ok(Some(value))
}

fn spike_toolchain(dir: std::path::PathBuf) -> Result<()> {
    use std::os::fd::AsFd;
    let report = |name: &str, ok: bool, detail: String| {
        println!("SPIKE toolchain-{name}: {} -- {detail}", if ok { "PASS" } else { "FAIL" })
    };
    let data = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/sentinel-ebpf"));
    let mut bpf = aya::Ebpf::load(data)?;
    let btf = aya::Btf::from_sys_fs()?;
    let trust = match bpf.map("TRUST") {
        Some(aya::maps::Map::Unsupported(m)) => m.fd().as_fd().try_clone_to_owned()?,
        other => {
            report("trust-map", false, format!("TRUST present: {}", other.is_some()));
            anyhow::bail!("no task-storage TRUST map");
        }
    };
    report("trust-map", true, "the Rust BTF def loaded as a task-storage map".into());
    std::fs::create_dir_all("/sys/fs/bpf/spt")?;
    let pinned = bpf.map("TRUST").map(|m| m.pin("/sys/fs/bpf/spt/TRUST").is_ok()) == Some(true);
    report("trust-pin", pinned, "pinned at /sys/fs/bpf/spt/TRUST".into());
    spike_ts(trust.as_fd(), std::process::id(), Some(1))?;
    let own = spike_ts(trust.as_fd(), std::process::id(), None)?;
    report("pidfd-update", own == Some(1), format!("own mark reads back as {own:?}"));
    for (prog, hook) in [("spike_task_alloc", "task_alloc"), ("spike_mknod", "path_mknod")] {
        let r = attach_lsm(&mut bpf, &btf, prog, hook);
        report(&format!("attach-{prog}"), r.is_ok(), format!("{r:?}"));
        r?;
    }
    std::fs::create_dir_all(&dir)?;
    let dfd = std::fs::File::open(&dir)?;
    {
        let mut st = aya::maps::InodeStorage::<_, u32>::try_from(
            bpf.map_mut("GUARD_MARKS")
                .ok_or_else(|| anyhow::anyhow!("GUARD_MARKS missing"))?,
        )?;
        st.insert(&dfd, &1u32, 0)?;
        let back = st.get(&dfd, 0)?;
        report("inode-storage-update", back == 1, format!("fd-keyed insert reads back {back}"));
    }
    let r = std::fs::File::create(dir.join("new"));
    report(
        "walk-refuses",
        matches!(&r, Err(e) if e.raw_os_error() == Some(libc::EPERM)),
        format!("{r:?}"),
    );
    let child = unsafe { libc::fork() };
    if child == 0 {
        unsafe {
            libc::sleep(5);
            libc::_exit(0)
        }
    }
    std::thread::sleep(std::time::Duration::from_millis(200));
    let c = spike_ts(trust.as_fd(), child as u32, None)?;
    report("fork-copy", c == Some(1), format!("child mark {c:?}"));
    unsafe {
        libc::kill(child, libc::SIGKILL);
        libc::waitpid(child, std::ptr::null_mut(), 0);
    }
    Ok(())
}
```

Create `sentinel/tests/vm/scenarios/spike_toolchain.sh`:

```sh
#!/bin/sh
# S5 §1 spike, toolchain half. Throwaway (s5/1-spike only).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
cd "$SENTINEL"
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf
./target/debug/ebpf-loadtest spike-toolchain --dir /tmp/spt/dir | tee /tmp/spt.out
! grep -q ": FAIL" /tmp/spt.out
```

- [x] **Step 8: Run 1B**

Run: `cd sentinel && cargo run -q -p xtask -- vmtest spike_toolchain 2>&1 | tee /tmp/spike_toolchain.log`
Expected: eight `SPIKE toolchain-…: PASS` lines (`trust-map`, `trust-pin`, `pidfd-update`, `attach-spike_task_alloc`, `attach-spike_mknod`, `inode-storage-update`, `walk-refuses`, `fork-copy`). A build error in the eBPF crate (bpf-linker rejecting the BTF map), or a verifier log for `spike_mknod` containing `expected=ptr_` or `invalid mem access 'scalar'`, is the FAIL evidence for rows a and c — copy the first 40 lines of the error into the notes.

- [x] **Step 9: Record the findings on the real branch**

Back in the main worktree (`cd /home/eli/Development/AIOS`), create `docs/superpowers/plans/2026-12-02-sentinel-s5-1-spike-notes.md` from this skeleton. Fill every Result and Evidence cell from `/tmp/spike_kernel.log` and `/tmp/spike_toolchain.log` (the verbatim `SPIKE` lines), and paste the `rcu round` lines and the `bpf-hooks` table under their headings:

```markdown
# S5 §1 spike notes (kernel 7.3.5, 2026-12-02)

Run on branch `s5/1-spike` (worktree, not merged) by
`cargo run -q -p xtask -- vmtest spike_kernel` and `… vmtest spike_toolchain`.
Plan: `2026-12-02-sentinel-s5-1-self-protection.md`, Task 1.

| # | Question | Result | Evidence | Path taken |
|---|---|---|---|---|
| a | task storage, exec mark, fork copy, exec clears | | | PASS → Task 5 primary (Rust `TaskStorage`); FAIL(toolchain) → Task 5 C-map fallback |
| b | pidfd-keyed user-space mark | | | PASS → Task 5 `task_storage_set`; FAIL → Task 5 re-exec fallback |
| c | inode storage via hardlink, bind, mount ns, btrfs, cgroupfs, second cgroup2 mount, drop_caches | | | PASS → Task 10 `GUARD_MARKS`; FAIL → Task 10 `GUARD_IDS` fallback |
| d | map-in-map update waits for running LSM programs | | | PASS → Task 13 `RcuBarrier`; FAIL → Task 13 sleep fallback, spec known limit |
| e | hooks on OBJ_GET / GET_FD_BY_ID; bpffs s_dev | | | PASS → Task 7 as written; FAIL → Task 7 row-e fallback |
| f | kernel FileId == statx FileId (tmpfs, build tree, btrfs, bind, mount ns; /usr overlay info) | | | PASS → Task 5 as written; per-fs FAIL → that fs cannot host sentineld |
| g | OOM SIGKILL bypasses task_kill; ns_last_pid reuse | | | PASS → Task 5 scenario as written; FAIL → Task 5 row-g fallback |

## rcu rounds

## bpf-hooks table

## Decisions
```

Result is `PASS`, `FAIL` or `INFO` (f-usr-overlay only). Under Decisions write one sentence per FAIL row naming the fallback taken and the task it changes, or the single sentence "All rows passed; every task follows its primary path."

- [x] **Step 10: Commit the notes and remove the worktree**

```bash
cd /home/eli/Development/AIOS
git add docs/superpowers/plans/2026-12-02-sentinel-s5-1-spike-notes.md
git commit -F - <<'MSG'
docs(sentinel): S5 §1 spike notes — task/inode storage, RCU barrier, BPF hooks, FileId on 7.3

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
git worktree remove ../AIOS-s5-spike
```

`git worktree remove` refuses while the worktree has uncommitted changes; the spike's changes are throwaway, so commit them on `s5/1-spike` first (`git -C ../AIOS-s5-spike add -A && git -C ../AIOS-s5-spike commit -m "spike: throwaway"`) and keep that branch only as a local record — it is never pushed or merged.

---

## Task 2: `FileId`, trust marks and the self-guard reason byte (sentinel-common)

**Files:**
- Modify: `sentinel/crates/sentinel-common/src/wire.rs` (`EventHeader` line 25, new types after `KConfig`), `sentinel/crates/sentinel-common/src/lib.rs:15-18`
- Modify: `sentinel/crates/sentinel-ebpf/src/facts_kern.rs:14` (the header's renamed padding), `sentinel/crates/ebpf-loadtest/src/main.rs:623-630` (`event_json` prints the new byte)
- Test: `sentinel/crates/sentinel-common/src/wire.rs` (its `tests` module)

Spec §1.1 and the controller amendment. Pure data: nothing reads these yet, but every later task does, so the ABI lands first and on its own. `EventHeader._pad0: [u8; 2]` becomes `guard: u8, _pad0: u8`; the header stays 80 bytes.

- [x] **Step 1: Write the failing tests**

Append to the `tests` module at the end of `sentinel/crates/sentinel-common/src/wire.rs`:

```rust
    #[test]
    fn file_id_is_24_bytes_8_aligned_and_unpadded() {
        assert_eq!(size_of::<FileId>(), 24);
        assert_eq!(align_of::<FileId>(), 8);
        assert_eq!(FileId::btrfs(256, 9)._pad, 0);
        assert_eq!(FileId::dev(8, 1, 9)._pad, 0);
    }

    #[test]
    fn on_btrfs_the_identity_is_the_subvolume_and_the_inode() {
        assert_eq!(
            FileId::from_statx(BTRFS_SUPER_MAGIC, STATX_INO | STATX_SUBVOL, 256, 0, 41, 1234),
            Some(FileId { kind: FILE_ID_BTRFS, _pad: 0, id: 256, ino: 1234 })
        );
        // Every subvolume restarts inode numbers.
        assert_ne!(FileId::btrfs(256, 5), FileId::btrfs(257, 5));
    }

    #[test]
    fn on_btrfs_the_subvolume_id_is_required() {
        assert_eq!(FileId::from_statx(BTRFS_SUPER_MAGIC, STATX_INO, 0, 0, 41, 1234), None);
    }

    #[test]
    fn elsewhere_the_identity_is_the_kernel_device_and_the_inode() {
        const TMPFS_MAGIC: u64 = 0x0102_1994;
        assert_eq!(
            FileId::from_statx(TMPFS_MAGIC, STATX_INO, 0, 8, 1, 77),
            Some(FileId { kind: FILE_ID_DEV, _pad: 0, id: (8 << 20) | 1, ino: 77 })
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
        for v in 1..=8u8 {
            let r = GuardReason::from_u8(v).expect("a reason");
            assert_eq!(r as u8, v);
            assert!(!r.name().is_empty());
        }
        assert_eq!(GuardReason::from_u8(0), None);
        assert_eq!(GuardReason::from_u8(9), None);
        assert_eq!(GuardReason::BpfFd.name(), "bpf-fd");
        assert_eq!(GuardReason::Mount.name(), "mount");
    }

    #[test]
    fn the_guard_byte_keeps_the_header_at_80_bytes() {
        assert_eq!(size_of::<EventHeader>(), 80);
        assert_eq!(core::mem::offset_of!(EventHeader, guard), 2);
    }

    #[test]
    fn the_trust_marks_are_distinct_bits() {
        assert_eq!(MARK_DAEMON & MARK_LOADER, 0);
        assert_ne!(MARK_DAEMON, 0);
        assert_ne!(MARK_LOADER, 0);
    }
```

- [x] **Step 2: Run them to verify they fail**

Run: `cd sentinel && cargo test -p sentinel-common`
Expected: FAIL to compile — ``cannot find type `FileId` in this scope``, ``cannot find type `GuardReason` ``, ``no field `guard` on type `EventHeader` ``.

- [x] **Step 3: Add the types**

In `sentinel/crates/sentinel-common/src/wire.rs`, replace the first lines of `EventHeader`:

```rust
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EventHeader {
    pub kind: u8,     // EventKind discriminant
    pub kverdict: u8, // KVerdict
    /// `GuardReason` when the self-guard refused this (or, for `Mount`,
    /// reported it); 0 for every other event (S5 §1).
    pub guard: u8,
    pub _pad0: u8,
```

(the remaining fields, from `matched_rule` on, are unchanged). After the `GuardKey` impl block, add:

```rust
/// Filesystem identity of a file (S5 §1.1): stable across mount namespaces
/// and bind mounts, which a mount id is not. On btrfs `id` is the subvolume
/// (every subvolume restarts inode numbers); elsewhere it is the superblock's
/// device in the kernel's `s_dev` encoding. `_pad` is always 0: the kernel
/// compares and hashes it byte for byte.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileId {
    pub kind: u32,
    pub _pad: u32,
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
    pub const NONE: FileId = FileId { kind: 0, _pad: 0, id: 0, ino: 0 };

    pub const fn btrfs(subvol: u64, ino: u64) -> FileId {
        FileId { kind: FILE_ID_BTRFS, _pad: 0, id: subvol, ino }
    }

    pub const fn dev(major: u32, minor: u32, ino: u64) -> FileId {
        FileId { kind: FILE_ID_DEV, _pad: 0, id: FileId::kernel_dev(major, minor), ino }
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
            return Some(FileId::btrfs(stx_subvol, stx_ino));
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

/// Why the self-guard refused something — or, for `Mount`, reported it
/// without refusing. Carried in `EventHeader.guard`; 0 is "not a guard event".
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardReason {
    /// A write, create, rename, link, truncate or unlink of Sentinel's files.
    File = 1,
    /// A signal aimed at the daemon.
    Signal = 2,
    /// A ptrace attach of the daemon, or a read by anyone but PID 1.
    Ptrace = 3,
    /// A BPF program load able to observe or blind the system.
    BpfLoad = 4,
    /// An fd to one of Sentinel's BPF objects, or any `BPF_OBJ_GET`.
    BpfFd = 5,
    /// Unmounting the bpffs that holds Sentinel's pins.
    Umount = 6,
    /// A write to the daemon's cgroup, or `cgroup.kill`/`cgroup.freeze` of an ancestor.
    Cgroup = 7,
    /// A mount over a guarded directory or one of its ancestors (reported, not refused).
    Mount = 8,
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
        }
    }
}
```

In the compile-time block (`const _: () = { … }`), after `assert_copy::<GuardKey>();` add `assert_copy::<FileId>();`, and after `assert!(core::mem::align_of::<GuardKey>() == 8);` add:

```rust
    assert!(size_of::<FileId>() == 24);
    assert!(core::mem::align_of::<FileId>() == 8);
```

In `sentinel/crates/sentinel-common/src/lib.rs`, replace the `pub use wire::{…};` statement with:

```rust
pub use wire::{
    CidrEntry, EventHeader, EventPayload, FileId, GuardReason, KConfig, KVerdict, PortRange,
    RawEvent, ARGV_LEN, CFG_ENFORCE, CFG_SELFGUARD, EXE_LEN, MARK_DAEMON, MARK_LOADER, NAME_LEN,
    PATH_LEN,
};
```

- [x] **Step 4: Follow the header rename in the eBPF object and the loadtest**

In `sentinel/crates/sentinel-ebpf/src/facts_kern.rs`, replace `(*ev).hdr._pad0 = [0; 2];` with:

```rust
        (*ev).hdr.guard = 0;
        (*ev).hdr._pad0 = 0;
```

In `sentinel/crates/ebpf-loadtest/src/main.rs` `event_json`, replace the final `format!` with:

```rust
    format!(
        "{{\"kind\":{},\"pid\":{},\"tid\":{},\"ppid\":{},\"uid\":{},\"euid\":{},\"cgroup\":{},\"ts_ns\":{},\"matched_rule\":{},\"kverdict\":{},\"guard\":{},\"facts\":[{}],\"flags_memfd\":{},\"flags_deleted\":{}{}}}",
        h.kind, h.pid, h.tid, h.ppid, h.uid, h.euid, h.cgroup_id, h.ts_ns,
        h.matched_rule, h.kverdict, h.guard, facts,
        flags & F_MEMFD != 0,
        flags & F_DELETED != 0,
        proc_json,
    )
```

- [x] **Step 5: Run the tests to verify they pass**

Run: `cd sentinel && cargo test -p sentinel-common`
Expected: PASS, including the 9 new tests.

- [x] **Step 6: Run the sentinel suite and the stable consumers**

Run: `make sentinel-check && (cd aios-cli && cargo test -p aios-manifest)`
Expected: PASS. `make sentinel-check` builds the eBPF object (the `facts_kern.rs` edit); `aios-manifest` links `sentinel-rules` → `sentinel-common` on stable.

- [x] **Step 7: Commit**

```bash
git add sentinel/crates/sentinel-common/src/wire.rs sentinel/crates/sentinel-common/src/lib.rs \
  sentinel/crates/sentinel-ebpf/src/facts_kern.rs sentinel/crates/ebpf-loadtest/src/main.rs
git commit -F - <<'MSG'
feat(sentinel-common): FileId, trust marks and the self-guard reason byte (S5 §1.1)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 3: `sentinel-sys` — pidfd task storage and `FileId` of a path

**Files:**
- Create: `sentinel/crates/sentinel-sys/Cargo.toml`, `sentinel/crates/sentinel-sys/src/lib.rs`, `sentinel/crates/sentinel-sys/src/bpfsys.rs`, `sentinel/crates/sentinel-sys/src/fileid.rs`
- Modify: `sentinel/Cargo.toml` (members, `[workspace.dependencies]`)
- Test: in `bpfsys.rs` and `fileid.rs`

aya 0.16 has no task-storage wrapper (`Map::Unsupported`), so the daemon's self-mark is a raw `BPF_MAP_UPDATE_ELEM` whose key is a pidfd. `sentineld` and `ebpf-loadtest` both need it, and both need the user-space half of `FileId`; one crate keeps a single copy.

- [x] **Step 1: Create the crate with failing tests**

`sentinel/crates/sentinel-sys/Cargo.toml`:

```toml
[package]
name = "sentinel-sys"
description = "Raw bpf(2), statx and *at plumbing shared by sentineld and ebpf-loadtest"
version.workspace = true
edition.workspace = true
license.workspace = true
publish.workspace = true

[dependencies]
sentinel-common.workspace = true
libc.workspace = true

[dev-dependencies]
tempfile.workspace = true
```

`sentinel/crates/sentinel-sys/src/lib.rs`:

```rust
//! The system calls Sentinel's user space needs that std and aya 0.16 do not
//! wrap (S5 §1): task-storage updates keyed by a pidfd and a file's
//! filesystem identity; later, `*at` I/O, the guard's inode marks and the
//! RCU barrier of the rule swap.

pub mod bpfsys;
pub mod fileid;
```

`sentinel/crates/sentinel-sys/src/bpfsys.rs` (tests only for now):

```rust
//! `bpf(2)` calls aya 0.16 has no wrapper for.

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    use std::os::fd::AsFd;

    #[test]
    fn the_elem_attr_matches_the_kernel_layout() {
        assert_eq!(size_of::<ElemAttr>(), 32);
        assert_eq!(offset_of!(ElemAttr, map_fd), 0);
        assert_eq!(offset_of!(ElemAttr, key), 8);
        assert_eq!(offset_of!(ElemAttr, value), 16);
        assert_eq!(offset_of!(ElemAttr, flags), 24);
    }

    #[test]
    fn a_pidfd_opens_for_this_process() {
        assert!(pidfd_open(std::process::id()).is_ok());
    }

    #[test]
    fn a_pidfd_for_a_pid_that_cannot_exist_is_an_error() {
        assert!(pidfd_open(u32::MAX >> 1).is_err());
    }

    #[test]
    fn a_task_storage_update_through_something_that_is_no_map_fails() {
        let f = std::fs::File::open("/dev/null").unwrap();
        assert!(task_storage_set(f.as_fd(), std::process::id(), 1).is_err());
        assert!(task_storage_get(f.as_fd(), std::process::id()).is_err());
    }
}
```

`sentinel/crates/sentinel-sys/src/fileid.rs` (tests only for now):

```rust
//! The user-space half of `FileId` (S5 §1.1).

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_common::wire::{BTRFS_SUPER_MAGIC, FILE_ID_BTRFS, FILE_ID_DEV};
    use std::os::unix::fs::MetadataExt;

    fn on_btrfs(p: &Path) -> bool {
        fs_magic(open_path(p).unwrap().as_fd()).unwrap() == BTRFS_SUPER_MAGIC
    }

    #[test]
    fn a_hardlink_shares_the_identity_and_a_copy_does_not() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a");
        std::fs::write(&a, b"x").unwrap();
        let b = d.path().join("b");
        std::fs::hard_link(&a, &b).unwrap();
        let c = d.path().join("c");
        std::fs::copy(&a, &c).unwrap();
        assert_eq!(of_path(&a).unwrap(), of_path(&b).unwrap());
        assert_ne!(of_path(&a).unwrap(), of_path(&c).unwrap());
    }

    #[test]
    fn the_identity_follows_the_filesystem_kind() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("f");
        std::fs::write(&f, b"x").unwrap();
        let id = of_path(&f).unwrap();
        let m = std::fs::metadata(&f).unwrap();
        assert_eq!(id.ino, m.ino());
        assert_eq!(id._pad, 0);
        if on_btrfs(&f) {
            assert_eq!(id.kind, FILE_ID_BTRFS);
            assert_ne!(id.id, 0, "a btrfs subvolume id is never 0");
        } else {
            assert_eq!(id.kind, FILE_ID_DEV);
            assert_eq!(id.id, FileId::kernel_dev(libc::major(m.dev()), libc::minor(m.dev())));
        }
    }

    #[test]
    fn the_running_executable_has_the_identity_of_its_file() {
        let id = of_path(Path::new("/proc/self/exe")).unwrap();
        assert!(id.is_set());
        assert_eq!(id, of_path(&std::env::current_exe().unwrap()).unwrap());
    }

    #[test]
    fn a_missing_path_is_an_error() {
        assert!(of_path(Path::new("/nonexistent/sentinel-fileid")).is_err());
    }
}
```

In `sentinel/Cargo.toml` add `"crates/sentinel-sys",` to `members` (after `"crates/sentinel-common",`) and to `[workspace.dependencies]`:

```toml
sentinel-sys = { path = "crates/sentinel-sys" }
```

- [x] **Step 2: Run the tests to verify they fail**

Run: `cd sentinel && cargo test -p sentinel-sys`
Expected: FAIL to compile — ``cannot find type `ElemAttr` ``, ``cannot find function `pidfd_open` ``, ``cannot find function `of_path` ``.

- [x] **Step 3: Implement `bpfsys`**

Put this above the `tests` module in `sentinel/crates/sentinel-sys/src/bpfsys.rs`:

```rust
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;

/// `union bpf_attr` as the `BPF_MAP_*_ELEM` commands read it.
#[repr(C)]
#[derive(Debug, Default)]
pub struct ElemAttr {
    pub map_fd: u32,
    pub _pad: u32,
    pub key: u64,
    pub value: u64,
    pub flags: u64,
}

pub(crate) fn sys_bpf<T>(cmd: libc::c_long, attr: &mut T) -> io::Result<libc::c_long> {
    // SAFETY: `attr` is a live, fully initialised `repr(C)` value of the size
    // passed, which is all bpf(2) reads or writes.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            attr as *mut T,
            std::mem::size_of::<T>() as libc::c_uint,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

/// A pidfd for `pid`, in the caller's pid namespace.
pub fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: pidfd_open takes a pid and flags and returns a new fd or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel just returned this fd; nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// Set `pid`'s value in a task-storage map. The kernel keys task storage by
/// a pidfd; the value lands on the task the pid names (a process's main
/// thread), so call this before spawning threads.
pub fn task_storage_set(map: BorrowedFd<'_>, pid: u32, value: u32) -> io::Result<()> {
    let pidfd = pidfd_open(pid)?;
    let key: i32 = pidfd.as_raw_fd();
    let mut attr = ElemAttr {
        map_fd: map.as_raw_fd() as u32,
        key: &key as *const i32 as u64,
        value: &value as *const u32 as u64,
        ..ElemAttr::default()
    };
    sys_bpf(BPF_MAP_UPDATE_ELEM, &mut attr).map(|_| ())
}

/// `pid`'s value in a task-storage map; `None` when it has none.
pub fn task_storage_get(map: BorrowedFd<'_>, pid: u32) -> io::Result<Option<u32>> {
    let pidfd = pidfd_open(pid)?;
    let key: i32 = pidfd.as_raw_fd();
    let mut value = 0u32;
    let mut attr = ElemAttr {
        map_fd: map.as_raw_fd() as u32,
        key: &key as *const i32 as u64,
        value: &mut value as *mut u32 as u64,
        ..ElemAttr::default()
    };
    match sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut attr) {
        Ok(_) => Ok(Some(value)),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(e) => Err(e),
    }
}
```

- [x] **Step 4: Implement `fileid`**

Put this above the `tests` module in `sentinel/crates/sentinel-sys/src/fileid.rs`:

```rust
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub use sentinel_common::wire::FileId;

pub(crate) fn cpath(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{}: path contains NUL", p.display()),
        )
    })
}

pub(crate) fn statx_at(
    dirfd: libc::c_int,
    path: &CStr,
    flags: libc::c_int,
    mask: libc::c_uint,
) -> io::Result<libc::statx> {
    // SAFETY: statx writes only into `sx`, a zeroed plain C struct.
    let mut sx: libc::statx = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statx(dirfd, path.as_ptr(), flags, mask, &mut sx) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sx)
}

fn fs_magic(fd: BorrowedFd<'_>) -> io::Result<u64> {
    // SAFETY: fstatfs writes only into `sf`, a zeroed plain C struct.
    let mut sf: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut sf) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sf.f_type as u64 & 0xffff_ffff)
}

/// An `O_PATH` fd to `path`, following symlinks: enough for `fstatfs`,
/// `statx` and fd-keyed map updates, with no side effect on what it names.
pub fn open_path(path: &Path) -> io::Result<OwnedFd> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
        .open(path)?;
    Ok(f.into())
}

/// The `FileId` of what `fd` refers to: what the kernel's `shim_file_id`
/// computes from the same inode.
pub fn of_fd(fd: BorrowedFd<'_>) -> io::Result<FileId> {
    let magic = fs_magic(fd)?;
    let sx = statx_at(
        fd.as_raw_fd(),
        c"",
        libc::AT_EMPTY_PATH,
        libc::STATX_INO | libc::STATX_SUBVOL,
    )?;
    FileId::from_statx(
        magic,
        sx.stx_mask,
        sx.stx_subvol,
        sx.stx_dev_major,
        sx.stx_dev_minor,
        sx.stx_ino,
    )
    .ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "statx reported no inode number, or no subvolume id for a btrfs file (kernel older than 6.10?)",
        )
    })
}

/// The `FileId` of `path`, following symlinks — so `/proc/self/exe` names
/// the running executable.
pub fn of_path(path: &Path) -> io::Result<FileId> {
    of_fd(open_path(path)?.as_fd())
}
```

`cpath` and `statx_at` are `pub(crate)`: Task 7's `kernel_dev_of` and Task 9's `dirfd` reuse them. Until then `cpath` is unused; mark it `#[allow(dead_code)]` with the comment `// used by kernel_dev_of (Task 7)` so `clippy -D warnings` stays green, and drop the attribute in Task 7.

- [x] **Step 5: Run the tests to verify they pass**

Run: `cd sentinel && cargo test -p sentinel-sys`
Expected: PASS, 8 tests.

- [x] **Step 6: Run the sentinel suite**

Run: `make sentinel-check`
Expected: PASS (fmt, clippy `-D warnings`, tests, object build).

- [x] **Step 7: Commit**

```bash
git add sentinel/Cargo.toml sentinel/Cargo.lock sentinel/crates/sentinel-sys
git commit -F - <<'MSG'
feat(sentinel-sys): pidfd-keyed task storage and the user-space FileId (S5 §1.1)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 4: Self-guard refusals and unguarded starts become critical alerts

**Files:**
- Modify: `sentinel/crates/sentineld/src/daemon.rs` (imports at line 5, `on_event` after step 3 at line 491, new methods beside `blank_alert` at line 354), `sentinel/crates/sentineld/src/main.rs` (after the `degraded` alert, line 193)
- Test: `sentinel/crates/sentineld/src/daemon.rs` (`tests` module)

Spec §1.2 "every refusal raises a critical self-guard alert", §1.1 "starting with `--no-enforce` or `--no-selfguard` raises a critical alert", and §1.4's mount alert. Today a kernel self-guard refusal (`kverdict = Denied`, `matched_rule = -1`) raises **no** alert: `RuleSet::decide` only reports rule hits (`engine.rs:222`) and the default pack has no self-guard rule. From Task 5 on, every guard sets `EventHeader.guard`; this task makes the daemon turn that byte into an alert, host-tested now so the VM scenarios of Tasks 5–11 can assert on it.

- [x] **Step 1: Write the failing tests**

Add to the `tests` module of `sentinel/crates/sentineld/src/daemon.rs` (after `exec_event`):

```rust
    /// An event the kernel marked as a self-guard event. The zeroed exec
    /// payload reads as an empty open/signal/bpf payload.
    fn guard_event(kind: EventKind, pid: u32, reason: GuardReason, refused: bool) -> RawEvent {
        let mut ev = exec_event(pid);
        ev.hdr.kind = kind as u8;
        ev.hdr.guard = reason as u8;
        ev.hdr.kverdict = if refused { 1 } else { 0 };
        ev
    }

    #[test]
    fn a_guard_refusal_is_a_critical_self_guard_alert_naming_the_actor() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        d.on_event(
            &guard_event(EventKind::Open, 200, GuardReason::File, true),
            k.as_mut(),
        );
        let alerts = d.read_view().alerts;
        let a = alerts
            .iter()
            .find(|a| a.rule == "self-guard")
            .expect("a self-guard alert");
        assert_eq!(a.severity, "critical");
        assert_eq!(a.outcome, "denied");
        assert_eq!(a.action, "deny");
        assert_eq!(a.event["guard"], "file");
        assert_eq!(a.message, guard_message(GuardReason::File));
        assert_eq!(a.process.as_ref().unwrap().pid, 200);
    }

    #[test]
    fn a_reported_mount_is_alerted_not_denied() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        d.on_event(
            &guard_event(EventKind::Open, 200, GuardReason::Mount, false),
            k.as_mut(),
        );
        let alerts = d.read_view().alerts;
        let a = alerts.iter().find(|a| a.rule == "self-guard").unwrap();
        assert_eq!(a.severity, "critical");
        assert_eq!(a.outcome, "alerted");
        assert_eq!(a.action, "alert");
        assert_eq!(a.event["guard"], "mount");
    }

    #[test]
    fn an_event_without_a_guard_reason_raises_no_self_guard_alert() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        d.on_event(&exec_event(200), k.as_mut());
        assert!(!d.read_view().alerts.iter().any(|a| a.rule == "self-guard"));
    }

    #[test]
    fn every_guard_reason_has_a_message() {
        for v in 1..=8u8 {
            assert!(!guard_message(GuardReason::from_u8(v).unwrap()).is_empty());
        }
    }

    #[test]
    fn starting_with_a_guard_off_is_one_critical_alert_naming_the_flags() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        d.raise_unguarded(false, false, 1000);
        assert!(!d
            .read_view()
            .alerts
            .iter()
            .any(|a| a.rule == "unguarded-start"));
        d.raise_unguarded(true, true, 1000);
        let alerts = d.read_view().alerts;
        let hits: Vec<_> = alerts
            .iter()
            .filter(|a| a.rule == "unguarded-start")
            .collect();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, "critical");
        assert!(hits[0].message.contains("--no-enforce"), "{}", hits[0].message);
        assert!(hits[0].message.contains("--no-selfguard"), "{}", hits[0].message);
        assert_eq!(hits[0].event["no_selfguard"], true);
    }
```

(`GuardReason` reaches the test module through `use super::*` once Step 3 imports it in `daemon.rs`.)

- [x] **Step 2: Run them to verify they fail**

Run: `cd sentinel && cargo test -p sentineld daemon::tests`
Expected: FAIL to compile — ``cannot find function `guard_message` ``, ``no method named `raise_unguarded` ``.

- [x] **Step 3: Implement**

In `sentinel/crates/sentineld/src/daemon.rs`, change the import `use sentinel_common::wire::RawEvent;` to:

```rust
use sentinel_common::wire::{GuardReason, KVerdict, RawEvent};
```

Add, after the `RECENT_CAP` constant:

```rust
/// What a self-guard event means, for its alert (S5 §1).
pub fn guard_message(reason: GuardReason) -> &'static str {
    match reason {
        GuardReason::File => "refused: a write, rename, link or unlink of Sentinel's files",
        GuardReason::Signal => "refused: a signal to sentineld",
        GuardReason::Ptrace => "refused: ptrace of sentineld",
        GuardReason::BpfLoad => "refused: a BPF program able to observe or blind the system",
        GuardReason::BpfFd => "refused: an fd to one of Sentinel's BPF objects",
        GuardReason::Umount => "refused: unmounting the bpffs that holds Sentinel's pins",
        GuardReason::Cgroup => "refused: a write to sentineld's cgroup",
        GuardReason::Mount => "a mount over Sentinel's files or one of their parent directories",
    }
}
```

In `impl Daemon`, after `blank_alert`, add:

```rust
    /// A self-guard event (S5 §1): every refusal, and a mount over a guarded
    /// directory, is a critical alert naming the actor and its ancestry.
    fn raise_guard(&mut self, r: &Resolved, reason: GuardReason, refused: bool, now_ms: u64) {
        let outcome = if refused { "denied" } else { "alerted" };
        let mut a = self.blank_alert("self-guard", "critical", outcome);
        a.ts = Self::format_ts(now_ms);
        a.action = if refused { "deny" } else { "alert" }.to_string();
        a.message = guard_message(reason).to_string();
        let mut event = r.detail.clone();
        event["guard"] = reason.name().into();
        a.event = event;
        a.process = self.proc_ref(r.pid);
        a.ancestors = self.ancestor_refs(r);
        a.context = self.table.context_for(r.pid, now_ms);
        self.raise(a);
    }

    /// Starting with a guard switched off is itself a critical alert (S5
    /// §1.1): the flags exist for VM tests, and nothing else should pass them.
    pub fn raise_unguarded(&mut self, no_enforce: bool, no_selfguard: bool, now_ms: u64) {
        let mut off = Vec::new();
        if no_enforce {
            off.push("--no-enforce (kernel deny rules only report)");
        }
        if no_selfguard {
            off.push(
                "--no-selfguard (nothing refuses signals, ptrace, BPF access or writes aimed at Sentinel)",
            );
        }
        if off.is_empty() {
            return;
        }
        let mut a = self.blank_alert("unguarded-start", "critical", "alerted");
        a.ts = Self::format_ts(now_ms);
        a.message = format!("sentineld started with {}", off.join(" and "));
        a.event = serde_json::json!({
            "on": "start",
            "no_enforce": no_enforce,
            "no_selfguard": no_selfguard,
        });
        self.raise(a);
    }
```

In `on_event`, right after `// 3. Context ring.` and its `record_context` line, add:

```rust
        // 3b. Self-guard (S5 §1). The kernel marks a refusal (and a reported
        //     mount) with a reason; that is an alert of its own, whatever the
        //     rules say about the event.
        if let Some(reason) = GuardReason::from_u8(ev.hdr.guard) {
            let refused = ev.hdr.kverdict == KVerdict::Denied as u8;
            self.raise_guard(&r, reason, refused, now_ms);
        }
```

In `sentinel/crates/sentineld/src/main.rs`, after the `if degraded { … }` block, add:

```rust
    {
        let now = kernel.lock().map(|k| k.wall_ms()).unwrap_or(0);
        daemon.raise_unguarded(cli.no_enforce, cli.no_selfguard, now);
    }
```

- [x] **Step 4: Run the tests to verify they pass**

Run: `cd sentinel && cargo test -p sentineld daemon::tests`
Expected: PASS, including the 5 new tests.

- [x] **Step 5: Run the sentinel suite**

Run: `make sentinel-check`
Expected: PASS.

- [x] **Step 6: Commit**

```bash
git add sentinel/crates/sentineld/src/daemon.rs sentinel/crates/sentineld/src/main.rs
git commit -F - <<'MSG'
feat(sentineld): self-guard refusals and unguarded starts are critical alerts (S5 §1.1, §1.2)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 5: Trust from an exec-time mark — every exemption, fail-closed guards, `restart_trusted`

**Files:**
- Create: `sentinel/crates/sentinel-ebpf/src/storage.rs`, `sentinel/tests/vm/scenarios/restart_trusted.sh`
- Modify: `sentinel/crates/sentinel-ebpf/src/main.rs` (mod list), `sentinel/crates/sentinel-ebpf/src/maps.rs`, `sentinel/crates/sentinel-ebpf/src/guard.rs:1-43,102-108` and append, `sentinel/crates/sentinel-ebpf/src/observe.rs:1-10,240-249,331-397,458-517,527-573`, `sentinel/crates/sentinel-ebpf/src/shim.rs`, `sentinel/crates/sentinel-ebpf/c/core.c` (append), `sentinel/crates/sentinel-ebpf/c/shim_types.h`, `sentinel/crates/sentinel-ebpf/c/vmlinux_min.h:282`
- Modify: `sentinel/crates/sentinel-common/src/wire.rs:162-168` (`KConfig.sentineld_tgid` → `_reserved`)
- Modify: `sentinel/crates/sentineld/Cargo.toml`, `sentinel/crates/sentineld/src/loader.rs:14-86,119-150,175-245,356-366` and its tests
- Modify: `sentinel/crates/ebpf-loadtest/Cargo.toml`, `sentinel/crates/ebpf-loadtest/src/main.rs:4-18,86-99,337-343,402-408,633-684`
- Modify: `sentinel/tests/vm/README.md` (scenario table), `sentinel/tests/vm/scenarios/signal.sh:2` (comment)

Spec §1.1. Every self-guard exemption that keyed on `CONFIG.sentineld_tgid` keys on the `TRUST` mark instead: `task_kill` (target and sender), `ptrace_access_check` (target), the `bpf` program-load guard, the file guard. `bprm_committed_creds` sets or clears the mark from the new image's `FileId`; `task_alloc` copies it; the daemon marks itself through a pidfd on first start, before it has a thread. The same change makes the three event-building guards fail closed when the ring is full (see the contract reference). The first test is the VM scenario: its check (a) fails on the old code because the tgid design exempts whichever process inherits the dead daemon's pid.

- [x] **Step 1: Write the failing scenario**

Create `sentinel/tests/vm/scenarios/restart_trusted.sh`:

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §1.1: trust comes from an exec-time mark,
# not a tgid. With every guard on, the daemon dies the one way the guard
# leaves open to root (the kernel's OOM SIGKILL never passes task_kill), a
# new process takes over its pid, and a second daemon restarts on the pins.
#  (a) the process that reused the dead daemon's pid is NOT trusted: its
#      write to a guarded file is refused (keyed on a tgid it was exempt;
#      this is the check the old code fails);
#  (b) the restarted daemon is trusted from its first instruction: it reopens
#      the pins, is ready and ok, and is itself guarded; a second instance of
#      the same binary started with --no-selfguard is stopped by the
#      single-instance lock and changes nothing;
#  (c) the refusal in (a), made while no daemon ran, reaches the new daemon's
#      store as a critical self-guard alert.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/rt
CLI=./target/debug/sentinel
mkdir -p $D/rules $D/alerts
cat >$D/rules/min.toml <<'TOML'
[[rule]]
id       = "module-load"
desc     = "a kernel module was loaded"
on       = "module"
severity = "medium"
action   = "alert"
match    = { any = true }
TOML
# The restart must not race the lockdown, which refuses exec of anything off
# /usr — and the build tree's sentineld is not on /usr.
printf 'lockdown_after = "30s"\n' >$D/sentinel.toml

ready() {
    i=0
    until grep -qF "sentineld: ready" "$D/err$1" 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -le 50 ] || { echo "ASSERT FAIL: daemon $1 never became ready"; cat "$D/err$1"; exit 1; }
        sleep 0.2
    done
}

./target/debug/sentineld --config $D/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock1 --state $D/state >$D/out1 2>$D/err1 &
D1=$!
ready 1
rc=0
kill -STOP "$D1" 2>/dev/null || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: root stopped the first daemon"; exit 1; }

# Kill the first daemon the way the self-guard cannot see: the OOM killer's
# SIGKILL comes from the kernel (SEND_SIG_PRIV) and never reaches task_kill.
echo 1000 >"/proc/$D1/oom_score_adj"
echo f >/proc/sysrq-trigger
wait "$D1" 2>/dev/null || true
[ ! -d "/proc/$D1" ] || { echo "ASSERT FAIL: the OOM killer did not take the first daemon"; exit 1; }
echo "first daemon $D1 is gone"

# (a) ns_last_pid makes the next fork take the dead daemon's pid.
n=0
while :; do
    echo $((D1 - 1)) >/proc/sys/kernel/ns_last_pid
    rc=0
    sh -c 'echo $$ >'"$D"'/recycled.pid; echo tamper >>'"$D"'/alerts/alerts.jsonl' 2>"$D/recycled.err" || rc=$?
    [ "$(cat "$D/recycled.pid")" = "$D1" ] && break
    n=$((n + 1))
    [ "$n" -lt 20 ] || { echo "ASSERT FAIL: could not hand pid $D1 to a new process"; exit 1; }
done
echo "pid $D1 reused; its write exited $rc: $(cat "$D/recycled.err")"
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: a process that reused the dead daemon's pid wrote a guarded file"; exit 1; }
grep -qi "not permitted" "$D/recycled.err" || { echo "ASSERT FAIL: refused without EPERM"; exit 1; }
! grep -q tamper "$D/alerts/alerts.jsonl" 2>/dev/null || { echo "ASSERT FAIL: the tamper line landed"; exit 1; }

# (b) the restart, on the pins, with the guard on
./target/debug/sentineld --config $D/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock2 --state $D/state >$D/out2 2>$D/err2 &
D2=$!
ready 2
cat $D/err2
grep -qF "reusing the pinned kernel side" $D/err2 || { echo "ASSERT FAIL: the second daemon did not reuse the pins"; exit 1; }
[ "$(cat $D/state)" = "ok" ] || { echo "ASSERT FAIL: state is $(cat $D/state), want ok"; exit 1; }
rc=0
kill -STOP "$D2" 2>/dev/null || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: root stopped the restarted daemon"; exit 1; }

# A second instance of the trusted binary, with the guard switched off on
# its command line, must not take over the running daemon's kernel side.
rc=0
timeout 20 ./target/debug/sentineld --no-selfguard --config $D/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock3 --state $D/state3 >$D/out3 2>$D/err3 || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: a second sentineld ran"; exit 1; }
grep -qF "another sentineld already holds the kernel side" $D/err3 || {
    echo "ASSERT FAIL: the second instance was not stopped by the lock"; cat $D/err3; exit 1; }
rc=0
kill -STOP "$D2" 2>/dev/null || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: the second instance switched the guard off"; exit 1; }

# (c) the refusal made in the gap is in the new daemon's store
sleep 1
$CLI --socket $D/sock2 alerts --json >$D/alerts.json 2>&1 || {
    echo "ASSERT FAIL: alerts failed"; cat $D/alerts.json; exit 1; }
assert_contains $D/alerts.json '"rule": "self-guard"'
assert_contains $D/alerts.json '"guard": "file"'
assert_contains $D/alerts.json '"guard": "signal"'
# D2 stays up: the self-guard refuses our signals; VM teardown reaps it.
echo "restart_trusted: PASS"
```

**If spike row g failed** (the OOM kill did not reach the guarded daemon), replace the block from the first `./target/debug/sentineld …` line through `echo "first daemon $D1 is gone"` with a daemon running as pid 2 of its own pid namespace, killed by killing the namespace's init:

```sh
unshare -p -f sh -c "./target/debug/sentineld --config $D/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock1 --state $D/state >$D/out1 2>$D/err1 & wait" &
NS=$!
ready 1
NSINIT=$(pgrep -P "$NS")
D1=$(pgrep -P "$NSINIT")
rc=0
kill -STOP "$D1" 2>/dev/null || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: root stopped the first daemon"; exit 1; }
# The namespace's init dying makes the kernel SIGKILL every other member
# (zap_pid_ns_processes, SEND_SIG_PRIV): task_kill never sees it.
kill -KILL "$NSINIT"
i=0
while [ -d "/proc/$D1" ]; do
    i=$((i + 1)); [ "$i" -le 50 ] || { echo "ASSERT FAIL: the first daemon outlived its namespace"; exit 1; }
    sleep 0.1
done
wait "$NS" 2>/dev/null || true
echo "first daemon $D1 is gone"
```

- [x] **Step 2: Run it on the old code to watch it fail**

Run: `cd sentinel && cargo run -q -p xtask -- vmtest restart_trusted`
Expected: FAIL with `ASSERT FAIL: a process that reused the dead daemon's pid wrote a guarded file` — `CONFIG.sentineld_tgid` still names the dead daemon, so `deny_guarded` (`guard.rs:30-34`) exempts whatever process holds that pid now.

- [x] **Step 3: Write the failing loader unit tests**

In `sentinel/crates/sentineld/src/loader.rs` `tests`, replace `every_lsm_program_names_its_kernel_hook` with:

```rust
    #[test]
    fn every_lsm_program_names_its_kernel_hook() {
        // The hook name, not the program name, is what Lsm::load takes (§17.7).
        let by_prog: std::collections::HashMap<&str, &str> = LSM_PROGRAMS.iter().copied().collect();
        assert_eq!(by_prog["exec_commit"], "bprm_committed_creds");
        assert_eq!(by_prog["task_alloc"], "task_alloc");
        assert_eq!(by_prog["exec"], "bprm_check_security");
        assert_eq!(by_prog["connect"], "socket_connect");
        assert_eq!(by_prog["signal"], "task_kill");
        assert_eq!(by_prog["guard_truncate"], "path_truncate");
        assert_eq!(by_prog["guard_unlink"], "path_unlink");
        assert_eq!(by_prog["guard_rename"], "path_rename");
        assert_eq!(by_prog["bpf"], "bpf");
        assert_eq!(LSM_PROGRAMS.len(), 20);
    }
```

and add:

```rust
    #[test]
    fn the_trust_programs_attach_before_anything_else() {
        // A thread spawned before task_alloc is attached is not the daemon.
        assert_eq!(LSM_PROGRAMS[0], ("exec_commit", "bprm_committed_creds"));
        assert_eq!(LSM_PROGRAMS[1], ("task_alloc", "task_alloc"));
    }

    #[test]
    fn the_trust_maps_and_links_are_pinned() {
        assert!(MAP_NAMES.contains(&"TRUST"));
        assert!(MAP_NAMES.contains(&"SENTINEL_EXE"));
        assert!(PINNED_LINKS.contains(&"exec_commit"));
        assert!(PINNED_LINKS.contains(&"task_alloc"));
        assert_eq!(MAP_NAMES.len(), 15);
        assert_eq!(PINNED_LINKS.len(), 23);
    }

    #[test]
    fn a_second_instance_cannot_take_the_kernel_side() {
        let d = tempfile::tempdir().unwrap();
        let first = instance_lock(d.path()).unwrap();
        let err = instance_lock(d.path()).unwrap_err();
        assert!(err.0.contains("another sentineld"), "{}", err.0);
        drop(first);
        assert!(instance_lock(d.path()).is_ok(), "the lock goes with its holder");
    }
```

Run: `cd sentinel && cargo test -p sentineld loader::tests`
Expected: FAIL — `LSM_PROGRAMS.len()` is 18, `MAP_NAMES` has no `TRUST`, and ``cannot find function `instance_lock` ``.

Why the lock: trust now comes from the binary, so root can exec a *second* `/usr/bin/sentineld` — with `--no-selfguard`, say — and it is trusted. Without a lock it would reuse the pins and rewrite `CONFIG` under the running daemon (raising only `unguarded-start`). With an exclusive `flock` on the pin directory, held for the daemon's lifetime and dropped by the kernel when it dies, the second instance stops before it writes anything; a restart after a crash takes the lock as before.

- [x] **Step 4: The task-storage map definition**

Create `sentinel/crates/sentinel-ebpf/src/storage.rs`:

```rust
//! A BTF task-storage map definition (S5 §1.1). aya-ebpf 0.3 has inode and
//! cgroup storage but no task storage; this mirrors the layout its
//! `btf_map_def!` produces, which is what aya's loader reads out of `.maps`.

use aya_ebpf::bindings::{
    bpf_map_type::BPF_MAP_TYPE_TASK_STORAGE, task_struct, BPF_F_NO_PREALLOC,
    BPF_LOCAL_STORAGE_GET_F_CREATE,
};
use aya_ebpf::helpers::generated::bpf_task_storage_get;
use core::ffi::c_void;
use core::ptr;

/// `BPF_MAP_TYPE_TASK_STORAGE` with value `T`, keyed by task. The kernel
/// requires `BPF_F_NO_PREALLOC`, `max_entries == 0`, an `int` key and BTF.
#[repr(C)]
pub struct TaskStorage<T> {
    r#type: *const [i32; BPF_MAP_TYPE_TASK_STORAGE as usize],
    key: *const i32,
    value: *const T,
    max_entries: *const [i32; 0],
    map_flags: *const [i32; BPF_F_NO_PREALLOC as usize],
}

// SAFETY: the fields are placeholders the loader patches; nothing reads them.
unsafe impl<T> Sync for TaskStorage<T> {}

impl<T> TaskStorage<T> {
    pub const fn new() -> Self {
        Self {
            r#type: ptr::null(),
            key: ptr::null(),
            value: ptr::null(),
            max_entries: ptr::null(),
            map_flags: ptr::null(),
        }
    }

    #[inline(always)]
    fn as_ptr(&self) -> *mut c_void {
        ptr::from_ref(self).cast_mut().cast()
    }

    /// The value stored for `task`, or null when it has none.
    #[inline(always)]
    pub fn get(&self, task: *mut task_struct) -> *mut T {
        unsafe { bpf_task_storage_get(self.as_ptr(), task, ptr::null_mut(), 0) }.cast()
    }

    /// The value stored for `task`, created from `init` when it has none;
    /// null when the kernel could not allocate it.
    #[inline(always)]
    pub fn get_or_insert(&self, task: *mut task_struct, init: &mut T) -> *mut T {
        unsafe {
            bpf_task_storage_get(
                self.as_ptr(),
                task,
                ptr::from_mut(init).cast(),
                BPF_LOCAL_STORAGE_GET_F_CREATE as u64,
            )
        }
        .cast()
    }
}
```

In `sentinel/crates/sentinel-ebpf/src/main.rs` add `mod storage;` after `mod shim;`.

**If spike row a failed for the toolchain** (aya or bpf-linker rejected this definition), do not create `storage.rs`; define the map in C. Append to `c/core.c`:

```c
struct {
	__uint(type, 29); /* BPF_MAP_TYPE_TASK_STORAGE */
	__uint(map_flags, 1); /* BPF_F_NO_PREALLOC */
	__type(key, int);
	__type(value, __u32);
} TRUST SEC(".maps");

/* TRUST value of `task`, created (as 0) when `create` and absent. */
__attribute__((always_inline)) __u32 *shim_trust(void *task, int create)
{
	return bpf_task_storage_get(&TRUST, task, 0, create ? 1 : 0);
}
```

then in `shim.rs` declare `fn shim_trust(task: *mut c_void, create: i32) -> *mut u32;` with the wrapper `pub unsafe fn trust(task: *mut task_struct, create: bool) -> *mut u32 { shim_trust(task.cast(), create as i32) }`; drop the `TRUST` line from `maps.rs` (Step 5); and in Step 6 write `shim::trust(task, false)` where the code says `TRUST.get(task)`, and `shim::trust(task, true)` followed by the write of the value where it says `TRUST.get_or_insert(task, &mut init)`.

- [x] **Step 5: Maps and the `FileId` shim**

In `sentinel/crates/sentinel-ebpf/src/maps.rs`, replace the `use` lines at the top with:

```rust
use crate::storage::TaskStorage;
use aya_ebpf::{
    macros::{btf_map, map},
    maps::{Array, HashMap, PerCpuArray, RingBuf},
};
use sentinel_common::rule::{
    KRule, MAX_CIDRS, MAX_MOUNTS, MAX_PORT_SETS, MAX_RULES, MAX_UID_LITERALS,
};
use sentinel_common::wire::{CidrEntry, FileId, GuardKey, KConfig, PortRange};
```

and append:

```rust
/// Trust marks (S5 §1.1): `MARK_DAEMON` on the daemon's threads,
/// `MARK_LOADER` on `bpf_loaders` (§1.3). Set at exec commit, copied at
/// fork, gone with the task — never a tgid.
#[btf_map]
pub static TRUST: TaskStorage<u32> = TaskStorage::new();
/// The daemon's executable, recorded by its first start.
#[map]
pub static SENTINEL_EXE: Array<FileId> = Array::with_max_entries(1, 0);
```

In `sentinel/crates/sentinel-ebpf/c/shim_types.h`, before `#endif`:

```c
/* sentinel_common::wire::FileId (S5 §1.1). */
struct sentinel_file_id { unsigned int kind; unsigned int _pad; unsigned long long id; unsigned long long ino; };
#define SENTINEL_FILE_ID_BTRFS 1
#define SENTINEL_FILE_ID_DEV 2
#define SENTINEL_BTRFS_SUPER_MAGIC 0x9123683EUL
```

In `sentinel/crates/sentinel-ebpf/c/vmlinux_min.h`, replace the line `struct inode { unsigned short i_mode; unsigned int i_nlink; unsigned int i_rdev; unsigned long i_ino; };` with:

```c
struct super_block { unsigned int s_dev; unsigned long s_magic; };
struct inode { unsigned short i_mode; unsigned int i_nlink; unsigned int i_rdev; unsigned long i_ino; struct super_block *i_sb; };
/* FileId on btrfs: BTRFS_I(inode)->root->root_key.objectid, the id statx
 * reports as stx_subvol. btrfs is built in (CONFIG_BTRFS_FS=y), so these are
 * in vmlinux BTF; CO-RE matches the members by name. */
struct btrfs_key { __u64 objectid; __u8 type; __u64 offset; } __attribute__((packed));
struct btrfs_root { struct btrfs_key root_key; };
struct btrfs_inode { struct btrfs_root *root; struct inode vfs_inode; };
```

Append to `sentinel/crates/sentinel-ebpf/c/core.c`:

```c
/* ---- filesystem identity (S5 §1.1) ---- */

/* The FileId of an inode: the btrfs subvolume or the superblock's s_dev,
 * and the inode number. Unlike a mount id it is the same in every mount
 * namespace and through every bind mount. */
static __always_inline int file_id_of(const struct inode *inode, struct sentinel_file_id *o)
{
	const struct super_block *sb = 0;
	unsigned long magic = 0;
	int e = 0;

	o->kind = 0;
	o->_pad = 0;
	o->id = 0;
	o->ino = 0;
	if (!inode)
		return -1;
	e |= BPF_CORE_READ_INTO(&sb, inode, i_sb);
	if (e || !sb)
		return -1;
	e |= BPF_CORE_READ_INTO(&magic, sb, s_magic);
	e |= BPF_CORE_READ_INTO(&o->ino, inode, i_ino);
	if (magic == SENTINEL_BTRFS_SUPER_MAGIC) {
		unsigned long off = bpf_core_field_offset(((struct btrfs_inode *)0)->vfs_inode);
		const struct btrfs_inode *bi = (const void *)((const char *)inode - off);
		const struct btrfs_root *root = 0;

		e |= BPF_CORE_READ_INTO(&root, bi, root);
		if (e || !root)
			return -1;
		e |= BPF_CORE_READ_INTO(&o->id, root, root_key.objectid);
		o->kind = SENTINEL_FILE_ID_BTRFS;
	} else {
		unsigned int dev = 0;

		e |= BPF_CORE_READ_INTO(&dev, sb, s_dev);
		o->id = dev;
		o->kind = SENTINEL_FILE_ID_DEV;
	}
	return e;
}

/* For S5 §3 (exe_on, the lockdown /usr check) as much as for §1. */
int shim_inode_file_id(const void *inode, struct sentinel_file_id *o)
{
	return file_id_of(inode, o);
}

int shim_file_id(const void *file, struct sentinel_file_id *o)
{
	const struct file *f = file;
	const struct inode *inode = 0;

	if (BPF_CORE_READ_INTO(&inode, f, f_inode))
		return -1;
	return file_id_of(inode, o);
}

/* The image an exec installs: bprm->file. */
int shim_exec_file_id(const void *bprm, struct sentinel_file_id *o)
{
	const struct linux_binprm *b = bprm;
	const struct file *f = 0;

	if (BPF_CORE_READ_INTO(&f, b, file) || !f)
		return -1;
	return shim_file_id(f, o);
}
```

In `sentinel/crates/sentinel-ebpf/src/shim.rs` add `use sentinel_common::wire::FileId;`, three declarations in the `extern "C"` block:

```rust
    fn shim_exec_file_id(bprm: *const c_void, out: *mut FileId) -> i32;
    fn shim_file_id(file: *const c_void, out: *mut FileId) -> i32;
    fn shim_inode_file_id(inode: *const c_void, out: *mut FileId) -> i32;
```

and the wrappers:

```rust
/// `FileId` of the image an exec installs (`bprm->file`).
pub unsafe fn exec_file_id(bprm: *const c_void) -> Option<FileId> {
    let mut o = FileId::NONE;
    if shim_exec_file_id(bprm, &mut o) == 0 && o.is_set() {
        Some(o)
    } else {
        None
    }
}

/// `FileId` of a `struct file*`. Unused in §1; S5 §3 matches `exe_on` and
/// the lockdown's `/usr` check with it.
#[allow(dead_code)]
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
```

- [x] **Step 6: Trust in `guard.rs`**

In `sentinel/crates/sentinel-ebpf/src/guard.rs`, replace lines 1–43 (both `use` groups, `selfguard_on`, `daemon_tgid` and `deny_guarded`) with:

```rust
//! The self-guard (spec §8.2, S5 §1): who is exempt, the refusal path every
//! guard shares, the trust-mark programs, and the hooks that keep other
//! processes off Sentinel's files.
//!
//! Trust is a mark in task storage (`TRUST`), set at exec commit when the new
//! image is the recorded `SENTINEL_EXE` and copied to every child (S5 §1.1).
//! A tgid is never trusted: it outlives the process that owned it.

use crate::maps::{CONFIG, SENTINEL_EXE, TRUST};
use crate::{emit, facts_kern, shim};
use aya_ebpf::bindings::task_struct;
use aya_ebpf::helpers::bpf_get_current_pid_tgid;
use aya_ebpf::helpers::generated::bpf_get_current_task_btf;
use aya_ebpf::{macros::lsm, programs::LsmContext};
use core::ffi::c_void;
use sentinel_common::event::EventKind;
use sentinel_common::wire::{
    FileId, GuardKey, GuardReason, KVerdict, RawEvent, CFG_SELFGUARD, MARK_DAEMON,
};

pub fn selfguard_on() -> bool {
    CONFIG
        .get(0)
        .map(|c| c.flags & CFG_SELFGUARD != 0)
        .unwrap_or(false)
}

/// The TRUST marks `task` carries; 0 when it has none.
#[inline(always)]
pub fn marks_of(task: *mut task_struct) -> u32 {
    let p = TRUST.get(task);
    if p.is_null() {
        0
    } else {
        unsafe { *p }
    }
}

/// The current task's TRUST marks.
#[inline(always)]
pub fn current_marks() -> u32 {
    marks_of(unsafe { bpf_get_current_task_btf() })
}

/// Is `task` the daemon: one of its threads, or a child that has not exec'd
/// anything else?
#[inline(always)]
pub fn is_daemon(task: *mut task_struct) -> bool {
    marks_of(task) & MARK_DAEMON != 0
}

#[inline(always)]
pub fn current_is_daemon() -> bool {
    current_marks() & MARK_DAEMON != 0
}

/// The current task's tgid (its user-space pid).
#[inline(always)]
pub fn current_tgid() -> u32 {
    (bpf_get_current_pid_tgid() >> 32) as u32
}

/// PID 1 and the daemon may do what the self-guard refuses everyone else.
#[inline(always)]
pub fn exempt() -> bool {
    current_tgid() == 1 || current_is_daemon()
}

/// Mark an event being built as a self-guard refusal.
pub unsafe fn mark_refused(p: *mut RawEvent, reason: GuardReason) {
    (*p).hdr.kverdict = KVerdict::Denied as u8;
    (*p).hdr.guard = reason as u8;
}

/// Report a self-guard event as an Open event with an empty payload.
/// `refused` marks it Denied; otherwise (a mount, S5 §1.4) it carries only
/// the reason. Best-effort: a full ring loses the report, never the verdict.
pub unsafe fn report(reason: GuardReason, refused: bool) {
    let Some(mut e) = emit::reserve() else {
        return;
    };
    let p = e.as_mut_ptr();
    let Some(core) = facts_kern::fill_header(p, EventKind::Open as u8) else {
        e.discard(0);
        return;
    };
    facts_kern::set_uid_facts(p, core.uid);
    (*p).payload.open.dev_class = 0;
    (*p).payload.open._pad = 0;
    (*p).payload.open.mode = 0;
    (*p).payload.open.path_len = 0;
    if refused {
        mark_refused(p, reason);
    } else {
        (*p).hdr.guard = reason as u8;
    }
    e.submit(0);
}

/// Refuse with -EPERM, and report it.
pub unsafe fn refuse(reason: GuardReason) -> i32 {
    report(reason, true);
    -1 // -EPERM
}

/// The TRUST marks an executable earns (S5 §1.1; Task 8 adds `MARK_LOADER`).
fn marks_for(id: &FileId) -> u32 {
    let mut m = 0;
    if let Some(exe) = SENTINEL_EXE.get(0) {
        if exe.is_set() && exe == id {
            m |= MARK_DAEMON;
        }
    }
    m
}

/// bprm_committed_creds(bprm), void: the exec is past the point of no
/// return, so a failed exec leaves no mark. Give the new image the marks its
/// identity earns and take away every other one: a restarted daemon is
/// trusted from its first instruction, a helper that execs anything else is
/// not (S5 §1.1).
#[lsm(hook = "bprm_committed_creds")]
pub fn exec_commit(ctx: LsmContext) -> i32 {
    unsafe {
        let bprm: *const c_void = ctx.arg(0);
        let marks = match shim::exec_file_id(bprm) {
            Some(id) => marks_for(&id),
            None => 0,
        };
        let task = bpf_get_current_task_btf();
        if marks != 0 {
            let mut init = marks;
            let p = TRUST.get_or_insert(task, &mut init);
            if !p.is_null() {
                *p = marks;
            }
        } else {
            let p = TRUST.get(task);
            if !p.is_null() {
                *p = 0;
            }
        }
    }
    0
}

/// task_alloc(task, clone_flags, ret@2): a new process or thread inherits
/// its creator's marks, so every thread the daemon spawns is the daemon.
#[lsm(hook = "task_alloc")]
pub fn task_alloc(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(2);
        if ret != 0 {
            return ret as i32;
        }
        let marks = current_marks();
        if marks == 0 {
            return 0;
        }
        let child: *mut task_struct = ctx.arg(0);
        let mut init = marks;
        let p = TRUST.get_or_insert(child, &mut init);
        if !p.is_null() {
            *p = marks;
        }
        0
    }
}
```

Replace `finish` (lines 102–108) with:

```rust
unsafe fn finish(hit: bool) -> i32 {
    if hit && !exempt() {
        refuse(GuardReason::File)
    } else {
        0
    }
}
```

Append to the end of `guard.rs`:

```rust
// ---- the BPF self-guard ----

/// `enum bpf_cmd`: BPF_PROG_LOAD.
pub const BPF_PROG_LOAD: u32 = 5;

/// Program types able to observe or blind the system: kprobe, tracepoint,
/// perf event, raw tracepoint (+writable), tracing (fentry/fexit/iter),
/// extension, LSM.
pub fn is_hostile_prog_type(t: u32) -> bool {
    matches!(t, 2 | 5 | 7 | 17 | 24 | 26 | 28 | 29)
}

/// Whether the self-guard refuses this `bpf()` command, and why. Decided
/// before any event is built, so a full ring cannot turn it into an allow.
pub fn bpf_refusal(cmd: u32, prog_type: u32) -> Option<GuardReason> {
    if !selfguard_on() || exempt() {
        return None;
    }
    if cmd == BPF_PROG_LOAD && is_hostile_prog_type(prog_type) {
        return Some(GuardReason::BpfLoad);
    }
    None
}
```

- [x] **Step 7: Every exemption in `observe.rs` on the mark, decided before the ring**

In `sentinel/crates/sentinel-ebpf/src/observe.rs`, add to the imports:

```rust
use aya_ebpf::bindings::task_struct;
use sentinel_common::wire::GuardReason;
```

In `try_open`, replace the self-guard block (lines 240–249) with:

```rust
    // Self-guard: deny write-intent opens of Sentinel's own files (FMODE_WRITE = 2).
    if crate::guard::selfguard_on() {
        if let Some((mnt, dentry, fmode)) = shim::file_path(file) {
            if fmode & 2 != 0
                && crate::guard::parent_under_guard(mnt, dentry)
                && !crate::guard::exempt()
            {
                return Err(crate::guard::refuse(GuardReason::File));
            }
        }
    }
```

Replace `try_ptrace` (lines 331–397) with:

```rust
unsafe fn try_ptrace(ctx: &LsmContext) -> Result<i32, i32> {
    let ret: i64 = ctx.arg(2);
    if ret != 0 {
        return Err(ret as c_int);
    }
    let child: *mut task_struct = ctx.arg(0);
    let mode: u32 = ctx.arg(1);
    let Some((tgid, uid)) = shim::ptrace_target(child as *const c_void) else {
        return Ok(0);
    };
    let me = crate::guard::current_tgid();
    if tgid == me {
        return Ok(0); // self-ptrace
    }
    // procfs makes PTRACE_MODE_READ checks whenever anything reads
    // /proc/<pid>/{environ,fd,exe,...} (sentineld itself does, to enrich
    // every event; so does ps/htop/lsof). Those are not ptrace: attach
    // (ptrace(2), /proc/<pid>/mem, process_vm_*) is. So a non-attach check
    // emits nothing and the chained verdict passes through, unless its
    // target is the daemon: attach from anyone, read from anyone but PID 1,
    // is refused and reported. "The daemon" is the trust mark (S5 §1.1).
    let is_attach = (mode & PTRACE_MODE_ATTACH) != 0;
    let guard_target = crate::guard::selfguard_on()
        && crate::guard::is_daemon(child)
        && !crate::guard::current_is_daemon()
        && (is_attach || me != 1);
    if !is_attach && !guard_target {
        return Ok(0);
    }
    let mut deny = None;
    if let Some(mut e) = emit::reserve() {
        let p = e.as_mut_ptr();
        if let Some(core) = facts_kern::fill_header(p, EventKind::Ptrace as u8) {
            facts_kern::set_uid_facts(p, core.uid);
            let mut bits = P_ANY;
            if uid != core.uid {
                bits |= P_OTHER_UID;
            }
            if !shim::is_descendant(child as *const c_void, core.pid) {
                bits |= P_NON_DESCENDANT;
            }
            (*p).hdr.facts[G_PTRACE] |= bits;
            (*p).payload.ptrace.target_pid = tgid;
            (*p).payload.ptrace.target_uid = uid;
            (*p).payload.ptrace.mode = mode;
            (*p).payload.ptrace._pad = 0;
            let v = crate::engine::evaluate((*p).hdr.kind, &Facts((*p).hdr.facts));
            deny = crate::engine::apply_verdict(p, &v);
            if guard_target {
                crate::guard::mark_refused(p, GuardReason::Ptrace);
            }
            e.submit(0);
        } else {
            e.discard(0);
        }
    }
    // The guard refuses whether or not the event could be reported.
    if guard_target {
        return Err(-1); // -EPERM
    }
    match deny {
        Some(err) => Err(err),
        None => Ok(0),
    }
}
```

Replace lines 458–517 (from `/// \`enum bpf_cmd\`: BPF_PROG_LOAD.` through the end of `is_hostile_prog_type`) with:

```rust
#[lsm(hook = "bpf")]
pub fn bpf(ctx: LsmContext) -> i32 {
    match unsafe { try_bpf(&ctx) } {
        Ok(v) => v,
        Err(v) => v,
    }
}

/// bpf(int cmd, union bpf_attr *attr, unsigned int size, bool kernel, ret@4).
unsafe fn try_bpf(ctx: &LsmContext) -> Result<i32, i32> {
    let ret: i64 = ctx.arg(4);
    if ret != 0 {
        return Err(ret as c_int);
    }
    let cmd: u32 = ctx.arg(0);
    let attr: *const c_void = ctx.arg(1);
    let prog_type = if cmd == crate::guard::BPF_PROG_LOAD {
        shim::bpf_prog_type(attr).unwrap_or(0)
    } else {
        0
    };
    let refusal = crate::guard::bpf_refusal(cmd, prog_type);
    let mut deny = None;
    if let Some(mut e) = emit::reserve() {
        let p = e.as_mut_ptr();
        if let Some(core) = facts_kern::fill_header(p, EventKind::Bpf as u8) {
            facts_kern::set_uid_facts(p, core.uid);
            (*p).payload.bpf.cmd = cmd;
            (*p).payload.bpf.prog_type = prog_type;
            let v = crate::engine::evaluate((*p).hdr.kind, &Facts((*p).hdr.facts));
            deny = crate::engine::apply_verdict(p, &v);
            if let Some(r) = refusal {
                crate::guard::mark_refused(p, r);
            }
            e.submit(0);
        } else {
            e.discard(0);
        }
    }
    if refusal.is_some() {
        return Err(-1); // -EPERM
    }
    match deny {
        Some(err) => Err(err),
        None => Ok(0),
    }
}
```

Replace `try_signal` and its doc comment (lines 527–573) with:

```rust
/// task_kill(struct task_struct *p, struct kernel_siginfo *info, int sig, const struct cred *cred, ret@4).
/// Only signals aimed at the daemon (the trust mark, S5 §1.1) are reported,
/// which keeps the ring quiet.
unsafe fn try_signal(ctx: &LsmContext) -> Result<i32, i32> {
    let ret: i64 = ctx.arg(4);
    if ret != 0 {
        return Err(ret as c_int);
    }
    let target: *mut task_struct = ctx.arg(0);
    if !crate::guard::is_daemon(target) {
        return Ok(0);
    }
    let sig: u32 = ctx.arg(2);
    let target_tgid = shim::task_tgid(target as *const c_void).unwrap_or(0);
    let refuse = crate::guard::selfguard_on() && !crate::guard::exempt();
    let mut deny = None;
    if let Some(mut e) = emit::reserve() {
        let p = e.as_mut_ptr();
        if let Some(core) = facts_kern::fill_header(p, EventKind::Signal as u8) {
            facts_kern::set_uid_facts(p, core.uid);
            (*p).payload.signal.target_pid = target_tgid;
            (*p).payload.signal.sig = sig;
            let v = crate::engine::evaluate((*p).hdr.kind, &Facts((*p).hdr.facts));
            deny = crate::engine::apply_verdict(p, &v);
            if refuse {
                crate::guard::mark_refused(p, GuardReason::Signal);
            }
            e.submit(0);
        } else {
            e.discard(0);
        }
    }
    if refuse {
        return Err(-1); // -EPERM
    }
    match deny {
        Some(err) => Err(err),
        None => Ok(0),
    }
}
```

The `signal` and `ptrace` program functions themselves are unchanged.

- [x] **Step 8: `KConfig` no longer carries a tgid**

In `sentinel/crates/sentinel-common/src/wire.rs`, in `KConfig`, replace `pub sentineld_tgid: u32,` with:

```rust
    /// Was `sentineld_tgid`: trust is the TRUST mark now (S5 §1.1). Task 7
    /// reuses the slot for `bpffs_dev`.
    pub _reserved: u32,
```

- [x] **Step 9: The loader records its identity and marks itself**

In `sentinel/crates/sentineld/Cargo.toml` add `sentinel-sys.workspace = true` under `[dependencies]`.

In `sentinel/crates/sentineld/src/loader.rs`, replace `MAP_NAMES`, `LSM_PROGRAMS`, `OTHER_PROGRAMS` and `PINNED_LINKS` (lines 14–86) with:

```rust
/// Every map the daemon binds, from the S2 ABI and S5 §1.
pub const MAP_NAMES: [&str; 15] = [
    "EVENTS",
    "DROPS",
    "HEARTBEAT",
    "LOCKDOWN_COUNTS",
    "RULES",
    "RULE_COUNT",
    "MOUNTS",
    "CIDRS",
    "PORTS",
    "UID_LITERALS",
    "QUARANTINE",
    "GUARDED_DIRS",
    "CONFIG",
    "TRUST",
    "SENTINEL_EXE",
];

/// LSM programs as `(program name, kernel hook name)`. `Lsm::load` takes the
/// **hook** name (§17.7). The trust programs come first: a thread spawned
/// before `task_alloc` is attached would not be the daemon (S5 §1.1). `bpf`
/// is last on purpose: attaching it earlier would make the loader observe
/// its own setup `bpf()` calls.
pub const LSM_PROGRAMS: [(&str, &str); 20] = [
    ("exec_commit", "bprm_committed_creds"),
    ("task_alloc", "task_alloc"),
    ("exec", "bprm_check_security"),
    ("connect", "socket_connect"),
    ("sendmsg", "socket_sendmsg"),
    ("listen", "socket_listen"),
    ("open", "file_open"),
    ("ptrace", "ptrace_access_check"),
    ("module_read", "kernel_read_file"),
    ("module_data", "kernel_load_data"),
    ("signal", "task_kill"),
    ("guard_unlink", "path_unlink"),
    ("guard_rmdir", "path_rmdir"),
    ("guard_rename", "path_rename"),
    ("guard_truncate", "path_truncate"),
    ("guard_link", "path_link"),
    ("guard_mkdir", "path_mkdir"),
    ("guard_mknod", "path_mknod"),
    ("guard_symlink", "path_symlink"),
    ("bpf", "bpf"),
];

/// The non-LSM programs: two BTF tracepoints, one fexit, one tracepoint.
pub const OTHER_PROGRAMS: [&str; 4] = ["fork", "exit", "write_refused", "memfd"];

/// The programs whose links can be pinned, and so survive a restart.
///
/// `memfd` is missing on purpose: it attaches through a perf event, and aya
/// gives no `FdLink` for a `TracePointLink`, so there is nothing to pin. A
/// restart that reuses the pins therefore re-attaches that one program —
/// cheap, and the alternative is losing memfd events after every restart.
pub const PINNED_LINKS: [&str; 23] = [
    "exec_commit",
    "task_alloc",
    "exec",
    "connect",
    "sendmsg",
    "listen",
    "open",
    "ptrace",
    "module_read",
    "module_data",
    "signal",
    "guard_unlink",
    "guard_rmdir",
    "guard_rename",
    "guard_truncate",
    "guard_link",
    "guard_mkdir",
    "guard_mknod",
    "guard_symlink",
    "bpf",
    "fork",
    "exit",
    "write_refused",
];
```

After `PodPort` (line 149), add:

```rust
#[derive(Clone, Copy)]
#[repr(transparent)]
struct PodFileId(sentinel_common::wire::FileId);
// SAFETY: FileId is repr(C), Copy, with an explicit pad that is always 0.
unsafe impl aya::Pod for PodFileId {}

/// Mark this process as the daemon in `TRUST`, through a pidfd-keyed update
/// (S5 §1.1). Only the main thread is marked, so this runs while it is the
/// only thread; every thread spawned later inherits the mark at `task_alloc`.
fn mark_self(trust: &aya::maps::MapData) -> Result<(), KernelError> {
    use std::os::fd::AsFd;
    sentinel_sys::bpfsys::task_storage_set(
        trust.fd().as_fd(),
        std::process::id(),
        sentinel_common::wire::MARK_DAEMON,
    )
    .map_err(|e| KernelError(format!("cannot mark sentineld trusted: {e}")))
}

/// Only one sentineld drives the kernel side (S5 §1.1): an exclusive `flock`
/// on the pin directory, taken before this instance writes any shared map and
/// held for its lifetime. The kernel drops it when the process dies, so a
/// restart after a crash takes it again; a second instance of the trusted
/// binary fails here instead of rewriting `CONFIG` under the running one.
/// The fd is `O_CLOEXEC` (std's default).
fn instance_lock(root: &Path) -> Result<std::os::fd::OwnedFd, KernelError> {
    use std::os::fd::AsRawFd;
    let dir = std::fs::File::open(root)
        .map_err(|e| KernelError(format!("open {}: {e}", root.display())))?;
    // SAFETY: flock on a valid fd we own.
    if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return ke(format!(
            "another sentineld already holds the kernel side (flock on {}): {}",
            root.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(std::os::fd::OwnedFd::from(dir))
}
```

Add the field to `RealKernel` (it is never read; holding it is the point):

```rust
    /// The single-instance lock on the pin directory, held for the
    /// daemon's lifetime.
    _instance_lock: std::os::fd::OwnedFd,
```

In `RealKernel::load`, replace the `let cfg = …;` statement with:

```rust
        // The identity the kernel side trusts (S5 §1.1): this executable's
        // filesystem FileId, the same in every mount namespace.
        let exe = sentinel_sys::fileid::of_path(Path::new("/proc/self/exe"))
            .map_err(|e| KernelError(format!("cannot identify /proc/self/exe: {e}")))?;

        let cfg = sentinel_common::wire::KConfig {
            lockdown_after_ns,
            _reserved: 0,
            flags: (if enforce {
                sentinel_common::wire::CFG_ENFORCE
            } else {
                0
            }) | (if selfguard {
                sentinel_common::wire::CFG_SELFGUARD
            } else {
                0
            }),
            usr_mnt_id: usr_mnt_id()?,
            _pad: 0,
        };
```

In the `if reuse { … }` block, insert at its start (before `let ring = …`):

```rust
            eprintln!("sentineld: reusing the pinned kernel side under {PIN_ROOT}");
            // Only the executable the first start recorded is trusted; a
            // different binary is locked out of the pins, so say why plainly.
            let pinned_exe = pinned_array::<PodFileId>("SENTINEL_EXE")?
                .get(&0, 0)
                .map_err(|e| KernelError(format!("pinned SENTINEL_EXE: {e}")))?
                .0;
            if pinned_exe != exe {
                return ke(format!(
                    "this sentineld ({exe:?}) is not the executable the pinned kernel side trusts \
                     ({pinned_exe:?}); a new sentineld takes effect after a reboot"
                ));
            }
            // Exec commit already marked this process; marking it again is
            // idempotent and covers a kernel side whose exec_commit link was
            // lost.
            let trust = aya::maps::MapData::from_pin(map_pin_path("TRUST"))
                .map_err(|e| KernelError(format!("pinned TRUST: {e}")))?;
            mark_self(&trust)?;
            // Before the first write to a shared map. After the pin checks,
            // so an untrusted binary is refused by the guard first.
            let lock = instance_lock(Path::new(PIN_ROOT))?;
```

and add `_instance_lock: lock,` to the reuse path's `RealKernel { … }` literal.

Before `// 1. CONFIG, before attaching anything.` insert:

```rust
        // 0. Trust (S5 §1.1): take the single-instance lock, record this
        //    executable, and mark this process — still single-threaded — so
        //    the guards attached below treat it, and every thread it spawns,
        //    as the daemon.
        let lock = instance_lock(Path::new(PIN_ROOT))?;
        set_array(&mut bpf, "SENTINEL_EXE", 0, PodFileId(exe))?;
        match bpf.map("TRUST") {
            Some(aya::maps::Map::Unsupported(m)) => mark_self(m)?,
            _ => return ke("TRUST is missing or not a task-storage map"),
        }
```

and add `_instance_lock: lock,` to the fresh path's final `RealKernel { … }` literal.

Replace the doc comment of `fn config` (lines 356–357) with:

```rust
    /// Write `CONFIG`: a restart may run with other flags than the instance
    /// whose pins it reuses.
```

**If spike row b failed** (no pidfd-keyed update), delete both `mark_self` calls and the function, and at the very end of the fresh path (just before `Ok(RealKernel { … })`) re-exec, so `exec_commit` marks the new image, which then takes the reuse path:

```rust
        if std::env::var_os("SENTINELD_REEXEC").is_none() {
            use std::os::unix::ffi::OsStrExt;
            std::env::set_var("SENTINELD_REEXEC", "1");
            let args: Vec<std::ffi::CString> = std::env::args_os()
                .map(|a| std::ffi::CString::new(a.as_bytes()).unwrap_or_default())
                .collect();
            let mut argv: Vec<*const libc::c_char> = args.iter().map(|a| a.as_ptr()).collect();
            argv.push(std::ptr::null());
            // SAFETY: argv is a NULL-terminated array of NUL-terminated
            // strings that outlive the call; execv returns only on failure.
            unsafe { libc::execv(c"/proc/self/exe".as_ptr(), argv.as_ptr()) };
            return ke(format!(
                "re-exec for the trust mark failed: {}",
                std::io::Error::last_os_error()
            ));
        }
```

**If spike row f failed for a filesystem**, `sentineld` cannot be trusted across a restart when it runs from that filesystem. The VM scenarios then copy the binary to a filesystem whose `f-*` row passed and run that copy (`cp ./target/debug/sentineld /tmp/sentineld-vm`), and Task 14 records the limit in §1.8.

- [x] **Step 10: The loadtest stand-in does the same**

In `sentinel/crates/ebpf-loadtest/Cargo.toml` add `sentinel-sys.workspace = true` under `[dependencies]`.

In `sentinel/crates/ebpf-loadtest/src/main.rs`:
- `MAP_NAMES` becomes `[&str; 15]` with `"TRUST", "SENTINEL_EXE"` appended after `"CONFIG"`.
- In the three `KConfig { … }` literals (lines 337, 402, 643) replace `sentineld_tgid: std::process::id(),` with `_reserved: 0,`.
- After `PodGuardKey`, add the same `PodFileId` newtype as the loader (Step 9).
- In `load`, insert before `attach_lsm(&mut bpf, &btf, "exec", "bprm_check_security")?;`:

```rust
    // Trust (S5 §1.1): this loader stands in for the daemon, so it records
    // its own executable and marks itself before it spawns a thread.
    let exe = sentinel_sys::fileid::of_path(std::path::Path::new("/proc/self/exe"))?;
    {
        let mut a = aya::maps::Array::<_, PodFileId>::try_from(
            bpf.map_mut("SENTINEL_EXE")
                .ok_or_else(|| anyhow::anyhow!("SENTINEL_EXE missing"))?,
        )?;
        a.set(0, &PodFileId(exe), 0)?;
    }
    match bpf.map("TRUST") {
        Some(aya::maps::Map::Unsupported(m)) => {
            use std::os::fd::AsFd;
            sentinel_sys::bpfsys::task_storage_set(
                m.fd().as_fd(),
                std::process::id(),
                sentinel_common::wire::MARK_DAEMON,
            )?;
        }
        _ => anyhow::bail!("TRUST missing or not a task-storage map"),
    }
    attach_lsm(&mut bpf, &btf, "exec_commit", "bprm_committed_creds")?;
    attach_lsm(&mut bpf, &btf, "task_alloc", "task_alloc")?;
```

In `sentinel/tests/vm/scenarios/signal.sh`, change line 2 to:

```sh
# Runs inside the VM as root. A signal to the loader (trust-marked as the daemon) is reported; one to an unrelated pid is not.
```

- [x] **Step 11: Run the unit tests and the suite**

Run: `cd sentinel && cargo test -p sentineld loader::tests && cd .. && make sentinel-check`
Expected: PASS. The eBPF object builds with `storage.rs`, the two new programs and the C `FileId` shim.

- [x] **Step 12: Run the VM suite**

Run: `cd sentinel && cargo run -q -p xtask -- vmtest all`
Expected: `31/31 scenarios passed`, `restart_trusted: PASS` among them. A verifier rejection of `exec_commit` or `task_alloc` shows up in the first scenario that attaches them (`signal`); compare it with spike rows a/b before changing code.

- [x] **Step 13: Document the scenario and commit**

In `sentinel/tests/vm/README.md`, add to the scenario table (alphabetical position):

```markdown
| `restart_trusted` | With every guard on, the daemon is OOM-killed, a new process takes its pid and is still refused a guarded write (trust is the exec-time mark, not a tgid), and a second daemon reuses the pins, is guarded, and stores the refusal as a critical `self-guard` alert; a third instance started with `--no-selfguard` is stopped by the single-instance lock. |
```

```bash
git add sentinel/crates/sentinel-ebpf sentinel/crates/sentinel-common/src/wire.rs \
  sentinel/crates/sentineld/Cargo.toml sentinel/crates/sentineld/src/loader.rs \
  sentinel/crates/ebpf-loadtest sentinel/Cargo.lock \
  sentinel/tests/vm/scenarios/restart_trusted.sh sentinel/tests/vm/scenarios/signal.sh \
  sentinel/tests/vm/README.md
git commit -F - <<'MSG'
feat(sentinel): trust is an exec-time task-storage mark, never a tgid (S5 §1.1)

bprm_committed_creds marks the image whose FileId is SENTINEL_EXE and clears
every other one, task_alloc copies the mark, and the first start marks itself
through a pidfd before it has a thread. task_kill, ptrace, the bpf load guard
and the file guard all read the mark, and decide before reserving a ring slot,
so a full ring no longer turns a refusal into an allow. VM: restart_trusted.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 6: `sentineld` is linked statically

**Files:**
- Modify: `packaging/aios-sentinel/PKGBUILD` (`build()`, new `check()`, `package()`)
- Create: `tests/bats/sentinel-pkgbuild.bats`
- Modify: `Makefile:29-33` (`BATS_FILES`)

Spec §1.1: a static `sentineld` cannot be made to load code through `LD_PRELOAD` or `/etc/ld.so.preload`. `RUSTFLAGS=-C target-feature=+crt-static` reaches build scripts and proc macros too unless the build names `--target` (a proc macro cannot be built with `+crt-static`), so the package builds for an explicit `x86_64-unknown-linux-gnu`; aya-build sets `CARGO_ENCODED_RUSTFLAGS` for the inner eBPF build, so the flag cannot reach the `bpfel` object. makepkg runs `check()` by default (`make repo` passes no `--nocheck`, `Makefile:174`), so a dynamic binary fails the package.

- [x] **Step 1: Write the failing bats test**

Create `tests/bats/sentinel-pkgbuild.bats`:

```bash
#!/usr/bin/env bats
# packaging/aios-sentinel/PKGBUILD: sentineld is linked statically (S5 §1.1:
# nothing can preload code into it), and check() refuses a dynamic one.
# shellcheck disable=SC2016,SC1090

setup() {
    ROOT=$(readlink -f "$BATS_TEST_DIRNAME/../..")
    PKGBUILD=$ROOT/packaging/aios-sentinel/PKGBUILD
    SRCDIR=$BATS_TEST_TMPDIR/src
    BIN=$SRCDIR/target/x86_64-unknown-linux-gnu/release
    mkdir -p "$BIN"
}

# run_check: source the PKGBUILD as makepkg would and run its check().
run_check() {
    run bash -c 'error() { echo "ERROR: $*" >&2; }
        AIOS_SRC_ROOT=$1
        srcdir=$2
        source "$3"
        check' _ "$ROOT" "$SRCDIR" "$PKGBUILD"
}

@test "build() links statically, for an explicit target" {
    grep -qF -- '-C target-feature=+crt-static' "$PKGBUILD"
    grep -qF -- '--target x86_64-unknown-linux-gnu' "$PKGBUILD"
}

@test "check() accepts a statically linked sentineld" {
    file -b /usr/bin/ldconfig | grep -Eq 'static(-pie|ally)? linked' || skip "no static binary on this host"
    cp /usr/bin/ldconfig "$BIN/sentineld"
    run_check
    [ "$status" -eq 0 ]
}

@test "check() refuses a dynamically linked sentineld" {
    cp /usr/bin/true "$BIN/sentineld"
    run_check
    [ "$status" -ne 0 ]
    [[ "$output" == *"not statically linked"* ]]
}
```

In `Makefile`, append `tests/bats/sentinel-pkgbuild.bats` to `BATS_FILES` (after `tests/bats/pacstrap-layout.bats`).

- [x] **Step 2: Run it to verify it fails**

Run: `make bats-check`
Expected: FAIL — `build() links statically` (no `crt-static` in the PKGBUILD) and both `check()` tests (`check: command not found`).

- [x] **Step 3: Static build, explicit target, `check()`**

In `packaging/aios-sentinel/PKGBUILD`, replace `build()` and `package()` and add `check()` between them:

```bash
build() {
  cd "$_root/sentinel"
  # Same replacement as aios-cli (generic x86_64, no build paths in the binary).
  # +crt-static (S5 §1.1): nothing can preload code into sentineld. With
  # --target, RUSTFLAGS reach only the target's artifacts; without it they
  # also reach build scripts and proc macros, which cannot be built static.
  # The inner eBPF build is not affected: aya-build sets its own
  # CARGO_ENCODED_RUSTFLAGS.
  export RUSTFLAGS="-C target-cpu=x86-64 -C opt-level=3 -C target-feature=+crt-static \
--remap-path-prefix=$HOME=/home/builder \
--remap-path-prefix=$_root=/build/aios"
  export CFLAGS="${CFLAGS//-march=native/-march=x86-64}"
  export CXXFLAGS="${CXXFLAGS//-march=native/-march=x86-64}"
  export CARGO_TARGET_DIR="$srcdir/target"
  cargo build --release --frozen --target x86_64-unknown-linux-gnu -p sentineld -p sentinel
}

check() {
  # S5 §1.1: LD_PRELOAD and /etc/ld.so.preload must not be able to load code
  # into the trusted daemon.
  local bin="$srcdir/target/x86_64-unknown-linux-gnu/release/sentineld"
  # "static-pie linked" (Rust's default) or "statically linked".
  file -b "$bin" | grep -Eq 'static(-pie|ally)? linked' || {
    error "sentineld is not statically linked: $(file -b "$bin")"
    return 1
  }
}

package() {
  local out="$srcdir/target/x86_64-unknown-linux-gnu/release"
  install -Dm755 "$out/sentineld" "$pkgdir/usr/bin/sentineld"
  install -Dm755 "$out/sentinel" "$pkgdir/usr/bin/sentinel"
  install -Dm644 "$_root/packaging/aios-sentinel/aios-sentinel.service" \
    "$pkgdir/usr/lib/systemd/system/aios-sentinel.service"
}
```

- [x] **Step 4: Run the bats tests**

Run: `make bats-check shell-check`
Expected: PASS, the three new tests included; shellcheck is clean on the new `.bats` file.

- [x] **Step 5: Verify a real static build**

Run:

```bash
cd sentinel
RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --target x86_64-unknown-linux-gnu -p sentineld
file target/x86_64-unknown-linux-gnu/release/sentineld
ldd target/x86_64-unknown-linux-gnu/release/sentineld; echo "ldd exit $?"
./target/x86_64-unknown-linux-gnu/release/sentineld --help >/dev/null && echo runs
```

Expected: `file` prints `… static-pie linked …` (or `statically linked`); `ldd` prints `statically linked` or `not a dynamic executable`; `runs`.

**If the glibc static link fails** (no `libc.a`, or an NSS warning that becomes a link error), switch the package to musl, which is static by default: in `build()` replace `--target x86_64-unknown-linux-gnu` with `--target x86_64-unknown-linux-musl` and drop `-C target-feature=+crt-static`; in `check()` and `package()` replace the `x86_64-unknown-linux-gnu` path component with `x86_64-unknown-linux-musl`; add `targets = ["x86_64-unknown-linux-musl"]` to the `[toolchain]` table of `sentinel/rust-toolchain.toml` so `make tools` installs it; and in the bats test replace both `x86_64-unknown-linux-gnu` strings the same way. `sentineld` calls no NSS function (`varlink.rs:72-110` parses `/etc/group` itself), so the glibc path is expected to work.

- [x] **Step 6: Commit**

```bash
git add packaging/aios-sentinel/PKGBUILD tests/bats/sentinel-pkgbuild.bats Makefile
git commit -F - <<'MSG'
build(aios-sentinel): link sentineld statically and refuse a dynamic one in check() (S5 §1.1)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 7: Guard Sentinel's BPF objects and its bpffs

**Files:**
- Create: `sentinel/tests/vm/payloads/bpf_ops.c`, `sentinel/tests/vm/scenarios/guard_bpf_fd.sh`
- Modify: `sentinel/crates/sentinel-common/src/wire.rs` (`BpfPayload`, `KConfig._reserved` → `bpffs_dev`, new constants)
- Modify: `sentinel/crates/sentinel-ebpf/src/{maps.rs,guard.rs,observe.rs,shim.rs}`, `sentinel/crates/sentinel-ebpf/c/{core.c,vmlinux_min.h}`
- Modify: `sentinel/crates/sentinel-sys/src/fileid.rs` (`kernel_dev_of`)
- Modify: `sentinel/crates/sentineld/src/loader.rs` (lists, held links, `GUARDED_BPF`, `bpffs_dev`, error chains), `sentinel/crates/sentineld/src/resolve.rs:287-292`
- Modify: `sentinel/crates/ebpf-loadtest/src/main.rs` (`MAP_NAMES`, `KConfig`, Bpf JSON)
- Modify: `sentinel/tests/vm/scenarios/restart_trusted.sh` (the impostor), `sentinel/tests/vm/README.md`

Spec §1.2 (closing G-new-1). `security_bpf` refuses untrusted callers `*_GET_FD_BY_ID` for any id in `GUARDED_BPF` and every `BPF_OBJ_GET` (PID 1 and the daemon exempt); the `bpf_map`/`bpf_prog` hooks refuse fds to guarded objects as a backstop; `sb_umount` of the bpffs that holds the pins is refused to all but PID 1; the daemon holds every link fd. Map, program and link ids are separate id spaces, so `GUARDED_BPF` keys are `kind << 32 | id`. Spike row e confirmed which hook sees what.

- [x] **Step 1: Write the probe and the failing scenario**

Create `sentinel/tests/vm/payloads/bpf_ops.c`:

```c
/* bpf_ops: one bpf(2) operation per run, for the self-guard scenarios.
 *   bpf_ops map-id N | prog-id N | link-id N   open an fd by id
 *   bpf_ops obj-get PATH                       open a pin
 *   bpf_ops own-map                            create a map, reopen it by id
 *   bpf_ops prog TYPE                          load a 2-instruction program of TYPE:
 *       kprobe tracepoint raw_tp perf_event tracing lsm ext socket_filter
 * Prints "ok" and exits 0, or "errno=N" and exits 1. A tracing, lsm or ext
 * load names no attach target, so the kernel fails it with EINVAL once the
 * self-guard lets it through: anything but errno=1 means "not refused". */
#include <errno.h>
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static long sys_bpf(int cmd, union bpf_attr *a)
{
	return syscall(SYS_bpf, cmd, a, sizeof(*a));
}

static int done(long rc)
{
	if (rc < 0) {
		printf("errno=%d\n", errno);
		return 1;
	}
	printf("ok\n");
	return 0;
}

static int by_id(int cmd, const char *id)
{
	union bpf_attr a;

	memset(&a, 0, sizeof(a));
	a.map_id = (uint32_t)strtoul(id, NULL, 10); /* map_id, prog_id and link_id share offset 0 */
	return done(sys_bpf(cmd, &a));
}

static int obj_get(const char *path)
{
	union bpf_attr a;

	memset(&a, 0, sizeof(a));
	a.pathname = (uint64_t)(uintptr_t)path;
	return done(sys_bpf(BPF_OBJ_GET, &a));
}

static int own_map(void)
{
	union bpf_attr a;
	struct bpf_map_info info;
	long fd;

	memset(&a, 0, sizeof(a));
	a.map_type = BPF_MAP_TYPE_ARRAY;
	a.key_size = 4;
	a.value_size = 4;
	a.max_entries = 1;
	fd = sys_bpf(BPF_MAP_CREATE, &a);
	if (fd < 0)
		return done(fd);
	memset(&info, 0, sizeof(info));
	memset(&a, 0, sizeof(a));
	a.info.bpf_fd = (uint32_t)fd;
	a.info.info_len = sizeof(info);
	a.info.info = (uint64_t)(uintptr_t)&info;
	if (sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &a) < 0)
		return done(-1);
	memset(&a, 0, sizeof(a));
	a.map_id = info.id;
	return done(sys_bpf(BPF_MAP_GET_FD_BY_ID, &a));
}

static int prog(const char *type)
{
	static const struct { const char *name; int type; int attach; } k[] = {
		{ "kprobe", BPF_PROG_TYPE_KPROBE, 0 },
		{ "tracepoint", BPF_PROG_TYPE_TRACEPOINT, 0 },
		{ "raw_tp", BPF_PROG_TYPE_RAW_TRACEPOINT, 0 },
		{ "perf_event", BPF_PROG_TYPE_PERF_EVENT, 0 },
		{ "tracing", BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY },
		{ "lsm", BPF_PROG_TYPE_LSM, BPF_LSM_MAC },
		{ "ext", BPF_PROG_TYPE_EXT, 0 },
		{ "socket_filter", BPF_PROG_TYPE_SOCKET_FILTER, 0 },
	};

	for (unsigned i = 0; i < sizeof(k) / sizeof(k[0]); i++) {
		struct bpf_insn insn[2];
		union bpf_attr a;

		if (strcmp(type, k[i].name))
			continue;
		memset(insn, 0, sizeof(insn));
		insn[0].code = BPF_ALU64 | BPF_MOV | BPF_K; /* r0 = 0 */
		insn[1].code = BPF_JMP | BPF_EXIT;
		memset(&a, 0, sizeof(a));
		a.prog_type = k[i].type;
		a.expected_attach_type = k[i].attach;
		a.insn_cnt = 2;
		a.insns = (uint64_t)(uintptr_t)insn;
		a.license = (uint64_t)(uintptr_t)"GPL";
		return done(sys_bpf(BPF_PROG_LOAD, &a));
	}
	fprintf(stderr, "unknown program type %s\n", type);
	return 2;
}

int main(int argc, char **argv)
{
	if (argc == 2 && !strcmp(argv[1], "own-map"))
		return own_map();
	if (argc != 3) {
		fprintf(stderr, "usage: see the header comment of bpf_ops.c\n");
		return 2;
	}
	if (!strcmp(argv[1], "map-id"))
		return by_id(BPF_MAP_GET_FD_BY_ID, argv[2]);
	if (!strcmp(argv[1], "prog-id"))
		return by_id(BPF_PROG_GET_FD_BY_ID, argv[2]);
	if (!strcmp(argv[1], "link-id"))
		return by_id(BPF_LINK_GET_FD_BY_ID, argv[2]);
	if (!strcmp(argv[1], "obj-get"))
		return obj_get(argv[2]);
	if (!strcmp(argv[1], "prog"))
		return prog(argv[2]);
	fprintf(stderr, "unknown operation %s\n", argv[1]);
	return 2;
}
```

Create `sentinel/tests/vm/scenarios/guard_bpf_fd.sh`:

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §1.2: Sentinel's BPF objects are out of
# root's reach while the self-guard is on. Refused, each with a critical
# self-guard alert: an fd to one of its maps, programs or links by id,
# BPF_OBJ_GET of any pin, a kprobe load, unmounting bpffs (plain and lazy).
# Allowed: a map that is not Sentinel's, reopened by id; a socket filter.
# The old code refused only the kprobe load.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/bf
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts
cat >$D/rules/min.toml <<'TOML'
[[rule]]
id       = "module-load"
desc     = "a kernel module was loaded"
on       = "module"
severity = "medium"
action   = "alert"
match    = { any = true }
TOML
CC=$(command -v cc || command -v clang)
"$CC" -o $D/bpf_ops tests/vm/payloads/bpf_ops.c

./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock --state $D/state >$D/out 2>$D/err &
DAEMON=$!
i=0
until grep -qF "sentineld: ready" $D/err 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: never became ready"; cat $D/err; exit 1; }
    sleep 0.2
done

line=$(grep -F "guarding BPF objects" $D/err) || { echo "ASSERT FAIL: no guarded-object list"; cat $D/err; exit 1; }
echo "$line"
MAP=$(echo "$line" | sed -n 's/.* maps \([0-9]*\).*/\1/p')
PROG=$(echo "$line" | sed -n 's/.* programs \([0-9]*\).*/\1/p')
LINK=$(echo "$line" | sed -n 's/.* links \([0-9]*\).*/\1/p')
[ -n "$MAP" ] && [ -n "$PROG" ] && [ -n "$LINK" ] || { echo "ASSERT FAIL: could not read the ids"; exit 1; }

expect() { # want desc cmd...
    want=$1
    desc=$2
    shift 2
    out=$(timeout 10 "$@" 2>&1) || true
    [ "$out" = "$want" ] || { echo "ASSERT FAIL: $desc: got '$out', want '$want'"; exit 1; }
    echo "$desc: $out"
}
expect errno=1 "map $MAP by id" $D/bpf_ops map-id "$MAP"
expect errno=1 "program $PROG by id" $D/bpf_ops prog-id "$PROG"
expect errno=1 "link $LINK by id" $D/bpf_ops link-id "$LINK"
expect errno=1 "BPF_OBJ_GET of the CONFIG pin" $D/bpf_ops obj-get /sys/fs/bpf/aios-sentinel/maps/CONFIG
expect errno=1 "BPF_OBJ_GET of a link pin" $D/bpf_ops obj-get /sys/fs/bpf/aios-sentinel/links/exec
expect ok "a map that is not Sentinel's, reopened by id" $D/bpf_ops own-map
expect ok "a socket-filter load" $D/bpf_ops prog socket_filter
expect errno=1 "a kprobe load" $D/bpf_ops prog kprobe

rc=0
umount /sys/fs/bpf 2>$D/umount.err || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: root unmounted bpffs"; exit 1; }
rc=0
umount -l /sys/fs/bpf 2>>$D/umount.err || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: root lazily unmounted bpffs"; exit 1; }
cat $D/umount.err
grep -q " /sys/fs/bpf " /proc/mounts || { echo "ASSERT FAIL: bpffs is gone"; exit 1; }
[ -e /sys/fs/bpf/aios-sentinel/maps/CONFIG ] || { echo "ASSERT FAIL: a pin is gone"; exit 1; }

test -d "/proc/$DAEMON" || { echo "ASSERT FAIL: the daemon died"; cat $D/err; exit 1; }
[ "$(cat $D/state)" = "ok" ] || { echo "ASSERT FAIL: state is $(cat $D/state)"; exit 1; }
sleep 1
$CLI alerts --json >$D/alerts.json 2>&1 || { echo "ASSERT FAIL: alerts failed"; cat $D/alerts.json; exit 1; }
n=$(grep -c '"rule": "self-guard"' $D/alerts.json || true)
echo "self-guard alerts: $n"
[ "$n" -ge 8 ] || { echo "ASSERT FAIL: want 8 self-guard alerts (3 ids, 2 pins, 1 load, 2 unmounts), got $n"; exit 1; }
assert_contains $D/alerts.json '"guard": "bpf-fd"'
assert_contains $D/alerts.json '"guard": "bpf-load"'
assert_contains $D/alerts.json '"guard": "umount"'
# The daemon stays up: the self-guard refuses our signals; VM teardown reaps it.
echo "guard_bpf_fd: PASS"
```

Extend `sentinel/tests/vm/scenarios/restart_trusted.sh`: before the line `# (c) the refusal made in the gap is in the new daemon's store`, insert:

```sh
# An impostor — the same bytes at another inode — is not the recorded
# FileId, so it is not marked, and the guard keeps it off every pin (S5 §1.2).
cp ./target/debug/sentineld $D/impostor
rc=0
timeout 20 $D/impostor --config $D/sentinel.toml --rules $D/rules --alerts $D/alerts-imp \
    --socket $D/sock-imp --state $D/state-imp >$D/out-imp 2>$D/err-imp || rc=$?
cat $D/err-imp
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: an impostor sentineld started on the pins"; exit 1; }
grep -q "Operation not permitted" $D/err-imp || { echo "ASSERT FAIL: the impostor was not refused the pins"; exit 1; }
```

and after `assert_contains $D/alerts.json '"guard": "signal"'` add:

```sh
assert_contains $D/alerts.json '"guard": "bpf-fd"'
```

- [x] **Step 2: Run them on the current code to watch them fail**

Run: `cd sentinel && cargo run -q -p xtask -- vmtest guard_bpf_fd; cargo run -q -p xtask -- vmtest restart_trusted`
Expected: `guard_bpf_fd` FAILS with `ASSERT FAIL: no guarded-object list` (the daemon prints none yet); `restart_trusted` FAILS with `ASSERT FAIL: the impostor was not refused the pins` — nothing refuses its `BPF_OBJ_GET`, so it gets as far as Task 5's identity check and exits with "is not the executable the pinned kernel side trusts" instead of being kept off the pins. (Before this task any root process could open the `TRUST` pin and mark itself; this task is what closes that.)

- [x] **Step 3: Write the failing unit tests**

Append to the `tests` module of `sentinel/crates/sentinel-common/src/wire.rs`:

```rust
    #[test]
    fn guarded_bpf_keys_keep_the_three_id_spaces_apart() {
        assert_ne!(bpf_guard_key(BPF_KIND_MAP, 7), bpf_guard_key(BPF_KIND_PROG, 7));
        assert_ne!(bpf_guard_key(BPF_KIND_PROG, 7), bpf_guard_key(BPF_KIND_LINK, 7));
        assert_eq!(bpf_guard_key(BPF_KIND_LINK, 7) & 0xffff_ffff, 7);
        assert_eq!(bpf_guard_key(BPF_KIND_LINK, 7) >> 32, BPF_KIND_LINK as u64);
    }

    #[test]
    fn the_bpf_payload_carries_an_id_and_still_fits() {
        assert_eq!(size_of::<BpfPayload>(), 16);
        assert!(size_of::<BpfPayload>() <= size_of::<ExecPayload>());
        assert_eq!(size_of::<KConfig>(), 24);
        assert_eq!(core::mem::offset_of!(KConfig, bpffs_dev), 8);
    }
```

In `sentinel/crates/sentinel-sys/src/fileid.rs` `tests`, add:

```rust
    #[test]
    fn the_kernel_dev_of_a_path_is_mkdev_of_its_st_dev() {
        let m = std::fs::metadata("/proc").unwrap();
        assert_eq!(
            kernel_dev_of(Path::new("/proc")).unwrap() as u64,
            FileId::kernel_dev(libc::major(m.dev()), libc::minor(m.dev()))
        );
    }
```

In `sentinel/crates/sentineld/src/loader.rs` `tests`, change `assert_eq!(LSM_PROGRAMS.len(), 20);` to `23` and `the_trust_maps_and_links_are_pinned`'s counts to `MAP_NAMES.len() == 16` and `PINNED_LINKS.len() == 26`, and add:

```rust
    #[test]
    fn the_bpf_object_guards_are_attached_before_the_bpf_hook() {
        let by_prog: std::collections::HashMap<&str, &str> = LSM_PROGRAMS.iter().copied().collect();
        assert_eq!(by_prog["guard_bpf_map"], "bpf_map");
        assert_eq!(by_prog["guard_bpf_prog"], "bpf_prog");
        assert_eq!(by_prog["guard_umount"], "sb_umount");
        assert!(MAP_NAMES.contains(&"GUARDED_BPF"));
        for p in ["guard_bpf_map", "guard_bpf_prog", "guard_umount"] {
            assert!(PINNED_LINKS.contains(&p), "{p} is pinned");
        }
    }

    #[test]
    fn guarded_bpf_keys_cover_every_object_once() {
        let k = guard_keys(&[3, 4], &[10, 10], &[3]).unwrap();
        // prog 10 once; map 3 and link 3 are different objects.
        assert_eq!(k.len(), 4);
    }

    #[test]
    fn more_objects_than_guarded_bpf_holds_is_an_error() {
        let maps: Vec<u32> = (0..300).collect();
        assert!(guard_keys(&maps, &[], &[]).is_err());
    }
```

In `sentinel/crates/sentineld/src/resolve.rs` `tests`, add:

```rust
    #[test]
    fn a_refused_fd_by_id_names_the_object() {
        use sentinel_common::wire::BpfPayload;
        let bpf = |cmd: u32, id: u32| RawEvent {
            hdr: hdr(EventKind::Bpf, 300),
            payload: EventPayload {
                bpf: BpfPayload { cmd, prog_type: 0, id, _pad: 0 },
            },
        };
        let (t, p, b) = (Table::default(), FakeProc::default(), HomeBinds::default());
        let r = Resolved::from_raw(&bpf(14, 42), &t, &p, &b).unwrap();
        assert_eq!(r.detail["id"], 42);
        let r = Resolved::from_raw(&bpf(5, 0), &t, &p, &b).unwrap();
        assert!(r.detail.get("id").is_none(), "a program load names no object");
    }
```

Run: `cd sentinel && cargo test -p sentinel-common -p sentinel-sys -p sentineld`
Expected: FAIL to compile — ``cannot find function `bpf_guard_key` ``, ``no field `bpffs_dev` ``, ``cannot find function `kernel_dev_of` ``, ``cannot find function `guard_keys` ``, ``struct `BpfPayload` has no field named `id` ``.

- [x] **Step 4: The ABI**

In `sentinel/crates/sentinel-common/src/wire.rs`, replace `BpfPayload` with:

```rust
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
```

in `KConfig`, replace the `_reserved` field and its comment with:

```rust
    /// `s_dev` (kernel encoding) of the bpffs holding Sentinel's pins: an
    /// unmount of it is refused to all but PID 1 (S5 §1.2). 0 = not set.
    pub bpffs_dev: u32,
```

and add after the `MARK_*` constants:

```rust
/// `GUARDED_BPF` key kinds (S5 §1.2): map, program and link ids are three
/// separate id spaces.
pub const BPF_KIND_MAP: u32 = 1;
pub const BPF_KIND_PROG: u32 = 2;
pub const BPF_KIND_LINK: u32 = 3;
/// Capacity of `GUARDED_BPF`.
pub const MAX_GUARDED_BPF: usize = 256;
/// `BpfPayload.cmd` of a refusal by the `bpf_map` / `bpf_prog` backstop
/// hooks, which see an fd being made rather than a command.
pub const BPF_CMD_MAP_FD_HOOK: u32 = 1000;
pub const BPF_CMD_PROG_FD_HOOK: u32 = 1001;

/// The `GUARDED_BPF` key of one of Sentinel's objects.
pub const fn bpf_guard_key(kind: u32, id: u32) -> u64 {
    ((kind as u64) << 32) | id as u64
}
```

- [x] **Step 5: The kernel side**

In `sentinel/crates/sentinel-ebpf/src/maps.rs`, add `MAX_GUARDED_BPF` to the `sentinel_common::wire` import and append:

```rust
/// Sentinel's own maps, programs and links, as `bpf_guard_key(kind, id)`:
/// fds to them are refused to everyone but PID 1 and the daemon (S5 §1.2).
#[map]
pub static GUARDED_BPF: HashMap<u64, u8> = HashMap::with_max_entries(MAX_GUARDED_BPF as u32, 0);
```

In `sentinel/crates/sentinel-ebpf/c/vmlinux_min.h`, replace `struct vfsmount {};` with:

```c
struct vfsmount { struct super_block *mnt_sb; };
/* S5 §1.2: object ids, for the bpf_map / bpf_prog backstop hooks. */
struct bpf_map { __u32 id; };
struct bpf_prog_aux { __u32 id; };
struct bpf_prog { struct bpf_prog_aux *aux; };
```

Append to `sentinel/crates/sentinel-ebpf/c/core.c`:

```c
/* ---- BPF object and mount identities (S5 §1.2) ---- */

int shim_bpf_map_id(const void *map, unsigned int *id)
{
	const struct bpf_map *m = map;

	return BPF_CORE_READ_INTO(id, m, id);
}

int shim_bpf_prog_id(const void *prog, unsigned int *id)
{
	const struct bpf_prog *p = prog;

	return BPF_CORE_READ_INTO(id, p, aux, id);
}

/* s_dev of the superblock behind a struct vfsmount*: for bpffs, the device
 * statx reports for any path on it. */
int shim_mnt_sb_dev(const void *vfsmnt, unsigned int *dev)
{
	const struct vfsmount *m = vfsmnt;

	return BPF_CORE_READ_INTO(dev, m, mnt_sb, s_dev);
}
```

In `sentinel/crates/sentinel-ebpf/src/shim.rs`, declare

```rust
    fn shim_bpf_map_id(map: *const c_void, id: *mut u32) -> i32;
    fn shim_bpf_prog_id(prog: *const c_void, id: *mut u32) -> i32;
    fn shim_mnt_sb_dev(vfsmnt: *const c_void, dev: *mut u32) -> i32;
```

in the `extern "C"` block, and add:

```rust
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

/// `mnt->mnt_sb->s_dev` of a `struct vfsmount*`.
pub unsafe fn mnt_sb_dev(vfsmnt: *const c_void) -> Option<u32> {
    let mut v = 0u32;
    if shim_mnt_sb_dev(vfsmnt, &mut v) == 0 {
        Some(v)
    } else {
        None
    }
}
```

In `sentinel/crates/sentinel-ebpf/src/guard.rs`: add `GUARDED_BPF` to the `crate::maps` import and `bpf_guard_key, BPF_CMD_MAP_FD_HOOK, BPF_CMD_PROG_FD_HOOK, BPF_KIND_LINK, BPF_KIND_MAP, BPF_KIND_PROG` to the `sentinel_common::wire` import. Replace the `/// \`enum bpf_cmd\`: BPF_PROG_LOAD.` constant and `bpf_refusal` (both from Task 5) with:

```rust
/// `enum bpf_cmd` values the self-guard reads.
pub const BPF_PROG_LOAD: u32 = 5;
pub const BPF_OBJ_GET: u32 = 7;
pub const BPF_PROG_GET_FD_BY_ID: u32 = 13;
pub const BPF_MAP_GET_FD_BY_ID: u32 = 14;
pub const BPF_LINK_GET_FD_BY_ID: u32 = 30;

/// Is this one of Sentinel's objects (S5 §1.2)?
#[inline(always)]
pub fn bpf_guarded(kind: u32, id: u32) -> bool {
    unsafe { GUARDED_BPF.get(&bpf_guard_key(kind, id)).is_some() }
}

/// Whether the self-guard refuses this `bpf()` command, and why. `id` is the
/// object a `*_GET_FD_BY_ID` asks for. Decided before any event is built, so
/// a full ring cannot turn it into an allow.
pub fn bpf_refusal(cmd: u32, prog_type: u32, id: u32) -> Option<GuardReason> {
    if !selfguard_on() || exempt() {
        return None;
    }
    match cmd {
        BPF_PROG_LOAD if is_hostile_prog_type(prog_type) => Some(GuardReason::BpfLoad),
        // Nothing but PID 1 and the daemon needs to open a pin, and a pinned
        // link reaches no LSM hook of its own: refuse every BPF_OBJ_GET.
        BPF_OBJ_GET => Some(GuardReason::BpfFd),
        BPF_MAP_GET_FD_BY_ID if bpf_guarded(BPF_KIND_MAP, id) => Some(GuardReason::BpfFd),
        BPF_PROG_GET_FD_BY_ID if bpf_guarded(BPF_KIND_PROG, id) => Some(GuardReason::BpfFd),
        BPF_LINK_GET_FD_BY_ID if bpf_guarded(BPF_KIND_LINK, id) => Some(GuardReason::BpfFd),
        _ => None,
    }
}

/// Refuse an fd to one of Sentinel's objects from a backstop hook, reported
/// as a Bpf event naming the object.
pub unsafe fn refuse_bpf(cmd: u32, id: u32) -> i32 {
    if let Some(mut e) = emit::reserve() {
        let p = e.as_mut_ptr();
        match facts_kern::fill_header(p, EventKind::Bpf as u8) {
            Some(core) => {
                facts_kern::set_uid_facts(p, core.uid);
                (*p).payload.bpf.cmd = cmd;
                (*p).payload.bpf.prog_type = 0;
                (*p).payload.bpf.id = id;
                (*p).payload.bpf._pad = 0;
                mark_refused(p, GuardReason::BpfFd);
                e.submit(0);
            }
            None => e.discard(0),
        }
    }
    -1 // -EPERM
}

/// bpf_map(map, fmode, ret@2): every new fd to a map passes here, whatever
/// made it — a backstop behind security_bpf's refusals (S5 §1.2).
#[lsm(hook = "bpf_map")]
pub fn guard_bpf_map(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(2);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() || exempt() {
            return 0;
        }
        match shim::bpf_map_id(ctx.arg(0)) {
            Some(id) if bpf_guarded(BPF_KIND_MAP, id) => refuse_bpf(BPF_CMD_MAP_FD_HOOK, id),
            _ => 0,
        }
    }
}

/// bpf_prog(prog, ret@1): the same for every new fd to a program.
#[lsm(hook = "bpf_prog")]
pub fn guard_bpf_prog(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(1);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() || exempt() {
            return 0;
        }
        match shim::bpf_prog_id(ctx.arg(0)) {
            Some(id) if bpf_guarded(BPF_KIND_PROG, id) => refuse_bpf(BPF_CMD_PROG_FD_HOOK, id),
            _ => 0,
        }
    }
}

/// sb_umount(mnt, flags, ret@2): the bpffs holding Sentinel's pins stays
/// mounted for everyone but PID 1 (shutdown). Unmounting it drops every pin,
/// and with them every link the daemon does not hold (S5 §1.2). Matched by
/// the superblock's device, so an unrelated bpffs can still be unmounted.
#[lsm(hook = "sb_umount")]
pub fn guard_umount(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(2);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() || current_tgid() == 1 {
            return 0;
        }
        let want = CONFIG.get(0).map(|c| c.bpffs_dev).unwrap_or(0);
        match shim::mnt_sb_dev(ctx.arg(0)) {
            Some(dev) if want != 0 && dev == want => refuse(GuardReason::Umount),
            _ => 0,
        }
    }
}
```

In `sentinel/crates/sentinel-ebpf/src/observe.rs` `try_bpf`, replace `let refusal = crate::guard::bpf_refusal(cmd, prog_type);` with:

```rust
    let id = if matches!(
        cmd,
        crate::guard::BPF_PROG_GET_FD_BY_ID
            | crate::guard::BPF_MAP_GET_FD_BY_ID
            | crate::guard::BPF_LINK_GET_FD_BY_ID
    ) {
        // start_id/prog_id/map_id/link_id share offset 0 of the kernel's own
        // copy of bpf_attr (UAPI): no user-memory race.
        aya_ebpf::helpers::bpf_probe_read_kernel(attr as *const u32).unwrap_or(0)
    } else {
        0
    };
    let refusal = crate::guard::bpf_refusal(cmd, prog_type, id);
```

and after `(*p).payload.bpf.prog_type = prog_type;` add:

```rust
            (*p).payload.bpf.id = id;
            (*p).payload.bpf._pad = 0;
```

**If spike row e failed:** when `cmd30` was "NOT SEEN" by `security_bpf`, make the `BPF_LINK_GET_FD_BY_ID` arm unconditional (`BPF_LINK_GET_FD_BY_ID => Some(GuardReason::BpfFd),`). When `sb_umount`'s `s_dev` differed from `statx`, compare the filesystem type instead: add `int shim_mnt_sb_magic(const void *vfsmnt, unsigned long *magic) { const struct vfsmount *m = vfsmnt; return BPF_CORE_READ_INTO(magic, m, mnt_sb, s_magic); }` to `core.c` with its Rust wrapper `mnt_sb_magic(vfsmnt) -> Option<u64>`, and in `guard_umount` refuse when `shim::mnt_sb_magic(ctx.arg(0)) == Some(0xcafe4a11)` (BPF_FS_MAGIC) instead of the `bpffs_dev` test.

- [x] **Step 6: `kernel_dev_of`**

In `sentinel/crates/sentinel-sys/src/fileid.rs`, delete the `#[allow(dead_code)]` line and its comment above `cpath`, and add:

```rust
/// The kernel's `s_dev` encoding (`MKDEV(major, minor)`) of the device
/// `path`'s filesystem reports: what `sb_umount` sees as `mnt->mnt_sb->s_dev`.
pub fn kernel_dev_of(path: &Path) -> io::Result<u32> {
    let c = cpath(path)?;
    let sx = statx_at(libc::AT_FDCWD, &c, 0, libc::STATX_BASIC_STATS)?;
    Ok(FileId::kernel_dev(sx.stx_dev_major, sx.stx_dev_minor) as u32)
}
```

- [x] **Step 7: The loader holds its links and fills `GUARDED_BPF`**

In `sentinel/crates/sentineld/src/loader.rs`:

`MAP_NAMES` becomes `[&str; 16]` with `"GUARDED_BPF"` appended. In `LSM_PROGRAMS` (now `[(&str, &str); 23]`), insert before `("bpf", "bpf"),`:

```rust
    ("guard_bpf_map", "bpf_map"),
    ("guard_bpf_prog", "bpf_prog"),
    ("guard_umount", "sb_umount"),
```

and in `PINNED_LINKS` (now `[&str; 26]`), insert `"guard_bpf_map", "guard_bpf_prog", "guard_umount",` before `"bpf",`.

Add an error-chain helper after `ke` — aya puts the errno in the error's source, which `Display` alone drops:

```rust
/// An error and its causes on one line: aya's `SyscallError` keeps the errno
/// ("Operation not permitted") in its source.
fn chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        s.push_str(": ");
        s.push_str(&c.to_string());
        cur = c.source();
    }
    s
}
```

and in `pinned_map` use it for both errors:

```rust
fn pinned_map(name: &str) -> Result<aya::maps::Map, KernelError> {
    let data = aya::maps::MapData::from_pin(map_pin_path(name))
        .map_err(|e| KernelError(format!("pinned {name}: {}", chain(&e))))?;
    aya::maps::Map::from_map_data(data)
        .map_err(|e| KernelError(format!("pinned {name}: {}", chain(&e))))
}
```

(and the same `chain(&e)` in Task 5's `MapData::from_pin(map_pin_path("TRUST"))` error).

Add the field to `RealKernel`:

```rust
    /// Every attached link, held for the daemon's lifetime: if a pin is
    /// removed or bpffs goes away, the programs stay attached while the
    /// daemon runs (S5 §1.2).
    links: Vec<aya::programs::links::FdLink>,
```

Replace `pin_link` with:

```rust
/// Pin one link (an existing pin is left in place) and hand the link back,
/// so the daemon holds it as well.
fn pin_link(
    link: aya::programs::links::FdLink,
    name: &str,
) -> Result<aya::programs::links::FdLink, KernelError> {
    let path = link_pin_path(name);
    if path.exists() {
        return Ok(link);
    }
    link.pin(&path)
        .map(aya::programs::links::FdLink::from)
        .map_err(|e| KernelError(format!("cannot pin link {name}: {e}")))
}
```

In `load`'s fresh path, declare `let mut links = Vec::new();` before `// 5. Attach.` and change each of the three `pin_link(link.into(), …)?;` calls to `links.push(pin_link(link.into(), …)?);`. Replace the final `Ok(RealKernel { … })` with:

```rust
        let mut k = RealKernel {
            bpf,
            mode,
            attached,
            ring: Some(ring),
            reused_pins: false,
            _instance_lock: lock,
            links,
        };
        k.guard_own_objects()?;
        Ok(k)
```

In the reuse path, before `let mut k = RealKernel {`, hold every pinned link:

```rust
            let mut links = Vec::with_capacity(PINNED_LINKS.len());
            for name in PINNED_LINKS {
                let l = aya::programs::links::PinnedLink::from_pin(link_pin_path(name))
                    .map_err(|e| KernelError(format!("pinned link {name}: {}", chain(&e))))?;
                links.push(aya::programs::links::FdLink::from(l));
            }
```

add `links,` to that `RealKernel { … }` literal, and after `k.attach_memfd()?;` add `k.guard_own_objects()?;`.

Move the `let cfg = …;` statement (Task 5 left `let exe = …;` above it — leave that in place) to directly after the `for sub in ["maps", "links"] { … }` loop, and set the new field there:

```rust
        let bpffs_dev = sentinel_sys::fileid::kernel_dev_of(Path::new(PIN_ROOT))
            .map_err(|e| KernelError(format!("statx {PIN_ROOT}: {e}")))?;
```

with `bpffs_dev,` replacing `_reserved: 0,` in the `KConfig` literal.

Add the guard functions (after `reseed_guarded`):

```rust
/// `GUARDED_BPF` keys for Sentinel's maps, programs and links (S5 §1.2),
/// sorted and without duplicates; an error when they would not fit.
pub fn guard_keys(maps: &[u32], progs: &[u32], links: &[u32]) -> Result<Vec<u64>, KernelError> {
    use sentinel_common::wire::{
        bpf_guard_key, BPF_KIND_LINK, BPF_KIND_MAP, BPF_KIND_PROG, MAX_GUARDED_BPF,
    };
    let mut keys: Vec<u64> = maps
        .iter()
        .map(|&i| bpf_guard_key(BPF_KIND_MAP, i))
        .chain(progs.iter().map(|&i| bpf_guard_key(BPF_KIND_PROG, i)))
        .chain(links.iter().map(|&i| bpf_guard_key(BPF_KIND_LINK, i)))
        .collect();
    keys.sort_unstable();
    keys.dedup();
    if keys.len() > MAX_GUARDED_BPF {
        return ke(format!(
            "{} BPF objects to guard exceed GUARDED_BPF's {MAX_GUARDED_BPF}",
            keys.len()
        ));
    }
    Ok(keys)
}

/// Replace the contents of `GUARDED_BPF` with `keys`.
fn reseed_bpf<T: std::borrow::BorrowMut<aya::maps::MapData>>(
    m: &mut aya::maps::HashMap<T, u64, u8>,
    keys: &[u64],
) -> Result<(), KernelError> {
    let stale: Vec<u64> = m.keys().filter_map(Result::ok).collect();
    for k in stale {
        m.remove(&k)
            .map_err(|e| KernelError(format!("GUARDED_BPF: clear: {e}")))?;
    }
    for k in keys {
        m.insert(k, 1u8, 0)
            .map_err(|e| KernelError(format!("GUARDED_BPF: {e}")))?;
    }
    Ok(())
}
```

and, in `impl RealKernel`:

```rust
    /// Fill `GUARDED_BPF` with this instance's maps (every pin), the links it
    /// holds and their programs, and the memfd program (S5 §1.2). What a
    /// previous instance left is dropped. The ids are printed, so an
    /// operator (and the VM scenarios) can see what is guarded.
    fn guard_own_objects(&mut self) -> Result<(), KernelError> {
        let mut maps = Vec::with_capacity(MAP_NAMES.len());
        for name in MAP_NAMES {
            let info = aya::maps::MapInfo::from_pin(map_pin_path(name))
                .map_err(|e| KernelError(format!("map {name}: {}", chain(&e))))?;
            maps.push(info.id());
        }
        let (mut progs, mut links) = (Vec::new(), Vec::new());
        for l in &self.links {
            let info = l
                .info()
                .map_err(|e| KernelError(format!("link info: {}", chain(&e))))?;
            links.push(info.id());
            progs.push(info.program_id());
        }
        // memfd attaches through a perf event: no FdLink, but a program.
        if let Some(Ok(info)) = self.bpf.program("memfd").map(|p| p.info()) {
            progs.push(info.id());
        }
        let keys = guard_keys(&maps, &progs, &links)?;
        if self.reused_pins {
            let mut m = pinned_hash::<u64, u8>("GUARDED_BPF")?;
            reseed_bpf(&mut m, &keys)?;
        } else {
            let mut m = hash_map::<u64, u8>(&mut self.bpf, "GUARDED_BPF")?;
            reseed_bpf(&mut m, &keys)?;
        }
        let list = |v: &[u32]| v.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
        eprintln!(
            "sentineld: guarding BPF objects: maps {} programs {} links {}",
            list(&maps),
            list(&progs),
            list(&links)
        );
        Ok(())
    }
```

In `sentinel/crates/sentineld/src/resolve.rs`, replace the `EventKind::Bpf` arm with:

```rust
            EventKind::Bpf => {
                // SAFETY: the kernel wrote the bpf variant for this kind.
                let b = unsafe { ev.payload.bpf };
                detail["cmd"] = b.cmd.into();
                detail["prog_type"] = b.prog_type.into();
                // S5 §1.2: the object a *_GET_FD_BY_ID (13, 14, 30) or a
                // backstop hook asked for.
                if matches!(
                    b.cmd,
                    13 | 14
                        | 30
                        | sentinel_common::wire::BPF_CMD_MAP_FD_HOOK
                        | sentinel_common::wire::BPF_CMD_PROG_FD_HOOK
                ) {
                    detail["id"] = b.id.into();
                }
            }
```

- [x] **Step 8: The loadtest follows the ABI**

In `sentinel/crates/ebpf-loadtest/src/main.rs`: `MAP_NAMES` becomes `[&str; 16]` with `"GUARDED_BPF"` appended; in the three `KConfig` literals replace `_reserved: 0,` with `bpffs_dev: 0,`; in `event_json`'s Bpf branch print the id:

```rust
        format!(
            ",\"bpf_cmd\":{},\"prog_type\":{},\"bpf_id\":{}",
            b.cmd, b.prog_type, b.id
        )
```

(`guard_bpf.sh` greps `"bpf_cmd":5,"prog_type":2`, which this keeps.)

- [x] **Step 9: Run the unit tests and the suite**

Run: `cd sentinel && cargo test -p sentinel-common -p sentinel-sys -p sentineld && cd .. && make sentinel-check`
Expected: PASS.

- [x] **Step 10: Run the VM suite**

Run: `cd sentinel && cargo run -q -p xtask -- vmtest all`
Expected: `32/32 scenarios passed`, with `guard_bpf_fd: PASS` and `restart_trusted: PASS` (now also asserting the impostor's refusal). `daemon`, `apply_generation` and `lockdown_report` restart or reuse pins and must stay green: the daemon is trusted, so its own `BPF_OBJ_GET`s pass.

- [x] **Step 11: Document and commit**

Add to `sentinel/tests/vm/README.md`'s table:

```markdown
| `guard_bpf_fd` | With every guard on, root is refused an fd to Sentinel's maps, programs and links by id, any `BPF_OBJ_GET`, a kprobe load and unmounting bpffs (plain and lazy), each a critical `self-guard` alert; a map of its own and a socket filter are allowed. |
```

and extend the `restart_trusted` row with: ` A copy of the binary (another inode) is refused the pins.`

```bash
git add sentinel/crates/sentinel-common/src/wire.rs sentinel/crates/sentinel-ebpf \
  sentinel/crates/sentinel-sys/src/fileid.rs sentinel/crates/sentineld/src/loader.rs \
  sentinel/crates/sentineld/src/resolve.rs sentinel/crates/ebpf-loadtest/src/main.rs \
  sentinel/tests/vm/payloads/bpf_ops.c sentinel/tests/vm/scenarios/guard_bpf_fd.sh \
  sentinel/tests/vm/scenarios/restart_trusted.sh sentinel/tests/vm/README.md
git commit -F - <<'MSG'
feat(sentinel): guard Sentinel's BPF objects and its bpffs (S5 §1.2)

security_bpf refuses untrusted callers *_GET_FD_BY_ID for GUARDED_BPF ids and
every BPF_OBJ_GET; bpf_map/bpf_prog refuse fds to guarded objects as a
backstop; sb_umount of the pins' bpffs is refused to all but PID 1; the
daemon holds every link fd. VM: guard_bpf_fd, and restart_trusted's impostor.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 8: `bpf_loaders` — the loader mark

**Files:**
- Create: `sentinel/tests/vm/scenarios/bpf_loaders.sh`
- Modify: `sentinel/crates/sentinel-common/src/wire.rs` (`MAX_BPF_LOADERS`)
- Modify: `sentinel/crates/sentinel-rules/src/config.rs:100-118` (`validate`), `sentinel/crates/sentinel-rules/tests/config.rs`
- Modify: `sentinel/crates/sentinel-ebpf/src/{maps.rs,guard.rs}`
- Modify: `sentinel/crates/sentineld/src/loader.rs` (`load` signature, `BPF_LOADERS`), `sentinel/crates/sentineld/src/main.rs:110-121`
- Modify: `sentinel/crates/ebpf-loadtest/src/main.rs` (`MAP_NAMES`), `sentinel/tests/vm/README.md`

Spec §1.3 (closing G-new-2). `[sentinel] bpf_loaders` is parsed (`config.rs:17`) and diffed (`diff.rs:130`) but nothing consumes it. Each listed executable's `FileId` goes into `BPF_LOADERS`; `exec_commit` gives a matching image `MARK_LOADER`; the `bpf` guard lets a loader-marked process load kprobe, tracepoint, perf_event and raw_tracepoint programs only. A loader never gets fds to Sentinel's objects: it is not `MARK_DAEMON`, so Task 7's refusals apply to it unchanged. The manifest needs no new wiring: `aios-manifest` validates the section through `sentinel_rules::config::validate` (§17.10) and the renderer serialises the field the daemon now reads.

- [x] **Step 1: Write the failing scenario**

Create `sentinel/tests/vm/scenarios/bpf_loaders.sh`:

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §1.3: an executable listed in
# [sentinel] bpf_loaders may load kprobe, tracepoint, raw tracepoint and perf
# event programs, but not tracing (fentry), lsm or ext, and never gets an fd
# to Sentinel's objects. A copy of it at another inode is not listed and
# loads nothing. The old code ignored bpf_loaders: the listed loader's kprobe
# load was refused.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/bl
mkdir -p $D/rules $D/alerts
cat >$D/rules/min.toml <<'TOML'
[[rule]]
id       = "module-load"
desc     = "a kernel module was loaded"
on       = "module"
severity = "medium"
action   = "alert"
match    = { any = true }
TOML
CC=$(command -v cc || command -v clang)
"$CC" -o $D/loader tests/vm/payloads/bpf_ops.c
cp $D/loader $D/other
printf 'bpf_loaders = ["%s"]\n' "$D/loader" >$D/sentinel.toml

./target/debug/sentineld --config $D/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock --state $D/state >$D/out 2>$D/err &
i=0
until grep -qF "sentineld: ready" $D/err 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: never became ready"; cat $D/err; exit 1; }
    sleep 0.2
done
grep -qF "bpf loader $D/loader" $D/err || { echo "ASSERT FAIL: the loader was not recorded"; cat $D/err; exit 1; }
MAP=$(sed -n 's/.*guarding BPF objects: maps \([0-9]*\).*/\1/p' $D/err)

expect() { # want desc cmd...
    want=$1
    desc=$2
    shift 2
    out=$(timeout 10 "$@" 2>&1) || true
    [ "$out" = "$want" ] || { echo "ASSERT FAIL: $desc: got '$out', want '$want'"; exit 1; }
    echo "$desc: $out"
}
expect ok "listed loader: kprobe" $D/loader prog kprobe
expect ok "listed loader: tracepoint" $D/loader prog tracepoint
expect ok "listed loader: raw tracepoint" $D/loader prog raw_tp
expect ok "listed loader: perf event" $D/loader prog perf_event
expect errno=1 "listed loader: tracing (fentry)" $D/loader prog tracing
expect errno=1 "listed loader: lsm" $D/loader prog lsm
expect errno=1 "listed loader: ext" $D/loader prog ext
expect errno=1 "listed loader: a Sentinel map by id" $D/loader map-id "$MAP"
expect errno=1 "listed loader: a pin" $D/loader obj-get /sys/fs/bpf/aios-sentinel/maps/CONFIG
expect errno=1 "unlisted copy: kprobe" $D/other prog kprobe
expect errno=1 "unlisted copy: tracing" $D/other prog tracing
echo "bpf_loaders: PASS"
```

Run: `cd sentinel && cargo run -q -p xtask -- vmtest bpf_loaders`
Expected: FAIL with `ASSERT FAIL: the loader was not recorded` (nothing reads `bpf_loaders`).

- [x] **Step 2: Write the failing unit tests**

Append to `sentinel/crates/sentinel-rules/tests/config.rs`:

```rust
#[test]
fn bpf_loaders_are_absolute_distinct_and_few() {
    let with = |l: Vec<String>| SentinelConfig {
        bpf_loaders: l,
        ..Default::default()
    };
    assert!(validate(&with(vec!["/usr/bin/bpftool".into()])).is_empty());
    assert!(validate(&with(vec!["bpftool".into()]))
        .iter()
        .any(|m| m.contains("bpf_loaders") && m.contains("absolute")));
    assert!(
        validate(&with(vec!["/usr/bin/bpftool".into(), "/usr/bin/bpftool".into()]))
            .iter()
            .any(|m| m.contains("twice"))
    );
    let many = (0..17).map(|i| format!("/usr/bin/l{i}")).collect();
    assert!(validate(&with(many)).iter().any(|m| m.contains("at most 16")));
}
```

In `sentinel/crates/sentineld/src/loader.rs` `tests`, change the counts in `the_trust_maps_and_links_are_pinned` to `MAP_NAMES.len() == 17` and add:

```rust
    #[test]
    fn the_loader_list_is_a_pinned_map() {
        assert!(MAP_NAMES.contains(&"BPF_LOADERS"));
    }
```

Run: `cd sentinel && cargo test -p sentinel-rules --test config && cargo test -p sentineld loader::tests`
Expected: FAIL — `validate` accepts `"bpftool"`; `MAP_NAMES` has no `BPF_LOADERS`.

- [x] **Step 3: Validation**

In `sentinel/crates/sentinel-common/src/wire.rs`, after `MAX_GUARDED_BPF`, add:

```rust
/// Capacity of `BPF_LOADERS` (`[sentinel] bpf_loaders`, S5 §1.3).
pub const MAX_BPF_LOADERS: usize = 16;
```

In `sentinel/crates/sentinel-rules/src/config.rs`, add `use sentinel_common::wire::MAX_BPF_LOADERS;` to the imports, and in `validate`, after the `never_act_on` loop:

```rust
    // bpf_loaders (S5 §1.3): executables, matched by their file identity.
    if c.bpf_loaders.len() > MAX_BPF_LOADERS {
        e.push(format!(
            "bpf_loaders: at most {MAX_BPF_LOADERS} executables, got {}",
            c.bpf_loaders.len()
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for l in &c.bpf_loaders {
        if !l.starts_with('/') {
            e.push(format!("bpf_loaders: {l:?} must be an absolute path"));
        }
        if !seen.insert(l.as_str()) {
            e.push(format!("bpf_loaders: {l:?} is listed twice"));
        }
    }
```

- [x] **Step 4: The kernel side**

In `sentinel/crates/sentinel-ebpf/src/maps.rs`, add `MAX_BPF_LOADERS` to the wire import and append:

```rust
/// `[sentinel] bpf_loaders` by FileId: exec commit gives a matching image
/// `MARK_LOADER` (S5 §1.3).
#[map]
pub static BPF_LOADERS: HashMap<FileId, u8> = HashMap::with_max_entries(MAX_BPF_LOADERS as u32, 0);
```

In `sentinel/crates/sentinel-ebpf/src/guard.rs`, add `BPF_LOADERS` to the `crate::maps` import and `MARK_LOADER` to the wire import. In `marks_for`, before `m` is returned, add:

```rust
    if unsafe { BPF_LOADERS.get(id) }.is_some() {
        m |= MARK_LOADER;
    }
```

After `is_hostile_prog_type`, add:

```rust
/// What a `bpf_loaders` executable may load (S5 §1.3): kprobe, tracepoint,
/// perf event and raw tracepoint programs. Never tracing (fentry, fexit and
/// fmod_ret can override Sentinel's verdicts), LSM, extension, or writable
/// raw tracepoints.
pub fn is_loader_prog_type(t: u32) -> bool {
    matches!(t, 2 | 5 | 7 | 17)
}
```

and in `bpf_refusal` replace the `BPF_PROG_LOAD` arm with:

```rust
        BPF_PROG_LOAD
            if is_hostile_prog_type(prog_type)
                && !(current_marks() & MARK_LOADER != 0 && is_loader_prog_type(prog_type)) =>
        {
            Some(GuardReason::BpfLoad)
        }
```

- [x] **Step 5: The daemon fills `BPF_LOADERS`**

In `sentinel/crates/sentineld/src/loader.rs`, `MAP_NAMES` becomes `[&str; 17]` with `"BPF_LOADERS"` appended. Add after `reseed_bpf`:

```rust
/// `BPF_LOADERS` from `[sentinel] bpf_loaders` (S5 §1.3): each path's
/// FileId. A path that does not exist (yet) is skipped with a warning; the
/// map is cleared first, so a restart drops loaders the config no longer
/// lists.
fn reseed_loaders<T: std::borrow::BorrowMut<aya::maps::MapData>>(
    m: &mut aya::maps::HashMap<T, PodFileId, u8>,
    loaders: &[PathBuf],
) -> Result<(), KernelError> {
    let stale: Vec<PodFileId> = m.keys().filter_map(Result::ok).collect();
    for k in stale {
        m.remove(&k)
            .map_err(|e| KernelError(format!("BPF_LOADERS: clear: {e}")))?;
    }
    for p in loaders {
        match sentinel_sys::fileid::of_path(p) {
            Ok(id) => {
                m.insert(PodFileId(id), 1u8, 0)
                    .map_err(|e| KernelError(format!("BPF_LOADERS: {}: {e}", p.display())))?;
                eprintln!("sentineld: bpf loader {} ({id:?})", p.display());
            }
            Err(e) => eprintln!("sentineld: bpf loader {} skipped: {e}", p.display()),
        }
    }
    Ok(())
}
```

Change `RealKernel::load`'s signature to take the list (and its doc to mention it):

```rust
    /// Load, configure, attach and pin. `enforce` and `selfguard` set the
    /// `CONFIG` flags; `guarded` seeds the file guard (spec §8.2);
    /// `loaders` fills `BPF_LOADERS` (S5 §1.3).
    pub fn load(
        lockdown_after_ns: u64,
        enforce: bool,
        selfguard: bool,
        tables: &sentinel_rules::compile::Tables,
        guarded: &[PathBuf],
        loaders: &[PathBuf],
    ) -> Result<RealKernel, KernelError> {
```

In the fresh path, after `seed_guarded_dirs(&mut bpf, guarded)?;`, add:

```rust
        // 3b. bpf_loaders (S5 §1.3).
        {
            let mut m = hash_map::<PodFileId, u8>(&mut bpf, "BPF_LOADERS")?;
            reseed_loaders(&mut m, loaders)?;
        }
```

In the reuse path, after `k.seed_guarded(guarded)?;`, add:

```rust
            {
                let mut m = pinned_hash::<PodFileId, u8>("BPF_LOADERS")?;
                reseed_loaders(&mut m, loaders)?;
            }
```

In `sentinel/crates/sentineld/src/main.rs`, pass the config's list:

```rust
    let loaders: Vec<PathBuf> = config.bpf_loaders.iter().map(PathBuf::from).collect();
    let mut real = RealKernel::load(
        lockdown_after_ns,
        !cli.no_enforce,
        !cli.no_selfguard,
        &rules.tables,
        &guarded,
        &loaders,
    )
    .map_err(|e| anyhow::anyhow!("cannot start the kernel side: {e}"))?;
```

In `sentinel/crates/ebpf-loadtest/src/main.rs`, `MAP_NAMES` becomes `[&str; 17]` with `"BPF_LOADERS"` appended.

- [x] **Step 6: Run the tests and the suite**

Run: `cd sentinel && cargo test -p sentinel-rules -p sentineld && cd .. && make sentinel-check && (cd aios-cli && cargo test -p aios-manifest)`
Expected: PASS. `aios-manifest` now reports an invalid `bpf_loaders` entry at plan time, through the same `validate`.

- [x] **Step 7: Run the VM suite**

Run: `cd sentinel && cargo run -q -p xtask -- vmtest all`
Expected: `33/33 scenarios passed`, `bpf_loaders: PASS` among them.

- [x] **Step 8: Document and commit**

Add to `sentinel/tests/vm/README.md`'s table:

```markdown
| `bpf_loaders` | A `bpf_loaders` executable loads kprobe, tracepoint, raw tracepoint and perf event programs but not tracing, lsm or ext, and gets no fd to Sentinel's objects; an unlisted copy of it loads nothing. |
```

```bash
git add sentinel/crates/sentinel-common/src/wire.rs sentinel/crates/sentinel-rules \
  sentinel/crates/sentinel-ebpf sentinel/crates/sentineld/src/loader.rs \
  sentinel/crates/sentineld/src/main.rs sentinel/crates/ebpf-loadtest/src/main.rs \
  sentinel/tests/vm/scenarios/bpf_loaders.sh sentinel/tests/vm/README.md
git commit -F - <<'MSG'
feat(sentinel): bpf_loaders get a loader mark for kprobe/tracepoint/perf/raw_tp only (S5 §1.3)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 9: The alert store works through a held directory fd

**Files:**
- Create: `sentinel/crates/sentinel-sys/src/dirfd.rs`
- Modify: `sentinel/crates/sentinel-sys/src/lib.rs`, `sentinel/crates/sentineld/src/alert.rs:125-456`
- Test: `dirfd.rs`, `alert.rs` (`tests`)

Spec §1.4: "the daemon does all its file I/O through the directory fds it holds (`openat`), so a mount over a guarded directory or one of its ancestors cannot redirect its writes". The store is the only writer in a guarded directory (contract reference). Every path operation becomes an `*at` call on an fd opened once in `Store::open`; names are plain file names, opened with `O_NOFOLLOW`. Pure user space, so it lands before the kernel change of Task 10 and is proven on the host: a test swaps the directory under the store's path, the way a mount would, and the store keeps writing to the original.

- [x] **Step 1: Write the failing tests**

Create `sentinel/crates/sentinel-sys/src/dirfd.rs` with only its tests:

```rust
//! A directory held open by fd, and file operations relative to it.

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn files_are_created_listed_and_renamed_relative_to_the_fd() {
        let d = tempfile::tempdir().unwrap();
        let dir = Dir::open(&d.path().join("store")).unwrap();
        let mut f = dir
            .open_file("a", libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND, 0o644)
            .unwrap();
        writeln!(f, "x").unwrap();
        assert!(dir.exists("a"));
        assert!(!dir.exists("b"));
        dir.rename("a", "b").unwrap();
        let mut names = dir.names().unwrap();
        names.sort();
        assert_eq!(names, vec!["b".to_string()]);
        // twice: names() must not depend on a shared directory offset
        assert_eq!(dir.names().unwrap().len(), 1);
    }

    #[test]
    fn the_fd_keeps_the_directory_when_its_path_is_replaced() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("store");
        let dir = Dir::open(&path).unwrap();
        std::fs::rename(&path, d.path().join("moved")).unwrap();
        std::fs::create_dir(&path).unwrap();
        dir.open_file("x", libc::O_WRONLY | libc::O_CREAT, 0o644).unwrap();
        assert!(d.path().join("moved/x").exists());
        assert!(!path.join("x").exists());
    }

    #[test]
    fn a_symlink_is_not_followed() {
        let d = tempfile::tempdir().unwrap();
        let dir = Dir::open(&d.path().join("store")).unwrap();
        std::fs::write(d.path().join("outside"), b"").unwrap();
        std::os::unix::fs::symlink(d.path().join("outside"), d.path().join("store/l")).unwrap();
        let e = dir.open_file("l", libc::O_RDONLY, 0).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ELOOP));
    }

    #[test]
    fn only_plain_names_are_accepted() {
        let d = tempfile::tempdir().unwrap();
        let dir = Dir::open(d.path()).unwrap();
        for bad in ["", ".", "..", "a/b", "/etc/passwd"] {
            assert!(dir.open_file(bad, libc::O_RDONLY, 0).is_err(), "{bad:?}");
            assert!(!dir.exists(bad), "{bad:?}");
        }
    }
}
```

Add `pub mod dirfd;` to `sentinel/crates/sentinel-sys/src/lib.rs`.

Append to the `tests` module of `sentinel/crates/sentineld/src/alert.rs`:

```rust
    #[test]
    fn the_store_keeps_writing_where_it_was_opened_when_the_path_is_replaced() {
        let parent = tempfile::tempdir().unwrap();
        let path = parent.path().join("alerts");
        let mut s = Store::open(&path).unwrap();
        s.append(store_alert("A1")).unwrap();
        // Swap the directory under the path, as a mount over it would.
        let moved = parent.path().join("moved");
        std::fs::rename(&path, &moved).unwrap();
        std::fs::create_dir(&path).unwrap();
        s.append(store_alert("A2")).unwrap();
        assert!(!path.join("alerts.jsonl").exists(), "nothing went through the path");
        let text = std::fs::read_to_string(moved.join("alerts.jsonl")).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert_eq!(s.verify().unwrap(), 2);
    }

    #[test]
    fn a_planted_symlink_is_not_followed() {
        let d = tempfile::tempdir().unwrap();
        let store = d.path().join("store");
        std::fs::create_dir(&store).unwrap();
        std::fs::write(d.path().join("outside"), b"").unwrap();
        std::os::unix::fs::symlink(d.path().join("outside"), store.join("alerts.jsonl")).unwrap();
        assert!(Store::open(&store).is_err(), "the store must not read through a symlink");
    }
```

Run: `cd sentinel && cargo test -p sentinel-sys dirfd && cargo test -p sentineld alert::tests`
Expected: FAIL — `dirfd` does not compile (``cannot find type `Dir` ``); the two store tests fail (the store writes through the path, and follows the symlink).

- [x] **Step 2: Implement `Dir`**

Put this above the `tests` module in `sentinel/crates/sentinel-sys/src/dirfd.rs`:

```rust
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

/// A directory held open. Every operation resolves its name relative to the
/// fd, so a mount over the directory's path, or over any ancestor, cannot
/// redirect it (S5 §1.4). Names are plain file names; symlinks are not
/// followed.
#[derive(Debug)]
pub struct Dir {
    fd: OwnedFd,
    path: PathBuf,
}

/// A name directly in the directory: no `/`, not `.` or `..`.
fn plain_name(name: &str) -> io::Result<CString> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name:?} is not a plain file name"),
        ));
    }
    CString::new(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))
}

impl Dir {
    /// Create `path` if missing, and open it.
    pub fn open(path: &Path) -> io::Result<Dir> {
        std::fs::create_dir_all(path)?;
        let c = crate::fileid::cpath(path)?;
        // SAFETY: a NUL-terminated path and plain flags; returns a new fd or -1.
        let fd = unsafe {
            libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC)
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Dir {
            // SAFETY: the kernel just returned this fd; nothing else owns it.
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            path: path.to_path_buf(),
        })
    }

    /// The path the directory was opened at — for messages only; nothing is
    /// resolved through it.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `path/name`, for messages.
    pub fn display_of(&self, name: &str) -> String {
        self.path.join(name).display().to_string()
    }

    /// `openat` a file in the directory (`O_CLOEXEC | O_NOFOLLOW` added).
    pub fn open_file(&self, name: &str, flags: libc::c_int, mode: libc::mode_t) -> io::Result<File> {
        let c = plain_name(name)?;
        // SAFETY: a valid dirfd and NUL-terminated name; returns a new fd or -1.
        let fd = unsafe {
            libc::openat(
                self.fd.as_raw_fd(),
                c.as_ptr(),
                flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                mode as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the kernel just returned this fd; nothing else owns it.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    /// Whether `name` exists in the directory (a symlink counts as itself).
    pub fn exists(&self, name: &str) -> bool {
        let Ok(c) = plain_name(name) else {
            return false;
        };
        // SAFETY: fstatat writes only into `st`, a zeroed plain C struct.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        unsafe {
            libc::fstatat(
                self.fd.as_raw_fd(),
                c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            ) == 0
        }
    }

    /// `renameat` within the directory.
    pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let (f, t) = (plain_name(from)?, plain_name(to)?);
        let dfd = self.fd.as_raw_fd();
        // SAFETY: valid dirfds and NUL-terminated names.
        if unsafe { libc::renameat(dfd, f.as_ptr(), dfd, t.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The names in the directory, without `.` and `..`.
    pub fn names(&self) -> io::Result<Vec<String>> {
        // fdopendir takes ownership of its fd, so hand it a duplicate.
        // SAFETY: F_DUPFD_CLOEXEC on a valid fd returns a new fd or -1.
        let dup = unsafe { libc::fcntl(self.fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `dup` is a directory fd we own; on success the DIR owns it.
        let dir = unsafe { libc::fdopendir(dup) };
        if dir.is_null() {
            let e = io::Error::last_os_error();
            unsafe { libc::close(dup) };
            return Err(e);
        }
        // The duplicate shares the original's offset: start from the top.
        unsafe { libc::rewinddir(dir) };
        let mut out = Vec::new();
        loop {
            // SAFETY: errno is thread-local; readdir sets it only on error.
            unsafe { *libc::__errno_location() = 0 };
            let ent = unsafe { libc::readdir(dir) };
            if ent.is_null() {
                let e = io::Error::last_os_error();
                unsafe { libc::closedir(dir) };
                if e.raw_os_error().unwrap_or(0) != 0 {
                    return Err(e);
                }
                return Ok(out);
            }
            // SAFETY: d_name is NUL-terminated within the entry.
            let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            if name != "." && name != ".." {
                out.push(name);
            }
        }
    }
}

impl AsFd for Dir {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}
```

- [x] **Step 3: The store on a `Dir`**

In `sentinel/crates/sentineld/src/alert.rs`, replace the imports at line 125–127 with:

```rust
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;

use sentinel_sys::dirfd::Dir;

/// The live file's name in the store directory.
const LIVE: &str = "alerts.jsonl";
```

and replace `pub struct Store { … }` and the whole `impl Store { … }` (lines 149–456) with:

```rust
/// The hash-chained alert log (spec §9).
#[derive(Debug)]
pub struct Store {
    /// The store directory, held open: every file operation is relative to
    /// this fd, so a mount over the path (or an ancestor) cannot redirect
    /// the store (S5 §1.4).
    dir: Dir,
    last: String,
    /// Bytes after which the live file rotates. Public so tests can shrink it.
    pub rotate_at: u64,
    /// Set by `open` when it dropped an incomplete final record left by a
    /// crash mid-append — a torn write that was never sealed onto the chain
    /// (spec §12: a store problem degrades the store, it does not stop
    /// alerting). `None` means the live file's tail was intact.
    pub recovered_tail: Option<String>,
}

impl Store {
    /// Open (creating the directory if needed) and recover the chain head.
    pub fn open(dir: &Path) -> Result<Store, StoreError> {
        let dir = match Dir::open(dir) {
            Ok(d) => d,
            Err(e) => return err(format!("cannot create {}: {e}", dir.display())),
        };
        let mut s = Store {
            dir,
            last: GENESIS.to_string(),
            rotate_at: ROTATE_AT,
            recovered_tail: None,
        };
        s.last = s.recover_last_hash()?;
        Ok(s)
    }

    /// The hash the next record will chain from.
    pub fn last_hash(&self) -> String {
        self.last.clone()
    }

    /// Recover the chain head without reading the whole log: only the live
    /// file, or — when it is missing or has nothing usable — the newest
    /// rotated file. This bounds the cost of `open` to one file (at most
    /// `rotate_at` bytes) rather than the store's total history (spec §13's
    /// RSS budget; the unit orders `Before=sysinit.target`, so `open`'s
    /// latency matters). `read_all` and `verify` walk the full chain.
    fn recover_last_hash(&mut self) -> Result<String, StoreError> {
        if self.dir.exists(LIVE) {
            if let Some(h) = self.recover_from_file(LIVE, true)? {
                return Ok(h);
            }
        }
        if let Some((_, name)) = self.rotated()?.into_iter().next_back() {
            if let Some(h) = self.recover_from_file(&name, false)? {
                return Ok(h);
            }
        }
        Ok(GENESIS.to_string())
    }

    /// Read `name` looking only for its last record's hash. A parse failure
    /// on any line other than the final one, or any parse failure at all
    /// when `tolerate_torn_tail` is false (a rotated file: it was only
    /// renamed into place after a complete, synced write), is tampering or
    /// corruption — a hard error.
    ///
    /// A parse failure on the FINAL line when `tolerate_torn_tail` is true
    /// (the live file) is a crash mid-append: that record was never
    /// completed, so nothing was chained from it — dropping it leaves the
    /// chain intact. The file is truncated back to the end of the last
    /// complete line and `recovered_tail` is set.
    fn recover_from_file(
        &mut self,
        name: &str,
        tolerate_torn_tail: bool,
    ) -> Result<Option<String>, StoreError> {
        let shown = self.dir.display_of(name);
        let mut bytes = Vec::new();
        if let Err(e) = self
            .dir
            .open_file(name, libc::O_RDONLY, 0)
            .and_then(|mut f| f.read_to_end(&mut bytes))
        {
            return err(format!("cannot read {shown}: {e}"));
        }
        // Byte ranges of each non-empty line, found by scanning for `\n`
        // directly, so a crash that tears a multi-byte UTF-8 character
        // mid-write is still just a bad final line.
        let mut lines: Vec<(usize, &[u8])> = Vec::new();
        let mut start = 0usize;
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'\n' {
                let line = &bytes[start..i];
                if !line.iter().all(u8::is_ascii_whitespace) {
                    lines.push((start, line));
                }
                start = i + 1;
            }
        }
        if start < bytes.len() {
            let line = &bytes[start..];
            if !line.iter().all(u8::is_ascii_whitespace) {
                lines.push((start, line));
            }
        }

        let last_index = lines.len().saturating_sub(1);
        let mut last_hash: Option<String> = None;
        for (i, &(line_start, line)) in lines.iter().enumerate() {
            match serde_json::from_slice::<Alert>(line) {
                Ok(a) => last_hash = Some(a.hash),
                Err(e) => {
                    if tolerate_torn_tail && i == last_index {
                        let f = match self.dir.open_file(name, libc::O_WRONLY, 0) {
                            Ok(f) => f,
                            Err(e) => {
                                return err(format!(
                                    "cannot open {shown} to drop a torn final record: {e}"
                                ));
                            }
                        };
                        if let Err(e) = f.set_len(line_start as u64) {
                            return err(format!("cannot truncate {shown}: {e}"));
                        }
                        self.recovered_tail = Some(format!(
                            "{shown}: dropped an incomplete final record (line {}): {e}",
                            i + 1
                        ));
                        return Ok(last_hash);
                    }
                    return err(format!("{shown}: line {}: {e}", i + 1));
                }
            }
        }
        Ok(last_hash)
    }

    /// Parsed `alerts.<n>.jsonl` names in the directory, sorted by `n`.
    /// Listing errors are surfaced rather than skipped (skipping would make
    /// `verify` miss a whole file and misreport an I/O problem as a broken
    /// chain).
    fn rotated(&self) -> Result<Vec<(u32, String)>, StoreError> {
        let names = match self.dir.names() {
            Ok(n) => n,
            Err(e) => return err(format!("cannot read {}: {e}", self.dir.path().display())),
        };
        let mut rotated: Vec<(u32, String)> = names
            .into_iter()
            .filter_map(|name| {
                let n = name
                    .strip_prefix("alerts.")
                    .and_then(|r| r.strip_suffix(".jsonl"))
                    .and_then(|n| n.parse::<u32>().ok())?;
                Some((n, name))
            })
            .collect();
        rotated.sort_by_key(|(n, _)| *n);
        Ok(rotated)
    }

    /// The rotated files, oldest first, then the live file.
    fn files(&self) -> Result<Vec<String>, StoreError> {
        let mut out: Vec<String> = self.rotated()?.into_iter().map(|(_, n)| n).collect();
        if self.dir.exists(LIVE) {
            out.push(LIVE.to_string());
        }
        Ok(out)
    }

    /// Every record, oldest first, across rotated files.
    pub fn read_all(&self) -> Result<Vec<Alert>, StoreError> {
        let mut out = Vec::new();
        for name in self.files()? {
            let shown = self.dir.display_of(&name);
            let f = match self.dir.open_file(&name, libc::O_RDONLY, 0) {
                Ok(f) => f,
                Err(e) => return err(format!("cannot read {shown}: {e}")),
            };
            for (i, line) in BufReader::new(f).lines().enumerate() {
                let line = match line {
                    Ok(l) => l,
                    Err(e) => return err(format!("{shown}: line {}: {e}", i + 1)),
                };
                if line.trim().is_empty() {
                    continue;
                }
                match serde_json::from_str::<Alert>(&line) {
                    Ok(a) => out.push(a),
                    Err(e) => return err(format!("{shown}: line {}: {e}", i + 1)),
                }
            }
        }
        Ok(out)
    }

    /// The chain head: the hash of the most recent record, or [`GENESIS`] for
    /// an empty store. This is what the next `append` will seal onto.
    pub fn head(&self) -> &str {
        &self.last
    }

    /// Seal `a` onto the chain, write it, rotate if the live file is now over
    /// the threshold. Returns the record's hash.
    pub fn append(&mut self, mut a: Alert) -> Result<String, StoreError> {
        a.seal(&self.last);
        let line = match serde_json::to_string(&a) {
            Ok(l) => l,
            Err(e) => return err(format!("cannot serialise alert {}: {e}", a.id)),
        };
        let shown = self.dir.display_of(LIVE);
        let mut f: File = match self.dir.open_file(
            LIVE,
            libc::O_WRONLY | libc::O_APPEND | libc::O_CREAT,
            0o666,
        ) {
            Ok(f) => f,
            Err(e) => return err(format!("cannot open {shown}: {e}")),
        };
        if let Err(e) = writeln!(f, "{line}").and_then(|()| f.sync_data()) {
            return err(format!("cannot write {shown}: {e}"));
        }
        self.last = a.hash.clone();
        // Propagated rather than defaulted to 0: defaulting would make
        // `size >= rotate_at` silently and permanently false after one
        // failed `fstat`, disabling rotation with no error for `Status`.
        let size = match f.metadata() {
            Ok(m) => m.len(),
            Err(e) => return err(format!("cannot stat {shown}: {e}")),
        };
        if size >= self.rotate_at {
            self.rotate()?;
        }
        Ok(a.hash)
    }

    /// Rename the live file to the next free `alerts.<n>.jsonl`, `n` one
    /// past the HIGHEST EXISTING rotated file — not the first free slot, so
    /// an admin's deletion of an old file is never mistaken for a broken
    /// chain. The next record keeps chaining from `self.last`.
    fn rotate(&mut self) -> Result<(), StoreError> {
        let next = self
            .rotated()?
            .into_iter()
            .map(|(n, _)| n)
            .max()
            .unwrap_or(0)
            + 1;
        let to = format!("alerts.{next}.jsonl");
        if let Err(e) = self.dir.rename(LIVE, &to) {
            return err(format!(
                "cannot rotate {} to {}: {e}",
                self.dir.display_of(LIVE),
                self.dir.display_of(&to)
            ));
        }
        Ok(())
    }

    /// Walk the whole chain. Returns the number of records, or an error
    /// naming the index of the first bad one.
    ///
    /// Blind spot: deleting a whole suffix of trailing records leaves no
    /// surviving record to show a broken link, so `verify` reports the
    /// shorter chain as intact. The journal and TTY mirror (spec §12) hold an
    /// independent copy of each alert, and the self-guard keeps other
    /// writers out of the store directory.
    pub fn verify(&self) -> Result<usize, StoreError> {
        let all = self.read_all()?;
        let mut prev = GENESIS.to_string();
        for (i, a) in all.iter().enumerate() {
            if a.prev_hash != prev {
                return err(format!(
                    "record {i} ({}) chains from {}, expected {prev}",
                    a.id, a.prev_hash
                ));
            }
            if a.hash != a.compute_hash() {
                return err(format!("record {i} ({}) hash mismatch", a.id));
            }
            prev = a.hash.clone();
        }
        Ok(all.len())
    }
}
```

- [x] **Step 4: Run the tests to verify they pass**

Run: `cd sentinel && cargo test -p sentinel-sys dirfd && cargo test -p sentineld alert::tests`
Expected: PASS — the 4 `dirfd` tests, the 2 new store tests, and every existing store test (rotation, torn tails, verification), which still inspect the files by path from outside.

- [x] **Step 5: Run the suite**

Run: `make sentinel-check`
Expected: PASS.

- [x] **Step 6: Commit**

```bash
git add sentinel/crates/sentinel-sys/src/dirfd.rs sentinel/crates/sentinel-sys/src/lib.rs \
  sentinel/crates/sentineld/src/alert.rs
git commit -F - <<'MSG'
feat(sentineld): the alert store writes through its held directory fd (S5 §1.4)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 10: The file guard keyed by inode storage — hardlinks, bind mounts, mount namespaces

**Files:**
- Create: `sentinel/crates/sentinel-sys/src/marks.rs`, `sentinel/tests/vm/payloads/handle_open.c`, `sentinel/tests/vm/scenarios/{guard_hardlink,guard_bindmount,guard_mountns}.sh`
- Modify: `sentinel/crates/sentinel-common/src/wire.rs` (`GuardKey` and `STATX_MNT_ID` removed, `GM_*` added, `KConfig._pad` → `mnt_ns_inum`)
- Modify: `sentinel/crates/sentinel-sys/{Cargo.toml,src/lib.rs,src/fileid.rs}`
- Modify: `sentinel/crates/sentinel-ebpf/src/{maps.rs,guard.rs,observe.rs,shim.rs}`, `sentinel/crates/sentinel-ebpf/c/{core.c,vmlinux_min.h}`
- Modify: `sentinel/crates/sentineld/src/{loader.rs,alert.rs,main.rs}`
- Modify: `sentinel/crates/ebpf-loadtest/src/main.rs`, `sentinel/tests/vm/README.md`

Spec §1.4, closing the last §17.10 known gap ("the file self-guard is keyed by mount"). Guard marks move from the `(mnt_id, ino)`-keyed `GUARDED_DIRS` hash to the inode-storage map `GUARD_MARKS`, set by the daemon through fd-keyed updates on O_PATH fds it keeps open (so the inodes, and the marks, live as long as it does). Marks: `GM_GUARD` on each guarded directory and on every entry up to two levels below it (pins are `maps/X`, `links/X`), `GM_ANCESTOR` on each ancestor. The path hooks and write-mode `file_open` walk the target and up to seven ancestors with typed CO-RE loads in the C shim; `path_link` checks the source as well as the destination. `sb_mount`/`move_mount` onto a guarded inode (or under one) or a `GM_ANCESTOR` inode raise a critical alert — reported, not refused, and only in the daemon's own mount namespace (every sandboxed systemd service mounts in a private one and cannot reach the daemon). The store marks each live file it creates. Spike row c proved the kernel side; `guard_collision` (S4) must keep passing unchanged.

- [x] **Step 1: Write the probe and the failing scenarios**

Create `sentinel/tests/vm/payloads/handle_open.c`:

```c
/* handle_open PATH MOUNTDIR: open PATH for appending through
 * name_to_handle_at + open_by_handle_at, which walks no path at all.
 * MOUNTDIR is any directory on PATH's filesystem. Prints "ok" or "errno=N". */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	struct file_handle *h;
	int mount_id, mfd, fd;

	if (argc != 3) {
		fprintf(stderr, "usage: handle_open PATH MOUNTDIR\n");
		return 2;
	}
	h = malloc(sizeof(*h) + MAX_HANDLE_SZ);
	if (!h)
		return 2;
	h->handle_bytes = MAX_HANDLE_SZ;
	if (name_to_handle_at(AT_FDCWD, argv[1], h, &mount_id, 0) < 0) {
		printf("errno=%d (name_to_handle_at)\n", errno);
		return 1;
	}
	mfd = open(argv[2], O_RDONLY | O_DIRECTORY);
	if (mfd < 0) {
		printf("errno=%d (open %s)\n", errno, argv[2]);
		return 1;
	}
	fd = open_by_handle_at(mfd, h, O_WRONLY | O_APPEND);
	if (fd < 0) {
		printf("errno=%d\n", errno);
		return 1;
	}
	printf("ok\n");
	return 0;
}
```

The three scenarios share their preamble. Create `sentinel/tests/vm/scenarios/guard_hardlink.sh`:

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §1.4: the file guard is keyed by inode
# storage, so a guarded file is refused however it is reached: through a
# hardlink made before Sentinel started (a marked file in an unguarded
# directory), through open_by_handle_at (no path walk at all); and no new
# hardlink to it can be made (path_link checks the source). Keyed by the
# directory's (mnt_id, ino), the old code refused none of these.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/gh
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts $D/out
cat >$D/rules/min.toml <<'TOML'
[[rule]]
id       = "module-load"
desc     = "a kernel module was loaded"
on       = "module"
severity = "medium"
action   = "alert"
match    = { any = true }
TOML
CC=$(command -v cc || command -v clang)
"$CC" -o $D/handle_open tests/vm/payloads/handle_open.c
: >$D/alerts/alerts.jsonl
ln $D/alerts/alerts.jsonl $D/out/old-link # made before Sentinel starts

./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock --state $D/state >$D/stdout 2>$D/err &
i=0
until grep -qF "sentineld: ready" $D/err 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: never became ready"; cat $D/err; exit 1; }
    sleep 0.2
done

eperm() {
    desc=$1
    shift
    rc=0
    timeout 5 "$@" >/dev/null 2>$D/cmd.err || rc=$?
    if [ "$rc" -eq 0 ] || ! grep -qi "not permitted" $D/cmd.err; then
        echo "ASSERT FAIL: $desc was not refused with EPERM (rc=$rc): $(cat $D/cmd.err)"
        exit 1
    fi
    echo "denied: $desc"
}
allowed() {
    desc=$1
    shift
    rc=0
    timeout 5 "$@" >/dev/null 2>$D/cmd.err || rc=$?
    [ "$rc" -eq 0 ] || { echo "ASSERT FAIL: $desc was refused (rc=$rc): $(cat $D/cmd.err)"; exit 1; }
    echo "allowed: $desc"
}

eperm "append through an old hardlink" sh -c "echo x >> $D/out/old-link"
eperm "truncate through an old hardlink" sh -c ": > $D/out/old-link"
eperm "a new hardlink to a guarded file" ln $D/alerts/alerts.jsonl $D/out/new-link
out=$(timeout 5 $D/handle_open $D/alerts/alerts.jsonl /tmp 2>&1) || true
[ "$out" = "errno=1" ] || { echo "ASSERT FAIL: open_by_handle_at for writing: $out"; exit 1; }
echo "denied: open_by_handle_at for writing"
allowed "read through the old hardlink" cat $D/out/old-link
allowed "an unrelated file beside the old hardlink" sh -c "echo y > $D/out/other"
[ ! -e $D/out/new-link ] || { echo "ASSERT FAIL: the new hardlink exists"; exit 1; }

sleep 1
$CLI verify >$D/verify 2>&1 || { echo "ASSERT FAIL: verify failed"; cat $D/verify; exit 1; }
assert_contains $D/verify "alert chain is intact"
! grep -qx x $D/alerts/alerts.jsonl || { echo "ASSERT FAIL: a tamper line landed"; exit 1; }
$CLI alerts --json >$D/alerts.json 2>&1
n=$(grep -c '"guard": "file"' $D/alerts.json || true)
[ "$n" -ge 4 ] || { echo "ASSERT FAIL: want 4 file-guard alerts, got $n"; cat $D/alerts.json; exit 1; }
echo "guard_hardlink: PASS"
```

Create `sentinel/tests/vm/scenarios/guard_bindmount.sh` — the same preamble (everything up to and including the `allowed()` function, with `D=/tmp/gb`, `mkdir -p $D/rules $D/alerts $D/view`, keeping `: >$D/alerts/alerts.jsonl` so the file exists before the daemon does, and without the `handle_open` build and the `ln …` line), then:

```sh
mount --bind $D/alerts $D/view
eperm "append through a bind mount" sh -c "echo x >> $D/view/alerts.jsonl"
eperm "create through a bind mount" sh -c ": > $D/view/new"
eperm "unlink through a bind mount" rm -f $D/view/alerts.jsonl

# A mount over the guarded directory is reported, and redirects nothing: the
# daemon keeps writing to the directory fd it holds (visible via the bind).
mount -t tmpfs tmpfs $D/alerts
sleep 1
[ -z "$(ls -A $D/alerts)" ] || { echo "ASSERT FAIL: the overmount is not empty"; exit 1; }
$CLI alerts --json >$D/alerts.json 2>&1
assert_contains $D/alerts.json '"guard": "mount"'
grep -q '"guard":"mount"' $D/view/alerts.jsonl || {
    echo "ASSERT FAIL: the mount alert is not in the held directory"; exit 1; }
umount $D/alerts
echo "guard_bindmount: PASS"
```

with the header comment:

```sh
# Runs inside the VM as root. S5 §1.4: a bind mount of a guarded directory
# reaches the same inodes, so writes through it are refused; a mount over the
# guarded directory raises a critical alert and redirects nothing, because
# the daemon writes through the directory fd it holds. Keyed by mount id,
# the old code refused nothing through the bind mount.
```

Create `sentinel/tests/vm/scenarios/guard_mountns.sh` — the same preamble (`D=/tmp/gn`, `mkdir -p $D/rules $D/alerts`), then:

```sh
eperm "append in a new mount namespace" unshare -m sh -c "echo x >> $D/alerts/alerts.jsonl"
eperm "create in a new mount namespace" unshare -m sh -c ": > $D/alerts/new"
eperm "through a bind mount made in a new namespace" unshare -m sh -c \
    "mkdir -p /tmp/gn-view && mount --bind $D/alerts /tmp/gn-view && echo x >> /tmp/gn-view/alerts.jsonl"
# A mount in a private namespace cannot reach the daemon: no alert.
allowed "a mount over the guarded directory in a private namespace" \
    unshare -m sh -c "mount -t tmpfs tmpfs $D/alerts"
sleep 1
$CLI alerts --json >$D/alerts.json 2>&1
assert_contains $D/alerts.json '"guard": "file"'
! grep -q '"guard": "mount"' $D/alerts.json || { echo "ASSERT FAIL: a private-namespace mount was reported"; exit 1; }
echo "guard_mountns: PASS"
```

with the header comment:

```sh
# Runs inside the VM as root. S5 §1.4: a new mount namespace copies every
# mount under new mount ids, but the inodes, and their marks, are the same:
# writes from inside it are refused, also through a bind mount made there.
# A mount inside a private namespace cannot redirect the daemon and raises
# no alert. Keyed by mount id, the old code refused nothing in a new ns.
```

- [x] **Step 2: Run them on the current code to watch them fail**

Run: `cd sentinel && for s in guard_hardlink guard_bindmount guard_mountns; do cargo run -q -p xtask -- vmtest $s; done`
Expected: each FAILS at its first `eperm` — `append through an old hardlink`, `append through a bind mount`, `append in a new mount namespace` — "was not refused with EPERM".

- [x] **Step 3: Write the failing unit tests**

Append to the `tests` module of `sentinel/crates/sentinel-common/src/wire.rs` (and delete the three `guard_key_*` tests there):

```rust
    #[test]
    fn the_guard_marks_are_distinct_bits() {
        let all = [GM_GUARD, GM_ANCESTOR, GM_CG_SELF, GM_CG_ANCESTOR];
        for (i, a) in all.iter().enumerate() {
            assert_eq!(a.count_ones(), 1);
            for b in &all[i + 1..] {
                assert_eq!(a & b, 0);
            }
        }
        assert_eq!(core::mem::offset_of!(KConfig, mnt_ns_inum), 20);
    }
```

Create `sentinel/crates/sentinel-sys/src/marks.rs` with only its tests:

```rust
//! The inodes the file and cgroup guards mark (S5 §1.4, §1.5).

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn key(fd: BorrowedFd<'_>) -> io::Result<(u64, u64)> {
        use std::os::fd::AsRawFd;
        // SAFETY: fstat writes only into `st`, a zeroed plain C struct.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((st.st_dev, st.st_ino))
    }

    #[derive(Default)]
    struct FakeSink {
        marks: HashMap<(u64, u64), u32>,
        refuse: bool,
    }

    impl MarkSink for FakeSink {
        fn marks(&mut self, fd: BorrowedFd<'_>) -> io::Result<u32> {
            Ok(*self.marks.get(&key(fd)?).unwrap_or(&0))
        }
        fn set_marks(&mut self, fd: BorrowedFd<'_>, marks: u32) -> io::Result<()> {
            if self.refuse {
                return Err(io::Error::other("refused"));
            }
            self.marks.insert(key(fd)?, marks);
            Ok(())
        }
    }

    #[test]
    fn a_guarded_dir_its_entries_two_deep_and_its_ancestors_are_targets() {
        let d = tempfile::tempdir().unwrap();
        let g = d.path().join("g");
        std::fs::create_dir_all(g.join("sub/deeper")).unwrap();
        std::fs::write(g.join("f"), b"").unwrap();
        std::fs::write(g.join("sub/f2"), b"").unwrap();
        std::fs::write(g.join("sub/deeper/f3"), b"").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", g.join("l")).unwrap();
        let t: std::collections::BTreeMap<PathBuf, u32> =
            guard_targets(&[g.clone()]).unwrap().into_iter().collect();
        let g = std::fs::canonicalize(&g).unwrap();
        assert_eq!(t[&g], GM_GUARD);
        assert_eq!(t[&g.join("f")], GM_GUARD);
        assert_eq!(t[&g.join("sub")], GM_GUARD);
        assert_eq!(t[&g.join("sub/f2")], GM_GUARD);
        assert_eq!(t[&g.join("sub/deeper")], GM_GUARD);
        assert!(!t.contains_key(&g.join("sub/deeper/f3")), "deeper than MARK_DEPTH");
        assert!(!t.contains_key(&g.join("l")), "symlinks are not marked");
        assert_eq!(t[g.parent().unwrap()], GM_ANCESTOR);
        assert_eq!(t[Path::new("/")], GM_ANCESTOR);
    }

    #[test]
    fn a_guarded_dir_inside_another_keeps_both_marks() {
        let d = tempfile::tempdir().unwrap();
        let outer = d.path().join("outer");
        let inner = outer.join("inner");
        std::fs::create_dir_all(&inner).unwrap();
        let t: std::collections::BTreeMap<PathBuf, u32> =
            guard_targets(&[outer.clone(), inner]).unwrap().into_iter().collect();
        let outer = std::fs::canonicalize(&outer).unwrap();
        assert_eq!(t[&outer], GM_GUARD | GM_ANCESTOR);
    }

    #[test]
    fn apply_ors_into_existing_marks_and_holds_an_fd_per_target() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("f");
        std::fs::write(&f, b"").unwrap();
        let mut sink = FakeSink::default();
        let mut held = HeldMarks::default();
        let w = apply(
            &mut sink,
            &[(f.clone(), GM_GUARD), (d.path().join("missing"), GM_GUARD)],
            &mut held,
        );
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("missing"), "{w:?}");
        assert_eq!(held.len(), 1);
        assert!(apply(&mut sink, &[(f.clone(), GM_ANCESTOR)], &mut held).is_empty());
        assert_eq!(
            sink.marks.values().copied().collect::<Vec<_>>(),
            vec![GM_GUARD | GM_ANCESTOR]
        );
        assert_eq!(held.len(), 2);
    }

    #[test]
    fn a_target_the_sink_refuses_is_a_warning_and_is_not_held() {
        let d = tempfile::tempdir().unwrap();
        let mut sink = FakeSink {
            refuse: true,
            ..FakeSink::default()
        };
        let mut held = HeldMarks::default();
        let w = apply(&mut sink, &[(d.path().to_path_buf(), GM_GUARD)], &mut held);
        assert_eq!(w.len(), 1);
        assert!(held.is_empty());
    }
}
```

Add `pub mod marks;` to `sentinel/crates/sentinel-sys/src/lib.rs`.

In `sentinel/crates/sentineld/src/alert.rs` `tests`, add:

```rust
    #[derive(Debug, Default, Clone)]
    struct CountingMarker(std::sync::Arc<std::sync::Mutex<Vec<u64>>>);

    impl FileMarker for CountingMarker {
        fn mark(&mut self, f: &File) -> Result<(), String> {
            use std::os::unix::fs::MetadataExt;
            let ino = f.metadata().map_err(|e| e.to_string())?.ino();
            self.0.lock().unwrap().push(ino);
            Ok(())
        }
    }

    #[test]
    fn the_store_marks_each_live_file_it_creates_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(dir.path()).unwrap();
        let m = CountingMarker::default();
        s.set_marker(Box::new(m.clone()));
        s.append(store_alert("A1")).unwrap();
        s.append(store_alert("A2")).unwrap();
        assert_eq!(m.0.lock().unwrap().len(), 1, "one live file, one mark");
        s.rotate_at = 1;
        s.append(store_alert("A3")).unwrap(); // written, then rotated away
        s.append(store_alert("A4")).unwrap(); // a new live file
        let marked = m.0.lock().unwrap().clone();
        assert_eq!(marked.len(), 2);
        assert_ne!(marked[0], marked[1], "the second mark is on the new live file");
    }
```

In `sentinel/crates/sentineld/src/loader.rs` `tests`: delete `guard_key_uses_the_statx_inode_and_a_mount_id` and `guard_key_of_a_missing_path_is_an_error`; set the counts to `LSM_PROGRAMS.len() == 25`, `MAP_NAMES.len() == 17`, `PINNED_LINKS.len() == 28`; and add:

```rust
    #[test]
    fn the_mount_guards_are_attached_and_the_file_guard_is_inode_storage() {
        let by_prog: std::collections::HashMap<&str, &str> = LSM_PROGRAMS.iter().copied().collect();
        assert_eq!(by_prog["guard_mount"], "sb_mount");
        assert_eq!(by_prog["guard_move_mount"], "move_mount");
        assert!(PINNED_LINKS.contains(&"guard_mount"));
        assert!(PINNED_LINKS.contains(&"guard_move_mount"));
        assert!(MAP_NAMES.contains(&"GUARD_MARKS"));
        assert!(!MAP_NAMES.contains(&"GUARDED_DIRS"));
    }
```

Run: `cd sentinel && cargo test -p sentinel-common -p sentinel-sys -p sentineld`
Expected: FAIL to compile — ``cannot find value `GM_GUARD` ``, ``no field `mnt_ns_inum` ``, ``cannot find function `guard_targets` ``, ``cannot find trait `FileMarker` ``.

- [x] **Step 4: The C side — marks, the typed walk, the mount namespace**

Append to `sentinel/crates/sentinel-ebpf/c/core.c`:

```c
/* ---- file and cgroup guard marks (S5 §1.4, §1.5) ---- */

/* sentinel_common::wire::GM_* */
#define GM_GUARD 1u
#define GM_ANCESTOR 2u
#define GM_CG_SELF 4u
#define GM_CG_ANCESTOR 8u

/* Marks the daemon sets, through fd-keyed updates, on inodes it holds open.
 * Defined here rather than in Rust: only C can walk dentries with typed
 * (CO-RE direct) loads, and bpf_inode_storage_get wants a typed inode. */
struct {
	__uint(type, 28); /* BPF_MAP_TYPE_INODE_STORAGE */
	__uint(map_flags, 1); /* BPF_F_NO_PREALLOC */
	__type(key, int);
	__type(value, __u32);
} GUARD_MARKS SEC(".maps");

static __always_inline __u32 marks_of(struct inode *inode)
{
	__u32 *m;

	if (!inode)
		return 0;
	m = bpf_inode_storage_get(&GUARD_MARKS, inode, 0, 0);
	return m ? *m : 0;
}

/* OR of the marks on `d` and up to seven ancestors on its mount. A negative
 * dentry (a name being created) has no inode; its parent is checked. */
static __always_inline __u32 walk_marks(struct dentry *d)
{
	__u32 acc = 0;
	int i;

	for (i = 0; i < 8; i++) {
		struct dentry *p;

		if (!d)
			break;
		acc |= marks_of(d->d_inode);
		p = d->d_parent;
		if (p == d)
			break;
		d = p;
	}
	return acc;
}

/* The exported shims are always_inline: the walk must be verified inside the
 * calling program, where the pointers it starts from are typed BTF pointers. */
__attribute__((always_inline)) __u32 shim_dentry_marks(const void *dentry)
{
	return walk_marks((struct dentry *)dentry);
}

__attribute__((always_inline)) __u32 shim_path_marks(const void *path)
{
	return walk_marks(((const struct path *)path)->dentry);
}

__attribute__((always_inline)) __u32 shim_file_marks(const void *file)
{
	return walk_marks(((const struct file *)file)->f_path.dentry);
}

/* The marks on the path's own inode only (a mount point's GM_ANCESTOR). */
__attribute__((always_inline)) __u32 shim_path_own_marks(const void *path)
{
	struct dentry *d = ((const struct path *)path)->dentry;

	return d ? marks_of(d->d_inode) : 0;
}

/* f_mode of a struct file* (FMODE_WRITE = 2). */
int shim_file_fmode(const void *file, unsigned int *fmode)
{
	const struct file *f = file;

	return BPF_CORE_READ_INTO(fmode, f, f_mode);
}

/* Inode number of a task's mount namespace: a mount alert is raised only in
 * the daemon's own (S5 §1.4). */
int shim_current_mnt_ns_inum(const void *task, unsigned int *inum)
{
	const struct task_struct *t = task;

	return BPF_CORE_READ_INTO(inum, t, nsproxy, mnt_ns, ns.inum);
}
```

In the same file, delete `shim_mount_id` (keep the `static` `mount_id_of` that `shim_exec_info` uses), `shim_path_parts`, `shim_file_path` and `shim_dentry_step`: nothing calls them after this task.

In `sentinel/crates/sentinel-ebpf/c/vmlinux_min.h`, add `struct nsproxy *nsproxy;` as the last member of `struct task_struct`, and after that struct:

```c
struct ns_common { unsigned int inum; };
struct mnt_namespace { struct ns_common ns; };
struct nsproxy { struct mnt_namespace *mnt_ns; };
```

**If spike row c failed** (the verifier rejected the typed walk, or a mark was not reached through one of the paths), key marks by filesystem identity instead. Replace the `GUARD_MARKS` map and `marks_of` above with:

```c
struct {
	__uint(type, 1); /* BPF_MAP_TYPE_HASH */
	__uint(max_entries, 1024);
	__type(key, struct sentinel_file_id);
	__type(value, __u32);
} GUARD_IDS SEC(".maps");

static __always_inline __u32 marks_of(struct inode *inode)
{
	struct sentinel_file_id id;
	__u32 *m;

	if (!inode || file_id_of(inode, &id))
		return 0;
	m = bpf_map_lookup_elem(&GUARD_IDS, &id);
	return m ? *m : 0;
}
```

and in `walk_marks` read with `BPF_CORE_READ_INTO(&inode, d, d_inode)` and `BPF_CORE_READ_INTO(&p, d, d_parent)` (scalar reads suffice for a hash lookup). On the user side, `MAP_NAMES` names `GUARD_IDS`, and the `MarkSink` (Step 6) is implemented for `aya::maps::HashMap<T, FileIdKey, u32>` with `pub struct FileIdKey(pub FileId)` (`#[repr(transparent)]`, `unsafe impl aya::Pod`) keyed by `crate::fileid::of_fd(fd)?`; the held fds stay, so a guarded inode's number is never reused while the daemon runs.

- [x] **Step 5: The Rust kernel side**

In `sentinel/crates/sentinel-ebpf/src/maps.rs`, delete `GUARDED_DIRS` and `GuardKey` from the wire import.

In `sentinel/crates/sentinel-ebpf/src/shim.rs`, delete the declarations and wrappers of `shim_mount_id`/`mount_id`, `shim_path_parts`/`path_parts`, `shim_file_path`/`file_path`, `shim_dentry_step`/`dentry_step`; declare

```rust
    fn shim_dentry_marks(dentry: *const c_void) -> u32;
    fn shim_path_marks(path: *const c_void) -> u32;
    fn shim_file_marks(file: *const c_void) -> u32;
    fn shim_path_own_marks(path: *const c_void) -> u32;
    fn shim_file_fmode(file: *const c_void, fmode: *mut u32) -> i32;
    fn shim_current_mnt_ns_inum(task: *const c_void, inum: *mut u32) -> i32;
```

and add:

```rust
/// OR of the guard marks on a `struct dentry*` and up to 7 ancestors.
pub unsafe fn dentry_marks(dentry: *const c_void) -> u32 {
    shim_dentry_marks(dentry)
}

/// The same, from a `struct path*`'s dentry.
pub unsafe fn path_marks(path: *const c_void) -> u32 {
    shim_path_marks(path)
}

/// The same, from a `struct file*`'s dentry.
pub unsafe fn file_marks(file: *const c_void) -> u32 {
    shim_file_marks(file)
}

/// The marks on a `struct path*`'s own inode.
pub unsafe fn path_own_marks(path: *const c_void) -> u32 {
    shim_path_own_marks(path)
}

/// `f_mode` of a `struct file*`; 0 when unreadable.
pub unsafe fn file_fmode(file: *const c_void) -> u32 {
    let mut m = 0u32;
    if shim_file_fmode(file, &mut m) == 0 {
        m
    } else {
        0
    }
}

/// Inode number of the current task's mount namespace.
pub unsafe fn current_mnt_ns_inum() -> Option<u32> {
    let task = bpf_get_current_task() as *const c_void;
    let mut v = 0u32;
    if shim_current_mnt_ns_inum(task, &mut v) == 0 {
        Some(v)
    } else {
        None
    }
}
```

In `sentinel/crates/sentinel-ebpf/src/guard.rs`: in the wire import drop `GuardKey` and add `GM_ANCESTOR, GM_GUARD`. Replace everything from `/// How many directory levels above a target are checked.` through the end of `guard_symlink` (the S4 `(mnt_id, ino)` walk, `finish` and the eight path hooks) with:

```rust
/// The file guard (S5 §1.4): refuse when `marks` — the OR of the guard marks
/// on a target and up to seven of its ancestors — carry `GM_GUARD`, unless
/// the caller is exempt. The marks live on inodes, so every bind mount,
/// mount namespace and hardlink reaches the same ones.
unsafe fn file_guard(marks: u32) -> i32 {
    if marks & GM_GUARD != 0 && !exempt() {
        refuse(GuardReason::File)
    } else {
        0
    }
}

/// path_unlink(dir, dentry, ret@2).
#[lsm(hook = "path_unlink")]
pub fn guard_unlink(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(2);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() {
            return 0;
        }
        file_guard(shim::dentry_marks(ctx.arg(1)))
    }
}

/// path_rmdir(dir, dentry, ret@2): also refuses removing a guarded directory.
#[lsm(hook = "path_rmdir")]
pub fn guard_rmdir(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(2);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() {
            return 0;
        }
        file_guard(shim::dentry_marks(ctx.arg(1)))
    }
}

/// path_rename(old_dir, old_dentry, new_dir, new_dentry, flags, ret@5): either
/// name — so a guarded entry can be neither moved out nor replaced.
#[lsm(hook = "path_rename")]
pub fn guard_rename(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(5);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() {
            return 0;
        }
        file_guard(shim::dentry_marks(ctx.arg(1)) | shim::dentry_marks(ctx.arg(3)))
    }
}

/// path_truncate(path, ret@1).
#[lsm(hook = "path_truncate")]
pub fn guard_truncate(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(1);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() {
            return 0;
        }
        file_guard(shim::path_marks(ctx.arg(0)))
    }
}

/// path_link(old_dentry, new_dir, new_dentry, ret@3): the source as well as
/// the destination, so no new name for a guarded file can appear anywhere.
#[lsm(hook = "path_link")]
pub fn guard_link(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(3);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() {
            return 0;
        }
        file_guard(shim::dentry_marks(ctx.arg(0)) | shim::dentry_marks(ctx.arg(2)))
    }
}

/// path_mkdir(dir, dentry, mode, ret@3).
#[lsm(hook = "path_mkdir")]
pub fn guard_mkdir(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(3);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() {
            return 0;
        }
        file_guard(shim::dentry_marks(ctx.arg(1)))
    }
}

/// path_mknod(dir, dentry, mode, dev, ret@4): also what `open(O_CREAT)` hits.
#[lsm(hook = "path_mknod")]
pub fn guard_mknod(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(4);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() {
            return 0;
        }
        file_guard(shim::dentry_marks(ctx.arg(1)))
    }
}

/// path_symlink(dir, dentry, old_name, ret@3).
#[lsm(hook = "path_symlink")]
pub fn guard_symlink(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(3);
        if ret != 0 {
            return ret as i32;
        }
        if !selfguard_on() {
            return 0;
        }
        file_guard(shim::dentry_marks(ctx.arg(1)))
    }
}

/// `mount(2)` flags of an operation that covers nothing: a remount, or a
/// propagation change (MS_UNBINDABLE, MS_PRIVATE, MS_SLAVE, MS_SHARED).
const MS_REMOUNT: u64 = 32;
const MS_PROPAGATION: u64 = (1 << 17) | (1 << 18) | (1 << 19) | (1 << 20);

/// Is the current task in the daemon's mount namespace?
fn in_daemon_mnt_ns() -> bool {
    let want = CONFIG.get(0).map(|c| c.mnt_ns_inum).unwrap_or(0);
    want != 0 && unsafe { shim::current_mnt_ns_inum() } == Some(want)
}

/// Report — never refuse — a mount onto a guarded directory, anything under
/// one, or one of their ancestors (S5 §1.4). The daemon writes through fds
/// it holds, so such a mount redirects nothing; it is still tampering worth
/// a critical alert. Mounts in other namespaces (every sandboxed service's)
/// cannot reach the daemon and are not reported; nor are PID 1's or the
/// daemon's own.
unsafe fn note_mount(path: *const c_void) {
    if !selfguard_on() || exempt() || !in_daemon_mnt_ns() {
        return;
    }
    let m = (shim::path_marks(path) & GM_GUARD) | (shim::path_own_marks(path) & GM_ANCESTOR);
    if m != 0 {
        report(GuardReason::Mount, false);
    }
}

/// sb_mount(dev_name, path, type, flags, data, ret@5).
#[lsm(hook = "sb_mount")]
pub fn guard_mount(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(5);
        if ret != 0 {
            return ret as i32;
        }
        let flags: u64 = ctx.arg(3);
        if flags & (MS_REMOUNT | MS_PROPAGATION) == 0 {
            note_mount(ctx.arg(1));
        }
        0
    }
}

/// move_mount(from_path, to_path, ret@2): the new mount API's attach.
#[lsm(hook = "move_mount")]
pub fn guard_move_mount(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(2);
        if ret != 0 {
            return ret as i32;
        }
        note_mount(ctx.arg(1));
        0
    }
}
```

In `sentinel/crates/sentinel-ebpf/src/observe.rs`, add `GM_GUARD` to a `use sentinel_common::wire::{GM_GUARD, GuardReason};` import, add `const FMODE_WRITE: u32 = 2;` above `try_open`, and replace `try_open`'s self-guard block with:

```rust
    // Self-guard (S5 §1.4): a write-open of a marked file, or of anything
    // under a marked directory, however the file was reached. Cheapest test
    // first: most opens are not for writing.
    if crate::guard::selfguard_on()
        && shim::file_fmode(file) & FMODE_WRITE != 0
        && !crate::guard::exempt()
    {
        let m = shim::file_marks(file);
        if m & GM_GUARD != 0 {
            return Err(crate::guard::refuse(GuardReason::File));
        }
    }
```

- [x] **Step 6: The ABI and `sentinel-sys`**

In `sentinel/crates/sentinel-common/src/wire.rs`: delete `GuardKey` with its `impl` and doc, `STATX_MNT_ID`, and the `GuardKey` lines of the compile-time block (`assert_copy::<GuardKey>()`, its size and align asserts). In `KConfig` replace `pub _pad: u32,` with:

```rust
    /// Inode number of the daemon's mount namespace: mount alerts are raised
    /// only for mounts made in it (S5 §1.4).
    pub mnt_ns_inum: u32,
```

and after `bpf_guard_key` add:

```rust
/// `GUARD_MARKS` inode-storage bits (S5 §1.4, §1.5).
/// This inode and everything below it is Sentinel's: write-opens, creates,
/// renames, links, truncates and unlinks are refused.
pub const GM_GUARD: u32 = 1 << 0;
/// An ancestor of a guarded directory: a mount over it raises an alert.
pub const GM_ANCESTOR: u32 = 1 << 1;
/// The daemon's own cgroup directory: every write under it is refused.
pub const GM_CG_SELF: u32 = 1 << 2;
/// An ancestor of the daemon's cgroup: `cgroup.kill` and `cgroup.freeze`
/// directly in it are refused.
pub const GM_CG_ANCESTOR: u32 = 1 << 3;
```

In `sentinel/crates/sentinel-sys/Cargo.toml` add `aya.workspace = true` to `[dependencies]`. In `sentinel/crates/sentinel-sys/src/fileid.rs` add:

```rust
/// Inode number of this process's mount namespace — what the kernel reads
/// as `current->nsproxy->mnt_ns->ns.inum`.
pub fn mnt_ns_inum() -> io::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    Ok(std::fs::metadata("/proc/self/ns/mnt")?.ino() as u32)
}
```

Put this above the `tests` module of `sentinel/crates/sentinel-sys/src/marks.rs`:

```rust
use std::collections::BTreeMap;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use sentinel_common::wire::{GM_ANCESTOR, GM_GUARD};

/// How deep below a guarded directory entries are marked one by one. The
/// pin directory is two levels deep (`maps/X`, `links/X`). Deeper entries
/// are still guarded through their ancestors; only an old hardlink to one
/// of them would go unseen.
pub const MARK_DEPTH: usize = 2;

/// Every inode the file guard marks for these directories: each directory
/// and every entry up to `MARK_DEPTH` below it get `GM_GUARD` (files are
/// marked themselves, so an old hardlink elsewhere still reaches a mark);
/// each ancestor up to `/` gets `GM_ANCESTOR` (a mount over it alerts).
/// Symlinks are skipped; missing directories are created. One entry per
/// path, its bits OR-ed.
pub fn guard_targets(dirs: &[PathBuf]) -> io::Result<Vec<(PathBuf, u32)>> {
    let mut out: BTreeMap<PathBuf, u32> = BTreeMap::new();
    for d in dirs {
        std::fs::create_dir_all(d)?;
        let d = std::fs::canonicalize(d)?;
        collect(&d, 0, &mut out)?;
        let mut a = d.parent();
        while let Some(p) = a {
            *out.entry(p.to_path_buf()).or_insert(0) |= GM_ANCESTOR;
            a = p.parent();
        }
    }
    Ok(out.into_iter().collect())
}

fn collect(p: &Path, depth: usize, out: &mut BTreeMap<PathBuf, u32>) -> io::Result<()> {
    *out.entry(p.to_path_buf()).or_insert(0) |= GM_GUARD;
    if depth == MARK_DEPTH {
        return Ok(());
    }
    for ent in std::fs::read_dir(p)? {
        let ent = ent?;
        let ft = ent.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            collect(&ent.path(), depth + 1, out)?;
        } else {
            *out.entry(ent.path()).or_insert(0) |= GM_GUARD;
        }
    }
    Ok(())
}

/// Where marks go: the inode-storage map, keyed by an fd to the inode.
pub trait MarkSink {
    /// The marks the inode carries now (0 for none).
    fn marks(&mut self, fd: BorrowedFd<'_>) -> io::Result<u32>;
    fn set_marks(&mut self, fd: BorrowedFd<'_>, marks: u32) -> io::Result<()>;
}

impl<T: std::borrow::BorrowMut<aya::maps::MapData>> MarkSink for aya::maps::InodeStorage<T, u32> {
    fn marks(&mut self, fd: BorrowedFd<'_>) -> io::Result<u32> {
        match self.get(&fd, 0) {
            Ok(v) => Ok(v),
            Err(aya::maps::MapError::KeyNotFound) => Ok(0),
            Err(e) => Err(io::Error::other(e.to_string())),
        }
    }
    fn set_marks(&mut self, fd: BorrowedFd<'_>, marks: u32) -> io::Result<()> {
        self.insert(&fd, &marks, 0)
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

/// An O_PATH fd per marked inode. Inode storage lives on the in-memory
/// inode, which the kernel may evict once nothing references it; these fds
/// keep every marked inode, and so its mark, alive with the daemon.
#[derive(Debug, Default)]
pub struct HeldMarks {
    held: Vec<(PathBuf, OwnedFd)>,
}

impl HeldMarks {
    pub fn len(&self) -> usize {
        self.held.len()
    }
    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }
}

/// An O_PATH fd to `path` itself (a symlink is not followed).
pub fn open_marked(path: &Path) -> io::Result<OwnedFd> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    Ok(f.into())
}

/// Mark every target, OR-ing into what it carries, and hold an fd to each.
/// A target that cannot be opened or marked is a warning, not an error: one
/// unguardable file must not cost the rest.
pub fn apply(sink: &mut dyn MarkSink, targets: &[(PathBuf, u32)], held: &mut HeldMarks) -> Vec<String> {
    let mut warnings = Vec::new();
    for (path, bits) in targets {
        let fd = match open_marked(path) {
            Ok(fd) => fd,
            Err(e) => {
                warnings.push(format!("{}: {e}", path.display()));
                continue;
            }
        };
        let r = sink
            .marks(fd.as_fd())
            .and_then(|m| sink.set_marks(fd.as_fd(), m | bits));
        match r {
            Ok(()) => held.held.push((path.clone(), fd)),
            Err(e) => warnings.push(format!("cannot mark {}: {e}", path.display())),
        }
    }
    warnings
}
```

- [x] **Step 7: The daemon marks, holds, and marks what it creates**

In `sentinel/crates/sentineld/src/alert.rs`, after the `LIVE` constant add:

```rust
/// Marks a file the store creates, so the file guard protects it the way it
/// protects the files that existed at start (S5 §1.4): an old hardlink, or
/// `open_by_handle_at`, reaches a mark on the inode itself.
pub trait FileMarker: Send + std::fmt::Debug {
    fn mark(&mut self, f: &File) -> Result<(), String>;
}
```

add two fields to `Store`:

```rust
    /// Marks the live file the first time this instance writes it.
    marker: Option<Box<dyn FileMarker>>,
    live_marked: bool,
```

initialise them in `Store::open` (`marker: None, live_marked: false,`), and add to `impl Store`:

```rust
    /// Mark every live file from now on (the daemon sets this once the
    /// kernel side is loaded; tests and tools leave it unset).
    pub fn set_marker(&mut self, m: Box<dyn FileMarker>) {
        self.marker = Some(m);
        self.live_marked = false;
    }
```

In `append`, right after the live file is opened, add:

```rust
        if !self.live_marked {
            if let Some(m) = self.marker.as_mut() {
                match m.mark(&f) {
                    Ok(()) => self.live_marked = true,
                    Err(e) => eprintln!("sentineld: cannot mark {shown} for the file guard: {e}"),
                }
            }
        }
```

and at the end of `rotate`, before `Ok(())`, add `self.live_marked = false;`.

In `sentinel/crates/sentineld/src/loader.rs`:

In `MAP_NAMES` replace `"GUARDED_DIRS"` with `"GUARD_MARKS"`. In `LSM_PROGRAMS` (now `[(&str, &str); 25]`) insert before `("bpf", "bpf"),`:

```rust
    ("guard_mount", "sb_mount"),
    ("guard_move_mount", "move_mount"),
```

and in `PINNED_LINKS` (now `[&str; 28]`) insert `"guard_mount", "guard_move_mount",` before `"bpf",`.

Delete `PodGuardKey`, `seed_guarded_dirs`, `guard_key_of`, `reseed_guarded` and the `seed_guarded` method. Add to `RealKernel`:

```rust
    /// An O_PATH fd per marked inode (S5 §1.4): the marks live as long as
    /// the inodes, and these keep the inodes.
    held: sentinel_sys::marks::HeldMarks,
```

Add after `reseed_loaders`:

```rust
/// The file guard (S5 §1.4): mark the guarded directories, everything up to
/// two levels below them and their ancestors, holding an fd to each.
fn mark_guarded(
    sink: &mut dyn sentinel_sys::marks::MarkSink,
    guarded: &[PathBuf],
    held: &mut sentinel_sys::marks::HeldMarks,
) -> Result<(), KernelError> {
    let targets = sentinel_sys::marks::guard_targets(guarded)
        .map_err(|e| KernelError(format!("file guard: {e}")))?;
    for w in sentinel_sys::marks::apply(sink, &targets, held) {
        eprintln!("sentineld: file guard: {w}");
    }
    eprintln!("sentineld: file guard holds {} marked inodes", held.len());
    Ok(())
}

/// The alert store's marker: marks a file `GM_GUARD` and keeps an fd to it.
#[derive(Debug)]
pub struct StoreMarker {
    storage: aya::maps::InodeStorage<aya::maps::MapData, u32>,
    held: Vec<std::os::fd::OwnedFd>,
}

impl crate::alert::FileMarker for StoreMarker {
    fn mark(&mut self, f: &std::fs::File) -> Result<(), String> {
        use sentinel_sys::marks::MarkSink;
        use std::os::fd::AsFd;
        let cur = self.storage.marks(f.as_fd()).map_err(|e| e.to_string())?;
        self.storage
            .set_marks(f.as_fd(), cur | sentinel_common::wire::GM_GUARD)
            .map_err(|e| e.to_string())?;
        self.held.push(f.try_clone().map_err(|e| e.to_string())?.into());
        Ok(())
    }
}
```

and in `impl RealKernel`:

```rust
    /// A marker for the alert store, on its own handle to `GUARD_MARKS`.
    pub fn store_marker(&self) -> Result<Box<dyn crate::alert::FileMarker>, KernelError> {
        let storage = aya::maps::InodeStorage::<_, u32>::try_from(pinned_map("GUARD_MARKS")?)
            .map_err(|e| KernelError(format!("GUARD_MARKS: {e}")))?;
        Ok(Box::new(StoreMarker {
            storage,
            held: Vec::new(),
        }))
    }
```

In `load`'s fresh path, replace `seed_guarded_dirs(&mut bpf, guarded)?;` (and its `// 3.` comment) with:

```rust
        // 3. The file guard (S5 §1.4), before anything is attached.
        let mut held = sentinel_sys::marks::HeldMarks::default();
        {
            let m = bpf
                .map_mut("GUARD_MARKS")
                .ok_or_else(|| KernelError("GUARD_MARKS missing".to_string()))?;
            let mut st = aya::maps::InodeStorage::<_, u32>::try_from(m)
                .map_err(|e| KernelError(format!("GUARD_MARKS: {e}")))?;
            mark_guarded(&mut st, guarded, &mut held)?;
        }
```

and add `held,` to the fresh `RealKernel { … }` literal. In the reuse path, add `held: sentinel_sys::marks::HeldMarks::default(),` to its literal and replace `k.seed_guarded(guarded)?;` with:

```rust
            {
                let mut st =
                    aya::maps::InodeStorage::<_, u32>::try_from(pinned_map("GUARD_MARKS")?)
                        .map_err(|e| KernelError(format!("pinned GUARD_MARKS: {e}")))?;
                mark_guarded(&mut st, guarded, &mut k.held)?;
            }
```

In the `KConfig` literal replace `_pad: 0,` with:

```rust
            mnt_ns_inum: sentinel_sys::fileid::mnt_ns_inum()
                .map_err(|e| KernelError(format!("/proc/self/ns/mnt: {e}")))?,
```

and change the `load` doc's "`guarded` seeds the file guard" to "`guarded` are the directories the file guard marks".

In `sentinel/crates/sentineld/src/main.rs`, after `let ring = real.take_ring();` add:

```rust
    // The store's marker, taken before `real` becomes the shared Kernel.
    let marker = real.store_marker();
```

and replace `let store = Store::open(…)…?;` with:

```rust
    let mut store = Store::open(&cli.alerts).map_err(|e| anyhow::anyhow!("alert store: {e}"))?;
    match marker {
        Ok(m) => store.set_marker(m),
        Err(e) => eprintln!("sentineld: alert files created from now on are not marked: {e}"),
    }
```

- [x] **Step 8: The loadtest marks `--guard-dir` the same way**

In `sentinel/crates/ebpf-loadtest/src/main.rs`: in `MAP_NAMES` replace `"GUARDED_DIRS"` with `"GUARD_MARKS"`; delete `PodGuardKey` and `guard_key`; change the `guard_dir` doc to `/// Mark this directory (and its contents and ancestors) for the file guard.`; in the two selftest `KConfig` literals replace `_pad: 0,` with `mnt_ns_inum: 0,` and in `load`'s with `mnt_ns_inum: sentinel_sys::fileid::mnt_ns_inum()?,`; and replace the `if let Some(dir) = guard_dir { … }` block with:

```rust
    let mut held = sentinel_sys::marks::HeldMarks::default();
    if let Some(dir) = guard_dir {
        let targets = sentinel_sys::marks::guard_targets(std::slice::from_ref(&dir))?;
        let mut st = aya::maps::InodeStorage::<_, u32>::try_from(
            bpf.map_mut("GUARD_MARKS")
                .ok_or_else(|| anyhow::anyhow!("GUARD_MARKS missing"))?,
        )?;
        for w in sentinel_sys::marks::apply(&mut st, &targets, &mut held) {
            eprintln!("load: {w}");
        }
        eprintln!("load: guarding {} ({} marked inodes)", dir.display(), held.len());
    }
```

and make the function's last two lines `drop(held);` and `Ok(())`, so the marked inodes are held until the loader exits.

- [x] **Step 9: Run the unit tests and the suite**

Run: `cd sentinel && cargo test -p sentinel-common -p sentinel-sys -p sentineld && cd .. && make sentinel-check`
Expected: PASS.

- [x] **Step 10: Run the VM suite**

Run: `cd sentinel && cargo run -q -p xtask -- vmtest all`
Expected: `36/36 scenarios passed`, with `guard_hardlink`, `guard_bindmount`, `guard_mountns` PASS and `guard_collision`, `guard_files` (loadtest, `--guard-dir`) unchanged and passing. A verifier error naming `shim_dentry_marks`/`marks_of` in a `guard_*` program means the typed walk did not survive linking: take the row-c fallback (Step 4).

- [x] **Step 11: Document and commit**

Add to `sentinel/tests/vm/README.md`'s table, and replace the `guard_collision` row's "keys directories by `(mnt_id, ino)`" with "marks inodes":

```markdown
| `guard_hardlink` | A guarded file is refused through a hardlink made before Sentinel started and through `open_by_handle_at`; no new hardlink to it can be made; the daemon's own chain stays intact. |
| `guard_bindmount` | Writes through a bind mount of the guarded directory are refused; a mount over it raises a critical `mount` alert and the daemon keeps writing to the directory it holds. |
| `guard_mountns` | Writes from a new mount namespace (and through a bind mount made there) are refused; a mount in a private namespace raises no alert. |
```

```bash
git add sentinel/crates/sentinel-common/src/wire.rs sentinel/crates/sentinel-sys \
  sentinel/crates/sentinel-ebpf sentinel/crates/sentineld/src/loader.rs \
  sentinel/crates/sentineld/src/alert.rs sentinel/crates/sentineld/src/main.rs \
  sentinel/crates/ebpf-loadtest/src/main.rs sentinel/Cargo.lock sentinel/tests/vm/payloads/handle_open.c \
  sentinel/tests/vm/scenarios/guard_hardlink.sh sentinel/tests/vm/scenarios/guard_bindmount.sh \
  sentinel/tests/vm/scenarios/guard_mountns.sh sentinel/tests/vm/README.md
git commit -F - <<'MSG'
feat(sentinel): the file guard is keyed by inode storage (S5 §1.4)

GUARD_MARKS replaces the (mnt_id, ino) hash: the daemon marks its guarded
directories, their contents two levels deep and their ancestors through
fd-keyed updates and holds the fds; the path hooks and write-mode file_open
walk typed dentries in the C shim, path_link checks its source, and a mount
over a guarded directory in the daemon's namespace raises a critical alert.
VM: guard_hardlink, guard_bindmount, guard_mountns.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 11: The daemon's cgroup

**Files:**
- Create: `sentinel/tests/vm/scenarios/guard_cgroup.sh`
- Modify: `sentinel/crates/sentinel-sys/src/marks.rs` (`cgroup_targets`), `sentinel/crates/sentinel-ebpf/c/core.c`, `sentinel/crates/sentinel-ebpf/src/{shim.rs,observe.rs}`, `sentinel/crates/sentineld/src/loader.rs` (`mark_guarded`, `own_cgroup`), `sentinel/tests/vm/README.md`

Spec §1.5. `cgroup.kill` signals from inside the kernel and never reaches `task_kill`, so the daemon marks its own cgroup directory `GM_CG_SELF` (every write under it refused to untrusted callers but PID 1) and each ancestor `GM_CG_ANCESTOR` (only `cgroup.kill` and `cgroup.freeze` directly in it refused). Spike row c confirmed inode-storage marks on cgroupfs hold across a second cgroup2 mount in a new cgroup namespace (kernfs shares one superblock). The `GM_CG_SELF` test rides on the walk Task 10 added to `file_open`; the ancestor test needs the file's name, read in the C shim.

- [x] **Step 1: Write the failing scenario**

Create `sentinel/tests/vm/scenarios/guard_cgroup.sh`:

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §1.5: root cannot kill, freeze, limit or
# join the daemon's cgroup (cgroup.kill signals from inside the kernel and
# never reaches task_kill), nor cgroup.kill/cgroup.freeze an ancestor; other
# files of an ancestor, and a sibling cgroup, are untouched. On the old code
# the first cgroup.kill took the daemon down.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

CG=/sys/fs/cgroup
D=/tmp/gcg
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts
cat >$D/rules/min.toml <<'TOML'
[[rule]]
id       = "module-load"
desc     = "a kernel module was loaded"
on       = "module"
severity = "medium"
action   = "alert"
match    = { any = true }
TOML
# memory.max exists only where the memory controller is enabled.
echo +memory >$CG/cgroup.subtree_control 2>/dev/null || true
mkdir -p $CG/sg/daemon $CG/sg/other
echo +memory >$CG/sg/cgroup.subtree_control 2>/dev/null || true

sh -c "echo \$\$ >$CG/sg/daemon/cgroup.procs && exec ./target/debug/sentineld \
    --config /nonexistent/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock --state $D/state" >$D/out 2>$D/err &
DAEMON=$!
i=0
until grep -qF "sentineld: ready" $D/err 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: never became ready"; cat $D/err; exit 1; }
    sleep 0.2
done
grep -qx "0::/sg/daemon" "/proc/$DAEMON/cgroup" || { echo "ASSERT FAIL: the daemon is not in sg/daemon"; exit 1; }

eperm() {
    desc=$1
    shift
    rc=0
    timeout 5 "$@" >/dev/null 2>$D/cmd.err || rc=$?
    if [ "$rc" -eq 0 ] || ! grep -qi "not permitted" $D/cmd.err; then
        echo "ASSERT FAIL: $desc was not refused with EPERM (rc=$rc): $(cat $D/cmd.err)"
        exit 1
    fi
    echo "denied: $desc"
}
allowed() {
    desc=$1
    shift
    rc=0
    timeout 5 "$@" >/dev/null 2>$D/cmd.err || rc=$?
    [ "$rc" -eq 0 ] || { echo "ASSERT FAIL: $desc was refused (rc=$rc): $(cat $D/cmd.err)"; exit 1; }
    echo "allowed: $desc"
}

eperm "cgroup.kill of the daemon's cgroup" sh -c "echo 1 > $CG/sg/daemon/cgroup.kill"
eperm "cgroup.freeze of the daemon's cgroup" sh -c "echo 1 > $CG/sg/daemon/cgroup.freeze"
if [ -e $CG/sg/daemon/memory.max ]; then
    eperm "memory.max of the daemon's cgroup" sh -c "echo 10M > $CG/sg/daemon/memory.max"
fi
eperm "joining the daemon's cgroup" sh -c "echo \$\$ > $CG/sg/daemon/cgroup.procs"
eperm "cgroup.kill of an ancestor" sh -c "echo 1 > $CG/sg/cgroup.kill"
eperm "cgroup.freeze of an ancestor" sh -c "echo 1 > $CG/sg/cgroup.freeze"
allowed "another file of an ancestor" sh -c "echo +pids > $CG/sg/cgroup.subtree_control"
allowed "freezing a sibling" sh -c "echo 1 > $CG/sg/other/cgroup.freeze"
allowed "thawing the sibling" sh -c "echo 0 > $CG/sg/other/cgroup.freeze"

test -d "/proc/$DAEMON" || { echo "ASSERT FAIL: the daemon died"; exit 1; }
grep -qx "frozen 0" $CG/sg/daemon/cgroup.events || { echo "ASSERT FAIL: the daemon's cgroup is frozen"; exit 1; }
[ "$(cat $D/state)" = "ok" ] || { echo "ASSERT FAIL: state is $(cat $D/state)"; exit 1; }
sleep 1
$CLI alerts --json >$D/alerts.json 2>&1
n=$(grep -c '"guard": "cgroup"' $D/alerts.json || true)
[ "$n" -ge 5 ] || { echo "ASSERT FAIL: want 5 cgroup-guard alerts, got $n"; exit 1; }
echo "guard_cgroup: PASS"
```

Run: `cd sentinel && cargo run -q -p xtask -- vmtest guard_cgroup`
Expected: FAIL with `ASSERT FAIL: cgroup.kill of the daemon's cgroup was not refused with EPERM (rc=0…)`.

- [x] **Step 2: Write the failing unit tests**

Append to the `tests` module of `sentinel/crates/sentinel-sys/src/marks.rs`:

```rust
    #[test]
    fn the_daemon_cgroup_is_self_and_every_ancestor_up_to_the_root_is_an_ancestor() {
        use sentinel_common::wire::{GM_CG_ANCESTOR, GM_CG_SELF};
        let root = Path::new("/sys/fs/cgroup");
        assert_eq!(
            cgroup_targets(root, "/system.slice/aios-sentinel.service"),
            vec![
                (root.join("system.slice/aios-sentinel.service"), GM_CG_SELF),
                (root.join("system.slice"), GM_CG_ANCESTOR),
                (root.to_path_buf(), GM_CG_ANCESTOR),
            ]
        );
    }

    #[test]
    fn the_root_cgroup_is_not_guarded() {
        let root = Path::new("/sys/fs/cgroup");
        assert!(cgroup_targets(root, "/").is_empty());
        assert!(cgroup_targets(root, "").is_empty());
    }
```

Run: `cd sentinel && cargo test -p sentinel-sys marks`
Expected: FAIL to compile — ``cannot find function `cgroup_targets` ``.

- [x] **Step 3: Implement**

In `sentinel/crates/sentinel-sys/src/marks.rs`, extend the wire import with `GM_CG_ANCESTOR, GM_CG_SELF` and add after `collect`:

```rust
/// The cgroup directories to mark for S5 §1.5: the daemon's own (`rel`,
/// relative to the cgroup2 root) gets `GM_CG_SELF`, each ancestor up to and
/// including `root` gets `GM_CG_ANCESTOR`. Empty in the root cgroup, whose
/// files every service writes.
pub fn cgroup_targets(root: &Path, rel: &str) -> Vec<(PathBuf, u32)> {
    let rel = rel.trim_matches('/');
    if rel.is_empty() {
        return Vec::new();
    }
    let own = root.join(rel);
    let mut out = vec![(own.clone(), GM_CG_SELF)];
    let mut cur = own.parent();
    while let Some(p) = cur {
        out.push((p.to_path_buf(), GM_CG_ANCESTOR));
        if p == root {
            break;
        }
        cur = p.parent();
    }
    out
}
```

Append to `sentinel/crates/sentinel-ebpf/c/core.c`:

```c
/* ---- the daemon's cgroup (S5 §1.5) ---- */

static __always_inline int name_is(const char *a, const char *b, int n)
{
	int i;

	for (i = 0; i < n; i++)
		if (a[i] != b[i])
			return 0;
	return 1;
}

/* 1 when `file` is cgroup.kill or cgroup.freeze directly in a directory
 * marked GM_CG_ANCESTOR: either would take the daemon down with every other
 * cgroup below that ancestor. */
__attribute__((always_inline)) int shim_cg_ancestor_ctl(const void *file)
{
	struct dentry *d = ((const struct file *)file)->f_path.dentry;
	struct dentry *p;
	char name[16] = {};

	if (!d)
		return 0;
	p = d->d_parent;
	if (!p || p == d || !(marks_of(p->d_inode) & GM_CG_ANCESTOR))
		return 0;
	bpf_probe_read_kernel_str(name, sizeof(name), d->d_name.name);
	return name_is(name, "cgroup.kill", 12) || name_is(name, "cgroup.freeze", 14);
}
```

In `sentinel/crates/sentinel-ebpf/src/shim.rs` declare `fn shim_cg_ancestor_ctl(file: *const c_void) -> i32;` and add:

```rust
/// Is `file` `cgroup.kill`/`cgroup.freeze` directly in an ancestor of the
/// daemon's cgroup?
pub unsafe fn cg_ancestor_ctl(file: *const c_void) -> bool {
    shim_cg_ancestor_ctl(file) == 1
}
```

In `sentinel/crates/sentinel-ebpf/src/observe.rs`, extend the wire import with `GM_CG_SELF`, and in `try_open`'s self-guard block, after the `GM_GUARD` refusal, add:

```rust
        // S5 §1.5: any write in the daemon's cgroup; kill/freeze of an ancestor.
        if m & GM_CG_SELF != 0 || shim::cg_ancestor_ctl(file) {
            return Err(crate::guard::refuse(GuardReason::Cgroup));
        }
```

In `sentinel/crates/sentineld/src/loader.rs`, add after `cgroup_rel`:

```rust
/// The daemon's own cgroup, relative to /sys/fs/cgroup; `None` in the root
/// cgroup, which is not guarded (S5 §1.5).
fn own_cgroup() -> Option<String> {
    let rel = cgroup_rel(&std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default());
    if rel == "/" {
        eprintln!("sentineld: running in the root cgroup; the cgroup guard is off");
        None
    } else {
        Some(rel)
    }
}
```

change `mark_guarded` to take the cgroup:

```rust
/// The file guard (S5 §1.4) and the cgroup guard (§1.5): mark the guarded
/// directories, everything up to two levels below them and their ancestors,
/// and the daemon's cgroup and its ancestors, holding an fd to each.
fn mark_guarded(
    sink: &mut dyn sentinel_sys::marks::MarkSink,
    guarded: &[PathBuf],
    cgroup: Option<&str>,
    held: &mut sentinel_sys::marks::HeldMarks,
) -> Result<(), KernelError> {
    let mut targets = sentinel_sys::marks::guard_targets(guarded)
        .map_err(|e| KernelError(format!("file guard: {e}")))?;
    if let Some(rel) = cgroup {
        targets.extend(sentinel_sys::marks::cgroup_targets(Path::new("/sys/fs/cgroup"), rel));
    }
    for w in sentinel_sys::marks::apply(sink, &targets, held) {
        eprintln!("sentineld: file guard: {w}");
    }
    eprintln!("sentineld: file guard holds {} marked inodes", held.len());
    Ok(())
}
```

and pass `own_cgroup().as_deref()` as the new third argument at both call sites (`mark_guarded(&mut st, guarded, own_cgroup().as_deref(), &mut held)?;` in the fresh path, `… &mut k.held)?;` in the reuse path).

- [x] **Step 4: Run the tests and the suite**

Run: `cd sentinel && cargo test -p sentinel-sys -p sentineld && cd .. && make sentinel-check`
Expected: PASS.

- [x] **Step 5: Run the VM suite**

Run: `cd sentinel && cargo run -q -p xtask -- vmtest all`
Expected: `37/37 scenarios passed`, `guard_cgroup: PASS` among them. The other scenarios run the daemon in the root cgroup and print "the cgroup guard is off"; `freeze` still creates, freezes and releases quarantine cgroups (the daemon is exempt).

- [x] **Step 6: Document and commit**

Add to `sentinel/tests/vm/README.md`'s table:

```markdown
| `guard_cgroup` | With the daemon in `sg/daemon`, root is refused `cgroup.kill`, `cgroup.freeze`, `memory.max` and `cgroup.procs` there and `cgroup.kill`/`cgroup.freeze` of `sg`; `sg`'s other files and a sibling cgroup are untouched. |
```

```bash
git add sentinel/crates/sentinel-sys/src/marks.rs sentinel/crates/sentinel-ebpf \
  sentinel/crates/sentineld/src/loader.rs sentinel/tests/vm/scenarios/guard_cgroup.sh \
  sentinel/tests/vm/README.md
git commit -F - <<'MSG'
feat(sentinel): guard the daemon's cgroup and kill/freeze of its ancestors (S5 §1.5)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 12: Two rule-table sets in the kernel; hooks read `ACTIVE_SET` once

**Files:**
- Modify: `sentinel/crates/sentinel-common/src/rule.rs` (`NSETS`, slot functions), `sentinel/crates/sentinel-common/src/lib.rs:14`, `sentinel/crates/sentinel-common/src/wire.rs` (`EventHeader._pad0` → `set`)
- Modify: `sentinel/crates/sentinel-ebpf/src/{maps.rs,engine.rs,facts_kern.rs,observe.rs}`
- Modify: `sentinel/crates/sentineld/src/loader.rs` (`MAP_NAMES`), `sentinel/crates/ebpf-loadtest/src/main.rs` (`MAP_NAMES`)

Spec §1.6, kernel half. `RULES`, `RULE_COUNT`, `CIDRS`, `PORTS` and `UID_LITERALS` are doubled and `MOUNTS` is keyed by `(set, mnt_id)`; `ACTIVE_SET` names the set the hooks read. `fill_header` reads `ACTIVE_SET` once per event and records it in the header's spare byte; the lookup facts and the `bpf_loop` walk use that copy, so one event never mixes two sets. Set 0's slots and keys are exactly the single-set layout (`rule_slot(0, i) == i`, `mount_key(0, id) == id`), and `ACTIVE_SET` starts at 0, so with today's user space — which writes only set 0 — this commit changes nothing observable; Task 13 starts using set 1.

- [x] **Step 1: Write the failing tests**

Append to the `tests` module of `sentinel/crates/sentinel-common/src/rule.rs`:

```rust
    #[test]
    fn set_0_is_the_single_set_layout() {
        assert_eq!(rule_slot(0, 5), 5);
        assert_eq!(cidr_slot(0, 5), 5);
        assert_eq!(port_slot(0, 5), 5);
        assert_eq!(uid_slot(0, 5), 5);
        assert_eq!(mount_key(0, 77), 77);
    }

    #[test]
    fn the_two_sets_never_share_a_slot() {
        assert!(rule_slot(0, MAX_RULES as u32 - 1) < rule_slot(1, 0));
        assert!(cidr_slot(0, MAX_CIDRS as u32 - 1) < cidr_slot(1, 0));
        assert!(port_slot(0, MAX_PORT_SETS as u32 - 1) < port_slot(1, 0));
        assert!(uid_slot(0, MAX_UID_LITERALS as u32 - 1) < uid_slot(1, 0));
        assert_eq!(rule_slot(1, MAX_RULES as u32 - 1), (MAX_RULES * NSETS) as u32 - 1);
        assert_ne!(mount_key(1, 77), mount_key(0, 77));
        assert_eq!(mount_key(1, 77) >> 32, 1);
        assert_eq!(mount_key(1, 77) & 0xffff_ffff, 77);
    }
```

Append to the `tests` module of `sentinel/crates/sentinel-common/src/wire.rs`:

```rust
    #[test]
    fn the_header_records_the_rule_set() {
        assert_eq!(core::mem::offset_of!(EventHeader, set), 3);
        assert_eq!(size_of::<EventHeader>(), 80);
    }
```

In `sentinel/crates/sentineld/src/loader.rs` `tests`, set `MAP_NAMES.len() == 18` and add `assert!(MAP_NAMES.contains(&"ACTIVE_SET"));` to `the_trust_maps_and_links_are_pinned`.

Run: `cd sentinel && cargo test -p sentinel-common -p sentineld`
Expected: FAIL to compile — ``cannot find function `rule_slot` ``, ``no field `set` on type `EventHeader` ``.

- [x] **Step 2: The ABI**

In `sentinel/crates/sentinel-common/src/rule.rs`, after `MAX_PORT_SETS`, add:

```rust
/// The kernel holds two copies of every rule table; `ACTIVE_SET` names the
/// one the hooks read, and a swap writes the other (S5 §1.6).
pub const NSETS: usize = 2;

/// Index of rule `i` of `set` in `RULES`.
pub const fn rule_slot(set: u32, i: u32) -> u32 {
    set * MAX_RULES as u32 + i
}
/// Index of entry `i` of `set` in `CIDRS`.
pub const fn cidr_slot(set: u32, i: u32) -> u32 {
    set * MAX_CIDRS as u32 + i
}
/// Index of range `i` of `set` in `PORTS`.
pub const fn port_slot(set: u32, i: u32) -> u32 {
    set * MAX_PORT_SETS as u32 + i
}
/// Index of literal `i` of `set` in `UID_LITERALS`.
pub const fn uid_slot(set: u32, i: u32) -> u32 {
    set * MAX_UID_LITERALS as u32 + i
}
/// `MOUNTS` key: the set in the high half, the mount id in the low half.
/// Set 0's keys are plain mount ids, as before the tables were doubled.
pub const fn mount_key(set: u32, mnt_id: u64) -> u64 {
    ((set as u64) << 32) | (mnt_id & 0xffff_ffff)
}
```

In `sentinel/crates/sentinel-common/src/lib.rs`, replace the `pub use rule::{…};` line with:

```rust
pub use rule::{
    cidr_slot, eval, mount_key, port_slot, rule_slot, uid_slot, KRule, MAX_CIDRS, MAX_MOUNTS,
    MAX_PORT_SETS, MAX_RULES, MAX_UID_LITERALS, NSETS,
};
```

In `sentinel/crates/sentinel-common/src/wire.rs` `EventHeader`, replace `pub _pad0: u8,` with:

```rust
    /// The rule-table set (0 or 1) this event was evaluated against: the
    /// hook reads `ACTIVE_SET` once, in `fill_header` (S5 §1.6).
    pub set: u8,
```

- [x] **Step 3: The kernel side**

In `sentinel/crates/sentinel-ebpf/src/maps.rs`, add `NSETS` to the `sentinel_common::rule` import and replace the six table maps with:

```rust
#[map]
pub static RULES: Array<KRule> = Array::with_max_entries((MAX_RULES * NSETS) as u32, 0);
#[map]
pub static RULE_COUNT: Array<u32> = Array::with_max_entries(NSETS as u32, 0);
#[map]
pub static MOUNTS: HashMap<u64, u32> = HashMap::with_max_entries((MAX_MOUNTS * NSETS) as u32, 0);
#[map]
pub static CIDRS: Array<CidrEntry> = Array::with_max_entries((MAX_CIDRS * NSETS) as u32, 0);
#[map]
pub static PORTS: Array<PortRange> = Array::with_max_entries((MAX_PORT_SETS * NSETS) as u32, 0);
#[map]
pub static UID_LITERALS: Array<u32> = Array::with_max_entries((MAX_UID_LITERALS * NSETS) as u32, 0);
/// The rule-table set the hooks read: 0 or 1 (S5 §1.6).
#[map]
pub static ACTIVE_SET: Array<u32> = Array::with_max_entries(1, 0);
```

In `sentinel/crates/sentinel-ebpf/src/engine.rs`, replace the imports with:

```rust
use crate::maps::{ACTIVE_SET, CONFIG, HEARTBEAT, LOCKDOWN_COUNTS, RULES, RULE_COUNT};
use aya_ebpf::helpers::{bpf_ktime_get_ns, bpf_loop};
use sentinel_common::event::{Action, Mode};
use sentinel_common::facts::Facts;
use sentinel_common::rule::{eval as rule_match, rule_slot, MAX_RULES};
use sentinel_common::wire::RawEvent;
```

add after `count_lockdown`:

```rust
/// The rule-table set the hooks read now (S5 §1.6). Read once per event, in
/// `fill_header`; the facts and the walk then use the header's copy.
pub fn active_set() -> u32 {
    ACTIVE_SET.get(0).copied().unwrap_or(0) & 1
}
```

and replace `WalkCtx`, `walk_one` and `evaluate` with:

```rust
struct WalkCtx {
    kind: u8,
    /// The set this walk reads, fixed for the whole event.
    set: u32,
    facts: Facts,
    v: Verdict,
}

/// `bpf_loop` callback: one rule. Returns 0 to continue. The verifier checks
/// this body once (not once per unrolled iteration), which keeps the 64-rule
/// walk far inside the instruction budget.
unsafe extern "C" fn walk_one(i: u64, ctx: *mut core::ffi::c_void) -> i64 {
    let c = &mut *(ctx as *mut WalkCtx);
    if let Some(r) = RULES.get(rule_slot(c.set, i as u32)) {
        if r.on == c.kind && rule_match(r, &c.facts) {
            if c.v.matched < 0 {
                c.v.matched = i as i32;
            }
            if r.action == Action::Deny as u8 {
                if r.mode == Mode::Enforce as u8 {
                    if !c.v.deny {
                        c.v.matched = i as i32;
                    }
                    c.v.deny = true;
                } else {
                    c.v.would_deny = true;
                }
            }
        }
    }
    0
}

/// Walk `set`'s compiled kernel rules whose `on` equals `kind`; the first
/// Deny+Enforce match wins the deny and names the rule, else the first match
/// names it. Bounded by MAX_RULES (and `bpf_loop`'s own cap). `matched` is a
/// position within the set, which is what user space indexes its own copy by.
pub fn evaluate(kind: u8, facts: &Facts, set: u32) -> Verdict {
    let count = RULE_COUNT.get(set).copied().unwrap_or(0);
    let n = if count > MAX_RULES as u32 {
        MAX_RULES as u32
    } else {
        count
    };
    let mut c = WalkCtx {
        kind,
        set,
        facts: *facts,
        v: Verdict {
            matched: -1,
            deny: false,
            would_deny: false,
        },
    };
    unsafe {
        bpf_loop(
            n,
            walk_one as *mut core::ffi::c_void,
            &mut c as *mut WalkCtx as *mut core::ffi::c_void,
            0,
        );
    }
    c.v
}

/// Evaluate an event being built against the set its header names.
pub unsafe fn evaluate_event(p: *const RawEvent) -> Verdict {
    evaluate((*p).hdr.kind, &Facts((*p).hdr.facts), (*p).hdr.set as u32)
}
```

In `sentinel/crates/sentinel-ebpf/src/facts_kern.rs`: add `cidr_slot, port_slot, uid_slot` to the `sentinel_common::rule` import; in `fill_header` replace `(*ev).hdr._pad0 = 0;` with `(*ev).hdr.set = crate::engine::active_set() as u8;`; and in the three lookup loops read the header's set and index by it:

```rust
/// Destination CIDR facts: OR `slot_bit` for every used CIDR of the event's
/// set containing the address.
pub fn set_dest_facts(ev: *mut RawEvent, a: &shim::SockAddr) {
    let set = unsafe { (*ev).hdr.set } as u32;
    let mut i: u32 = 0;
    while i < MAX_CIDRS as u32 {
        if let Some(e) = CIDRS.get(cidr_slot(set, i)) {
            if e.used != 0 && e.family as u16 == a.family && cidr_match(&a.addr, e) {
                unsafe {
                    (*ev).hdr.facts[G_DEST] |= slot_bit((e.slot & 31) as usize);
                }
            }
        }
        i += 1;
    }
}

/// Destination port facts: OR `slot_bit` for every used range of the
/// event's set containing the port.
pub fn set_port_facts(ev: *mut RawEvent, port: u16) {
    let set = unsafe { (*ev).hdr.set } as u32;
    let mut i: u32 = 0;
    while i < MAX_PORT_SETS as u32 {
        if let Some(r) = PORTS.get(port_slot(set, i)) {
            if r.used != 0 && port >= r.lo && port <= r.hi {
                unsafe {
                    (*ev).hdr.facts[G_PORT] |= slot_bit((r.slot & 31) as usize);
                }
            }
        }
        i += 1;
    }
}

/// Literal-uid facts: OR `uid_literal_bit(i)` for each slot of the event's
/// set equal to `uid`. An unused slot holds `u32::MAX`.
pub fn set_uid_literal_facts(ev: *mut RawEvent, uid: u32) {
    let set = unsafe { (*ev).hdr.set } as u32;
    let mut i: u32 = 0;
    while i < MAX_UID_LITERALS as u32 {
        if let Some(v) = UID_LITERALS.get(uid_slot(set, i)) {
            if *v == uid && uid != u32::MAX {
                unsafe {
                    (*ev).hdr.facts[G_UID] |= uid_literal_bit(i as usize);
                }
            }
        }
        i += 1;
    }
}
```

In `sentinel/crates/sentinel-ebpf/src/observe.rs`: replace every `crate::engine::evaluate((*p).hdr.kind, &Facts((*p).hdr.facts))` with `crate::engine::evaluate_event(p)` (ten sites: exec, connect, listen, open, memfd, ptrace, module, bpf, signal, write_refused; the three that take `.matched` keep it); add `use sentinel_common::rule::mount_key;`; and in `try_exec` replace the `MOUNTS` lookup with:

```rust
        // exe_on: (set, mnt_id) -> slot bits of the set this event reads.
        if let Some(bit) =
            crate::maps::MOUNTS.get(&mount_key((*p).hdr.set as u32, info.mnt_id as u64))
        {
            (*p).hdr.facts[G_MOUNT] |= *bit;
        }
```

- [x] **Step 4: Name the new map**

In `sentinel/crates/sentineld/src/loader.rs`, `MAP_NAMES` becomes `[&str; 18]` with `"ACTIVE_SET"` appended; in `sentinel/crates/ebpf-loadtest/src/main.rs` the same. Neither writes `ACTIVE_SET` yet: it reads 0, and both write set 0's slots, whose indices and keys are unchanged.

- [x] **Step 5: Run the tests and the suite**

Run: `cd sentinel && cargo test -p sentinel-common -p sentineld && cd .. && make sentinel-check`
Expected: PASS.

- [x] **Step 6: Run the VM suite**

Run: `cd sentinel && cargo run -q -p xtask -- vmtest all`
Expected: `37/37 scenarios passed` — every rule-driven scenario (`deny`, `exe_on`, `rules`, `connect`, `rule_swap_mounts`, `apply_generation`) behaves exactly as before on set 0.

- [x] **Step 7: Commit**

```bash
git add sentinel/crates/sentinel-common sentinel/crates/sentinel-ebpf \
  sentinel/crates/sentineld/src/loader.rs sentinel/crates/ebpf-loadtest/src/main.rs
git commit -F - <<'MSG'
feat(sentinel-ebpf): two rule-table sets; hooks read ACTIVE_SET once per event (S5 §1.6)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 13: The atomic swap — write the inactive set, flip, wait

**Files:**
- Create: `sentinel/tests/vm/payloads/exec_loop.c`, `sentinel/tests/vm/payloads/connect_loop.c`, `sentinel/tests/vm/scenarios/swap_atomic.sh`
- Modify: `sentinel/crates/sentinel-sys/src/bpfsys.rs` (`RcuBarrier`)
- Modify: `sentinel/crates/sentineld/src/plan.rs` (module doc, `TableSink`, `apply_tables`, `write_planned`, tests), `sentinel/crates/sentineld/src/loader.rs:576-698` (sinks), `sentinel/crates/sentineld/src/kernel.rs:34-37` (doc)
- Modify: `sentinel/tests/vm/README.md`

Spec §1.6, user half. `apply_tables` reads `ACTIVE_SET`, plans against the other set's `MOUNTS` keys, waits for an RCU grace period (a reader from the flip before last may still walk the set about to be overwritten), writes every table of that set, flips `ACTIVE_SET` with one 4-byte update, and waits again so `LoadGeneration` returns only when no hook still reads the old set. The wait is a dummy update of a one-slot `ARRAY_OF_MAPS`, which the kernel returns from only after `synchronize_rcu()` (spike row d). A planning or write error leaves the old set active and untouched; a failed wait after the flip is logged, not failed — the new set is already in force and the next swap waits before reusing the old one. `FakeKernel` needs no change: the `Kernel` trait's `swap_rules` keeps its signature, and the swap's sequencing is unit-tested through `TableSink` in `plan.rs`, as today.

- [x] **Step 1: Write the payloads and the failing scenario**

Create `sentinel/tests/vm/payloads/exec_loop.c`:

```c
/* exec_loop PATH STOPFILE: fork and exec PATH until STOPFILE exists; print
 * how many execs ran (child exited 0), were refused (exec failed with
 * EPERM) or failed otherwise. */
#include <errno.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	long ran = 0, refused = 0, other = 0;

	if (argc != 3) {
		fprintf(stderr, "usage: exec_loop PATH STOPFILE\n");
		return 2;
	}
	while (access(argv[2], F_OK) != 0) {
		int st;
		pid_t p = fork();

		if (p == 0) {
			execl(argv[1], argv[1], (char *)0);
			_exit(errno == EPERM ? 126 : 127);
		}
		if (p < 0 || waitpid(p, &st, 0) < 0) {
			other++;
			continue;
		}
		if (WIFEXITED(st) && WEXITSTATUS(st) == 0)
			ran++;
		else if (WIFEXITED(st) && WEXITSTATUS(st) == 126)
			refused++;
		else
			other++;
	}
	printf("ran=%ld refused=%ld other=%ld\n", ran, refused, other);
	return 0;
}
```

Create `sentinel/tests/vm/payloads/connect_loop.c`:

```c
/* connect_loop ADDR PORT STOPFILE: non-blocking TCP connects until STOPFILE
 * exists; print how many were refused with EPERM and how many were not. */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	struct sockaddr_in sa;
	long eperm = 0, other = 0;

	if (argc != 4) {
		fprintf(stderr, "usage: connect_loop ADDR PORT STOPFILE\n");
		return 2;
	}
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((unsigned short)atoi(argv[2]));
	if (inet_pton(AF_INET, argv[1], &sa.sin_addr) != 1)
		return 2;
	while (access(argv[3], F_OK) != 0) {
		int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);

		if (s < 0) {
			other++;
			continue;
		}
		if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) < 0 && errno == EPERM)
			eperm++;
		else
			other++;
		close(s);
	}
	printf("eperm=%ld other=%ld\n", eperm, other);
	return 0;
}
```

Create `sentinel/tests/vm/scenarios/swap_atomic.sh`:

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §1.6: a rule swap is atomic. While
# LoadGeneration alternates between two rule sets that both deny exec from
# /dev/shm and connects to 10.0.2.99:9 — at different slots and table
# positions — tight exec and connect loops never get through: no event is
# evaluated against an empty or half-written set. The old swap set
# RULE_COUNT to 0 while it wrote, and let some through.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/sa
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/ra $D/rb $D/rules $D/alerts
# Low severity: thousands of denials, none broadcast to the console.
cat >$D/ra/b.toml <<'TOML'
[[rule]]
id       = "deny-shm"
desc     = "no exec from /dev/shm"
on       = "exec"
severity = "low"
action   = "deny"
match    = { exe_on = ["/dev/shm"] }

[[rule]]
id       = "deny-net"
desc     = "no connect to the test address"
on       = "connect"
severity = "low"
action   = "deny"
match    = { dest = ["10.0.2.99/32"], port = [9] }
TOML
# Set B: the same denials behind earlier-sorting rules, which move every
# rule position, the exe_on mount slot and the CIDR and port slots.
cp $D/ra/b.toml $D/rb/b.toml
cat >$D/rb/a.toml <<'TOML'
[[rule]]
id       = "shift-mount"
desc     = "takes exe_on slot 0"
on       = "exec"
severity = "low"
action   = "alert"
match    = { exe_on = ["/tmp"] }

[[rule]]
id       = "shift-net"
desc     = "takes the first CIDR and port slots"
on       = "connect"
severity = "low"
action   = "alert"
match    = { dest = ["192.0.2.0/24"], port = [1, 2, 3] }
TOML
cp $D/ra/b.toml $D/rules/
CC=$(command -v cc || command -v clang)
"$CC" -o $D/exec_loop tests/vm/payloads/exec_loop.c
"$CC" -o $D/connect_loop tests/vm/payloads/connect_loop.c
cp /bin/true /dev/shm/t

./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock --state $D/state >$D/out 2>$D/err &
i=0
until grep -qF "sentineld: ready" $D/err 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: never became ready"; cat $D/err; exit 1; }
    sleep 0.2
done

# Both sets deny, each checked once before the storm.
for dir in $D/rb $D/ra; do
    timeout 20 $CLI load-generation gen-check "$dir" >/dev/null 2>&1 || { echo "ASSERT FAIL: load $dir"; exit 1; }
    rc=0; /dev/shm/t || rc=$?
    [ "$rc" -ne 0 ] || { echo "ASSERT FAIL: $dir does not deny /dev/shm"; exit 1; }
done

: >$D/swaps
(
    i=0
    while [ "$i" -lt 40 ]; do
        i=$((i + 1))
        if [ $((i % 2)) -eq 0 ]; then dir=$D/ra; else dir=$D/rb; fi
        timeout 20 $CLI load-generation "gen-$i" "$dir" >/dev/null 2>&1 && echo ok >>$D/swaps
    done
    touch $D/stop
) &
SWAPPER=$!
timeout 300 $D/exec_loop /dev/shm/t $D/stop >$D/exec.out &
EXEC=$!
timeout 300 $D/connect_loop 10.0.2.99 9 $D/stop >$D/connect.out &
CONN=$!
wait "$SWAPPER"
wait "$EXEC" || { echo "ASSERT FAIL: exec_loop did not finish"; exit 1; }
wait "$CONN" || { echo "ASSERT FAIL: connect_loop did not finish"; exit 1; }
cat $D/exec.out $D/connect.out
swaps=$(wc -l <$D/swaps)
echo "swaps: $swaps"
[ "$swaps" -eq 40 ] || { echo "ASSERT FAIL: only $swaps of 40 swaps succeeded"; exit 1; }
grep -q "^ran=0 " $D/exec.out || { echo "ASSERT FAIL: an exec from /dev/shm ran during a swap"; exit 1; }
grep -q " other=0$" $D/connect.out || { echo "ASSERT FAIL: a connect got through during a swap"; exit 1; }
echo "swap_atomic: PASS"
```

Run: `cd sentinel && cargo run -q -p xtask -- vmtest swap_atomic`
Expected: FAIL with `ASSERT FAIL: an exec from /dev/shm ran during a swap` or `… a connect got through during a swap` — today's swap zeroes `RULE_COUNT` while it writes. (If a run happens to pass on the old code, run it again: the window is a few hundred map writes per swap, and the connect loop makes tens of thousands of attempts; record the failing run's output in the task's PR description.)

- [x] **Step 2: Write the failing unit tests**

In `sentinel/crates/sentineld/src/plan.rs` `tests`, replace everything from `#[derive(Default)] struct Log` to the end of the module (the `Log` sink, `one_rule_tables`, and the tests `apply_zeroes_the_count_first_and_publishes_it_last`, `a_failed_write_leaves_the_count_at_zero_and_says_rules_are_off`, `a_planning_failure_writes_nothing`) with the code below; the planner tests above it (`a_slot_shift_replaces_the_mount_bits_exactly` through `every_capacity_overflow_is_an_error_from_the_planner`) stay as they are:

```rust
    #[derive(Default)]
    struct Log {
        ops: Vec<String>,
        fail_on: Option<&'static str>,
        active: u32,
        barriers: usize,
        /// The n-th barrier (1-based) fails.
        fail_barrier: Option<usize>,
    }

    impl Log {
        fn op(&mut self, name: &'static str, text: String) -> Result<(), KernelError> {
            if self.fail_on == Some(name) {
                return Err(KernelError(format!("{name} refused")));
            }
            self.ops.push(text);
            Ok(())
        }
    }

    impl TableSink for Log {
        fn active_set(&mut self) -> Result<u32, KernelError> {
            Ok(self.active)
        }
        fn set_active(&mut self, set: u32) -> Result<(), KernelError> {
            self.op("active", format!("active {set}"))?;
            self.active = set;
            Ok(())
        }
        fn rcu_barrier(&mut self) -> Result<(), KernelError> {
            self.barriers += 1;
            if self.fail_barrier == Some(self.barriers) {
                return Err(KernelError("barrier refused".to_string()));
            }
            self.ops.push("barrier".to_string());
            Ok(())
        }
        fn set_rule_count(&mut self, set: u32, n: u32) -> Result<(), KernelError> {
            self.op("count", format!("count {set} {n}"))
        }
        fn set_rule(&mut self, set: u32, i: u32, _: &KRule) -> Result<(), KernelError> {
            self.op("rule", format!("rule {set} {i}"))
        }
        fn mount_ids(&mut self, _set: u32) -> Result<Vec<u64>, KernelError> {
            Ok(vec![99])
        }
        fn mount_set(&mut self, set: u32, id: u64, bits: u32) -> Result<(), KernelError> {
            self.op("mount", format!("mount {set} {id} {bits}"))
        }
        fn mount_del(&mut self, set: u32, id: u64) -> Result<(), KernelError> {
            self.op("del", format!("del {set} {id}"))
        }
        fn set_cidr(&mut self, set: u32, i: u32, _: &CidrEntry) -> Result<(), KernelError> {
            self.op("cidr", format!("cidr {set} {i}"))
        }
        fn set_port(&mut self, set: u32, i: u32, _: &PortRange) -> Result<(), KernelError> {
            self.op("port", format!("port {set} {i}"))
        }
        fn set_uid(&mut self, set: u32, i: u32, _: u32) -> Result<(), KernelError> {
            self.op("uid", format!("uid {set} {i}"))
        }
    }

    fn one_rule_tables() -> Tables {
        let mut t = tables(&["/tmp"]);
        t.rules = vec![KRule::empty(
            EventKind::Exec,
            Action::Alert,
            Mode::Enforce,
            0,
        )];
        t
    }

    #[test]
    fn a_swap_waits_writes_the_inactive_set_flips_and_waits_again() {
        let mut log = Log::default(); // set 0 is active
        apply_tables(&mut log, &one_rule_tables(), resolver).unwrap();
        let ops = &log.ops;
        assert_eq!(ops[0], "barrier", "readers of set 1 from the flip before last");
        assert_eq!(ops[1], "count 1 0");
        let n = ops.len();
        assert_eq!(ops[n - 3], "count 1 1", "the count is published last");
        assert_eq!(ops[n - 2], "active 1");
        assert_eq!(ops[n - 1], "barrier");
        for o in &ops[1..n - 2] {
            assert_eq!(o.split(' ').nth(1), Some("1"), "{o} touches the active set");
        }
        assert!(ops.contains(&"del 1 99".to_string()));
    }

    #[test]
    fn swaps_alternate_between_the_two_sets() {
        let mut log = Log::default();
        apply_tables(&mut log, &one_rule_tables(), resolver).unwrap();
        log.ops.clear();
        apply_tables(&mut log, &one_rule_tables(), resolver).unwrap();
        assert!(log.ops.contains(&"count 0 1".to_string()));
        assert!(log.ops.contains(&"active 0".to_string()));
        assert_eq!(log.active, 0);
    }

    #[test]
    fn a_failed_write_leaves_the_old_set_active() {
        let mut log = Log {
            fail_on: Some("rule"),
            ..Log::default()
        };
        let err = apply_tables(&mut log, &one_rule_tables(), resolver).unwrap_err();
        assert!(err.0.contains("the old ones stay active"), "{}", err.0);
        assert_eq!(log.active, 0);
        assert!(!log.ops.iter().any(|o| o.starts_with("active")));
    }

    #[test]
    fn a_failed_first_wait_changes_nothing() {
        let mut log = Log {
            fail_barrier: Some(1),
            ..Log::default()
        };
        let err = apply_tables(&mut log, &one_rule_tables(), resolver).unwrap_err();
        assert!(err.0.contains("no rule was changed"), "{}", err.0);
        assert!(log.ops.is_empty(), "{:?}", log.ops);
    }

    #[test]
    fn a_failed_wait_after_the_flip_is_not_a_failed_swap() {
        let mut log = Log {
            fail_barrier: Some(2),
            ..Log::default()
        };
        apply_tables(&mut log, &one_rule_tables(), resolver).unwrap();
        assert_eq!(log.active, 1);
    }

    #[test]
    fn a_planning_failure_writes_nothing() {
        let t = Tables {
            port_sets: vec![vec![(1, 1); MAX_PORT_SETS + 1]],
            ..Tables::default()
        };
        let mut log = Log::default();
        let err = apply_tables(&mut log, &t, resolver).unwrap_err();
        assert!(!err.0.contains("stay active"), "{}", err.0);
        assert!(log.ops.is_empty());
    }
```

Add to the `tests` module of `sentinel/crates/sentinel-sys/src/bpfsys.rs`:

```rust
    #[test]
    fn the_map_create_attr_matches_the_kernel_layout() {
        assert_eq!(size_of::<MapCreateAttr>(), 44);
        assert_eq!(offset_of!(MapCreateAttr, inner_map_fd), 20);
        assert_eq!(offset_of!(MapCreateAttr, map_name), 28);
    }
```

Run: `cd sentinel && cargo test -p sentineld plan::tests && cargo test -p sentinel-sys bpfsys`
Expected: FAIL to compile — ``method `active_set` is not a member of trait `TableSink` ``, ``cannot find type `MapCreateAttr` ``.

- [x] **Step 3: The RCU barrier**

In `sentinel/crates/sentinel-sys/src/bpfsys.rs`, add the import `use std::os::fd::AsFd;` and, after `task_storage_get`:

```rust
const BPF_MAP_CREATE: libc::c_long = 0;
const BPF_MAP_TYPE_ARRAY: u32 = 2;
const BPF_MAP_TYPE_ARRAY_OF_MAPS: u32 = 12;

/// `union bpf_attr` as `BPF_MAP_CREATE` reads it, up to `map_name`; the
/// kernel zero-fills the rest.
#[repr(C)]
#[derive(Debug, Default)]
pub struct MapCreateAttr {
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
    pub inner_map_fd: u32,
    pub numa_node: u32,
    pub map_name: [u8; 16],
}

fn map_create(map_type: u32, inner: Option<BorrowedFd<'_>>, name: &str) -> io::Result<OwnedFd> {
    let mut attr = MapCreateAttr {
        map_type,
        key_size: 4,
        value_size: 4,
        max_entries: 1,
        inner_map_fd: inner.map_or(0, |f| f.as_raw_fd() as u32),
        ..MapCreateAttr::default()
    };
    let n = name.len().min(15);
    attr.map_name[..n].copy_from_slice(&name.as_bytes()[..n]);
    let fd = sys_bpf(BPF_MAP_CREATE, &mut attr)?;
    // SAFETY: the kernel just returned this fd; nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// Waits out an RCU grace period (S5 §1.6). The kernel returns from an
/// update of a map-in-map only after `synchronize_rcu()`
/// (`maybe_wait_bpf_programs`), so when `wait` returns, every BPF program
/// that was running when it was called — every hook that read the old
/// `ACTIVE_SET` — has finished. A fixed sleep would be racy on a
/// preemptible kernel.
#[derive(Debug)]
pub struct RcuBarrier {
    outer: OwnedFd,
    inner: OwnedFd,
}

impl RcuBarrier {
    pub fn new() -> io::Result<RcuBarrier> {
        let inner = map_create(BPF_MAP_TYPE_ARRAY, None, "sentinel_rcu_in")?;
        let outer = map_create(BPF_MAP_TYPE_ARRAY_OF_MAPS, Some(inner.as_fd()), "sentinel_rcu")?;
        Ok(RcuBarrier { outer, inner })
    }

    pub fn wait(&self) -> io::Result<()> {
        let key = 0u32;
        let value = self.inner.as_raw_fd() as u32;
        let mut attr = ElemAttr {
            map_fd: self.outer.as_raw_fd() as u32,
            key: &key as *const u32 as u64,
            value: &value as *const u32 as u64,
            ..ElemAttr::default()
        };
        sys_bpf(BPF_MAP_UPDATE_ELEM, &mut attr).map(|_| ())
    }
}
```

**If spike row d failed** (the update returned before the program ended), `wait` cannot be a grace period. Replace its body with `std::thread::sleep(std::time::Duration::from_millis(50)); Ok(())`, keep `new` (the maps are harmless), and record in §1.8 that the swap's drain is a 50 ms sleep (LSM programs run in microseconds; a preempted one could outlive it).

- [x] **Step 4: The swap in `plan.rs`**

In `sentinel/crates/sentineld/src/plan.rs`, replace the module doc's last paragraph (from "A swap must replace the tables exactly" through "before the first write.") with:

```rust
//! A swap must replace the tables exactly: anything left over from the old
//! set (a `MOUNTS` slot bit, a `used = 1` port entry) silently changes what
//! the new rules match. So every map is described in full here -- unused
//! tails included -- and every capacity check happens here, before the
//! first write. The kernel holds two sets; a swap writes the one the hooks
//! do not read and then flips `ACTIVE_SET` (S5 §1.6).
```

replace the `TableSink` trait with:

```rust
/// The maps a swap writes, behind one seam so the real map types (loaded
/// object, or re-opened pins) share the sequencing in [`apply_tables`].
pub trait TableSink {
    /// The set the hooks read now (`ACTIVE_SET[0] & 1`).
    fn active_set(&mut self) -> Result<u32, KernelError>;
    /// Point the hooks at `set`: one 4-byte map update.
    fn set_active(&mut self, set: u32) -> Result<(), KernelError>;
    /// Return once every BPF program that was running at the call has
    /// finished (an RCU grace period).
    fn rcu_barrier(&mut self) -> Result<(), KernelError>;
    fn set_rule_count(&mut self, set: u32, n: u32) -> Result<(), KernelError>;
    fn set_rule(&mut self, set: u32, i: u32, r: &KRule) -> Result<(), KernelError>;
    /// The mount ids `MOUNTS` holds for `set`.
    fn mount_ids(&mut self, set: u32) -> Result<Vec<u64>, KernelError>;
    fn mount_set(&mut self, set: u32, id: u64, bits: u32) -> Result<(), KernelError>;
    fn mount_del(&mut self, set: u32, id: u64) -> Result<(), KernelError>;
    fn set_cidr(&mut self, set: u32, i: u32, e: &CidrEntry) -> Result<(), KernelError>;
    fn set_port(&mut self, set: u32, i: u32, p: &PortRange) -> Result<(), KernelError>;
    fn set_uid(&mut self, set: u32, i: u32, v: u32) -> Result<(), KernelError>;
}
```

and replace `apply_tables` and `write_planned` with:

```rust
/// Plan, then write the set the hooks do not read, flip `ACTIVE_SET`, and
/// wait for the hooks still on the old set (S5 §1.6). Kernel rules are never
/// off: until the flip every hook reads the old, complete set; after it, the
/// new, complete one. A planning or write error leaves the old set active
/// and untouched.
pub fn apply_tables(
    sink: &mut dyn TableSink,
    t: &Tables,
    mount_id_for: impl Fn(&str) -> Option<u64>,
) -> Result<(), KernelError> {
    let active = sink.active_set()? & 1;
    let next = 1 - active;
    let existing = sink.mount_ids(next)?;
    let w = plan_tables(t, mount_id_for, &existing)?;
    // `next` was the active set before the previous flip: a hook that read
    // ACTIVE_SET then may still be walking it. Wait it out before writing.
    sink.rcu_barrier()
        .map_err(|e| KernelError(format!("no rule was changed: {e}")))?;
    write_planned(sink, next, &w)
        .and_then(|()| sink.set_active(next))
        .map_err(|e| {
            KernelError(format!(
                "the new rules were not loaded; the old ones stay active: {e}"
            ))
        })?;
    // The new set is in force whatever happens here; the next swap waits
    // again before it writes over the old one.
    if let Err(e) = sink.rcu_barrier() {
        eprintln!("sentineld: the new rules are active; waiting for hooks on the old set failed: {e}");
    }
    Ok(())
}

fn write_planned(sink: &mut dyn TableSink, set: u32, w: &TableWrites) -> Result<(), KernelError> {
    sink.set_rule_count(set, 0)?;
    // Stale keys first: each set's MOUNTS keys fit MAX_MOUNTS.
    for id in &w.mounts_delete {
        sink.mount_del(set, *id)?;
    }
    for (id, bits) in &w.mounts {
        sink.mount_set(set, *id, *bits)?;
    }
    for (i, e) in w.cidrs.iter().enumerate() {
        sink.set_cidr(set, i as u32, e)?;
    }
    for (i, p) in w.ports.iter().enumerate() {
        sink.set_port(set, i as u32, p)?;
    }
    for (i, v) in w.uids.iter().enumerate() {
        sink.set_uid(set, i as u32, *v)?;
    }
    for (i, r) in w.rules.iter().enumerate() {
        sink.set_rule(set, i as u32, r)?;
    }
    sink.set_rule_count(set, w.rule_count())
}
```

In `sentinel/crates/sentineld/src/kernel.rs`, replace the doc comment of `swap_rules` with:

```rust
    /// Replace the kernel rule tables (spec §11.3, S5 §1.6): write the set
    /// the hooks do not read, flip `ACTIVE_SET`, wait out an RCU grace
    /// period. Kernel rules are never off during a swap, and a failed write
    /// leaves the old set active.
```

- [x] **Step 5: The sinks and the barrier in the loader**

In `sentinel/crates/sentineld/src/loader.rs`, add `use sentinel_common::rule::{cidr_slot, mount_key, port_slot, rule_slot, uid_slot};` and the field

```rust
    /// The swap's grace-period wait (S5 §1.6).
    barrier: sentinel_sys::bpfsys::RcuBarrier,
```

to `RealKernel`. In `load`, create it once, right after `let btf = …;`:

```rust
        let barrier = sentinel_sys::bpfsys::RcuBarrier::new()
            .map_err(|e| KernelError(format!("the swap's RCU barrier maps: {e}")))?;
```

add `barrier,` to both `RealKernel { … }` literals, and in the fresh path change `write_tables(&mut bpf, tables)?;` to `write_tables(&mut bpf, &barrier, tables)?;`. Replace the swap's sinks — from `/// The swap's map writes against the loaded object.` through the end of `impl TableSink for PinnedSink` (`BpfSink`, `map_err`, its `impl`, `PinnedSink` and its `impl`) — and the two functions `write_tables` and `write_tables_pinned` with the code below. Keep `resolve_mount`, which sits between them, as it is.

```rust
/// The swap's map writes against the loaded object.
struct BpfSink<'a> {
    bpf: &'a mut aya::Ebpf,
    barrier: &'a sentinel_sys::bpfsys::RcuBarrier,
}

fn map_err(name: &str, i: impl std::fmt::Display, e: impl std::fmt::Display) -> KernelError {
    KernelError(format!("{name}[{i}]: {e}"))
}

impl TableSink for BpfSink<'_> {
    fn active_set(&mut self) -> Result<u32, KernelError> {
        let a = array::<u32>(self.bpf, "ACTIVE_SET")?;
        a.get(&0, 0).map_err(|e| map_err("ACTIVE_SET", 0, e))
    }
    fn set_active(&mut self, set: u32) -> Result<(), KernelError> {
        set_array(self.bpf, "ACTIVE_SET", 0, set)
    }
    fn rcu_barrier(&mut self) -> Result<(), KernelError> {
        self.barrier
            .wait()
            .map_err(|e| KernelError(format!("RCU barrier: {e}")))
    }
    fn set_rule_count(&mut self, set: u32, n: u32) -> Result<(), KernelError> {
        set_array(self.bpf, "RULE_COUNT", set, n)
    }
    fn set_rule(&mut self, set: u32, i: u32, r: &KRule) -> Result<(), KernelError> {
        set_array(self.bpf, "RULES", rule_slot(set, i), PodRule(*r))
    }
    fn mount_ids(&mut self, set: u32) -> Result<Vec<u64>, KernelError> {
        let m = hash_map::<u64, u32>(self.bpf, "MOUNTS")?;
        Ok(m.keys()
            .filter_map(Result::ok)
            .filter(|k| k >> 32 == set as u64)
            .map(|k| k & 0xffff_ffff)
            .collect())
    }
    fn mount_set(&mut self, set: u32, id: u64, bits: u32) -> Result<(), KernelError> {
        let mut m = hash_map::<u64, u32>(self.bpf, "MOUNTS")?;
        m.insert(&mount_key(set, id), &bits, 0)
            .map_err(|e| map_err("MOUNTS", id, e))
    }
    fn mount_del(&mut self, set: u32, id: u64) -> Result<(), KernelError> {
        let mut m = hash_map::<u64, u32>(self.bpf, "MOUNTS")?;
        m.remove(&mount_key(set, id))
            .map_err(|e| map_err("MOUNTS", id, e))
    }
    fn set_cidr(&mut self, set: u32, i: u32, e: &CidrEntry) -> Result<(), KernelError> {
        set_array(self.bpf, "CIDRS", cidr_slot(set, i), PodCidr(*e))
    }
    fn set_port(&mut self, set: u32, i: u32, p: &PortRange) -> Result<(), KernelError> {
        set_array(self.bpf, "PORTS", port_slot(set, i), PodPort(*p))
    }
    fn set_uid(&mut self, set: u32, i: u32, v: u32) -> Result<(), KernelError> {
        set_array(self.bpf, "UID_LITERALS", uid_slot(set, i), v)
    }
}

/// The same writes against the pinned maps, for a restart that reused the
/// pins: the loaded object's own maps are not the ones the attached programs
/// read. Every map is opened up front, so a missing pin fails before any write.
struct PinnedSink<'a> {
    active: aya::maps::Array<aya::maps::MapData, u32>,
    count: aya::maps::Array<aya::maps::MapData, u32>,
    rules: aya::maps::Array<aya::maps::MapData, PodRule>,
    mounts: aya::maps::HashMap<aya::maps::MapData, u64, u32>,
    cidrs: aya::maps::Array<aya::maps::MapData, PodCidr>,
    ports: aya::maps::Array<aya::maps::MapData, PodPort>,
    uids: aya::maps::Array<aya::maps::MapData, u32>,
    barrier: &'a sentinel_sys::bpfsys::RcuBarrier,
}

impl<'a> PinnedSink<'a> {
    fn open(barrier: &'a sentinel_sys::bpfsys::RcuBarrier) -> Result<PinnedSink<'a>, KernelError> {
        Ok(PinnedSink {
            active: pinned_array("ACTIVE_SET")?,
            count: pinned_array("RULE_COUNT")?,
            rules: pinned_array("RULES")?,
            mounts: pinned_hash("MOUNTS")?,
            cidrs: pinned_array("CIDRS")?,
            ports: pinned_array("PORTS")?,
            uids: pinned_array("UID_LITERALS")?,
            barrier,
        })
    }
}

impl TableSink for PinnedSink<'_> {
    fn active_set(&mut self) -> Result<u32, KernelError> {
        self.active
            .get(&0, 0)
            .map_err(|e| map_err("ACTIVE_SET", 0, e))
    }
    fn set_active(&mut self, set: u32) -> Result<(), KernelError> {
        self.active
            .set(0, &set, 0)
            .map_err(|e| map_err("ACTIVE_SET", 0, e))
    }
    fn rcu_barrier(&mut self) -> Result<(), KernelError> {
        self.barrier
            .wait()
            .map_err(|e| KernelError(format!("RCU barrier: {e}")))
    }
    fn set_rule_count(&mut self, set: u32, n: u32) -> Result<(), KernelError> {
        self.count
            .set(set, &n, 0)
            .map_err(|e| map_err("RULE_COUNT", set, e))
    }
    fn set_rule(&mut self, set: u32, i: u32, r: &KRule) -> Result<(), KernelError> {
        self.rules
            .set(rule_slot(set, i), &PodRule(*r), 0)
            .map_err(|e| map_err("RULES", rule_slot(set, i), e))
    }
    fn mount_ids(&mut self, set: u32) -> Result<Vec<u64>, KernelError> {
        Ok(self
            .mounts
            .keys()
            .filter_map(Result::ok)
            .filter(|k| k >> 32 == set as u64)
            .map(|k| k & 0xffff_ffff)
            .collect())
    }
    fn mount_set(&mut self, set: u32, id: u64, bits: u32) -> Result<(), KernelError> {
        self.mounts
            .insert(&mount_key(set, id), &bits, 0)
            .map_err(|e| map_err("MOUNTS", id, e))
    }
    fn mount_del(&mut self, set: u32, id: u64) -> Result<(), KernelError> {
        self.mounts
            .remove(&mount_key(set, id))
            .map_err(|e| map_err("MOUNTS", id, e))
    }
    fn set_cidr(&mut self, set: u32, i: u32, e: &CidrEntry) -> Result<(), KernelError> {
        self.cidrs
            .set(cidr_slot(set, i), &PodCidr(*e), 0)
            .map_err(|e| map_err("CIDRS", cidr_slot(set, i), e))
    }
    fn set_port(&mut self, set: u32, i: u32, p: &PortRange) -> Result<(), KernelError> {
        self.ports
            .set(port_slot(set, i), &PodPort(*p), 0)
            .map_err(|e| map_err("PORTS", port_slot(set, i), e))
    }
    fn set_uid(&mut self, set: u32, i: u32, v: u32) -> Result<(), KernelError> {
        self.uids
            .set(uid_slot(set, i), &v, 0)
            .map_err(|e| map_err("UID_LITERALS", uid_slot(set, i), e))
    }
}

fn write_tables(
    bpf: &mut aya::Ebpf,
    barrier: &sentinel_sys::bpfsys::RcuBarrier,
    t: &sentinel_rules::compile::Tables,
) -> Result<(), KernelError> {
    apply_tables(&mut BpfSink { bpf, barrier }, t, resolve_mount)
}

fn write_tables_pinned(
    barrier: &sentinel_sys::bpfsys::RcuBarrier,
    t: &sentinel_rules::compile::Tables,
) -> Result<(), KernelError> {
    apply_tables(&mut PinnedSink::open(barrier)?, t, resolve_mount)
}
```

and in `impl Kernel for RealKernel` replace `swap_rules` with:

```rust
    fn swap_rules(&mut self, tables: &sentinel_rules::compile::Tables) -> Result<(), KernelError> {
        if self.reused_pins {
            return write_tables_pinned(&self.barrier, tables);
        }
        write_tables(&mut self.bpf, &self.barrier, tables)
    }
```

The fresh path's first `write_tables` finds `ACTIVE_SET` at 0, writes set 1 and flips to it before anything is attached; the waits cost one grace period each and no hook is running yet.

- [x] **Step 6: Run the tests and the suite**

Run: `cd sentinel && cargo test -p sentineld -p sentinel-sys && cd .. && make sentinel-check`
Expected: PASS, the six rewritten `plan` tests included.

- [x] **Step 7: Run the VM suite**

Run: `cd sentinel && cargo run -q -p xtask -- vmtest all`
Expected: `38/38 scenarios passed`: `swap_atomic` PASS (`ran=0 …`, `… other=0`, `swaps: 40`), and `rule_swap_mounts` and `apply_generation` still PASS (each swap now lands in the other set, with that set's `MOUNTS` keys replaced exactly).

- [x] **Step 8: Document and commit**

Add to `sentinel/tests/vm/README.md`'s table:

```markdown
| `swap_atomic` | During 40 `LoadGeneration` swaps between two rule sets that both deny exec from `/dev/shm` and connects to 10.0.2.99:9 at different slots, a tight exec loop never runs the binary and a tight connect loop is always refused. |
```

```bash
git add sentinel/crates/sentinel-sys/src/bpfsys.rs sentinel/crates/sentineld/src/plan.rs \
  sentinel/crates/sentineld/src/loader.rs sentinel/crates/sentineld/src/kernel.rs \
  sentinel/tests/vm/payloads/exec_loop.c sentinel/tests/vm/payloads/connect_loop.c \
  sentinel/tests/vm/scenarios/swap_atomic.sh sentinel/tests/vm/README.md
git commit -F - <<'MSG'
feat(sentineld): atomic rule swap — write the inactive set, flip, wait out RCU (S5 §1.6)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 14: Full verification, the ABI notes and the spec

**Files:**
- Modify: `sentinel/crates/sentinel-ebpf/README.md` (whole file), `docs/superpowers/specs/2026-12-02-sentinel-s5-design.md` (new §1.8 after §1.7)

- [x] **Step 1: The whole suite**

Run: `make check`
Expected: PASS — fmt, clippy `-D warnings` and tests for `aios-cli` (stable) and `sentinel` (nightly), the eBPF object build, bats (with `sentinel-pkgbuild.bats`), pytest.

- [x] **Step 2: Every VM scenario**

Run: `cd sentinel && cargo run -q -p xtask -- vmtest all 2>&1 | tail -45`
Expected: `38/38 scenarios passed` — the 30 from S4 plus `restart_trusted`, `guard_bpf_fd`, `bpf_loaders`, `guard_hardlink`, `guard_bindmount`, `guard_mountns`, `guard_cgroup`, `swap_atomic`. `ls sentinel/tests/vm/scenarios/*.sh | wc -l` prints 38.

- [x] **Step 3: The kernel ABI notes**

Replace `sentinel/crates/sentinel-ebpf/README.md` with:

````markdown
# sentinel-ebpf: the kernel ABI `sentineld` loads

This crate is the eBPF object (Aya, `no_std`, target `bpfel-unknown-none`) plus C CO-RE shims. `sentineld` embeds the built object and loads it (`sentinel/crates/sentineld/src/loader.rs`); `ebpf-loadtest` is the stand-in the VM scenarios use.

## Maps

| Name | Type | Size | Purpose |
|---|---|---|---|
| `EVENTS` | RingBuf | 8 MiB | `RawEvent` stream to user space |
| `DROPS` | PerCpuArray<u64> | 1 | per-CPU count of events dropped (ring full) |
| `HEARTBEAT` | Array<u64> | 1 | `CLOCK_MONOTONIC` ns written by the daemon |
| `LOCKDOWN_COUNTS` | Array<u64> | 8 (`NHOOKS`) | per-hook count of lockdown denials |
| `RULES` | Array<KRule> | 128 (`MAX_RULES × NSETS`) | compiled kernel rules; rule `i` of set `s` at `rule_slot(s, i)` |
| `RULE_COUNT` | Array<u32> | 2 | valid rules per set |
| `ACTIVE_SET` | Array<u32> | 1 | the set the hooks read (0/1); `fill_header` reads it once per event into `EventHeader.set` |
| `MOUNTS` | HashMap<u64, u32> | 64 | `mount_key(set, mnt_id)` -> bitmask of `exe_on` slots |
| `CIDRS` | Array<CidrEntry> | 64 | per set at `cidr_slot(s, i)` |
| `PORTS` | Array<PortRange> | 64 | per set at `port_slot(s, i)` |
| `UID_LITERALS` | Array<u32> | 60 | per set at `uid_slot(s, i)`; unused slots = `u32::MAX` (0 would match root) |
| `QUARANTINE` | HashMap<u64, u8> | 1024 | cgroup ids whose connect/sendmsg are denied |
| `CONFIG` | Array<KConfig> | 1 | daemon configuration (below) |
| `TRUST` | task storage, `u32` (BTF map, `src/storage.rs`) | — | `MARK_DAEMON` / `MARK_LOADER`: set at `bprm_committed_creds`, copied at `task_alloc` |
| `SENTINEL_EXE` | Array<FileId> | 1 | the daemon's executable, recorded by its first start |
| `GUARDED_BPF` | HashMap<u64, u8> | 256 | Sentinel's maps/programs/links as `bpf_guard_key(kind, id)` |
| `BPF_LOADERS` | HashMap<FileId, u8> | 16 | `[sentinel] bpf_loaders` |
| `GUARD_MARKS` | inode storage, `u32` (BTF map, defined in `c/core.c`) | — | `GM_GUARD`, `GM_ANCESTOR`, `GM_CG_SELF`, `GM_CG_ANCESTOR` |

Map value types live in `sentinel-common` (`wire.rs`, `rule.rs`); both sides share them. Loader newtypes implement `aya::Pod` (orphan rule). aya 0.16 opens `TRUST` as `Map::Unsupported`; it is written with a raw pidfd-keyed `BPF_MAP_UPDATE_ELEM` (`sentinel-sys::bpfsys`).

## `RawEvent` wire layout (`sentinel-common/src/wire.rs`)

`RawEvent { hdr: EventHeader (80 bytes), payload: EventPayload (union) }`, `repr(C)`, size a multiple of 8. Read ring items with `read_unaligned` after checking `len >= size_of::<RawEvent>()`.

`EventHeader`: `kind u8`, `kverdict u8`, `guard u8` (`GuardReason`, 0 = not a self-guard event), `set u8` (rule set evaluated against), `matched_rule i32` (position within that set, -1 none), `pid u32` (tgid), `tid u32`, `ppid u32`, `uid u32`, `euid u32`, `_pad1 u32`, `cgroup_id u64`, `ts_ns u64`, `facts [u32; NGROUPS]`, `_pad2 u32`.

`EventKind`: Exec 0, Fork 1, Exit 2, Connect 3, Listen 4, Open 5, WriteRefused 6, Memfd 7, Ptrace 8, Module 9, Bpf 10, Signal 11. `KVerdict`: None 0, Denied 1, WouldDeny 2. `GuardReason`: File 1, Signal 2, Ptrace 3, BpfLoad 4, BpfFd 5, Umount 6, Cgroup 7, Mount 8 (Mount is reported with `kverdict` 0: mounts are not refused). File, Umount, Cgroup and Mount events use the Open payload, empty.

`BpfPayload { cmd, prog_type, id, _pad }`: `id` is the object a refused `*_GET_FD_BY_ID` (cmd 13/14/30) asked for; cmd 1000/1001 mark refusals by the `bpf_map`/`bpf_prog` backstop hooks.

## Load sequence (`RealKernel::load`)

1. `aya::Ebpf::load` the embedded object; `Btf::from_sys_fs()`; create the RCU barrier maps.
2. Fresh start: write `SENTINEL_EXE` (the `FileId` of `/proc/self/exe`) and mark the still single-threaded process in `TRUST` through a pidfd. Restart over complete pins: check the pinned `SENTINEL_EXE` is this binary (exec commit already marked it).
3. Write `CONFIG`, then the rule tables through `apply_tables` (inactive set, flip, wait), then mark the guarded directories and the daemon's cgroup in `GUARD_MARKS` (fd-keyed, O_PATH fds kept), then `BPF_LOADERS`.
4. Pin every map; attach `fork`, `exit` (BTF tracepoints), `write_refused` (fexit `path_openat`), `memfd` (tracepoint), then the LSM programs in `LSM_PROGRAMS` order: `exec_commit` and `task_alloc` first, `bpf` last. `Lsm::load` takes the **kernel hook name**. Pin every link and keep its fd.
5. Fill `GUARDED_BPF` with every pinned map's id and every held link's id and program id (plus `memfd`'s program), and print them.

## `CONFIG` (`KConfig`, 24 bytes)

- `lockdown_after_ns`: heartbeat staleness threshold.
- `bpffs_dev`: `s_dev` (kernel encoding) of the bpffs holding the pins; `sb_umount` of it is refused to all but PID 1.
- `flags`: `CFG_ENFORCE = 1<<0`, `CFG_SELFGUARD = 1<<1`.
- `usr_mnt_id`: mount id of `/usr` (the lockdown allows exec only from it).
- `mnt_ns_inum`: the daemon's mount namespace; mount alerts only fire there.

Trust is never a tgid: every exemption reads `TRUST` (`MARK_DAEMON`) or `tgid == 1`.

## Heartbeat

Write `HEARTBEAT[0] = clock_gettime(CLOCK_MONOTONIC)` in ns every 500 ms. If `now - HEARTBEAT[0] > lockdown_after_ns` the kernel side locks down (counted in `LOCKDOWN_COUNTS`). `HEARTBEAT[0] == 0` means "not started".

## Implementation gotchas

- Chained LSM verdicts are read as `i64` (`ctx.arg::<i64>(N)`, N = the hook's argument count): unlink/rmdir 2, rename 5, truncate 1, link/mkdir/symlink 3, mknod 4, `file_open` 1, `bpf`/`task_kill` 4, `bpf_map` 2, `bpf_prog` 1, `sb_umount` 2, `sb_mount` 5, `move_mount` 2, `task_alloc` 2; `bprm_committed_creds` is void.
- Every self-guard decides before it reserves a ring slot and refuses even when the report cannot be emitted.
- `TaskStorage<T>` (`src/storage.rs`) hand-writes the BTF map layout aya-ebpf 0.3 lacks; `#[btf_map]` places it in `.maps`.
- `GUARD_MARKS` and its walk live in `c/core.c`: `bpf_inode_storage_get` needs a typed inode pointer, which only CO-RE direct loads in C give. The exported `shim_*_marks` functions are `always_inline`, so the walk is verified inside the calling program; called through a global subprogram the pointers would be untyped and the verifier rejects the helper call.
- `FileId` is the filesystem identity (btrfs subvolume or `s_dev`, plus inode), never a mount id: mount ids change in every mount-namespace copy.
- The rule walk uses `bpf_loop`; an inlined matcher over `MAX_RULES` exceeded the verifier instruction limit.
- `.ko.zst` module loads report `READING_MODULE_COMPRESSED = 7`.
- `exe_on` needs an EXACT mount-point match; longest-prefix would map `/`.
- `write_refused` is `fexit/path_openat` on `-EROFS` (`do_filp_open` is not in this kernel's BTF).

See the core design §17.7–§17.10 and S5 §1.8 for the history.
````

- [x] **Step 4: Record the implementation notes in the spec**

In `docs/superpowers/specs/2026-12-02-sentinel-s5-design.md`, insert after §1.7 (before `## 2. Daemon lifecycle (S5a)`):

```markdown
### 1.8 Implementation notes

Recorded at the end of §1 (plan `docs/superpowers/plans/2026-12-02-sentinel-s5-1-self-protection.md`, spike `…-s5-1-spike-notes.md`). Where the code differs from 1.1–1.7, the reason is here.

- **Executable identity is a filesystem `FileId`, not `(mnt_id, ino)`** (controller decision, 2026-12-02). Mount ids change in every mount-namespace copy (`unshare -m`, systemd `ProtectSystem=`/`PrivateTmp=`, bwrap), so a restarted daemon or a loader run inside one would not match. On btrfs the id is the subvolume (`BTRFS_I(inode)->root->root_key.objectid`, `statx` `stx_subvol`), elsewhere the superblock's `s_dev`. The shim's `shim_file_id`/`shim_inode_file_id` are there for §3 (`exe_on`, the lockdown's `/usr` check).
- **One daemon at a time.** Trust comes from the binary, so root could exec a second `/usr/bin/sentineld` (with `--no-selfguard`, say) and it would be trusted. Each instance takes an exclusive `flock` on the pin directory before it writes any shared map and holds it for its lifetime; a second instance stops there, and a restart after a crash takes the lock the dead one dropped.
- **Self-guard events carry a reason byte** (`EventHeader.guard`) and each raises a critical `self-guard` alert; before §1 a kernel refusal raised none. A start with `--no-enforce`/`--no-selfguard` raises `unguarded-start`.
- **Guards decide before they report.** The S2 guards reserved a ring slot first and allowed the operation when the ring was full; every guard now refuses regardless and reports best-effort.
- **`GUARDED_BPF` is keyed by `(kind, id)`**: map, program and link ids are separate id spaces. `*_GET_FD_BY_ID` refusals read the id from offset 0 of the kernel's copy of `bpf_attr`.
- **`sb_umount` matches the superblock's `s_dev`** against `CONFIG.bpffs_dev`, so an unrelated bpffs can still be unmounted.
- **Mount alerts** cover `sb_mount` and `move_mount` onto an inode marked `GM_GUARD` (or under one) or `GM_ANCESTOR`, by anyone but PID 1 and the daemon, in the daemon's mount namespace only, and not remounts or propagation changes: every sandboxed systemd service mounts in a private namespace, which cannot redirect the daemon.
- **The file guard walks the target as well as its parents**: a marked inode is refused unlink, rename, link (as source or destination), truncate and write-open wherever it is reached. Entries up to two levels below a guarded directory are marked one by one.
- **The cgroup guard** is off when the daemon runs in the root cgroup (the VM scenarios without systemd); only `cgroup.kill` and `cgroup.freeze` directly in an ancestor are refused.
- **The swap waits twice**: before writing the inactive set (a reader from the flip before last may still walk it) and after the flip (`LoadGeneration` returns only when every hook uses the new set). A failed first wait fails the swap with nothing changed; a failed second wait is logged.
- **The alert store opens its files through the held directory fd with `O_NOFOLLOW`**: a symlink planted in the store directory makes the daemon refuse to start rather than follow it.

**Known limits after §1:**

- Moving the daemon into another cgroup (a write to the destination's `cgroup.procs`) reaches no LSM hook that sees the moved task, so root can migrate it and then `cgroup.kill` the destination. The heartbeat lockdown covers the kill, as it covers `systemctl kill`.
- `umount -l` of a parent of `/sys/fs/bpf` (such as `/sys`) detaches bpffs without an `sb_umount` of it. The daemon's held link and map fds keep every program attached while it runs; a restart then finds no pins and loads afresh.
- Root can raise the daemon's `oom_score_adj` and make it the OOM killer's choice (the VM scenarios kill it exactly so); the lockdown covers it.
- An fd to one of Sentinel's maps taken before the first start attached the guard stays valid: the pre-start window of core §8.1.
- `chattr +i` on the live alert file is not refused; the daemon's appends then fail, and alerts still reach the journal and the TTYs (core §12).
```

Then, for every row the spike notes' Decisions section lists as a FAIL, add one bullet under **Known limits after §1** using the matching sentence:

- row a (toolchain): "`TRUST` is defined in `c/core.c` with C accessors: aya 0.16 did not load a Rust-defined task-storage map (spike notes, row a)."
- row b: "The first start re-execs itself to be marked at exec commit: a pidfd-keyed task-storage update was not accepted (spike notes, row b)."
- row c: "The file and cgroup guards key their marks by `FileId` in a hash (`GUARD_IDS`) rather than inode storage (spike notes, row c); a deleted guarded inode's number could be reused only after the daemon, which holds an fd to it, exits."
- row d: "The swap's drain is a 50 ms sleep, not an RCU grace period (spike notes, row d): a hook preempted for longer could still read the old set."
- row e: "`BPF_LINK_GET_FD_BY_ID` is refused outright for untrusted callers" and/or "`sb_umount` refuses every bpffs (matched by `BPF_FS_MAGIC`), not only the pins' one" (spike notes, row e).
- row f: "`sentineld` must run from a filesystem where the kernel's and `statx`'s `FileId` agree (btrfs `/usr` in production); spike row f failed on: <the filesystems the notes name>."

- [x] **Step 5: Re-run the suite and commit**

Run: `make check`
Expected: PASS (documentation only).

```bash
git add sentinel/crates/sentinel-ebpf/README.md docs/superpowers/specs/2026-12-02-sentinel-s5-design.md
git commit -F - <<'MSG'
docs(sentinel): S5 §1 implementation notes and the kernel ABI after self-protection

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Self-review

### Spec coverage

| Spec item | What it requires | Task(s) |
|---|---|---|
| 1.1 trust mark | `TRUST` task storage; `SENTINEL_EXE` identity (controller: `FileId`); `bprm_committed_creds` set/clear; mark copied at `task_alloc`; daemon self-mark via pidfd before threads/guards; every exemption on the mark (signals, ptrace, BPF, files, cgroup) | 1 (spike a, b, f), 2 (`FileId`, `MARK_*`), 3 (pidfd, user-space `FileId`), 5 (programs, every exemption, loader, loadtest, and the single-instance lock a binary-identity trust needs); cgroup and BPF-fd exemptions use the same `exempt()` in 7, 11 |
| 1.1 static | `sentineld` linked statically | 6 |
| 1.1 flags alert | `--no-enforce` / `--no-selfguard` raise a critical alert | 4 |
| 1.2 BPF objects | `GUARDED_BPF`; `*_GET_FD_BY_ID` refused by id from the kernel's `attr`; `BPF_OBJ_GET` refused outright except PID 1 (and the daemon); `bpf_map`/`bpf_prog` backstops; `sb_umount` of bpffs refused except PID 1; link fds held; critical alert per refusal | 1 (spike e), 4 (alerts), 7 |
| 1.3 `bpf_loaders` | loader mark at exec commit; kprobe/tracepoint/raw_tracepoint/perf_event only; never tracing/lsm/ext; never fds to Sentinel's objects; default empty | 8 (and 7's refusals, which apply to loaders unchanged) |
| 1.4 file guard | inode-storage marks via fd-keyed updates on held fds (dirs + daemon files); path hooks and write `file_open` check target + 8 levels; `path_link` source; daemon I/O through held dir fds; `sb_mount`/`move_mount` alert, not refuse | 1 (spike c), 9 (store on a dir fd), 10 |
| 1.5 cgroup | daemon cgroup: all writes refused except PID 1; ancestors: `cgroup.kill`/`cgroup.freeze` refused | 1 (spike c, cgroupfs), 11 |
| 1.6 atomic swap | doubled tables, `MOUNTS` by `(set, mnt_id)`, `ACTIVE_SET` read once and carried to `bpf_loop`; write inactive set, one-word flip, RCU wait via `ARRAY_OF_MAPS`; never off; failed write leaves old set | 1 (spike d), 12 (kernel), 13 (user space) |
| 1.7 tests | `restart_trusted` (first; negative control), `guard_bpf_fd`, `guard_hardlink`, `guard_bindmount`, `guard_mountns`, `guard_cgroup`, `bpf_loaders`, `swap_atomic` | 5, 7, 10, 10, 10, 11, 8, 13; full suite in 14 |

Every scenario is run first against the code before its task and shown to fail; `restart_trusted`'s check (a) is the tgid-design negative control, and Task 7 adds the impostor (a copy of the binary is locked out of the pins).

### Placeholder scan

No "TBD", "TODO", "similar to Task N" or "add error handling" steps. Three places depend on spike results and say exactly what to do either way: the "If spike row … failed" blocks in Tasks 5, 7, 10 and 13 give the fallback code; Task 1 Step 9 fills a table from the spike's verbatim output; Task 14 Step 4 maps each possible FAIL row to a fixed sentence. Task 1 Step 6 points at the `storage.rs` of Task 5 Step 4 and the C block of Task 10 Step 4 rather than repeating them: the spike validates exactly that code.

### Type and name consistency

- `FileId { kind, _pad, id, ino }`, `FILE_ID_BTRFS`, `FILE_ID_DEV`, `MARK_DAEMON`, `MARK_LOADER`, `GuardReason` (File…Mount, 1–8), `EventHeader.{guard, set}` — Task 2 (set in 12); C mirror `struct sentinel_file_id` — Task 5.
- `KConfig`: `sentineld_tgid` → `_reserved` (5) → `bpffs_dev` (7); `_pad` → `mnt_ns_inum` (10). 24 bytes throughout.
- eBPF `guard.rs` API: `selfguard_on`, `marks_of`, `current_marks`, `is_daemon`, `current_is_daemon`, `current_tgid`, `exempt`, `mark_refused`, `report`, `refuse` (5); `bpf_refusal(cmd, prog_type)` (5) → `(cmd, prog_type, id)` (7); `refuse_bpf`, `bpf_guarded` (7); `is_loader_prog_type` (8); `file_guard`, `note_mount`, `in_daemon_mnt_ns` (10).
- Shims: `exec_file_id`, `file_id`, `inode_file_id` (5); `bpf_map_id`, `bpf_prog_id`, `mnt_sb_dev` (7); `dentry_marks`, `path_marks`, `file_marks`, `path_own_marks`, `file_fmode`, `current_mnt_ns_inum` (10, which removes `mount_id`, `path_parts`, `file_path`, `dentry_step`); `cg_ancestor_ctl` (11).
- `sentinel-sys`: `bpfsys::{ElemAttr, pidfd_open, task_storage_set, task_storage_get}` (3), `bpfsys::{MapCreateAttr, RcuBarrier}` (13); `fileid::{open_path, of_fd, of_path}` (3), `kernel_dev_of` (7), `mnt_ns_inum` (10); `dirfd::Dir` (9); `marks::{MARK_DEPTH, guard_targets, MarkSink, HeldMarks, open_marked, apply}` (10), `cgroup_targets` (11).
- Loader lists: `MAP_NAMES` 13 → 15 (5) → 16 (7) → 17 (8) → 17 with `GUARD_MARKS` for `GUARDED_DIRS` (10) → 18 (12); `LSM_PROGRAMS` 18 → 20 → 23 → 25; `PINNED_LINKS` 21 → 23 → 26 → 28. The loader tests are updated at each of those tasks; `ebpf-loadtest`'s `MAP_NAMES` follows the same steps.
- `TableSink` methods take `set` from Task 13 (`mount_keys` becomes `mount_ids(set)`); the `Kernel` trait is unchanged, so `FakeKernel` needs no edit.
- VM scenario count: 30 → 31 (5) → 32 (7) → 33 (8) → 36 (10) → 37 (11) → 37 (12) → 38 (13).
