# Sentinel S5 §3 — Detection Accuracy, Build, Cleanup Implementation Plan

> **Status (2026-12-04): complete.** Tasks 1–19 are done, and the one §3 review round (at `4b907dd`, NEEDS-FIX: F1–F6) is answered, each finding in a commit of its own (`18def37` F2, `d55eeb6` F4, `8c20557` F3, `24e37c3` F1, `568ae0a` F5, `6f7363c` F6). The code is at `6f7363c`: `MAP_NAMES` 28, `LSM_PROGRAMS` 40, `PINNED_LINKS` 51, `OTHER_PROGRAMS` 12, `TRACING_PROGRAMS` 8, `KConfig` 40 bytes, 66 VM scenarios (the 65 planned and F1's `exe_on_subvolume`; 66/66 pass at `6f7363c`). Task 19 Step 3 (`make iso` and `make e2e`, the installed system) is the controller's and is left unticked here. Where the text below differs, the code, `sentinel/crates/sentinel-ebpf/README.md` and the spec's §3 *As built* notes and §3.9 are current.

> Written against `9a63aea` (the tree after §1 and §2: `MAP_NAMES` 26, `LSM_PROGRAMS` 39, `PINNED_LINKS` 47, `OTHER_PROGRAMS` 9, `TRACING_PROGRAMS` 6, `KConfig` 24 bytes, 56 VM scenarios) and the council re-run of §3 (`build/s5-staging/s3-v2.md`, 2026-12-04). It replaces the pre-§1 draft `build/s5-staging/2026-12-02-sentinel-s5-3-detection-accuracy.md`, whose good material is carried over and re-derived from the current code: the exec-commit tracepoint mechanics, `environ_has_ld`, the stdio and mm shims, the module observers and their payloads, the shared build helper with `trim-paths` and `-ffile-prefix-map`, review finding F10, the sendmsg quarantine probe.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close S5 §3 (3.1–3.8). `exe_on` and the lockdown's `/usr` check match the executable's filesystem identity `(kind, dev, id)`, never a mount id, so a mount-namespace copy neither escapes a deny nor breaks a namespaced service during a lockdown; an `exe_on` path that is no filesystem root is dropped, never widened; a filesystem mounted in a user namespace is a fact of its own (`exe_userns_fs`); the daemon re-resolves all of it when its mount table changes. `/var/tmp` becomes a nested subvolume with an identity of its own. `module-load` fires only for memory loads and modules outside `/usr`, and a non-root process causing a module autoload raises `module-autoload-user`. One exec-commit event per exec, on a ring of its own, carries argv, a clamped environment window and kernel-computed `stdio_socket`; user exec rules run on it; `ld-preload` is narrowed first. The eBPF object carries no build-host path. Review finding F10, a dead wrapper, `beacon.rs`'s subtraction and a panicking `eprintln!` are fixed, and the quarantine's `socket_sendmsg` refusal gets a VM scenario. A refused write is matched by the identity of the refusing mount. Every behaviour is proven by a unit test and, where the kernel is involved, by a VM scenario that fails on the old code.

**Architecture:** Kernel: `FsId { kind, dev, id }` (§1's `FileId` minus the inode) keys `FILESYSTEMS: HashMap<FsKey, u32>` (`FsKey { set, _pad, fs }`, §1.6's double buffer), replacing `MOUNTS`; `shim_exec_info` returns the image's `FsId`, its mount id and whether its superblock belongs to a non-initial user namespace (`s_user_ns->level != 0`); `engine::on_usr(fs, mnt_id)` compares with `CONFIG.usr_fs`, or with `CONFIG.usr_mnt_id` when the daemon chose the old check. The module hooks set `F_OUTSIDE_USR` for memory loads and non-`/usr` files; a new LSM program on `kernel_module_request` reports autoloads with `F_MODULE_REQUEST`. A `sched_process_exec` BTF tracepoint (`process_exec`) reserves an `ExecCommit` (4736 B) on its own ring `COMMITS` (4 MiB; drops counted in `DROPS[1]`); `bprm_check_security` records only kernel hits. Fexits on `mnt_get_write_access` and `mnt_want_write` report a `-EROFS` whose mount root's `FileId` is in `HOME_BINDS`; the daemon merges one refusal both report. User space: `sentinel_sys::fileid::fs_root` (a path that is the root of its identity: a btrfs subvolume root, inode 256, or a mount showing its superblock's root); `plan::ExeOn` and `Kernel::resolve_exe_on`; `Daemon::{check_exe_on, filesystems_changed}` on the pin watch's mount-table wake-ups; `loader::usr_check` (the PID 1 cross-check); a drain over two rings (`EVENTS` first); `Resolved::from_commit`, `Table::on_commit`; `proc::ld_outside_usr`; a shared `sentinel-ebpf-build` crate; `sentinel_client::BadReply`. Base: `initrd/aios-root.sh` makes `var/tmp` a nested subvolume of `@root-live`, best-effort.

**Tech Stack:** Rust (sentinel workspace on nightly-2026-11-03: aya 0.16, aya-ebpf 0.3, aya-build 0.2.1, libc 0.2.191; aios-cli workspace on stable, path-depending on `sentinel-rules` and `sentinel-client`), C CO-RE shim (clang, libbpf headers, bpf-linker 0.9.13), kernel 7.3 BPF-LSM, BTF tracepoints and fexit, virtme-ng VM scenarios (POSIX sh, C payloads compiled in the VM, btrfs loop images), bats, systemd 262, the `make iso`/`make e2e` installed-system session.

**Spec:** `build/s5-staging/s3-v2.md` (the council-revised §3, binding; Task 1 puts it into `docs/superpowers/specs/2026-12-02-sentinel-s5-design.md` verbatim). Background: the same spec's §0, §1.8 and §2 (its *As built* notes and §2.8 are being written in parallel by §2's Task 15; the code at `9a63aea` is authoritative). Format and conventions: `docs/superpowers/plans/2026-12-03-sentinel-s5-2-daemon-lifecycle.md`.

**Branch.** Create `s5/3-detection-accuracy` from `s5/2-daemon-lifecycle` once §2's Task 15 is committed; the PR targets `s5/2-daemon-lifecycle` (stacked, spec §0):

```bash
git switch s5/2-daemon-lifecycle && git switch -c s5/3-detection-accuracy
```

**Binding amendments (2026-12-04, controller; they override any task text that conflicts):**

1. **Order (s3-v2 3.8).** Task 1 (the spec text), Task 2 (compiler deny check), Tasks 3–8 (3.1), Task 9 (3.4), Tasks 10–11 (3.5), Tasks 12–14 (3.2; the `ld-preload` narrowing lands first, on today's `/proc` read, before the commit event makes it see every short-lived exec), Task 15 (3.6), Tasks 16–17 (3.7), Task 18 (3.3, last), Task 19 (verification and docs). Do not reorder: Task 7's `on_usr` is what Task 10 reads, Task 8's re-resolve hook is what Task 18 extends, and Tasks 13–14 edit the exec hook Tasks 4 and 7 rewrite.
2. **Filesystem identity is `FsId { kind: u32, dev: u32, id: u64 }`**, `FileId` without `ino`, 16 bytes, no padding. `FILESYSTEMS` is keyed `FsKey { set: u32, _pad: u32, fs: FsId }` (24 bytes; the kernel builds it on the stack with `_pad = 0`: the verifier requires initialised key bytes and the hash reads all of them). `(kind, id)` alone is no identity: every btrfs has subvolume 5, and a udisks-mounted btrfs stick whose subvolume id matches `/usr`'s must not pass the lockdown.
3. **"A mount root" is "the root of its filesystem identity" (`sentinel_sys::fileid::fs_root`).** s3-v2 3.1 says `STATX_ATTR_MOUNT_ROOT`. Two cases break that literal reading: 3.4's `/var/tmp` is a nested subvolume, never a mount, yet has an identity of its own; and a bind of a subdirectory (`mount --bind /home/x/dl /mnt/dl`) *is* a mount root and would widen to all of `/home`. The rule that keeps "never a wider match": on btrfs, the path is a subvolume root (`stx_ino == 256`, `BTRFS_FIRST_FREE_OBJECTID`, mounted or nested); elsewhere, the path is a mount root (`STATX_ATTR_MOUNT_ROOT`) of a mount that shows its superblock's root (`/proc/self/mountinfo` field 4 is `/`). The daemon checks it at start, on `LoadGeneration` and on every re-resolve, leaves a failing path out of `FILESYSTEMS` and raises a critical `exe-on-not-root` once per path that newly fails. **The compiler's plan-time check is lexical** (absolute, no `.`/`..`/empty component, no trailing `/`): `aios bootstrap` validates the manifest inside the ISO, whose `/var/tmp` is not the target's, so a `statx` at plan time would judge the wrong machine. Recorded in §3.9 (Task 19).
4. **The PID 1 cross-check uses directories.** `loader::usr_check` compares `/usr`'s `fs_root` identity with `statx` of the *directory* holding PID 1's executable (`dirname(readlink /proc/1/exe)`): a directory's `statx` identity equals the kernel's even on overlayfs, a regular file's does not (§1 spike row f). A mismatch, or a `/usr` that is no filesystem root, keeps the old mount-id check (`CONFIG.usr_fs = FsId::NONE`) and raises a critical `usr-identity`. A PID 1 executable that does not lie under the `/usr` directory by path (only virtme-ng-init, in the VM) vouches for nothing: the filesystem check stands and the start logs one line, no alert. A debug-only `--usr-dir PATH` (default `/usr`; release builds parse none; outside the restart snapshot, like `--etc-dir`) names the stand-in the VM scenarios mount from a btrfs loop image. It feeds only the lockdown, the module source check and the cross-check — never §1's `/usr` guards (`SYSFILE_USR`, `system_dirs`).
5. **Decide before the ring, without scratch (§2.5).** Facts and verdicts live on the BPF stack; no per-CPU map, no task storage (the kernel is `CONFIG_PREEMPT=y`). The observe-only programs (`process_exec`, `module_read`, `module_data`, `module_request`, `write_refused`, `write_refused_mount`, `write_refused_want`, `memfd`, fork/exit) reserve first: they never deny. Combined-stack budgets at `9a63aea`, of 512: `file_open` 464, `socket_sendmsg` 400, `socket_connect` 400, `bprm_check_security` 320. Task 4 takes the 64-byte name out of `ExecInfo` before it adds the 24-byte `FsKey`.
6. **Rings.** `COMMITS` is a ring of its own, 4 MiB (≈ 880 commits of 4736 B): an exec storm drops commit records, counted in `DROPS[1]` (`DROPS` grows to 2 slots), and never a kernel-rule or guard record on `EVENTS`. The drain takes `EVENTS` first in every batch. The ring's pages count in the daemon's RSS once touched: `exec_commit` prints the daemon's `VmRSS` after its storm (both rings touched, debug build) and Task 19 records it in §3.9; S5b's gauntlet holds the installed system to its ≤ 64 MiB budget.
7. **Refused writes (3.3).** `HOME_BINDS: HashMap<FileId, u8>` (64 entries) holds the identity of each home-bind target that is a mount root right now (`statx` with `AT_SYMLINK_NOFOLLOW`: the bind in place, never what a planted symlink points at) — the identity of the bind's source, which is what `vfsmount.mnt_root` names in every mount-namespace copy. The daemon knows only the targets (`--home-binds`), and this needs no knowledge of the render's source layout. It is refreshed at start, on `LoadGeneration` and on every mount-table change. `managed_home` comes only from the mount-identity record: the `path_openat` record keeps its path (for `path` rules and the alert context) but no longer matches binds lexically, so a refused write raises one `persistence-write`, not two.
8. **VM conventions (§1, §2; copy them).** `set -eu`, `HERE`/`SENTINEL`/`. lib.sh`/`cd "$SENTINEL"`; bpffs mounted when absent; payloads compiled in-VM; readiness only through `wait_ready` (daemon) and `wait_attached` (`ebpf-loadtest`) — a fixed `sleep` only bounds a flood or gives the drain a moment before a read; every expected line asserted; `expect_criticals` for every scenario that reads alerts; trusted binaries and every binary run during a lockdown on a freshly mounted tmpfs or btrfs, never the VM's overlayfs `/tmp`; `modprobe loop` before `mkfs.btrfs`/`mount -o loop` (as `restart_trusted` does); the lockdown and module scenarios run on a btrfs loop image (`--usr-dir`). Run the suite with its output through `| cat > LOG`: QEMU truncates a redirected stdout.
9. **Default rule-pack changes reach the installed system.** Tasks 10 (`module-load`), 11 (`module-autoload-user`) and 12 (`ld-preload`) change `manifest/sentinel/rules/default.toml`, which `make e2e` installs. Today's `tests/e2e/test_e2e.py` asserts `persistence-write` (tests 05–07) and none of the three, but each changes what a quiet boot raises. Task 18 changes how `persistence-write` matches, which tests 05–07 do assert. Task 19's `make e2e` is the check; a failure there is fixed in its own commit before Task 19's.
10. **Two write-access fexits and a 1 ms merge (3.3; Task 18).** s3-v2 names one fexit, on `mnt_get_write_access`. `open_last_lookups`, `do_unlinkat`, `do_renameat2` and `chmod_common` reach it through `mnt_want_write` inside `fs/namespace.c`, where the compiler may inline it, and an `O_WRONLY` open of an existing file is refused once by each (the lookup, then `do_dentry_open`). So the same program is attached to `mnt_want_write` too (`write_refused_want`), and the daemon treats a thread's second `write_refused` for the same mount root within 1 ms as the same refusal: one record per refusal, inlined or not, across kernel updates.
11. **Controller decisions on the plan writer's open questions (2026-12-04).** (a) "Mount root" means the root of a filesystem identity (a filesystem's or btrfs subvolume's root), so the nested-subvolume `/var/tmp` qualifies and a bind of a subdirectory does not. (b) The plan-time check is lexical; the daemon's load-time check is authoritative. (c) The PID 1 cross-check has no VM witness (virtme-ng-init runs outside `/usr`): unit-tested, and recorded in §3.9. (d) The second hook on `mnt_want_write` with the 1 ms merge stands. (e) `COMMITS` is 4 MiB; the installed system's memory budget is S5b's. (f) If `trim-paths` is unusable on the pinned nightly, Task 15's fallback is taken and noted. Task 1 is done by the controller (the spec's §3 is s3-v2 verbatim in the same commit as this plan).
12. **The drain merges the two rings by kernel timestamp (Tasks 13–14; overrules amendment 6's "`EVENTS` first in every batch", controller, 2026-12-04).** Each ring's next record is read ahead and the older by `ts_ns` is handled first, `EVENTS` winning ties (`sentineld::Heads`). A new program's own events (its connect, open, guard refusal) must see its commit first, or they are resolved against the pre-exec image and miss an `exe` rule; a commit storm can delay a kernel-rule or guard record (behind at most the older commits `COMMITS` holds) but never drop it, since each ring has its own space.

**Gates (every task, before its commit):**

```bash
cd sentinel && cargo fmt --all -- --check \
  && cargo clippy --workspace --all-targets -- -D warnings \
  && cargo test --workspace
cd sentinel && cargo run -q -p xtask -- vmtest all 2>&1 | cat > ../build/s5-3-vmtest.log; tail -3 ../build/s5-3-vmtest.log
make check                                              # both workspaces, shellcheck, bats, unit-check, pytest
cd aios-cli && cargo test --workspace --all-features    # tasks that touch aios-cli, sentinel-rules or sentinel-client
```

`vmtest all` needs KVM and prints `N/N scenarios passed` last (the count after each task is in the File Structure section); Task 1 (docs) skips it. `cargo fmt --all` in each workspace touched before the checks: the snippets below are complete but not guaranteed to be rustfmt's exact layout. Task 19 adds `make iso SUDO=` and `make e2e`. Commit trailers are exactly:

```
Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
```

---

## Shared contract reference

Verified against `9a63aea`. Edit sites are given as `file:line` **and** quoted text; find them by the text, as earlier tasks shift the lines.

### The exec hook and the mount ids §3 replaces (Tasks 4, 7)

- `sentinel-ebpf/src/observe.rs:23-91` `try_exec`: `let (have, mnt_id, memfd, deleted) = match shim::exec_info(bprm) {` :35; the lockdown `&& mnt_id != crate::engine::usr_mnt_id()` :44 (then `&& !crate::guard::pid1_shutting_down()`), its refusal recorded through `fill_header` + `exec_payload(p, bprm, mnt_id)`; `exe_on` at :69-72 `if let Some(bit) = crate::maps::MOUNTS.get(&mount_key(j.set, mnt_id as u64)) {`; the comment `// env_ld / stdio_socket: 0 here; S3: enrich from /proc` :73; the record is reserved and submitted for **every** exec :77-86. `exec_payload` :96-104 writes `exe`, `argv_len = 0`, `mnt_id`.
- `sentinel-ebpf/src/engine.rs:23-25` `pub fn usr_mnt_id() -> u32`.
- `sentinel-ebpf/src/maps.rs:31-33` `pub static MOUNTS: HashMap<u64, u32> = HashMap::with_max_entries((MAX_MOUNTS * NSETS) as u32, 0);`; `RING_BYTES` 8 MiB; `DROPS: PerCpuArray<u64>` with 1 entry.
- `sentinel-ebpf/src/shim.rs:15-22` `ExecInfo { mnt_id, nlink, is_memfd, name: [u8; 64], name_len }`; `c/shim_types.h:4` its C twin; `c/core.c:17-46` `mount_id_of` and `shim_exec_info` (reads `name` only to test `memfd:`); `c/core.c:296-333` `file_id_of`; `c/vmlinux_min.h:48` `struct mm_struct { struct file *exe_file; };`, :74 `struct super_block { unsigned int s_dev; unsigned long s_magic; };`, :87 `struct vfsmount { struct dentry *mnt_root; struct super_block *mnt_sb; };`, :99 `struct file { struct inode *f_inode; struct path f_path; unsigned int f_mode; };`.
- `sentinel-common/src/rule.rs:33-37` `mount_key(set, mnt_id) -> u64`, re-exported in `lib.rs:15`; the tests `set_0_is_the_single_set_layout` :173-179 and `the_two_sets_never_share_a_slot` :182-206 assert it.
- `sentinel-common/src/wire.rs:169-187` `KConfig { lockdown_after_ns: u64, daemon_tgid: u32, flags: u32, usr_mnt_id: u32, mnt_ns_inum: u32 }`; `assert!(size_of::<KConfig>() == 24)` in the compile-time block and `assert_eq!(size_of::<KConfig>(), 24)` in `the_bpf_payload_carries_an_id_and_still_fits`; `ExecPayload { exe, argv, exe_len, argv_len, mnt_id }` :44-51; `OpenPayload { path, path_len, dev_class, _pad, mode }` :63-70; `ModulePayload { name, read_id, _pad }` :93-98. `RawEvent` is 600 bytes.
- `sentineld/src/plan.rs`: `TableWrites.{mounts: BTreeMap<u64, u32>, mounts_delete: Vec<u64>}` :28-31; `plan_tables(t, mount_id_for: impl Fn(&str) -> Option<u64>, existing_mount_keys: &[u64])` :84-156; `TableSink::{mount_ids, mount_set, mount_del}` :194-197; `apply_tables(sink, t, mount_id_for)` :210-250; `write_planned` :252-274; the test sink `Log` (`mount_ids` records `ids {set}` and returns `Ok(Vec::new())`-style ids, `op("mount", format!("mount {set} {id} {bits}"))`, `op("del", format!("del {set} {id}"))`), the test `resolver` :288-296 (`/dev/shm` 10, `/tmp` 20, `/var/tmp` 30, `/tmp-alias` 20).
- `sentineld/src/loader.rs`: `MAP_NAMES` :16-43 (`"MOUNTS"` 7th); `LSM_PROGRAMS` :52-92 (`("module_data", "kernel_load_data"),` then `("signal", "task_kill"),`; `bpf` last); `OTHER_PROGRAMS` :96-106; `TRACING_PROGRAMS` :113-120; `PINNED_LINKS` :128-176; `KConfig` built in `load` :538-552 (`usr_mnt_id: usr_mnt_id()?,`); `restart_config` :396-413 (`..*wanted`); `take_events` :1419-1440 and the `events: MapData` second handle (`pin_all` :1024-1050, `guard_own_objects` :1056-1066); `BpfSink::{mount_ids, mount_set, mount_del}` :2422-2444; `resolve_mount` :2476-2482; `write_tables` :2484-2489; `mount_id_for` :2493-2507; `fn usr_mnt_id()` :2369-2392; `USR_DIR` :1235; `SystemPaths` :1343-1356; `Start` :1359-1371; `drops` :2541-2552; `set_lockdown_after` :2587-2597 (a read-modify-write of `CONFIG`); tests `every_lsm_program_names_its_kernel_hook` (`assert_eq!(LSM_PROGRAMS.len(), 39)`), `the_trust_maps_and_links_are_pinned` (`assert_eq!(MAP_NAMES.len(), 26)`, `assert_eq!(PINNED_LINKS.len(), 47)`), `a_restart_never_writes_a_looser_config_than_the_pinned_one` (`KConfig` literals).
- `sentineld/src/main.rs`: `Cli` :28-108 (debug-only flags under `#[cfg(debug_assertions)]`: `shutdown_exe`, `etc_dir`, `run_dir`, `root_dir`, …); `SystemFiles` and `system_paths` :117-159; `let ring = real.take_ring();` :440; the drain thread :659-671.
- `ebpf-loadtest/src/main.rs`: `MAP_NAMES` :4-31; `mount_id_for` :142-159; `populate_lookups` writes `MOUNTS` :162-180; `KConfig` literals in `heartbeat_selftest` :332, `quarantine_selftest` :397, `load` :641; `fn usr_mnt_id()` :470-490; `event_json`'s exec branch prints `mnt_id` :554-557; the ring loop :787-800 drops items shorter than `RawEvent`.

### The daemon's event path (Tasks 12–14, 18)

- `sentineld/src/lib.rs:39-53` `take_batch(next: impl FnMut() -> Option<RawEvent>, elapsed_ns, each: impl FnMut(&RawEvent)) -> usize`; `next_event` :67-81 skips short items; `drain(ring, daemon, kernel, handover, progress, stop, wedge_on)` :93-153 polls the one ring fd, takes both locks per batch, `check_drops` every 16 quiet rounds.
- `sentineld/src/daemon.rs:1004-1081` `on_event`: `EventKind::Exec => { … self.table.on_exec(ev.hdr.pid, src); }`; after `Resolved::from_raw` a `set_exe` block; then context, self-guard, detectors, `kernel_rules.decide` + `rules.decide`; `check_drops` :932-944 (`sensor-overflow`, high); `raise_bpffs` :900-906 is the shape of a critical alert raised off the event path. Test helpers `daemon(dir)` :1264 and `exec_event(pid)` :1300.
- `sentineld/src/resolve.rs`: `HomeBinds { files, dirs }` :22-55 with `parse` and `contains`; `normalize_path` :63-87; the exec arm :202-238 (kernel path canonicalised unless memfd/deleted, `src.has_env_ld`, `src.has_stdio_socket`, `detail["mnt_id"]`); `managed_home` :307-310 is lexical (`normalize_path(&path, src.cwd(h.pid))` against `binds.contains`); `kind_name` :120-136. Tests that exercise the lexical match: `write_refused_sets_managed_home_for_a_bind_target`, `write_refused_under_a_bound_directory_is_managed_home`, `a_refused_create_in_a_bound_directory_reaches_persistence_write`, the helper `managed`, `a_relative_path_is_joined_onto_the_actors_cwd`, `slashes_dots_and_dotdots_are_normalised`, `a_relative_path_with_no_known_cwd_matches_nothing`, `the_recorded_path_stays_as_spelled`, `normalize_path_never_climbs_above_root`, `home_binds_parse_skips_comments_and_blanks`, `home_binds_directory_entries_match_by_prefix`. Tests that exercise the `/proc` fact reads: `exec_adds_the_user_space_facts`, `non_exec_kinds_do_not_pay_for_the_proc_fact_reads`.
- `sentineld/src/proc.rs`: `ProcSource::{has_env_ld, has_stdio_socket}` :24-30; `environ_has_ld` :95-98 (`LD_PRELOAD=` / `LD_LIBRARY_PATH=`); `environ_window` :110-125; `RealProc::has_env_ld` :202-210 (first 4 KiB of `/proc/<pid>/environ`); `RealProc::has_stdio_socket` :224-240; `socket_inode`, `inet_inodes`; `FakeProc { procs, env_ld, stdio_socket, canonical, cwds }` :265-273; test `env_ld_is_set_by_either_variable` :334.
- `sentineld/src/table.rs:112-129` `on_exec(pid, src)` (re-read `/proc`) and `set_exe(pid, exe)`.
- `sentineld/src/engine.rs:231-268` `RuleSet::decide` filters `u.on == r.kind`; `RuleSet { rules, tables, user, windows }` :147-152; `KernelGenerations::loaded(at, &RuleSet)` :305.
- `sentineld/src/pinwatch.rs:23-68` wakes on `POLLPRI` of `/proc/self/mountinfo` or every 5 s, then `k.check_pins()` under `handover.lock(&daemon)` and `kernel.lock()`; `Ok(None) => continue`.
- `sentineld/src/kernel.rs:38-108` `Kernel` (`swap_rules`, `drops`, `check_pins` with a default); `FakeKernel` :111-141.

### Rules (Tasks 2, 5, 6, 10–12)

- `sentinel-rules/src/validate.rs:144-150` already refuses `deny` on a user-classified rule (`action "deny" must be decided in the kernel, but predicate {:?} needs user space`); `compile_all` (`matcher.rs:174`) and `compile_kernel` (`compile.rs:246`) do not check. `memfd` (a tracepoint), `write_refused` (an fexit) and `module` (observe-only LSM programs) accept `deny` and never deny: the §2.8 item. No VM scenario sets `deny` on those kinds (`grep -B2 -A6 'on       = "\(module\|memfd\|write_refused\)"' sentinel/tests/vm/scenarios/*.sh | grep action` prints only `alert`).
- `classify.rs:12-52` user predicates (`env_ld`, `stdio_socket` first); `compile.rs:177-196` `add_flags`; `validate.rs:217-232` `applies_to`; `is_empty` destructures every `Match` field :171-214; `tests/validate.rs` helper `msgs(raw)`; `tests/compile.rs` helper `rules(raw)`.
- Facts (`sentinel-common/src/facts.rs`): `G_FLAGS` bits 0 `F_MEMFD`, 1 `F_DELETED`, 2 `F_OUTSIDE_USR` (the predicate `exe_outside_usr` exists; no kernel code sets it), 3 `F_STDIO_SOCKET`, 4 `F_ENV_LD`, 5 `F_LISTEN_NON_LOOPBACK`. Bits 6 and 7 are free.
- Default pack (`manifest/sentinel/rules/default.toml`): 14 rules, 8 kernel, 6 user (`tests/default_pack.rs`); `exec-shm` deny `exe_on = ["/dev/shm"]`; `exec-tmp` deny/audit `exe_on = ["/tmp", "/var/tmp"]`; `ld-preload` `env_ld`; `module-load` `any = true`; `persistence-write` `managed_home`.

### Base and build (Tasks 9, 15)

- `initrd/aios-root.sh:110-114` snapshots `@blank` → `@root-live` and `@etc-gen-N` → `@etc-live`; the top level is mounted at `$TOP`, unmounted by the `EXIT` trap; `set -eu`. `@blank` holds `var/tmp` mode 1777 (`installer/lib/skeleton.sh:22`). `initrd/install/aios` documents busybox `sh`, `cat`, `mkdir`. `tests/bats/fakes/btrfs` supports `subvolume show|snapshot|delete` only. `tests/bats/aios-root.bats` setup makes `@blank` with `etc usr persist`; `nested subvolumes go with @root-live in one recursive delete` and `a nested subvolume named like a top-level one cannot redirect the delete` assert `[ ! -e "$AIOS_TOP/@root-live/var" ]`.
- `sentineld/build.rs` and `ebpf-loadtest/build.rs` are byte-identical (`cargo_metadata` on `../sentinel-ebpf/Cargo.toml`, `set_current_dir`, `build_ebpf(…, Toolchain::Custom("nightly-2026-11-03"))`). `sentinel-ebpf/build.rs` compiles the shim `clang -target bpfel -O2 -g -emit-llvm -Wno-unknown-attributes -c c/core.c -o $OUT_DIR/core.bc` and exports `GUARD_IDS`. `packaging/aios-sentinel/PKGBUILD` `prepare()` runs its second fetch from `sentinel/` with `--manifest-path crates/sentinel-ebpf/Cargo.toml`, where `crates/sentinel-ebpf/.cargo/config.toml` (`bpfel-unknown-none`, `build-std = ["core"]`) is not read. `Makefile` `tools:` and `build/tools/.sentinel-toolchain` :129-133.

### Small items (Tasks 16, 17)

- `sentinel-client/src/lib.rs:131-144` `read_frame` grows `pending` without a bound and turns a JSON error into a plain `anyhow` error; `aios-exec/src/apply/sentinel.rs:86-122` maps every non-timeout error to `Loaded::NotRunning` ("not reachable"). Test helpers there: `one_file()` :194, `load(reply)` :198.
- `sentinel-ebpf/src/shim.rs:72` `fn shim_filename(…)` (extern) and :290-293 `pub unsafe fn filename(…)`: no caller (`grep -rn 'shim::filename' sentinel/crates/sentinel-ebpf/src` prints nothing); the C `shim_filename` is called by `shim_nd_filename` in `core.c`.
- `sentinel-detect/src/beacon.rs:122` `times.windows(2).map(|w| (w[1] - w[0]) as f64)`: `now_ms` is the wall clock, which can step back, and the times are kept in arrival order.
- std's `eprintln!` panics when the write fails (`failed printing to stderr`): `EPIPE` once journald's stream socket is gone. `threads::exit_on_panic` turns any panic into `_exit(70)`. `sentineld` has 78 `eprintln!` sites.
- `ebpf-loadtest quarantine-selftest` attaches `connect` and `sendmsg`, puts a forked child in a quarantined cgroup and probes only `connect`.

### Kernel facts the tasks rely on (7.3.5 BTF; §1's spike and the old draft's checks)

- `sched_process_exec(struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)`: `ctx.arg(0) = p`, `ctx.arg(2) = bprm`; fired from `exec_binprm` after `search_binary_handler` returned — after `begin_new_exec` and `create_elf_tables`, in the new image's context; an exec that failed never fires it; a script fires it once, with the interpreter as `bprm->file` and the script's path as `bprm->filename`.
- `struct mm_struct { arg_start, arg_end, env_start, env_end }` (`unsigned long`). The environment strings end at `env_end`, below the exec filename at the top of the stack: a read of `min(env_end - env_start, 4096)` bytes never passes the stack top. A fixed 4 KiB read of a short environment does, and `bpf_probe_read_user` then fails with `-EFAULT` and zeroes the buffer (the Critic's `env -i LD_PRELOAD=x`).
- `task->files->fdt->{max_fds, fd}`; a socket file has `S_IFSOCK` in `f_inode->i_mode` and its `struct socket *` in `file->private_data`; `sock->sk->__sk_common.skc_family`.
- `struct super_block.s_user_ns` → `struct user_namespace.level`: 0 only for `init_user_ns`; read with CO-RE, no `__ksym`.
- `bpf_lsm_kernel_module_request(char *kmod_name)`: verdict at `ctx.arg(1)`; runs in the requester's context (`__request_module` → `security_kernel_module_request`).
- `int mnt_get_write_access(struct vfsmount *m)` and `int mnt_want_write(struct vfsmount *m)` are BTF `FUNC`s. An fexit reads the `int` return at `ctx.arg(1)` **as `i32`**: x86-64 zero-extends `eax`, so read as `i64` the slot of `-30` is 4294967266. `do_dentry_open` → `file_get_write_access` (inline) → `mnt_get_write_access` (another translation unit: a real call); `open_last_lookups`, `do_unlinkat`, `do_renameat2`, `chmod_common` → `mnt_want_write` → `mnt_get_write_access` inside `fs/namespace.c`, where the compiler may inline it (binding amendment 10: Task 18 attaches to both).
- A btrfs subvolume's root directory is inode 256 (`BTRFS_FIRST_FREE_OBJECTID`) in every subvolume; a nested subvolume shows its own `st_dev` (its anonymous device) and is not a mount.
- Overlayfs (the VM's `/tmp`, `/usr`, the shared tree): the kernel's identity of a regular file is the overlay superblock's `s_dev`, `statx` of the same file reports a per-layer pseudo device one minor off, `statx` of a directory reports the overlay superblock (§1 spike row f). So `fs_root` of an overlayfs mount point equals what the kernel computes for every file below it.

### Names this plan introduces (use them exactly)

| Kind | Names |
|---|---|
| `sentinel-common` | `wire::{FsId, FsId::NONE, FsId::is_set, FileId::fs, FsKey, ExecCommit, ENV_WINDOW, MODULE_FROM_FILE, MODULE_FROM_MEMORY, MODULE_REQUEST, MAX_HOME_BINDS}`; `KConfig.usr_fs`; `ExecPayload.fs`; `OpenPayload.mount_root`; `ModulePayload.source` (replaces `_pad`); `rule::fs_key` (replaces `mount_key`); `facts::{F_MODULE_REQUEST, F_USERNS_FS}`; `EventKind::ExecCommit = 13` |
| `sentinel-sys` | `fileid::{fs_root, is_root_of_identity, BTRFS_SUBVOL_ROOT_INO, mountinfo_root, bind_root}` |
| eBPF maps | `FILESYSTEMS: HashMap<FsKey, u32>` (replaces `MOUNTS`), `COMMITS: RingBuf` (4 MiB), `HOME_BINDS: HashMap<FileId, u8>`; `DROPS` 2 slots |
| eBPF programs | `process_exec` (BTF tracepoint `sched_process_exec`), `module_request` (LSM `kernel_module_request`), `write_refused_mount` (fexit `mnt_get_write_access`), `write_refused_want` (fexit `mnt_want_write`) |
| eBPF helpers | `engine::on_usr` (replaces `usr_mnt_id`); `facts_kern::exec_file_facts`; `emit::{reserve_commit, count_drop}`; Rust shims `file_fs`, `exec_mm`, `stdio_inet`, `mount_root_id` (C `shim_file_fs`, `shim_exec_mm`, `shim_stdio_inet`, `shim_mount_root_id`, `struct sentinel_fs_id`) |
| `sentinel-rules` | `validate::{observe_only, deny_problem, exe_on_path_problem}`; predicates `exe_userns_fs` (exec), `module_outside_usr`, `module_request` (module) |
| `sentineld` | `plan::{ExeOn, TableWrites.filesystems, TableWrites.filesystems_delete}`, `TableSink::{fs_ids, fs_set, fs_del}`; `Kernel::{resolve_exe_on, refresh_usr, commit_drops, refresh_home_binds}`, `FakeKernel.{exe_on, usr_alert, commit_drops_value, home_binds}`; `loader::{UsrCheck, usr_check, PodFsKey, resolve_exe_on_path}`, `RealKernel.usr_alert`, `RealKernel::take_commits`; `Daemon.{exe_on, last_commit_drops, refusals}`, `Daemon::{check_exe_on, filesystems_changed, raise_exe_on_not_root, raise_usr_identity, on_commit, on_record, refresh_binds, repeated_refusal}`; `Record`; `resolve::{commit_exe, commit_argv, test_commit}`, `Resolved.commit`, `Resolved::from_commit`; `Table::on_commit` (replaces `on_exec`; `set_exe` removed); `proc::{ld_libraries, ld_outside_usr}`; `HomeBinds::{targets, set_ids, bind_of, in_place}` (`contains`, `normalize_path` and `ProcSource::cwd` removed); the crate's `eprintln!` (shadows std's) |
| `sentinel-client` | `MAX_REPLY`, `BadReply::{TooLarge, Malformed}`, `is_bad_reply` |
| `aios-exec` | `Loaded::BadReply` |
| CLI (debug-only) | `sentineld --usr-dir PATH` |
| Build | crate `sentinel-ebpf-build` (`build()`, `TOOLCHAIN`); Makefile stamp `build/tools/.sentinel-ebpf-fetch` |
| Alert rules | `exe-on-not-root`, `usr-identity` (critical); `module-autoload-user` (medium, default pack) |
| VM | payloads `stdio_exec.c`, `exec_chain.c`, `init_module_mem.c`, `autoload.c`; scenarios `exe_on_namespace`, `exe_on_mount_root`, `lockdown_namespace`, `module_sources`, `module_autoload_user`, `exec_commit`, `stdio_socket_kernel`, `quarantine_sendmsg`, `write_refused_identity` |

Program naming: §1's `exec_commit` is the trust-mark LSM program on `bprm_committed_creds`; the spec's "exec-commit event" is this plan's `ExecCommit` record, emitted by `process_exec`. Never rename either.

`G_FLAGS` after this plan: 6 `F_MODULE_REQUEST`, 7 `F_USERNS_FS`. Alert wording: `exe-on-not-root` — `exe_on path {path} is not the root of a filesystem (a mount of one, or a btrfs subvolume): its rules would cover the whole filesystem it is on, so they are left out of the kernel tables`; `usr-identity` — `the lockdown cannot trust /usr's filesystem identity ({why}); it allows exec only from /usr's mount, as before S5 §3`.

---

## File Structure

| File | Task | Responsibility |
|---|---|---|
| `docs/superpowers/specs/2026-12-02-sentinel-s5-design.md` (modify) | 1, 19 | §3 replaced by s3-v2; *As built* notes; §3.9 |
| `sentinel/crates/sentinel-common/src/{wire,rule,facts,event,lib}.rs` (modify) | 3, 4, 6, 7, 10, 11, 13, 18 | `FsId`, `FsKey`, `fs_key`, `KConfig.usr_fs`, `ExecPayload.fs`, facts, `ExecCommit`, `ModulePayload.source`, `OpenPayload.mount_root` |
| `sentinel/crates/sentinel-sys/src/fileid.rs` (modify) | 3, 18 | `fs_root`, `mountinfo_root`, `bind_root` |
| `sentinel/crates/sentinel-ebpf/src/{maps,engine,facts_kern,emit,observe,shim,guard}.rs`, `c/{core.c,shim_types.h,vmlinux_min.h}` (modify) | 4, 6, 7, 10, 11, 13, 14, 17, 18 | `FILESYSTEMS`, `on_usr`, exec facts, `COMMITS`, `process_exec`, module sources, `module_request`, `write_refused_mount`, `write_refused_want`, `HOME_BINDS`; the dead wrapper |
| `sentinel/crates/sentinel-ebpf/{Cargo.toml,build.rs}` (modify) | 15 | `trim-paths`, `-ffile-prefix-map` |
| `sentinel/crates/sentinel-ebpf-build/{Cargo.toml,src/lib.rs}` (create), `sentinel/Cargo.toml`, `sentinel/crates/{sentineld,ebpf-loadtest}/{Cargo.toml,build.rs}` (modify) | 15 | one build helper |
| `sentinel/crates/sentinel-rules/src/{model,validate,compile,matcher}.rs`, `tests/{validate,compile,default_pack}.rs` (modify) | 2, 5, 6, 10, 11 | deny check, lexical `exe_on`, new predicates |
| `manifest/sentinel/rules/default.toml` (modify) | 10, 11, 12 | `module-load`, `module-autoload-user`, `ld-preload` |
| `sentinel/crates/sentineld/src/{plan,loader,kernel}.rs` (modify) | 4, 5, 7, 8, 13, 14, 15, 18 | `FILESYSTEMS` sinks, `ExeOn`, `usr_check`, the new programs and maps, `COMMITS`, `HOME_BINDS` |
| `sentinel/crates/sentineld/src/{daemon,resolve,table,proc,engine,lib,main,pinwatch,action}.rs` (modify) | 5, 7, 8, 12, 14, 17, 18 | alerts, re-resolve, commits, env narrowing, two-ring drain, `--usr-dir`, the `eprintln!` shadow, binds by identity |
| `sentinel/crates/ebpf-loadtest/src/main.rs` (modify) | 4, 7, 10, 13, 14, 17, 18 | follows every ABI change; commit JSON; `--probe sendmsg` |
| `sentinel/crates/sentinel-client/src/lib.rs`, `aios-cli/crates/aios-exec/src/apply/sentinel.rs` (modify) | 16 | F10 |
| `sentinel/crates/sentinel-detect/src/beacon.rs`, `tests/beacon.rs` (modify) | 17 | saturating gap |
| `initrd/aios-root.sh`, `initrd/install/aios`, `tests/bats/aios-root.bats`, `tests/bats/fakes/btrfs` (modify) | 9 | `/var/tmp` nested subvolume |
| `packaging/aios-sentinel/PKGBUILD`, `tests/bats/sentinel-pkgbuild.bats`, `Makefile` (modify) | 15 | the fetch from `sentinel-ebpf/` |
| `sentinel/tests/vm/payloads/{stdio_exec,exec_chain,init_module_mem,autoload}.c` (create) | 10, 11, 14 | VM payloads |
| `sentinel/tests/vm/scenarios/{exe_on_namespace,exe_on_mount_root,lockdown_namespace,module_sources,module_autoload_user,exec_commit,stdio_socket_kernel,quarantine_sendmsg,write_refused_identity}.sh` (create) | 4, 5, 7, 10, 11, 14, 17, 18 | the VM proofs |
| `sentinel/tests/vm/scenarios/{exec,daemon}.sh`, `sentinel/tests/vm/README.md` (modify) | 13, 14, every scenario task | commit record, the stale `/proc` comment, a row per scenario |
| `sentinel/crates/sentinel-ebpf/README.md` (modify) | 19 | the kernel ABI after §3 |

VM scenario count: 56 → 57 (Task 4) → 58 (5) → 59 (7) → 60 (10) → 61 (11) → 63 (14) → 64 (17) → 65 (18). `MAP_NAMES` 26 → 27 (Task 13, `COMMITS`) → 28 (Task 18, `HOME_BINDS`); `FILESYSTEMS` replaces `MOUNTS` in Task 4. `LSM_PROGRAMS` 39 → 40 (Task 11). `PINNED_LINKS` 47 → 48 (Task 11) → 49 (Task 13) → 51 (Task 18). `OTHER_PROGRAMS` 9 → 10 (13) → 12 (18). `TRACING_PROGRAMS` 6 → 8 (18). `KConfig` 24 → 40 bytes (Task 7). `RawEvent` 600 → 616 bytes (Task 4), still 616 after Task 18 (`OpenPayload` grows to 288, below `ExecPayload`'s 536).

---

## Task 1: The council-revised §3 goes into the spec

**Files:**
- Modify: `docs/superpowers/specs/2026-12-02-sentinel-s5-design.md` (§3 replaced)

The spec's §3 at `9a63aea` is the pre-council draft (3.1 "argv and environment at exec commit" … 3.6 "Small items"). s3-v2 is binding; it goes in verbatim, so every later task and review cites one text. Task 19 adds the *As built* notes and §3.9.

- [x] **Step 1: Replace §3**

Run from the repository root:

```bash
python3 - <<'PY'
import pathlib
spec = pathlib.Path("docs/superpowers/specs/2026-12-02-sentinel-s5-design.md")
new = pathlib.Path("/home/eli/Development/AIOS/build/s5-staging/s3-v2.md").read_text()
text = spec.read_text()
a = text.index("## 3. Detection accuracy, build, cleanup (S5a)")
b = text.index("## 4. End-to-end gauntlet (S5b)")
spec.write_text(text[:a] + new.rstrip("\n") + "\n\n" + text[b:])
PY
```

- [x] **Step 2: Check the result**

Run: `grep -n '^## \|^### 3\.' docs/superpowers/specs/2026-12-02-sentinel-s5-design.md | sed -n '/## 3\./,/## 4\./p'`
Expected: `## 3. Detection accuracy, build, cleanup (S5a)`, then `### 3.1 Filesystem identity instead of mount ids`, `### 3.2 One exec event, at commit`, `### 3.3 Refused writes matched by the refusing mount`, `### 3.4 \`/var/tmp\` as its own filesystem`, `### 3.5 Module loads`, `### 3.6 Reproducible eBPF build`, `### 3.7 Small items`, `### 3.8 Order and tests`, then `## 4. End-to-end gauntlet (S5b)`. `git diff --stat` shows only the spec.

- [x] **Step 3: Commit**

```bash
git add docs/superpowers/specs/2026-12-02-sentinel-s5-design.md
git commit -F - <<'MSG'
docs(sentinel): S5 §3 as revised by the council re-run of 2026-12-04

Filesystem identity (kind, dev, id) for exe_on and the lockdown, a mount-root
rule for exe_on paths, exe_userns_fs, one exec-commit event on its own ring
with clamped reads, ld-preload narrowed, the compiler's deny check, refused
writes matched by the refusing mount, /var/tmp as a nested subvolume, module
sources and autoload, the reproducible build and the small items.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 2: The compiler refuses a `deny` no hook can carry out

**Files:**
- Modify: `sentinel/crates/sentinel-rules/src/validate.rs` (`observe_only`, `deny_problem`; `validate` uses it), `src/matcher.rs` (`compile_all`), `src/compile.rs` (`compile_kernel`)
- Test: `sentinel/crates/sentinel-rules/tests/validate.rs`, `tests/compile.rs`

s3-v2 3.2, last bullet; the §2.8 item "deny rules on module/memfd/write_refused validate but never deny". Today `validate` refuses `deny` on a user-classified rule only, and the compilers check nothing: `on = "memfd"` (a tracepoint), `"write_refused"` (an fexit after the refusal) and `"module"` (observe-only, 3.5) accept `action = "deny"` and never deny. One function, `deny_problem`, answers for both kinds of problem; `validate` and both compilers call it, so a rule list compiled without validation (a caller of `compile_all` alone) cannot carry one either. The message for a user predicate is unchanged (`tests/validate.rs` `deny_on_userspace_rule_names_predicate` keeps passing).

- [x] **Step 1: Write the failing tests**

Append to `sentinel/crates/sentinel-rules/tests/validate.rs`:

```rust
#[test]
fn deny_on_an_observed_kind_is_refused() {
    for (on, m) in [
        ("memfd", "any = true"),
        ("module", "any = true"),
        ("write_refused", "any = true"),
    ] {
        let e = msgs(&format!(
            "[[rule]]\nid=\"x\"\non=\"{on}\"\nseverity=\"high\"\naction=\"deny\"\nmatch={{ {m} }}\n"
        ));
        assert!(e.contains("needs a hook that can refuse"), "{on}: {e}");
        assert!(e.contains(&format!("on = \"{on}\"")), "{on}: {e}");
    }
}

#[test]
fn deny_on_a_kind_whose_hook_decides_is_still_accepted() {
    for (on, m) in [
        ("exec", "exe_memfd = true"),
        ("connect", "dest = [\"10.0.0.0/8\"]"),
        ("listen", "listen_scope = \"non-loopback\""),
        ("open", "device = \"camera\""),
        ("ptrace", "ptrace_target = \"any\""),
    ] {
        let e = msgs(&format!(
            "[[rule]]\nid=\"x\"\non=\"{on}\"\nseverity=\"high\"\naction=\"deny\"\nmatch={{ {m} }}\n"
        ));
        assert!(e.is_empty(), "{on}: {e}");
    }
}
```

Append to `sentinel/crates/sentinel-rules/tests/compile.rs`:

```rust
#[test]
fn the_compilers_refuse_a_deny_no_hook_can_carry_out() {
    // Compiled without validation: the compilers check on their own.
    let rs = rules(
        "[[rule]]\nid = \"m\"\non = \"module\"\nseverity = \"high\"\naction = \"deny\"\nmatch = { any = true }\n",
    );
    let e = compile_kernel(&rs).err().expect("compile_kernel refuses it");
    assert!(e[0].message.contains("needs a hook that can refuse"), "{e:?}");
    assert_eq!(e[0].rule.as_deref(), Some("m"));
    let e = sentinel_rules::matcher::compile_all(&rs)
        .err()
        .expect("compile_all refuses it");
    assert!(e[0].message.contains("needs a hook that can refuse"), "{e:?}");

    let rs = rules(
        "[[rule]]\nid = \"u\"\non = \"exec\"\nseverity = \"high\"\naction = \"deny\"\nmatch = { exe = [\"/usr/bin/x\"] }\n",
    );
    let e = sentinel_rules::matcher::compile_all(&rs)
        .err()
        .expect("a user-space deny is refused too");
    assert!(e[0].message.contains("must be decided in the kernel"), "{e:?}");
}
```

Run: `cd sentinel && cargo test -p sentinel-rules`
Expected: FAIL — `deny_on_an_observed_kind_is_refused` (`memfd: ` with an empty message list) and `the_compilers_refuse_a_deny_no_hook_can_carry_out` (`compile_kernel refuses it`).

- [x] **Step 2: One answer for "can this deny?"**

In `sentinel/crates/sentinel-rules/src/validate.rs`, add after `parse_mode`:

```rust
/// Why a rule `on` this kind can never deny (S5 §3.2): its kernel hook only
/// observes. `None` for the kinds whose hook decides (exec, connect, listen,
/// open, ptrace).
pub fn observe_only(on: EventKind) -> Option<&'static str> {
    match on {
        EventKind::Memfd => Some("is seen at a tracepoint, which cannot refuse"),
        EventKind::WriteRefused => Some("is seen after the kernel refused the write"),
        EventKind::Module => Some("is observed, never refused (S5 §3.5)"),
        _ => None,
    }
}

/// The problem with a rule's `action = "deny"`, if it has one (S5 §3.2):
/// its kind is only observed, or a predicate needs user space, which judges
/// after the kernel let the event through. Shared by `validate` and both
/// compilers.
pub fn deny_problem(r: &Rule) -> Option<String> {
    if r.action.as_deref().and_then(parse_action) != Some(sentinel_common::Action::Deny) {
        return None;
    }
    let on = parse_on(&r.on)?;
    if let Some(why) = observe_only(on) {
        return Some(format!(
            "action \"deny\" needs a hook that can refuse, but on = {:?} {why}",
            r.on
        ));
    }
    let (kind, offending) = classify(&r.match_, &r.except, r.window.is_some());
    (kind == Kind::User).then(|| {
        format!(
            "action \"deny\" must be decided in the kernel, but predicate {:?} needs user space",
            offending.unwrap_or("window")
        )
    })
}
```

In `validate`, replace the block from `let action = match &r.action {` through its closing `};` with:

```rust
        if let Some(a) = &r.action {
            if parse_action(a).is_none() {
                errors.push(err(format!("unknown action {:?}", a)));
            }
        }
```

and replace

```rust
        let (kind, offending) = classify(&r.match_, &r.except, r.window.is_some());
        if action == sentinel_common::Action::Deny && kind == Kind::User {
            errors.push(err(format!(
                "action \"deny\" must be decided in the kernel, but predicate {:?} needs user space",
                offending.unwrap_or("window")
            )));
        }
```

with

```rust
        if let Some(m) = deny_problem(r) {
            errors.push(err(m));
        }
```

- [x] **Step 3: Both compilers ask it**

In `sentinel/crates/sentinel-rules/src/matcher.rs` `compile_all`, add right after `let on = parse_on(&r.on).expect("validated");`, and in `sentinel/crates/sentinel-rules/src/compile.rs` `compile_kernel` as the first statement of the loop body (before `let (kind, _) = classify(…)`, whose `continue` would skip a user-space deny):

```rust
        // S5 §3.2: whoever compiles without validating gets the same answer.
        if let Some(message) = crate::validate::deny_problem(r) {
            errors.push(RuleError {
                file: r.source.clone(),
                rule: Some(r.id.clone()),
                message,
            });
            continue;
        }
```

- [x] **Step 4: Run the tests and the suites**

Run: `cd sentinel && cargo test -p sentinel-rules`
Expected: PASS, the existing `deny_on_userspace_rule_names_predicate` and `default_pack_loads_validates_and_compiles` included (the default pack's two denies are on `exec`).

Run the gates (fmt, clippy, `cargo test --workspace`, `vmtest all` → `56/56 scenarios passed`, `make check`, `cd aios-cli && cargo test --workspace --all-features`).
Expected: PASS. `aios-manifest`'s `load_rules` compiles with `compile_all`, so `aios plan` now reports the new message for such a rule.

- [x] **Step 5: Commit**

```bash
git add sentinel/crates/sentinel-rules
git commit -F - <<'MSG'
fix(sentinel-rules): refuse deny on rules no hook can carry out (S5 §3.2)

memfd, write_refused and module are only observed: a deny there validated
and never denied. validate and both compilers now share deny_problem.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 3: `FsId`, `FsKey` and the root of a filesystem identity

**Files:**
- Modify: `sentinel/crates/sentinel-common/src/wire.rs` (`FsId`, `FsKey`, `FileId::fs`), `src/rule.rs` (`fs_key`), `src/lib.rs` (re-exports)
- Modify: `sentinel/crates/sentinel-sys/src/fileid.rs` (`BTRFS_SUBVOL_ROOT_INO`, `mountinfo_root`, `is_root_of_identity`, `fs_root`)

s3-v2 3.1; binding amendments 2 and 3. Pure additions: nothing uses them until Task 4. `fs_root` is `statx` of the path itself — a directory, the one case where even overlayfs reports the superblock the kernel sees for every file below it.

- [x] **Step 1: Write the failing tests**

Append to the `tests` module of `sentinel/crates/sentinel-common/src/wire.rs`:

```rust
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
```

Append to the `tests` module of `sentinel/crates/sentinel-common/src/rule.rs`:

```rust
    #[test]
    fn a_filesystem_key_names_its_set_and_pads_with_zero() {
        use crate::wire::{FsId, FsKey, FILE_ID_DEV};
        let fs = FsId {
            kind: FILE_ID_DEV,
            dev: 77,
            id: 77,
        };
        assert_eq!(fs_key(0, fs), FsKey { set: 0, _pad: 0, fs });
        assert_ne!(fs_key(1, fs), fs_key(0, fs));
    }
```

Append to the `tests` module of `sentinel/crates/sentinel-sys/src/fileid.rs`:

```rust
    #[test]
    fn a_subvolume_root_and_a_mount_of_a_superblock_root_are_roots() {
        let btrfs = sentinel_common::wire::BTRFS_SUPER_MAGIC;
        let tmpfs = 0x0102_1994;
        assert!(is_root_of_identity(btrfs, BTRFS_SUBVOL_ROOT_INO, false, None));
        assert!(!is_root_of_identity(btrfs, 257, true, Some("/")));
        assert!(is_root_of_identity(tmpfs, 1, true, Some("/")));
        // A bind of a subdirectory is a mount root of part of a filesystem.
        assert!(!is_root_of_identity(tmpfs, 2, true, Some("/dl")));
        // A directory inside one is no mount root at all.
        assert!(!is_root_of_identity(tmpfs, 2, false, None));
    }

    #[test]
    fn the_root_a_mount_shows_is_read_from_mountinfo_unescaped() {
        let info = "22 1 0:21 / /proc rw,nosuid - proc proc rw\n\
                    40 22 0:40 /my\\040dir /mnt/x rw - tmpfs tmpfs rw\n";
        assert_eq!(mountinfo_root(info, 22).as_deref(), Some("/"));
        assert_eq!(mountinfo_root(info, 40).as_deref(), Some("/my dir"));
        assert_eq!(mountinfo_root(info, 41), None);
    }

    #[test]
    fn proc_is_the_root_of_its_filesystem_and_a_directory_in_tmp_is_not() {
        let fs = fs_root(Path::new("/proc"))
            .unwrap()
            .expect("/proc is a mount of procfs's root");
        assert_eq!(fs, of_path(Path::new("/proc")).unwrap().fs());
        let d = tempfile::tempdir().unwrap();
        assert_eq!(fs_root(d.path()).unwrap(), None);
        assert!(fs_root(Path::new("/nonexistent/sentinel-exe-on")).is_err());
    }
```

Run: `cd sentinel && cargo test -p sentinel-common -p sentinel-sys`
Expected: FAIL to compile — ``cannot find type `FsId` ``, ``no method named `fs` ``, ``cannot find function `fs_key` ``, ``cannot find function `is_root_of_identity` ``.

- [x] **Step 2: The types**

In `sentinel/crates/sentinel-common/src/wire.rs`, add inside `impl FileId`, after `is_set`:

```rust
    /// The filesystem this file is on (S5 §3.1).
    pub const fn fs(&self) -> FsId {
        FsId {
            kind: self.kind,
            dev: self.dev,
            id: self.id,
        }
    }
```

and after that `impl` block:

```rust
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
```

In the compile-time block (`const _: () = { … }`), add `assert_copy::<FsId>();`, `assert_copy::<FsKey>();`, `assert!(size_of::<FsId>() == 16);` and `assert!(size_of::<FsKey>() == 24);`.

In `sentinel/crates/sentinel-common/src/rule.rs`, after `mount_key`:

```rust
/// `FILESYSTEMS` key of filesystem `fs` in rule-table `set` (S5 §3.1).
pub const fn fs_key(set: u32, fs: crate::wire::FsId) -> crate::wire::FsKey {
    crate::wire::FsKey { set, _pad: 0, fs }
}
```

In `sentinel/crates/sentinel-common/src/lib.rs`, add `fs_key` to the `pub use rule::{…}` list and `FsId, FsKey` to the `pub use wire::{…}` list.

- [x] **Step 3: The root of a filesystem identity**

In `sentinel/crates/sentinel-sys/src/fileid.rs`, replace `pub use sentinel_common::wire::FileId;` with `pub use sentinel_common::wire::{FileId, FsId};` and add after `of_path`:

```rust
/// The inode of every btrfs subvolume's root directory
/// (`BTRFS_FIRST_FREE_OBJECTID`).
pub const BTRFS_SUBVOL_ROOT_INO: u64 = 256;

/// A `/proc/self/mountinfo` field with its octal escapes undone (`\040`
/// space, `\011` tab, `\012` newline, `\134` backslash).
fn unescape_mountinfo(field: &str) -> String {
    let mut out = String::with_capacity(field.len());
    let mut rest = field;
    while let Some(i) = rest.find('\\') {
        out.push_str(&rest[..i]);
        match rest
            .get(i + 1..i + 4)
            .and_then(|c| u8::from_str_radix(c, 8).ok())
        {
            Some(b) => {
                out.push(b as char);
                rest = &rest[i + 4..];
            }
            None => {
                out.push('\\');
                rest = &rest[i + 1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The root of its filesystem a mount shows: field 4 of its line in
/// `mountinfo` (the text of `/proc/self/mountinfo`), by the mount id field
/// 1 lists (what `statx`'s `STATX_MNT_ID` reports). `None` when no line has
/// that id.
pub fn mountinfo_root(mountinfo: &str, mount_id: u64) -> Option<String> {
    mountinfo.lines().find_map(|l| {
        let mut f = l.split(' ');
        let id: u64 = f.next()?.parse().ok()?;
        if id != mount_id {
            return None;
        }
        f.nth(2).map(unescape_mountinfo)
    })
}

/// Is a directory the root of its filesystem identity (S5 §3.1)? On btrfs:
/// a subvolume root (inode 256), mounted or nested — a nested subvolume has
/// an identity of its own. Elsewhere: the root of a mount
/// (`STATX_ATTR_MOUNT_ROOT`) that shows its superblock's root (`/`). A bind
/// of a subdirectory is a mount root of a part of a filesystem: an `exe_on`
/// naming it would cover the whole filesystem, so it is not one.
pub fn is_root_of_identity(
    fs_magic: u64,
    stx_ino: u64,
    mount_root_attr: bool,
    mount_shows: Option<&str>,
) -> bool {
    if fs_magic == sentinel_common::wire::BTRFS_SUPER_MAGIC {
        return stx_ino == BTRFS_SUBVOL_ROOT_INO;
    }
    mount_root_attr && mount_shows == Some("/")
}

/// The filesystem identity `path` (followed) is the root of (S5 §3.1):
/// `Ok(Some(fs))` when it is one, `Ok(None)` when it is a directory inside
/// a filesystem or a bind of one, `Err` when it cannot be read. What the
/// kernel computes for every file below it, overlayfs included: `statx` of
/// a directory reports the overlay superblock's device (§1 spike row f).
pub fn fs_root(path: &Path) -> io::Result<Option<FsId>> {
    let fd = open_path(path)?;
    let magic = fs_magic(fd.as_fd())?;
    let sx = statx_at(
        fd.as_raw_fd(),
        c"",
        libc::AT_EMPTY_PATH,
        libc::STATX_INO | libc::STATX_SUBVOL | libc::STATX_MNT_ID,
    )?;
    let id = FileId::from_statx(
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
            format!("{}: statx reported no inode or subvolume", path.display()),
        )
    })?;
    let attr = libc::STATX_ATTR_MOUNT_ROOT as u64;
    let is_mount_root = sx.stx_attributes_mask & attr != 0 && sx.stx_attributes & attr != 0;
    let shows = if magic == sentinel_common::wire::BTRFS_SUPER_MAGIC || !is_mount_root {
        None
    } else {
        mountinfo_root(
            &std::fs::read_to_string("/proc/self/mountinfo")?,
            sx.stx_mnt_id,
        )
    };
    Ok(is_root_of_identity(magic, sx.stx_ino, is_mount_root, shows.as_deref()).then(|| id.fs()))
}
```

(If `libc::STATX_MNT_ID` or `libc::STATX_ATTR_MOUNT_ROOT` is missing from libc 0.2.191, define them next to `STATX_MNT_ID_UNIQUE` in `mounts.rs`'s style: `const STATX_MNT_ID: u32 = 0x1000;`, `const STATX_ATTR_MOUNT_ROOT: u64 = 0x2000;` — the UAPI values.)

- [x] **Step 4: Run the tests and the suite**

Run: `cd sentinel && cargo test -p sentinel-common -p sentinel-sys`
Expected: PASS. Then the gates (`vmtest all` → `56/56 scenarios passed`: nothing uses the additions yet).

- [x] **Step 5: Commit**

```bash
git add sentinel/crates/sentinel-common sentinel/crates/sentinel-sys
git commit -F - <<'MSG'
feat(sentinel-common,sentinel-sys): FsId, FsKey and the root of a filesystem identity (S5 §3.1)

A filesystem is a FileId without its inode: (kind, dev, id). fs_root says
whether a path is the root of one: a btrfs subvolume root (inode 256,
mounted or nested), or a mount that shows its superblock's root.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 4: `exe_on` matches filesystems — `exe_on_namespace`

**Files:**
- Create: `sentinel/tests/vm/scenarios/exe_on_namespace.sh`
- Modify: `sentinel/crates/sentinel-common/src/{wire.rs,rule.rs,lib.rs}` (`ExecPayload.fs`; `mount_key` removed)
- Modify: `sentinel/crates/sentinel-ebpf/src/{maps.rs,observe.rs,shim.rs}`, `c/{core.c,shim_types.h,vmlinux_min.h}`
- Modify: `sentinel/crates/sentineld/src/{plan.rs,loader.rs,resolve.rs,engine.rs,daemon.rs}`, `sentinel/crates/ebpf-loadtest/src/main.rs`
- Modify: `sentinel/tests/vm/scenarios/rule_swap_mounts.sh` (comment), `sentinel/tests/vm/README.md`

s3-v2 3.1, first bullet; binding amendment 2. `MOUNTS` (keyed by a reusable mount id) becomes `FILESYSTEMS` (keyed by `FsKey`), the planner and its sinks move from mount ids to `FsId`, and the exec hook reads the image's filesystem. `shim_exec_info` stops copying the image's 64-byte name out (it only tests `memfd:`) and returns the filesystem, the mount id (the lockdown keeps it until Task 7) and the user-namespace bit (used from Task 6). The resolver is `fs_root`: a path that is no filesystem root resolves to nothing, as a path that is no mount point did before; Task 5 makes that a critical alert.

**Risky steps:** the verifier, and the VM's `/tmp`. `try_exec`'s stack falls (`ExecInfo` 84 → 32 bytes) before the 24-byte `FsKey` is added, so the combined depth stays near 320 of 512. If the object fails to load with `combined stack size … too large` in `exec`, build the key inside an `#[inline(never)]` helper `fn fs_bits(set: u32, fs: &FsId) -> u32` so it lives in its own frame only during the lookup. The existing scenarios `exe_on`, `rule_swap_mounts`, `deny`, `ring_full` and `swap_atomic` match `exe_on = ["/tmp"]` or `["/dev/shm"]` in the VM: both are mounts that show their superblock's root (overlayfs and tmpfs), so they keep matching. If `exe_on` fails with `warning: exe_on path /tmp is not the root of a filesystem`, the VM's `/tmp` is a bind of a host directory: mount a fresh tmpfs at the scenario's own directory and name that instead of `/tmp`, scenario by scenario.

- [x] **Step 1: Write the failing scenario**

Create `sentinel/tests/vm/scenarios/exe_on_namespace.sh`:

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §3.1: exe_on matches the executable's
# filesystem, not its mount. Every mount-namespace copy -- unshare -m,
# PrivateTmp, ProtectSystem, bwrap, and the unprivileged unshare -Urm --
# gives the same mounts new ids, and so does a bind mount; the old hook
# matched mount ids, so an exec from /dev/shm in any of them escaped
# exec-shm's deny. (Task 6 adds a fresh mount made inside unshare -Urm.)
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/eon
CLI=./target/debug/sentinel
mkdir -p $D/rules $D/alerts $D/bind
cat >$D/rules/eon.toml <<'TOML'
[[rule]]
id       = "deny-shm"
desc     = "no exec from /dev/shm"
on       = "exec"
severity = "low"
action   = "deny"
match    = { exe_on = ["/dev/shm"] }
TOML
./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state >$D/out 2>$D/err &
wait_ready $D/err
cp /bin/true /dev/shm/eon-t

refused() { # refused DESC CMD...: CMD's exec of the /dev/shm binary is refused
    desc=$1
    shift
    rc=0
    "$@" >/dev/null 2>$D/e.out || rc=$?
    if [ "$rc" -eq 0 ] || ! grep -q 'not permitted' $D/e.out; then
        echo "ASSERT FAIL: $desc ran (rc $rc): $(cat $D/e.out)"
        exit 1
    fi
    echo "$desc: refused"
}
refused "exec from /dev/shm" /dev/shm/eon-t
refused "exec from /dev/shm in a private mount namespace (unshare -m)" \
    unshare -m --propagation private /dev/shm/eon-t
refused "exec from /dev/shm in a user and mount namespace (unshare -Urm)" \
    unshare -Urm /dev/shm/eon-t
mount --bind /dev/shm $D/bind
refused "exec through a bind mount of /dev/shm" $D/bind/eon-t
umount $D/bind
rc=0
unshare -m --propagation private /bin/true || rc=$?
[ "$rc" -eq 0 ] || { echo "ASSERT FAIL: /bin/true in a private mount namespace was refused"; exit 1; }
echo "exec of /bin/true in a private mount namespace: allowed"

sleep 1 # the drain
timeout 20 $CLI --socket $D/sock alerts --json >$D/alerts.json
n=$(grep -c '"rule": "deny-shm"' $D/alerts.json || true)
[ "$n" -eq 4 ] || { echo "ASSERT FAIL: $n deny-shm alerts, want 4"; cat $D/alerts.json; exit 1; }
echo "deny-shm alerts: $n"
expect_criticals $D/alerts.json
echo "exe_on_namespace: PASS"
```

Run: `cd sentinel && cargo run -q -p xtask -- vmtest exe_on_namespace 2>&1 | cat > ../build/s5-3-t4-red.log; grep -E 'ASSERT|PASS|refused' ../build/s5-3-t4-red.log`
Expected: `exec from /dev/shm: refused`, then `ASSERT FAIL: exec from /dev/shm in a private mount namespace (unshare -m) ran (rc 0)`: the copy's `/dev/shm` mount has a new id.

- [x] **Step 2: Write the failing unit tests**

In `sentinel/crates/sentineld/src/plan.rs` `tests`, add after `use sentinel_common::{Action, EventKind, Mode};`:

```rust
    use sentinel_common::wire::{FsId, FILE_ID_DEV};

    /// A filesystem identified by its device alone, as tmpfs is.
    fn fs(dev: u32) -> FsId {
        FsId {
            kind: FILE_ID_DEV,
            dev,
            id: dev as u64,
        }
    }
```

replace `resolver` with:

```rust
    fn resolver(path: &str) -> ExeOn {
        match path {
            "/dev/shm" => ExeOn::Fs(fs(10)),
            "/tmp" => ExeOn::Fs(fs(20)),
            "/var/tmp" => ExeOn::Fs(fs(30)),
            // A second path on the root of the same filesystem: a bind.
            "/tmp-alias" => ExeOn::Fs(fs(20)),
            "/home/x/dl" => ExeOn::NotRoot,
            _ => ExeOn::Missing,
        }
    }
```

and in the tests `a_slot_shift_replaces_the_mount_bits_exactly`, `mounts_that_are_gone_are_deleted`, `two_paths_on_one_mount_or_their_bits`, `a_non_mount_path_contributes_nothing`: replace `.mounts[&N]` with `.filesystems[&fs(N)]`, `.mounts.len()` with `.filesystems.len()`, `.mounts.keys().copied().collect()` with `.filesystems.keys().copied().collect()` (the `existing` vectors become `Vec<FsId>`), `.mounts_delete` with `.filesystems_delete`, `&[10, 20, 99]` with `&[fs(10), fs(20), fs(99)]` and `vec![10, 99]` with `vec![fs(10), fs(99)]`. Append:

```rust
    #[test]
    fn a_path_that_is_no_filesystem_root_matches_nothing() {
        // Its filesystem would be all of /home: it is left out, never widened.
        let w = plan_tables(&tables(&["/home/x/dl", "/tmp"]), resolver, &[]).unwrap();
        assert_eq!(w.filesystems.len(), 1);
        assert_eq!(w.filesystems[&fs(20)], slot_bit(1));
    }
```

In the test sink `Log`, replace `mount_ids`, `mount_set` and `mount_del` with (the recorded strings stay the same, so the sequencing tests keep their expectations):

```rust
        fn fs_ids(&mut self, set: u32) -> Result<Vec<FsId>, KernelError> {
            self.op("ids", format!("ids {set}"))?;
            Ok(vec![fs(99)])
        }
        fn fs_set(&mut self, set: u32, f: FsId, bits: u32) -> Result<(), KernelError> {
            self.op("mount", format!("mount {set} {} {bits}", f.dev))
        }
        fn fs_del(&mut self, set: u32, f: FsId) -> Result<(), KernelError> {
            self.op("del", format!("del {set} {}", f.dev))
        }
```

In `sentinel/crates/sentinel-common/src/wire.rs` `tests`, append:

```rust
    #[test]
    fn the_exec_payload_carries_the_images_filesystem() {
        assert_eq!(core::mem::offset_of!(ExecPayload, fs), 520);
        assert_eq!(size_of::<ExecPayload>(), 536);
        assert_eq!(size_of::<RawEvent>(), 616);
    }
```

In `sentinel/crates/sentineld/src/loader.rs` `tests`, in `the_trust_maps_and_links_are_pinned` add `assert!(MAP_NAMES.contains(&"FILESYSTEMS"));` and `assert!(!MAP_NAMES.contains(&"MOUNTS"));`.

Run: `cd sentinel && cargo test -p sentinel-common -p sentineld`
Expected: FAIL to compile — ``cannot find type `ExeOn` ``, ``no field `fs` on type `ExecPayload` ``, ``method `fs_ids` is not a member of trait `TableSink` ``.

- [x] **Step 3: The ABI**

In `sentinel/crates/sentinel-common/src/wire.rs`, replace `ExecPayload` with:

```rust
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
```

and in the compile-time block add `assert!(core::mem::offset_of!(ExecPayload, fs) == 520);`.

In `sentinel/crates/sentinel-common/src/rule.rs`, delete `mount_key` (with its doc comment) and, in the tests, the line `assert_eq!(mount_key(0, 77), 77);` and the three lines asserting `mount_key(1, 77)`. In `sentinel/crates/sentinel-common/src/lib.rs`, remove `mount_key` from the `pub use rule::{…}` list.

- [x] **Step 4: The kernel side**

In `sentinel/crates/sentinel-ebpf/c/vmlinux_min.h`, replace `struct super_block { unsigned int s_dev; unsigned long s_magic; };` with:

```c
/* S5 §3.1: the user namespace a superblock was mounted in; level 0 is
 * init_user_ns, the only one with no parent. */
struct user_namespace { int level; };
struct super_block { unsigned int s_dev; unsigned long s_magic; struct user_namespace *s_user_ns; };
```

In `sentinel/crates/sentinel-ebpf/c/shim_types.h`, replace the `struct sentinel_exec_info` line with:

```c
/* sentinel_common::wire::FsId (S5 §3.1): a FileId without the inode. */
struct sentinel_fs_id { unsigned int kind; unsigned int dev; unsigned long long id; };
/* bprm->file: its filesystem, the mount it was reached through, nlink
 * (deleted), memfd, and whether its superblock was mounted in a user
 * namespace other than the initial one. */
struct sentinel_exec_info { struct sentinel_fs_id fs; unsigned int mnt_id; int nlink; int is_memfd; int userns; };
```

In `sentinel/crates/sentinel-ebpf/c/core.c`, delete `shim_exec_info` (from `/* bprm->file: nlink (deleted), dentry name (memfd:), f_path.mnt mount id */` through its closing brace) and add, right after the closing brace of `file_id_of`:

```c
/* The filesystem a struct file* is on (S5 §3.1), the id of the mount it was
 * reached through, and whether its superblock was mounted in a user
 * namespace other than the initial one (s_user_ns->level != 0). */
static __always_inline int file_fs_of(const struct file *f, struct sentinel_fs_id *fs,
				      unsigned int *mnt_id, int *userns)
{
	const struct inode *inode = 0;
	const struct vfsmount *mnt = 0;
	const struct user_namespace *ns = 0;
	struct sentinel_file_id id;
	int level = 0, e = 0;

	if (BPF_CORE_READ_INTO(&inode, f, f_inode) || !inode)
		return -1;
	if (file_id_of(inode, &id))
		return -1;
	fs->kind = id.kind;
	fs->dev = id.dev;
	fs->id = id.id;
	*mnt_id = 0;
	if (!BPF_CORE_READ_INTO(&mnt, f, f_path.mnt) && mnt)
		e |= mount_id_of(mnt, mnt_id);
	*userns = 0;
	if (!BPF_CORE_READ_INTO(&ns, inode, i_sb, s_user_ns) && ns &&
	    !BPF_CORE_READ_INTO(&level, ns, level))
		*userns = level != 0;
	return e;
}

/* bprm->file: its filesystem and mount (above), nlink (deleted) and
 * whether its name is memfd:'s. Only the name's first six bytes are read. */
int shim_exec_info(const void *bprm, struct sentinel_exec_info *o)
{
	const struct linux_binprm *b = bprm;
	const struct file *f = 0;
	const struct dentry *d = 0;
	const unsigned char *name = 0;
	unsigned char n[8] = {};
	int e = 0;

	if (BPF_CORE_READ_INTO(&f, b, file) || !f)
		return -1;
	e |= BPF_CORE_READ_INTO(&o->nlink, f, f_inode, i_nlink);
	e |= BPF_CORE_READ_INTO(&d, f, f_path.dentry);
	e |= BPF_CORE_READ_INTO(&name, d, d_name.name);
	bpf_core_read_str(n, sizeof(n), name);
	o->is_memfd = n[0] == 'm' && n[1] == 'e' && n[2] == 'm' && n[3] == 'f' && n[4] == 'd' &&
		      n[5] == ':';
	e |= file_fs_of(f, &o->fs, &o->mnt_id, &o->userns);
	return e;
}
```

In `sentinel/crates/sentinel-ebpf/src/shim.rs`, change the import to `use sentinel_common::wire::{FileId, FsId};` and replace `ExecInfo` with:

```rust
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
}
```

In `sentinel/crates/sentinel-ebpf/src/maps.rs`, change the `sentinel_common::wire` import to add `FsKey`, replace the comment line `// \`rule_slot(s, i)\` and the like, its \`MOUNTS\` keys are \`mount_key(s, id)\`.` with `// \`rule_slot(s, i)\` and the like, its \`FILESYSTEMS\` keys \`fs_key(s, fs)\`.`, and replace the `MOUNTS` definition with:

```rust
/// `exe_on` slot bits by filesystem, per set (S5 §3.1): the identity a
/// mount-namespace copy or a bind mount keeps.
#[map]
pub static FILESYSTEMS: HashMap<FsKey, u32> =
    HashMap::with_max_entries((MAX_MOUNTS * NSETS) as u32, 0);
```

In `sentinel/crates/sentinel-ebpf/src/observe.rs`, replace `use sentinel_common::rule::mount_key;` with `use sentinel_common::rule::fs_key;`, add `FsId` to the `sentinel_common::wire` import, and in `try_exec` replace

```rust
    let (have, mnt_id, memfd, deleted) = match shim::exec_info(bprm) {
        Some(i) => (true, i.mnt_id, i.is_memfd != 0, i.nlink == 0),
        None => (false, 0, false, false),
    };
```

with

```rust
    let (have, fs, mnt_id, memfd, deleted) = match shim::exec_info(bprm) {
        Some(i) => (true, i.fs, i.mnt_id, i.is_memfd != 0, i.nlink == 0),
        None => (false, FsId::NONE, 0, false, false),
    };
```

the lockdown's `exec_payload(p, bprm, mnt_id);` with `exec_payload(p, bprm, mnt_id, fs);`, the `exe_on` block

```rust
        // exe_on: (set, mnt_id) -> slot bits of the set this event reads.
        if let Some(bit) = crate::maps::MOUNTS.get(&mount_key(j.set, mnt_id as u64)) {
            j.facts.0[G_MOUNT] |= *bit;
        }
```

with

```rust
        // exe_on: (set, filesystem) -> slot bits of the set this event
        // reads. A namespace copy or a bind keeps the filesystem (S5 §3.1).
        if let Some(bit) = crate::maps::FILESYSTEMS.get(&fs_key(j.set, fs)) {
            j.facts.0[G_MOUNT] |= *bit;
        }
```

the record's `exec_payload(p, bprm, mnt_id);` with `exec_payload(p, bprm, mnt_id, fs);`, and `exec_payload` with:

```rust
/// The exec payload: the path execve was given -- from bprm, since this
/// hook runs before the new image is installed -- its mount and its
/// filesystem (S5 §3.1).
unsafe fn exec_payload(p: *mut RawEvent, bprm: *const c_void, mnt_id: u32, fs: FsId) {
    (*p).payload.exec.exe_len = shim::exec_path(
        bprm,
        (*p).payload.exec.exe.as_mut_ptr(),
        sentinel_common::wire::EXE_LEN as i32,
    );
    (*p).payload.exec.argv_len = 0;
    (*p).payload.exec.mnt_id = mnt_id;
    (*p).payload.exec.fs = fs;
}
```

- [x] **Step 5: The planner and the sinks**

In `sentinel/crates/sentineld/src/plan.rs`:

- Change the module doc's `(a \`MOUNTS\` slot bit, …)` to `(a \`FILESYSTEMS\` slot bit, …)` and the import to `use sentinel_common::wire::{CidrEntry, FsId, PortRange};`.
- Add before `TableWrites`:

```rust
/// What an `exe_on` path names (S5 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExeOn {
    /// The root of this filesystem identity: rules on the path match it.
    Fs(FsId),
    /// A directory inside a filesystem, or a bind of one: matching its
    /// filesystem would widen the rule, so the path matches nothing.
    NotRoot,
    /// Not there, or unreadable: matches nothing until it is.
    Missing,
}
```

- In `TableWrites`, replace `mounts` and `mounts_delete` with:

```rust
    /// The set's final `FILESYSTEMS` contents: filesystem -> exact slot bits.
    pub filesystems: BTreeMap<FsId, u32>,
    /// The set's existing filesystems that are not in the new rules.
    pub filesystems_delete: Vec<FsId>,
```

- `plan_tables`: change the doc's resolver sentences to `` `resolve` says what each `exe_on` path names (`ExeOn`): only a filesystem root contributes. `existing` are the filesystems `FILESYSTEMS` holds now for the set being written; those not in the new rules come back in `filesystems_delete`. ``, the signature to `pub fn plan_tables(t: &Tables, resolve: impl Fn(&str) -> ExeOn, existing: &[FsId]) -> Result<TableWrites, KernelError>`, and the block from `// Two paths on one mount share a key: OR their slot bits.` through `.collect();` (the `mounts_delete` binding) with:

```rust
    // Two paths on one filesystem share a key: OR their slot bits.
    let mut filesystems: BTreeMap<FsId, u32> = BTreeMap::new();
    for (slot, path) in t.mounts.iter().enumerate() {
        if let ExeOn::Fs(fs) = resolve(path) {
            *filesystems.entry(fs).or_insert(0) |= slot_bit(slot);
        }
    }
    let filesystems_delete = existing
        .iter()
        .copied()
        .filter(|k| !filesystems.contains_key(k))
        .collect();
```

  and in the returned `TableWrites { … }` replace `mounts,` / `mounts_delete,` with `filesystems,` / `filesystems_delete,`.
- In `TableSink`, replace the three `mount_*` methods with:

```rust
    /// The filesystems `FILESYSTEMS` holds for `set`.
    fn fs_ids(&mut self, set: u32) -> Result<Vec<FsId>, KernelError>;
    fn fs_set(&mut self, set: u32, fs: FsId, bits: u32) -> Result<(), KernelError>;
    fn fs_del(&mut self, set: u32, fs: FsId) -> Result<(), KernelError>;
```

- `apply_tables`: signature `pub fn apply_tables(sink: &mut dyn TableSink, t: &Tables, resolve: impl Fn(&str) -> ExeOn) -> Result<ActiveSet, KernelError>`, `let existing = sink.fs_ids(next)?;` and `let w = plan_tables(t, resolve, &existing)?;`.
- `write_planned`: replace the two `mount` loops (and their comment) with:

```rust
    // Stale keys first: FILESYSTEMS has room for MAX_MOUNTS keys per set.
    for fs in &w.filesystems_delete {
        sink.fs_del(set, *fs)?;
    }
    for (fs, bits) in &w.filesystems {
        sink.fs_set(set, *fs, *bits)?;
    }
```

In `sentinel/crates/sentineld/src/loader.rs`:

- Imports: `use crate::plan::{apply_tables, ExeOn, TableSink};`, `use sentinel_common::rule::{cidr_slot, fs_key, port_slot, rule_slot, uid_slot, KRule};`, `use sentinel_common::wire::{CidrEntry, FsId, PortRange};`.
- `MAP_NAMES`: `"MOUNTS",` → `"FILESYSTEMS",`.
- After `PodFileId`'s `unsafe impl`, add:

```rust
/// A `FILESYSTEMS` key (S5 §3.1).
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct PodFsKey(pub sentinel_common::wire::FsKey);
// SAFETY: FsKey is repr(C), Copy, with an explicit pad that is always 0.
unsafe impl aya::Pod for PodFsKey {}
```

- In `impl TableSink for BpfSink<'_>`, replace `mount_ids`, `mount_set`, `mount_del` with:

```rust
    fn fs_ids(&mut self, set: u32) -> Result<Vec<FsId>, KernelError> {
        // Every key is read, or none is used: a stale one left behind would
        // keep its slot bits in the new set.
        let keys = hash_map::<PodFsKey, u32>(self.0, "FILESYSTEMS")?
            .keys()
            .collect::<Result<Vec<PodFsKey>, _>>()
            .map_err(|e| KernelError(format!("FILESYSTEMS: {}", chain(&e))))?;
        Ok(keys
            .into_iter()
            .filter(|k| k.0.set == set)
            .map(|k| k.0.fs)
            .collect())
    }
    fn fs_set(&mut self, set: u32, fs: FsId, bits: u32) -> Result<(), KernelError> {
        let mut m = hash_map::<PodFsKey, u32>(self.0, "FILESYSTEMS")?;
        m.insert(&PodFsKey(fs_key(set, fs)), &bits, 0)
            .map_err(|e| map_err("FILESYSTEMS", format!("{set}/{fs:?}"), e))
    }
    fn fs_del(&mut self, set: u32, fs: FsId) -> Result<(), KernelError> {
        let mut m = hash_map::<PodFsKey, u32>(self.0, "FILESYSTEMS")?;
        m.remove(&PodFsKey(fs_key(set, fs)))
            .map_err(|e| map_err("FILESYSTEMS", format!("{set}/{fs:?}"), e))
    }
```

- Replace `resolve_mount`, `write_tables` and `mount_id_for` (with their doc comments) with:

```rust
/// What an `exe_on` path names now (S5 §3.1): the root of a filesystem
/// identity, a directory inside one, or nothing.
pub fn resolve_exe_on_path(path: &str) -> ExeOn {
    match sentinel_sys::fileid::fs_root(Path::new(path)) {
        Ok(Some(fs)) => ExeOn::Fs(fs),
        Ok(None) => ExeOn::NotRoot,
        Err(_) => ExeOn::Missing,
    }
}

/// `resolve_exe_on_path`, saying so when a path matches nothing.
fn resolve_exe_on_logged(path: &str) -> ExeOn {
    let r = resolve_exe_on_path(path);
    match r {
        ExeOn::Fs(_) => {}
        ExeOn::NotRoot => eprintln!(
            "sentineld: exe_on path {path} is not the root of a filesystem; rules on it match nothing"
        ),
        ExeOn::Missing => eprintln!(
            "sentineld: exe_on path {path} does not exist; rules on it match nothing until it does"
        ),
    }
    r
}

fn write_tables(
    bpf: &mut aya::Ebpf,
    t: &sentinel_rules::compile::Tables,
) -> Result<ActiveSet, KernelError> {
    apply_tables(&mut BpfSink(bpf), t, resolve_exe_on_logged)
}
```

In `sentinel/crates/sentineld/src/resolve.rs`, after `detail["mnt_id"] = x.mnt_id.into();` add:

```rust
                detail["fs"] = format!("{}:{}:{}", x.fs.kind, x.fs.dev, x.fs.id).into();
```

and add `fs: sentinel_common::wire::FsId::NONE,` to every `ExecPayload { … }` literal in the tests (`grep -rn 'ExecPayload {' sentinel/crates/sentineld/src` lists four: `engine.rs`, `resolve.rs` twice, `daemon.rs`).

- [x] **Step 6: `ebpf-loadtest`**

In `sentinel/crates/ebpf-loadtest/src/main.rs`:

- `MAP_NAMES`: `"MOUNTS",` → `"FILESYSTEMS",`.
- After `PodFileId`'s `unsafe impl`, add the same `PodFsKey` newtype as `loader.rs` (private).
- Delete `mount_id_for`, and in `populate_lookups` replace the `MOUNTS` block (from `let mut m = aya::maps::HashMap::<_, u64, u32>::try_from(` through the end of its `for` loop) with:

```rust
        let mut m = aya::maps::HashMap::<_, PodFsKey, u32>::try_from(
            bpf.map_mut("FILESYSTEMS")
                .ok_or_else(|| anyhow::anyhow!("FILESYSTEMS missing"))?,
        )?;
        for (slot, path) in t.mounts.iter().enumerate() {
            match sentinel_sys::fileid::fs_root(std::path::Path::new(path)) {
                Ok(Some(fs)) => {
                    let key = PodFsKey(sentinel_common::rule::fs_key(0, fs));
                    let cur = m.get(&key, 0).unwrap_or(0);
                    m.insert(&key, &(cur | slot_bit(slot)), 0)?;
                    eprintln!(
                        "exe_on slot {slot}: {path} -> filesystem {}:{}:{}",
                        fs.kind, fs.dev, fs.id
                    );
                }
                Ok(None) => eprintln!(
                    "warning: exe_on path {path} is not the root of a filesystem; rules on it cannot match"
                ),
                Err(e) => eprintln!("warning: exe_on path {path}: {e}; rules on it cannot match"),
            }
        }
```

- In `event_json`'s exec branch, replace `format!(",\"mnt_id\":{}", x.mnt_id)` with `format!(",\"mnt_id\":{},\"fs\":\"{}:{}:{}\"", x.mnt_id, x.fs.kind, x.fs.dev, x.fs.id)`.

- [x] **Step 7: Run the unit tests**

Run: `cd sentinel && cargo test --workspace`
Expected: PASS (the object builds; the loader's tests see `FILESYSTEMS`).

- [x] **Step 8: Run the scenario and the suite**

Run: `cd sentinel && cargo run -q -p xtask -- vmtest exe_on_namespace 2>&1 | cat > ../build/s5-3-t4.log; grep -E 'ASSERT|PASS|refused|allowed|alerts' ../build/s5-3-t4.log`
Expected: the four `…: refused` lines, `exec of /bin/true in a private mount namespace: allowed`, `deny-shm alerts: 4`, `critical alerts: `, `exe_on_namespace: PASS`.

Run the gates. Expected: `57/57 scenarios passed` (`exe_on`, `rule_swap_mounts`, `deny`, `ring_full`, `swap_atomic` included: `/tmp` and `/dev/shm` resolve to their filesystems).

- [x] **Step 9: README, gates and commit**

In `sentinel/tests/vm/scenarios/rule_swap_mounts.sh`, change the header comment's `the old loader OR-ed the new bits into MOUNTS` to `the old loader OR-ed the new bits into the exe_on table (MOUNTS then, FILESYSTEMS since S5 §3.1)`. In `sentinel/tests/vm/README.md`, change the `rule_swap_mounts` row's `` replaces `MOUNTS` exactly `` to `` replaces `FILESYSTEMS` exactly ``, and add after the `exe_path` row:

```markdown
| `exe_on_namespace` | `exe_on` matches the executable's filesystem: an exec from `/dev/shm` is refused by a deny rule in the daemon's namespace, in a private mount namespace (`unshare -m`), in a user and mount namespace (`unshare -Urm`) and through a bind mount of `/dev/shm` (4 `deny-shm` alerts), while `/bin/true` in a private namespace runs; no critical alert. The old hook matched mount ids, which every copy and bind renews. |
```

```bash
git add sentinel/crates/sentinel-common sentinel/crates/sentinel-ebpf sentinel/crates/sentineld \
  sentinel/crates/ebpf-loadtest sentinel/tests/vm/scenarios/exe_on_namespace.sh \
  sentinel/tests/vm/scenarios/rule_swap_mounts.sh sentinel/tests/vm/README.md
git commit -F - <<'MSG'
feat(sentinel): exe_on matches the executable's filesystem, not its mount (S5 §3.1)

FILESYSTEMS, keyed (set, kind, dev, id), replaces MOUNTS: a mount-namespace
copy or a bind mount keeps the identity, so exec-shm's deny holds inside
unshare -m, -Urm and a bind. The exec hook reads the image's FsId; the name
it copied only to test memfd: leaves the stack.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 5: An `exe_on` path must be a filesystem root — `exe_on_mount_root`

**Files:**
- Create: `sentinel/tests/vm/scenarios/exe_on_mount_root.sh`
- Modify: `sentinel/crates/sentinel-rules/src/validate.rs` (`exe_on_path_problem`), `tests/validate.rs`
- Modify: `sentinel/crates/sentineld/src/{kernel.rs,loader.rs,daemon.rs,main.rs}`
- Modify: `sentinel/tests/vm/README.md`

s3-v2 3.1, second bullet; binding amendment 3. Task 4's planner already leaves a path that is no filesystem root out of `FILESYSTEMS`, logging one line. Now the daemon says so as a critical `exe-on-not-root`, once per path that newly fails — at start, on `LoadGeneration` (and, from Task 8, on a mount-table change) — naming the rules that use it; the compiler refuses an `exe_on` path that is not absolute and normal. The resolver moves behind the `Kernel` trait (`resolve_exe_on`) so the daemon and its tests ask the same question the planner does.

- [x] **Step 1: Write the failing scenario**

Create `sentinel/tests/vm/scenarios/exe_on_mount_root.sh`:

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §3.1: an exe_on path must be the root of a
# filesystem identity -- a mount of a superblock's root, or a btrfs
# subvolume. Any other directory would widen to its whole filesystem
# (/tmp/emr/plain would cover all of the VM's /tmp), so the daemon leaves it
# out of the kernel tables and raises one critical exe-on-not-root naming
# the path and its rule: a binary in that directory and one elsewhere on
# its filesystem both run. A tmpfs mounted at a path is a root: its binary
# is refused. The old daemon only logged "not a mount point".
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/emr
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts $D/plain $D/mnt
mount -t tmpfs -o size=8m tmpfs $D/mnt
cat >$D/rules/emr.toml <<'TOML'
[[rule]]
id       = "deny-plain"
desc     = "a directory that is no filesystem root"
on       = "exec"
severity = "low"
action   = "deny"
match    = { exe_on = ["/tmp/emr/plain"] }

[[rule]]
id       = "deny-mnt"
desc     = "a tmpfs mounted at its path"
on       = "exec"
severity = "low"
action   = "deny"
match    = { exe_on = ["/tmp/emr/mnt"] }
TOML
./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state >$D/out 2>$D/err &
wait_ready $D/err
cp /bin/true $D/plain/t
cp /bin/true $D/t
cp /bin/true $D/mnt/t

runs() { # runs DESC PATH
    rc=0
    "$2" 2>$D/e.out || rc=$?
    [ "$rc" -eq 0 ] || { echo "ASSERT FAIL: $1 was refused (rc $rc): $(cat $D/e.out)"; exit 1; }
    echo "$1: runs"
}
refused() { # refused DESC PATH
    rc=0
    "$2" 2>$D/e.out || rc=$?
    { [ "$rc" -ne 0 ] && grep -q 'not permitted' $D/e.out; } || {
        echo "ASSERT FAIL: $1 ran (rc $rc)"; exit 1; }
    echo "$1: refused"
}
runs "a binary in /tmp/emr/plain" $D/plain/t
runs "a binary elsewhere on /tmp" $D/t
refused "a binary on the tmpfs at /tmp/emr/mnt" $D/mnt/t

# The same rules again: no second alert for a path already reported.
timeout 20 $CLI load-generation gen-2 $D/rules >$D/lg.out 2>&1 || {
    echo "ASSERT FAIL: load-generation failed"; cat $D/lg.out; exit 1; }
runs "after a reload, a binary in /tmp/emr/plain" $D/plain/t

timeout 20 $CLI alerts --json >$D/alerts.json
python3 - $D/alerts.json <<'PY' || { echo "ASSERT FAIL: the alert does not name the path and its rule"; cat $D/alerts.json; exit 1; }
import json, sys
hits = [a for a in json.load(open(sys.argv[1])) if a["rule"] == "exe-on-not-root"]
sys.exit(0 if hits and hits[0]["event"].get("exe_on") == "/tmp/emr/plain"
         and hits[0]["event"].get("rules") == ["deny-plain"] else 1)
PY
echo "exe-on-not-root names /tmp/emr/plain and deny-plain"
expect_criticals $D/alerts.json "exe-on-not-root 1"
echo "exe_on_mount_root: PASS"
```

(The reload of identical rules raises no `config-changed`: `load_generation` alerts only on a non-empty change summary.)

Run: `cd sentinel && cargo run -q -p xtask -- vmtest exe_on_mount_root 2>&1 | cat > ../build/s5-3-t5-red.log; grep -E 'ASSERT|PASS|runs|refused' ../build/s5-3-t5-red.log`
Expected: the three phase-1 lines, then `ASSERT FAIL: the alert does not name the path and its rule` (no `exe-on-not-root` exists yet).

- [x] **Step 2: Write the failing unit tests**

Append to `sentinel/crates/sentinel-rules/tests/validate.rs`:

```rust
#[test]
fn an_exe_on_path_must_be_absolute_and_normal() {
    for bad in ["tmp", "/tmp/", "/tmp/../etc", "/tmp/./x", "/tmp//x", ""] {
        let e = msgs(&format!(
            "[[rule]]\nid=\"x\"\non=\"exec\"\nseverity=\"low\"\nmatch={{ exe_on = [\"{bad}\"] }}\n"
        ));
        assert!(e.contains("exe_on"), "{bad:?}: {e}");
    }
    for good in ["/", "/dev/shm", "/var/tmp", "/home/u/my dir"] {
        let e = msgs(&format!(
            "[[rule]]\nid=\"x\"\non=\"exec\"\nseverity=\"low\"\nmatch={{ exe_on = [\"{good}\"] }}\n"
        ));
        assert!(e.is_empty(), "{good:?}: {e}");
    }
}
```

In `sentinel/crates/sentineld/src/daemon.rs` `tests`, add:

```rust
    const DL_PACK: &str = r#"
[[rule]]
id = "dl"
on = "exec"
severity = "high"
action = "deny"
match = { exe_on = ["/home/x/dl", "/dev/shm"] }
"#;

    fn dl_daemon(dir: &std::path::Path) -> (Daemon, Box<FakeKernel>) {
        let (mut d, mut k) = daemon(dir);
        let rules = sentinel_rules::load_files(&[("dl.toml".to_string(), DL_PACK.to_string())].into())
            .unwrap();
        d.rules = crate::engine::RuleSet::compile(rules).unwrap();
        k.exe_on
            .insert("/home/x/dl".to_string(), crate::plan::ExeOn::NotRoot);
        k.exe_on.insert(
            "/dev/shm".to_string(),
            crate::plan::ExeOn::Fs(sentinel_common::wire::FsId {
                kind: sentinel_common::wire::FILE_ID_DEV,
                dev: 10,
                id: 10,
            }),
        );
        (d, k)
    }

    #[test]
    fn an_exe_on_path_that_is_no_filesystem_root_is_one_critical_alert() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, k) = dl_daemon(tmp.path());
        assert!(d.check_exe_on(k.as_ref()), "the first look changes everything");
        assert!(!d.check_exe_on(k.as_ref()), "the same answer again changes nothing");
        let hits: Vec<_> = d
            .store
            .read_all()
            .unwrap()
            .into_iter()
            .filter(|a| a.rule == "exe-on-not-root")
            .collect();
        assert_eq!(hits.len(), 1, "reported once");
        assert_eq!(hits[0].severity, "critical");
        assert_eq!(hits[0].event["exe_on"], "/home/x/dl");
        assert_eq!(hits[0].event["rules"], serde_json::json!(["dl"]));
        assert!(hits[0].message.contains("not the root of a filesystem"));
    }

    #[test]
    fn a_path_that_becomes_a_root_and_stops_being_one_is_reported_again() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = dl_daemon(tmp.path());
        d.check_exe_on(k.as_ref());
        k.exe_on.insert(
            "/home/x/dl".to_string(),
            crate::plan::ExeOn::Fs(sentinel_common::wire::FsId {
                kind: sentinel_common::wire::FILE_ID_DEV,
                dev: 11,
                id: 11,
            }),
        );
        assert!(d.check_exe_on(k.as_ref()));
        k.exe_on
            .insert("/home/x/dl".to_string(), crate::plan::ExeOn::NotRoot);
        assert!(d.check_exe_on(k.as_ref()));
        let n = d
            .store
            .read_all()
            .unwrap()
            .iter()
            .filter(|a| a.rule == "exe-on-not-root")
            .count();
        assert_eq!(n, 2);
    }
```

Run: `cd sentinel && cargo test -p sentinel-rules -p sentineld`
Expected: FAIL — `an_exe_on_path_must_be_absolute_and_normal` (`"tmp": ` with no message), and `sentineld` fails to compile (``no field `exe_on` on type `FakeKernel` ``, ``no method named `check_exe_on` ``).

- [x] **Step 3: The compiler's lexical check**

In `sentinel/crates/sentinel-rules/src/validate.rs`, add after `parse_port_range`:

```rust
/// The problem with an `exe_on` path the compiler can see without the
/// machine it will run on (S5 §3.1): it must be absolute, with no empty,
/// `.` or `..` component and no trailing `/`. Whether it is the root of a
/// filesystem is the daemon's to check, at every load: `aios bootstrap`
/// validates inside the ISO, which is not the target.
pub fn exe_on_path_problem(p: &str) -> Option<String> {
    let normal = p == "/"
        || (p.starts_with('/')
            && p[1..]
                .split('/')
                .all(|c| !c.is_empty() && c != "." && c != ".."));
    (!normal).then(|| {
        format!(
            "exe_on: {p:?} must be an absolute path with no empty, \".\" or \"..\" component \
             and no trailing \"/\""
        )
    })
}
```

and in `validate_match`, after `if let Some(v) = &m.exe { check_globs("exe", v, err, out); }`:

```rust
    if let Some(v) = &m.exe_on {
        for p in v.to_vec() {
            if let Some(problem) = exe_on_path_problem(&p) {
                out.push(err(problem));
            }
        }
    }
```

- [x] **Step 4: The resolver behind the trait**

In `sentinel/crates/sentineld/src/kernel.rs`, add to `trait Kernel`, after `swap_rules`:

```rust
    /// What an `exe_on` path names now (S5 §3.1): what `swap_rules`'s
    /// planner asks too, so the daemon reports exactly what it left out.
    fn resolve_exe_on(&self, path: &str) -> crate::plan::ExeOn;
```

to `FakeKernel`, after `lockdown_after_ns`:

```rust
    /// What `resolve_exe_on` answers, by path; `Missing` for any other.
    pub exe_on: HashMap<String, crate::plan::ExeOn>,
```

and to `impl Kernel for FakeKernel`:

```rust
    fn resolve_exe_on(&self, path: &str) -> crate::plan::ExeOn {
        self.exe_on
            .get(path)
            .copied()
            .unwrap_or(crate::plan::ExeOn::Missing)
    }
```

In `sentinel/crates/sentineld/src/loader.rs` `impl Kernel for RealKernel`, add:

```rust
    fn resolve_exe_on(&self, path: &str) -> ExeOn {
        resolve_exe_on_path(path)
    }
```

- [x] **Step 5: The daemon reports it**

In `sentinel/crates/sentineld/src/daemon.rs`, add to `Daemon` after `snapshot`:

```rust
    /// What each `exe_on` path of `rules` named at the last look (S5 §3.1).
    pub exe_on: std::collections::BTreeMap<String, crate::plan::ExeOn>,
```

initialise it in `Daemon::new` with `exe_on: std::collections::BTreeMap::new(),`, and add after `raise_bpffs`:

```rust
    /// Look at what every `exe_on` path of the loaded rules names now (S5
    /// §3.1). A path that newly names no filesystem root is a critical
    /// `exe-on-not-root`: the planner leaves it out of the kernel tables,
    /// so its rules cannot widen to the filesystem it sits on. True when
    /// anything differs from the last look (Task 8 swaps the rules in
    /// again then).
    pub fn check_exe_on(&mut self, k: &dyn Kernel) -> bool {
        let now: std::collections::BTreeMap<String, crate::plan::ExeOn> = self
            .rules
            .tables
            .mounts
            .iter()
            .map(|p| (p.clone(), k.resolve_exe_on(p)))
            .collect();
        let fresh: Vec<(String, Vec<String>)> = now
            .iter()
            .filter(|(p, r)| {
                **r == crate::plan::ExeOn::NotRoot
                    && self.exe_on.get(*p) != Some(&crate::plan::ExeOn::NotRoot)
            })
            .map(|(p, _)| (p.clone(), self.rules_naming(p)))
            .collect();
        let now_ms = k.wall_ms();
        for (path, rules) in fresh {
            self.raise_exe_on_not_root(&path, &rules, now_ms);
        }
        let changed = now != self.exe_on;
        self.exe_on = now;
        changed
    }

    /// The ids of the loaded rules whose `match` or `except` names `path`
    /// in `exe_on`.
    fn rules_naming(&self, path: &str) -> Vec<String> {
        let names = |v: &Option<sentinel_rules::model::OneOrMany<String>>| {
            v.as_ref().is_some_and(|v| v.to_vec().iter().any(|x| x == path))
        };
        self.rules
            .rules
            .iter()
            .filter(|r| names(&r.match_.exe_on) || names(&r.except.exe_on))
            .map(|r| r.id.clone())
            .collect()
    }

    /// The critical `exe-on-not-root` (S5 §3.1).
    pub fn raise_exe_on_not_root(&mut self, path: &str, rules: &[String], now_ms: u64) {
        let mut a = self.blank_alert("exe-on-not-root", "critical", "alerted");
        a.ts = Self::format_ts(now_ms);
        a.message = format!(
            "exe_on path {path} is not the root of a filesystem (a mount of one, or a btrfs \
             subvolume): its rules would cover the whole filesystem it is on, so they are left \
             out of the kernel tables"
        );
        a.event = serde_json::json!({ "on": "rules", "exe_on": path, "rules": rules });
        self.raise(a);
    }
```

In `load_generation`, after `self.rules = next;`, add:

```rust
        // S5 §3.1: what the new rules' exe_on paths name, said once.
        if let Ok(k) = kernel.lock() {
            self.check_exe_on(k.as_ref());
        }
```

In `sentinel/crates/sentineld/src/main.rs`, after `daemon.kernel_loaded(rules_at);`, add:

```rust
    // exe_on paths that name no filesystem root were left out of the boot
    // rules' tables (S5 §3.1): say so, once each.
    if let Ok(k) = kernel.lock() {
        daemon.check_exe_on(k.as_ref());
    }
```

- [x] **Step 6: Run the tests, the scenario and the suite**

Run: `cd sentinel && cargo test --workspace`
Expected: PASS.

Run: `cd sentinel && cargo run -q -p xtask -- vmtest exe_on_mount_root 2>&1 | cat > ../build/s5-3-t5.log; grep -E 'ASSERT|PASS|runs|refused|names|critical' ../build/s5-3-t5.log`
Expected: `a binary in /tmp/emr/plain: runs`, `a binary elsewhere on /tmp: runs`, `a binary on the tmpfs at /tmp/emr/mnt: refused`, `after a reload, a binary in /tmp/emr/plain: runs`, `exe-on-not-root names /tmp/emr/plain and deny-plain`, `critical alerts: …`, `exe_on_mount_root: PASS`.

Run the gates. Expected: `58/58 scenarios passed`; `aios-cli` passes (the default pack's three `exe_on` paths are normal).

- [x] **Step 7: README and commit**

Add to `sentinel/tests/vm/README.md` after the `exe_on_namespace` row:

```markdown
| `exe_on_mount_root` | A deny rule on a directory that is no filesystem root (`/tmp/emr/plain`) is left out of the kernel tables: a binary there and one elsewhere on `/tmp` both run, and one critical `exe-on-not-root` names the path and the rule (a reload of the same rules adds none); a deny rule on a tmpfs mounted at its path refuses its binary. |
```

```bash
git add sentinel/crates/sentinel-rules sentinel/crates/sentineld \
  sentinel/tests/vm/scenarios/exe_on_mount_root.sh sentinel/tests/vm/README.md
git commit -F - <<'MSG'
feat(sentinel): an exe_on path that is no filesystem root is dropped with a critical alert (S5 §3.1)

Its filesystem would widen the rule, so the planner leaves it out; the
daemon raises exe-on-not-root once per path at start and on LoadGeneration.
The compiler refuses a relative or unnormalised exe_on path.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 6: `exe_userns_fs` — an executable on a user-namespace mount

**Files:**
- Modify: `sentinel/crates/sentinel-common/src/facts.rs` (`F_USERNS_FS`)
- Modify: `sentinel/crates/sentinel-rules/src/{model.rs,validate.rs,compile.rs}`, `tests/compile.rs`
- Modify: `sentinel/crates/sentinel-ebpf/src/observe.rs` (`try_exec`)
- Modify: `sentinel/crates/sentineld/src/resolve.rs` (detail)
- Modify: `sentinel/tests/vm/scenarios/exe_on_namespace.sh`, `sentinel/tests/vm/README.md`

s3-v2 3.1, fourth bullet. Filesystem identity closes namespace copies, not a *fresh* mount made inside `unshare -Urm` (a new `s_dev`): `exe_on` does not follow it — a documented limit — and the executable's superblock belongs to a user namespace other than the initial one (`s_user_ns->level != 0`, which Task 4's shim already reads). That becomes the kernel fact `F_USERNS_FS` and the predicate `exe_userns_fs` (exec only). No default rule uses it: rootless podman, flatpak and bwrap exec from such filesystems all the time.

- [x] **Step 1: Extend the scenario so it fails**

In `sentinel/tests/vm/scenarios/exe_on_namespace.sh`, append to the header comment:

```sh
# A fresh tmpfs mounted at /dev/shm inside unshare -Urm is another
# filesystem (a new s_dev): exe_on does not follow it (a documented limit,
# S5 §3.9), and its superblock belongs to the new user namespace, which
# sets exe_userns_fs.
```

add to the rule file (after the `deny-shm` rule):

```toml

[[rule]]
id       = "userns-exec"
desc     = "an executable on a filesystem mounted in a user namespace"
on       = "exec"
severity = "low"
action   = "alert"
match    = { exe_userns_fs = true }
```

and insert before `sleep 1 # the drain`:

```sh
rc=0
unshare -Urm sh -c 'mount -t tmpfs none /dev/shm && cp /bin/true /dev/shm/eon-u && /dev/shm/eon-u' \
    2>$D/e.out || rc=$?
[ "$rc" -eq 0 ] || { echo "ASSERT FAIL: the exec on a fresh userns tmpfs did not run (rc $rc): $(cat $D/e.out)"; exit 1; }
echo "exec from a fresh tmpfs at /dev/shm inside unshare -Urm: runs (not the same filesystem)"
```

and after the `deny-shm alerts: $n` line:

```sh
u=$(grep -c '"rule": "userns-exec"' $D/alerts.json || true)
[ "$u" -eq 1 ] || { echo "ASSERT FAIL: $u userns-exec alerts, want 1"; cat $D/alerts.json; exit 1; }
grep -q '"userns_fs": true' $D/alerts.json || { echo "ASSERT FAIL: no userns_fs in the alert"; exit 1; }
echo "userns-exec alerts: $u"
```

Run: `cd sentinel && cargo run -q -p xtask -- vmtest exe_on_namespace 2>&1 | cat > ../build/s5-3-t6-red.log; grep -E 'ASSERT|PASS' ../build/s5-3-t6-red.log`
Expected: `ASSERT FAIL: sentineld never became ready` — the rule file does not load (`unknown field \`exe_userns_fs\``).

- [x] **Step 2: Write the failing unit tests**

Append to `sentinel/crates/sentinel-rules/tests/compile.rs`:

```rust
#[test]
fn exe_userns_fs_is_a_kernel_fact_of_exec_events() {
    let rs = rules(
        "[[rule]]\nid = \"u\"\non = \"exec\"\nseverity = \"low\"\nmatch = { exe_userns_fs = true }\n",
    );
    let t = compile_kernel(&rs).unwrap();
    assert_eq!(t.rules.len(), 1);
    assert_eq!(t.rules[0].all[G_FLAGS], sentinel_common::F_USERNS_FS);
    let rs = rules(
        "[[rule]]\nid = \"u\"\non = \"connect\"\nseverity = \"low\"\nmatch = { exe_userns_fs = true }\n",
    );
    let e = sentinel_rules::validate::validate(&rs);
    assert!(
        e.iter().any(|e| e.message.contains("does not apply to on = connect")),
        "{e:?}"
    );
}
```

Run: `cd sentinel && cargo test -p sentinel-rules`
Expected: FAIL to compile — ``cannot find value `F_USERNS_FS` ``.

- [x] **Step 3: The fact, the predicate, the kernel**

In `sentinel/crates/sentinel-common/src/facts.rs`, after `F_LISTEN_NON_LOOPBACK`:

```rust
/// The executable's superblock was mounted in a user namespace other than
/// the initial one (S5 §3.1): a fresh mount inside `unshare -Urm`, rootless
/// podman, flatpak, bwrap.
pub const F_USERNS_FS: u32 = 1 << 7;
```

In `sentinel/crates/sentinel-rules/src/model.rs` `Match`, after `pub exe_outside_usr: Option<bool>,`:

```rust
    /// The executable is on a filesystem mounted in a user namespace other
    /// than the initial one (S5 §3.1). `F_USERNS_FS`, set by the kernel.
    pub exe_userns_fs: Option<bool>,
```

In `sentinel/crates/sentinel-rules/src/validate.rs`: add `exe_userns_fs,` to `is_empty`'s destructuring and `&& exe_userns_fs.is_none()` to its expression; in `applies_to` extend the exec arm to `"exe_memfd" | "exe_deleted" | "exe_outside_usr" | "exe_userns_fs" | "stdio_socket" | "env_ld" | "exe_on" | "argv" => &[Exec],`; in `validate_match` add `appl!(exe_userns_fs, "exe_userns_fs");`.

In `sentinel/crates/sentinel-rules/src/compile.rs`, add `F_USERNS_FS` to the `sentinel_common::{…}` import and to `add_flags`:

```rust
    if m.exe_userns_fs == Some(true) {
        out[G_FLAGS] |= F_USERNS_FS;
    }
```

In `sentinel/crates/sentinel-ebpf/src/observe.rs` `try_exec`, extend the tuple to carry the bit:

```rust
    let (have, fs, mnt_id, memfd, deleted, userns) = match shim::exec_info(bprm) {
        Some(i) => (true, i.fs, i.mnt_id, i.is_memfd != 0, i.nlink == 0, i.userns != 0),
        None => (false, FsId::NONE, 0, false, false, false),
    };
```

and inside `if have {` after the memfd/deleted lines:

```rust
        if userns {
            j.facts.0[G_FLAGS] |= F_USERNS_FS;
        }
```

In `sentinel/crates/sentineld/src/resolve.rs`, after `detail["outside_usr"] = …;` in the exec arm:

```rust
                detail["userns_fs"] = facts.has(G_FLAGS, sentinel_common::facts::F_USERNS_FS).into();
```

- [x] **Step 4: Run the tests, the scenario and the suite**

Run: `cd sentinel && cargo test --workspace`
Expected: PASS.

Run: `cd sentinel && cargo run -q -p xtask -- vmtest exe_on_namespace 2>&1 | cat > ../build/s5-3-t6.log; grep -E 'ASSERT|PASS|runs|alerts' ../build/s5-3-t6.log`
Expected: the Task 4 lines, `exec from a fresh tmpfs at /dev/shm inside unshare -Urm: runs (not the same filesystem)`, `deny-shm alerts: 4`, `userns-exec alerts: 1`, `exe_on_namespace: PASS`.

Run the gates. Expected: `58/58 scenarios passed`.

- [x] **Step 5: README and commit**

In `sentinel/tests/vm/README.md`, append to the `exe_on_namespace` row: `` A fresh tmpfs mounted at `/dev/shm` inside `unshare -Urm` is another filesystem: its binary runs (the documented limit) and raises the `exe_userns_fs` rule once, with `userns_fs` true. ``

```bash
git add sentinel/crates/sentinel-common sentinel/crates/sentinel-rules sentinel/crates/sentinel-ebpf \
  sentinel/crates/sentineld/src/resolve.rs sentinel/tests/vm/scenarios/exe_on_namespace.sh sentinel/tests/vm/README.md
git commit -F - <<'MSG'
feat(sentinel): exe_userns_fs, an executable on a user-namespace mount (S5 §3.1)

A fresh mount inside unshare -Urm is a new filesystem that exe_on does not
follow; its superblock's s_user_ns is not init_user_ns, which is now a
kernel fact rules can use. No default rule does.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 7: The lockdown compares filesystems — `lockdown_namespace`

**Files:**
- Create: `sentinel/tests/vm/scenarios/lockdown_namespace.sh`
- Modify: `sentinel/crates/sentinel-common/src/wire.rs` (`KConfig.usr_fs`, 24 → 40 bytes)
- Modify: `sentinel/crates/sentinel-ebpf/src/{engine.rs,observe.rs}` (`on_usr` replaces `usr_mnt_id`; `F_OUTSIDE_USR` on exec)
- Modify: `sentinel/crates/sentineld/src/{loader.rs,daemon.rs,main.rs}` (`UsrCheck`, `usr_check`, `read_usr_check`, `SystemPaths.usr_dir`, `RealKernel.usr_alert`, `--usr-dir`, `raise_usr_identity`)
- Modify: `sentinel/crates/ebpf-loadtest/src/main.rs` (the three `KConfig` literals)
- Modify: `sentinel/tests/vm/README.md`

s3-v2 3.1, third bullet; binding amendment 4. The lockdown's "exec only from `/usr`" compares the executable's filesystem with `/usr`'s generation subvolume (`CONFIG.usr_fs`), so a service in a copied mount namespace keeps running during a lockdown — today it is refused every exec (the Skeptic's availability finding). Before arming, the daemon cross-checks `/usr`'s identity with the directory of PID 1's executable; a mismatch, or a `/usr` that is no filesystem root, keeps the old mount-id check (`usr_fs = FsId::NONE`) and raises a critical `usr-identity`. `engine::on_usr` serves the lockdown here and Task 10's module check; exec events also get the long-documented `F_OUTSIDE_USR` (`exe_outside_usr`) from it. A debug-only `--usr-dir` names the stand-in the scenario mounts from a btrfs loop image.

**Risky steps:** `CONFIG` grows: every `KConfig` literal (three in `ebpf-loadtest`, one in `loader.rs`'s test) gains `usr_fs`; a restart of an older build onto these pins is not a case (pins do not outlive a boot, and a new binary means a new boot, §1.1). The scenario runs two lockdowns; in phase B nothing on the VM's real `/usr` may run, so the script uses shell builtins and the stand-in's copies only, and ends each lockdown by removing the pins of its dead `--no-selfguard` daemon, which detaches its programs.

- [x] **Step 1: Write the failing scenario**

Create `sentinel/tests/vm/scenarios/lockdown_namespace.sh`:

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §3.1: during a lockdown, exec is allowed
# only from /usr's filesystem, compared by identity, not by mount id. A
# PrivateTmp/ProtectSystem-style service runs in a copy of the mount
# namespace whose /usr mount has a new id: the old check refused every exec
# there once the lockdown armed.
#   A. the VM's /usr (overlayfs): /usr/bin/true runs in the daemon's
#      namespace and in a private copy; a copy of it under /tmp does not.
#   B. a stand-in /usr on a btrfs loop image (--usr-dir), so the btrfs
#      identity is what is compared: its binaries run, in a copy too; a
#      binary in another subvolume of the same btrfs, on a tmpfs, or in the
#      VM's real /usr does not.
# Each phase kills its --no-selfguard daemon to arm the lockdown and ends it
# by removing the pins, which detaches the dead daemon's programs.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/lns
PINS=/sys/fs/bpf/aios-sentinel
mkdir -p $D/rules $D/alerts $D/img $D/usr $D/other $D/tmpfs
cat >$D/rules/lns.toml <<'TOML'
[[rule]]
id       = "lns-listen"
desc     = "a rule, so the pack is not empty"
on       = "listen"
severity = "low"
action   = "alert"
match    = { listen_scope = "non-loopback" }
TOML
printf 'lockdown_after = "2s"\n' >$D/sentinel.toml

# outcome CMD...: "allowed", or "refused" when an exec failed with EPERM.
# Builtins only: during phase B nothing on the real /usr may run.
outcome() {
    if out=$("$@" 2>&1); then
        echo allowed
        return
    fi
    case "$out" in
    *"not permitted"*) echo refused ;;
    *) echo "other: $out" ;;
    esac
}
expect() { # expect WANT DESC CMD...
    want=$1
    desc=$2
    shift 2
    got=$(outcome "$@")
    [ "$got" = "$want" ] || { echo "ASSERT FAIL: $desc: $got, want $want"; exit 1; }
    echo "$desc: $got"
}
start() { # start BIN [ARGS...]: a --no-selfguard daemon, ready
    bin=$1
    shift
    "$bin" --no-selfguard --config $D/sentinel.toml --rules $D/rules --alerts $D/alerts \
        --socket $D/sock --state $D/state "$@" >$D/out 2>$D/err &
    DAEMON=$!
    wait_ready $D/err
}
arm() { # arm PROBE SLEEP: kill the daemon, wait until PROBE is refused
    kill -9 "$DAEMON"
    wait "$DAEMON" 2>/dev/null || true
    i=0
    while "$1" 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -le 300 ] || { echo "ASSERT FAIL: no lockdown 60 s after the daemon died"; exit 1; }
        "$2" 0.2
    done
}

# A. The VM's /usr.
cp ./target/debug/sentineld /usr/bin/sentineld-lns
cp /bin/true $D/t
start /usr/bin/sentineld-lns
arm $D/t sleep
echo "phase A: the lockdown is armed"
expect allowed "phase A: /usr/bin/true" /usr/bin/true
expect allowed "phase A: /usr/bin/true in a private mount namespace" \
    unshare -m --propagation private /usr/bin/true
expect refused "phase A: a copy of it under /tmp" $D/t
rm -rf $PINS
expect allowed "phase A: pins removed, no lockdown" $D/t

# B. A stand-in /usr on btrfs: subvolume "gen" (the generation's /usr) and
#    subvolume "other" of the same filesystem, one loop device.
modprobe loop 2>/dev/null || true
truncate -s 256M $D/img/b.img
mkfs.btrfs -q $D/img/b.img
LOOP=$(losetup -f --show $D/img/b.img)
mount "$LOOP" $D/usr
btrfs subvolume create $D/usr/gen >/dev/null
btrfs subvolume create $D/usr/other >/dev/null
umount $D/usr
mount -o subvol=gen "$LOOP" $D/usr
mount -o subvol=other "$LOOP" $D/other
mount -t tmpfs -o size=8m tmpfs $D/tmpfs
mkdir -p $D/usr/bin
for b in true sleep unshare rm; do
    cp "$(command -v $b)" $D/usr/bin/
done
cp ./target/debug/sentineld $D/usr/bin/sentineld-lns
cp /bin/true $D/other/true
cp /bin/true $D/tmpfs/true
start $D/usr/bin/sentineld-lns --usr-dir $D/usr
grep -q "outside $D/usr: nothing to cross-check" $D/err || {
    echo "ASSERT FAIL: no cross-check note"; cat $D/err; exit 1; }
arm $D/tmpfs/true $D/usr/bin/sleep
echo "phase B: the lockdown is armed"
expect allowed "phase B: the stand-in's true" $D/usr/bin/true
expect allowed "phase B: the stand-in's true in a private mount namespace" \
    $D/usr/bin/unshare -m --propagation private $D/usr/bin/true
expect refused "phase B: true in another subvolume of the same btrfs" $D/other/true
expect refused "phase B: true on a tmpfs" $D/tmpfs/true
expect refused "phase B: the VM's /usr/bin/true" /usr/bin/true
$D/usr/bin/rm -rf $PINS
expect allowed "phase B: pins removed, no lockdown" /usr/bin/true
expect_criticals $D/alerts/alerts.jsonl "unguarded-start 2"
echo "lockdown_namespace: PASS"
```

Run: `cd sentinel && cargo run -q -p xtask -- vmtest lockdown_namespace 2>&1 | cat > ../build/s5-3-t7-red.log; grep -E 'ASSERT|PASS|phase' ../build/s5-3-t7-red.log`
Expected: `phase A: the lockdown is armed`, `phase A: /usr/bin/true: allowed`, then `ASSERT FAIL: phase A: /usr/bin/true in a private mount namespace: refused, want allowed` (the copy's `/usr` mount has a new id).

- [x] **Step 2: Write the failing unit tests**

In `sentinel/crates/sentinel-common/src/wire.rs` `tests`, in `the_bpf_payload_carries_an_id_and_still_fits` change `assert_eq!(size_of::<KConfig>(), 24);` to `assert_eq!(size_of::<KConfig>(), 40);`, and append:

```rust
    #[test]
    fn the_config_carries_usrs_filesystem() {
        assert_eq!(core::mem::offset_of!(KConfig, usr_mnt_id), 16);
        assert_eq!(core::mem::offset_of!(KConfig, mnt_ns_inum), 20);
        assert_eq!(core::mem::offset_of!(KConfig, usr_fs), 24);
        assert_eq!(size_of::<KConfig>(), 40);
    }
```

Append to the `tests` module of `sentinel/crates/sentineld/src/loader.rs`:

```rust
    fn usr_fs(dev: u32, id: u64) -> FsId {
        FsId {
            kind: sentinel_common::wire::FILE_ID_BTRFS,
            dev,
            id,
        }
    }

    #[test]
    fn usr_is_trusted_when_pid_1s_directory_is_on_it() {
        let usr = usr_fs(45, 256);
        let c = usr_check(
            Path::new("/usr"),
            Ok(Some(usr)),
            Some(Path::new("/usr/lib/systemd/systemd")),
            Ok(usr),
            7,
        );
        assert_eq!(
            c,
            UsrCheck {
                fs: usr,
                mnt_id: 7,
                alert: None,
                note: None
            }
        );
    }

    #[test]
    fn a_mismatch_keeps_the_mount_id_check_and_says_why() {
        let c = usr_check(
            Path::new("/usr"),
            Ok(Some(usr_fs(45, 256))),
            Some(Path::new("/usr/lib/systemd/systemd")),
            Ok(usr_fs(46, 256)),
            7,
        );
        assert_eq!((c.fs, c.mnt_id), (FsId::NONE, 7));
        assert!(c.alert.as_deref().unwrap().contains("PID 1's"), "{c:?}");
    }

    #[test]
    fn a_usr_that_is_no_filesystem_root_keeps_the_mount_id_check() {
        let c = usr_check(
            Path::new("/usr"),
            Ok(None),
            Some(Path::new("/usr/lib/systemd/systemd")),
            Ok(usr_fs(45, 256)),
            7,
        );
        assert_eq!(c.fs, FsId::NONE);
        assert!(c.alert.unwrap().contains("not the root of a filesystem"));
        let c = usr_check(Path::new("/usr"), Err("EIO".into()), None, Err("x".into()), 7);
        assert_eq!(c.fs, FsId::NONE);
        assert!(c.alert.unwrap().contains("EIO"));
    }

    #[test]
    fn a_pid_1_outside_usr_vouches_for_nothing() {
        // The VM: PID 1 is virtme-ng-init, from the root filesystem.
        let usr = usr_fs(45, 256);
        let c = usr_check(
            Path::new("/usr"),
            Ok(Some(usr)),
            Some(Path::new("/home/u/.local/bin/virtme-ng-init")),
            Ok(usr_fs(30, 5)),
            7,
        );
        assert_eq!((c.fs, c.alert), (usr, None));
        assert!(c.note.unwrap().contains("nothing to cross-check"));
        // A sibling path is no child: /usrx is not under /usr.
        let c = usr_check(
            Path::new("/usr"),
            Ok(Some(usr)),
            Some(Path::new("/usrx/init")),
            Ok(usr_fs(30, 5)),
            7,
        );
        assert!(c.note.is_some());
    }
```

In `a_restart_never_writes_a_looser_config_than_the_pinned_one`, add `usr_fs: sentinel_common::wire::FsId::NONE,` to the `cfg` closure's `KConfig` literal.

In `sentinel/crates/sentineld/src/daemon.rs` `tests`, add:

```rust
    #[test]
    fn an_untrusted_usr_is_a_critical_alert() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        d.raise_usr_identity("/usr is not the root of a filesystem", 1);
        let a = d
            .store
            .read_all()
            .unwrap()
            .into_iter()
            .find(|a| a.rule == "usr-identity")
            .unwrap();
        assert_eq!(a.severity, "critical");
        assert!(a.message.contains("allows exec only from /usr's mount"));
        assert_eq!(a.event["why"], "/usr is not the root of a filesystem");
    }
```

Run: `cd sentinel && cargo test -p sentinel-common -p sentineld`
Expected: FAIL to compile — ``no field `usr_fs` on type `KConfig` ``, ``cannot find function `usr_check` ``, ``no method named `raise_usr_identity` ``.

- [x] **Step 3: The ABI and the kernel**

In `sentinel/crates/sentinel-common/src/wire.rs` `KConfig`, replace the `usr_mnt_id` field's doc comment and add `usr_fs` after `mnt_ns_inum`:

```rust
    /// The mount `/usr` is reached through (S5 §3.1): what the lockdown and
    /// the module source check compare when `usr_fs` is `FsId::NONE`.
    pub usr_mnt_id: u32,
```

```rust
    /// `/usr`'s filesystem (S5 §3.1): the lockdown allows exec only from
    /// it, a namespace copy and a bind included. `FsId::NONE`: the daemon
    /// did not trust it, and `usr_mnt_id` decides, as before §3.
    pub usr_fs: FsId,
```

and in the compile-time block change `assert!(size_of::<KConfig>() == 24);` to `assert!(size_of::<KConfig>() == 40);`.

In `sentinel/crates/sentinel-ebpf/src/engine.rs`, add `FsId` to the `sentinel_common::wire` import and replace `usr_mnt_id` with:

```rust
/// Is a file on filesystem `fs`, reached through mount `mnt_id`, on `/usr`
/// (S5 §3.1)? By filesystem when the daemon trusts `/usr`'s identity, by
/// the mount otherwise, as before §3. False before `CONFIG` is written.
#[inline(always)]
pub fn on_usr(fs: &FsId, mnt_id: u32) -> bool {
    match CONFIG.get(0) {
        Some(c) if c.usr_fs.is_set() => *fs == c.usr_fs,
        Some(c) => c.usr_mnt_id != 0 && mnt_id == c.usr_mnt_id,
        None => false,
    }
}
```

In `sentinel/crates/sentinel-ebpf/src/observe.rs` `try_exec`, after the `let (have, fs, mnt_id, memfd, deleted, userns) = …;` statement add `let usr = have && crate::engine::on_usr(&fs, mnt_id);`, replace the lockdown condition line

```rust
        && mnt_id != crate::engine::usr_mnt_id()
```

with

```rust
        && !usr
```

and inside `if have {`, after the `userns` lines:

```rust
        // exe_outside_usr: the same comparison the lockdown makes.
        if !usr {
            j.facts.0[G_FLAGS] |= F_OUTSIDE_USR;
        }
```

- [x] **Step 4: The daemon decides the check**

In `sentinel/crates/sentineld/src/loader.rs`, add after `restart_config`:

```rust
/// What the lockdown's `/usr` check compares (S5 §3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsrCheck {
    /// `/usr`'s filesystem, or `FsId::NONE` to keep the mount-id check.
    pub fs: FsId,
    /// The mount `/usr` is reached through.
    pub mnt_id: u32,
    /// Why `/usr`'s filesystem is not trusted: a critical `usr-identity`.
    pub alert: Option<String>,
    /// A line for the log when there was nothing to cross-check.
    pub note: Option<String>,
}

/// Decide the `/usr` check (S5 §3.1) from what was read: `usr` is
/// `fs_root` of `usr_dir`, `init` the path of PID 1's executable and
/// `init_dir` the identity of the directory holding it. `/usr`'s filesystem
/// is trusted when it is a filesystem root and PID 1's executable, under
/// it, is on it; a PID 1 outside it vouches for nothing (the VM's
/// virtme-ng-init). Anything else keeps the mount-id check, with the reason.
pub fn usr_check(
    usr_dir: &Path,
    usr: Result<Option<FsId>, String>,
    init: Option<&Path>,
    init_dir: Result<FsId, String>,
    mnt_id: u32,
) -> UsrCheck {
    let keep = |why: String| UsrCheck {
        fs: FsId::NONE,
        mnt_id,
        alert: Some(why),
        note: None,
    };
    let fs = match usr {
        Ok(Some(fs)) => fs,
        Ok(None) => {
            return keep(format!(
                "{} is not the root of a filesystem",
                usr_dir.display()
            ))
        }
        Err(e) => return keep(format!("cannot identify {}: {e}", usr_dir.display())),
    };
    let Some(init) = init else {
        return keep("PID 1's executable cannot be read".to_string());
    };
    if !init.starts_with(usr_dir) {
        return UsrCheck {
            fs,
            mnt_id,
            alert: None,
            note: Some(format!(
                "PID 1 runs {}, outside {}: nothing to cross-check /usr's filesystem with",
                init.display(),
                usr_dir.display()
            )),
        };
    }
    match init_dir {
        Ok(d) if d == fs => UsrCheck {
            fs,
            mnt_id,
            alert: None,
            note: None,
        },
        Ok(d) => keep(format!(
            "{} is filesystem {}:{}:{}, but PID 1's {} is on {}:{}:{}",
            usr_dir.display(),
            fs.kind,
            fs.dev,
            fs.id,
            init.display(),
            d.kind,
            d.dev,
            d.id
        )),
        Err(e) => keep(format!(
            "cannot identify the directory of PID 1's {}: {e}",
            init.display()
        )),
    }
}

/// `usr_check` from the system: `fs_root` of `usr_dir`, and the identity
/// of the directory holding PID 1's executable -- a directory, whose
/// `statx` identity is the kernel's even on overlayfs (§1 spike row f).
pub fn read_usr_check(usr_dir: &Path) -> Result<UsrCheck, KernelError> {
    let mnt_id = usr_mnt_id(usr_dir)?;
    let usr = sentinel_sys::fileid::fs_root(usr_dir).map_err(|e| e.to_string());
    let init = std::fs::read_link("/proc/1/exe").ok();
    let init_dir = match init.as_deref().and_then(Path::parent) {
        Some(d) => sentinel_sys::fileid::of_path(d)
            .map(|id| id.fs())
            .map_err(|e| e.to_string()),
        None => Err("it has no directory".to_string()),
    };
    Ok(usr_check(usr_dir, usr, init.as_deref(), init_dir, mnt_id))
}
```

Change `fn usr_mnt_id() -> Result<u32, KernelError>` to `fn usr_mnt_id(usr_dir: &Path) -> Result<u32, KernelError>`, its doc to `/// mnt_id of the mount holding \`<usr_dir>/bin\` (longest matching mount point): the lockdown's check when \`/usr\`'s filesystem is not trusted.`, its `let target = "/usr/bin";` to

```rust
    let target = usr_dir.join("bin");
    let target = target.to_string_lossy();
    let target: &str = &target;
```

and its last line to `.ok_or_else(|| KernelError(format!("no mount found for {}", usr_dir.display())))`.

In `SystemPaths`, add after `root_dir`:

```rust
    /// The directory whose filesystem is `/usr`'s generation subvolume for
    /// the lockdown and the module source check (S5 §3.1, §3.5). `/usr`,
    /// except for a debug build's `--usr-dir`.
    pub usr_dir: &'a Path,
```

In `Start`, add `usr: UsrCheck,` and `usr_dir: PathBuf,`. In `RealKernel`, add after `shutdown_exe`:

```rust
    /// Why `/usr`'s filesystem is not trusted at this start (S5 §3.1), for
    /// a critical `usr-identity`.
    pub usr_alert: Option<String>,
    /// The `/usr` directory and the check `CONFIG` holds, for the re-resolve.
    usr_dir: PathBuf,
    usr: UsrCheck,
```

and to both `RealKernel { … }` literals (in `restart` and in `first_start`) add `usr_alert: st.usr.alert.clone(), usr_dir: st.usr_dir.clone(), usr: st.usr.clone(),`.

In `RealKernel::load`, before `let cfg = sentinel_common::wire::KConfig {`, add:

```rust
        // S5 §3.1: the lockdown compares /usr's filesystem, cross-checked
        // with PID 1's executable; failing that, its mount, as before.
        let usr = read_usr_check(system.usr_dir)?;
        if let Some(n) = &usr.note {
            eprintln!("sentineld: {n}");
        }
        if let Some(a) = &usr.alert {
            eprintln!("sentineld: /usr: {a}; the lockdown keeps the mount-id check");
        }
```

in the `KConfig` literal replace `usr_mnt_id: usr_mnt_id()?,` with `usr_mnt_id: usr.mnt_id,` and add `usr_fs: usr.fs,`; and in the `Start { … }` literal add `usr, usr_dir: system.usr_dir.to_path_buf(),`.

In `sentinel/crates/sentineld/src/daemon.rs`, add after `raise_exe_on_not_root`:

```rust
    /// The critical `usr-identity` (S5 §3.1): the lockdown keeps comparing
    /// mount ids, which a namespace copy renews.
    pub fn raise_usr_identity(&mut self, why: &str, now_ms: u64) {
        let mut a = self.blank_alert("usr-identity", "critical", "alerted");
        a.ts = Self::format_ts(now_ms);
        a.message = format!(
            "the lockdown cannot trust /usr's filesystem identity ({why}); it allows exec only \
             from /usr's mount, as before S5 §3"
        );
        a.event = serde_json::json!({ "on": "start", "why": why });
        self.raise(a);
    }
```

In `sentinel/crates/sentineld/src/main.rs`:

- In `Cli`, after `root_dir`:

```rust
    /// Debug builds only: the directory whose filesystem the lockdown and
    /// the module source check take for /usr's (S5 §3.1, §3.5). The VM
    /// scenarios name a btrfs subvolume of a loop image, so the btrfs
    /// identity is the one they compare.
    #[cfg(debug_assertions)]
    #[arg(long, default_value = sentineld::loader::USR_DIR, hide = true)]
    usr_dir: PathBuf,
```

- `SystemFiles` gains `usr_dir: PathBuf`; `as_paths` passes `usr_dir: &self.usr_dir`; the debug `system_paths` sets `usr_dir: cli.usr_dir.clone()`, the release one `usr_dir: PathBuf::from(sentineld::loader::USR_DIR)`.
- After `let decoys = real.decoys.clone();` add `let usr_alert = real.usr_alert.clone();`, and in the block that calls `daemon.raise_unguarded(…)` add `if let Some(why) = &usr_alert { daemon.raise_usr_identity(why, now); }`.

- [x] **Step 5: `ebpf-loadtest`**

In `sentinel/crates/ebpf-loadtest/src/main.rs`, add `usr_fs: sentinel_common::wire::FsId::NONE,` to the `KConfig` literals of `heartbeat_selftest` and `quarantine_selftest`, and in `load` replace

```rust
        let usr = usr_mnt_id()?;
        eprintln!("load: /usr mnt_id {usr}");
```

with

```rust
        let usr = usr_mnt_id()?;
        let usr_fs = sentinel_sys::fileid::fs_root(std::path::Path::new("/usr"))?
            .unwrap_or(sentinel_common::wire::FsId::NONE);
        eprintln!(
            "load: /usr mnt_id {usr} filesystem {}:{}:{}",
            usr_fs.kind, usr_fs.dev, usr_fs.id
        );
```

and add `usr_fs,` to that `KConfig` literal.

- [x] **Step 6: Run the tests, the scenario and the suite**

Run: `cd sentinel && cargo test --workspace`
Expected: PASS.

Run: `cd sentinel && cargo run -q -p xtask -- vmtest lockdown_namespace 2>&1 | cat > ../build/s5-3-t7.log; grep -E 'ASSERT|PASS|phase|critical' ../build/s5-3-t7.log`
Expected: every `phase A: …` and `phase B: …` line with its expected outcome, `critical alerts: unguarded-start 2`, `lockdown_namespace: PASS`.

Run the gates. Expected: `59/59 scenarios passed` — `lockdown`, `ring_full`, `lockdown_pid1`, `lockdown_report` and `sendto_deny` now arm the lockdown against the VM's `/usr` by filesystem, with no `usr-identity` (PID 1 is not under `/usr`).

- [x] **Step 7: README and commit**

In `sentinel/tests/vm/README.md`, add after the `lockdown_report` row:

```markdown
| `lockdown_namespace` | During a lockdown exec is allowed only from `/usr`'s filesystem, by identity: on the VM's `/usr`, `/usr/bin/true` runs in the daemon's namespace and in a private copy (`unshare -m`), a copy under `/tmp` is refused; on a btrfs stand-in (`--usr-dir`; one loop device, subvolumes `gen` and `other`) the stand-in's binaries run, in a copy too, and a binary in the other subvolume, on a tmpfs or on the real `/usr` is refused. The old check compared mount ids, which the copy renews. Exactly 2 `unguarded-start` critical alerts. |
```

```bash
git add sentinel/crates/sentinel-common sentinel/crates/sentinel-ebpf sentinel/crates/sentineld \
  sentinel/crates/ebpf-loadtest sentinel/tests/vm/scenarios/lockdown_namespace.sh sentinel/tests/vm/README.md
git commit -F - <<'MSG'
feat(sentinel): the lockdown allows exec from /usr's filesystem, not its mount (S5 §3.1)

CONFIG.usr_fs is /usr's generation subvolume, cross-checked with the
directory of PID 1's executable; a mismatch or a /usr that is no
filesystem root keeps the mount-id check and raises usr-identity. A
service in a copied mount namespace keeps running during a lockdown.
Debug builds take --usr-dir, a btrfs stand-in for the VM scenarios.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 8: Re-resolve on a mount-table change

**Files:**
- Modify: `sentinel/crates/sentineld/src/{kernel.rs,loader.rs,daemon.rs,pinwatch.rs}`
- Modify: `sentinel/tests/vm/scenarios/exe_on_mount_root.sh`, `sentinel/tests/vm/README.md`

s3-v2 3.1, third bullet: "the daemon re-resolves both when `/proc/self/mountinfo` changes". The pin watch already wakes on every change of the daemon's mount table (`POLLPRI`) and every 5 s; it now calls `Daemon::filesystems_changed`, which re-runs `check_exe_on`, swaps the same rules in again when any path names something else (§1.6's swap: the planner re-resolves), and asks the kernel to re-resolve `/usr` (`Kernel::refresh_usr`: a read-modify-write of `CONFIG`; a newly untrusted `/usr` is a `usr-identity`). A failed swap restores the old view, so the next wake tries again.

- [x] **Step 1: Extend the scenario so it fails**

In `sentinel/tests/vm/scenarios/exe_on_mount_root.sh`, append to the header comment:

```sh
# The mount table changes after the start: a tmpfs mounted at
# /tmp/emr/plain makes it a filesystem root, and the daemon re-resolves and
# swaps the rule in with no LoadGeneration; unmounted, the path is no root
# again (a second alert) and the binary underneath runs.
```

insert before `timeout 20 $CLI alerts --json >$D/alerts.json`:

```sh
mount -t tmpfs -o size=8m tmpfs $D/plain
cp /bin/true $D/plain/t2
i=0
until ! $D/plain/t2 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 100 ] || { echo "ASSERT FAIL: the rule did not follow the new mount within 20 s"; exit 1; }
    sleep 0.2
done
echo "a tmpfs mounted on /tmp/emr/plain: its binary is refused, with no reload"
umount $D/plain
i=0
until $D/plain/t 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 100 ] || { echo "ASSERT FAIL: the rule did not let go of the unmounted path within 20 s"; exit 1; }
    sleep 0.2
done
echo "unmounted again: the binary underneath runs"
```

and change `expect_criticals $D/alerts.json "exe-on-not-root 1"` to `expect_criticals $D/alerts.json "exe-on-not-root 2"`.

Run: `cd sentinel && cargo run -q -p xtask -- vmtest exe_on_mount_root 2>&1 | cat > ../build/s5-3-t8-red.log; grep -E 'ASSERT|PASS' ../build/s5-3-t8-red.log`
Expected: `ASSERT FAIL: the rule did not follow the new mount within 20 s`.

- [x] **Step 2: Write the failing unit tests**

In `sentinel/crates/sentineld/src/daemon.rs` `tests`, add:

```rust
    #[test]
    fn a_mount_change_that_moves_an_exe_on_path_swaps_the_rules_in_again() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = dl_daemon(tmp.path());
        d.check_exe_on(k.as_ref()); // the start's look
        let swaps = k.rule_swaps;
        d.filesystems_changed(k.as_mut());
        assert_eq!(k.rule_swaps, swaps, "nothing moved: no swap");
        k.exe_on.insert(
            "/home/x/dl".to_string(),
            crate::plan::ExeOn::Fs(sentinel_common::wire::FsId {
                kind: sentinel_common::wire::FILE_ID_DEV,
                dev: 12,
                id: 12,
            }),
        );
        d.filesystems_changed(k.as_mut());
        assert_eq!(k.rule_swaps, swaps + 1, "the planner re-resolves on a swap");
    }

    #[test]
    fn a_failed_re_resolve_is_tried_again_at_the_next_change() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = dl_daemon(tmp.path());
        d.check_exe_on(k.as_ref());
        k.exe_on
            .insert("/dev/shm".to_string(), crate::plan::ExeOn::Missing);
        k.fail_all_prefixed = Some("swap_rules".to_string());
        d.filesystems_changed(k.as_mut());
        k.fail_all_prefixed = None;
        let swaps = k.rule_swaps;
        d.filesystems_changed(k.as_mut());
        assert_eq!(k.rule_swaps, swaps + 1);
    }

    #[test]
    fn a_usr_identity_lost_on_a_mount_change_is_a_critical_alert() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = dl_daemon(tmp.path());
        k.usr_alert = Some("/usr is not the root of a filesystem".to_string());
        d.filesystems_changed(k.as_mut());
        d.filesystems_changed(k.as_mut());
        let n = d
            .store
            .read_all()
            .unwrap()
            .iter()
            .filter(|a| a.rule == "usr-identity")
            .count();
        assert_eq!(n, 1, "said once, when it changed");
    }
```

(`FakeKernel::swap_rules` counts `rule_swaps` before it records, so the failed call in the second test counts too; the assertion reads the count after it.)

Run: `cd sentinel && cargo test -p sentineld`
Expected: FAIL to compile — ``no method named `filesystems_changed` ``, ``no field `usr_alert` on type `FakeKernel` ``.

- [x] **Step 3: The kernel re-resolves `/usr`**

In `sentinel/crates/sentineld/src/kernel.rs`, add to `trait Kernel`, after `resolve_exe_on`:

```rust
    /// Re-resolve `/usr`'s filesystem and mount after a mount-table change
    /// (S5 §3.1), rewriting `CONFIG` when they moved. `Some(why)` when the
    /// filesystem just stopped being trusted, for a critical alert.
    fn refresh_usr(&mut self) -> Result<Option<String>, KernelError> {
        Ok(None)
    }
```

to `FakeKernel`, after `exe_on`:

```rust
    /// What the next `refresh_usr` answers (then `None`).
    pub usr_alert: Option<String>,
```

and to `impl Kernel for FakeKernel`:

```rust
    fn refresh_usr(&mut self) -> Result<Option<String>, KernelError> {
        self.record("refresh_usr".to_string())?;
        Ok(self.usr_alert.take())
    }
```

In `sentinel/crates/sentineld/src/loader.rs` `impl Kernel for RealKernel`, add:

```rust
    fn refresh_usr(&mut self) -> Result<Option<String>, KernelError> {
        let now = read_usr_check(&self.usr_dir)?;
        if (now.fs, now.mnt_id) == (self.usr.fs, self.usr.mnt_id) {
            return Ok(None);
        }
        // A read-modify-write, as set_lockdown_after's: nothing else writes
        // CONFIG while this instance holds the single-instance lock.
        let mut a = array::<PodConfig>(&mut self.bpf, "CONFIG")?;
        let mut cfg = a
            .get(&0, 0)
            .map_err(|e| KernelError(format!("CONFIG: {e}")))?;
        cfg.0.usr_fs = now.fs;
        cfg.0.usr_mnt_id = now.mnt_id;
        a.set(0, &cfg, 0)
            .map_err(|e| KernelError(format!("CONFIG: {e}")))?;
        eprintln!(
            "sentineld: /usr re-resolved: filesystem {}:{}:{}, mount {}",
            now.fs.kind, now.fs.dev, now.fs.id, now.mnt_id
        );
        let newly = now.alert.clone().filter(|_| self.usr.alert.is_none());
        self.usr = now;
        Ok(newly)
    }
```

- [x] **Step 4: The daemon re-resolves, the pin watch calls it**

In `sentinel/crates/sentineld/src/daemon.rs`, add after `check_exe_on`:

```rust
    /// The mount table changed (S5 §3.1): re-resolve every `exe_on` path and
    /// swap the same rules in again when one names something else -- the
    /// planner re-resolves on the swap -- and re-check `/usr`. A failed
    /// swap keeps the old tables and the old view, so the next change tries
    /// again. Called by the pin watch, which wakes on every change of the
    /// daemon's mount table and every 5 s.
    pub fn filesystems_changed(&mut self, k: &mut dyn Kernel) {
        let before = self.exe_on.clone();
        if self.check_exe_on(&*k) {
            match k.swap_rules(&self.rules.tables) {
                Ok(at) => {
                    self.kernel_rules.loaded(at, &self.rules);
                    eprintln!("sentineld: exe_on re-resolved after a mount change");
                }
                Err(e) => {
                    self.exe_on = before;
                    eprintln!("sentineld: exe_on re-resolve failed, the old tables stay: {e}");
                }
            }
        }
        match k.refresh_usr() {
            Ok(Some(why)) => {
                let now = k.wall_ms();
                self.raise_usr_identity(&why, now);
            }
            Ok(None) => {}
            Err(e) => eprintln!("sentineld: /usr re-resolve failed: {e}"),
        }
    }
```

In `sentinel/crates/sentineld/src/pinwatch.rs`, add to the module doc after its first paragraph: `` The same wake-ups re-resolve `exe_on` and `/usr` by filesystem identity (S5 §3.1, `Daemon::filesystems_changed`). `` and replace

```rust
        let Ok(mut k) = kernel.lock() else {
            continue;
        };
        let found = match k.check_pins() {
```

with

```rust
        let Ok(mut k) = kernel.lock() else {
            continue;
        };
        // S5 §3.1: what exe_on and /usr name may have moved.
        d.filesystems_changed(k.as_mut());
        let found = match k.check_pins() {
```

- [x] **Step 5: Run the tests, the scenario and the suite**

Run: `cd sentinel && cargo test --workspace`
Expected: PASS.

Run: `cd sentinel && cargo run -q -p xtask -- vmtest exe_on_mount_root 2>&1 | cat > ../build/s5-3-t8.log; grep -E 'ASSERT|PASS|refused|runs|critical' ../build/s5-3-t8.log`
Expected: the Task 5 lines, `a tmpfs mounted on /tmp/emr/plain: its binary is refused, with no reload`, `unmounted again: the binary underneath runs`, `critical alerts: exe-on-not-root 2`, `exe_on_mount_root: PASS`.

Run the gates. Expected: `59/59 scenarios passed` (`pinwatch` and `guard_mountns` see a re-resolve on every wake and no new alert).

- [x] **Step 6: README and commit**

In `sentinel/tests/vm/README.md`, append to the `exe_on_mount_root` row: `` After the start, a tmpfs mounted at `/tmp/emr/plain` makes the rule refuse its binary with no reload (the mount watch re-resolves); unmounted, the binary underneath runs again and a second `exe-on-not-root` is raised (exactly 2). ``

```bash
git add sentinel/crates/sentineld sentinel/tests/vm/scenarios/exe_on_mount_root.sh sentinel/tests/vm/README.md
git commit -F - <<'MSG'
feat(sentineld): re-resolve exe_on and /usr when the mount table changes (S5 §3.1)

The pin watch's mount-table wake-ups call filesystems_changed: a path that
now names another filesystem swaps the same rules in again, and /usr's
identity is re-checked and rewritten in CONFIG.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 9: `/var/tmp` as a nested subvolume

**Files:**
- Modify: `initrd/aios-root.sh` (`make_var_tmp`), `initrd/install/aios` (comment)
- Modify: `tests/bats/aios-root.bats`, `tests/bats/fakes/btrfs` (`subvolume create`)
- Modify: `tests/e2e/test_e2e.py` (`test_03`: `/var/tmp` is a subvolume)

s3-v2 3.4. `initrd/aios-root.sh` makes `var/tmp` a subvolume nested in the fresh `@root-live`: disk backed (no RAM cap for podman/buildah staging, which a 25 % tmpfs broke), an identity of its own `(kind, dev, id)` — so `exe_on = ["/tmp", "/var/tmp"]` matches it, PrivateTmp copies included (a bind of a subdirectory of it has the same identity) — and deleted with `@root-live` at the next boot by the recursive delete the script already does. Best-effort, never fatal: a failure leaves the plain directory `@blank` gave, mode 1777. No unit gains `RequiresMountsFor=`. It is a subvolume root (inode 256), not a mount: Task 3's `fs_root` accepts it.

- [x] **Step 1: Write the failing tests**

In `tests/bats/aios-root.bats` `setup()`, after `mkdir -p "$AIOS_TOP/@blank/etc" "$AIOS_TOP/@blank/usr" "$AIOS_TOP/@blank/persist"`, add (as `installer/lib/skeleton.sh` makes it):

```bash
    mkdir -p "$AIOS_TOP/@blank/var/tmp"
    chmod 1777 "$AIOS_TOP/@blank/var/tmp"
```

In `nested subvolumes go with @root-live in one recursive delete`, change `[ ! -e "$AIOS_TOP/@root-live/var" ]` to `[ ! -e "$AIOS_TOP/@root-live/var/lib" ]`; in `a nested subvolume named like a top-level one cannot redirect the delete`, change it to `[ ! -e "$AIOS_TOP/@root-live/var/tmp/x @home" ]` (the fresh root has a `var` now). Append:

```bash
@test "the fresh root gets /var/tmp as a nested subvolume, mode 1777" {
    run "$SCRIPT"

    [ "$status" -eq 0 ]
    called "btrfs subvolume create $AIOS_TOP/@root-live/var/tmp"
    [ "$(call_index "btrfs subvolume snapshot $AIOS_TOP/@blank $AIOS_TOP/@root-live")" -lt \
        "$(call_index "btrfs subvolume create $AIOS_TOP/@root-live/var/tmp")" ]
    [ -f "$AIOS_TOP/@root-live/var/tmp/.subvol" ]
    [ "$(stat -c %a "$AIOS_TOP/@root-live/var/tmp")" = 1777 ]
    [[ "$output" == *"aios: /var/tmp is a subvolume of its own"* ]]
    [ ! -e "$AIOS_TOP/@blank/var/tmp/.subvol" ]
    [ "$(tail -n 1 "$CALLS")" = "umount $AIOS_TOP" ]
}

@test "a failed /var/tmp subvolume leaves a plain 1777 directory and the boot goes on" {
    fail_call "btrfs subvolume create $AIOS_TOP/@root-live/var/tmp"

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [[ "$output" == *"aios: warning: cannot make $AIOS_TOP/@root-live/var/tmp a subvolume"* ]]
    [ -d "$AIOS_TOP/@root-live/var/tmp" ]
    [ ! -e "$AIOS_TOP/@root-live/var/tmp/.subvol" ]
    [ "$(stat -c %a "$AIOS_TOP/@root-live/var/tmp")" = 1777 ]
    [[ "$output" == *"aios: generation 0007 ready"* ]]
}

@test "a /var/tmp with content in @blank is left alone" {
    touch "$AIOS_TOP/@blank/var/tmp/keep"

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [ -f "$AIOS_TOP/@root-live/var/tmp/keep" ]
    [ "$(grep -c ' create ' "$CALLS")" -eq 0 ]
    [[ "$output" == *"aios: warning: $AIOS_TOP/@root-live/var/tmp is not an empty directory"* ]]
}

@test "fake btrfs: create makes a subvolume only where its parent exists" {
    run btrfs subvolume create "$AIOS_TOP/nope/x"
    [ "$status" -eq 1 ]
    run btrfs subvolume create "$AIOS_TOP/new"
    [ "$status" -eq 0 ]
    [ -f "$AIOS_TOP/new/.subvol" ]
    run btrfs subvolume create "$AIOS_TOP/new"
    [ "$status" -eq 1 ]
}
```

In `tests/e2e/test_e2e.py` `test_03_runtime_state_is_ephemeral_and_declared_state_persists`, after `assert machine.gen() == 1`, add:

```python
    # S5 §3.4: /var/tmp is a subvolume of its own, nested in the fresh root.
    assert shell.check("stat -c %i /var/tmp") == "256"
    assert shell.check("stat -c %d /var/tmp") != shell.check("stat -c %d /")
    assert shell.check("stat -c %a /var/tmp") == "1777"
```

Run: `make bats-check`
Expected: FAIL — `the fresh root gets /var/tmp as a nested subvolume, mode 1777` (`not called: btrfs subvolume create …`) and the fake's own test (`fake btrfs: unsupported: subvolume create …`, status 2).

- [x] **Step 2: The fake learns `create`**

In `tests/bats/fakes/btrfs`, extend the header comment with `create makes a subvolume where its parent exists, as btrfs-progs does.` and add before the `*)` arm:

```bash
    create)
        [ "$#" -eq 3 ] || { echo "fake btrfs: only 'create PATH' is supported" >&2; exit 2; }
        [ ! -e "$3" ] || { echo "ERROR: target path already exists: $3" >&2; exit 1; }
        parent=$(dirname -- "$3")
        [ -d "$parent" ] || { echo "ERROR: cannot access '$parent': No such file or directory" >&2; exit 1; }
        mkdir -- "$3"
        : >"$3/.subvol"
        echo "Create subvolume '$3'"
        ;;
```

- [x] **Step 3: The script**

In `initrd/aios-root.sh`, extend the header's tool list: `# Needs only sh, cat, mkdir, rmdir and chmod (busybox from the base hook), mount and umount, and btrfs.`, and insert before `log "generation $gen ready"`:

```sh
# S5 §3.4: /var/tmp as a subvolume nested in the fresh root -- a filesystem
# identity of its own for Sentinel's exe_on, disk backed (no RAM cap for
# podman or buildah staging), deleted with @root-live at the next boot by
# the recursive delete above. Best effort: a failure leaves the plain
# directory @blank gave, mode 1777, and never stops the boot.
make_var_tmp() (
    vt="$TOP/@root-live/var/tmp"
    if ! rmdir "$vt" 2>/dev/null && [ -e "$vt" ]; then
        log "warning: $vt is not an empty directory; /var/tmp stays on the root subvolume"
        exit 0
    fi
    if btrfs subvolume create "$vt" >/dev/null; then
        chmod 1777 "$vt" || log "warning: chmod 1777 $vt failed"
        log "/var/tmp is a subvolume of its own"
    else
        log "warning: cannot make $vt a subvolume; /var/tmp stays on the root subvolume"
        mkdir -p -m 1777 "$vt" || log "warning: cannot recreate $vt"
    fi
)
make_var_tmp
```

In `initrd/install/aios`, change the comment line `# aios-root.sh relies on the base hook's busybox for sh, cat and mkdir, and on the` to `# aios-root.sh relies on the base hook's busybox for sh, cat, mkdir, rmdir and chmod, and on the`.

- [x] **Step 4: Run the checks**

Run: `make shell-check bats-check`
Expected: PASS — shellcheck clean on `initrd/aios-root.sh` (`-s sh`) and the fake, every `aios-root.bats` test.

Run the gates (`vmtest all` → `59/59 scenarios passed`; nothing in the VM changes). `test_03`'s new lines run in Task 19's `make e2e`.

- [x] **Step 5: Commit**

```bash
git add initrd/aios-root.sh initrd/install/aios tests/bats/aios-root.bats tests/bats/fakes/btrfs tests/e2e/test_e2e.py
git commit -F - <<'MSG'
feat(initrd): /var/tmp is a subvolume nested in the fresh root (S5 §3.4)

A filesystem identity of its own for exe_on, disk backed, deleted with
@root-live at the next boot. Best effort: a failure leaves the plain
directory and never stops the boot.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 10: `module-load` fires for memory and non-`/usr` loads only — `module_sources`

**Files:**
- Create: `sentinel/tests/vm/payloads/init_module_mem.c`, `sentinel/tests/vm/scenarios/module_sources.sh`
- Modify: `sentinel/crates/sentinel-common/src/wire.rs` (`ModulePayload.source`, `MODULE_*`)
- Modify: `sentinel/crates/sentinel-ebpf/src/{observe.rs,shim.rs}`, `c/core.c` (`shim_file_fs`)
- Modify: `sentinel/crates/sentinel-rules/src/{model.rs,validate.rs,compile.rs}`, `tests/{compile.rs,default_pack.rs}`
- Modify: `manifest/sentinel/rules/default.toml` (`module-load`)
- Modify: `sentinel/crates/sentineld/src/resolve.rs` (module detail), `sentinel/crates/ebpf-loadtest/src/main.rs` (module JSON), `sentinel/tests/vm/README.md`

s3-v2 3.5, first bullet; binding amendment 9 (a default-pack change). The module hooks set `F_OUTSIDE_USR` for a load from memory (`kernel_load_data`: `init_module` has no file) and for a file (`kernel_read_file`) not on `/usr`'s filesystem (Task 7's `on_usr`, which falls back to the mount when `/usr` is untrusted); `module_outside_usr` names the fact for `on = "module"` rules and `module-load` uses it. `ModulePayload._pad` becomes `source` (file, memory; Task 11 adds request). Signed modules udev loads from `/usr` at boot raise nothing, on any hardware, with no exception list. The scenario runs on a btrfs stand-in (`--usr-dir`): a module file in the stand-in's subvolume is silent, the same file in another subvolume of the same btrfs is not.

- [x] **Step 1: Write the payload and the failing scenario**

Create `sentinel/tests/vm/payloads/init_module_mem.c`:

```c
/* init_module_mem: load a "module" from memory (S5 §3.5). The buffer is no
 * module, so init_module fails; the LSM hook (kernel_load_data) runs before
 * the kernel looks at it. Prints the result. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(void)
{
	static char buf[4096];
	long rc = syscall(SYS_init_module, buf, sizeof(buf), "");

	printf("init_module: rc=%ld errno=%d\n", rc, rc ? errno : 0);
	return 0;
}
```

Create `sentinel/tests/vm/scenarios/module_sources.sh`:

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §3.5, with the default pack: module-load
# fires for a module loaded from memory (init_module) or from a file outside
# /usr's filesystem, and not for one loaded from /usr -- so a boot's udev
# loads raise nothing. /usr is a btrfs stand-in (--usr-dir, subvolume
# "gen"); the same module file in subvolume "other" of the same btrfs is
# outside it. The old rule (any = true) alerted on all three.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/msrc
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts $D/img $D/usr $D/other
cp ../manifest/sentinel/rules/default.toml $D/rules/
CC=$(command -v cc || command -v clang)
"$CC" -O2 -o $D/init_module_mem tests/vm/payloads/init_module_mem.c
# Before the daemon starts: loop's own load is not what is measured.
modprobe loop 2>/dev/null || true
timeout 10 rmmod dummy 2>/dev/null || true
truncate -s 256M $D/img/b.img
mkfs.btrfs -q $D/img/b.img
LOOP=$(losetup -f --show $D/img/b.img)
mount "$LOOP" $D/usr
btrfs subvolume create $D/usr/gen >/dev/null
btrfs subvolume create $D/usr/other >/dev/null
umount $D/usr
mount -o subvol=gen "$LOOP" $D/usr
mount -o subvol=other "$LOOP" $D/other
KO=$(modinfo -n dummy)
case "$KO" in
*.ko.zst) zstdcat "$KO" >$D/usr/dummy.ko ;;
*.ko.xz) xzcat "$KO" >$D/usr/dummy.ko ;;
*.ko.gz) zcat "$KO" >$D/usr/dummy.ko ;;
*) cp "$KO" $D/usr/dummy.ko ;;
esac
cp $D/usr/dummy.ko $D/other/dummy.ko

./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state --usr-dir $D/usr >$D/out 2>$D/err &
wait_ready $D/err

count() {
    timeout 20 $CLI alerts --json >$D/a.json 2>&1 || {
        echo "ASSERT FAIL: alerts failed"; cat $D/a.json; exit 1; }
    grep -c '"rule": "module-load"' $D/a.json || true
}
wait_count() { # wait_count N DESC: module-load reaches N (the drain), and no more
    i=0
    until [ "$(count)" -ge "$1" ]; do
        i=$((i + 1))
        [ "$i" -le 50 ] || { echo "ASSERT FAIL: $2: module-load count $(count), want $1"; cat $D/a.json; exit 1; }
        sleep 0.2
    done
    [ "$(count)" -eq "$1" ] || { echo "ASSERT FAIL: $2: module-load count $(count), want $1"; exit 1; }
}
has_source() { # has_source SOURCE: "yes" when a module-load alert says so
    python3 - "$1" $D/a.json <<'PY'
import json, sys
src, path = sys.argv[1:3]
print("yes" if any(a["rule"] == "module-load" and a["event"].get("source") == src
                   for a in json.load(open(path))) else "no")
PY
}

# 1. From the stand-in /usr: silent. A memory load after it is the marker
#    that the first was drained.
timeout 20 insmod $D/usr/dummy.ko || { echo "ASSERT FAIL: insmod from /usr failed"; exit 1; }
timeout 10 rmmod dummy
$D/init_module_mem
wait_count 1 "a /usr module, then a memory load"
[ "$(has_source memory)" = yes ] || { echo "ASSERT FAIL: no module-load with source memory"; cat $D/a.json; exit 1; }
echo "insmod from the /usr stand-in: no module-load; init_module from memory: module-load (source memory)"

# 2. The same file in another subvolume of the same btrfs: outside /usr.
timeout 20 insmod $D/other/dummy.ko || echo "insmod failed (the hook runs on the attempt)"
timeout 10 rmmod dummy 2>/dev/null || true
wait_count 2 "a module in another subvolume"
[ "$(has_source file)" = yes ] || { echo "ASSERT FAIL: no module-load with source file"; cat $D/a.json; exit 1; }
echo "insmod from another subvolume: module-load (source file)"
expect_criticals $D/a.json
echo "module_sources: PASS"
```

Run: `cd sentinel && cargo run -q -p xtask -- vmtest module_sources 2>&1 | cat > ../build/s5-3-t10-red.log; grep -E 'ASSERT|PASS' ../build/s5-3-t10-red.log`
Expected: `ASSERT FAIL: a /usr module, then a memory load: module-load count 2, want 1` (`module-load` is `any = true`).

- [x] **Step 2: Write the failing unit tests**

Append to `sentinel/crates/sentinel-rules/tests/compile.rs`:

```rust
#[test]
fn module_outside_usr_is_a_kernel_fact_of_module_events() {
    let rs = rules(
        "[[rule]]\nid = \"m\"\non = \"module\"\nseverity = \"medium\"\nmatch = { module_outside_usr = true }\n",
    );
    assert!(sentinel_rules::validate::validate(&rs).is_empty());
    let t = compile_kernel(&rs).unwrap();
    assert_eq!(t.rules.len(), 1);
    assert_eq!(t.rules[0].all[G_FLAGS], sentinel_common::F_OUTSIDE_USR);
    let rs = rules(
        "[[rule]]\nid = \"m\"\non = \"exec\"\nseverity = \"medium\"\nmatch = { module_outside_usr = true }\n",
    );
    let e = sentinel_rules::validate::validate(&rs);
    assert!(
        e.iter().any(|e| e.message.contains("does not apply to on = exec")),
        "{e:?}"
    );
}
```

In `sentinel/crates/sentinel-rules/tests/default_pack.rs`, change the spot check `r.id == "module-load" && r.match_.any == Some(true)` to `r.id == "module-load" && r.match_.module_outside_usr == Some(true)`.

Append to the `tests` module of `sentinel/crates/sentineld/src/resolve.rs`:

```rust
    #[test]
    fn a_module_event_says_where_the_module_came_from() {
        let (t, src) = fixture();
        let mut ev = RawEvent {
            hdr: hdr(EventKind::Module, 200),
            payload: EventPayload {
                module: sentinel_common::wire::ModulePayload {
                    name: [0; 64],
                    read_id: 0,
                    source: sentinel_common::wire::MODULE_FROM_MEMORY,
                },
            },
        };
        ev.hdr.facts[G_FLAGS] = sentinel_common::facts::F_OUTSIDE_USR;
        let r = Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).unwrap();
        assert_eq!(r.detail["source"], "memory");
        assert_eq!(r.detail["outside_usr"], true);
    }
```

Run: `cd sentinel && cargo test -p sentinel-rules -p sentineld`
Expected: FAIL to compile — ``struct `Match` has no field named `module_outside_usr` ``, ``struct `ModulePayload` has no field named `source` ``.

- [x] **Step 3: The ABI and the predicate**

In `sentinel/crates/sentinel-common/src/wire.rs` `ModulePayload`, replace `pub _pad: u32,` with:

```rust
    /// Where the module comes from: `MODULE_FROM_FILE`, `MODULE_FROM_MEMORY`
    /// or `MODULE_REQUEST` (S5 §3.5).
    pub source: u32,
```

and add after `ModulePayload`:

```rust
/// `ModulePayload.source` (S5 §3.5): `kernel_read_file` (`finit_module`).
pub const MODULE_FROM_FILE: u32 = 1;
/// `kernel_load_data` (`init_module`): no file, so never from `/usr`.
pub const MODULE_FROM_MEMORY: u32 = 2;
/// `kernel_module_request`: a module autoload was asked for.
pub const MODULE_REQUEST: u32 = 3;
```

In `sentinel/crates/sentinel-rules/src/model.rs` `Match`, after `pub any: Option<bool>,`:

```rust
    /// `on = "module"`: loaded from memory, or from a file outside `/usr`'s
    /// filesystem (S5 §3.5). `F_OUTSIDE_USR`, set by the kernel.
    pub module_outside_usr: Option<bool>,
```

In `sentinel/crates/sentinel-rules/src/validate.rs`: add `module_outside_usr,` to `is_empty`'s destructuring and `&& module_outside_usr.is_none()` to its expression; add the arm `"module_outside_usr" => &[Module],` to `applies_to`; add `appl!(module_outside_usr, "module_outside_usr");` to `validate_match`.

In `sentinel/crates/sentinel-rules/src/compile.rs` `add_flags`:

```rust
    if m.module_outside_usr == Some(true) {
        out[G_FLAGS] |= F_OUTSIDE_USR;
    }
```

- [x] **Step 4: The kernel sets the fact**

In `sentinel/crates/sentinel-ebpf/c/core.c`, add after `shim_exec_info`:

```c
/* The filesystem and mount of a struct file* (S5 §3.5: where a module file
 * lives). */
int shim_file_fs(const void *file, struct sentinel_fs_id *fs, unsigned int *mnt_id)
{
	int userns = 0;

	return file_fs_of(file, fs, mnt_id, &userns);
}
```

In `sentinel/crates/sentinel-ebpf/src/shim.rs`, add `fn shim_file_fs(file: *const c_void, fs: *mut FsId, mnt_id: *mut u32) -> i32;` to the `extern` block and:

```rust
/// The filesystem and mount id of a `struct file*` (S5 §3.5).
pub unsafe fn file_fs(file: *const c_void) -> Option<(FsId, u32)> {
    let mut fs = FsId::NONE;
    let mut mnt_id = 0u32;
    (shim_file_fs(file, &mut fs, &mut mnt_id) == 0 && fs.is_set()).then_some((fs, mnt_id))
}
```

In `sentinel/crates/sentinel-ebpf/src/observe.rs`, add `MODULE_FROM_FILE, MODULE_FROM_MEMORY` to the `sentinel_common::wire` import, and in `try_module` replace the block from `if has_file {` through `(*p).payload.module._pad = 0;` with:

```rust
    // S5 §3.5: where the module comes from. Memory (init_module) is never
    // /usr; a file is outside /usr unless its filesystem is /usr's.
    if has_file {
        let file: *const c_void = ctx.arg(0);
        let _ = shim::file_name(file, (*p).payload.module.name.as_mut_ptr(), 64);
        (*p).payload.module.source = MODULE_FROM_FILE;
        let on_usr = match shim::file_fs(file) {
            Some((fs, mnt_id)) => crate::engine::on_usr(&fs, mnt_id),
            None => false,
        };
        if !on_usr {
            (*p).hdr.facts[G_FLAGS] |= F_OUTSIDE_USR;
        }
    } else {
        (*p).payload.module.source = MODULE_FROM_MEMORY;
        (*p).hdr.facts[G_FLAGS] |= F_OUTSIDE_USR;
    }
    (*p).payload.module.read_id = id;
```

- [x] **Step 5: The rule, the detail, the loadtest line**

In `manifest/sentinel/rules/default.toml`, replace the `module-load` rule with:

```toml
[[rule]]
id       = "module-load"
desc     = "A kernel module was loaded from memory or from outside /usr"
on       = "module"
severity = "medium"
action   = "alert"
match    = { module_outside_usr = true }
```

In `sentinel/crates/sentineld/src/resolve.rs`, in the `EventKind::Module` arm after `detail["read_id"] = m.read_id.into();`:

```rust
                detail["source"] = match m.source {
                    sentinel_common::wire::MODULE_FROM_FILE => "file",
                    sentinel_common::wire::MODULE_FROM_MEMORY => "memory",
                    sentinel_common::wire::MODULE_REQUEST => "request",
                    _ => "unknown",
                }
                .into();
                detail["outside_usr"] = facts
                    .has(G_FLAGS, sentinel_common::facts::F_OUTSIDE_USR)
                    .into();
```

In `sentinel/crates/ebpf-loadtest/src/main.rs` `event_json`'s Module branch, replace `format!(",\"read_id\":{},\"module_name\":\"{}\"", m.read_id, name)` with:

```rust
        format!(
            ",\"read_id\":{},\"module_name\":\"{}\",\"source\":{},\"outside_usr\":{}",
            m.read_id,
            name,
            m.source,
            flags & sentinel_common::facts::F_OUTSIDE_USR != 0
        )
```

- [x] **Step 6: Run the tests, the scenarios and the suite**

Run: `cd sentinel && cargo test --workspace`
Expected: PASS — the default pack still has 14 rules, 8 kernel and 6 user.

Run: `cd sentinel && for s in module_sources module; do cargo run -q -p xtask -- vmtest $s 2>&1 | cat > ../build/s5-3-t10-$s.log; grep -E 'ASSERT|PASS|module-load' ../build/s5-3-t10-$s.log; done`
Expected: `insmod from the /usr stand-in: no module-load; init_module from memory: module-load (source memory)`, `insmod from another subvolume: module-load (source file)`, `critical alerts: `, `module_sources: PASS`; `module` still passes (its `ebpf-loadtest` lines now carry `"source":1`).

Run the gates. Expected: `60/60 scenarios passed`; `cd aios-cli && cargo test --workspace --all-features` PASS (it loads the edited `default.toml` through `sentinel-rules`).

- [x] **Step 7: README and commit**

Add to `sentinel/tests/vm/README.md` after the `module` row:

```markdown
| `module_sources` | With the default pack and a btrfs stand-in for `/usr` (`--usr-dir`): `insmod` of `dummy.ko` from the stand-in's subvolume raises no `module-load`; `init_module` from memory raises one (source `memory`), and `insmod` of the same file from another subvolume of the same btrfs another (source `file`). No critical alert. |
```

```bash
git add sentinel/crates/sentinel-common sentinel/crates/sentinel-ebpf sentinel/crates/sentinel-rules \
  sentinel/crates/sentineld/src/resolve.rs sentinel/crates/ebpf-loadtest/src/main.rs \
  manifest/sentinel/rules/default.toml sentinel/tests/vm/payloads/init_module_mem.c \
  sentinel/tests/vm/scenarios/module_sources.sh sentinel/tests/vm/README.md
git commit -F - <<'MSG'
feat(sentinel): module-load fires only for memory loads and modules outside /usr (S5 §3.5)

The module hooks set F_OUTSIDE_USR for init_module and for a file whose
filesystem is not /usr's; module-load matches module_outside_usr. Modules
udev loads from /usr at boot raise nothing.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 11: Unprivileged module autoload — `module-autoload-user`

**Files:**
- Create: `sentinel/tests/vm/payloads/autoload.c`, `sentinel/tests/vm/scenarios/module_autoload_user.sh`
- Modify: `sentinel/crates/sentinel-common/src/facts.rs` (`F_MODULE_REQUEST`)
- Modify: `sentinel/crates/sentinel-ebpf/src/observe.rs` (`module_request`)
- Modify: `sentinel/crates/sentinel-rules/src/{model.rs,validate.rs,compile.rs}`, `tests/{compile.rs,default_pack.rs}`
- Modify: `manifest/sentinel/rules/default.toml` (`module-autoload-user`)
- Modify: `sentinel/crates/sentineld/src/{loader.rs,resolve.rs}`, `sentinel/crates/ebpf-loadtest/src/main.rs`, `sentinel/tests/vm/README.md`

s3-v2 3.5, second bullet; binding amendment 9. `kernel_module_request` runs in the context of the task whose request (an unknown socket family, a missing filesystem type, a crypto algorithm) made the kernel ask for a module, so the event's uid is the requester's. A new LSM program reports a Module event with `source = MODULE_REQUEST`, the requested name and `F_MODULE_REQUEST`; it never refuses (the council kept autoload and asked for the alert). `module_request = true` names the fact; `module-autoload-user` excepts uid 0 with a literal-uid `except`, so kernel-internal and root requests stay quiet. `LSM_PROGRAMS` 39 → 40 (`bpf` stays last), `PINNED_LINKS` 47 → 48.

**Risky step:** the hook. If `kernel_module_request` does not attach, use the `module_request` tracepoint, fired inside `__request_module` in the same context: replace the `#[lsm]` function with `#[btf_tracepoint(function = "module_request")] pub fn module_request(ctx: BtfTracePointContext) -> i32 { unsafe { emit_module_request(ctx.arg(0)) }; 0 }`, attach it in `first_start`'s BTF tracepoint loop as `("module_request", "module_request")`, list it in `OTHER_PROGRAMS` instead of `LSM_PROGRAMS` (it stays in `PINNED_LINKS`), and in `ebpf-loadtest` use `attach_btf_tp`.

- [x] **Step 1: Write the payload and the failing scenario**

Create `sentinel/tests/vm/payloads/autoload.c`:

```c
/* autoload: ask for protocol families no module provides yet, so the kernel
 * requests "net-pf-N" modules in this process's context (S5 §3.5). Families
 * removed from the kernel are requested all the same, then socket() fails.
 * With an argument, only that family. Prints how many were refused. */
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	static const int all[] = { 4, 5, 9, 12, 19, 21, 29, 30, 35, 36, 37, 41, 42, 43 };
	int one[1];
	const int *fams = all;
	unsigned n = sizeof(all) / sizeof(all[0]), refused = 0;

	if (argc > 1) {
		one[0] = atoi(argv[1]);
		fams = one;
		n = 1;
	}
	for (unsigned i = 0; i < n; i++) {
		int s = socket(fams[i], SOCK_DGRAM, 0);

		if (s < 0)
			refused++;
		else
			close(s);
	}
	printf("autoload: %u of %u families refused\n", refused, n);
	return 0;
}
```

Create `sentinel/tests/vm/scenarios/module_autoload_user.sh`:

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §3.5, with the default pack: a module
# autoload caused by a non-root process (here socket() of families no module
# provides) raises module-autoload-user, named after the requester; the same
# requests from root raise nothing. The old code had no observer.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/mau
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts
cp ../manifest/sentinel/rules/default.toml $D/rules/
CC=$(command -v cc || command -v clang)
"$CC" -O2 -o $D/autoload tests/vm/payloads/autoload.c
chmod 755 $D $D/autoload

./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state >$D/out 2>$D/err &
wait_ready $D/err

count() {
    timeout 20 $CLI alerts --json >$D/a.json 2>&1 || {
        echo "ASSERT FAIL: alerts failed"; cat $D/a.json; exit 1; }
    grep -c '"rule": "module-autoload-user"' $D/a.json || true
}
wait_more() { # wait_more N DESC: the count grows past N (the drain)
    i=0
    until [ "$(count)" -gt "$1" ]; do
        i=$((i + 1))
        [ "$i" -le 50 ] || { echo "ASSERT FAIL: $2"; cat $D/a.json; exit 1; }
        sleep 0.2
    done
}

timeout 20 setpriv --reuid=1000 --regid=1000 --clear-groups $D/autoload
wait_more 0 "an unprivileged autoload raised no module-autoload-user"
n=$(count)
python3 - $D/a.json <<'PY' || { echo "ASSERT FAIL: the alert does not name the request and its uid"; cat $D/a.json; exit 1; }
import json, sys
hits = [a for a in json.load(open(sys.argv[1])) if a["rule"] == "module-autoload-user"]
ok = any(a["event"].get("source") == "request" and a["event"].get("name", "").startswith("net-pf-")
         and a["process"]["uid"] == 1000 for a in hits)
sys.exit(0 if ok else 1)
PY
echo "uid 1000 autoload: module-autoload-user ($n alerts, source request, net-pf-*)"

# Root's requests, then one more uid-1000 request as the marker that root's
# were drained: the count grows by the marker alone.
timeout 20 $D/autoload
timeout 20 setpriv --reuid=1000 --regid=1000 --clear-groups $D/autoload 43
wait_more "$n" "the marker request raised nothing"
m=$(count)
[ "$m" -eq $((n + 1)) ] || { echo "ASSERT FAIL: root's autoloads raised module-autoload-user ($n -> $m)"; exit 1; }
echo "root autoload: no alert ($n -> $m, the marker only)"
expect_criticals $D/a.json
echo "module_autoload_user: PASS"
```

Run: `cd sentinel && cargo run -q -p xtask -- vmtest module_autoload_user 2>&1 | cat > ../build/s5-3-t11-red.log; grep -E 'ASSERT|PASS' ../build/s5-3-t11-red.log`
Expected: `ASSERT FAIL: an unprivileged autoload raised no module-autoload-user`.

(The marker asks for family 43 again: a request the kernel already made in this boot is made again, as `request_module` keeps no negative cache for `net-pf-*`. If the run shows the marker raising nothing on this kernel, use a family not in the first list — 44 — for it.)

- [x] **Step 2: Write the failing unit tests**

Append to `sentinel/crates/sentinel-rules/tests/compile.rs`:

```rust
#[test]
fn module_autoload_user_is_a_kernel_rule_that_excepts_root() {
    let rs = rules(
        "[[rule]]\nid = \"a\"\non = \"module\"\nseverity = \"medium\"\nmatch = { module_request = true }\nexcept = { uid = [0] }\n",
    );
    assert!(sentinel_rules::validate::validate(&rs).is_empty());
    let t = compile_kernel(&rs).unwrap();
    assert_eq!(t.rules.len(), 1);
    assert_eq!(t.rules[0].all[G_FLAGS], sentinel_common::F_MODULE_REQUEST);
    assert_eq!(t.uid_lits, vec![0]);
    assert_eq!(
        t.rules[0].ex_any[sentinel_common::G_UID],
        sentinel_common::uid_literal_bit(0)
    );
    assert_ne!(sentinel_common::F_MODULE_REQUEST, sentinel_common::F_OUTSIDE_USR);
}
```

In `sentinel/crates/sentinel-rules/tests/default_pack.rs`, change `assert_eq!(rules.len(), 14, "the §5.5 table has 14 rules");` to `assert_eq!(rules.len(), 15, "the §5.5 table and S5 §3.5's module-autoload-user");` and `assert_eq!(tables.rules.len(), 8, "kernel rules");` to `assert_eq!(tables.rules.len(), 9, "kernel rules");`, and add:

```rust
    let kernel_ids: Vec<&str> = tables
        .rules
        .iter()
        .map(|k| rules[k.index as usize].id.as_str())
        .collect();
    assert!(kernel_ids.contains(&"module-autoload-user"), "{kernel_ids:?}");
```

In `sentinel/crates/sentineld/src/loader.rs` `tests`: in `every_lsm_program_names_its_kernel_hook` add `assert_eq!(by_prog["module_request"], "kernel_module_request");` and change `assert_eq!(LSM_PROGRAMS.len(), 39);` to `40`; in `the_trust_maps_and_links_are_pinned` change `assert_eq!(PINNED_LINKS.len(), 47);` to `48`.

Run: `cd sentinel && cargo test -p sentinel-rules -p sentineld`
Expected: FAIL to compile — ``cannot find value `F_MODULE_REQUEST` ``, ``unknown field `module_request` ``.

- [x] **Step 3: The fact and the predicate**

In `sentinel/crates/sentinel-common/src/facts.rs`, after `F_LISTEN_NON_LOOPBACK`:

```rust
/// A module event that is an autoload request, not a load (S5 §3.5).
pub const F_MODULE_REQUEST: u32 = 1 << 6;
```

In `sentinel/crates/sentinel-rules/src/model.rs` `Match`, after `module_outside_usr`:

```rust
    /// `on = "module"`: the kernel was asked to autoload a module (S5 §3.5).
    /// `F_MODULE_REQUEST`, set by the kernel.
    pub module_request: Option<bool>,
```

In `sentinel/crates/sentinel-rules/src/validate.rs`: add `module_request,` to `is_empty`'s destructuring and `&& module_request.is_none()` to its expression; change the arm to `"module_outside_usr" | "module_request" => &[Module],`; add `appl!(module_request, "module_request");`. In `sentinel/crates/sentinel-rules/src/compile.rs`, import `F_MODULE_REQUEST` and add to `add_flags`:

```rust
    if m.module_request == Some(true) {
        out[G_FLAGS] |= F_MODULE_REQUEST;
    }
```

- [x] **Step 4: The observer**

In `sentinel/crates/sentinel-ebpf/src/observe.rs`, add `MODULE_REQUEST` to the `sentinel_common::wire` import and `bpf_probe_read_kernel_str_bytes` to the `aya_ebpf::helpers` import, and add after `try_module`:

```rust
/// kernel_module_request(char *kmod_name, ret@1) (S5 §3.5): the kernel is
/// about to ask for a module. It runs in the context of the task whose
/// request caused it, so the event's uid is the requester's. Observe only.
#[lsm(hook = "kernel_module_request")]
pub fn module_request(ctx: LsmContext) -> i32 {
    let ret: i64 = unsafe { ctx.arg(1) };
    if ret != 0 {
        return ret as c_int;
    }
    unsafe { emit_module_request(ctx.arg(0)) };
    0
}

/// A Module event for an autoload request of `name` (a kernel string).
unsafe fn emit_module_request(name: *const u8) {
    let Some(mut e) = emit::reserve() else {
        return;
    };
    let p = e.as_mut_ptr();
    let Some(core) = facts_kern::fill_header(p, EventKind::Module as u8) else {
        e.discard(0);
        return;
    };
    facts_kern::set_uid_facts(p, core.uid);
    let mut i = 0;
    while i < 64 {
        (*p).payload.module.name[i] = 0;
        i += 1;
    }
    let buf = core::slice::from_raw_parts_mut((*p).payload.module.name.as_mut_ptr(), 64);
    let _ = bpf_probe_read_kernel_str_bytes(name, buf);
    (*p).payload.module.read_id = 0;
    (*p).payload.module.source = MODULE_REQUEST;
    (*p).hdr.facts[G_FLAGS] |= F_MODULE_REQUEST;
    (*p).hdr.matched_rule = crate::engine::evaluate_event(p).matched;
    e.submit(0);
}
```

- [x] **Step 5: Attach it, the rule, the detail**

In `sentinel/crates/sentineld/src/loader.rs`, add `("module_request", "kernel_module_request"),` to `LSM_PROGRAMS` right after `("module_data", "kernel_load_data"),` (`[(&str, &str); 40]`) and `"module_request",` to `PINNED_LINKS` right after `"module_data",` (`[&str; 48]`).

In `sentinel/crates/ebpf-loadtest/src/main.rs` `load`, after `attach_lsm(&mut bpf, &btf, "module_data", "kernel_load_data")?;` add `attach_lsm(&mut bpf, &btf, "module_request", "kernel_module_request")?;`.

In `manifest/sentinel/rules/default.toml`, add after `module-load`:

```toml

[[rule]]
id       = "module-autoload-user"
desc     = "A non-root process caused a kernel module autoload"
on       = "module"
severity = "medium"
action   = "alert"
match    = { module_request = true }
except   = { uid = [0] }
```

In `sentinel/crates/sentineld/src/resolve.rs`, in the `EventKind::Module` arm after the `outside_usr` line: `detail["module_request"] = facts.has(G_FLAGS, sentinel_common::facts::F_MODULE_REQUEST).into();`.

- [x] **Step 6: Run the tests, the scenarios and the suite**

Run: `cd sentinel && cargo test --workspace`
Expected: PASS — the default pack has 15 rules, 9 kernel and 6 user.

Run: `cd sentinel && for s in module_autoload_user module_sources; do cargo run -q -p xtask -- vmtest $s 2>&1 | cat > ../build/s5-3-t11-$s.log; grep -E 'ASSERT|PASS|autoload' ../build/s5-3-t11-$s.log; done`
Expected: `uid 1000 autoload: module-autoload-user (… alerts, source request, net-pf-*)`, `root autoload: no alert (…, the marker only)`, `module_autoload_user: PASS`; `module_sources` unchanged (a request carries `F_MODULE_REQUEST`, not `F_OUTSIDE_USR`, so `module-load` stays silent for it).

Run the gates. Expected: `61/61 scenarios passed`; `aios-cli` PASS.

- [x] **Step 7: README and commit**

Add to `sentinel/tests/vm/README.md` after the `module_sources` row:

```markdown
| `module_autoload_user` | With the default pack, `socket()` of families no module provides, run as uid 1000, raises `module-autoload-user` (source `request`, `net-pf-*`, process uid 1000); the same run as root raises nothing (a uid-1000 marker request adds exactly one). No critical alert. |
```

```bash
git add sentinel/crates/sentinel-common sentinel/crates/sentinel-ebpf sentinel/crates/sentinel-rules \
  sentinel/crates/sentineld sentinel/crates/ebpf-loadtest manifest/sentinel/rules/default.toml \
  sentinel/tests/vm/payloads/autoload.c sentinel/tests/vm/scenarios/module_autoload_user.sh sentinel/tests/vm/README.md
git commit -F - <<'MSG'
feat(sentinel): observe module autoload requests; module-autoload-user for non-root requesters (S5 §3.5)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 12: `ld-preload` narrowed — a preload or audit library outside `/usr`

**Files:**
- Modify: `sentinel/crates/sentineld/src/proc.rs` (`ld_libraries`, `ld_outside_usr` replace `environ_has_ld`; `RealProc::has_env_ld`)
- Modify: `sentinel/crates/sentinel-rules/src/model.rs` (the `env_ld` doc), `manifest/sentinel/rules/default.toml` (`ld-preload`'s `desc`)

s3-v2 3.2, fourth bullet; binding amendments 1 and 9. `env_ld` means: the environment makes the dynamic loader load a library from outside `/usr` — through `LD_PRELOAD` (space- or colon-separated) or `LD_AUDIT` (colon-separated), never `LD_LIBRARY_PATH` alone, which changes where a library is found, not what is loaded. A path counts when, resolved lexically, it is not under `/usr/`; a `$ORIGIN`-relative or relative name counts; a bare name is searched for, so it counts only when an `LD_LIBRARY_PATH` directory lies outside `/usr`. fakeroot (`LD_PRELOAD=libfakeroot.so` with `LD_LIBRARY_PATH=/usr/lib/libfakeroot`), gamemode (`libgamemodeauto.so.0`) and MangoHud (`/usr/$LIB/mangohud/…`) stay quiet. This lands on today's `/proc` read, before Task 14 makes the rule see every short-lived exec.

- [x] **Step 1: Write the failing tests**

In `sentinel/crates/sentineld/src/proc.rs` `tests`, replace `env_ld_is_set_by_either_variable` and `environ_has_ld_requires_the_variable_name_as_a_prefix` (with its comment) with:

```rust
    #[test]
    fn a_preload_or_audit_library_outside_usr_is_env_ld() {
        assert!(ld_outside_usr(b"PATH=/usr/bin\0LD_PRELOAD=/tmp/x.so\0"));
        assert!(ld_outside_usr(b"LD_AUDIT=/home/u/a.so\0"));
        assert!(ld_outside_usr(b"LD_PRELOAD=/usr/lib/a.so /tmp/b.so\0"), "the second");
        assert!(ld_outside_usr(b"LD_PRELOAD=/usr/lib/a.so:./b.so\0"), "relative");
        assert!(ld_outside_usr(b"LD_PRELOAD=$ORIGIN/x.so\0"));
        assert!(ld_outside_usr(b"LD_PRELOAD=/usr/../tmp/x.so\0"), "resolved lexically");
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
        assert!(!ld_outside_usr(b"LD_LIBRARY_PATH=/tmp\0"), "a search path alone loads nothing");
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
```

Run: `cd sentinel && cargo test -p sentineld proc::`
Expected: FAIL to compile — ``cannot find function `ld_outside_usr` ``, ``cannot find function `ld_libraries` ``.

- [x] **Step 2: The narrowing**

In `sentinel/crates/sentineld/src/proc.rs`, replace `environ_has_ld` (with its doc comment) with:

```rust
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
/// preload from `/usr`: quiet.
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
```

In `RealProc::has_env_ld`, replace `Some(raw) => environ_has_ld(environ_window(&raw, 4096)),` with `Some(raw) => ld_outside_usr(environ_window(&raw, 4096)),`, and change the doc of `ProcSource::has_env_ld` to `/// \`LD_PRELOAD\` or \`LD_AUDIT\` naming a library outside \`/usr\` (\`F_ENV_LD\`, S5 §3.2).`; change the doc of `environ_window` to name `ld_outside_usr` instead of `environ_has_ld`.

In `sentinel/crates/sentinel-rules/src/model.rs`, give `pub env_ld: Option<bool>,` the doc comment `/// The environment makes the loader load a library from outside \`/usr\` (\`LD_PRELOAD\`, \`LD_AUDIT\`; S5 §3.2). Read in user space.`.

In `manifest/sentinel/rules/default.toml`, change `ld-preload`'s `desc` to `desc     = "LD_PRELOAD or LD_AUDIT loading a library from outside /usr"`.

- [x] **Step 3: Run the tests and the suite**

Run: `cd sentinel && cargo test --workspace`
Expected: PASS.

Run the gates. Expected: `61/61 scenarios passed` — `daemon`'s `LD_PRELOAD=/nonexistent.so` is outside `/usr` and still raises `ld-preload`; `aios-cli` PASS.

- [x] **Step 4: Commit**

```bash
git add sentinel/crates/sentineld/src/proc.rs sentinel/crates/sentinel-rules/src/model.rs \
  manifest/sentinel/rules/default.toml
git commit -F - <<'MSG'
feat(sentineld): ld-preload means a preload or audit library outside /usr (S5 §3.2)

LD_PRELOAD and LD_AUDIT, never LD_LIBRARY_PATH alone; a library under /usr
(fakeroot, gamemode, MangoHud) is quiet. Narrowed before the exec-commit
event lets the rule see every short-lived exec.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 13: The exec-commit event in the kernel, on its own ring

**Files:**
- Modify: `sentinel/crates/sentinel-common/src/{wire.rs,event.rs,lib.rs}` (`ExecCommit`, `ENV_WINDOW`, `EventKind::ExecCommit`)
- Modify: `sentinel/crates/sentinel-ebpf/src/{maps.rs,emit.rs,facts_kern.rs,observe.rs,shim.rs}`, `c/{core.c,shim_types.h,vmlinux_min.h}`
- Modify: `sentinel/crates/sentineld/src/{loader.rs,resolve.rs}`
- Modify: `sentinel/crates/ebpf-loadtest/src/main.rs`, `sentinel/tests/vm/scenarios/exec.sh`, `sentinel/tests/vm/README.md`

s3-v2 3.2, first bullet; binding amendments 5 and 6. A `sched_process_exec` BTF tracepoint (`process_exec`) emits the exec-commit record — the one complete record of an exec that happened: the path `execve` was given, the image's `FileId`, the exec facts (memfd/deleted, `exe_on` slots, outside `/usr`, user-namespace filesystem; `exec_file_facts`, shared with `bprm_check_security`), the uid facts, argv (up to 256 B) and an environment window (up to 4 KiB), **each read clamped to `arg_end`/`env_end`** (a fixed read of a short environment runs past the stack top, fails, and zeroes the buffer — the Critic's `env -i LD_PRELOAD=x`), the full environment length, and the INET stdio bitmask (`F_STDIO_SOCKET` when any of fds 0–2 is one). Records go to `COMMITS` (4 MiB), a ring of their own; a full one counts `DROPS[1]`. It never decides anything. This task only emits: `bprm_check_security` still records every exec, and the daemon takes the ring in Task 14 (until then the ring fills and its drops are counted, unread); `ebpf-loadtest` prints the records.

**Risky steps:** the verifier, twice. `process_exec` is its own program with its own 512 bytes (the 4736-byte record lives in the ring, not on the stack); `read_user_window` masks the size into `1..=cap` so the verifier can bound it — if the load fails with `R2 min value is negative` or `unbounded memory access`, pass the size through `core::hint::black_box` before the call and re-check the mask. `try_exec` now holds a 40-byte `Option<ExecInfo>` through the walk: about 360 of 512 — if it fails with `combined stack size`, mark `exec_file_facts` `#[inline(never)]`. Ring sizing: 4 MiB is ≈ 880 commits; Task 14's scenario proves an exec storm drops commits, never `EVENTS` records, and prints the daemon's RSS with both rings touched, which Task 19 records.

- [x] **Step 1: Rewrite `exec.sh` so it fails**

Replace `sentinel/tests/vm/scenarios/exec.sh` with:

```sh
#!/bin/sh
# Runs inside the VM as root. The host filesystem is shared at identical
# absolute paths, so derive the sentinel dir from this script's location.
# A memfd exec matches exec-memfd, so its check record is reported; every exec
# that happens has its exec-commit record (S5 §3.2, its own ring), with argv
# read in the kernel and the environment read clamped to its end: a short
# environment is read whole.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"
CC=$(command -v cc || command -v clang)
"$CC" -o /tmp/memfd_run tests/vm/payloads/memfd_run.c
./target/debug/ebpf-loadtest load >/tmp/ev.jsonl 2>/tmp/ev.err &
LOADER=$!
wait_attached /tmp/ev.err
/tmp/memfd_run || true
/bin/true exec-commit-marker
env -i LD_PRELOAD=/nonexistent/x.so /bin/true exec-commit-short 2>/dev/null
sleep 1 # the loader's ring polls
kill -INT "$LOADER" 2>/dev/null || true
wait "$LOADER" || { echo "loader failed"; cat /tmp/ev.err; exit 1; }
cat /tmp/ev.jsonl
grep -F '"kind":0,' /tmp/ev.jsonl | grep -qF '"flags_memfd":true' \
    || { echo "ASSERT FAIL: no check record for the memfd exec"; exit 1; }
grep -F '"kind":13,' /tmp/ev.jsonl | grep -F '"argv":"/bin/true exec-commit-marker"' \
    | grep -F '"exe":"/bin/true"' | grep -qF '"flags_memfd":false' \
    || { echo "ASSERT FAIL: no exec-commit record for /bin/true with its argv"; exit 1; }
grep -F '"kind":13,' /tmp/ev.jsonl | grep -F 'exec-commit-short' \
    | grep -qF '"env_ld_preload":true' \
    || { echo "ASSERT FAIL: the short environment's LD_PRELOAD was not read"; exit 1; }
echo "exec: PASS"
```

Run: `cd sentinel && cargo run -q -p xtask -- vmtest exec 2>&1 | cat > ../build/s5-3-t13-red.log; grep -E 'ASSERT|PASS' ../build/s5-3-t13-red.log`
Expected: `ASSERT FAIL: no exec-commit record for /bin/true with its argv` (no kind-13 record exists).

- [x] **Step 2: Write the failing unit tests**

Append to the `tests` module of `sentinel/crates/sentinel-common/src/wire.rs`:

```rust
    #[test]
    fn the_exec_commit_record_is_4736_unpadded_bytes() {
        assert_eq!(size_of::<ExecCommit>(), 4736);
        assert_eq!(core::mem::offset_of!(ExecCommit, exe), 80);
        assert_eq!(core::mem::offset_of!(ExecCommit, env), 592);
        assert_eq!(core::mem::offset_of!(ExecCommit, exe_id), 4688);
        assert_eq!(core::mem::offset_of!(ExecCommit, env_total), 4720);
        assert_eq!(core::mem::offset_of!(ExecCommit, _pad), 4732);
        assert_eq!(ENV_WINDOW, 4096);
    }
```

Append to the `tests` module of `sentinel/crates/sentinel-common/src/event.rs`:

```rust
    #[test]
    fn the_exec_commit_kind_is_13() {
        assert_eq!(EventKind::ExecCommit as u8, 13);
        assert_eq!(EventKind::from_u8(13), Some(EventKind::ExecCommit));
    }
```

Append to the `tests` module of `sentinel/crates/sentineld/src/resolve.rs`:

```rust
    #[test]
    fn a_raw_event_claiming_to_be_a_commit_is_dropped() {
        let (t, src) = fixture();
        let ev = RawEvent {
            hdr: hdr(EventKind::ExecCommit, 200),
            payload: exec_payload(0),
        };
        assert!(Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).is_none());
    }
```

Append to the `tests` module of `sentinel/crates/sentineld/src/loader.rs`:

```rust
    #[test]
    fn the_exec_commit_event_has_its_own_program_and_ring() {
        assert!(OTHER_PROGRAMS.contains(&"process_exec"));
        assert!(PINNED_LINKS.contains(&"process_exec"));
        assert!(MAP_NAMES.contains(&"COMMITS"));
        // Not §1's trust-mark program, which keeps its hook.
        assert!(LSM_PROGRAMS
            .iter()
            .any(|(p, h)| *p == "exec_commit" && *h == "bprm_committed_creds"));
    }
```

and in `the_trust_maps_and_links_are_pinned` change `assert_eq!(MAP_NAMES.len(), 26);` to `27` and `assert_eq!(PINNED_LINKS.len(), 48);` to `49`.

Run: `cd sentinel && cargo test -p sentinel-common -p sentineld`
Expected: FAIL to compile — ``cannot find type `ExecCommit` ``, ``no variant `ExecCommit` ``.

- [x] **Step 3: The record and the kind**

In `sentinel/crates/sentinel-common/src/event.rs`, add after `Dns = 12,`:

```rust
    /// The exec-commit event (S5 §3.2): its own ring record, `wire::ExecCommit`,
    /// on the `COMMITS` ring. Rules say `on = "exec"`; user exec rules run on it.
    ExecCommit = 13,
```

and in `ALL` change `[EventKind; 13]` to `[EventKind; 14]` and append `EventKind::ExecCommit,`.

In `sentinel/crates/sentinel-common/src/wire.rs`, after `RawEvent`:

```rust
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
    /// The start of the environment block, NUL-separated, read no further
    /// than `env_end`.
    pub env: [u8; ENV_WINDOW],
    /// The image that runs (`bprm->file`: the interpreter, for a script).
    pub exe_id: FileId,
    pub exe_len: u16,
    pub argv_len: u16,
    pub env_len: u32,
    /// `env_end - env_start`: the whole environment. More than `env_len`
    /// means it did not fit the window.
    pub env_total: u64,
    /// Bit i set: fd i (0..=2) is an `AF_INET` or `AF_INET6` socket.
    pub stdio_inet: u32,
    pub _pad: u32,
}
```

In the compile-time block add `assert_copy::<ExecCommit>();`, `assert!(size_of::<ExecCommit>() == 4736);` and `assert!(size_of::<ExecCommit>() % 8 == 0);`. In `sentinel/crates/sentinel-common/src/lib.rs` add `ExecCommit, ENV_WINDOW` to the `pub use wire::{…}` list.

In `sentinel/crates/sentineld/src/resolve.rs`, add `EventKind::ExecCommit => "exec",` to `kind_name`, and to `from_raw`'s `match kind` add before `EventKind::Dns => {}`:

```rust
            // A commit is never a RawEvent: it comes off the COMMITS ring as
            // an `ExecCommit`. One claiming the kind here is forged.
            EventKind::ExecCommit => return None,
```

- [x] **Step 4: The C shims**

In `sentinel/crates/sentinel-ebpf/c/vmlinux_min.h`, replace `struct mm_struct { struct file *exe_file; };` with:

```c
/* S5 §1.2: the executable of PID 1. S5 §3.2: the new image's argument and
 * environment blocks. */
struct mm_struct { struct file *exe_file; unsigned long arg_start, arg_end, env_start, env_end; };
/* S5 §3.2: a task's fds 0-2. */
struct fdtable { unsigned int max_fds; struct file **fd; };
struct files_struct { struct fdtable *fdt; };
```

add `struct files_struct *files;` to `struct task_struct`, and `void *private_data;` to `struct file` (keep every member already there).

In `sentinel/crates/sentinel-ebpf/c/shim_types.h`, add before `#endif`:

```c
/* The new image's argument and environment block bounds (S5 §3.2). */
struct sentinel_exec_mm { unsigned long long arg_start, arg_end, env_start, env_end; };
#define SENTINEL_S_IFMT 0170000
#define SENTINEL_S_IFSOCK 0140000
```

Append to `sentinel/crates/sentinel-ebpf/c/core.c`:

```c
/* ---- the exec-commit event (S5 §3.2) ---- */

/* The argument and environment block bounds of a task's mm. At
 * sched_process_exec create_elf_tables has just set them for the new image. */
int shim_exec_mm(const void *task, struct sentinel_exec_mm *o)
{
	const struct task_struct *t = task;
	const struct mm_struct *mm = 0;
	int e = 0;

	if (BPF_CORE_READ_INTO(&mm, t, mm) || !mm)
		return -1;
	e |= BPF_CORE_READ_INTO(&o->arg_start, mm, arg_start);
	e |= BPF_CORE_READ_INTO(&o->arg_end, mm, arg_end);
	e |= BPF_CORE_READ_INTO(&o->env_start, mm, env_start);
	e |= BPF_CORE_READ_INTO(&o->env_end, mm, env_end);
	return e;
}

/* Bit i of *mask: fd i (0..2) of `task` is an AF_INET or AF_INET6 socket. A
 * socket file has S_IFSOCK in its inode mode and its struct socket in
 * private_data. AF_UNIX (journald's stream), netlink and the rest are not. */
int shim_stdio_inet(const void *task, unsigned int *mask)
{
	const struct task_struct *t = task;
	const struct files_struct *files = 0;
	const struct fdtable *fdt = 0;
	struct file **fd = 0;
	unsigned int max = 0;

	*mask = 0;
	if (BPF_CORE_READ_INTO(&files, t, files) || !files)
		return -1;
	if (BPF_CORE_READ_INTO(&fdt, files, fdt) || !fdt)
		return -1;
	if (BPF_CORE_READ_INTO(&max, fdt, max_fds) || BPF_CORE_READ_INTO(&fd, fdt, fd) || !fd)
		return -1;
	for (int i = 0; i < 3; i++) {
		const struct file *f = 0;
		const struct socket *so = 0;
		unsigned short mode = 0, fam = 0;

		if ((unsigned int)i >= max)
			break;
		if (bpf_probe_read_kernel(&f, sizeof(f), &fd[i]) || !f)
			continue;
		if (BPF_CORE_READ_INTO(&mode, f, f_inode, i_mode))
			continue;
		if ((mode & SENTINEL_S_IFMT) != SENTINEL_S_IFSOCK)
			continue;
		if (BPF_CORE_READ_INTO(&so, f, private_data) || !so)
			continue;
		if (BPF_CORE_READ_INTO(&fam, so, sk, __sk_common.skc_family))
			continue;
		if (fam == 2 || fam == 10)
			*mask |= 1u << i;
	}
	return 0;
}
```

In `sentinel/crates/sentinel-ebpf/src/shim.rs`, add:

```rust
/// The argument and environment block bounds of a task's mm (S5 §3.2).
#[repr(C)]
pub struct ExecMm {
    pub arg_start: u64,
    pub arg_end: u64,
    pub env_start: u64,
    pub env_end: u64,
}
```

the declarations `fn shim_exec_mm(task: *const c_void, out: *mut ExecMm) -> i32;` and `fn shim_stdio_inet(task: *const c_void, mask: *mut u32) -> i32;`, and:

```rust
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
```

- [x] **Step 5: The ring, the header, the shared exec facts**

In `sentinel/crates/sentinel-ebpf/src/maps.rs`:

```rust
/// The exec-commit ring's size (S5 §3.2): ≈ 880 records of 4736 bytes.
pub const COMMIT_RING_BYTES: u32 = 4 * 1024 * 1024;
```

after `EVENTS`:

```rust
/// The exec-commit events (S5 §3.2), on a ring of their own: an exec storm
/// fills this one, never EVENTS, whose kernel-rule and guard records stay.
#[map]
pub static COMMITS: RingBuf = RingBuf::with_byte_size(COMMIT_RING_BYTES, 0);
```

and change `DROPS` to two slots:

```rust
/// Records lost to a full ring: slot 0 `EVENTS`, slot 1 `COMMITS` (S5 §3.2).
#[map]
pub static DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(2, 0);
```

Replace `sentinel/crates/sentinel-ebpf/src/emit.rs` with:

```rust
use crate::maps::{COMMITS, DROPS, EVENTS};
use aya_ebpf::maps::ring_buf::RingBufEntry;
use sentinel_common::wire::{ExecCommit, RawEvent};

/// Count a record a full ring lost: slot 0 `EVENTS`, slot 1 `COMMITS`.
fn count_drop(slot: u32) {
    if let Some(d) = DROPS.get_ptr_mut(slot) {
        unsafe {
            *d += 1;
        }
    }
}

pub fn reserve() -> Option<RingBufEntry<RawEvent>> {
    let e = EVENTS.reserve::<RawEvent>(0);
    if e.is_none() {
        count_drop(0);
    }
    e
}

/// An exec-commit record on `COMMITS` (S5 §3.2).
pub fn reserve_commit() -> Option<RingBufEntry<ExecCommit>> {
    let e = COMMITS.reserve::<ExecCommit>(0);
    if e.is_none() {
        count_drop(1);
    }
    e
}
```

In `sentinel/crates/sentinel-ebpf/src/facts_kern.rs`, add `EventHeader` to the `sentinel_common::wire` import; change `fill_header_with`'s first parameter to `h: *mut EventHeader` and every `(*ev).hdr.` in its body to `(*h).`; make `fill_header` and `fill_header_for` pass `unsafe { core::ptr::addr_of_mut!((*ev).hdr) }`; and add after `fill_header`:

```rust
/// Fill any record's header from the current task (S5 §3.2: the exec
/// commit's is not inside a `RawEvent`).
pub fn fill_hdr(h: *mut EventHeader, kind: u8) -> Option<TaskCore> {
    let c = unsafe { shim::current_core()? };
    fill_header_with(h, kind, c, crate::engine::active_set())
}

/// The facts of the image an exec installs (S5 §3.1, §3.2), for the check
/// and the commit alike: memfd or deleted, outside `/usr`, a filesystem
/// mounted in a user namespace, and the `exe_on` slots of `set` its
/// filesystem fills. Returns whether it is on `/usr`.
#[inline(always)]
pub fn exec_file_facts(f: &mut Facts, set: u32, i: &shim::ExecInfo) -> bool {
    if i.is_memfd != 0 {
        f.0[G_FLAGS] |= F_MEMFD;
    } else if i.nlink == 0 {
        f.0[G_FLAGS] |= F_DELETED;
    }
    let usr = crate::engine::on_usr(&i.fs, i.mnt_id);
    if !usr {
        f.0[G_FLAGS] |= F_OUTSIDE_USR;
    }
    if i.userns != 0 {
        f.0[G_FLAGS] |= F_USERNS_FS;
    }
    if let Some(bit) = unsafe {
        crate::maps::FILESYSTEMS.get(&sentinel_common::rule::fs_key(set, i.fs))
    } {
        f.0[G_MOUNT] |= *bit;
    }
    usr
}
```

In `sentinel/crates/sentinel-ebpf/src/observe.rs` `try_exec`, replace everything from `let (have, fs, mnt_id, memfd, deleted, userns) = match shim::exec_info(bprm) {` through the closing brace of `if have { … }` with (behaviour unchanged; the facts move into the shared helper):

```rust
    let info = shim::exec_info(bprm);
    let (fs, mnt_id) = match &info {
        Some(i) => (i.fs, i.mnt_id),
        None => (FsId::NONE, 0),
    };
    let usr = info.is_some() && crate::engine::on_usr(&fs, mnt_id);
    // S5 §2.1: PID 1 running systemd-shutdown is exempt -- the exitrd's
    // shutdown must run however long ago the daemon stopped. PID 1 as the
    // manager is not, nor anything else running that file.
    if info.is_some()
        && crate::engine::lockdown_active()
        && !usr
        && !crate::guard::pid1_shutting_down()
    {
        crate::engine::count_lockdown(1);
        if let Some(mut e) = emit::reserve() {
            let p = e.as_mut_ptr();
            match facts_kern::fill_header(p, EventKind::Exec as u8) {
                Some(core) => {
                    facts_kern::set_uid_facts(p, core.uid);
                    exec_payload(p, bprm, mnt_id, fs);
                    (*p).hdr.kverdict = KVerdict::Denied as u8;
                    e.submit(0);
                }
                None => e.discard(0),
            }
        }
        return Err(-1);
    }
    let mut j = facts_kern::judge();
    if let Some(i) = &info {
        facts_kern::exec_file_facts(&mut j.facts, j.set, i);
    }
```

and add after `exec_payload`:

```rust
/// sched_process_exec(p, old_pid, bprm) (S5 §3.2): the exec-commit event,
/// the one complete record of an exec that happened -- past the point of no
/// return, after create_elf_tables, in the new image's context. An exec that
/// failed never gets here; a script gets here once. Observe only.
#[btf_tracepoint(function = "sched_process_exec")]
pub fn process_exec(ctx: BtfTracePointContext) -> i32 {
    unsafe { try_process_exec(ctx.arg(0), ctx.arg(2)) };
    0
}

/// Copy `[start, end)` of user memory into `dst`: at most `cap` bytes (a
/// power of two) and never past `end` (S5 §3.2: a fixed read of a short
/// environment runs past the stack top, fails, and zeroes the buffer). The
/// bytes copied; 0 when the range is empty or unreadable. The mask keeps the
/// size provably in 1..=cap for the verifier.
#[inline(always)]
unsafe fn read_user_window(dst: *mut u8, cap: u64, start: u64, end: u64) -> u64 {
    if end <= start {
        return 0;
    }
    let n = if end - start > cap { cap } else { end - start };
    let size = ((n - 1) & (cap - 1)) + 1;
    if aya_ebpf::helpers::generated::bpf_probe_read_user(
        dst as *mut c_void,
        size as u32,
        start as *const c_void,
    ) == 0
    {
        size
    } else {
        0
    }
}

/// The exec-commit record of the current task, which `bprm` just became.
unsafe fn try_process_exec(task: *const c_void, bprm: *const c_void) {
    let Some(mut e) = emit::reserve_commit() else {
        return;
    };
    let c = e.as_mut_ptr();
    let h = core::ptr::addr_of_mut!((*c).hdr);
    let Some(core) = facts_kern::fill_hdr(h, EventKind::ExecCommit as u8) else {
        e.discard(0);
        return;
    };
    // The header's facts, in place: `Facts` wraps the group array
    // (`facts_kern::set_uid_facts` asserts the layout).
    let f = &mut *(core::ptr::addr_of_mut!((*h).facts) as *mut Facts);
    let set = (*h).set as u32;
    facts_kern::uid_facts(f, set, core.uid);
    (*c).exe_len = shim::exec_path(
        bprm,
        (*c).exe.as_mut_ptr(),
        sentinel_common::wire::EXE_LEN as i32,
    );
    (*c).exe_id = shim::exec_file_id(bprm).unwrap_or(FileId::NONE);
    if let Some(i) = shim::exec_info(bprm) {
        facts_kern::exec_file_facts(f, set, &i);
    }
    (*c).argv_len = 0;
    (*c).env_len = 0;
    (*c).env_total = 0;
    if let Some(mm) = shim::exec_mm(task) {
        (*c).argv_len = read_user_window(
            (*c).argv.as_mut_ptr(),
            sentinel_common::wire::ARGV_LEN as u64,
            mm.arg_start,
            mm.arg_end,
        ) as u16;
        (*c).env_len = read_user_window(
            (*c).env.as_mut_ptr(),
            sentinel_common::wire::ENV_WINDOW as u64,
            mm.env_start,
            mm.env_end,
        ) as u32;
        (*c).env_total = mm.env_end.saturating_sub(mm.env_start);
    }
    (*c).stdio_inet = shim::stdio_inet(task);
    if (*c).stdio_inet != 0 {
        f.0[G_FLAGS] |= F_STDIO_SOCKET;
    }
    (*c)._pad = 0;
    e.submit(0);
}
```

and add `FileId` to the `sentinel_common::wire` import (`Facts` comes with `sentinel_common::facts::*`); remove `use sentinel_common::rule::fs_key;`, which only `exec_file_facts` uses now.

- [x] **Step 6: Load, attach, pin, and the loader's ring handle**

In `sentinel/crates/sentineld/src/loader.rs`:

- `MAP_NAMES`: append `"COMMITS",` (`[&str; 27]`).
- `OTHER_PROGRAMS`: append `"process_exec"` (`[&str; 10]`); its doc becomes `/// The non-LSM programs: three BTF tracepoints, the fentry/fexit programs of \`TRACING_PROGRAMS\`, one tracepoint.`
- `PINNED_LINKS`: add `"process_exec",` after `"exit",` (`[&str; 49]`).
- In `first_start`'s loop `for (name, tp) in [("fork", "sched_process_fork"), ("exit", "sched_process_exit")]`, add `("process_exec", "sched_process_exec"),`.
- Rename `take_events` to `take_ring_map(bpf: &mut aya::Ebpf, name: &str)` with every `"EVENTS"` inside it replaced by `name` (its messages `format!("{name}: …")`), and in both `restart` and `first_start` replace `let (ring, events) = take_events(&mut bpf)?;` with:

```rust
        let (ring, events) = take_ring_map(&mut bpf, "EVENTS")?;
        let (commits_ring, commits) = take_ring_map(&mut bpf, "COMMITS")?;
```

- In `RealKernel`, add after `events`:

```rust
    /// The exec-commit ring (S5 §3.2), until the drain takes it, and a
    /// second handle on it, for a re-pin and the guard.
    pub commits_ring: Option<aya::maps::RingBuf<aya::maps::MapData>>,
    commits: aya::maps::MapData,
```

  and `commits_ring: Some(commits_ring), commits,` to both `RealKernel { … }` literals; add after `take_ring`:

```rust
    /// The exec-commit ring, for the drain (S5 §3.2).
    pub fn take_commits(&mut self) -> Option<aya::maps::RingBuf<aya::maps::MapData>> {
        self.commits_ring.take()
    }
```

- In `pin_all`, replace the `EVENTS` block with:

```rust
        for (name, data) in [("EVENTS", &self.events), ("COMMITS", &self.commits)] {
            let path = map_pin_path(name);
            if !path.exists() {
                data.pin(&path)
                    .map_err(|e| KernelError(format!("cannot pin map {name}: {}", chain(&e))))?;
            }
        }
```

- In `guard_own_objects`, replace the `maps.push(if name == "EVENTS" { … } else { … });` expression with:

```rust
            let held = match name {
                "EVENTS" => Some(&self.events),
                "COMMITS" => Some(&self.commits),
                _ => None,
            };
            maps.push(match held {
                Some(d) => d
                    .info()
                    .map_err(|e| KernelError(format!("map {name}: {}", chain(&e))))?
                    .id(),
                None => map_id(&self.bpf, name)?,
            });
```

- [x] **Step 7: `ebpf-loadtest` prints both rings**

In `sentinel/crates/ebpf-loadtest/src/main.rs`:

- `MAP_NAMES`: append `"COMMITS",`.
- After `attach_btf_tp(&mut bpf, &btf, "exit", "sched_process_exit")?;` add `attach_btf_tp(&mut bpf, &btf, "process_exec", "sched_process_exec")?;`.
- After `let mut ring = …("EVENTS")…;` add:

```rust
    let mut commits = aya::maps::RingBuf::try_from(
        bpf.take_map("COMMITS")
            .ok_or_else(|| anyhow::anyhow!("COMMITS missing"))?,
    )?;
```

- In `event_json`, delete `let facts = h.facts.map(|f| f.to_string()).join(",");`, drop `F_DELETED` and `F_MEMFD` from its `use sentinel_common::facts::{…}` line, and replace the final `format!("{{\"kind\":{},…}}", …)` with `header_json(h, &proc_json)`; add:

```rust
/// The header fields every JSON line carries, then `extra` (`,"k":v…`).
fn header_json(h: &sentinel_common::wire::EventHeader, extra: &str) -> String {
    use sentinel_common::facts::{F_DELETED, F_MEMFD, G_FLAGS};
    let facts = h.facts.map(|f| f.to_string()).join(",");
    let flags = h.facts[G_FLAGS];
    format!(
        "{{\"kind\":{},\"pid\":{},\"tid\":{},\"ppid\":{},\"uid\":{},\"euid\":{},\"cgroup\":{},\"ts_ns\":{},\"matched_rule\":{},\"kverdict\":{},\"guard\":{},\"facts\":[{}],\"flags_memfd\":{},\"flags_deleted\":{}{}}}",
        h.kind,
        h.pid,
        h.tid,
        h.ppid,
        h.uid,
        h.euid,
        h.cgroup_id,
        h.ts_ns,
        h.matched_rule,
        h.kverdict,
        h.guard,
        facts,
        flags & F_MEMFD != 0,
        flags & F_DELETED != 0,
        extra,
    )
}

/// One exec-commit record as a JSON line (S5 §3.2).
fn commit_json(c: &sentinel_common::wire::ExecCommit) -> String {
    use sentinel_common::facts::{F_STDIO_SOCKET, G_FLAGS};
    let text = |b: &[u8]| {
        String::from_utf8_lossy(b)
            .replace('\0', " ")
            .replace(['"', '\\'], "?")
            .trim_end()
            .to_string()
    };
    let exe = text(&c.exe[..(c.exe_len as usize).min(c.exe.len())]);
    let argv = text(&c.argv[..(c.argv_len as usize).min(c.argv.len())]);
    let env = &c.env[..(c.env_len as usize).min(c.env.len())];
    let has = |name: &[u8]| env.split(|b| *b == 0).any(|e| e.starts_with(name));
    header_json(
        &c.hdr,
        &format!(
            ",\"exe\":\"{}\",\"argv\":\"{}\",\"fs\":\"{}:{}:{}\",\"ino\":{},\"env_len\":{},\"env_total\":{},\"env_ld_preload\":{},\"env_ld_audit\":{},\"stdio_inet\":{},\"flags_stdio_socket\":{}",
            exe,
            argv,
            c.exe_id.kind,
            c.exe_id.dev,
            c.exe_id.id,
            c.exe_id.ino,
            c.env_len,
            c.env_total,
            has(b"LD_PRELOAD="),
            has(b"LD_AUDIT="),
            c.stdio_inet,
            c.hdr.facts[G_FLAGS] & F_STDIO_SOCKET != 0
        ),
    )
}
```

- In the streaming loop, after the `while let Some(item) = ring.next() { … }` loop add:

```rust
        // The exec commits, a ring of their own (S5 §3.2).
        while let Some(item) = commits.next() {
            if item.len() < core::mem::size_of::<sentinel_common::wire::ExecCommit>() {
                continue;
            }
            // SAFETY: length checked above; ExecCommit is repr(C) POD and
            // the ring item is not necessarily aligned.
            let c = unsafe {
                core::ptr::read_unaligned(item.as_ptr() as *const sentinel_common::wire::ExecCommit)
            };
            writeln!(out, "{}", commit_json(&c))?;
        }
```

- [x] **Step 8: Run the tests, the scenario and the suite**

Run: `cd sentinel && cargo test --workspace`
Expected: PASS (the object builds; `the_exec_commit_event_has_its_own_program_and_ring` passes).

Run: `cd sentinel && cargo run -q -p xtask -- vmtest exec 2>&1 | cat > ../build/s5-3-t13.log; grep -E 'ASSERT|PASS|"kind":13' ../build/s5-3-t13.log | head`
Expected: kind-13 lines with `"exe":"/bin/true"`, `"argv":"/bin/true exec-commit-marker"`, and one for `exec-commit-short` with `"env_ld_preload":true` and an `env_len` equal to its `env_total`; `exec: PASS`. A verifier error on `process_exec` is the risky step above.

Run the gates. Expected: `61/61 scenarios passed` (`maps` finds `COMMITS`; `selftest` loads the program).

- [x] **Step 9: README and commit**

In `sentinel/tests/vm/README.md`, replace the `exec` row with:

```markdown
| `exec` | A memfd exec's check record (it matches `exec-memfd`) carries `flags_memfd` true; `/bin/true`'s exec-commit record (kind 13, on the `COMMITS` ring) carries its path, its argv read in the kernel and `flags_memfd` false, and a short environment (`env -i LD_PRELOAD=…`) is read whole: the read stops at its end. |
```

```bash
git add sentinel/crates/sentinel-common sentinel/crates/sentinel-ebpf sentinel/crates/sentineld \
  sentinel/crates/ebpf-loadtest sentinel/tests/vm/scenarios/exec.sh sentinel/tests/vm/README.md
git commit -F - <<'MSG'
feat(sentinel-ebpf): the exec-commit event at sched_process_exec, on its own ring (S5 §3.2)

argv and an environment window read from the new mm, each clamped to its
end, the full environment length, the image's FileId and facts, and the
INET stdio fds computed in the kernel, on COMMITS (4 MiB; drops in
DROPS[1]). The daemon takes the ring in the next change.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 14: User exec rules run on the commit; the check records only kernel hits — `exec_commit`, `stdio_socket_kernel`

**Files:**
- Create: `sentinel/tests/vm/payloads/{stdio_exec,exec_chain}.c`, `sentinel/tests/vm/scenarios/{exec_commit,stdio_socket_kernel}.sh`
- Modify: `sentinel/crates/sentinel-ebpf/src/observe.rs` (`try_exec` records only kernel hits)
- Modify: `sentinel/crates/sentineld/src/{lib.rs,main.rs,daemon.rs,resolve.rs,table.rs,proc.rs,engine.rs,action.rs,kernel.rs,loader.rs}`
- Modify: `sentinel/tests/vm/scenarios/daemon.sh` (comment), `sentinel/tests/vm/README.md`

s3-v2 3.2, second and third bullets. The drain takes `COMMITS` too — `EVENTS` first in every batch — and the daemon resolves each commit (`Resolved::from_commit`: the record's path, canonicalised, and argv; `env_ld` = Task 12's `ld_outside_usr` over the window; `env_truncated` when `env_total > env_len`; `stdio_socket` the kernel's fact), updates the table from it (`Table::on_commit`: `/proc` for the parent, uid, unit and cgroup, and a process already gone keeps its fork entry) and runs the user exec rules on it, once per exec. `bprm_check_security` records only a kernel hit — a deny, a would-deny or an alert match — as every hook that can deny does since §2.5, and stops changing the table (an exec that fails after the check never commits). The racy `/proc` reads of the environment and of fds 0–2 go. A commit lost to a full `COMMITS` is a `sensor-overflow` naming that ring.

**Risky steps:** the VM suite. Every scenario with a user exec rule (`exe_path`, `daemon`, `freeze`, `quarantine*`, `sigterm_final`, `restart_snapshot`, `apply_generation`, `live_config`) now depends on the commit path; run `vmtest all` before the commit and read any failure as a commit-path bug, not a test to loosen. The storm half of `exec_commit` fills `COMMITS` on purpose with no daemon running (as `ring_full` fills `EVENTS`) so the drops are certain.

- [x] **Step 1: Write the payloads and the failing scenarios**

Create `sentinel/tests/vm/payloads/stdio_exec.c`:

```c
/* stdio_exec: run PROGRAM with fds 0-2 on a socket (S5 §3.2).
 *   stdio_exec tcp|tcp6|unix PROGRAM [ARGS...]
 * tcp, tcp6: a connected loopback TCP socket (the listener is this process's
 * own, left open and never accepted); unix: one end of an AF_UNIX socketpair,
 * like journald's stream. Exit 2 on a setup error. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int tcp_client(int family)
{
	struct sockaddr_storage ss;
	socklen_t len;
	int l = socket(family, SOCK_STREAM, 0), c = socket(family, SOCK_STREAM, 0);

	if (l < 0 || c < 0)
		return -1;
	memset(&ss, 0, sizeof(ss));
	if (family == AF_INET) {
		struct sockaddr_in *a = (struct sockaddr_in *)&ss;

		a->sin_family = AF_INET;
		a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		len = sizeof(*a);
	} else {
		struct sockaddr_in6 *a = (struct sockaddr_in6 *)&ss;

		a->sin6_family = AF_INET6;
		a->sin6_addr = in6addr_loopback;
		len = sizeof(*a);
	}
	if (bind(l, (struct sockaddr *)&ss, len) || listen(l, 1) ||
	    getsockname(l, (struct sockaddr *)&ss, &len) || connect(c, (struct sockaddr *)&ss, len))
		return -1;
	return c;
}

int main(int argc, char **argv)
{
	int s = -1, sv[2];

	if (argc < 3) {
		fprintf(stderr, "usage: stdio_exec tcp|tcp6|unix PROGRAM [ARGS...]\n");
		return 2;
	}
	if (!strcmp(argv[1], "tcp"))
		s = tcp_client(AF_INET);
	else if (!strcmp(argv[1], "tcp6"))
		s = tcp_client(AF_INET6);
	else if (!strcmp(argv[1], "unix") && !socketpair(AF_UNIX, SOCK_STREAM, 0, sv))
		s = sv[0];
	if (s < 0) {
		perror("socket setup");
		return 2;
	}
	for (int fd = 0; fd < 3; fd++)
		if (dup2(s, fd) < 0)
			return 2;
	execv(argv[2], argv + 2);
	return 2;
}
```

Create `sentinel/tests/vm/payloads/exec_chain.c`:

```c
/* exec_chain N: exec itself N more times through /proc/self/exe, with no
 * fork in between -- one exec-commit record per exec and nothing on the
 * event ring (S5 §3.2: a storm of commits). */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	long n = argc > 1 ? atol(argv[1]) : 0;
	char next[32];

	if (n <= 0)
		return 0;
	snprintf(next, sizeof(next), "%ld", n - 1);
	execl("/proc/self/exe", "exec_chain", next, (char *)0);
	perror("execl");
	return 1;
}
```

Create `sentinel/tests/vm/scenarios/exec_commit.sh`:

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §3.2: one exec-commit event per exec, read
# in the kernel at sched_process_exec, carries argv and an environment
# window clamped to its end; user exec rules run on it.
#   1. A /usr/bin/true that has exited before the daemon reads its record is
#      named with its argv (the old code read /proc at drain time).
#   2. LD_PRELOAD and LD_AUDIT, each in a two-entry environment (env -i: the
#      Critic's short environment), raise ld-preload; a library under /usr,
#      and LD_LIBRARY_PATH alone, do not (S5 §3.2's narrowing).
#   3. An environment padded past the window reports env_truncated and hides
#      what follows the padding (the documented limit).
#   4. A storm of commits with no daemon running fills COMMITS: the commits
#      are dropped and counted, and every kernel-rule refusal made meanwhile
#      is still on EVENTS for the restarted daemon.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/ecm
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts
cat >$D/rules/ecm.toml <<'TOML'
[[rule]]
id       = "ld-preload"
desc     = "LD_PRELOAD or LD_AUDIT loading a library from outside /usr"
on       = "exec"
severity = "medium"
action   = "alert"
match    = { env_ld = true }

[[rule]]
id       = "commit-marker"
desc     = "a marked /usr/bin/true"
on       = "exec"
severity = "low"
action   = "alert"
match    = { exe = ["/usr/bin/true"], argv = ["*ecm-*"] }

[[rule]]
id       = "deny-shm"
desc     = "no exec from /dev/shm"
on       = "exec"
severity = "low"
action   = "deny"
match    = { exe_on = ["/dev/shm"] }
TOML
printf 'lockdown_after = "30s"\n' >$D/sentinel.toml
CC=$(command -v cc || command -v clang)
"$CC" -O2 -o $D/exec_chain tests/vm/payloads/exec_chain.c
cp /bin/true /dev/shm/ecm-t

start() {
    ./target/debug/sentineld --no-selfguard --config $D/sentinel.toml --rules $D/rules \
        --alerts $D/alerts --socket $D/sock --state $D/state >$D/out 2>$D/err &
    DAEMON=$!
    wait_ready $D/err
}
# event RULE MARKER KEY: the event field KEY of the newest RULE alert whose
# argv holds MARKER, as JSON ("none" when there is no such alert).
event() {
    timeout 20 $CLI alerts --json >$D/a.json 2>&1 || {
        echo "ASSERT FAIL: alerts failed"; cat $D/a.json; exit 1; }
    python3 - "$1" "$2" "$3" $D/a.json <<'PY'
import json, sys
rule, marker, key, path = sys.argv[1:5]
hits = [a for a in json.load(open(path))
        if a["rule"] == rule and marker in a["event"].get("argv", "")]
print(json.dumps(hits[-1]["event"].get(key)) if hits else "none")
PY
}
expect() { # expect WANT DESC GOT
    [ "$3" = "$1" ] || { echo "ASSERT FAIL: $2: got $3, want $1"; cat $D/a.json; exit 1; }
    echo "$2: $3"
}
# settle MARKER: wait until the commit-marker alert for MARKER is in.
settle() {
    i=0
    until [ "$(event commit-marker "$1" argv)" != none ]; do
        i=$((i + 1))
        [ "$i" -le 50 ] || { echo "ASSERT FAIL: no commit-marker alert for $1"; cat $D/a.json; exit 1; }
        sleep 0.2
    done
}

start
# 1.
/usr/bin/true ecm-argv-1
settle ecm-argv-1
expect '"/usr/bin/true ecm-argv-1"' "argv of an exited /usr/bin/true" "$(event commit-marker ecm-argv-1 argv)"

# 2. (Each ends with a marker exec, so the drain has passed it.)
env -i LD_PRELOAD=/nonexistent/ecm.so /usr/bin/true ecm-preload 2>/dev/null
env -i LD_AUDIT=/nonexistent/ecm.so /usr/bin/true ecm-audit 2>/dev/null
env -i LD_PRELOAD=/usr/lib/libc.so.6 /usr/bin/true ecm-usr 2>/dev/null
env -i LD_LIBRARY_PATH=/tmp /usr/bin/true ecm-llp
settle ecm-llp
expect true "LD_PRELOAD outside /usr raises ld-preload" "$(event ld-preload ecm-preload env_ld)"
expect true "LD_AUDIT outside /usr raises ld-preload" "$(event ld-preload ecm-audit env_ld)"
expect none "a preload under /usr is quiet" "$(event ld-preload ecm-usr env_ld)"
expect none "LD_LIBRARY_PATH alone is quiet" "$(event ld-preload ecm-llp env_ld)"

# 3. 5000 bytes of padding first: the window ends inside it.
PAD=$(head -c 5000 /dev/zero | tr '\0' A)
env -i "PAD=$PAD" LD_PRELOAD=/nonexistent/ecm.so /usr/bin/true ecm-padded 2>/dev/null
settle ecm-padded
expect true "a padded environment is env_truncated" "$(event commit-marker ecm-padded env_truncated)"
expect false "the variable past the window is not seen" "$(event commit-marker ecm-padded env_ld)"
expect none "no ld-preload for the padded exec" "$(event ld-preload ecm-padded env_ld)"

# 4. The storm, with no daemon: 5000 chained execs fill COMMITS; 50
#    refused execs from /dev/shm in the meantime put 50 records on EVENTS.
kill -9 "$DAEMON"
wait "$DAEMON" 2>/dev/null || true
$D/exec_chain 5000 &
CHAIN=$!
n=0
while [ "$n" -lt 50 ]; do
    /dev/shm/ecm-t 2>/dev/null && { echo "ASSERT FAIL: an exec from /dev/shm ran"; exit 1; }
    n=$((n + 1))
done
wait "$CHAIN"
echo "storm: 5000 chained execs, 50 refused execs from /dev/shm"
start
# The restart drains EVENTS, and its drop check (every ~4 s) reports COMMITS.
i=0
while :; do
    timeout 20 $CLI alerts --json >$D/a.json 2>&1 || true
    d=$(grep -c '"rule": "deny-shm"' $D/a.json || true)
    if [ "${d:-0}" -ge 50 ] && grep -q '"ring": "commits"' $D/a.json; then
        break
    fi
    i=$((i + 1))
    [ "$i" -le 100 ] || {
        echo "ASSERT FAIL: after the storm: ${d:-0} deny-shm alerts, $(grep -c '"ring": "commits"' $D/a.json || true) commits overflow"
        exit 1
    }
    sleep 0.2
done
[ "$d" -eq 50 ] || { echo "ASSERT FAIL: $d deny-shm alerts, want 50"; exit 1; }
if grep -q '"ring": "events"' $D/a.json; then
    echo "ASSERT FAIL: EVENTS overflowed during a commit storm"; exit 1
fi
echo "after the storm: 50 deny-shm alerts, COMMITS overflowed, EVENTS did not"
# Both rings are touched now: the figure S5 §3.9 records (debug build).
echo "sentineld VmRSS after the storm: $(awk '/^VmRSS/ {print $2, $3}' /proc/$DAEMON/status)"
expect_criticals $D/a.json "unclean-restart 1" "unguarded-start 2"
echo "exec_commit: PASS"
```

Create `sentinel/tests/vm/scenarios/stdio_socket_kernel.sh`:

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §3.2: stdio_socket is computed in the kernel
# at exec commit (fds 0-2 that are INET/INET6 sockets), so a program that
# exits at once is caught; AF_UNIX (journald's stream) is no network socket.
# The old code read /proc/<pid>/fd and /proc/<pid>/net/* at drain time: for
# a short-lived process there was nothing left to read.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/ssk
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts
cat >$D/rules/ssk.toml <<'TOML'
[[rule]]
id       = "stdio-net"
desc     = "a program with its stdio on a network socket"
on       = "exec"
severity = "low"
action   = "alert"
match    = { stdio_socket = true }

[[rule]]
id       = "ssk-marker"
desc     = "the marker exec"
on       = "exec"
severity = "low"
action   = "alert"
match    = { exe = ["/usr/bin/true"], argv = ["*ssk-done*"] }
TOML
CC=$(command -v cc || command -v clang)
"$CC" -O2 -o $D/stdio_exec tests/vm/payloads/stdio_exec.c

./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state >$D/out 2>$D/err &
wait_ready $D/err

event() { # event MARKER KEY: field KEY of the newest stdio-net alert for MARKER
    python3 - "$1" "$2" $D/a.json <<'PY'
import json, sys
marker, key, path = sys.argv[1:4]
hits = [a for a in json.load(open(path))
        if a["rule"] == "stdio-net" and marker in a["event"].get("argv", "")]
print(json.dumps(hits[-1]["event"].get(key)) if hits else "none")
PY
}
expect() { # expect WANT DESC GOT
    [ "$3" = "$1" ] || { echo "ASSERT FAIL: $2: got $3, want $1"; cat $D/a.json; exit 1; }
    echo "$2: $3"
}

$D/stdio_exec tcp /usr/bin/true ssk-v4
$D/stdio_exec tcp6 /usr/bin/true ssk-v6
$D/stdio_exec unix /usr/bin/true ssk-unix
/usr/bin/true ssk-done
i=0
until timeout 20 $CLI alerts --json >$D/a.json 2>&1 && grep -q '"rule": "ssk-marker"' $D/a.json; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: the marker never arrived"; cat $D/a.json; exit 1; }
    sleep 0.2
done
expect "[0, 1, 2]" "an exited program with stdio on TCP" "$(event ssk-v4 stdio_inet_fds)"
expect "[0, 1, 2]" "an exited program with stdio on TCP6" "$(event ssk-v6 stdio_inet_fds)"
expect none "stdio on an AF_UNIX socket" "$(event ssk-unix stdio_inet_fds)"
expect_criticals $D/a.json
echo "stdio_socket_kernel: PASS"
```

Run: `cd sentinel && for s in exec_commit stdio_socket_kernel; do cargo run -q -p xtask -- vmtest $s 2>&1 | cat > ../build/s5-3-t14-red-$s.log; grep -E 'ASSERT|PASS' ../build/s5-3-t14-red-$s.log; done`
Expected: `ASSERT FAIL: no commit-marker alert for ecm-argv-1` (the argv the old path reads from `/proc` at drain time is the exited process's fork image's) and `ASSERT FAIL: an exited program with stdio on TCP: got none, want [0, 1, 2]`.

- [x] **Step 2: Write the failing unit tests**

In `sentinel/crates/sentineld/src/table.rs` `tests`, replace `exec_replaces_the_image_of_an_existing_pid` with the four tests below, and in `exec_relinks_a_pid_under_its_real_parent` replace `t.on_exec(201, &src);` with `t.on_commit(201, 200, &src, None, "");` (renaming it `a_commit_relinks_a_pid_under_its_real_parent`):

```rust
    #[test]
    fn a_commit_replaces_the_image_of_an_existing_pid() {
        let (mut t, mut src) = seeded();
        src.add(p(200, 100, "/usr/bin/python3"));
        t.on_commit(200, 100, &src, None, "");
        assert_eq!(t.get(200).unwrap().exe, "/usr/bin/python3");
    }

    #[test]
    fn the_commit_events_image_and_argv_win_over_proc() {
        let (mut t, src) = seeded();
        t.on_commit(200, 100, &src, Some("/usr/bin/true"), "/usr/bin/true x");
        let p = t.get(200).unwrap();
        assert_eq!(p.exe, "/usr/bin/true");
        assert_eq!(p.argv, "/usr/bin/true x");
    }

    #[test]
    fn a_process_gone_from_proc_keeps_its_fork_entry() {
        let (mut t, src) = seeded();
        t.on_fork(200, 201); // 201 has no /proc entry
        t.on_commit(201, 200, &src, Some("/usr/bin/true"), "/usr/bin/true");
        let p = t.get(201).unwrap();
        assert_eq!(p.ppid, 200);
        assert_eq!(p.exe, "/usr/bin/true");
    }

    #[test]
    fn a_commit_of_an_unknown_pid_takes_the_events_parent() {
        let (mut t, src) = seeded();
        t.on_commit(4242, 200, &src, Some("/usr/bin/true"), "");
        assert_eq!(t.get(4242).unwrap().ppid, 200);
    }
```

(`seeded()` and `p()` are the module's existing helpers; read their pids before running — if `seeded()` names other ones, use its parent of 200.)

In `sentinel/crates/sentineld/src/resolve.rs` `tests`, delete `exec_adds_the_user_space_facts`; in `non_exec_kinds_do_not_pay_for_the_proc_fact_reads` delete `src.env_ld.insert(200);` and change `let (t, mut src) = fixture();` to `let (t, src) = fixture();`; and append:

```rust
    #[test]
    fn a_commit_carries_argv_and_the_environment_facts() {
        let (t, src) = fixture();
        let mut c = test_commit(200, "/usr/bin/true", b"PATH=/usr/bin\0LD_AUDIT=/tmp/a.so\0", true);
        let argv = b"/usr/bin/true\0-x\0";
        c.argv[..argv.len()].copy_from_slice(argv);
        c.argv_len = argv.len() as u16;
        let r = Resolved::from_commit(&c, &t, &src);
        assert_eq!(r.kind, EventKind::Exec);
        assert!(r.commit);
        assert_eq!(r.matched_rule, -1);
        assert_eq!(r.exe, "/usr/bin/true");
        assert_eq!(r.argv, "/usr/bin/true -x");
        assert!(r.facts.has(G_FLAGS, F_ENV_LD), "LD_AUDIT outside /usr counts");
        assert!(r.facts.has(G_FLAGS, F_STDIO_SOCKET));
        assert_eq!(r.detail["commit"], true);
        assert_eq!(r.detail["argv"], "/usr/bin/true -x");
        assert_eq!(r.detail["ld_libraries"], serde_json::json!(["/tmp/a.so"]));
        assert_eq!(r.detail["env_truncated"], false);
        assert_eq!(r.detail["stdio_inet_fds"], serde_json::json!([0, 1, 2]));
    }

    #[test]
    fn an_environment_past_the_window_is_truncated_and_its_tail_unseen() {
        let (t, src) = fixture();
        let mut c = test_commit(200, "/usr/bin/true", b"PATH=/usr/bin\0", false);
        c.env_total = 5000;
        let r = Resolved::from_commit(&c, &t, &src);
        assert_eq!(r.detail["env_truncated"], true);
        assert_eq!(r.detail["env_bytes"], 5000);
        assert!(!r.facts.has(G_FLAGS, F_ENV_LD));
    }

    #[test]
    fn a_commit_path_is_canonicalised_like_a_check_path() {
        let (t, mut src) = fixture();
        src.canonical
            .insert("/bin/sh".to_string(), "/usr/bin/bash".to_string());
        let r = Resolved::from_commit(&test_commit(200, "/bin/sh", b"", false), &t, &src);
        assert_eq!(r.exe, "/usr/bin/bash");
    }
```

In `sentinel/crates/sentineld/src/engine.rs` `tests`, replace `exec_for` with the two helpers below, change the first line of `kernel_hit` to `let mut r = check_for(200, "/usr/bin/x");`, replace `except_suppresses_a_rule`'s body from `src.stdio_socket.insert(200);` through `let r = Resolved::from_raw(…).expect("a known kind");` with the commit form shown after them, and append the last test:

```rust
    /// The commit of `pid` running `exe` (LD_PRELOAD from /tmp in its
    /// environment when `env_ld`, stdio on a TCP socket when `stdio`), with
    /// the table and /proc wired to it.
    fn exec_for(pid: u32, exe: &str, unit: &str, env_ld: bool, stdio: bool) -> (Resolved, Table) {
        let mut src = FakeProc::default();
        src.add(proc_at(1, 0, "/usr/lib/systemd/systemd", "init.scope"));
        src.add(proc_at(pid, 1, exe, unit));
        let mut t = Table::default();
        t.seed(&src);
        let env: &[u8] = if env_ld {
            b"LD_PRELOAD=/tmp/x.so\0"
        } else {
            b"PATH=/usr/bin\0"
        };
        let c = crate::resolve::test_commit(pid, exe, env, stdio);
        (Resolved::from_commit(&c, &t, &src), t)
    }

    /// The check record of `pid`, whose table entry runs `exe`: what the
    /// kernel reports when one of its rules matched.
    fn check_for(pid: u32, exe: &str) -> Resolved {
        let mut src = FakeProc::default();
        src.add(proc_at(1, 0, "/usr/lib/systemd/systemd", "init.scope"));
        src.add(proc_at(pid, 1, exe, "session-2.scope"));
        let mut t = Table::default();
        t.seed(&src);
        Resolved::from_raw(&exec_event(pid), &t, &src, &HomeBinds::default()).expect("a known kind")
    }
```

```rust
        let mut t = Table::default();
        t.seed(&src);
        let c = crate::resolve::test_commit(200, "/usr/bin/bash", b"", true);
        let r = Resolved::from_commit(&c, &t, &src);
```

```rust
    #[test]
    fn user_exec_rules_run_on_the_commit_never_on_the_check() {
        let mut rs = ruleset();
        // A check record exists only because a kernel rule matched; the
        // user rule `audited` must not fire on it as well (S5 §3.2).
        assert!(rs.decide(&check_for(200, "/usr/bin/audited"), &policy(), 0).is_empty());
        let (r, _) = exec_for(200, "/usr/bin/audited", "session-2.scope", false, false);
        assert_eq!(rs.decide(&r, &policy(), 0)[0].rule_id, "audited");
    }
```

In `sentinel/crates/sentineld/src/daemon.rs` `tests`:

- In `daemon()`, delete `src.env_ld.insert(200);`, `src.stdio_socket.insert(200);` and `src.stdio_socket.insert(201);`, and change the comment above the last to `// 201 is the child some tests fork from 200. It has no /proc entry of its own on purpose, so the table keeps the image it inherited.`
- Add the helper:

```rust
    /// pid's exec commit: bash with LD_PRELOAD from /tmp in its environment
    /// and stdio on a TCP socket, which the two-rule pack turns into
    /// ld-preload and reverse-shell.
    fn commit_event(pid: u32) -> sentinel_common::wire::ExecCommit {
        crate::resolve::test_commit(pid, "/usr/bin/bash", b"LD_PRELOAD=/tmp/x.so\0", true)
    }
```

- Every call `d.on_event(&exec_event(N), k.as_mut())` or `d1.on_event(&exec_event(N), k.as_mut())` (`grep -n 'on_event(&exec_event' src/daemon.rs`) becomes `….on_commit(&commit_event(N), k.as_mut())`: those tests expect the pack's user rules, which run on commits now. `exec_event` stays for `guard_event`, `kernel_denial` and the tests that set a header field on it.
- Replace `an_exec_alert_names_the_program_not_the_callers_image` with:

```rust
    #[test]
    fn a_commit_alert_names_the_program_not_the_callers_image() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path()); // the table holds bash for pid 200
        let c = crate::resolve::test_commit(200, "/tmp/marker", b"LD_PRELOAD=/tmp/x.so\0", false);
        d.on_commit(&c, k.as_mut());
        let alerts = d.read_view().alerts;
        let a = alerts.iter().find(|a| a.rule == "ld-preload").unwrap();
        assert_eq!(a.process.as_ref().unwrap().exe, "/tmp/marker");
    }
```

- In `an_exited_ancestor_still_appears_in_the_alert_chain` (if it builds an exec event for 201 with `ppid = 200`), build `let mut c = commit_event(201); c.hdr.ppid = 200; d.on_commit(&c, k.as_mut());` instead.
- Append:

```rust
    #[test]
    fn a_short_lived_exec_is_recorded_from_its_commit() {
        // 300 is gone from /proc when the daemon reads its record: its image
        // and argv come from the record, its parent from the fork.
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        d.table.on_fork(200, 300);
        let mut c = crate::resolve::test_commit(300, "/usr/bin/true", b"PATH=/usr/bin\0", false);
        c.hdr.ppid = 200;
        let argv = b"/usr/bin/true\0marker\0";
        c.argv[..argv.len()].copy_from_slice(argv);
        c.argv_len = argv.len() as u16;
        d.on_commit(&c, k.as_mut());
        let p = d.table.get(300).expect("recorded");
        assert_eq!(p.exe, "/usr/bin/true");
        assert_eq!(p.argv, "/usr/bin/true marker");
        assert_eq!(p.ppid, 200);
    }

    #[test]
    fn a_check_record_changes_no_process_image() {
        // An exec that fails after the check never commits (S5 §3.2).
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        let mut ev = exec_event(200);
        let path = b"/tmp/never-ran";
        // SAFETY: exec_event built the exec variant.
        unsafe {
            ev.payload.exec.exe[..path.len()].copy_from_slice(path);
            ev.payload.exec.exe_len = path.len() as u16;
        }
        d.on_event(&ev, k.as_mut());
        assert_eq!(d.table.get(200).unwrap().exe, "/usr/bin/bash");
    }

    #[test]
    fn a_ring_record_is_dispatched_by_its_kind() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        d.on_record(&crate::Record::Commit(commit_event(200)), k.as_mut());
        assert!(d
            .store
            .read_all()
            .unwrap()
            .iter()
            .any(|a| a.rule == "ld-preload"));
    }

    #[test]
    fn a_truncated_environment_is_recorded_in_the_alert() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        let mut c = commit_event(200);
        c.env_total = 9000; // more than the window held
        d.on_commit(&c, k.as_mut());
        let a = d
            .store
            .read_all()
            .unwrap()
            .into_iter()
            .find(|a| a.rule == "ld-preload")
            .unwrap();
        assert_eq!(a.event["env_truncated"], true);
        assert_eq!(a.event["env_bytes"], 9000);
    }

    #[test]
    fn commits_lost_to_a_full_ring_are_a_sensor_overflow_naming_it() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        k.commit_drops_value = 12;
        d.check_drops(k.as_mut());
        d.check_drops(k.as_mut());
        let hits: Vec<_> = d
            .store
            .read_all()
            .unwrap()
            .into_iter()
            .filter(|a| a.rule == "sensor-overflow")
            .collect();
        assert_eq!(hits.len(), 1, "only an increase alerts");
        assert_eq!(hits[0].event["ring"], "commits");
        assert_eq!(hits[0].event["dropped"], 12);
    }
```

In `sentinel/crates/sentineld/src/lib.rs` `tests`, append:

```rust
    #[test]
    fn a_batch_takes_events_before_commits() {
        let mut events = vec![ev(), ev()];
        // SAFETY: plain data; all-zero is a valid value.
        let mut commits: Vec<sentinel_common::wire::ExecCommit> =
            vec![unsafe { std::mem::zeroed() }];
        let mut order = Vec::new();
        take_batch(
            || next_record(|| events.pop(), || commits.pop()),
            || 0,
            |r| order.push(matches!(r, Record::Event(_))),
        );
        assert_eq!(order, vec![true, true, false]);
    }
```

Run: `cd sentinel && cargo test -p sentineld`
Expected: FAIL to compile — ``no method named `on_commit` `` (on `Table` and `Daemon`), ``cannot find function `test_commit` ``, ``no function or associated item named `from_commit` ``, ``cannot find type `Record` ``, ``no field `commit_drops_value` ``.

- [x] **Step 3: The `/proc` reads that raced go**

In `sentinel/crates/sentineld/src/proc.rs`: delete `environ_window`, `ProcSource::has_env_ld` and `ProcSource::has_stdio_socket` (with their doc comments), `RealProc::has_env_ld`, `RealProc::has_stdio_socket`, `socket_inode`, `inet_inodes`, the `FakeProc` fields `env_ld` and `stdio_socket` with their two methods, and the tests that exercise them: `fake_proc_reports_the_configured_facts`, `environ_window_completes_an_entry_that_straddles_the_boundary`, `environ_window_excludes_an_entry_that_starts_after_the_boundary`, `inet_inodes_reads_the_inode_column_of_tcp_and_tcp6`, `inet_inodes_skips_the_header_and_junk`, `socket_inode_parses_only_socket_targets`, `an_af_unix_stdio_socket_is_not_in_the_inet_tables`, `real_proc_stdio_socket_is_false_for_a_plain_process` (and any constant only they use). Remove `HashSet` from the `use std::collections::{…}` line if nothing else uses it. In `sentinel/crates/sentineld/src/action.rs` `tests`, delete `GrowingProc`'s `has_env_ld` and `has_stdio_socket`.

- [x] **Step 4: The table learns from commits**

In `sentinel/crates/sentineld/src/table.rs`, replace `on_exec` and `set_exe` (with their doc comments) with:

```rust
    /// An exec committed (S5 §3.2): the image, argv and cgroup changed.
    /// `/proc` answers for the parent, uid, unit and cgroup -- and repairs a
    /// link a missed or out-of-order fork left wrong; a process already gone
    /// keeps what its fork recorded, and one never seen takes the record's
    /// parent, so even a short-lived program is in the table. `exe` (the
    /// kernel's path, canonicalised; `None` for a memfd or deleted image, or
    /// a relative path) and `argv` come from the record and win over
    /// `/proc`, which may be stale or empty by now.
    pub fn on_commit(
        &mut self,
        pid: u32,
        ppid: u32,
        src: &dyn ProcSource,
        exe: Option<&str>,
        argv: &str,
    ) {
        let mut p = src
            .read(pid)
            .or_else(|| self.procs.get(&pid).cloned())
            .unwrap_or_else(|| Proc {
                pid,
                ppid,
                ..Proc::default()
            });
        if let Some(exe) = exe {
            p.exe = exe.to_string();
        }
        if !argv.is_empty() {
            p.argv = argv.to_string();
        }
        self.insert(p);
    }
```

- [x] **Step 5: Resolve a commit**

In `sentinel/crates/sentineld/src/resolve.rs`:

- Imports: `use sentinel_common::facts::{Facts, F_DELETED, F_ENV_LD, F_MEMFD, F_OUTSIDE_USR, F_STDIO_SOCKET, F_USERNS_FS, G_FLAGS};`, `use sentinel_common::wire::{EventHeader, ExecCommit, FileId, KVerdict, RawEvent, ENV_WINDOW};`, `use crate::proc::{argv_from_cmdline, ProcSource};`.
- In `Resolved`, after `kind`:

```rust
    /// An exec-commit record (S5 §3.2): the user exec rules run on this,
    /// never on an exec's check record.
    pub commit: bool,
```

  and `commit: false,` in `from_raw`'s `Resolved { … }` (and in any other `Resolved { … }` literal: `grep -rn 'Resolved {' sentinel/crates/sentineld/src`).
- In `from_raw`'s exec arm, delete the `if src.has_env_ld(h.pid) { … }` and `if src.has_stdio_socket(h.pid) { … }` blocks.
- Add after `from_raw`:

```rust
    /// Resolve an exec-commit record (S5 §3.2). The path and argv come from
    /// the record, read in the kernel as the exec happened; the chain from
    /// the table (`Daemon::on_commit` has already put this exec in it).
    pub fn from_commit(c: &ExecCommit, table: &Table, src: &dyn ProcSource) -> Resolved {
        let h = &c.hdr;
        let mut facts = Facts(h.facts);
        let me = table.get(h.pid);
        let exe = commit_exe(c, src)
            .or_else(|| me.map(|p| p.exe.clone()))
            .unwrap_or_default();
        let argv = commit_argv(c);
        let unit = me.map(|p| p.unit.clone()).unwrap_or_default();
        let chain = table.ancestors(h.pid);
        let env = &c.env[..(c.env_len as usize).min(ENV_WINDOW)];
        let libs = crate::proc::ld_libraries(env);
        if crate::proc::ld_outside_usr(env) {
            facts.set(G_FLAGS, F_ENV_LD);
        }
        let fds: Vec<u32> = (0..3).filter(|i| c.stdio_inet & (1 << i) != 0).collect();
        let detail = serde_json::json!({
            "on": "exec",
            "commit": true,
            "argv": argv,
            "exe_id": file_id_json(&c.exe_id),
            "memfd": facts.has(G_FLAGS, F_MEMFD),
            "deleted": facts.has(G_FLAGS, F_DELETED),
            "outside_usr": facts.has(G_FLAGS, F_OUTSIDE_USR),
            "userns_fs": facts.has(G_FLAGS, F_USERNS_FS),
            "env_ld": facts.has(G_FLAGS, F_ENV_LD),
            "ld_libraries": libs,
            "env_truncated": c.env_total > u64::from(c.env_len),
            "env_bytes": c.env_total,
            "stdio_socket": facts.has(G_FLAGS, F_STDIO_SOCKET),
            "stdio_inet_fds": fds,
        });
        Resolved {
            kind: EventKind::Exec,
            commit: true,
            facts,
            pid: h.pid,
            ppid: h.ppid,
            uid: h.uid,
            cgroup_id: h.cgroup_id,
            ts_ns: h.ts_ns,
            set: h.set,
            matched_rule: -1,
            kverdict: KVerdict::None,
            exe,
            argv,
            parent_exe: chain.first().map(|p| p.exe.clone()).unwrap_or_default(),
            ancestors: chain.iter().map(|p| p.exe.clone()).collect(),
            ancestor_pids: chain.iter().map(|p| p.pid).collect(),
            unit,
            path: String::new(),
            managed_home: false,
            net: None,
            detail,
        }
    }
```

- Add as free functions:

```rust
/// The executable a commit names, as exec rules match it: the kernel's
/// path, canonicalised unless it is a memfd or deleted image (no path worth
/// resolving); `None` for a relative path.
pub fn commit_exe(c: &ExecCommit, src: &dyn ProcSource) -> Option<String> {
    let raw = field_str(&c.exe, c.exe_len as usize);
    if !raw.starts_with('/') {
        return None;
    }
    let f = Facts(c.hdr.facts);
    if f.has(G_FLAGS, F_MEMFD) || f.has(G_FLAGS, F_DELETED) {
        return Some(raw);
    }
    Some(src.canonical_path(&raw).unwrap_or(raw))
}

/// A commit's argv, NUL-separated in the record, joined with spaces.
pub fn commit_argv(c: &ExecCommit) -> String {
    argv_from_cmdline(&c.argv[..(c.argv_len as usize).min(c.argv.len())])
}

/// A `FileId` for an alert's detail.
fn file_id_json(id: &FileId) -> serde_json::Value {
    serde_json::json!({ "kind": id.kind, "dev": id.dev, "id": id.id, "ino": id.ino })
}

/// A commit record of `pid` running `exe`, with `env` as its environment
/// window and stdio on a TCP socket when `stdio` -- for the tests.
#[cfg(test)]
pub(crate) fn test_commit(pid: u32, exe: &str, env: &[u8], stdio: bool) -> ExecCommit {
    // SAFETY: ExecCommit is plain data; all-zero is a valid value.
    let mut c: ExecCommit = unsafe { std::mem::zeroed() };
    c.hdr.kind = EventKind::ExecCommit as u8;
    c.hdr.pid = pid;
    c.hdr.ppid = 1;
    c.hdr.uid = 1000;
    c.hdr.matched_rule = -1;
    c.exe[..exe.len()].copy_from_slice(exe.as_bytes());
    c.exe_len = exe.len() as u16;
    c.env[..env.len()].copy_from_slice(env);
    c.env_len = env.len() as u32;
    c.env_total = env.len() as u64;
    if stdio {
        c.stdio_inet = 0b111;
        c.hdr.facts[G_FLAGS] |= F_STDIO_SOCKET;
    }
    c
}
```

- [x] **Step 6: Decide on commits, dispatch records, drain both rings**

In `sentinel/crates/sentineld/src/engine.rs` `RuleSet::decide`, add at the top of the body:

```rust
        // S5 §3.2: a user exec rule runs on the exec's commit record, once;
        // a check record exists only because a kernel rule matched.
        if r.kind == EventKind::Exec && !r.commit {
            return Vec::new();
        }
```

In `sentinel/crates/sentineld/src/kernel.rs`, add to `trait Kernel` after `drops`:

```rust
    /// Exec-commit records lost to a full `COMMITS` ring (S5 §3.2).
    fn commit_drops(&self) -> Result<u64, KernelError> {
        Ok(0)
    }
```

to `FakeKernel` after `drops_value`: `pub commit_drops_value: u64,`, and to its `impl`: `fn commit_drops(&self) -> Result<u64, KernelError> { Ok(self.commit_drops_value) }`. In `sentinel/crates/sentineld/src/loader.rs`, rename `drops`'s body into `fn drop_count(&self, slot: u32) -> Result<u64, KernelError>` on `RealKernel` (with `a.get(&slot, 0)`), and implement `drops` as `self.drop_count(0)` and `commit_drops` as `self.drop_count(1)`.

In `sentinel/crates/sentineld/src/daemon.rs`:

- Add to `Daemon` after `last_drops`: `/// The last COMMITS drop count seen (S5 §3.2). last_commit_drops: u64,` (initialised to 0).
- In `on_event`, delete the `EventKind::Exec => { … self.table.on_exec(ev.hdr.pid, src); }` arm and the whole `set_exe` block after resolution (with its comment).
- Add after `on_event`:

```rust
    /// An exec that happened (S5 §3.2): the table learns the image and argv
    /// from the record, and the user exec rules run on it -- once per exec,
    /// for a program that has exited by now too. No kernel decision: the
    /// check record carries those.
    pub fn on_commit(&mut self, c: &sentinel_common::wire::ExecCommit, k: &mut dyn Kernel) {
        let now_ms = k.wall_ms();
        self.last_wall_ms = now_ms;
        {
            let src = &*self.procs;
            let exe = crate::resolve::commit_exe(c, src);
            let argv = crate::resolve::commit_argv(c);
            self.table
                .on_commit(c.hdr.pid, c.hdr.ppid, src, exe.as_deref(), &argv);
        }
        let r = {
            let src = &*self.procs;
            Resolved::from_commit(c, &self.table, src)
        };
        self.table.record_context(r.pid, r.detail.clone(), now_ms);
        let decisions = self.rules.decide(&r, &self.policy, now_ms);
        for d in decisions {
            self.apply(&r, d, now_ms, k);
        }
    }

    /// One ring record, by the ring it came from.
    pub fn on_record(&mut self, r: &crate::Record, k: &mut dyn Kernel) {
        match r {
            crate::Record::Event(ev) => self.on_event(ev, k),
            crate::Record::Commit(c) => self.on_commit(c, k),
        }
    }
```

- Replace `check_drops` with:

```rust
    /// Report an increase in a ring's dropped-record counter (spec §4, §12;
    /// S5 §3.2: `COMMITS` has its own).
    pub fn check_drops(&mut self, k: &mut dyn Kernel) {
        if let Ok(now) = k.drops() {
            if now > self.last_drops {
                let lost = now - self.last_drops;
                self.last_drops = now;
                self.raise_overflow("events", "events", lost, now, k.wall_ms());
            }
        }
        if let Ok(now) = k.commit_drops() {
            if now > self.last_commit_drops {
                let lost = now - self.last_commit_drops;
                self.last_commit_drops = now;
                self.raise_overflow("commits", "exec-commit records", lost, now, k.wall_ms());
            }
        }
    }

    fn raise_overflow(&mut self, ring: &str, what: &str, lost: u64, total: u64, now_ms: u64) {
        let mut a = self.blank_alert("sensor-overflow", "high", "alerted");
        a.ts = Self::format_ts(now_ms);
        a.message = format!("{lost} {what} dropped by a full ring buffer");
        a.event = serde_json::json!({
            "on": "sensor",
            "ring": ring,
            "dropped": lost,
            "total": total,
        });
        self.raise(a);
    }
```

In `sentinel/crates/sentineld/src/lib.rs`:

- Add after `BATCH_NS`:

```rust
/// One ring record (S5 §3.2): an event from `EVENTS`, or an exec commit from
/// `COMMITS`. One at a time: the size gap does not matter.
#[allow(clippy::large_enum_variant)]
pub enum Record {
    Event(sentinel_common::wire::RawEvent),
    Commit(sentinel_common::wire::ExecCommit),
}

/// The next record: `EVENTS` first, so a commit storm never holds a
/// kernel-rule or guard record back.
pub fn next_record(
    mut event: impl FnMut() -> Option<sentinel_common::wire::RawEvent>,
    mut commit: impl FnMut() -> Option<sentinel_common::wire::ExecCommit>,
) -> Option<Record> {
    event()
        .map(Record::Event)
        .or_else(|| commit().map(Record::Commit))
}
```

- Make `take_batch` generic: `pub fn take_batch<T>(mut next: impl FnMut() -> Option<T>, elapsed_ns: impl Fn() -> u64, mut each: impl FnMut(&T)) -> usize` (its body is unchanged).
- Add after `next_event`:

```rust
/// The next whole exec commit in its ring; a short item is skipped.
fn next_commit(
    ring: &mut aya::maps::RingBuf<aya::maps::MapData>,
) -> Option<sentinel_common::wire::ExecCommit> {
    loop {
        let item = ring.next()?;
        if item.len() < core::mem::size_of::<sentinel_common::wire::ExecCommit>() {
            continue;
        }
        // SAFETY: length checked above; ExecCommit is repr(C) plain data
        // and a ring item is not necessarily aligned.
        return Some(unsafe {
            core::ptr::read_unaligned(item.as_ptr() as *const sentinel_common::wire::ExecCommit)
        });
    }
}
```

- `drain` gains `mut commits: Option<&mut aya::maps::RingBuf<aya::maps::MapData>>` after `ring` (its doc: `` `commits` is the exec-commit ring (S5 §3.2), polled with `ring`; every batch takes `ring` first. ``). Replace the single `pollfd` and its `poll` with:

```rust
        let mut pfd = [
            libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: commits.as_ref().map_or(-1, |c| c.as_raw_fd()),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: pfd is a valid two-element pollfd array (a negative fd is
        // ignored); the 250 ms timeout is what lets `stop` be noticed while
        // the rings stay quiet.
        let rc = unsafe { libc::poll(pfd.as_mut_ptr(), 2, 250) };
```

  and the batch's `take_batch(|| next_event(ring), …, |ev| d.on_event(ev, k.as_mut()))` with:

```rust
                take_batch(
                    || {
                        next_record(
                            || next_event(ring),
                            || commits.as_deref_mut().and_then(next_commit),
                        )
                    },
                    || t0.elapsed().as_nanos() as u64,
                    |r| d.on_record(r, k.as_mut()),
                )
```

In `sentinel/crates/sentineld/src/main.rs`, after `let ring = real.take_ring();` add `let commits = real.take_commits();`, and in the drain thread replace `sentineld::drain(&mut ring, daemon, …)` with:

```rust
            let mut commits = commits;
            sentineld::drain(
                &mut ring,
                commits.as_mut(),
                daemon,
                kernel,
                handover,
                progress,
                stop,
                wedge_on,
            );
```

- [x] **Step 7: The check records only kernel hits**

In `sentinel/crates/sentinel-ebpf/src/observe.rs` `try_exec`, replace

```rust
    let deny = crate::engine::deny_of(&v);
    if let Some(mut e) = emit::reserve() {
```

with

```rust
    let deny = crate::engine::deny_of(&v);
    // S5 §3.2: the exec-commit record reports every exec that happens; the
    // check records only what a kernel rule matched (deny, would-deny or
    // alert), as every hook that can deny does (§2.5).
    if v.matched >= 0 {
        if let Some(mut e) = emit::reserve() {
```

and close the new `if` after the `if let` block's closing brace. Update `exec_payload`'s doc to `/// A check record's payload: the path execve was given, its mount and its filesystem (S5 §3.1). argv is the commit's.`

In `sentinel/tests/vm/scenarios/daemon.sh`, replace the comment block above `PRELOADED=""` (from `# An exec that trips a rule must show up as an alert.` through `# and a handful of them make a miss on all of them negligible.`) with:

```sh
# An exec that trips a rule must show up as an alert. env_ld is read from
# the exec-commit record's environment window, in the kernel, as the exec
# happens (S5 §3.2): no /proc race. A handful of them, all the same.
```

- [x] **Step 8: Run the tests, the scenarios and the suite**

Run: `cd sentinel && cargo test --workspace`
Expected: PASS (`grep -rn 'has_env_ld\|has_stdio_socket\|on_exec\|set_exe' sentinel/crates/sentineld/src` prints nothing).

Run: `cd sentinel && for s in exec_commit stdio_socket_kernel exe_path daemon freeze; do cargo run -q -p xtask -- vmtest $s 2>&1 | cat > ../build/s5-3-t14-$s.log; grep -E 'ASSERT|PASS|storm' ../build/s5-3-t14-$s.log; done`
Expected: `exec_commit: PASS` with `after the storm: 50 deny-shm alerts, COMMITS overflowed, EVENTS did not` and `critical alerts: unclean-restart 1 unguarded-start 2`; `stdio_socket_kernel: PASS`; `exe_path`, `daemon`, `freeze` PASS.

Run the gates. Expected: `63/63 scenarios passed`.

- [x] **Step 9: README and commit**

Add to `sentinel/tests/vm/README.md` after the `exec` row:

```markdown
| `exec_commit` | User exec rules run on the exec-commit record: an exited `/usr/bin/true` is named with its argv; `LD_PRELOAD` and `LD_AUDIT` outside `/usr`, each in a two-entry environment, raise `ld-preload`, while a preload under `/usr` and `LD_LIBRARY_PATH` alone do not; an environment padded past the 4 KiB window is `env_truncated` and hides what follows. With no daemon, 5000 chained execs fill `COMMITS` while 50 refused execs from `/dev/shm` stay on `EVENTS`: the restart raises 50 `deny-shm` alerts and a `sensor-overflow` for the commits ring only. Exactly 1 `unclean-restart` and 2 `unguarded-start` critical alerts. |
| `stdio_socket_kernel` | `stdio_socket` is the kernel's: a `/usr/bin/true` exec'd with fds 0–2 on a TCP or TCP6 socket, gone at once, matches with `stdio_inet_fds` `[0, 1, 2]`; one on an `AF_UNIX` socketpair does not. No critical alert. |
```

```bash
git add sentinel/crates/sentinel-ebpf/src/observe.rs sentinel/crates/sentineld \
  sentinel/tests/vm/payloads/stdio_exec.c sentinel/tests/vm/payloads/exec_chain.c \
  sentinel/tests/vm/scenarios/exec_commit.sh sentinel/tests/vm/scenarios/stdio_socket_kernel.sh \
  sentinel/tests/vm/scenarios/daemon.sh sentinel/tests/vm/README.md
git commit -F - <<'MSG'
feat(sentinel): user exec rules run on the exec-commit record (S5 §3.2)

The drain takes COMMITS too, EVENTS first in every batch; a commit is
resolved from what the kernel read as the exec happened, so a short-lived
program keeps its argv, environment and stdio facts. The check records
only kernel hits and no longer changes the table; the racy /proc reads go.
A commit storm drops commits, counted, and never an EVENTS record.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 15: Reproducible eBPF build — one shared helper, no build-host path

**Files:**
- Create: `sentinel/crates/sentinel-ebpf-build/Cargo.toml`, `sentinel/crates/sentinel-ebpf-build/src/lib.rs`
- Modify: `sentinel/Cargo.toml` (member, workspace dependency; `cargo_metadata` dropped), `sentinel/Cargo.lock`
- Modify: `sentinel/crates/sentineld/{Cargo.toml,build.rs}`, `sentinel/crates/ebpf-loadtest/{Cargo.toml,build.rs}`
- Modify: `sentinel/crates/sentinel-ebpf/{Cargo.toml,build.rs}`
- Modify: `sentinel/crates/sentineld/src/loader.rs` (test), `packaging/aios-sentinel/PKGBUILD` (`prepare()`), `tests/bats/sentinel-pkgbuild.bats`, `Makefile` (fetch stamp)

s3-v2 3.6. The two byte-identical `build.rs` files become one call into `sentinel-ebpf-build`, which keeps aya-build, pins the toolchain and sets `CARGO_NET_OFFLINE=true` for the inner build (aya-build's `cargo` inherits the build script's environment). aya-build sets `CARGO_ENCODED_RUSTFLAGS`, which overrides `RUSTFLAGS`, so the eBPF crate's own release profile carries nightly `trim-paths` (it remaps the sysroot sources `-Z build-std` compiles, the registry and the package roots), and its build script compiles the C shim with `-ffile-prefix-map`. The crates the offline build needs are fetched from **inside** `sentinel-ebpf/`, where its `.cargo/config.toml` (`bpfel-unknown-none`, `build-std`) is read: by `PKGBUILD prepare()`, and by a `make tools` stamp that `sentinel-check` and `sentinel-vmtest` depend on. A test asserts the embedded object names no build-host path.

**Risky steps:** `trim-paths` on `nightly-2026-11-03`. If cargo reports `the cargo feature \`trim-paths\` is now stable`, delete the `cargo-features` line and keep the profile key. If the object still names a build-host path after Steps 4–5 (the test of Step 1 says which), aya-build cannot pass remap flags: replace `build()` with the direct build in the fallback at the end of Step 2. If the offline inner build cannot find a crate `-Z build-std` needs, `cargo fetch` from `sentinel-ebpf/` did not bring it: replace that fetch (in `prepare()` and the stamp) with `cargo build --release --target bpfel-unknown-none -Z build-std=core --target-dir <scratch>`, an online build that fills the cache (`prepare()` may use the network).

- [x] **Step 1: Write the failing tests**

Append to the `tests` module of `sentinel/crates/sentineld/src/loader.rs`:

```rust
    /// S5 §3.6: the object the daemon embeds names no path of the machine
    /// that built it -- not the repository, the build user's home, nor
    /// cargo's or rustup's directories -- so two builds of one commit differ
    /// in nothing a build host put there.
    #[test]
    fn the_embedded_object_names_no_build_host_path() {
        let obj: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/sentinel-ebpf"));
        let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../..")
            .canonicalize()
            .unwrap();
        let mut needles = vec![repo.to_string_lossy().into_owned(), env!("OUT_DIR").to_string()];
        needles.extend(
            [
                option_env!("HOME"),
                option_env!("CARGO_HOME"),
                option_env!("RUSTUP_HOME"),
            ]
            .into_iter()
            .flatten()
            .map(str::to_string),
        );
        // Too short a needle ("/root") would match unrelated bytes.
        for n in needles.iter().filter(|n| n.len() >= 6) {
            assert!(
                !obj.windows(n.len()).any(|w| w == n.as_bytes()),
                "the eBPF object names the build host's {n}"
            );
        }
    }
```

Append to `tests/bats/sentinel-pkgbuild.bats`:

```bash
@test "prepare() fetches the eBPF crate from its own directory, where its build-std config is read" {
    FAKES=$BATS_TEST_TMPDIR/bin
    LOG=$BATS_TEST_TMPDIR/cargo.log
    mkdir -p "$FAKES"
    printf '#!/bin/sh\necho "$PWD $*" >>"%s"\n' "$LOG" >"$FAKES/cargo"
    chmod +x "$FAKES/cargo"
    run bash -c 'error() { echo "ERROR: $*" >&2; }
        PATH=$1:$PATH
        AIOS_SRC_ROOT=$2
        source "$3"
        prepare' _ "$FAKES" "$ROOT" "$PKGBUILD"
    [ "$status" -eq 0 ] || { echo "$output"; return 1; }
    grep -qx "$ROOT/sentinel fetch --locked" "$LOG"
    grep -qx "$ROOT/sentinel/crates/sentinel-ebpf fetch --locked" "$LOG"
}
```

Run: `cd sentinel && cargo test -p sentineld the_embedded_object_names_no_build_host_path`
Expected: FAIL — `the eBPF object names the build host's …` (today the object carries the rustup sysroot's, the cargo registry's and the repository's paths in its debug info).

Run: `make bats-check`
Expected: FAIL — the new `prepare()` test (today's second fetch runs from `sentinel/` with `--manifest-path`).

- [x] **Step 2: The shared helper**

Create `sentinel/crates/sentinel-ebpf-build/Cargo.toml`:

```toml
[package]
name = "sentinel-ebpf-build"
description = "Builds the Sentinel eBPF object for the crates that embed it (S5 §3.6)"
version.workspace = true
edition.workspace = true
license.workspace = true
publish.workspace = true

[dependencies]
aya-build.workspace = true
anyhow.workspace = true
```

Create `sentinel/crates/sentinel-ebpf-build/src/lib.rs`:

```rust
//! The one build script of every crate that embeds the Sentinel eBPF object
//! (`sentineld`, `ebpf-loadtest`; S5 §3.6). aya-build runs the inner
//! `cargo build` of `sentinel-ebpf`; this crate pins its toolchain, keeps it
//! offline, and tells cargo when to run it again.
//!
//! Build paths: aya-build sets `CARGO_ENCODED_RUSTFLAGS` for the inner build,
//! which overrides `RUSTFLAGS`, so `--remap-path-prefix` cannot be passed
//! that way. `sentinel-ebpf`'s release profile carries nightly `trim-paths`
//! instead, and its build script compiles the C shim with `-ffile-prefix-map`.

use std::path::{Path, PathBuf};

/// The toolchain of the eBPF object: the channel of
/// `sentinel/{,crates/sentinel-ebpf/}rust-toolchain.toml`. aya-build's
/// default (`nightly`) is passed to `rustup run`, which does not install, so
/// a runner that has only the pinned toolchain could not build.
pub const TOOLCHAIN: &str = "nightly-2026-11-03";

/// `sentinel/crates/sentinel-ebpf`, this crate's sibling.
fn ebpf_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../sentinel-ebpf")
}

/// Build the eBPF object into the calling crate's `OUT_DIR`, as
/// `sentinel-ebpf`, for `aya::include_bytes_aligned!`.
pub fn build() -> anyhow::Result<()> {
    let root = ebpf_root().canonicalize()?;
    // Rebuild whenever a kernel or shared-contract source changes, not only
    // the calling build script: sentinel-ebpf is outside the host workspace.
    for rel in [
        "src",
        "c",
        "Cargo.toml",
        "Cargo.lock",
        "build.rs",
        ".cargo/config.toml",
        "../sentinel-common/src",
    ] {
        println!("cargo:rerun-if-changed={}", root.join(rel).display());
    }
    // aya-build runs `cargo build --package` in the current directory, which
    // must be inside the separate sentinel-ebpf workspace -- where its
    // .cargo/config.toml (target, build-std) is read too.
    std::env::set_current_dir(&root)?;
    // The inner build never reaches the network (S5 §3.6): its crates are
    // fetched beforehand, from sentinel-ebpf/, by `make tools` and by
    // PKGBUILD prepare(). aya-build's cargo inherits this environment.
    std::env::set_var("CARGO_NET_OFFLINE", "true");
    let root = root
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("{} is not UTF-8", root.display()))?;
    aya_build::build_ebpf(
        [aya_build::Package {
            name: "sentinel-ebpf",
            root_dir: root,
            ..Default::default()
        }],
        aya_build::Toolchain::Custom(TOOLCHAIN),
    )
}
```

(`std::env::set_var` is `unsafe` in edition 2024; the workspace is edition 2021, where it is not. A build script is single-threaded either way.)

**Fallback, only if Step 7's test still finds a build-host path:** replace `build()` with this direct build (aya-build's flags plus `--remap-path-prefix` for every build-host directory; the last matching prefix wins, so the most specific come last), and drop `aya-build` from this crate's `[dependencies]`:

```rust
pub fn build() -> anyhow::Result<()> {
    use std::process::Command;
    let root = ebpf_root().canonicalize()?;
    for rel in ["src", "c", "Cargo.toml", "Cargo.lock", "build.rs", ".cargo/config.toml", "../sentinel-common/src"] {
        println!("cargo:rerun-if-changed={}", root.join(rel).display());
    }
    let out_dir = PathBuf::from(std::env::var("OUT_DIR")?);
    let target_dir = out_dir.join("ebpf-target");
    let home = std::env::var("HOME").unwrap_or_default();
    let cargo_home = std::env::var("CARGO_HOME").unwrap_or_else(|_| format!("{home}/.cargo"));
    let repo = root.join("../../..").canonicalize()?;
    let sysroot = String::from_utf8(
        Command::new("rustup")
            .args(["run", TOOLCHAIN, "rustc", "--print", "sysroot"])
            .output()?
            .stdout,
    )?
    .trim()
    .to_string();
    let flags = [
        "--cfg=bpf_target_arch=\"x86_64\"".to_string(),
        "-Cdebuginfo=2".to_string(),
        "-Clink-arg=--btf".to_string(),
        format!("--remap-path-prefix={cargo_home}=/cargo"),
        format!("--remap-path-prefix={}=/aios", repo.display()),
        format!("--remap-path-prefix={sysroot}=/rustc"),
    ]
    .join("\x1f");
    let status = Command::new("rustup")
        .args(["run", TOOLCHAIN, "cargo", "build", "--package", "sentinel-ebpf", "--bins"])
        .args(["--release", "--target", "bpfel-unknown-none", "-Z", "build-std=core"])
        .arg("--target-dir")
        .arg(&target_dir)
        .current_dir(&root)
        .env("CARGO_ENCODED_RUSTFLAGS", flags)
        .env("CARGO_NET_OFFLINE", "true")
        .env_remove("RUSTC")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .status()?;
    anyhow::ensure!(status.success(), "the eBPF build failed: {status}");
    std::fs::copy(
        target_dir.join("bpfel-unknown-none/release/sentinel-ebpf"),
        out_dir.join("sentinel-ebpf"),
    )?;
    Ok(())
}
```

In `sentinel/Cargo.toml`, add `"crates/sentinel-ebpf-build",` to `members` (before `"crates/sentineld"`), add `sentinel-ebpf-build = { path = "crates/sentinel-ebpf-build" }` to `[workspace.dependencies]`, and delete `cargo_metadata = "0.18"` (its only users were the two build scripts: `grep -rn cargo_metadata sentinel/crates/*/Cargo.toml sentinel/xtask/Cargo.toml` prints nothing after Step 3).

- [x] **Step 3: Both crates use it**

Replace both `sentinel/crates/sentineld/build.rs` and `sentinel/crates/ebpf-loadtest/build.rs` with:

```rust
//! The eBPF object this crate embeds, built by the shared helper (S5 §3.6).
fn main() -> anyhow::Result<()> {
    sentinel_ebpf_build::build()
}
```

In `sentinel/crates/sentineld/Cargo.toml` and `sentinel/crates/ebpf-loadtest/Cargo.toml`, replace the `[build-dependencies]` section with:

```toml
[build-dependencies]
sentinel-ebpf-build.workspace = true
anyhow.workspace = true
```

- [x] **Step 4: `trim-paths` for the eBPF crate**

In `sentinel/crates/sentinel-ebpf/Cargo.toml`, add as the first lines (before `[package]`):

```toml
# S5 §3.6: aya-build sets CARGO_ENCODED_RUSTFLAGS for this crate's build,
# which overrides RUSTFLAGS, so --remap-path-prefix cannot reach it; the
# release profile's trim-paths can (nightly).
cargo-features = ["trim-paths"]

```

and replace its `[profile.release]` section with:

```toml
[profile.release]
panic = "abort"
trim-paths = "all"
```

- [x] **Step 5: `-ffile-prefix-map` for the C shim**

In `sentinel/crates/sentinel-ebpf/build.rs`, replace the `let status = Command::new("clang")…status().expect("clang for the C shim");` statement with:

```rust
    let here = env::var("CARGO_MANIFEST_DIR").unwrap();
    let status = Command::new("clang")
        .args(["-target", "bpfel", "-O2", "-g", "-emit-llvm", "-Wno-unknown-attributes"])
        // S5 §3.6: the debug info (and the BTF made from it) names the shim
        // by its place in the crate, not on the build host.
        .arg(format!("-ffile-prefix-map={here}=sentinel-ebpf"))
        .args(["-c", "c/core.c", "-o"])
        .arg(&bc)
        .status()
        .expect("clang for the C shim");
```

- [x] **Step 6: The fetch, from `sentinel-ebpf/`**

In `packaging/aios-sentinel/PKGBUILD`, replace `prepare()` with:

```bash
prepare() {
  [[ -d $_root/sentinel ]] || { error "run from packaging/<pkg> inside the AIOS repo"; return 1; }
  # Fetch crates now so build() can run offline (--frozen).
  cd "$_root/sentinel"
  cargo fetch --locked
  # sentinel-ebpf is outside the workspace, with a lock and a .cargo/config.toml
  # of its own (target bpfel-unknown-none, build-std = ["core"]). cargo reads
  # that config from the directory it runs in, not from --manifest-path, so the
  # fetch runs there: that is what brings in core's own dependencies for
  # -Z build-std. The inner build sentineld's build script runs is offline
  # (CARGO_NET_OFFLINE=true, S5 §3.6).
  cd "$_root/sentinel/crates/sentinel-ebpf"
  cargo fetch --locked
}
```

In `Makefile`, add after the `build/tools/.sentinel-toolchain` rule:

```make
# The eBPF crate's own lock, fetched where its .cargo/config.toml (bpfel
# target, build-std) is read: the inner build sentineld's and ebpf-loadtest's
# build scripts run is offline (S5 §3.6). Keyed on the lock.
build/tools/.sentinel-ebpf-fetch: sentinel/crates/sentinel-ebpf/Cargo.lock build/tools/.sentinel-toolchain
	cd sentinel/crates/sentinel-ebpf && $(CARGO) fetch --locked
	mkdir -p build/tools && touch $@
```

append `build/tools/.sentinel-ebpf-fetch` to the prerequisites of `tools:`, and give `sentinel-check:` and `sentinel-vmtest:` the prerequisite `build/tools/.sentinel-ebpf-fetch` (their recipes are unchanged).

- [x] **Step 7: Run the tests and the suite**

Run: `cd sentinel && cargo test -p sentineld the_embedded_object_names_no_build_host_path`
Expected: PASS. Then `strings -a $(find target/debug/build -path '*sentineld*' -name sentinel-ebpf -type f | head -1) | grep -c -e "$HOME" -e "$(cd .. && pwd)"` prints `0`.

Run the gates. Expected: `make check` PASS (the new bats test included; `sentinel/Cargo.lock` gained `sentinel-ebpf-build` and lost the workspace's `cargo_metadata 0.18`, while aya-build's own stays); `63/63 scenarios passed` (the object the helper builds loads, `selftest` and `maps` included).

- [x] **Step 8: Commit**

```bash
git add sentinel/Cargo.toml sentinel/Cargo.lock sentinel/crates/sentinel-ebpf-build \
  sentinel/crates/sentineld/Cargo.toml sentinel/crates/sentineld/build.rs sentinel/crates/sentineld/src/loader.rs \
  sentinel/crates/ebpf-loadtest/Cargo.toml sentinel/crates/ebpf-loadtest/build.rs \
  sentinel/crates/sentinel-ebpf/Cargo.toml sentinel/crates/sentinel-ebpf/build.rs \
  packaging/aios-sentinel/PKGBUILD tests/bats/sentinel-pkgbuild.bats Makefile
git commit -F - <<'MSG'
build(sentinel): one shared eBPF build helper; no build-host path in the object (S5 §3.6)

aya-build stays. The eBPF crate's release profile uses nightly trim-paths
(aya-build's CARGO_ENCODED_RUSTFLAGS overrides RUSTFLAGS), the C shim is
compiled with -ffile-prefix-map, and the inner build is offline: its crates
are fetched from sentinel-ebpf/, where the build-std config is read.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 16: A reply that cannot be read gets its own warning (review finding F10)

**Files:**
- Modify: `sentinel/crates/sentinel-client/src/lib.rs` (`MAX_REPLY`, `BadReply`, `is_bad_reply`, `read_frame`, tests)
- Modify: `aios-cli/crates/aios-exec/src/apply/sentinel.rs` (`Loaded::BadReply`, `warnings`, `load_generation_within`, tests)

s3-v2 3.7, first item. Today a malformed reply to `LoadGeneration` becomes `Loaded::NotRunning` — "sentineld is not reachable …; the new rules take effect at the next boot" — although the daemon is running and answered, and an endless reply grows the client's buffer until the timeout, which reports "did not answer". The client now caps a frame at `MAX_REPLY` (16 MiB, far above any reply the daemon builds; the daemon caps requests at 1 MiB) and types both failures as `BadReply`; `aios apply` reports them as their own warning, also when the new generation turns Sentinel off (a daemon answered, so it is running).

- [x] **Step 1: Write the failing tests**

Append to the `tests` module of `sentinel/crates/sentinel-client/src/lib.rs`:

```rust
    #[test]
    fn a_malformed_reply_is_a_bad_reply() {
        let d = tempfile::tempdir().unwrap();
        let path = serve(d.path(), vec!["{not json"]);
        let mut c = Client::connect(&path).unwrap();
        let e = c.call_raw("Status", serde_json::json!({})).unwrap_err();
        assert!(is_bad_reply(&e), "{e}");
        assert!(!is_timeout(&e));
    }

    #[test]
    fn an_endless_reply_is_a_bad_reply_not_a_hang() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("s.sock");
        let l = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0u8; 4096];
            let _ = s.read(&mut b);
            let chunk = vec![b'x'; 1 << 20];
            for _ in 0..=(MAX_REPLY >> 20) {
                if s.write_all(&chunk).is_err() {
                    return;
                }
            }
        });
        let mut c = Client::connect(&path.to_string_lossy()).unwrap();
        c.set_timeout(Some(std::time::Duration::from_secs(20))).unwrap();
        let e = c.call_raw("Status", serde_json::json!({})).unwrap_err();
        assert!(
            matches!(e.downcast_ref::<BadReply>(), Some(BadReply::TooLarge(_))),
            "{e}"
        );
    }
```

Append to the `tests` module of `aios-cli/crates/aios-exec/src/apply/sentinel.rs`:

```rust
    #[test]
    fn a_malformed_reply_is_its_own_warning_not_an_absent_daemon() {
        let (loaded, _) = load("{not json");
        assert!(matches!(loaded, Loaded::BadReply(_)), "{loaded:?}");
        let w = loaded.warnings_for(false);
        assert_eq!(w.len(), 1, "a daemon that answered is news even when Sentinel is turned off");
        assert!(w[0].contains("cannot read") && !w[0].contains("not reachable"), "{w:?}");
    }

    #[test]
    fn an_oversized_reply_is_a_bad_reply_not_a_timeout() {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("s");
        let l = UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0u8; 1024];
            let _ = s.read(&mut b);
            let chunk = vec![b'x'; 1 << 20];
            for _ in 0..=(sentinel_client::MAX_REPLY >> 20) {
                if s.write_all(&chunk).is_err() {
                    return;
                }
            }
        });
        let loaded = load_generation_within(&sock, "gen-0008", &one_file(), "", "", Duration::from_secs(20));
        assert!(matches!(loaded, Loaded::BadReply(_)), "{loaded:?}");
    }
```

(The test module already imports `Read`, `Write`, `UnixListener` and `Duration`.)

Run: `cd sentinel && cargo test -p sentinel-client; cd ../aios-cli && cargo test -p aios-exec --all-features`
Expected: FAIL to compile — ``cannot find function `is_bad_reply` ``, ``cannot find type `BadReply` ``, ``cannot find value `MAX_REPLY` ``, ``no variant `BadReply` ``.

- [x] **Step 2: The client**

In `sentinel/crates/sentinel-client/src/lib.rs`, add after `is_timeout`:

```rust
/// The largest reply frame the client reads (S5 §3.7, review finding F10).
/// A reply that grows past it without its NUL is an error of its own, not a
/// wait until the timeout. The daemon caps requests at 1 MiB; no reply it
/// builds comes near this.
pub const MAX_REPLY: usize = 16 << 20;

/// A reply that arrived but cannot be used (review finding F10): the daemon
/// is there and answered, so this is neither "not running" nor "no answer".
#[derive(Debug)]
pub enum BadReply {
    /// No NUL within the limit, in bytes.
    TooLarge(usize),
    /// The frame is not JSON.
    Malformed(String),
}

impl std::fmt::Display for BadReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BadReply::TooLarge(limit) => {
                write!(f, "the reply grew past {limit} bytes without ending")
            }
            BadReply::Malformed(e) => write!(f, "the reply is not valid JSON: {e}"),
        }
    }
}

impl std::error::Error for BadReply {}

/// Is `e` a reply that arrived but cannot be used?
pub fn is_bad_reply(e: &anyhow::Error) -> bool {
    e.downcast_ref::<BadReply>().is_some()
}
```

and replace `read_frame` with:

```rust
    fn read_frame(&mut self) -> Result<Value> {
        let mut buf = [0u8; 8192];
        // Bytes already searched for the NUL: each read is searched once.
        let mut scanned = 0;
        loop {
            if let Some(i) = self.pending[scanned..].iter().position(|b| *b == 0) {
                let frame: Vec<u8> = self.pending.drain(..=scanned + i).collect();
                return serde_json::from_slice(&frame[..frame.len() - 1])
                    .map_err(|e| anyhow::Error::new(BadReply::Malformed(e.to_string())));
            }
            scanned = self.pending.len();
            if scanned > MAX_REPLY {
                return Err(anyhow::Error::new(BadReply::TooLarge(MAX_REPLY)));
            }
            let n = self.sock.read(&mut buf)?;
            if n == 0 {
                bail!("sentineld closed the connection");
            }
            self.pending.extend_from_slice(&buf[..n]);
        }
    }
```

- [x] **Step 3: `aios apply`**

In `aios-cli/crates/aios-exec/src/apply/sentinel.rs`, add to `Loaded` after `NoAnswer`:

```rust
    /// The daemon answered with a reply that cannot be read (malformed, or
    /// past the client's size limit; review finding F10). It is running, and
    /// may or may not have loaded the rules.
    BadReply(String),
```

to `warnings`' `match`:

```rust
            Loaded::BadReply(why) => vec![format!(
                "sentineld answered with a reply aios cannot read ({why}); it may or may not \
                 have loaded the new rules: check `sentinel status`, otherwise they take effect \
                 at the next boot"
            )],
```

and to `load_generation_within`'s `match c.call_raw(…)`, before the `Err(e) if sentinel_client::is_timeout(&e)` arm:

```rust
        Err(e) if sentinel_client::is_bad_reply(&e) => Loaded::BadReply(e.to_string()),
```

(`warnings_for` needs no change: only `NotRunning` is silenced when Sentinel is being turned off.)

- [x] **Step 4: Run the tests and the suite**

Run the gates. Expected: PASS — both new client tests and both new `aios-exec` tests (`aios-cli` with `--all-features`); `vmtest all` → `63/63 scenarios passed`.

- [x] **Step 5: Commit**

```bash
git add sentinel/crates/sentinel-client/src/lib.rs aios-cli/crates/aios-exec/src/apply/sentinel.rs
git commit -F - <<'MSG'
fix(sentinel-client,aios-exec): a malformed or oversized reply gets its own warning (review F10, S5 §3.7)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 17: The small fixes, and the quarantine's `socket_sendmsg` in the VM — `quarantine_sendmsg`

**Files:**
- Create: `sentinel/tests/vm/scenarios/quarantine_sendmsg.sh`
- Modify: `sentinel/crates/sentinel-ebpf/src/shim.rs` (the dead wrapper)
- Modify: `sentinel/crates/sentinel-detect/src/beacon.rs`, `tests/beacon.rs`
- Modify: `sentinel/crates/sentineld/src/{lib.rs,main.rs}` (the `eprintln!` that cannot panic)
- Modify: `sentinel/crates/ebpf-loadtest/src/main.rs` (`quarantine-selftest --probe`), `sentinel/tests/vm/README.md`

s3-v2 3.7, the other items. (a) `shim::filename` has no caller; the C `shim_filename` stays, `shim_nd_filename` calls it inside `core.c`. (b) `beacon.rs:122` subtracts consecutive connect times kept in arrival order; the wall clock can step back, and an underflow panics a debug build and wraps a release one into a huge gap. (c) std's `eprintln!` panics when the write fails — `EPIPE` once journald's stream socket is gone — and `threads::exit_on_panic` makes any panic end the daemon: `sentineld` gets an `eprintln!` of its own, defined before its modules so it shadows std's in every one of them, and `main.rs` imports it. (d) The quarantine's `socket_sendmsg` refusal (a UDP `sendto` on an unconnected socket never reaches `socket_connect`) has run in no VM; `ebpf-loadtest quarantine-selftest` learns `--probe sendmsg`. This scenario is coverage, not a fix: it passes on the current code once the probe exists.

- [x] **Step 1: Write the failing tests and the scenario**

Append to `sentinel/crates/sentinel-detect/tests/beacon.rs`:

```rust
#[test]
fn a_wall_clock_that_steps_back_does_not_panic() {
    // The times are kept in arrival order; the last one is earlier.
    let mut b = Beacon::new(cfg());
    for t in [100_000u64, 200_000, 300_000, 400_000, 500_000, 450_000] {
        let _ = b.observe("/tmp/implant", "203.0.113.5", 443, t);
    }
}
```

Append to the `tests` module of `sentinel/crates/sentineld/src/lib.rs`:

```rust
    #[test]
    fn eprintln_survives_a_stderr_whose_reader_is_gone() {
        // fd 2 becomes a pipe with no reader: std's eprintln! would panic
        // with EPIPE (Rust's runtime ignores SIGPIPE). Restored afterwards.
        let mut fds = [0; 2];
        // SAFETY: plain fd syscalls on fds this test owns; fd 2 is put back.
        unsafe {
            assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
            libc::close(fds[0]);
            let saved = libc::dup(2);
            libc::dup2(fds[1], 2);
            crate::eprintln!("sentineld: this line goes nowhere");
            libc::dup2(saved, 2);
            libc::close(saved);
            libc::close(fds[1]);
        }
    }
```

Create `sentinel/tests/vm/scenarios/quarantine_sendmsg.sh`:

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §3.7: a quarantined process's datagram on an
# unconnected UDP socket goes through socket_sendmsg, never socket_connect;
# the guard refuses it there (EPERM), and the parent outside the quarantine
# is not refused. Single process: the loader forks a child into a
# quarantined cgroup. Coverage of an S2 path no scenario ran.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"
timeout 30 ./target/debug/ebpf-loadtest quarantine-selftest --probe sendmsg 2>&1 | tee /tmp/qs.out
assert_contains /tmp/qs.out 'quarantine (sendmsg): child errno 1,'
assert_contains /tmp/qs.out 'quarantine: PASS'
echo "quarantine_sendmsg: PASS"
```

Run: `cd sentinel && cargo test -p sentinel-detect a_wall_clock_that_steps_back_does_not_panic`
Expected: FAIL — `attempt to subtract with overflow` at `beacon.rs:122`.

Run: `cd sentinel && cargo test -p sentineld eprintln_survives`
Expected: FAIL to compile — ``cannot find macro `eprintln` in the crate root``.

Run: `cd sentinel && cargo run -q -p xtask -- vmtest quarantine_sendmsg 2>&1 | cat > ../build/s5-3-t17-red.log; grep -E 'ASSERT|PASS|unexpected' ../build/s5-3-t17-red.log`
Expected: `error: unexpected argument '--probe' found`, then `ASSERT FAIL: 'quarantine (sendmsg): child errno 1,' not in /tmp/qs.out`.

- [x] **Step 2: The fixes**

In `sentinel/crates/sentinel-ebpf/src/shim.rs`, delete `fn shim_filename(filename: *const c_void, out: *mut u8, cap: i32) -> i32;` from the `extern` block and `pub unsafe fn filename(…)` with its doc comment (`grep -rn 'shim::filename\|shim_filename' sentinel/crates/sentinel-ebpf/src` prints nothing afterwards; `core.c` keeps the C function).

In `sentinel/crates/sentinel-detect/src/beacon.rs` `coefficient_of_variation`, replace `.map(|w| (w[1] - w[0]) as f64)` with `.map(|w| w[1].saturating_sub(w[0]) as f64)` and add to its doc comment: `A time earlier than the one before it (the wall clock stepped back) counts as a zero gap.`

In `sentinel/crates/sentineld/src/lib.rs`, add before `pub mod action;`:

```rust
/// `eprintln!` that cannot panic (S5 §3.7). std's panics when the write
/// fails -- `EPIPE` once journald's stream socket is gone -- and a panic
/// ends the daemon (`threads::exit_on_panic`). Defined before the modules,
/// so it shadows std's in every one of them; `main.rs` imports it.
#[macro_export]
macro_rules! eprintln {
    ($($arg:tt)*) => {{
        use ::std::io::Write as _;
        let _ = ::std::writeln!(::std::io::stderr(), $($arg)*);
    }};
}
```

In `sentinel/crates/sentineld/src/main.rs`, add `use sentineld::eprintln;` to the imports.

- [x] **Step 3: The sendmsg probe**

In `sentinel/crates/ebpf-loadtest/src/main.rs`, replace the `QuarantineSelftest,` variant (and its doc comment) with:

```rust
    /// Single-process quarantine check: a forked child in a quarantined
    /// cgroup gets EPERM on the probe, the parent does not. `--probe
    /// sendmsg` sends a UDP datagram on an unconnected socket, which only
    /// socket_sendmsg sees (S5 §3.7).
    QuarantineSelftest {
        #[arg(long, default_value = "connect")]
        probe: String,
    },
```

change `Cmd::QuarantineSelftest => quarantine_selftest(),` to `Cmd::QuarantineSelftest { probe } => quarantine_selftest(&probe),`, add after `probe_connect`:

```rust
/// sendto() of one UDP datagram to a non-loopback address on an unconnected
/// socket: socket_sendmsg's path, never socket_connect's (S5 §3.7). Returns
/// errno (0 if it was sent).
fn probe_sendto() -> i32 {
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK, 0);
        if fd < 0 {
            return -1;
        }
        let mut sa: libc::sockaddr_in = std::mem::zeroed();
        sa.sin_family = libc::AF_INET as u16;
        sa.sin_port = 9u16.to_be();
        sa.sin_addr.s_addr = u32::from_ne_bytes([10, 0, 2, 2]);
        let r = libc::sendto(
            fd,
            b"x".as_ptr() as *const libc::c_void,
            1,
            0,
            &sa as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as u32,
        );
        let e = if r >= 0 { 0 } else { *libc::__errno_location() };
        libc::close(fd);
        e
    }
}
```

and in `quarantine_selftest`: change the signature to `fn quarantine_selftest(probe: &str) -> Result<()>`, add at its top

```rust
    let probe_fn: fn() -> i32 = match probe {
        "connect" => probe_connect,
        "sendmsg" => probe_sendto,
        other => anyhow::bail!("unknown probe {other:?} (connect|sendmsg)"),
    };
```

replace both `probe_connect()` calls in it with `probe_fn()`, and change `println!("quarantine: child errno {child}, parent errno {parent}");` to `println!("quarantine ({probe}): child errno {child}, parent errno {parent}");`.

- [x] **Step 4: Run the tests, the scenarios and the suite**

Run: `cd sentinel && cargo test --workspace`
Expected: PASS.

Run: `cd sentinel && for s in quarantine_sendmsg quarantine; do cargo run -q -p xtask -- vmtest $s 2>&1 | cat > ../build/s5-3-t17-$s.log; grep -E 'ASSERT|PASS|errno' ../build/s5-3-t17-$s.log; done`
Expected: `quarantine (sendmsg): child errno 1, parent errno …` (not 1), `quarantine: PASS`, `quarantine_sendmsg: PASS`; `quarantine` still PASS (its probe is `connect`, the default, and its line now reads `quarantine (connect): …`).

Run the gates. Expected: `64/64 scenarios passed` (if a scenario greps the old `quarantine: child errno` text, it now reads `quarantine (connect): child errno`: update that grep in the same commit).

- [x] **Step 5: README and commit**

Add to `sentinel/tests/vm/README.md` after the `quarantine` row:

```markdown
| `quarantine_sendmsg` | A child in a quarantined cgroup is refused (EPERM) a UDP `sendto` on an unconnected socket — `socket_sendmsg`'s path, which `socket_connect` never sees — and its parent is not. |
```

```bash
git add sentinel/crates/sentinel-ebpf/src/shim.rs sentinel/crates/sentinel-detect \
  sentinel/crates/sentineld/src/lib.rs sentinel/crates/sentineld/src/main.rs \
  sentinel/crates/ebpf-loadtest/src/main.rs sentinel/tests/vm/scenarios/quarantine_sendmsg.sh \
  sentinel/tests/vm/README.md
git commit -F - <<'MSG'
fix(sentinel): the S5 §3.7 small items, and a VM scenario for the quarantine's sendmsg refusal

The dead Rust wrapper of shim_filename goes; the beacon's gap saturates
when the wall clock steps back; sentineld's eprintln! cannot panic on a
closed stderr; quarantine_sendmsg runs the S2 socket_sendmsg path.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 18: Refused writes matched by the refusing mount — `write_refused_identity`

**Files:**
- Create: `sentinel/tests/vm/scenarios/write_refused_identity.sh`
- Modify: `sentinel/crates/sentinel-common/src/wire.rs` (`OpenPayload.mount_root`, `MAX_HOME_BINDS`)
- Modify: `sentinel/crates/sentinel-sys/src/fileid.rs` (`bind_root`)
- Modify: `sentinel/crates/sentinel-ebpf/src/{maps.rs,observe.rs,shim.rs,guard.rs}`, `c/core.c` (`shim_mount_root_id`)
- Modify: `sentinel/crates/sentineld/src/{kernel.rs,loader.rs,resolve.rs,proc.rs,daemon.rs,main.rs}`
- Modify: `sentinel/crates/ebpf-loadtest/src/main.rs` (`MAP_NAMES`, the write-refused JSON), `sentinel/tests/vm/README.md`

s3-v2 3.3; binding amendment 7. Home binds are read-only bind mounts. An fexit on `mnt_get_write_access` emits a `write_refused` record directly when it returns `-EROFS` and the refusing mount's root has a `FileId` in `HOME_BINDS`, which the daemon fills from the targets of its `--home-binds` list that are mount roots now (the bind in place; a planted symlink is no mount root) — at start, on `LoadGeneration` and on every mount-table change (Task 8's hook). No per-task scratch, no pairing with `path_openat`; it also catches unlink, rename and chmod, which `path_openat` never sees, and a write through a symlink, from another mount namespace, or by a writer that has exited. `managed_home` comes from this record alone: the `path_openat` record keeps its path for `path` rules and the context, no longer matched lexically, so one refused write is one `persistence-write`.

**Binding amendment 10 (this task):** the same program is attached to `mnt_want_write` too (`write_refused_want`), and the daemon treats a thread's second record for the same mount within 1 ms as the same refusal. The reason is the call graph: `open_last_lookups`, `do_unlinkat`, `do_renameat2` and `chmod_common` reach `mnt_get_write_access` through `mnt_want_write`, in `fs/namespace.c`, where the compiler may inline it — then an fexit on it never sees a create, an unlink, a rename or a chmod; and an `O_WRONLY` open of an existing file on a read-only mount is refused twice on its way (`open_last_lookups` asks `mnt_want_write`, then `do_dentry_open` asks `mnt_get_write_access`). Both fexits and the 1 ms merge give one record per refusal whether or not this kernel build inlines, and a kernel update that changes the inlining changes nothing. `TRACING_PROGRAMS` 6 → 8, `OTHER_PROGRAMS` 10 → 12, `PINNED_LINKS` 49 → 51, `MAP_NAMES` 27 → 28.

**Risky steps:** the hot path. Both functions run on every write-open of a regular file and every `mnt_want_write` caller; the fexits return at the `-EROFS` test, so the cost is the trampoline. `OpenPayload` grows from 264 to 288 bytes (still below `ExecPayload`, so `RawEvent` stays 616), and every writer of `payload.open` must now set `mount_root` (ring memory is not zeroed): `grep -n 'payload.open' sentinel/crates/sentinel-ebpf/src/*.rs` lists `try_open`, `try_write_refused`, `guard::report` and the new program. This changes how `persistence-write` matches, which `make e2e` tests 05–07 assert (binding amendment 9).

- [x] **Step 1: Write the failing scenario**

Create `sentinel/tests/vm/scenarios/write_refused_identity.sh`:

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §3.3: a refused write on a home bind is
# matched by the identity of the refusing mount, so it raises
# persistence-write however it was made: through the bound path, through a
# symlink, from another mount namespace, as an unlink, rename or chmod
# (which never reach path_openat), and by a writer that has exited by the
# time the daemon reads it -- one alert per refused write. A refused write
# on a read-only mount that is no home bind raises nothing. The old daemon
# matched the path_openat record's path lexically: the symlink, the unlink,
# the rename and the chmod went unseen.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/wri
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts $D/src $D/home/u/.config/autostart $D/ro
# The bind sources live on a tmpfs, as /etc/aios/home lives on @etc-live.
mount -t tmpfs -o size=8m tmpfs $D/src
mkdir -p $D/src/autostart
echo keep >$D/src/autostart/keep.desktop
echo 'export A=1' >$D/src/bashrc
: >$D/home/u/.bashrc
mount --bind $D/src/autostart $D/home/u/.config/autostart
mount -o remount,bind,ro $D/home/u/.config/autostart
mount --bind $D/src/bashrc $D/home/u/.bashrc
mount -o remount,bind,ro $D/home/u/.bashrc
mount -t tmpfs -o ro,size=1m tmpfs $D/ro
printf '%s\n' "# Written by aios. Do not edit." "$D/home/u/.config/autostart/" "$D/home/u/.bashrc" \
    >$D/home-binds
cat >$D/rules/wri.toml <<'TOML'
[[rule]]
id       = "persistence-write"
desc     = "Write attempt on a manifest-managed home file"
on       = "write_refused"
severity = "medium"
action   = "alert"
match    = { managed_home = true }
TOML

./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state --home-binds $D/home-binds \
    >$D/out 2>$D/err &
wait_ready $D/err

count() {
    timeout 20 $CLI alerts --json >$D/a.json 2>&1 || {
        echo "ASSERT FAIL: alerts failed"; cat $D/a.json; exit 1; }
    grep -c '"rule": "persistence-write"' $D/a.json || true
}
# attempt DESC CMD...: CMD is refused with EROFS, and raises exactly one
# more persistence-write (waited for, then held: a second would be a double).
attempt() {
    desc=$1
    shift
    before=$(count)
    rc=0
    "$@" 2>$D/e.out || rc=$?
    { [ "$rc" -ne 0 ] && grep -q 'Read-only file system' $D/e.out; } || {
        echo "ASSERT FAIL: $desc was not refused with EROFS (rc $rc): $(cat $D/e.out)"; exit 1; }
    i=0
    until [ "$(count)" -gt "$before" ]; do
        i=$((i + 1))
        [ "$i" -le 50 ] || { echo "ASSERT FAIL: $desc: no persistence-write alert"; cat $D/a.json; exit 1; }
        sleep 0.2
    done
    sleep 0.5 # the drain: a double record would land within this
    after=$(count)
    [ "$after" -eq $((before + 1)) ] || {
        echo "ASSERT FAIL: $desc: $((after - before)) persistence-write alerts, want 1"; exit 1; }
    echo "$desc: refused, one persistence-write"
}

attempt "a write through the bound path" sh -c "echo y >>$D/home/u/.bashrc"
ln -s $D/home/u/.bashrc $D/link
attempt "a write through a symlink" sh -c "echo y >>$D/link"
attempt "a create in the bound directory" touch $D/home/u/.config/autostart/evil.desktop
attempt "a create from a private mount namespace" \
    unshare -m --propagation private touch $D/home/u/.config/autostart/evil2.desktop
attempt "an unlink" rm -f $D/home/u/.config/autostart/keep.desktop
attempt "a rename" mv $D/home/u/.config/autostart/keep.desktop $D/home/u/.config/autostart/moved.desktop
attempt "a mode change" chmod 600 $D/home/u/.bashrc
attempt "a writer that exits at once" sh -c "echo \$\$ >$D/w.pid; echo y >>$D/home/u/.bashrc"
python3 - "$(cat $D/w.pid)" $D/a.json <<'PY' || { echo "ASSERT FAIL: the alert does not name the exited writer"; exit 1; }
import json, sys
pid, path = int(sys.argv[1]), sys.argv[2]
hits = [a for a in json.load(open(path)) if a["rule"] == "persistence-write"]
sys.exit(0 if any((a.get("process") or {}).get("pid") == pid
                  and a["event"].get("bind") == "/tmp/wri/home/u/.bashrc" for a in hits) else 1)
PY
echo "the last alert names the exited writer and the bind"

n=$(count)
rc=0
touch $D/ro/x 2>/dev/null || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: a write on the read-only tmpfs succeeded"; exit 1; }
attempt_marker() { sh -c "echo y >>$D/home/u/.bashrc" 2>/dev/null || true; }
attempt_marker
i=0
until [ "$(count)" -gt "$n" ]; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: the marker raised nothing"; exit 1; }
    sleep 0.2
done
[ "$(count)" -eq $((n + 1)) ] || { echo "ASSERT FAIL: a read-only mount that is no home bind raised persistence-write"; exit 1; }
echo "a read-only mount that is no home bind: nothing"
assert_contains $D/err '2 of 2 home binds in place, watched by identity'
expect_criticals $D/a.json
echo "write_refused_identity: PASS"
```

Run: `cd sentinel && cargo run -q -p xtask -- vmtest write_refused_identity 2>&1 | cat > ../build/s5-3-t18-red.log; grep -E 'ASSERT|PASS|refused' ../build/s5-3-t18-red.log`
Expected: `a write through the bound path: refused, one persistence-write` (the lexical match), then `ASSERT FAIL: a write through a symlink: no persistence-write alert`.

- [x] **Step 2: Write the failing unit tests**

Append to the `tests` module of `sentinel/crates/sentinel-common/src/wire.rs`:

```rust
    #[test]
    fn a_refused_write_carries_the_refusing_mounts_root() {
        assert_eq!(core::mem::offset_of!(OpenPayload, mount_root), 264);
        assert_eq!(size_of::<OpenPayload>(), 288);
        assert!(size_of::<OpenPayload>() <= size_of::<ExecPayload>());
        assert_eq!(size_of::<RawEvent>(), 616);
    }
```

Append to the `tests` module of `sentinel/crates/sentinel-sys/src/fileid.rs`:

```rust
    #[test]
    fn a_bind_root_is_a_mount_root_and_never_a_symlink_to_one() {
        assert!(bind_root(Path::new("/proc")).unwrap().is_some());
        let d = tempfile::tempdir().unwrap();
        assert_eq!(bind_root(d.path()).unwrap(), None);
        let l = d.path().join("l");
        std::os::unix::fs::symlink("/proc", &l).unwrap();
        assert_eq!(bind_root(&l).unwrap(), None, "a planted symlink is no bind");
        assert!(bind_root(&d.path().join("missing")).is_err());
    }
```

In `sentinel/crates/sentineld/src/resolve.rs` `tests`: add `mount_root: FileId::NONE,` to `open_payload`'s `OpenPayload` literal; delete `write_refused_sets_managed_home_for_a_bind_target`, `write_refused_under_a_bound_directory_is_managed_home`, `a_refused_create_in_a_bound_directory_reaches_persistence_write`, the helper `managed`, `a_relative_path_is_joined_onto_the_actors_cwd`, `slashes_dots_and_dotdots_are_normalised`, `a_relative_path_with_no_known_cwd_matches_nothing`, `the_recorded_path_stays_as_spelled`, `normalize_path_never_climbs_above_root` and `home_binds_directory_entries_match_by_prefix`; replace `home_binds_parse_skips_comments_and_blanks` with the last test below; and add:

```rust
    fn refused_by(root: FileId) -> RawEvent {
        let mut p = open_payload(b"", 0);
        // SAFETY: open_payload built the open variant.
        unsafe {
            p.open.mount_root = root;
        }
        RawEvent {
            hdr: hdr(EventKind::WriteRefused, 200),
            payload: p,
        }
    }

    #[test]
    fn a_refusal_by_a_home_binds_mount_is_managed_home_and_names_the_bind() {
        let (t, src) = fixture();
        let mut binds = HomeBinds::parse("/home/user/.config/autostart/\n/home/user/.bashrc\n");
        let id = FileId::dev(0, 40, 7);
        binds.set_ids(vec![("/home/user/.bashrc".to_string(), id)]);
        let r = Resolved::from_raw(&refused_by(id), &t, &src, &binds).unwrap();
        assert!(r.managed_home);
        assert_eq!(r.detail["bind"], "/home/user/.bashrc");
        let other = Resolved::from_raw(&refused_by(FileId::dev(0, 41, 7)), &t, &src, &binds).unwrap();
        assert!(!other.managed_home, "another read-only mount");
    }

    #[test]
    fn a_path_record_matches_no_bind_by_its_spelling() {
        // The mount-identity record is what says managed_home (S5 §3.3): the
        // path_openat record of the same refusal carries the path only.
        let (t, src) = fixture();
        let binds = HomeBinds::parse("/home/user/.bashrc\n");
        let ev = RawEvent {
            hdr: hdr(EventKind::WriteRefused, 200),
            payload: open_payload(b"/home/user/.bashrc", 0),
        };
        let r = Resolved::from_raw(&ev, &t, &src, &binds).unwrap();
        assert!(!r.managed_home);
        assert_eq!(r.path, "/home/user/.bashrc");
    }

    #[test]
    fn a_refusal_on_a_bind_reaches_persistence_write() {
        let rules_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../manifest/sentinel/rules");
        let rules = sentinel_rules::load_dir(&rules_dir).expect("default pack");
        let (_tables, user) = sentinel_rules::matcher::compile_all(&rules).expect("compiles");
        let rule = user
            .iter()
            .find(|u| rules[u.index as usize].id == "persistence-write")
            .expect("persistence-write is a user rule");
        let (t, src) = fixture();
        let mut binds = HomeBinds::parse("/home/user/.config/autostart/\n");
        let id = FileId::dev(0, 40, 9);
        binds.set_ids(vec![("/home/user/.config/autostart".to_string(), id)]);
        let r = Resolved::from_raw(&refused_by(id), &t, &src, &binds).unwrap();
        assert!(rule.matches(&r.as_event()));
    }

    #[test]
    fn home_binds_list_their_targets_without_comments_or_slashes() {
        let b = HomeBinds::parse(
            "# Written by aios. Do not edit.\n\n  /home/u/.local/bin/  \n/home/u/.bashrc\n   # x\n/\n",
        );
        assert_eq!(b.targets(), vec!["/home/u/.bashrc", "/home/u/.local/bin"]);
    }
```

In `sentinel/crates/sentineld/src/daemon.rs` `tests`, add:

```rust
    const PW_PACK: &str = r#"
[[rule]]
id = "persistence-write"
on = "write_refused"
severity = "medium"
action = "alert"
match = { managed_home = true }
"#;

    fn refused(tid: u32, root: sentinel_common::wire::FileId, ts_ns: u64) -> RawEvent {
        let mut ev = exec_event(200);
        ev.hdr.kind = EventKind::WriteRefused as u8;
        ev.hdr.tid = tid;
        ev.hdr.ts_ns = ts_ns;
        // SAFETY: plain data; the open variant is written whole here.
        unsafe {
            ev.payload.open = std::mem::zeroed();
            ev.payload.open.mount_root = root;
        }
        ev
    }

    #[test]
    fn one_refusal_reported_twice_within_a_millisecond_is_one_alert() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        let rules = sentinel_rules::load_files(&[("pw.toml".to_string(), PW_PACK.to_string())].into())
            .unwrap();
        d.rules = crate::engine::RuleSet::compile(rules).unwrap();
        let id = sentinel_common::wire::FileId::dev(0, 40, 7);
        d.binds = crate::resolve::HomeBinds::parse("/home/u/.bashrc\n");
        k.home_binds.insert("/home/u/.bashrc".to_string(), id);
        d.refresh_binds(k.as_mut());
        d.on_event(&refused(200, id, 1_000_000), k.as_mut());
        d.on_event(&refused(200, id, 1_400_000), k.as_mut()); // the same refusal
        d.on_event(&refused(201, id, 1_500_000), k.as_mut()); // another thread
        d.on_event(&refused(200, id, 9_000_000), k.as_mut()); // a later write
        let n = d
            .store
            .read_all()
            .unwrap()
            .iter()
            .filter(|a| a.rule == "persistence-write")
            .count();
        assert_eq!(n, 3);
    }
```

In `sentinel/crates/sentineld/src/loader.rs` `tests`, in `the_trust_maps_and_links_are_pinned` change `assert_eq!(MAP_NAMES.len(), 27);` to `28` and `assert_eq!(PINNED_LINKS.len(), 49);` to `51`, and add:

```rust
    #[test]
    fn a_refused_write_is_reported_from_both_write_access_checks() {
        assert!(TRACING_PROGRAMS.contains(&("write_refused_mount", "mnt_get_write_access", true)));
        assert!(TRACING_PROGRAMS.contains(&("write_refused_want", "mnt_want_write", true)));
        for p in ["write_refused_mount", "write_refused_want"] {
            assert!(OTHER_PROGRAMS.contains(&p) && PINNED_LINKS.contains(&p), "{p}");
        }
        assert!(MAP_NAMES.contains(&"HOME_BINDS"));
    }
```

Run: `cd sentinel && cargo test -p sentinel-common -p sentinel-sys -p sentineld`
Expected: FAIL to compile — ``no field `mount_root` on type `OpenPayload` ``, ``cannot find function `bind_root` ``, ``no method named `set_ids` ``, ``no field `home_binds` on type `FakeKernel` ``.

- [x] **Step 3: The ABI and `bind_root`**

In `sentinel/crates/sentinel-common/src/wire.rs`, add to `OpenPayload` after `mode`:

```rust
    /// A refused write's refusing mount, by the `FileId` of its root (S5
    /// §3.3): set by `write_refused_mount`, `FileId::NONE` on every other
    /// record.
    pub mount_root: FileId,
```

and after `MAX_BPF_LOADERS`:

```rust
/// Capacity of `HOME_BINDS` (S5 §3.3): the home binds watched by identity.
pub const MAX_HOME_BINDS: usize = 64;
```

In `sentinel/crates/sentinel-sys/src/fileid.rs`, add after `fs_root`:

```rust
/// The `FileId` a home-bind target has while its bind is in place (S5
/// §3.3): `path` itself, not followed, must be the root of a mount -- then
/// its identity is the bind's source, which the kernel reads from the
/// refusing mount's root in every namespace's copy. `Ok(None)` when it is
/// no mount root: not mounted (yet), or a planted symlink.
pub fn bind_root(path: &Path) -> io::Result<Option<FileId>> {
    let c = cpath(path)?;
    let sx = statx_at(
        libc::AT_FDCWD,
        &c,
        libc::AT_SYMLINK_NOFOLLOW,
        libc::STATX_INO,
    )?;
    let attr = libc::STATX_ATTR_MOUNT_ROOT as u64;
    if sx.stx_attributes_mask & attr == 0 || sx.stx_attributes & attr == 0 {
        return Ok(None);
    }
    // A mount root is never a symlink: following it opens the same inode.
    of_path(path).map(Some)
}
```

- [x] **Step 4: The kernel side**

In `sentinel/crates/sentinel-ebpf/src/maps.rs`, add `MAX_HOME_BINDS` to the `sentinel_common::wire` import and, after `BPF_LOADERS`:

```rust
/// The home binds in place, by the `FileId` of each bind's root -- its
/// source (S5 §3.3): a write the mount refuses is reported as
/// `write_refused` whatever path, symlink or namespace led there.
#[map]
pub static HOME_BINDS: HashMap<FileId, u8> = HashMap::with_max_entries(MAX_HOME_BINDS as u32, 0);
```

Append to `sentinel/crates/sentinel-ebpf/c/core.c`:

```c
/* ---- refused writes (S5 §3.3) ---- */

/* The FileId of the root of the mount behind a struct vfsmount*: for a bind
 * mount, the inode of its source -- the same in every namespace's copy. */
int shim_mount_root_id(const void *vfsmnt, struct sentinel_file_id *o)
{
	const struct vfsmount *m = vfsmnt;
	const struct dentry *d = 0;
	const struct inode *inode = 0;

	if (BPF_CORE_READ_INTO(&d, m, mnt_root) || !d)
		return -1;
	if (BPF_CORE_READ_INTO(&inode, d, d_inode) || !inode)
		return -1;
	return file_id_of(inode, o);
}
```

In `sentinel/crates/sentinel-ebpf/src/shim.rs`, add `fn shim_mount_root_id(vfsmnt: *const c_void, out: *mut FileId) -> i32;` and:

```rust
/// `FileId` of the root of the mount behind a `struct vfsmount*` (S5 §3.3).
pub unsafe fn mount_root_id(vfsmnt: *const c_void) -> Option<FileId> {
    let mut o = FileId::NONE;
    (shim_mount_root_id(vfsmnt, &mut o) == 0 && o.is_set()).then_some(o)
}
```

In `sentinel/crates/sentinel-ebpf/src/observe.rs`: in `try_open`'s record add `(*p).payload.open.mount_root = sentinel_common::wire::FileId::NONE;` after `(*p).payload.open.mode = d.mode;`; in `try_write_refused` add `path.mount_root = sentinel_common::wire::FileId::NONE;` after `path.mode = 0;`; and append after `try_write_refused` (it reuses `EROFS_RET`):

```rust
/// fexit mnt_get_write_access(struct vfsmount *m) -> int (S5 §3.3): a write
/// refused because the mount is read-only.
#[fexit(function = "mnt_get_write_access")]
pub fn write_refused_mount(ctx: FExitContext) -> i32 {
    unsafe {
        let _ = try_write_refused_mount(&ctx);
    }
    0
}

/// fexit mnt_want_write(struct vfsmount *m) -> int (S5 §3.3, binding
/// amendment 10): the same, where `mnt_get_write_access` may be inlined --
/// create, unlink, rename, chmod. The daemon merges a refusal both report.
#[fexit(function = "mnt_want_write")]
pub fn write_refused_want(ctx: FExitContext) -> i32 {
    unsafe {
        let _ = try_write_refused_mount(&ctx);
    }
    0
}

/// Report a `-EROFS` whose refusing mount's root is a home bind
/// (`HOME_BINDS`), whatever path, symlink or mount namespace led there.
/// Observe only.
unsafe fn try_write_refused_mount(ctx: &FExitContext) -> Result<(), ()> {
    // An int return: only the low 32 bits of the slot are the value.
    let ret: i64 = ctx.arg(1);
    if ret as i32 != EROFS_RET as i32 {
        return Err(());
    }
    let m: *const c_void = ctx.arg(0);
    let id = shim::mount_root_id(m).ok_or(())?;
    if crate::maps::HOME_BINDS.get(&id).is_none() {
        return Err(());
    }
    let mut e = emit::reserve().ok_or(())?;
    let p = e.as_mut_ptr();
    let Some(core) = facts_kern::fill_header(p, EventKind::WriteRefused as u8) else {
        e.discard(0);
        return Err(());
    };
    facts_kern::set_uid_facts(p, core.uid);
    let o = &mut (*p).payload.open;
    o.path[0] = 0;
    o.path_len = 0;
    o.dev_class = 0;
    o._pad = 0;
    o.mode = 0;
    o.mount_root = id;
    (*p).hdr.matched_rule = crate::engine::evaluate_event(p).matched;
    e.submit(0);
    Ok(())
}
```

In `sentinel/crates/sentinel-ebpf/src/guard.rs` `report`, add `(*p).payload.open.mount_root = sentinel_common::wire::FileId::NONE;` after `(*p).payload.open.path_len = 0;`.

- [x] **Step 5: Load, attach, pin; the kernel learns the binds**

In `sentinel/crates/sentineld/src/loader.rs`:

- `MAP_NAMES`: append `"HOME_BINDS",` (`[&str; 28]`).
- `TRACING_PROGRAMS`: append `("write_refused_mount", "mnt_get_write_access", true),` and `("write_refused_want", "mnt_want_write", true),` (`[(&str, &str, bool); 8]`).
- `OTHER_PROGRAMS`: append `"write_refused_mount", "write_refused_want"` (`[&str; 12]`); `PINNED_LINKS`: add both after `"write_refused",` (`[&str; 51]`).
- In `impl Kernel for RealKernel`, add:

```rust
    fn refresh_home_binds(
        &mut self,
        targets: &[String],
    ) -> Result<Vec<(String, sentinel_common::wire::FileId)>, KernelError> {
        use sentinel_common::wire::MAX_HOME_BINDS;
        let mut found = Vec::new();
        for t in targets {
            match sentinel_sys::fileid::bind_root(Path::new(t)) {
                Ok(Some(id)) => found.push((t.clone(), id)),
                Ok(None) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => eprintln!("sentineld: home bind {t}: {e}"),
            }
        }
        if found.len() > MAX_HOME_BINDS {
            eprintln!(
                "sentineld: {} home binds in place; the first {MAX_HOME_BINDS} are watched by identity",
                found.len()
            );
            found.truncate(MAX_HOME_BINDS);
        }
        // As reseed_sysfiles: insert, then clear what is gone.
        let mut m = hash_map::<PodFileId, u8>(&mut self.bpf, "HOME_BINDS")?;
        for (_, id) in &found {
            m.insert(&PodFileId(*id), &1u8, 0)
                .map_err(|e| map_err("HOME_BINDS", show_file_id(id), chain(&e)))?;
        }
        let stale: Vec<PodFileId> = m
            .keys()
            .filter_map(Result::ok)
            .filter(|k| !found.iter().any(|(_, id)| *id == k.0))
            .collect();
        for k in stale {
            m.remove(&k)
                .map_err(|e| KernelError(format!("HOME_BINDS: clear: {}", chain(&e))))?;
        }
        Ok(found)
    }
```

In `sentinel/crates/sentineld/src/kernel.rs`, add to `trait Kernel` after `refresh_usr`:

```rust
    /// The home binds in place now (S5 §3.3): each target that is a mount
    /// root, by the identity of its root -- the bind's source -- written to
    /// `HOME_BINDS`. Returns `(target, identity)` for each.
    fn refresh_home_binds(
        &mut self,
        targets: &[String],
    ) -> Result<Vec<(String, sentinel_common::wire::FileId)>, KernelError>;
```

to `FakeKernel` after `usr_alert`:

```rust
    /// The home binds in place, by target.
    pub home_binds: HashMap<String, sentinel_common::wire::FileId>,
```

and to its `impl`:

```rust
    fn refresh_home_binds(
        &mut self,
        targets: &[String],
    ) -> Result<Vec<(String, sentinel_common::wire::FileId)>, KernelError> {
        self.record(format!("refresh_home_binds {}", targets.len()))?;
        Ok(targets
            .iter()
            .filter_map(|t| self.home_binds.get(t).map(|id| (t.clone(), *id)))
            .collect())
    }
```

In `sentinel/crates/ebpf-loadtest/src/main.rs`: `MAP_NAMES` append `"HOME_BINDS",`; in `event_json`'s `WriteRefused` branch replace `format!(",\"path\":\"{}\"", path)` with `format!(",\"path\":\"{}\",\"mount_root\":{}", path, o.mount_root.is_set())`.

- [x] **Step 6: The daemon matches by identity**

In `sentinel/crates/sentineld/src/resolve.rs`:

- Add `FileId` to the `sentinel_common::wire` import. Replace `HomeBinds` (struct, `parse`, `contains`) with:

```rust
/// The manifest-managed home targets (Base ISO §4.4), from the rendered home
/// binds file, and the identity each has while its bind is in place (S5
/// §3.3): `managed_home = true` holds for a write the mount with that root
/// refused, whatever path, symlink or namespace led there.
#[derive(Debug, Clone, Default)]
pub struct HomeBinds {
    files: HashSet<String>,
    /// Directory entries without their trailing slash.
    dirs: Vec<String>,
    /// Each target whose bind is in place, by its root's identity.
    ids: std::collections::HashMap<FileId, String>,
}

impl HomeBinds {
    /// Parse the rendered list: one absolute path per line, blank lines and
    /// `#` comments skipped, a trailing `/` marking a directory.
    pub fn parse(text: &str) -> HomeBinds {
        let mut b = HomeBinds::default();
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match line.strip_suffix('/') {
                Some(dir) if !dir.is_empty() => b.dirs.push(dir.to_string()),
                Some(_) => {} // a bare "/" is no bind
                None => {
                    b.files.insert(line.to_string());
                }
            }
        }
        b
    }

    /// Every target, sorted: what the kernel side looks up (S5 §3.3).
    pub fn targets(&self) -> Vec<String> {
        let mut t: Vec<String> = self.files.iter().chain(&self.dirs).cloned().collect();
        t.sort();
        t
    }

    /// The binds in place now, as `(target, identity of its root)`.
    pub fn set_ids(&mut self, found: Vec<(String, FileId)>) {
        self.ids = found.into_iter().map(|(t, id)| (id, t)).collect();
    }

    /// The target whose bind's root has identity `id`.
    pub fn bind_of(&self, id: &FileId) -> Option<&str> {
        self.ids.get(id).map(String::as_str)
    }

    /// How many binds are in place now.
    pub fn in_place(&self) -> usize {
        self.ids.len()
    }
}
```

- Delete `normalize_path` (with its doc comment).
- In `from_raw`, declare `let mut bind: Option<String> = None;` next to `let mut path = String::new();`, and in the `EventKind::Open | EventKind::WriteRefused` arm, after `detail["mode"] = o.mode.into();`:

```rust
                if o.mount_root.is_set() {
                    detail["mount_root"] = file_id_json(&o.mount_root);
                    bind = binds.bind_of(&o.mount_root).map(str::to_string);
                    if let Some(b) = &bind {
                        detail["bind"] = b.clone().into();
                    }
                }
```

- Replace the `managed_home` block (its comment and the `let managed_home = matches!(…) && normalize_path(…)…;` statement) with:

```rust
        // S5 §3.3: a refused write is on a home bind when the mount that
        // refused it has a bind's root -- matched by identity, never by the
        // path the writer spelled (a symlink, another namespace).
        let managed_home = kind == EventKind::WriteRefused && bind.is_some();
```

- `ProcSource::cwd` loses its only caller: delete it from the trait (`proc.rs`, the default after `fn canonical_path`'s), from `RealProc` and `FakeProc`, `FakeProc.cwds`, and the test `real_proc_reads_its_own_cwd`.

In `sentinel/crates/sentineld/src/daemon.rs`:

- Add to `Daemon` after `exe_on`:

```rust
    /// The last refused write by mount identity per thread (S5 §3.3), to
    /// merge one refusal the two write-access fexits both report.
    refusals: std::collections::HashMap<(u32, sentinel_common::wire::FileId), u64>,
```

  initialised with `refusals: std::collections::HashMap::new(),`.
- In `on_event`, right after `let Some(kind) = EventKind::from_u8(ev.hdr.kind) else { return; };`:

```rust
        // S5 §3.3: one refused write can be refused twice on its way -- an
        // open's lookup (mnt_want_write), then its file (do_dentry_open) --
        // and both fexits report it: a thread's second record for the same
        // mount within 1 ms is the same refusal.
        if kind == EventKind::WriteRefused {
            // SAFETY: the kernel wrote the open variant for this kind.
            let root = unsafe { ev.payload.open }.mount_root;
            if root.is_set() && self.repeated_refusal(ev.hdr.tid, root, ev.hdr.ts_ns) {
                return;
            }
        }
```

- Add after `check_exe_on`:

```rust
    /// Whether thread `tid`'s refusal on the mount whose root is `root`, at
    /// `ts_ns`, repeats one reported less than 1 ms before (S5 §3.3).
    fn repeated_refusal(&mut self, tid: u32, root: sentinel_common::wire::FileId, ts_ns: u64) -> bool {
        const SAME_REFUSAL_NS: u64 = 1_000_000;
        if self.refusals.len() > 256 {
            self.refusals
                .retain(|_, t| ts_ns.saturating_sub(*t) < SAME_REFUSAL_NS);
        }
        let prev = self.refusals.insert((tid, root), ts_ns);
        prev.is_some_and(|t| ts_ns.saturating_sub(t) < SAME_REFUSAL_NS)
    }

    /// Which home binds are in place, by identity (S5 §3.3): at start, on
    /// `LoadGeneration` and on every mount-table change.
    pub fn refresh_binds(&mut self, k: &mut dyn Kernel) {
        let targets = self.binds.targets();
        if targets.is_empty() {
            return;
        }
        match k.refresh_home_binds(&targets) {
            Ok(found) => {
                if found.len() != self.binds.in_place() {
                    eprintln!(
                        "sentineld: {} of {} home binds in place, watched by identity",
                        found.len(),
                        targets.len()
                    );
                }
                self.binds.set_ids(found);
            }
            Err(e) => eprintln!("sentineld: home binds: {e}"),
        }
    }
```

- In `load_generation`, change the Task 5 block to:

```rust
        // S5 §3.1: what the new rules' exe_on paths name, said once; S5
        // §3.3: the binds in place.
        if let Ok(mut k) = kernel.lock() {
            self.check_exe_on(k.as_ref());
            self.refresh_binds(k.as_mut());
        }
```

- At the end of `filesystems_changed`, add `self.refresh_binds(k);`.

In `sentinel/crates/sentineld/src/main.rs`, change the Task 5 start block to:

```rust
    if let Ok(mut k) = kernel.lock() {
        daemon.check_exe_on(k.as_ref());
        // S5 §3.3: the home binds in place, by identity.
        daemon.refresh_binds(k.as_mut());
    }
```

- [x] **Step 7: Run the tests, the scenarios and the suite**

Run: `cd sentinel && cargo test --workspace`
Expected: PASS (`grep -rn 'normalize_path\|binds.contains\|\.cwd(\|cwds' sentinel/crates/sentineld/src` prints nothing).

Run: `cd sentinel && for s in write_refused_identity write_refused; do cargo run -q -p xtask -- vmtest $s 2>&1 | cat > ../build/s5-3-t18-$s.log; grep -E 'ASSERT|PASS|refused|nothing|names' ../build/s5-3-t18-$s.log; done`
Expected: the eight `…: refused, one persistence-write` lines, `the last alert names the exited writer and the bind`, `a read-only mount that is no home bind: nothing`, `critical alerts: `, `write_refused_identity: PASS`; `write_refused` (the `path_openat` record through `ebpf-loadtest`) unchanged.

If a create, an unlink, a rename or a mode change raises no alert, `mnt_want_write`'s fexit did not attach or did not fire: read `$D/err` for the attach line before anything else. If one raises two, the 1 ms merge did not apply: check that both records carry the same `tid` (the header's `tid`, not `pid`).

Run the gates. Expected: `65/65 scenarios passed`.

- [x] **Step 8: README and commit**

Add to `sentinel/tests/vm/README.md` after the `write_refused` row:

```markdown
| `write_refused_identity` | A refused write on a read-only home bind (`--home-binds`; sources on a tmpfs) raises exactly one `persistence-write` however it is made: through the bound path, a symlink, a private mount namespace, as a create, an unlink, a rename or a mode change, and by a writer that exited at once (the alert names its pid and the bind). A refused write on a read-only tmpfs that is no home bind raises nothing. No critical alert. The old daemon matched the path lexically. |
```

```bash
git add sentinel/crates/sentinel-common sentinel/crates/sentinel-sys sentinel/crates/sentinel-ebpf \
  sentinel/crates/sentineld sentinel/crates/ebpf-loadtest \
  sentinel/tests/vm/scenarios/write_refused_identity.sh sentinel/tests/vm/README.md
git commit -F - <<'MSG'
feat(sentinel): refused writes are matched by the refusing mount's identity (S5 §3.3)

fexits on mnt_get_write_access and mnt_want_write report an -EROFS whose
mount root is a home bind (HOME_BINDS, refreshed at start, on
LoadGeneration and on mount changes): a symlink, another namespace, an
exited writer, unlink, rename and chmod all raise persistence-write, once.
The path_openat record keeps its path and no longer matches lexically.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 19: Full verification, the installed system, the ABI notes and the spec

**Files:**
- Modify: `sentinel/crates/sentinel-ebpf/README.md`, `docs/superpowers/specs/2026-12-02-sentinel-s5-design.md` (*As built* notes under §3.1–§3.7; a new §3.9; the §1.8 and §2.8 items §3 closes), `sentinel/tests/vm/README.md` (check), this plan's Status line

Detection and the base image changed (Tasks 9–14, 18: `/var/tmp`, the module rules, the commit path, `persistence-write` by identity), so besides the gates this task builds the ISO and runs the installed-system session. `tests/e2e/test_e2e.py` test 03 now also checks `/var/tmp` (Task 9), and tests 05–07 assert `persistence-write` (binding amendment 9).

**Risky steps:** `make e2e` is the first run of the commit ring, the identity binds and the nested `/var/tmp` under systemd 262 on btrfs. A `persistence-write` that does not come in test 05 is Task 18's (the daemon's journal says `N of M home binds in place, watched by identity` once the binds are up; none means the targets were no mount roots when it looked); a boot that stops before `generation N ready` is `aios-root.sh`'s (the log says which step). A failure is a finding for the *As built* notes and is fixed in its own commit before this one, never papered over.

- [x] **Step 1: The whole suite**

Run:

```bash
cd sentinel && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
cd ../aios-cli && cargo fmt --all -- --check && cargo test --workspace --all-features
cd .. && make check
```

Expected: PASS throughout — fmt and clippy clean in both workspaces, every test, the eBPF object build (no build-host path), the static `sentineld` check, shellcheck (the nine new scenarios and `aios-root.sh` included), bats, `unit-check`, pytest.

- [x] **Step 2: Every VM scenario**

Run: `cd sentinel && cargo run -q -p xtask -- vmtest all 2>&1 | cat > ../build/s5-3-vmtest-all.log; tail -70 ../build/s5-3-vmtest-all.log`
Expected: `65/65 scenarios passed` — the 56 after §2 plus `exe_on_namespace`, `exe_on_mount_root`, `lockdown_namespace`, `module_sources`, `module_autoload_user`, `exec_commit`, `stdio_socket_kernel`, `quarantine_sendmsg`, `write_refused_identity`. `ls sentinel/tests/vm/scenarios/*.sh | wc -l` prints 65, and `grep -c '^| \`' sentinel/tests/vm/README.md` prints 65. Note the `sentineld VmRSS after the storm` line `exec_commit` prints (both rings touched) for §3.9.

- [ ] **Step 3: The installed system**

Run:

```bash
export PATH="$PWD/build/hosttools/bin:$PWD/build/hosttools/root/usr/bin:$PATH"
make iso SUDO=
make e2e
```

Expected: the ISO builds unprivileged; `make e2e` passes all 9 tests of `tests/e2e/test_e2e.py`, as after §2: test 03 sees `/var/tmp` as inode 256 on its own device, mode 1777, and the runtime file gone after the reboot; test 05's refused `touch` in the autostart bind raises `persistence-write`; the gen-2 apply reports its Sentinel lines; every reboot completes.

- [x] **Step 4: The kernel ABI notes**

In `sentinel/crates/sentinel-ebpf/README.md` (find each place by its heading; §2's Task 15 edits the same file):

- The opening paragraph's sizes: `` `EventHeader` is 80 bytes, `KConfig` 40, `FileId` 24, `FsId` 16, `FsKey` 24, `ExecCommit` 4736, and `RawEvent` (616) a multiple of 8 ``.
- `## Maps`: the count line `28 maps (\`MAP_NAMES\`)`; replace the `MOUNTS` row with the first row below, change the `DROPS` row's size to 2 and its purpose to `records lost to a full ring: slot 0 \`EVENTS\`, slot 1 \`COMMITS\``, and add the other two rows:

```markdown
| `FILESYSTEMS` | hash | `FsKey { set, _pad, fs: FsId }` → `u32` | 64 | daemon | `exe_on` slot bits by filesystem identity `(kind, dev, id)`, per set; a namespace copy or a bind keeps it (S5 §3.1) |
| `COMMITS` | ring buffer | — | 4 MiB | `process_exec` | the exec-commit records (`ExecCommit`), apart from `EVENTS`: an exec storm drops commits, counted in `DROPS[1]` (S5 §3.2) |
| `HOME_BINDS` | hash | `FileId` → `u8` | 64 | daemon | the root identity of each home bind in place (its source); a `-EROFS` there is a `write_refused` (S5 §3.3) |
```

- `### LSM programs`: add after the `module_data` row a `module_request` row (`kernel_module_request`; a Module event with `source = MODULE_REQUEST`, `F_MODULE_REQUEST`; observe only, S5 §3.5), renumber the rows after it, and change the `exec` row's text to `the check: kernel exec rules over the image's facts (\`exe_on\` by filesystem, memfd, deleted, \`F_OUTSIDE_USR\`, \`F_USERNS_FS\`); records only a kernel hit; lockdown: exec only from \`/usr\`'s filesystem (\`CONFIG.usr_fs\`), or its mount when \`usr_fs\` is unset (S5 §3.1, §3.2)`. The `module_read`/`module_data` rows gain `sets \`F_OUTSIDE_USR\` for a memory load or a file not on \`/usr\`'s filesystem; \`source\` file or memory (S5 §3.5)`.
- `### Tracing programs`: add `process_exec` (BTF tracepoint `sched_process_exec`: the exec-commit record on `COMMITS`; argv and the environment window each read no further than `arg_end`/`env_end`; `F_STDIO_SOCKET` from fds 0–2; S5 §3.2), `write_refused_mount` (fexit `mnt_get_write_access`) and `write_refused_want` (fexit `mnt_want_write`): a `-EROFS` whose mount root's `FileId` is in `HOME_BINDS`, as a `WriteRefused` with `OpenPayload.mount_root` set; the daemon merges a thread's two records for one mount within 1 ms (S5 §3.3).
- `## RawEvent wire layout`: `ExecPayload` gains `fs: FsId` at offset 520 (536 bytes; `mnt_id` stays); `OpenPayload` gains `mount_root: FileId` at 264 (288 bytes); `ModulePayload._pad` is `source` (`MODULE_FROM_FILE` 1, `MODULE_FROM_MEMORY` 2, `MODULE_REQUEST` 3). Add a subsection:

```markdown
### `ExecCommit` (the `COMMITS` ring, 4736 bytes, S5 §3.2)

| Offset | Field | Type | Meaning |
|---|---|---|---|
| 0 | `hdr` | `EventHeader` | `kind = 13` (`EventKind::ExecCommit`); `matched_rule` -1; the exec facts and the uid facts |
| 80 | `exe` | `[u8; 256]` | `bprm->filename` |
| 336 | `argv` | `[u8; 256]` | the argument block from `arg_start`, no further than `arg_end` |
| 592 | `env` | `[u8; 4096]` | the environment from `env_start`, no further than `env_end` |
| 4688 | `exe_id` | `FileId` | `bprm->file` (the interpreter, for a script) |
| 4712 | `exe_len`, `argv_len` | `u16` × 2 | |
| 4716 | `env_len` | `u32` | bytes of `env` read |
| 4720 | `env_total` | `u64` | `env_end - env_start`; more than `env_len` is `env_truncated` |
| 4728 | `stdio_inet` | `u32` | bit i: fd i is an `AF_INET`/`AF_INET6` socket |
| 4732 | `_pad` | `u32` | 0 |
```

- `## CONFIG (KConfig, 24 bytes)` → `## CONFIG (KConfig, 40 bytes)`; the `usr_mnt_id` row's meaning becomes `the mount \`/usr\` is reached through: the lockdown's and the module check's comparison when \`usr_fs\` is unset`, and add `| 24 | \`usr_fs\` | \`FsId\` | \`/usr\`'s filesystem, cross-checked with the directory of PID 1's executable; \`FsId::NONE\` keeps the mount-id check (critical \`usr-identity\`); re-resolved on a mount-table change (S5 §3.1) |`.
- `## Heartbeat and lockdown`: in the lockdown bullet, `exec refuses every exec not from the /usr mount` becomes `exec refuses every exec whose filesystem is not \`/usr\`'s (\`CONFIG.usr_fs\`; a namespace copy of \`/usr\` included), or not from its mount when the daemon did not trust that identity`.
- `## Rule tables and the swap`: `MOUNTS` becomes `FILESYSTEMS` throughout; add after the numbered list: `An \`exe_on\` path resolves to the filesystem identity it is the root of (\`sentinel_sys::fileid::fs_root\`: a btrfs subvolume root, or a mount of a superblock's root); any other path is left out (critical \`exe-on-not-root\`). The pin watch re-resolves on every mount-table change and swaps the same rules in again when a path moved (S5 §3.1).`
- `## Load sequence`: in the attach list add `process_exec` to the BTF tracepoints and the two write-access fexits to the tracing programs; add `HOME_BINDS` (the binds in place, by identity) to what a start writes.

- [x] **Step 5: The spec**

In `docs/superpowers/specs/2026-12-02-sentinel-s5-design.md`:

In §1.8 (*Kernel rules and the swap*), append to the item that begins `` `exe_on` mount ids are reusable 32-bit ids `` the sentence ` *Closed by §3.1: \`exe_on\` matches filesystem identity, re-resolved on every mount-table change.*`. In §2.8, if it lists them, append ` *Closed by §3.2's compiler check.*` to the item on deny rules on module/memfd/write_refused, and ` *Closed by §3.7.*` to the `beacon.rs`/`eprintln!` item.

After the last bullet of §3.1, add:

```markdown
*As built.* `FsId { kind, dev, id }` keys `FILESYSTEMS` as `FsKey { set, _pad, fs }`; the exec hook reads it from `bprm->file` (`shim_exec_info`, which no longer copies the image's name). "A mount root" is read as "the root of its filesystem identity" (`fileid::fs_root`): on btrfs a subvolume root (inode 256, mounted or nested -- §3.4's `/var/tmp` is nested), elsewhere a mount of the superblock's root (`STATX_ATTR_MOUNT_ROOT` and `/` in mountinfo); a bind of a subdirectory is not one. The daemon checks it at start, on `LoadGeneration` and on every mount-table change (`Daemon::filesystems_changed`, on the pin watch's wake-ups), and raises `exe-on-not-root` once per path that newly fails; the compiler's plan-time check is lexical, because `aios bootstrap` validates inside the ISO. The `/usr` cross-check compares `fs_root(/usr)` with `statx` of the directory of PID 1's executable (a directory's identity is the kernel's even on overlayfs); a PID 1 outside `/usr` -- only the VM's virtme-ng-init -- vouches for nothing. `KConfig` grew to 40 bytes (`usr_fs`). Exec events also carry `F_OUTSIDE_USR` from the same comparison. `exe_userns_fs` is `F_USERNS_FS`: `s_user_ns->level != 0`. A debug-only `--usr-dir` names a btrfs stand-in for the VM scenarios.
```

After the last bullet of §3.2:

```markdown
*As built.* `process_exec` (BTF tracepoint) writes an `ExecCommit` (4736 bytes) to `COMMITS` (4 MiB, `DROPS[1]`); the facts of the image are `facts_kern::exec_file_facts`, shared with the check, which records only a kernel hit. The drain polls both rings and takes `EVENTS` first in every batch (`next_record`); `Daemon::on_commit` updates the table (`Table::on_commit`) and runs the user exec rules, which run on commits only (`RuleSet::decide`). `env_ld` is `proc::ld_outside_usr` over the window: `LD_PRELOAD` and `LD_AUDIT` libraries, a path not under `/usr/` or a bare name searched for through an `LD_LIBRARY_PATH` directory outside `/usr`. A lost commit is a `sensor-overflow` with `"ring": "commits"`. The compiler's deny check is `validate::deny_problem`, shared by `validate`, `compile_all` and `compile_kernel`.
```

After the paragraph of §3.3:

```markdown
*As built.* Two fexits, on `mnt_get_write_access` and on `mnt_want_write` (`write_refused_mount`, `write_refused_want`), because the second calls the first inside `fs/namespace.c`, where it may be inlined, and an `O_WRONLY` open is refused once by each; the daemon merges a thread's two records for one mount within 1 ms. `HOME_BINDS` holds `statx` of each `--home-binds` target that is a mount root now (`AT_SYMLINK_NOFOLLOW`: the bind's source, never what a planted symlink names), refreshed at start, on `LoadGeneration` and on every mount-table change. `managed_home` comes from that record alone; the `path_openat` record keeps its path for `path` rules and the alert context.
```

After §3.4:

```markdown
*As built.* `make_var_tmp` in `initrd/aios-root.sh`: `rmdir` the empty directory `@blank` gave, `btrfs subvolume create`, mode 1777; any failure leaves a plain 1777 directory and the boot goes on. `tests/e2e` test 03 checks inode 256 and a device of its own.
```

After §3.5:

```markdown
*As built.* `ModulePayload.source` (file, memory, request); `module_outside_usr` is `F_OUTSIDE_USR` on module events, set for every memory load and for a file whose filesystem is not `/usr`'s (`engine::on_usr`, which follows the `/usr` check's fallback). `module_request` (LSM `kernel_module_request`) sets `F_MODULE_REQUEST`; `module-autoload-user` excepts uid 0 by a literal-uid `except`. The default pack has 15 rules, 9 kernel and 6 user.
```

After §3.6:

```markdown
*As built.* The crate `sentinel-ebpf-build` (aya-build kept, `TOOLCHAIN`, `CARGO_NET_OFFLINE=true`); `trim-paths = "all"` in `sentinel-ebpf`'s release profile; `-ffile-prefix-map` for the shim; `PKGBUILD prepare()` and the `build/tools/.sentinel-ebpf-fetch` stamp fetch from `sentinel-ebpf/`. `the_embedded_object_names_no_build_host_path` holds.
```

After §3.7:

```markdown
*As built.* `sentinel_client::{MAX_REPLY, BadReply}` and `Loaded::BadReply`; `beacon.rs` saturates; `sentineld` defines its own `eprintln!`, which drops a failed write; `quarantine_sendmsg` runs `ebpf-loadtest quarantine-selftest --probe sendmsg`. Every scenario of §3.8 exists, plus `exe_on_mount_root`'s re-resolve half.
```

Insert after §3.8 (before `## 4. End-to-end gauntlet (S5b)`):

```markdown
### 3.9 Known limits and accepted costs

Checked against the code at the end of §3.

- A fresh mount made inside `unshare -Urm` (a new `s_dev`) is not followed by `exe_on`: an exec from a tmpfs mounted over `/dev/shm` in a user namespace escapes `exec-shm`. `exe_userns_fs` reports such executables; no default rule uses it, as rootless podman, flatpak and bwrap exec from them all the time.
- The compiler checks an `exe_on` path lexically only; whether it is a filesystem root is the daemon's to say, at start, on `LoadGeneration` and on mount-table changes, so `aios plan` does not show it. s3-v2's "a mount root" is read as "the root of a filesystem identity" (nested btrfs subvolumes accepted, binds of subdirectories refused).
- When `/usr`'s identity cannot be trusted (`usr-identity`), the lockdown compares mount ids as before §3: a service in a copied mount namespace is refused every exec during a lockdown. PID 1 outside `/usr` vouches for nothing (only in the VM).
- The environment window is 4 KiB: a variable after enough padding is not seen (`env_truncated` says so). `env_ld` resolves a bare library name through `LD_LIBRARY_PATH` only (not the binary's `RPATH`/`RUNPATH`); `/etc/ld.so.preload` and executable mappings of files outside `/usr` (`mmap_file`) are not seen (follow-ups).
- `COMMITS` holds about 880 records: an exec storm loses commits (counted, `sensor-overflow` naming the ring), and user exec rules do not see those execs; kernel rules and the lockdown still decide every one. The ring's pages count in the daemon's RSS (`exec_commit` measured <N> MiB after a storm, debug build).
- One thread's two refused writes to the same bind within 1 ms are one `persistence-write`. `HOME_BINDS` holds 64 binds; a bind mounted after the last look is matched from the next mount-table wake-up (the pin watch's 5 s idle check bounds it).
- `/var/tmp` as a subvolume is best effort: when `aios-root.sh` cannot make it, `/var/tmp` is a directory of the root subvolume and `exec-tmp`'s `/var/tmp` raises `exe-on-not-root` at start.
- Module autoloads by root and by the kernel itself are not reported (`except uid 0`).
```

(Fill `<N>` from Step 2's line.)

- [x] **Step 6: The plan's status**

In `docs/superpowers/plans/2026-12-04-sentinel-s5-3-detection-accuracy.md` (this plan), replace the first status line with `> **Status (<date>): complete.** Tasks 1–19 are done. The code is at \`<commit>\`: \`MAP_NAMES\` 28, \`LSM_PROGRAMS\` 40, \`PINNED_LINKS\` 51, \`OTHER_PROGRAMS\` 12, \`TRACING_PROGRAMS\` 8, \`KConfig\` 40 bytes, 65 VM scenarios. Where the text below differs, the code, \`sentinel/crates/sentinel-ebpf/README.md\` and the spec's §3 *As built* notes and §3.9 are current.` with the real date and commit.

- [x] **Step 7: Re-run the suite and commit**

Run: `make check`
Expected: PASS (documentation only since Step 1).

```bash
git add sentinel/crates/sentinel-ebpf/README.md docs/superpowers/specs/2026-12-02-sentinel-s5-design.md \
  docs/superpowers/plans/2026-12-04-sentinel-s5-3-detection-accuracy.md sentinel/tests/vm/README.md
git commit -F - <<'MSG'
docs(sentinel): S5 §3 as-built notes, known limits and the kernel ABI (S5 §3, Task 19)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Self-review

### Spec coverage

| s3-v2 item | What it requires | Task(s) |
|---|---|---|
| 3.1 `exe_on` | the executable's filesystem `(kind, dev, id)`; `FILESYSTEMS` keyed `(set, kind, dev, id)` on §1.6's double buffer; copies and binds keep the identity; closes §1.8's mount-id reuse | 3, 4 (`exe_on_namespace`) |
| 3.1 mount root | a non-root `exe_on` path rejected at plan time and dropped at load with a critical alert, never widened | 5 (`exe_on_mount_root`; lexical at plan time, amendment 3), 8 |
| 3.1 lockdown | compares with `/usr`'s generation subvolume; PID 1 cross-check, mismatch keeps the `mnt_id` check + critical; re-resolved on `mountinfo` changes | 7 (`lockdown_namespace`, btrfs), 8 |
| 3.1 `exe_userns_fs` | `s_user_ns != &init_user_ns`, a rule fact, no default rule; a fresh userns mount evades `exe_on` (documented) | 6, 19 (§3.9) |
| 3.2 commit event | `sched_process_exec`; path, `FileId`, argv, env window clamped to `arg_end`/`env_end`, full env length, kernel `stdio_socket`; its own ring; a storm drops commits (counted), never kernel or guard records | 13, 14 (`exec_commit`, `stdio_socket_kernel`) |
| 3.2 check | `bprm_check_security` records only kernel hits; user rules on the commit | 14 |
| 3.2 env | `environ_has_ld` + `LD_AUDIT`; `env_truncated` | 12, 14 |
| 3.2 narrowing | `LD_PRELOAD`/`LD_AUDIT` only, a library outside `/usr`, before the commit event | 12 |
| 3.2 compiler | `deny` refused on rules only user space evaluates (the §2.8 item) | 2 |
| 3.3 | fexit `mnt_get_write_access`, `-EROFS`, mount root's `FileId` in `HOME_BINDS` (statx at start and `LoadGeneration`); no scratch, no pairing; unlink/rename/chmod; `path_openat` keeps the path | 18 (`write_refused_identity`; amendment 10 adds `mnt_want_write` and the 1 ms merge) |
| 3.4 | `var/tmp` a nested subvolume from `aios-root.sh`, best effort, deleted with the root; own identity; no `RequiresMountsFor` | 9 (bats; e2e test 03) |
| 3.5 | `module-load` for memory and non-`/usr` files only; `kernel_module_request` observer, `module-autoload-user` | 10 (`module_sources`, btrfs), 11 (`module_autoload_user`) |
| 3.6 | one build helper, aya-build kept, `trim-paths`, `-ffile-prefix-map`, offline inner build, `prepare()` from `sentinel-ebpf/`, the no-host-path test | 15 |
| 3.7 | F10; dead `shim_filename` wrapper; `quarantine_sendmsg`; `beacon.rs` saturates; `eprintln!` cannot panic | 16, 17 |
| 3.8 | order; the eight scenarios + 3.7's; lockdown and module scenarios on btrfs | amendment 1; 4–7, 10, 11, 14, 17, 18 |

Every new scenario is run first and shown to fail on the old code: `exe_on_namespace` (the `unshare -m` exec runs), `exe_on_mount_root` (no `exe-on-not-root`; then no re-resolve), `lockdown_namespace` (the copy's `/usr` exec refused), `module_sources` (a `/usr` module alerts), `module_autoload_user` (no observer), `exec_commit` (no argv for an exited process), `stdio_socket_kernel` (nothing to read in `/proc`), `write_refused_identity` (the symlink write unseen). `quarantine_sendmsg` is coverage of an S2 path (it fails only on the missing probe flag).

### Placeholder scan

No "TBD", "TODO", "similar to Task N" or "add error handling" steps. Edit sites are named by quoted text as well as by `file:line` at `9a63aea`. Conditional branches name their trigger and their exact change: Task 4 (a VM `/tmp` that is a bind), Task 11 (the `module_request` tracepoint), Task 13 (the verifier), Task 15 (`trim-paths` stable or ineffective; the offline fetch), Task 18 (a missed or doubled refusal). The one value left to fill is §3.9's measured RSS (Task 19, Step 5).

### Type and name consistency

- `sentinel-common`: `FsId`, `FsKey`, `FileId::fs`, `fs_key` (3); `ExecPayload.fs` (4); `F_USERNS_FS` (6); `KConfig.usr_fs` (7); `ModulePayload.source`, `MODULE_FROM_FILE`, `MODULE_FROM_MEMORY`, `MODULE_REQUEST` (10); `F_MODULE_REQUEST` (11); `ExecCommit`, `ENV_WINDOW`, `EventKind::ExecCommit` (13); `OpenPayload.mount_root`, `MAX_HOME_BINDS` (18). `mount_key` removed (4).
- `sentinel-sys`: `fs_root`, `is_root_of_identity`, `mountinfo_root`, `BTRFS_SUBVOL_ROOT_INO` (3); `bind_root` (18).
- eBPF: `FILESYSTEMS` (4); `engine::on_usr` (7, replaces `usr_mnt_id`); `shim_file_fs`/`file_fs` (10); `module_request` (11); `COMMITS`, `DROPS` ×2, `emit::reserve_commit`, `facts_kern::{fill_hdr, exec_file_facts}`, `process_exec`, `shim_exec_mm`/`exec_mm`, `shim_stdio_inet`/`stdio_inet` (13); `HOME_BINDS`, `shim_mount_root_id`/`mount_root_id`, `write_refused_mount`, `write_refused_want` (18); the `shim::filename` wrapper removed (17).
- `sentinel-rules`: `observe_only`, `deny_problem` (2); `exe_on_path_problem` (5); `exe_userns_fs` (6); `module_outside_usr` (10); `module_request` (11).
- `sentineld`: `plan::ExeOn`, `TableWrites.{filesystems, filesystems_delete}`, `TableSink::{fs_ids, fs_set, fs_del}`, `loader::{PodFsKey, resolve_exe_on_path}` (4); `Kernel::resolve_exe_on`, `FakeKernel.exe_on`, `Daemon.exe_on`, `check_exe_on`, `raise_exe_on_not_root` (5); `loader::{UsrCheck, usr_check, read_usr_check}`, `SystemPaths.usr_dir`, `RealKernel.usr_alert`, `raise_usr_identity`, `--usr-dir` (7); `Kernel::refresh_usr`, `FakeKernel.usr_alert`, `filesystems_changed` (8); `proc::{ld_libraries, ld_outside_usr}` (12); `RealKernel::take_commits`, `take_ring_map` (13); `Record`, `next_record`, `Kernel::commit_drops`, `FakeKernel.commit_drops_value`, `Daemon.last_commit_drops`, `on_commit`, `on_record`, `Resolved.commit`, `Resolved::from_commit`, `resolve::{commit_exe, commit_argv, test_commit}`, `Table::on_commit` (14; `on_exec`, `set_exe`, `has_env_ld`, `has_stdio_socket`, `environ_window` removed); the crate's `eprintln!` (17); `Kernel::refresh_home_binds`, `FakeKernel.home_binds`, `HomeBinds::{targets, set_ids, bind_of, in_place}`, `Daemon::{refresh_binds, repeated_refusal}`, `Daemon.refusals` (18; `normalize_path`, `HomeBinds::contains` and `ProcSource::cwd` removed).
- `sentinel-client`/`aios-exec`: `MAX_REPLY`, `BadReply`, `is_bad_reply`, `Loaded::BadReply` (16).
- Alert rules: `exe-on-not-root` (5), `usr-identity` (7), `module-autoload-user` (11), `sensor-overflow`'s `"ring"` (14).
- Counts: VM 56 → 57 (4) → 58 (5) → 59 (7) → 60 (10) → 61 (11) → 63 (14) → 64 (17) → 65 (18). `MAP_NAMES` 26 → 27 (13) → 28 (18). `LSM_PROGRAMS` 39 → 40 (11). `PINNED_LINKS` 47 → 48 (11) → 49 (13) → 51 (18). `OTHER_PROGRAMS` 9 → 10 (13) → 12 (18). `TRACING_PROGRAMS` 6 → 8 (18).
