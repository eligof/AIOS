# Sentinel S5 §2 — Daemon Lifecycle Implementation Plan

> **Status (2026-12-04): complete.** Tasks 1–15 are done; Task 15's installed-system run (Step 3, `make iso` and `make e2e`) is the operator's and stays unticked here. Written against `8165a82` (the tree after §1); the code is at `9a63aea`: `MAP_NAMES` 26, `LSM_PROGRAMS` 39, `PINNED_LINKS` 47, 56 VM scenarios (the 50 below, plus `connect_mapped`, `degraded_start`, `panic_exit`, `sendto_deny`, `snapshot_missing` and `store_reads` from the reviews). Two review rounds, each NEEDS-FIX: the review of Tasks 1–2 (at `cc7472d`), fixed by `e0d9e8c` (a read copies under the daemon lock and reads the store outside it; a panic or a poisoned lock exits 70), `3b11550` (an IPv4-mapped address is judged as the IPv4 host) and `8f3f17c` (a degraded start keeps its pins); the review of Tasks 3–13 (at `320f17d`), fixed after Task 14 by `ad8403e` (F2: a degraded instance restarts onto its live side), `31826a7` (F1: a send that names its destination is judged as a connect) and `9a63aea` (F3, F4: a release moves only what the quarantine holds; the orphan alert says how it ends). Where the text below differs, the code, `sentinel/crates/sentinel-ebpf/README.md` and the spec's §2 *As built* notes and §2.8 are current.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close S5 §2 (2.1–2.7): a full ring costs only the record, never a deny (B); an event flood delays nothing that matters — the heartbeat writes through its own handle, gated on the drain's progress, and the drain takes the daemon lock once per bounded batch and hands it over (C); the lockdown exempts PID 1 only while it runs `systemd-shutdown`, for exec and connect (2.1); the final SIGTERM kills every quarantine, writes `stopped` and `_exit(0)`s, soft reboot is masked, and a restart on reused pins is a critical `unclean-restart` (2.2); quarantines survive a restart through records in the guarded run directory, and a quarantine holding a service's process is killed at `service_freeze_timeout` (2.3); `LoadGeneration` applies only what tightens, worded by one shared function, and a restart re-runs from a snapshot instead of its own command line (2.4, A). Every behaviour is proven by a unit test and, where the kernel or a real restart is involved, by a VM scenario that fails on the old code.

**Architecture:** Kernel: every hook that can deny builds its 28-byte `Facts` on the BPF stack (`facts_kern::judge()`: one `ACTIVE_SET` read, the task core, the uid facts), runs the lockdown check and the rule walk, and only then reserves ring space to record (`engine::deny_of`, `engine::record_verdict`); the lockdown's exec and connect checks skip `guard::pid1_shutting_down()`; a `LOADER_GEN` array whose value rides in bits 8–31 of a loader mark revokes loader marks already given. User space: a heartbeat thread with its own fd on `HEARTBEAT` and a `ProgressGate` on the drain's iteration counter; a drain that takes both locks once per batch (≤ 256 events or 10 ms) and yields to registered waiters (`handover::Handover`); an `upkeep` thread for the status snapshot (`try_lock`) and quarantine deadlines; `lifecycle::on_sigterm` kills `q-*` cgroups through cgroupfs, lock-free; a run directory `/run/aios-sentinel` (guarded, held fds) with `quarantine/<id>.json` records and `live/snapshot.json`; `sentinel_rules::config::tighten` and `diff::config_summary` shared with `aios plan`; a restart reads the snapshot, ignores its own flags, config and rules, and alerts `restart-config-ignored`, and its `CONFIG` write is tightened against the pinned one.

**Tech Stack:** Rust (sentinel workspace on nightly-2026-11-03: aya 0.16, aya-ebpf 0.3, libc 0.2.191; aios-cli workspace on stable, path-depending on `sentinel-rules`), kernel 7.3 BPF-LSM, systemd 262, virtme-ng VM scenarios (POSIX sh, C payloads compiled in the VM), bats, the `make iso`/`make e2e` installed-system session.

**Spec:** `docs/superpowers/specs/2026-12-02-sentinel-s5-design.md` §2 (2.1–2.7, council re-run 2026-12-03) — read it in full before Task 1, with §0, the *As built* notes of §1.1–§1.6 and §1.8 (Known limits; the three **→ §2** items are B, C and A). Format and conventions: `docs/superpowers/plans/2026-12-02-sentinel-s5-1-self-protection.md`.

**Binding amendments (2026-12-03, controller; they override any task text that conflicts):**

1. **Order.** B (Task 1) and C (Task 2) first: small, independent, and each closes a §1.8 hole on its own. Then 2.1 (Task 3), 2.2 (Tasks 4–6), 2.3 (Tasks 7–11), 2.4 (Tasks 12–14), and the verification/docs task (15). Do not reorder: Task 3 edits the hooks Task 1 restructures, Tasks 10–11 run their deadlines on Task 2's `upkeep` thread, and Task 14 rewrites the start path every earlier task touches.
2. **Decide before the ring, without scratch.** Facts, the verdict and the lockdown decision live on the BPF stack. No per-CPU map, no global: on the 7.3 cachyos-bore kernel (`CONFIG_PREEMPT=y`, `PREEMPT_DYNAMIC`) a non-sleepable LSM program can be preempted, and another task on the same CPU would overwrite a per-CPU scratch mid-evaluation (spec 2.5). The observe-only hooks (`memfd`, `module_read`/`module_data`, `write_refused`, fork/exit) keep reserving first: they never deny.
3. **The snapshot covers what a release build accepts.** `--no-selfguard`, `--no-enforce`, `--config`, `--rules`, `--alerts`, `--socket`, `--state`, `--home-binds`, `--generation-file`, the parsed `sentinel.toml` and the rule files. The debug-only flags (`--shutdown-exe`, `--etc-dir`, `--run-dir`, `--root-dir`, `--test-crash-on`, Task 2's `--test-wedge-drain-on`) are **not** part of it: a release build parses none of them (`main.rs` `system_paths`), so no unit drop-in can use them, and the VM scenarios need them per start (`lockdown_report`'s second daemon names PID 1's executable as systemd-shutdown; `lockdown_pid1` does the same on a restart).
4. **A restart without a usable snapshot** (none, unreadable, invalid) runs from its own settings — which must then be complete and valid, or it exits non-zero as a first start would — raises a critical `restart-snapshot-missing`, writes a fresh snapshot, and still never loosens the pinned `CONFIG` (`loader::restart_config`: a set `CFG_SELFGUARD`/`CFG_ENFORCE` stays set, `lockdown_after_ns` never rises). This is the one route left by which a drop-in plus a crash changes the rules or adds a loader; it needs the guarded run directory emptied first, which only a `--no-selfguard` daemon allows. Recorded in §2.8 (Task 15).
5. **`restart-config-ignored` compares with the snapshot's `boot` settings** (what the first start of the boot was told), not with the live-tightened config: after `aios apply` lowers `lockdown_after`, `/etc` still holds the booted generation's file, and a restart reading it is not tampering.
6. **The run directory is a constant**, `/run/aios-sentinel` (`rundir::SENTINEL_RUN`), with no flag: a flag would let a drop-in point a restart at a planted snapshot. Unit tests open a `RunDir` on a tempdir. Each VM scenario boots its own VM, whose `/run` is a fresh tmpfs. `main` creates it `0755` before `Dir::open` (which would make it `0750`): the varlink socket in it serves the `wheel` group.
7. **Scenarios that restart use one `--socket`, `--state` and `--alerts` for every start** — what production does, and what Task 14's snapshot enforces. New scenarios are written that way from the start; Task 14 converts `lockdown_report`, `restart_trusted` and `guard_bpf_dead`.
8. **Killing a guarded daemon in a VM scenario** is `--test-crash-on PATH` (debug-only, `_exit(137)`); `oom_score_adj` and SysRq are refused by §1.2. Killing one started `--no-selfguard` is `kill -9`. Readiness is `wait_ready`/`wait_attached` from `tests/vm/lib.sh`, never a fixed sleep; a fixed sleep only bounds a flood or a measurement. Trusted binaries (a restart, a `bpf_loaders` entry, a `--shutdown-exe` stand-in) live on a freshly mounted tmpfs (spike row f: overlayfs breaks `FileId`). Every expected result line is asserted, and every new scenario asserts its critical alerts, rule by rule and count by count (`expect_criticals`, added to `lib.sh` in Task 1; `pinwatch` bounds the one count the mount watch makes variable).
9. **PID 1's identity in the VM.** virtme-ng boots the kernel with `init=<guest tools>/bin/virtme-ng-init` (`virtme/commands/run.py`, `initcmds = [f"init={guest_tools_path}/{virtme_init_cmd}"]`), so PID 1's executable is opened from the root filesystem (virtiofs or 9p) before virtme-ng-init mounts the VM's overlays. `/proc/1/exe` is a magic link to that file, so `--shutdown-exe /proc/1/exe` makes `SHUTDOWN_EXE` the identity the kernel reads from PID 1's `mm->exe_file` (`shim::current_exe_file_id`). Every scenario relying on it first asserts `stat -f -c %T /proc/1/exe` is not `overlayfs`, and pairs the exempt case with a refused one, so a mismatch fails loudly instead of passing vacuously.

**Gates (every task, before its commit):**

```bash
cd sentinel && cargo fmt --all -- --check \
  && cargo clippy --workspace --all-targets -- -D warnings \
  && cargo test --workspace
cd sentinel && cargo run -q -p xtask -- vmtest all      # needs KVM; prints "N/N scenarios passed"
make check                                              # both workspaces, shellcheck, bats, unit-check, pytest
cd aios-cli && cargo test --workspace --all-features    # tasks that touch aios-cli or sentinel-rules
```

`cargo fmt --all` (in each workspace touched) before the checks: the snippets below are complete but not guaranteed to be rustfmt's exact layout. Task 15 adds `make iso SUDO=` and `make e2e`. Commit trailers are exactly:

```
Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
```

---

## Shared contract reference

Verified against `8165a82`. Edit sites are given as `file:line` **and** quoted text; find them by the text, as earlier tasks shift the lines.

### The hooks that can deny (Task 1, Task 3)

| Hook (`observe.rs`) | Today | Facts it adds to the uid facts |
|---|---|---|
| `try_exec` :23-79 | `emit::reserve()` :31 first; `fill_header`; the lockdown `if crate::engine::lockdown_active() && info.mnt_id != crate::engine::usr_mnt_id() {` :53 denies after it, and only when `shim::exec_info` read | `G_FLAGS` `F_MEMFD`/`F_DELETED`, `G_MOUNT` from `MOUNTS[mount_key(set, mnt_id)]` |
| `try_connect` :103-148 | `quarantined()` first (decides, records best-effort); `emit::reserve()` :118; rules :135-136; the lockdown `if crate::engine::lockdown_active() {` :137 after the rules | `G_DEST` (`CIDRS`), `G_PORT` (`PORTS`) |
| `try_listen` :158-193 | reserve :170 first | `G_FLAGS` `F_LISTEN_NON_LOOPBACK` |
| `try_open` :239-325 | self-guards decide first (:246-287); the device part reserves :299 first | `G_DEVICE` |
| `try_ptrace` :369-449 | `guard_target` decided first; rules inside `if let Some(mut e) = emit::reserve()` :415 | `G_PTRACE`: `P_ANY`, `P_OTHER_UID` (`uid != core.uid`), `P_NON_DESCENDANT` (`!shim::is_descendant(child, core.pid)`) |
| `try_bpf` :519-572 | `bpf_refusal` decided first; rules inside the reserve :547 | none |
| `try_signal` :585-624 | `refuse` decided first; rules inside the reserve :601 | none |

`facts_kern.rs`: `fill_header` :11-14 and `fill_header_for` :19-27 call `fill_header_with` :29-52, which reads `crate::engine::active_set()` into `hdr.set` and zeroes `hdr.facts`; `set_uid_facts` :55-64, `set_dest_facts` :92-106, `set_port_facts` :110-122, `set_uid_literal_facts` :127-141 write into a reserved `RawEvent`. `engine.rs`: `lockdown_active` :10-21 (`hb == 0` → none; `now - hb > CONFIG.lockdown_after_ns`), `active_set` :37-39, `evaluate(kind, &Facts, set)` :85-109 (already stack-only: it copies the facts into its `bpf_loop` context), `evaluate_event` :115-117, `apply_verdict` :121-140. `emit::reserve` counts `DROPS[0]` on failure. `Facts` is `[u32; 7]` (`sentinel-common/src/facts.rs`, `NGROUPS = 7`): the 28 bytes of spec 2.5. `shim::TaskCore` is `Copy`. `guard::pid1_shutting_down()` :93-101 (tgid 1 and `shim::current_exe_file_id() == SHUTDOWN_EXE`) already backs the signal and unmount exemptions.

### The daemon's threads and locks (Task 2)

- `main.rs:383-409`: the heartbeat thread locks `daemon` then `kernel` every 500 ms (`HEARTBEAT_INTERVAL` :22), writes `k.heartbeat(k.monotonic_ns())` and refreshes the status snapshot with the boot `lockdown_after_ns`.
- `lib.rs:27-73` `drain`: `poll` 250 ms, then per ring item `if let (Ok(mut d), Ok(mut k)) = (daemon.lock(), kernel.lock()) { d.on_event(&ev, k.as_mut()); }`; `check_drops` every 16 rounds.
- `varlink.rs:491-497` `handle` takes `svc.daemon.lock()` for every method (`LoadGeneration` then takes the kernel inside `Daemon::load_generation`); `Service` :366-375 is built only in `main.rs:433`.
- `pinwatch.rs:46` and `dns.rs:86` lock `daemon` (then `kernel`).
- `RealKernel::store_marker` (`loader.rs:830-849`) is the pattern for a second handle on one of this instance's maps: `try_clone_to_owned` of the map fd, `MapData::from_fd`, `try_from(Map::…)`. No `BPF_OBJ_GET`, and it survives a re-pin onto a fresh bpffs.
- `std::sync::Mutex` is not fair: a thread that unlocks and relocks at once usually wins against a sleeping waiter. There is no `parking_lot` in the workspace.

### Start, restart and SIGTERM (Tasks 4, 6, 14)

- `main.rs:141-165`: `block_sigterm` before any thread; `take_sigterm` exits with `std::process::exit(0)` when `loader::pid1_is_shutdown(shutdown)` (`loader.rs:1040-1055`: `of_path("/proc/1/exe")` equals the start's `shutdown` `FileId`), else logs `sentineld: SIGTERM ignored: PID 1 is not systemd-shutdown`. Nothing kills the quarantines, nothing writes `stopped`.
- `main.rs:172-191` parses `--config` and exits `EXIT_DISABLED` (3) on `enable = false` **before** anything touches BPF or `/run` (`tests/disabled.rs` runs the binary unprivileged on the host and relies on it); rules load after (:194-211).
- `RealKernel::load` (`loader.rs:390-496`) picks `restart` when `pins_complete(PIN_ROOT)`; `restart` (:500-610) writes `CONFIG` wholesale from this start's flags (`k.config(st.cfg)?` :589), reseeds `BPF_LOADERS` from this start's config (`reseed_loaders` :602, :1634-1667) and swaps in this start's rules (:592) — §1.8's **→ §2** item A. The restart path loads the object onto the pins, so `self.bpf` holds the live maps on both paths.
- `lockdown::report` (`lockdown.rs:74-89`) reads the heartbeat before this instance's first beat and is silent when the gap is under `lockdown_after`.
- `status.rs:9` `STATE_PATH = "/run/aios-sentinel/state"`; `varlink.rs:9` `SOCKET_PATH = "/run/aios-sentinel/io.aios.Sentinel"`; `varlink::bind` (:389-402) removes a stale socket. Nothing guards `/run/aios-sentinel` today (`main.rs:218-221`: `guarded = [alerts, PIN_ROOT]`); the unit has no `RuntimeDirectory=`.
- `sentinel-sys/src/dirfd.rs`: `Dir::{open, path, display_of, open_file, sync, exists, rename, names}`; `rename` is `RENAME_NOREPLACE`, so a write-then-rename-over needs a new `replace`; `open` refuses a directory not owned by the euid or writable by group/other, and creates missing ones `0750`.

### Quarantines (Tasks 8–11)

- `action.rs:10` `QUARANTINE_SLICE = "/sys/fs/cgroup/aios-sentinel.slice"` (the daemon's own cgroup is `aios_sentinel.slice/aios-sentinel.service`, guarded by §1.5 — a different tree); `Quarantine` :17-30 (`alert_id, cgroup, cgroup_id, pids, original: HashMap<u32, String>, root_pid, killed`); `freeze` :72-109; `release` :191-203; `kill_quarantine` :206-208; `Registry` :211-235 (in memory only; `list()` returns `Vec<&Quarantine>` sorted by id).
- `daemon.rs`: `apply` :718-746 and `raise_detector` :749-793 end with `self.quarantines.insert(q);`; `read_view` :190-210; `varlink.rs:499-532` `Release`/`Kill`.
- `Kernel` trait `kernel.rs:35-77`; `FakeKernel` :80-197 (`calls`, `fail_on`, `fail_all_prefixed`, `cgroups: HashMap<String, u64>`, `pid_cgroups`, private `now_ms`).

### Config (Tasks 7, 12–14)

- `sentinel-rules/src/config.rs:10-21` `SentinelConfig { enable, rules, lockdown_after, storm_brake, never_act_on, bpf_loaders, beacon, dns_tunnel }` (`deny_unknown_fields, default`); `validate` :101-196 (`lockdown_after` 2s..=30s). `diff.rs:106-140` `diff_config(old, new) -> Vec<String>` (`"never_act_on changed"`, `"bpf_loaders changed"`). `lib.rs:61-116` `load_dir` reads the files into a map, then `load_files` (:139).
- Wording pinned today: `daemon.rs:254-262` (`[sentinel] {l} (after reboot)`), tests `daemon.rs:1332` (`"[sentinel] storm_brake 5 → 9 (after reboot)"`), `:1373` (`"[sentinel] enable true → false (after reboot)"`); `aios-cli/crates/aios-plan/src/plan.rs:226-234` `sentinel_config_summary`; `aios-plan/tests/plan.rs:367-386, 465-474`; `sentinel/tests/vm/scenarios/apply_generation.sh:156` (`[sentinel] storm_brake 5 → 7 (after reboot)`); the CLI's `--config` help (`sentinel/src/main.rs:58-60`).
- `aios-manifest`'s `Sentinel` flattens `SentinelConfig` and validates through it (`aios-manifest/src/sentinel.rs:13-27`); `aios-render`'s `sentinel_toml` serialises it. `manifest/manifest.toml:37` `mask    = []`.
- `guard.rs` reads the loader mark in three places: `bpf_refusal` :1094 (`current_marks() & MARK_LOADER != 0 && loader_prog_type(prog_type)`), `guard_prog_load` :1255 (same expression), `guard_bpf_prog` :1300 (`let loader = current_marks() & MARK_LOADER != 0;`); `marks_for` :336-347 gives it.

### Kernel facts the tasks rely on

- `execve` runs `security_bprm_check` at the top of `search_binary_handler`, before any binary format is tried and before the point of no return. A `+x` text file with no `#!` matches no format: an allowed `execve` of it fails with `ENOEXEC` (8) and leaves the caller as it was, a refused one with `EPERM` (1). PID 1 survives both.
- `security_socket_connect` runs in `__sys_connect_file` before the protocol's connect, so a UDP connect to a routeless address is refused with `EPERM` by the hook or fails with the routing error (`ENETUNREACH`, 101, in a VM without a network) — and never blocks.
- `bpf_get_current_pid_tgid() >> 32` is the init-namespace tgid.
- A ring buffer that no one consumes stays full: with no daemon running, the first flood fills `EVENTS` (8 MiB, `RawEvent` ≈ 600 B) for good, and every later reservation fails and counts `DROPS`.
- `CLOCK_BOOTTIME` keeps counting through a suspend; `CLOCK_MONOTONIC` (`bpf_ktime_get_ns`) does not.

### Names this plan introduces (use them exactly)

| Kind | Names |
|---|---|
| eBPF | `facts_kern::{Judge, judge, fill_header_judged, uid_facts, dest_facts, port_facts}`; `engine::{deny_of, record_verdict}` (`apply_verdict` removed); map `LOADER_GEN: Array<u32>` (1); `guard::{loader_gen, current_is_loader}` |
| `sentinel-common` | `LOADER_GEN_SHIFT = 8`, `LOADER_GEN_MASK = 0x00ff_ffff`, `loader_mark`, `loader_mark_counts`, `next_loader_gen` |
| `sentinel-rules` | `service_freeze_timeout` (`"30s"`, `5s..=10m`); `read_files`; `config::tighten`; `diff::{Applies, ConfigChange, diff_config, config_summary}` |
| `sentinel-sys` | `Dir::{subdir, replace, remove, write_atomic, read_to_string}` |
| `sentineld` modules | `heartbeat` (`Beat`, `ProgressGate`, `tick`, `run`, `monotonic_ns`), `handover` (`Handover`, `HANDOVER_MAX`), `lifecycle` (`Sigterm`, `kill_quarantines`, `on_sigterm`), `rundir` (`SENTINEL_RUN`, `RunDir`, `Settings`, `Snapshot`, `StartPlan`, `plan_start`, `ignored_fields`) |
| `sentineld` lib | `BATCH_EVENTS = 256`, `BATCH_NS = 10_000_000`, `take_batch`; `drain(ring, daemon, kernel, handover, progress, stop, wedge_on)` |
| `Kernel` | `boottime_ns`, `cgroup_children`, `cgroup_procs`, `cgroup_id`, `revoke_loaders`, `set_lockdown_after`, `#[cfg(test)] recorded`; `kernel::MIN_LOCKDOWN_AFTER_NS`; `RealKernel::{heartbeat_writer, kconfig}`, `loader::{HeartbeatWriter, restart_config, child_dirs, parse_procs}` |
| `action` | `Quarantine.{frozen_at_ns, deadline_ns}` (serde, camelCase), `origin_is_service`, `Quarantine::holds_a_service` |
| `Daemon` | `run`, `snapshot`, `lockdown_after_ns` (fields); `set_run_dir`, `service_freeze_timeout_ns`, `record_quarantine`, `forget_quarantine`, `expire_quarantines`, `adopt_quarantines`, `apply_config`, `raise_unclean_restart`, `raise_restart_ignored`, `raise_snapshot_missing` |
| `status` | `STOPPED`, `write_stopped` |
| Alert rules | `unclean-restart`, `quarantine-expired` (high; critical when the kill failed), `quarantine-orphan`, `live-config-failed`, `restart-config-ignored`, `restart-snapshot-missing` (all critical unless noted) |
| CLI (debug-only) | `--test-wedge-drain-on PATH` |
| VM | `lib.sh` `critical_counts`; payload `pid1_call.c`; `bpf_ops.c` gains `after FILE OP…`; scenarios `ring_full`, `flood_heartbeat`, `lockdown_pid1`, `sigterm_final`, `quarantine_adopt`, `live_config`, `restart_snapshot`, `pinwatch` |

Config wording (one function, `diff::config_summary`, for `aios plan` and `LoadGeneration`): `[sentinel] <text> (now)` or `[sentinel] <text> (after reboot)`; `<text>` is `lockdown_after 30s → 10s`, `service_freeze_timeout 30s → 10s`, `never_act_on removes "x.service"`, `never_act_on adds "x.service"`, `bpf_loaders removes "/usr/bin/x"`, `bpf_loaders adds "/usr/bin/x"`, `enable true → false`, `rules a → b`, `storm_brake 5 → 9`, `beacon changed`, `dns_tunnel changed`.

---

## File Structure

| File | Task | Responsibility |
|---|---|---|
| `sentinel/crates/sentinel-ebpf/src/{facts_kern,engine,observe}.rs` (modify) | 1, 3 | facts on the stack, decide before the ring; PID 1 exemption |
| `sentinel/crates/sentinel-ebpf/src/{maps,guard}.rs` (modify) | 12 | `LOADER_GEN`, the gen-aware loader check |
| `sentinel/crates/sentinel-common/src/wire.rs` (modify) | 12 | loader-mark generation bits |
| `sentinel/crates/sentineld/src/heartbeat.rs`, `handover.rs`, `lifecycle.rs`, `rundir.rs` (create) | 2, 4, 9, 14 | progress-gated beat; fair hand-over; final SIGTERM; run directory and snapshot |
| `sentinel/crates/sentineld/src/lib.rs` (modify) | 2, 4, 9 | modules; batched drain |
| `sentinel/crates/sentineld/src/main.rs` (modify) | 2, 4, 6, 9, 10, 11, 14 | threads, flags, SIGTERM, run dir, alerts, start plan |
| `sentinel/crates/sentineld/src/loader.rs` (modify) | 2, 8, 12, 13, 14 | heartbeat handle, cgroup listing, `LOADER_GEN`, `CONFIG` writes, `restart_config` |
| `sentinel/crates/sentineld/src/kernel.rs` (modify) | 8, 12, 13 | trait additions, `FakeKernel` |
| `sentinel/crates/sentineld/src/{daemon,action,varlink,pinwatch,dns,lockdown,status,engine}.rs` (modify) | 2, 4, 6, 9–11, 13, 14 | records, deadlines, adoption, live config, alerts |
| `sentinel/crates/sentinel-sys/src/dirfd.rs` (modify) | 9 | `subdir`, `replace`, `remove`, `write_atomic`, `read_to_string` |
| `sentinel/crates/sentinel-rules/src/{config,diff,lib}.rs`, `tests/{config,diff}.rs` (modify) | 7, 13, 14 | `service_freeze_timeout`, `tighten`, wording, `read_files` |
| `sentinel/crates/sentinel/src/main.rs` (modify) | 13 | the `--config` help |
| `sentinel/crates/ebpf-loadtest/src/main.rs` (modify) | 12 | `MAP_NAMES` 26 |
| `aios-cli/crates/aios-{manifest,render,plan}` (modify tests; `plan.rs`) | 7, 13 | the field validated and rendered; the shared wording |
| `manifest/manifest.toml`, `aios-cli/crates/aios-manifest/tests/default_manifest.rs` (modify) | 5 | soft reboot masked |
| `sentinel/tests/vm/lib.sh` (modify) | 1 | `critical_counts` |
| `sentinel/tests/vm/payloads/pid1_call.c` (create), `bpf_ops.c` (modify) | 3, 13 | PID 1's and a process's own calls; a loader that waits |
| `sentinel/tests/vm/scenarios/{ring_full,flood_heartbeat,lockdown_pid1,sigterm_final,quarantine_adopt,live_config,restart_snapshot,pinwatch}.sh` (create) | 1, 2, 3, 4, 11, 13, 14, 14 | one scenario per spec 2.7 item, and the moved mount-watch tail |
| `sentinel/tests/vm/scenarios/{swap_atomic,lockdown_report,restart_trusted,guard_bpf_dead}.sh` (modify) | 1, 6, 14 | comments, `unclean-restart`, one socket per restart, the tail moved out |
| `sentinel/tests/vm/README.md` (modify) | 1–4, 6, 11, 13, 14 | a row per scenario |
| `sentinel/crates/sentinel-ebpf/README.md`, `docs/superpowers/specs/2026-12-02-sentinel-s5-design.md` (modify) | 15 | the kernel ABI after §2; §2 *As built* notes and §2.8 |

VM scenario count: 42 → 43 (Task 1) → 44 (2) → 45 (3) → 46 (4) → 47 (11) → 48 (13) → 50 (14). `MAP_NAMES` 25 → 26 (Task 12); `LSM_PROGRAMS` 39 and `PINNED_LINKS` 47 do not change.

---
## Task 1: Decide before the ring (B) — `ring_full`

**Files:**
- Modify: `sentinel/crates/sentinel-ebpf/src/facts_kern.rs` (`Judge`, `judge`, `fill_header_judged`, stack fact builders; `fill_header_with` takes the set), `sentinel/crates/sentinel-ebpf/src/engine.rs` (`deny_of`, `record_verdict`; `apply_verdict` removed), `sentinel/crates/sentinel-ebpf/src/observe.rs` (`try_exec`, `try_connect`, `try_listen`, `try_open`, `try_ptrace`, `try_bpf`, `try_signal`; helpers `exec_payload`, `net_payload`)
- Modify: `sentinel/tests/vm/lib.sh` (`critical_counts`, `expect_criticals`), `sentinel/tests/vm/scenarios/swap_atomic.sh` (two comments), `sentinel/tests/vm/README.md`
- Create: `sentinel/tests/vm/scenarios/ring_full.sh`

Spec 2.5, §1.8 item B. Every hook that can deny decides before it reserves ring space: (1) the lockdown (exec and connect), (2) the facts built on the stack from the hook's arguments, the one `ACTIVE_SET` read and the task core, and the rule walk, (3) the reservation, which only records. A failed reservation counts `DROPS` (as `emit::reserve` already does) and leaves the verdict standing; a header that cannot be filled (the task core unreadable) applies the verdict computed from what was readable. The self-guard refusals already decide first (§1). The proof runs with **no daemon**: nothing consumes the ring, so one flood fills it for good (contract reference, "Kernel facts"), and every later deny must still deny — the old hooks let every rule deny and the lockdown through.

**Risky steps (flag them in the commit if they bite):** the verifier. Each judging hook now carries a 30-slot uid-literal loop, the fact builders and the rule walk on the stack before the reservation, and the connect hook also its 32-CIDR loop. The stack budget is 512 bytes for the whole call chain (the `bpf_loop` callback counts): `Judge` is ≈ 72 bytes, `WalkCtx` ≈ 52, `try_exec`'s `ExecInfo` 84 — Step 6 reads `ExecInfo` into four scalars so its 64-byte name can leave the stack early. If the load fails with `combined stack size … too large`, keep the fact builders `#[inline(always)]` (one frame) and shrink `Judge` to the `uid` and `pid` it needs before the record; if it fails with `BPF program is too large` (1M processed instructions) in `connect`, move `dest_facts`' CIDR loop into a `bpf_loop` callback like `walk_one`. Do **not** reach for a per-CPU scratch map: binding amendment 2.

- [x] **Step 1: The shared alert counter for VM scenarios**

Append to `sentinel/tests/vm/lib.sh`:

```sh
# critical_counts FILE: "rule count" for every rule that raised a critical
# alert, sorted by rule, one per line. FILE is `sentinel alerts --json`
# output (a JSON array) or a store's alerts.jsonl (one object per line).
critical_counts() {
    python3 - "$1" <<'PY'
import collections
import json
import sys

text = open(sys.argv[1]).read().strip()
if text.startswith("["):
    alerts = json.loads(text)
else:
    alerts = [json.loads(line) for line in text.splitlines() if line.strip()]
c = collections.Counter(a["rule"] for a in alerts if a.get("severity") == "critical")
for rule in sorted(c):
    print(rule, c[rule])
PY
}

# expect_criticals FILE ["rule n"]...: the critical alerts in FILE are
# exactly these, by rule and count (none when no pair is given).
expect_criticals() {
    _ec_f=$1
    shift
    _ec_want=$(printf '%s\n' "$@" | LC_ALL=C sort)
    _ec_got=$(critical_counts "$_ec_f")
    [ "$_ec_got" = "$_ec_want" ] || {
        echo "ASSERT FAIL: the critical alerts in $_ec_f are:"
        echo "$_ec_got"
        echo "want:"
        echo "$_ec_want"
        exit 1
    }
    echo "critical alerts: $(echo "$_ec_got" | tr '\n' ' ')"
}
```

- [x] **Step 2: Write the failing scenario**

Create `sentinel/tests/vm/scenarios/ring_full.sh`:

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §2.5: a full ring costs only the record.
# Every hook that can deny decides before it reserves ring space, so with
# the ring full every kernel-rule deny and the lockdown still refuse,
# nothing else is refused, and the records that found no room are counted.
# The ring is filled with no daemon running: nothing consumes it, so one
# flood fills it for good. The old hooks reserved first and let whatever
# found no room through (core §8; an unpaced flood let 5.6 M connects by).
#   A. no daemon, no lockdown yet (lockdown_after 30 s): exec from /dev/shm
#      and connect to 10.0.2.99:9 are refused every time, an allowed exec
#      and an allowed connect never are;
#   B. the lockdown: exec off /usr and every non-loopback connect refused;
#   C. a restart drains the ring and reports the drops.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/rf
CLI=./target/debug/sentinel
mkdir -p $D/rules $D/alerts
# Low severity: no console broadcast for what does get recorded.
cat >$D/rules/deny.toml <<'TOML'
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
# Phase A must end well inside this; phase B waits for it.
printf 'lockdown_after = "30s"\n' >$D/sentinel.toml
CC=$(command -v cc || command -v clang)
"$CC" -O2 -o $D/exec_loop tests/vm/payloads/exec_loop.c
"$CC" -O2 -o $D/connect_loop tests/vm/payloads/connect_loop.c
"$CC" -O2 -o $D/connect_probe tests/vm/payloads/connect_probe.c
cp /bin/true /dev/shm/t
cp /bin/true $D/t
# During the lockdown only the /usr mount may exec: the loops and the
# restarted daemon live there.
cp $D/exec_loop /usr/bin/rf-exec-loop
cp $D/connect_loop /usr/bin/rf-connect-loop
cp ./target/debug/sentineld /usr/bin/sentineld-rf || {
    echo "ASSERT FAIL: cannot install the daemon on the /usr mount"; exit 1; }
EL=/usr/bin/rf-exec-loop
CL=/usr/bin/rf-connect-loop

start() { # start N: --no-selfguard, so the scenario may SIGKILL it
    /usr/bin/sentineld-rf --no-selfguard --config $D/sentinel.toml --rules $D/rules \
        --alerts $D/alerts --socket $D/sock --state $D/state >"$D/out$1" 2>"$D/err$1" &
    DAEMON=$!
    wait_ready "$D/err$1"
}
# The kernel's DROPS total, read off the pin: no daemon runs, the guard is off.
drops() {
    bpftool -j map dump pinned /sys/fs/bpf/aios-sentinel/maps/DROPS | python3 -c '
import json, sys
total = 0
for e in json.load(sys.stdin):
    for v in e.get("values", []):
        x = v["value"]
        if isinstance(x, list):
            x = int.from_bytes(bytes(int(b, 16) for b in x), "little")
        total += int(x)
print(total)'
}
want() { # want FILE REGEX DESC
    grep -Eq "$2" "$1" || { echo "ASSERT FAIL: $3: $(cat "$1")"; exit 1; }
    echo "$3: $(cat "$1")"
}

start 1
# With room in the ring both rules deny, and the allowed address is allowed.
rc=0; /dev/shm/t || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: exec from /dev/shm ran with the daemon up"; exit 1; }
rc=0; $D/connect_probe 10.0.2.99 9 || rc=$?
[ "$rc" -eq 1 ] || { echo "ASSERT FAIL: the denied connect was not refused (errno $rc)"; exit 1; }
rc=0; $D/connect_probe 10.0.2.98 9 || rc=$?
[ "$rc" -ne 1 ] || { echo "ASSERT FAIL: the allowed connect was refused"; exit 1; }
echo "daemon up: /dev/shm exec refused, 10.0.2.99:9 refused, 10.0.2.98:9 allowed (errno $rc)"

kill -9 "$DAEMON"
wait "$DAEMON" || true

# Fill the ring: an allowed connect loop until DROPS moves.
$CL 10.0.2.98 9 $D/stop-a >$D/fill.out &
FILL=$!
i=0
until [ "$(drops)" -gt 0 ]; do
    i=$((i + 1))
    [ "$i" -le 150 ] || { echo "ASSERT FAIL: the ring never filled"; exit 1; }
    sleep 0.2
done
echo "the ring is full: DROPS $(drops)"

# A. The rules, with the ring full and no lockdown yet. The fill loop goes
#    on: it is the allowed connect.
$EL /dev/shm/t $D/stop-a >$D/a-exec.out &
A1=$!
$CL 10.0.2.99 9 $D/stop-a >$D/a-conn.out &
A2=$!
$EL /usr/bin/true $D/stop-a >$D/a-ok.out &
A3=$!
sleep 3 # the flood's length, not a readiness wait
touch $D/stop-a
wait "$A1" "$A2" "$A3" "$FILL"
want $D/a-exec.out '^ran=0 refused=[1-9][0-9]* other=0$' "ring full: exec from /dev/shm"
want $D/a-conn.out '^eperm=[1-9][0-9]* other=0$' "ring full: connect to 10.0.2.99:9"
want $D/a-ok.out '^ran=[1-9][0-9]* refused=0 other=0$' "ring full: exec of /usr/bin/true"
want $D/fill.out '^eperm=0 other=[1-9][0-9]*$' \
    "ring full: connect to 10.0.2.98:9 (an eperm here is a lockdown that armed too soon)"

# B. The lockdown, with the ring still full.
before=$(drops)
i=0
while $D/t 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 300 ] || { echo "ASSERT FAIL: no lockdown 60 s after the daemon died"; exit 1; }
    sleep 0.2
done
echo "lockdown: an exec off /usr is refused"
$EL $D/t $D/stop-b >$D/b-exec.out &
B1=$!
$CL 10.0.2.98 9 $D/stop-b >$D/b-conn.out &
B2=$!
sleep 2 # the flood's length
touch $D/stop-b
wait "$B1" "$B2"
want $D/b-exec.out '^ran=0 refused=[1-9][0-9]* other=0$' "lockdown, ring full: exec off /usr"
want $D/b-conn.out '^eperm=[1-9][0-9]* other=0$' "lockdown, ring full: connect to 10.0.2.98:9"
after=$(drops)
[ "$after" -gt "$before" ] || { echo "ASSERT FAIL: DROPS did not move in phase B ($before -> $after)"; exit 1; }
echo "DROPS $before -> $after: the refusals found no room and were counted"

# C. A restart drains the ring, reports the drops and the gap.
start 2
i=0
until timeout 20 $CLI --socket $D/sock status 2>/dev/null | grep -Eq '^ring drops +[1-9]'; do
    i=$((i + 1))
    [ "$i" -le 100 ] || { echo "ASSERT FAIL: the restart reports no ring drops"; exit 1; }
    sleep 0.2
done
timeout 20 $CLI --socket $D/sock status | grep "ring drops"
timeout 20 $CLI --socket $D/sock alerts --json >$D/alerts.json
assert_contains $D/alerts.json '"rule": "sensor-overflow"'
# Nothing the rules denied while the ring was full was recorded.
if grep -Eq '"rule": "(deny-shm|deny-net|previous-generation)"' $D/alerts.json; then
    echo "ASSERT FAIL: a refusal made with the ring full reached the store"; exit 1
fi
expect_criticals $D/alerts.json "lockdown-gap 1" "unguarded-start 2"
echo "ring_full: PASS"
```

- [x] **Step 3: Run it to verify it fails**

Run: `cd sentinel && cargo run -q -p xtask -- vmtest ring_full`
Expected: FAIL with `ASSERT FAIL: ring full: exec from /dev/shm: ran=N refused=0 other=0` (N > 0): the old exec hook returns `Ok(0)` when `emit::reserve()` fails. The lines before it (`daemon up: …`, `the ring is full: DROPS …`) must print; `the ring never filled` means the pin read failed — fix `drops()` (bpftool's JSON for a legacy per-CPU array is hex byte lists, which it decodes) before touching the kernel side.

- [x] **Step 4: Facts on the stack**

In `sentinel/crates/sentinel-ebpf/src/facts_kern.rs`, replace `fill_header`, `fill_header_for` and `fill_header_with` (from `/// Fill the common header from the current task` through the closing brace of `fill_header_with`) with:

```rust
/// Fill the common header from the current task; returns the task core for reuse.
pub fn fill_header(ev: *mut RawEvent, kind: u8) -> Option<TaskCore> {
    let c = unsafe { shim::current_core()? };
    fill_header_with(ev, kind, c, crate::engine::active_set())
}

/// Fill the common header from `task`, not the current task: for a report
/// about a task the kernel acts on outside its own context (plan amendment
/// 13).
pub fn fill_header_for(
    ev: *mut RawEvent,
    kind: u8,
    task: *const core::ffi::c_void,
) -> Option<TaskCore> {
    let c = unsafe { shim::task_core(task)? };
    fill_header_with(ev, kind, c, crate::engine::active_set())
}

fn fill_header_with(ev: *mut RawEvent, kind: u8, c: TaskCore, set: u32) -> Option<TaskCore> {
    unsafe {
        (*ev).hdr.kind = kind;
        (*ev).hdr.kverdict = 0;
        (*ev).hdr.guard = 0;
        // The set that judges this event (S5 §1.6): read once, by the
        // caller, and used by the facts and the rule walk alike.
        (*ev).hdr.set = set as u8;
        (*ev).hdr.matched_rule = -1;
        (*ev).hdr.pid = c.pid;
        (*ev).hdr.tid = c.tid;
        (*ev).hdr.ppid = c.ppid;
        (*ev).hdr.uid = c.uid;
        (*ev).hdr.euid = c.euid;
        (*ev).hdr._pad1 = 0;
        (*ev).hdr.cgroup_id = c.cgroup_id;
        (*ev).hdr.ts_ns = bpf_ktime_get_ns();
        (*ev).hdr.facts = [0; NGROUPS];
        (*ev).hdr._pad2 = 0;
    }
    Some(c)
}

/// What a hook decides by (S5 §2.5), built on the BPF stack before any ring
/// space is reserved: the one `ACTIVE_SET` read, the task core and the
/// 28-byte facts. No per-CPU scratch: a non-sleepable LSM program can be
/// preempted on a fully preemptible kernel, and another task on the same
/// CPU would overwrite it mid-evaluation.
pub struct Judge {
    pub set: u32,
    /// `None` when the task could not be read: the facts then lack what
    /// needs it, and the verdict is what the rest decides.
    pub core: Option<TaskCore>,
    pub facts: Facts,
}

/// Start judging the current task: the set, its core and its uid facts.
#[inline(always)]
pub fn judge() -> Judge {
    let set = crate::engine::active_set();
    let core = unsafe { shim::current_core() };
    let mut facts = Facts::new();
    if let Some(c) = &core {
        uid_facts(&mut facts, set, c.uid);
    }
    Judge { set, core, facts }
}

/// Fill a reserved event's header from a judgement -- the set and the facts
/// that decided, so user space names a hit by what judged it. False when the
/// task core could not be read: the caller discards the entry, and the
/// verdict it computed stands.
#[inline(always)]
pub fn fill_header_judged(ev: *mut RawEvent, kind: u8, j: &Judge) -> bool {
    let Some(c) = j.core else {
        return false;
    };
    fill_header_with(ev, kind, c, j.set);
    unsafe {
        (*ev).hdr.facts = j.facts.0;
    }
    true
}
```

Replace `set_uid_facts` (its doc comment through its closing brace) with:

```rust
/// uid summary facts (§5.2): user (>=1000) / system (<1000), and the
/// literal-uid slots of `set` equal to `uid` (an unused slot holds
/// `u32::MAX`; the loader fills the whole set).
#[inline(always)]
pub fn uid_facts(f: &mut Facts, set: u32, uid: u32) {
    f.0[G_UID] |= if uid >= 1000 { U_USER } else { U_SYSTEM };
    let mut i: u32 = 0;
    while i < MAX_UID_LITERALS as u32 {
        if let Some(v) = UID_LITERALS.get(uid_slot(set, i)) {
            if *v == uid && uid != u32::MAX {
                f.0[G_UID] |= uid_literal_bit(i as usize);
            }
        }
        i += 1;
    }
}

/// The uid facts of a reserved event, for the hooks that only record (the
/// self-guard reports, memfd, module, write_refused).
pub fn set_uid_facts(ev: *mut RawEvent, uid: u32) {
    unsafe {
        let mut f = Facts((*ev).hdr.facts);
        uid_facts(&mut f, (*ev).hdr.set as u32, uid);
        (*ev).hdr.facts = f.0;
    }
}
```

Replace `set_dest_facts`, `set_port_facts` and `set_uid_literal_facts` (from `/// Destination CIDR facts` through the closing brace of `set_uid_literal_facts`) with:

```rust
/// Destination CIDR facts: `slot_bit` for every used CIDR of `set`
/// containing the address.
#[inline(always)]
pub fn dest_facts(f: &mut Facts, set: u32, a: &shim::SockAddr) {
    let mut i: u32 = 0;
    while i < MAX_CIDRS as u32 {
        if let Some(e) = CIDRS.get(cidr_slot(set, i)) {
            if e.used != 0 && e.family as u16 == a.family && cidr_match(&a.addr, e) {
                f.0[G_DEST] |= slot_bit((e.slot & 31) as usize);
            }
        }
        i += 1;
    }
}

/// Destination port facts: `slot_bit` for every used range of `set`
/// containing the port.
#[inline(always)]
pub fn port_facts(f: &mut Facts, set: u32, port: u16) {
    let mut i: u32 = 0;
    while i < MAX_PORT_SETS as u32 {
        if let Some(r) = PORTS.get(port_slot(set, i)) {
            if r.used != 0 && port >= r.lo && port <= r.hi {
                f.0[G_PORT] |= slot_bit((r.slot & 31) as usize);
            }
        }
        i += 1;
    }
}
```

(`Facts`, `uid_literal_bit` and `slot_bit` come from the existing `use sentinel_common::facts::*;`.)

- [x] **Step 5: The verdict, split from its record**

In `sentinel/crates/sentinel-ebpf/src/engine.rs`, replace `use sentinel_common::wire::RawEvent;` with `use sentinel_common::wire::{KVerdict, RawEvent, CFG_ENFORCE};`, and replace `apply_verdict` (its doc comment through its closing brace) with:

```rust
/// What the kernel answers for a verdict (S5 §2.5): `Some(-EPERM)` when a
/// Deny+Enforce rule matched and the global `CFG_ENFORCE` gate is set.
/// Decided before the ring; the record follows, best-effort.
#[inline(always)]
pub fn deny_of(v: &Verdict) -> Option<i32> {
    let enforce = CONFIG
        .get(0)
        .map(|c| c.flags & CFG_ENFORCE != 0)
        .unwrap_or(false);
    if v.deny && enforce {
        Some(-1) // -EPERM
    } else {
        None
    }
}

/// Record a verdict on a reserved event: the rule it names, and `Denied`
/// (when the hook refuses) or `WouldDeny`.
///
/// # Safety
/// `p` points at a reserved event whose header is filled.
#[inline(always)]
pub unsafe fn record_verdict(p: *mut RawEvent, v: &Verdict, denied: bool) {
    (*p).hdr.matched_rule = v.matched;
    if denied {
        (*p).hdr.kverdict = KVerdict::Denied as u8;
    } else if v.would_deny {
        (*p).hdr.kverdict = KVerdict::WouldDeny as u8;
    }
}
```

- [x] **Step 6: The hooks decide first**

In `sentinel/crates/sentinel-ebpf/src/observe.rs`, replace `use sentinel_common::wire::{GuardReason, GM_GUARD};` with `use sentinel_common::wire::{GuardReason, KVerdict, RawEvent, GM_GUARD};`.

Replace the exec hook's body function (from `unsafe fn try_exec(ctx: &LsmContext)` through its closing brace) with:

```rust
unsafe fn try_exec(ctx: &LsmContext) -> Result<i32, i32> {
    // Read the full 64-bit slot: the verifier tracks the chained verdict as a
    // signed range, and a 32-bit read would zero-extend and lose the sign.
    let ret: i64 = ctx.arg(1);
    if ret != 0 {
        return Err(ret as c_int);
    }
    let bprm: *const c_void = ctx.arg(0);
    // S5 §2.5: decide before the ring -- the lockdown, then the rules over
    // facts on the stack. The reservations below only record: a full ring
    // loses the record, never the verdict. Scalars, not the ExecInfo, so
    // its 64-byte name leaves the stack before the walk.
    let (have, mnt_id, memfd, deleted) = match shim::exec_info(bprm) {
        Some(i) => (true, i.mnt_id, i.is_memfd != 0, i.nlink == 0),
        None => (false, 0, false, false),
    };
    if have && crate::engine::lockdown_active() && mnt_id != crate::engine::usr_mnt_id() {
        crate::engine::count_lockdown(1);
        if let Some(mut e) = emit::reserve() {
            let p = e.as_mut_ptr();
            match facts_kern::fill_header(p, EventKind::Exec as u8) {
                Some(core) => {
                    facts_kern::set_uid_facts(p, core.uid);
                    exec_payload(p, bprm, mnt_id);
                    (*p).hdr.kverdict = KVerdict::Denied as u8;
                    e.submit(0);
                }
                None => e.discard(0),
            }
        }
        return Err(-1);
    }
    let mut j = facts_kern::judge();
    if have {
        if memfd {
            j.facts.0[G_FLAGS] |= F_MEMFD;
        } else if deleted {
            j.facts.0[G_FLAGS] |= F_DELETED;
        }
        // exe_on: (set, mnt_id) -> slot bits of the set this event reads.
        if let Some(bit) = crate::maps::MOUNTS.get(&mount_key(j.set, mnt_id as u64)) {
            j.facts.0[G_MOUNT] |= *bit;
        }
        // env_ld / stdio_socket: 0 here; S3: enrich from /proc
    }
    let v = crate::engine::evaluate(EventKind::Exec as u8, &j.facts, j.set);
    let deny = crate::engine::deny_of(&v);
    if let Some(mut e) = emit::reserve() {
        let p = e.as_mut_ptr();
        if facts_kern::fill_header_judged(p, EventKind::Exec as u8, &j) {
            exec_payload(p, bprm, mnt_id);
            crate::engine::record_verdict(p, &v, deny.is_some());
            e.submit(0);
        } else {
            e.discard(0);
        }
    }
    match deny {
        Some(err) => Err(err),
        None => Ok(0),
    }
}

/// The exec payload: the path execve was given -- from bprm, since this
/// hook runs before the new image is installed and a /proc read would name
/// the caller's -- and its mount. argv still comes from /proc.
unsafe fn exec_payload(p: *mut RawEvent, bprm: *const c_void, mnt_id: u32) {
    (*p).payload.exec.exe_len = shim::exec_path(
        bprm,
        (*p).payload.exec.exe.as_mut_ptr(),
        sentinel_common::wire::EXE_LEN as i32,
    );
    (*p).payload.exec.argv_len = 0;
    (*p).payload.exec.mnt_id = mnt_id;
}

/// A connect's or a listen's payload.
unsafe fn net_payload(p: *mut RawEvent, a: &shim::SockAddr, port: u16) {
    (*p).payload.net.family = a.family;
    (*p).payload.net.proto = 0;
    (*p).payload.net.addr = a.addr;
    (*p).payload.net.port = port;
    (*p).payload.net._pad = 0;
}
```

Replace `try_connect` (from `unsafe fn try_connect` through its closing brace) with:

```rust
unsafe fn try_connect(ctx: &LsmContext) -> Result<i32, i32> {
    let ret: i64 = ctx.arg(3);
    if ret != 0 {
        return Err(ret as c_int);
    }
    if crate::guard::quarantined() {
        return Err(crate::guard::deny_quarantined(0));
    }
    let address: *const c_void = ctx.arg(1);
    let Some(a) = shim::sockaddr(address) else {
        return Ok(0);
    };
    if a.family == AF_UNIX || is_loopback(&a) {
        return Ok(0);
    }
    let port = u16::from_be(a.port_be);
    // S5 §2.5: the lockdown, then the rules, before the ring.
    if crate::engine::lockdown_active() {
        crate::engine::count_lockdown(0);
        if let Some(mut e) = emit::reserve() {
            let p = e.as_mut_ptr();
            match facts_kern::fill_header(p, EventKind::Connect as u8) {
                Some(core) => {
                    facts_kern::set_uid_facts(p, core.uid);
                    net_payload(p, &a, port);
                    (*p).hdr.kverdict = KVerdict::Denied as u8;
                    e.submit(0);
                }
                None => e.discard(0),
            }
        }
        return Err(-1);
    }
    let mut j = facts_kern::judge();
    facts_kern::dest_facts(&mut j.facts, j.set, &a);
    facts_kern::port_facts(&mut j.facts, j.set, port);
    let v = crate::engine::evaluate(EventKind::Connect as u8, &j.facts, j.set);
    let deny = crate::engine::deny_of(&v);
    if let Some(mut e) = emit::reserve() {
        let p = e.as_mut_ptr();
        if facts_kern::fill_header_judged(p, EventKind::Connect as u8, &j) {
            net_payload(p, &a, port);
            crate::engine::record_verdict(p, &v, deny.is_some());
            e.submit(0);
        } else {
            e.discard(0);
        }
    }
    match deny {
        Some(err) => Err(err),
        None => Ok(0),
    }
}
```

(A lockdown refusal of a connect no longer carries the rules' match: the rules are not walked once the lockdown decided, as was already the case for exec. User space raises no decision for a `Denied` event with `matched_rule = -1`; `lockdown::report` counts them through `LOCKDOWN_COUNTS`.)

In `try_listen`, replace everything from `let Some(mut e) = emit::reserve() else {` through the end of the function with:

```rust
    let port = u16::from_be(a.port_be);
    // S5 §2.5: decide before the ring.
    let mut j = facts_kern::judge();
    j.facts.0[G_FLAGS] |= F_LISTEN_NON_LOOPBACK;
    let v = crate::engine::evaluate(EventKind::Listen as u8, &j.facts, j.set);
    let deny = crate::engine::deny_of(&v);
    if let Some(mut e) = emit::reserve() {
        let p = e.as_mut_ptr();
        if facts_kern::fill_header_judged(p, EventKind::Listen as u8, &j) {
            net_payload(p, &a, port);
            crate::engine::record_verdict(p, &v, deny.is_some());
            e.submit(0);
        } else {
            e.discard(0);
        }
    }
    match deny {
        Some(err) => Err(err),
        None => Ok(0),
    }
}
```

In `try_open`, replace everything after `let Some((class, bit)) = facts_kern::device_class(major, &d.name, len) else { return Ok(0); };` (from the next `let Some(mut e) = emit::reserve() else {` through the end of the function) with:

```rust
    // S5 §2.5: decide before the ring.
    let mut j = facts_kern::judge();
    j.facts.0[G_DEVICE] |= bit;
    let v = crate::engine::evaluate(EventKind::Open as u8, &j.facts, j.set);
    let deny = crate::engine::deny_of(&v);
    if let Some(mut e) = emit::reserve() {
        let p = e.as_mut_ptr();
        if facts_kern::fill_header_judged(p, EventKind::Open as u8, &j) {
            (*p).payload.open.dev_class = class;
            (*p).payload.open._pad = 0;
            (*p).payload.open.mode = d.mode;
            (*p).payload.open.path_len = len as u16;
            let mut i = 0;
            while i < 64 {
                (*p).payload.open.path[i] = d.name[i];
                i += 1;
            }
            crate::engine::record_verdict(p, &v, deny.is_some());
            e.submit(0);
        } else {
            e.discard(0);
        }
    }
    match deny {
        Some(err) => Err(err),
        None => Ok(0),
    }
}
```

In `try_ptrace`, replace everything from `let mut deny = None;` through the end of the function with:

```rust
    // S5 §2.5: the rules decide before the ring, as the guard already did.
    let mut j = facts_kern::judge();
    let mut bits = P_ANY;
    if let Some(core) = &j.core {
        if uid != core.uid {
            bits |= P_OTHER_UID;
        }
        if !shim::is_descendant(child as *const c_void, core.pid) {
            bits |= P_NON_DESCENDANT;
        }
    }
    j.facts.0[G_PTRACE] |= bits;
    let v = crate::engine::evaluate(EventKind::Ptrace as u8, &j.facts, j.set);
    let deny = crate::engine::deny_of(&v);
    if let Some(mut e) = emit::reserve() {
        let p = e.as_mut_ptr();
        if facts_kern::fill_header_judged(p, EventKind::Ptrace as u8, &j) {
            (*p).payload.ptrace.target_pid = tgid;
            (*p).payload.ptrace.target_uid = uid;
            (*p).payload.ptrace.mode = mode;
            (*p).payload.ptrace._pad = 0;
            crate::engine::record_verdict(p, &v, deny.is_some());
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

In `try_bpf`, replace everything from `let mut deny = None;` through the end of the function with:

```rust
    // S5 §2.5: the rules decide before the ring, as the guard already did.
    let j = facts_kern::judge();
    let v = crate::engine::evaluate(EventKind::Bpf as u8, &j.facts, j.set);
    let deny = crate::engine::deny_of(&v);
    if let Some(mut e) = emit::reserve() {
        let p = e.as_mut_ptr();
        if facts_kern::fill_header_judged(p, EventKind::Bpf as u8, &j) {
            (*p).payload.bpf.cmd = cmd;
            (*p).payload.bpf.prog_type = prog_type;
            (*p).payload.bpf.id = id;
            (*p).payload.bpf._pad = 0;
            crate::engine::record_verdict(p, &v, deny.is_some());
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

In `try_signal`, replace everything from `let mut deny = None;` through the end of the function with:

```rust
    // S5 §2.5: the rules decide before the ring, as the guard already did.
    let j = facts_kern::judge();
    let v = crate::engine::evaluate(EventKind::Signal as u8, &j.facts, j.set);
    let deny = crate::engine::deny_of(&v);
    if let Some(mut e) = emit::reserve() {
        let p = e.as_mut_ptr();
        if facts_kern::fill_header_judged(p, EventKind::Signal as u8, &j) {
            (*p).payload.signal.target_pid = target_tgid;
            (*p).payload.signal.sig = sig;
            crate::engine::record_verdict(p, &v, deny.is_some());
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

`memfd`, `module_read`/`module_data`, `write_refused`, fork and exit are untouched: they only record (`evaluate_event(p).matched` for the first three), never deny.

- [x] **Step 7: Build the object**

Run: `cd sentinel && cargo build -p sentineld 2>&1 | tail -20`
Expected: builds with no warning from the eBPF crate. `grep -rn 'apply_verdict\|set_dest_facts\|set_port_facts\|set_uid_literal_facts' crates/sentinel-ebpf/src` prints nothing. The verifier is met only at load time: the next step is the real check.

- [x] **Step 8: Run the scenario and the suite**

Run: `cd sentinel && cargo run -q -p xtask -- vmtest ring_full`
Expected: PASS. The output includes `ring full: exec from /dev/shm: ran=0 refused=N other=0`, `ring full: connect to 10.0.2.99:9: eperm=N other=0`, `ring full: exec of /usr/bin/true: ran=N refused=0 other=0`, `ring full: connect to 10.0.2.98:9 …: eperm=0 other=N`, the two `lockdown, ring full:` lines, `DROPS a -> b`, `ring drops     N`, `critical alerts: lockdown-gap 1 unguarded-start 2 ` and `ring_full: PASS`. A load failure here (`sentineld: LSM exec (bprm_check_security) did not attach: …` in the daemon's stderr, or `cannot start the kernel side`) is the verifier: see "Risky steps".

Run: `cd sentinel && cargo run -q -p xtask -- vmtest all`
Expected: `43/43 scenarios passed` (`deny`, `exe_on`, `swap_atomic`, `lockdown`, `lockdown_report` unchanged in outcome).

- [x] **Step 9: Comments and README**

In `sentinel/tests/vm/scenarios/swap_atomic.sh`, replace the comment lines

```sh
# The loops are paced so the daemon drains every event: a hook that finds
# the ring full evaluates no rule (rule deny is fail-open, spec §8), and
# unpaced loops overflow it within a second -- which says nothing about the
# swap. The ring must report no drop.
```

with

```sh
# The loops are paced so the daemon drains every event: every denial must
# reach the store, named by the rule that judged it. A full ring would lose
# the record, never the verdict (S5 §2.5, ring_full), and unpaced loops
# overflow it within a second. The ring must report no drop.
```

and the comment lines

```sh
# Every event found room in the ring, so every attempt was evaluated against
# a rule set: what follows is about the swap, not a full ring. Status is
# refreshed every 500 ms.
```

with

```sh
# Every event found room in the ring, so every attempt was recorded and the
# tally below is complete. Status is refreshed every 500 ms.
```

In `sentinel/tests/vm/README.md`: in the `swap_atomic` row replace `(the loops are paced: a full ring skips the rules, spec §8, which would say nothing about the swap)` with `(the loops are paced so every denial is recorded: a full ring loses records, not verdicts, S5 §2.5)`; add after the `rules` row:

```markdown
| `ring_full` | With no daemon draining it, one flood fills the ring for good; then exec from `/dev/shm` and connects to 10.0.2.99:9 are still refused every time by their kernel rules, an allowed exec and connect never are, and once the lockdown arms every exec off `/usr` and every non-loopback connect is refused with the ring still full; the lost records are counted in `DROPS`, and a restart reports them (`sensor-overflow`, `ring drops`). The old hooks reserved first and let what found no room through. |
```

and append to the `## How it works` list:

```markdown
- `lib.sh` also has `critical_counts FILE` (critical alerts per rule, from `sentinel alerts --json` output or a store's `alerts.jsonl`) and `expect_criticals FILE "rule n"...` (exactly those; none when no pair is given). Every scenario that reads alerts asserts its critical alerts with it.
```

- [x] **Step 10: Gates and commit**

Run the gates (header). Expected: fmt and clippy clean, `cargo test --workspace` PASS, `43/43 scenarios passed`, `make check` PASS.

```bash
git add sentinel/crates/sentinel-ebpf/src/facts_kern.rs sentinel/crates/sentinel-ebpf/src/engine.rs \
  sentinel/crates/sentinel-ebpf/src/observe.rs sentinel/tests/vm/lib.sh \
  sentinel/tests/vm/scenarios/ring_full.sh sentinel/tests/vm/scenarios/swap_atomic.sh \
  sentinel/tests/vm/README.md
git commit -F - <<'MSG'
fix(sentinel-ebpf): decide before the ring; a full ring costs only the record (S5 §2.5, Task 1)

Every hook that can deny builds its facts on the BPF stack (one ACTIVE_SET
read, the task core, 28 bytes of facts), runs the lockdown and the rule walk,
and only then reserves ring space to record. A failed reservation counts
DROPS and the verdict stands. No per-CPU scratch: a preempted LSM program
would share it. VM: ring_full fills the ring with no daemon draining it.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---
## Task 2: A flood delays nothing that matters (C) — `flood_heartbeat`

**Files:**
- Create: `sentinel/crates/sentineld/src/heartbeat.rs`, `sentinel/crates/sentineld/src/handover.rs`, `sentinel/tests/vm/scenarios/flood_heartbeat.sh`
- Modify: `sentinel/crates/sentineld/src/lib.rs` (modules; `BATCH_EVENTS`, `BATCH_NS`, `take_batch`, `next_event`; `drain`), `sentinel/crates/sentineld/src/loader.rs` (`HeartbeatWriter`, `RealKernel::heartbeat_writer`), `sentinel/crates/sentineld/src/main.rs` (`--test-wedge-drain-on`, `wedge_trigger`, the beat handle, the threads, `Service`, the joins, the flag test), `sentinel/crates/sentineld/src/varlink.rs` (`Service.handover`, `handle`), `sentinel/crates/sentineld/src/pinwatch.rs`, `sentinel/crates/sentineld/src/dns.rs`, `sentinel/tests/vm/README.md`

Spec 2.6, §1.8 item C. Three changes: (1) the heartbeat thread writes `HEARTBEAT` through its own map handle and takes no daemon or kernel lock, and beats only while the drain's iteration counter moved since its last tick; (2) the drain takes the daemon and kernel locks once per batch (at most 256 events or 10 ms) and, between batches, waits until every thread that registered through `Handover` got the lock (bounded by `HANDOVER_MAX`); (3) the status snapshot moves to an `upkeep` thread that uses `try_lock` and skips a busy tick. Every other locker of the daemon (`varlink::handle`, the mount watch, the DNS thread) registers through `Handover`. `std::sync::Mutex` is not fair (contract reference): without the registration, the drain that unlocks and relocks at once keeps winning.

**Risky steps:** (a) lock order — every path still takes the daemon before the kernel; the heartbeat takes neither, the upkeep thread only `try_lock`s both. (b) The progress gate turns a drain that is starved of CPU for longer than `lockdown_after` (≥ 2 s) into a lockdown; that is the intended reading of "wedged", and on the 7.3 cachyos-bore kernel the drain wakes every 250 ms at normal priority. (c) The drain returns at once when it has no ring (`let Some(mut ring) = ring else { return }`); its counter would then never move and the gate would let the lockdown arm. `RealKernel` always has a ring after `load` (both paths set `ring: Some(ring)`), so this is a non-case — but do not add a path that takes the ring away. (d) The VM flood half of `flood_heartbeat` may pass on the old code (starvation by an unfair mutex is likely, not certain); the wedge half is the deterministic failing proof, and the unit tests below are the failing tests for the batch bound, the hand-over and the gate.

- [x] **Step 1: Write the failing unit tests**

Create `sentinel/crates/sentineld/src/heartbeat.rs` with its tests only:

```rust
//! The heartbeat (S5 §2.6).

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[derive(Default)]
    struct FakeBeat {
        beats: Vec<u64>,
    }

    impl Beat for FakeBeat {
        fn beat(&mut self, ns: u64) -> Result<(), crate::kernel::KernelError> {
            self.beats.push(ns);
            Ok(())
        }
    }

    #[test]
    fn the_first_tick_beats_and_then_only_progress_does() {
        let mut g = ProgressGate::default();
        assert!(g.tick(0), "the first tick beats: a restart's lockdown ends at once");
        assert!(!g.tick(0), "no progress since");
        assert!(g.tick(1));
        assert!(!g.tick(1));
        assert!(g.tick(7), "any move counts, not a step of one");
    }

    #[test]
    fn a_tick_writes_the_clock_only_while_the_drain_moves() {
        let mut b = FakeBeat::default();
        let progress = AtomicU64::new(0);
        let mut g = ProgressGate::default();
        assert!(tick(&mut g, &progress, &mut b, 100));
        assert!(!tick(&mut g, &progress, &mut b, 200), "a wedged drain: no beat");
        progress.fetch_add(1, Ordering::Relaxed);
        assert!(tick(&mut g, &progress, &mut b, 300));
        assert!(!tick(&mut g, &progress, &mut b, 400));
        assert_eq!(b.beats, vec![100, 300]);
    }

    #[test]
    fn the_monotonic_clock_moves_forward() {
        let a = monotonic_ns();
        let b = monotonic_ns();
        assert!(a > 0 && b >= a);
    }
}
```

Create `sentinel/crates/sentineld/src/handover.rs` with its tests only:

```rust
//! Fair hand-over of the daemon's lock (S5 §2.6).

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    #[test]
    fn a_waiter_is_counted_while_it_waits() {
        let m = Arc::new(Mutex::new(0u32));
        let h = Arc::new(Handover::default());
        let held = m.lock().unwrap();
        let t = {
            let (m, h) = (m.clone(), h.clone());
            std::thread::spawn(move || {
                *h.lock(&m).unwrap() += 1;
            })
        };
        let start = Instant::now();
        while h.waiting() == 0 {
            assert!(start.elapsed() < Duration::from_secs(5), "the waiter never registered");
            std::thread::yield_now();
        }
        drop(held);
        t.join().unwrap();
        assert_eq!(h.waiting(), 0, "and uncounted once it has the lock");
        assert_eq!(*m.lock().unwrap(), 1);
    }

    #[test]
    fn with_nobody_waiting_the_drain_does_not_pause() {
        let h = Handover::default();
        let t = Instant::now();
        h.yield_to_waiters();
        assert!(t.elapsed() < Duration::from_millis(5));
    }

    #[test]
    fn a_waiter_that_never_takes_the_lock_holds_the_drain_back_no_longer_than_the_bound() {
        let h = Handover::default();
        h.waiting.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let t = Instant::now();
        h.yield_to_waiters();
        let e = t.elapsed();
        assert!(e >= HANDOVER_MAX, "{e:?}");
        assert!(e < HANDOVER_MAX * 4, "{e:?}");
    }

    #[test]
    fn a_registered_waiter_gets_in_between_two_batches_of_a_busy_drain() {
        let m = Arc::new(Mutex::new(0u32));
        let h = Arc::new(Handover::default());
        let stop = Arc::new(AtomicBool::new(false));
        // The drain: take, hold 1 ms (a batch), release, hand over, again.
        let drain = {
            let (m, h, stop) = (m.clone(), h.clone(), stop.clone());
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let g = m.lock().unwrap();
                    std::thread::sleep(Duration::from_millis(1));
                    drop(g);
                    h.yield_to_waiters();
                }
            })
        };
        for _ in 0..50 {
            let t = Instant::now();
            *h.lock(&m).unwrap() += 1;
            assert!(t.elapsed() < Duration::from_millis(40), "{:?}", t.elapsed());
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        drain.join().unwrap();
        assert_eq!(*m.lock().unwrap(), 50);
    }
}
```

Add to `sentinel/crates/sentineld/src/lib.rs`, after `pub mod engine;`: `pub mod handover;` and after `pub mod kernel;`: `pub mod heartbeat;` (keep the list alphabetical: `dns, engine, handover, heartbeat, kernel, …`). Append to the end of `lib.rs`:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_common::wire::RawEvent;
    use std::cell::Cell;

    fn ev() -> RawEvent {
        // SAFETY: RawEvent is plain data; all-zero is a valid value.
        unsafe { std::mem::zeroed() }
    }

    #[test]
    fn a_batch_stops_at_256_events() {
        let mut left = 300;
        let mut seen = 0;
        let n = take_batch(
            || {
                (left > 0).then(|| {
                    left -= 1;
                    ev()
                })
            },
            || 0,
            |_| seen += 1,
        );
        assert_eq!((n, seen), (BATCH_EVENTS, BATCH_EVENTS));
        assert_eq!(left, 300 - BATCH_EVENTS, "the rest waits for the next batch");
    }

    #[test]
    fn a_batch_stops_once_10_ms_have_passed() {
        let clock = Cell::new(0u64);
        let n = take_batch(
            || Some(ev()),
            || clock.get(),
            |_| clock.set(clock.get() + 4_000_000),
        );
        assert_eq!(n, 3, "4 ms an event: the third ends at 12 ms, past the 10 ms bound");
    }

    #[test]
    fn a_slow_first_event_is_still_one_batch() {
        let clock = Cell::new(0u64);
        let n = take_batch(|| Some(ev()), || clock.get(), |_| clock.set(50_000_000));
        assert_eq!(n, 1);
    }

    #[test]
    fn an_empty_ring_is_an_empty_batch() {
        assert_eq!(take_batch(|| None, || 0, |_| panic!("no event")), 0);
    }
}
```

In `sentinel/crates/sentineld/src/loader.rs`, append to the `tests` module:

```rust
    #[test]
    fn the_heartbeat_handle_is_a_beat() {
        fn is_beat<T: crate::heartbeat::Beat>() {}
        is_beat::<HeartbeatWriter>();
    }
```

- [x] **Step 2: Write the failing scenario**

Create `sentinel/tests/vm/scenarios/flood_heartbeat.sh`:

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §2.6: a flood delays nothing that matters.
# The heartbeat writes through its own handle and takes no daemon lock, and
# the drain hands the lock over between bounded batches: under an unpaced
# flood the lockdown never arms (lockdown_after 2 s, the minimum) and every
# LoadGeneration returns within a second. The heartbeat beats only while the
# drain makes progress: a wedged drain (a debug-only trigger: it stops
# iterating, holding no lock) lets the lockdown arm. The old heartbeat
# thread took the daemon lock the drain held per event, and beat whatever
# the drain did.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/fh
mkdir -p $D/rules $D/alerts
# The CLI is read again once the lockdown is up, when only /usr may exec.
cp ./target/debug/sentinel /usr/bin/sentinel-fh || {
    echo "ASSERT FAIL: cannot install the CLI on the /usr mount"; exit 1; }
CLI="/usr/bin/sentinel-fh --socket $D/sock"
cat >$D/rules/min.toml <<'TOML'
[[rule]]
id       = "module-load"
desc     = "a kernel module was loaded"
on       = "module"
severity = "medium"
action   = "alert"
match    = { any = true }
TOML
printf 'lockdown_after = "2s"\n' >$D/sentinel.toml
CC=$(command -v cc || command -v clang)
"$CC" -O2 -o $D/exec_loop tests/vm/payloads/exec_loop.c
"$CC" -O2 -o $D/connect_loop tests/vm/payloads/connect_loop.c
cp /bin/true $D/t

./target/debug/sentineld --config $D/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock --state $D/state --test-wedge-drain-on $D/wedge >$D/out 2>$D/err &
wait_ready $D/err

# The flood: unpaced exec and connect loops (no rule matches them, so the
# store stays small; the drain still resolves every event).
LOOPS=""
for n in 1 2; do
    $D/exec_loop /usr/bin/true $D/stop >"$D/exec$n.out" &
    LOOPS="$LOOPS $!"
    $D/connect_loop 10.0.2.98 9 $D/stop >"$D/conn$n.out" &
    LOOPS="$LOOPS $!"
done
worst=0
i=0
while [ "$i" -lt 20 ]; do
    i=$((i + 1))
    # An exec off /usr: only a lockdown refuses it.
    $D/t || { echo "ASSERT FAIL: the lockdown armed during the flood (tick $i)"; touch $D/stop; exit 1; }
    t0=$(date +%s%N)
    timeout 20 $CLI load-generation "gen-$i" $D/rules >$D/load.out 2>&1 || {
        echo "ASSERT FAIL: LoadGeneration $i failed"; cat $D/load.out; touch $D/stop; exit 1; }
    ms=$(( ($(date +%s%N) - t0) / 1000000 ))
    [ "$ms" -gt "$worst" ] && worst=$ms
    [ "$ms" -lt 1000 ] || { echo "ASSERT FAIL: LoadGeneration $i took $ms ms under the flood"; touch $D/stop; exit 1; }
    sleep 0.5 # the flood's pace of checks, not a readiness wait
done
touch $D/stop
# shellcheck disable=SC2086
wait $LOOPS # the loops only: the daemon is this shell's child too
for f in $D/exec1.out $D/exec2.out; do
    grep -Eq '^ran=[1-9][0-9]* refused=0 other=0$' "$f" || { echo "ASSERT FAIL: $f: $(cat "$f")"; exit 1; }
done
for f in $D/conn1.out $D/conn2.out; do
    grep -Eq '^eperm=0 other=[1-9][0-9]*$' "$f" || { echo "ASSERT FAIL: $f: $(cat "$f")"; exit 1; }
done
echo "flood: $(cat $D/exec1.out) / $(cat $D/conn1.out); 20 LoadGenerations, the slowest $worst ms"
echo "the lockdown never armed under the flood"
timeout 20 $CLI status >$D/status1 2>&1
grep -E "^lockdown +false$" $D/status1 || { echo "ASSERT FAIL: status: $(cat $D/status1)"; exit 1; }

# A wedged drain: no progress, no beat, a lockdown after lockdown_after.
touch $D/wedge
i=0
until grep -qF "sentineld: test wedge: the drain stops" $D/err; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: the drain never saw the wedge trigger"; exit 1; }
    sleep 0.1
done
i=0
while $D/t 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: a wedged drain did not let the lockdown arm in 10 s"; exit 1; }
    sleep 0.2
done
echo "a wedged drain: the heartbeat stopped and the lockdown armed"
# The daemon still serves: varlink and the status tick hold no drain.
i=0
until timeout 20 $CLI status 2>/dev/null | grep -Eq "^lockdown +true$"; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: status never showed the lockdown"; exit 1; }
    sleep 0.2
done
echo "status: lockdown true"
timeout 20 $CLI alerts --json >$D/alerts.json
expect_criticals $D/alerts.json
echo "flood_heartbeat: PASS"
```

(The wedged daemon is left for VM teardown. The 20 `LoadGeneration`s carry the same rules: no change, so no `config-changed` alert, hence no critical alert at all. The status lines are `lockdown       true|false`, `sentinel/src/main.rs:280`.)

- [x] **Step 3: Run them to verify they fail**

Run: `cd sentinel && cargo test -p sentineld`
Expected: FAIL to compile — ``cannot find type `ProgressGate` ``, ``cannot find struct `Handover` ``, ``cannot find function `take_batch` ``, ``cannot find type `HeartbeatWriter` ``.

Run: `cd sentinel && cargo run -q -p xtask -- vmtest flood_heartbeat` (the harness builds without the test modules, so the failing tests do not stop it: it runs the old daemon)
Expected: FAIL with `ASSERT FAIL: sentineld never became ready` — the old daemon refuses `--test-wedge-drain-on`. The flood half alone may pass on the old code (see "Risky steps" (d)); the gate's failing proof is the unit test `a_tick_writes_the_clock_only_while_the_drain_moves`, the batch bound's `a_batch_stops_at_256_events` and `a_batch_stops_once_10_ms_have_passed`.

- [x] **Step 4: The heartbeat module**

Replace the first line of `sentinel/crates/sentineld/src/heartbeat.rs` (`//! The heartbeat (S5 §2.6).`) with:

```rust
//! The heartbeat (spec §8.3, S5 §2.6). Its thread owns its own handle on
//! the pinned `HEARTBEAT` map and takes no daemon or kernel lock, so no
//! event flood can hold a beat up. It beats only while the drain shows
//! progress -- an iteration counter that moved since the last tick -- so a
//! wedged daemon still lets the kernel's lockdown arm.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use crate::kernel::KernelError;

/// Where a beat goes: `HEARTBEAT[0]`, through the daemon's own handle.
pub trait Beat: Send {
    fn beat(&mut self, ns: u64) -> Result<(), KernelError>;
}

/// Beat only when the drain made progress since the last tick.
#[derive(Debug, Default)]
pub struct ProgressGate {
    last: Option<u64>,
}

impl ProgressGate {
    /// Whether to beat, given the drain's iteration count now: on the first
    /// tick (a restart ends its predecessor's lockdown at once), then on
    /// every tick after the count moved.
    pub fn tick(&mut self, count: u64) -> bool {
        let beat = self.last != Some(count);
        self.last = Some(count);
        beat
    }
}

/// `CLOCK_MONOTONIC` now, in ns: the clock `bpf_ktime_get_ns` reads.
pub fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is a valid out-pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// One tick: beat `now` if the drain moved. True when it beat. A failed
/// write is logged; the next tick tries again.
pub fn tick(gate: &mut ProgressGate, progress: &AtomicU64, beat: &mut dyn Beat, now: u64) -> bool {
    if !gate.tick(progress.load(Ordering::Relaxed)) {
        return false;
    }
    if let Err(e) = beat.beat(now) {
        eprintln!("sentineld: heartbeat: {e}");
    }
    true
}

/// The heartbeat thread's loop.
pub fn run(beat: &mut dyn Beat, progress: &AtomicU64, stop: &AtomicBool, every: Duration) {
    let mut gate = ProgressGate::default();
    while !stop.load(Ordering::Relaxed) {
        tick(&mut gate, progress, beat, monotonic_ns());
        std::thread::sleep(every);
    }
}
```

Keep the `#[cfg(test)] mod tests` from Step 1 at the end of the file.

- [x] **Step 5: The hand-over**

Replace the first line of `sentinel/crates/sentineld/src/handover.rs` (`//! Fair hand-over of the daemon's lock (S5 §2.6).`) with:

```rust
//! Fair hand-over of the daemon's lock (S5 §2.6). The drain takes the
//! daemon lock once per batch; between batches it waits until every thread
//! that asked for the lock through [`Handover::lock`] got it, so
//! `LoadGeneration`, the mount watch, the DNS detector and quarantine
//! deadlines are never starved by a flood. `std::sync::Mutex` is not fair:
//! without this the drain, which unlocks and relocks at once, keeps winning.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LockResult, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// The longest the drain waits for registered waiters between two batches:
/// a waiter that registered and then never takes the lock (it cannot, by
/// construction) does not stall the drain for good.
pub const HANDOVER_MAX: Duration = Duration::from_millis(50);

#[derive(Debug, Default)]
pub struct Handover {
    pub(crate) waiting: AtomicUsize,
}

impl Handover {
    /// Lock `m` as a waiter the drain makes room for.
    pub fn lock<'a, T>(&self, m: &'a Mutex<T>) -> LockResult<MutexGuard<'a, T>> {
        self.waiting.fetch_add(1, Ordering::SeqCst);
        let g = m.lock();
        self.waiting.fetch_sub(1, Ordering::SeqCst);
        g
    }

    /// How many threads wait through [`Handover::lock`] now.
    pub fn waiting(&self) -> usize {
        self.waiting.load(Ordering::SeqCst)
    }

    /// The drain, between two batches and holding no lock: wait until
    /// every registered waiter has taken the lock, at most [`HANDOVER_MAX`].
    pub fn yield_to_waiters(&self) {
        let t = Instant::now();
        while self.waiting() > 0 && t.elapsed() < HANDOVER_MAX {
            std::thread::sleep(Duration::from_micros(100));
        }
    }
}
```

Keep the tests at the end.

- [x] **Step 6: The batched drain**

In `sentinel/crates/sentineld/src/lib.rs`, replace `pub fn drain` (its doc comment through its closing brace) with:

```rust
/// The most events one batch takes before the drain releases the daemon
/// lock (S5 §2.6).
pub const BATCH_EVENTS: usize = 256;
/// The longest a batch holds the lock: a new event is taken only while less
/// than this has passed (the first one always is).
pub const BATCH_NS: u64 = 10_000_000;

/// Take one batch: events from `next` until it has none, [`BATCH_EVENTS`]
/// were taken, or `elapsed_ns` reached [`BATCH_NS`]; each goes to `each`.
/// Returns how many it took.
pub fn take_batch(
    mut next: impl FnMut() -> Option<sentinel_common::wire::RawEvent>,
    elapsed_ns: impl Fn() -> u64,
    mut each: impl FnMut(&sentinel_common::wire::RawEvent),
) -> usize {
    let mut n = 0;
    while n < BATCH_EVENTS && (n == 0 || elapsed_ns() < BATCH_NS) {
        let Some(ev) = next() else {
            break;
        };
        each(&ev);
        n += 1;
    }
    n
}

/// The next whole event in the ring; a short item is skipped.
fn next_event(
    ring: &mut aya::maps::RingBuf<aya::maps::MapData>,
) -> Option<sentinel_common::wire::RawEvent> {
    loop {
        let item = ring.next()?;
        if item.len() < core::mem::size_of::<sentinel_common::wire::RawEvent>() {
            continue;
        }
        // SAFETY: length checked above; RawEvent is repr(C) plain data and
        // a ring item is not necessarily aligned.
        return Some(unsafe {
            core::ptr::read_unaligned(item.as_ptr() as *const sentinel_common::wire::RawEvent)
        });
    }
}

/// Drain the `EVENTS` ring until `stop`. Blocks in `poll` on the ring fd, so
/// an idle daemon costs nothing (spec §13: under 1 % of one core). Takes the
/// daemon and kernel locks once per batch and hands them over between
/// batches (S5 §2.6); `progress` counts every iteration, for the
/// heartbeat's gate. `wedge_on` is a debug-only test trigger (`None` in a
/// release build): when that path appears the drain stops iterating,
/// holding no lock, as a wedged daemon would.
pub fn drain(
    ring: &mut aya::maps::RingBuf<aya::maps::MapData>,
    daemon: std::sync::Arc<std::sync::Mutex<daemon::Daemon>>,
    kernel: std::sync::Arc<std::sync::Mutex<Box<dyn kernel::Kernel>>>,
    handover: std::sync::Arc<handover::Handover>,
    progress: std::sync::Arc<std::sync::atomic::AtomicU64>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    wedge_on: Option<std::path::PathBuf>,
) {
    use std::os::fd::AsRawFd;
    use std::sync::atomic::Ordering;

    let fd = ring.as_raw_fd();
    let mut quiet_rounds = 0u32;
    while !stop.load(Ordering::Relaxed) {
        if wedge_on.as_deref().is_some_and(std::path::Path::exists) {
            eprintln!("sentineld: test wedge: the drain stops");
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: pfd is a valid single-element pollfd array; the 250 ms
        // timeout is what lets `stop` be noticed while the ring stays quiet.
        let rc = unsafe { libc::poll(&mut pfd, 1, 250) };
        progress.fetch_add(1, Ordering::Relaxed);
        if rc < 0 {
            continue;
        }
        // Batches until the ring is empty.
        loop {
            handover.yield_to_waiters();
            let n = {
                let (Ok(mut d), Ok(mut k)) = (daemon.lock(), kernel.lock()) else {
                    break;
                };
                let t0 = std::time::Instant::now();
                take_batch(
                    || next_event(ring),
                    || t0.elapsed().as_nanos() as u64,
                    |ev| d.on_event(ev, k.as_mut()),
                )
            };
            progress.fetch_add(1, Ordering::Relaxed);
            if n == 0 {
                break;
            }
        }
        quiet_rounds += 1;
        // Roughly every 4 s of polling, or sooner under load.
        if quiet_rounds >= 16 {
            quiet_rounds = 0;
            handover.yield_to_waiters();
            if let (Ok(mut d), Ok(mut k)) = (daemon.lock(), kernel.lock()) {
                d.check_drops(k.as_mut());
            }
        }
    }
}
```

(`drain` has seven parameters: clippy's `too_many_arguments` threshold is "more than 7".)

- [x] **Step 7: The heartbeat's own handle**

In `sentinel/crates/sentineld/src/loader.rs`, add after `impl crate::alert::FileMarker for StoreMarker { … }` (the end of the `StoreMarker` block):

```rust
/// The heartbeat thread's own handle on `HEARTBEAT` (S5 §2.6): a dup of
/// this instance's map fd, so it needs no `BPF_OBJ_GET`, no lock, and
/// outlives a re-pin onto a fresh bpffs.
pub struct HeartbeatWriter(aya::maps::Array<aya::maps::MapData, u64>);

impl crate::heartbeat::Beat for HeartbeatWriter {
    fn beat(&mut self, ns: u64) -> Result<(), KernelError> {
        self.0
            .set(0, ns, 0)
            .map_err(|e| KernelError(format!("HEARTBEAT: {e}")))
    }
}
```

and in `impl RealKernel`, after `store_marker`:

```rust
    /// A handle on `HEARTBEAT` for the heartbeat thread, taken before this
    /// becomes the shared `Kernel` (S5 §2.6).
    pub fn heartbeat_writer(&self) -> Result<HeartbeatWriter, KernelError> {
        use std::os::fd::AsFd;
        let data = match self.bpf.map("HEARTBEAT") {
            Some(aya::maps::Map::Array(d)) => d,
            _ => return ke("HEARTBEAT is missing or not an array"),
        };
        let dup = data
            .fd()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|e| KernelError(format!("HEARTBEAT: {e}")))?;
        let data = aya::maps::MapData::from_fd(dup)
            .map_err(|e| KernelError(format!("HEARTBEAT: {}", chain(&e))))?;
        aya::maps::Array::try_from(aya::maps::Map::Array(data))
            .map(HeartbeatWriter)
            .map_err(|e| KernelError(format!("HEARTBEAT: {e}")))
    }
```

- [x] **Step 8: Every other locker registers**

In `sentinel/crates/sentineld/src/varlink.rs`, add to `pub struct Service` after `pub kernel: …,`:

```rust
    /// Registers this thread as a waiter the drain makes room for (S5 §2.6).
    pub handover: Arc<crate::handover::Handover>,
```

and in `handle` replace `let mut d = match svc.daemon.lock() {` with `let mut d = match svc.handover.lock(&svc.daemon) {`.

In `sentinel/crates/sentineld/src/pinwatch.rs`, change the signature to

```rust
pub fn run(
    daemon: Arc<Mutex<Daemon>>,
    kernel: Arc<Mutex<Box<dyn Kernel>>>,
    handover: Arc<crate::handover::Handover>,
    stop: Arc<AtomicBool>,
) {
```

and replace

```rust
        let (Ok(mut d), Ok(mut k)) = (daemon.lock(), kernel.lock()) else {
            continue;
        };
```

with

```rust
        let Ok(mut d) = handover.lock(&daemon) else {
            continue;
        };
        let Ok(mut k) = kernel.lock() else {
            continue;
        };
```

In `sentinel/crates/sentineld/src/dns.rs`, add `handover: Arc<crate::handover::Handover>,` to `run`'s parameters after `kernel`, and replace `if let Ok(mut d) = daemon.lock() {` with `if let Ok(mut d) = handover.lock(&daemon) {`.

- [x] **Step 9: `main`: the handle, the gate, the upkeep thread, the wedge trigger**

In `sentinel/crates/sentineld/src/main.rs`:

Replace `use std::sync::atomic::{AtomicBool, Ordering};` with `use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};`.

Add to `struct Cli`, after `test_crash_on`:

```rust
    /// Debug builds only: when this path appears the drain thread stops
    /// iterating, holding no lock, as a wedged daemon would (S5 §2.6): the
    /// heartbeat must stop with it. For the VM scenario of the gate.
    #[cfg(debug_assertions)]
    #[arg(long, hide = true)]
    test_wedge_drain_on: Option<PathBuf>,
```

Add after `fn system_paths` (the release variant):

```rust
/// The drain's wedge trigger: the flag in a debug build, never in a release one.
#[cfg(debug_assertions)]
fn wedge_trigger(cli: &Cli) -> Option<PathBuf> {
    cli.test_wedge_drain_on.clone()
}

#[cfg(not(debug_assertions))]
fn wedge_trigger(_cli: &Cli) -> Option<PathBuf> {
    None
}
```

After `let marker = real.store_marker();` add:

```rust
    // The heartbeat's own handle on HEARTBEAT (S5 §2.6), taken before `real`
    // becomes the shared Kernel.
    let mut beat = real
        .heartbeat_writer()
        .map_err(|e| anyhow::anyhow!("cannot hold HEARTBEAT: {e}"))?;
```

Replace everything from `let daemon = Arc::new(Mutex::new(daemon));` through the `let dns = { … };` block with:

```rust
    let daemon = Arc::new(Mutex::new(daemon));
    let stop = Arc::new(AtomicBool::new(false));
    let dns_connected = Arc::new(AtomicBool::new(false));
    // S5 §2.6: the drain's iterations, which gate the heartbeat, and the
    // hand-over that keeps the drain from starving the other lockers.
    let progress = Arc::new(AtomicU64::new(0));
    let handover = Arc::new(sentineld::handover::Handover::default());

    // 7. Threads.
    // The heartbeat: its own handle and no daemon or kernel lock, so no
    // flood holds a beat up; it beats only while the drain makes progress,
    // so a wedged daemon still lets the lockdown arm.
    let hb = {
        let progress = progress.clone();
        let stop = stop.clone();
        sentineld::threads::start("heartbeat", move || {
            sentineld::heartbeat::run(&mut beat, &progress, &stop, HEARTBEAT_INTERVAL)
        })?
    };

    // The Status snapshot (§10.1): a tick the drain is busy for is skipped.
    let upkeep = {
        let kernel = kernel.clone();
        let daemon = daemon.clone();
        let stop = stop.clone();
        let dns_connected = dns_connected.clone();
        sentineld::threads::start("upkeep", move || {
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(HEARTBEAT_INTERVAL);
                // Daemon before kernel, the one lock order.
                if let Ok(mut d) = daemon.try_lock() {
                    if let Ok(k) = kernel.try_lock() {
                        d.refresh_status(
                            k.as_ref(),
                            dns_connected.load(Ordering::Relaxed),
                            lockdown_after_ns,
                        );
                    }
                }
            }
        })?
    };

    // The pins' mount watch (S5 §1.2).
    let pins = {
        let daemon = daemon.clone();
        let kernel = kernel.clone();
        let handover = handover.clone();
        let stop = stop.clone();
        sentineld::threads::start("pinwatch", move || {
            sentineld::pinwatch::run(daemon, kernel, handover, stop)
        })?
    };

    let drain = {
        let daemon = daemon.clone();
        let kernel = kernel.clone();
        let handover = handover.clone();
        let progress = progress.clone();
        let stop = stop.clone();
        let wedge_on = wedge_trigger(&cli);
        sentineld::threads::start("drain", move || {
            let Some(mut ring) = ring else { return };
            sentineld::drain(&mut ring, daemon, kernel, handover, progress, stop, wedge_on);
        })?
    };

    let listener = sentineld::varlink::bind(&cli.socket)
        .with_context(|| format!("cannot bind {}", cli.socket.display()))?;
    let svc = Arc::new(sentineld::varlink::Service {
        daemon: daemon.clone(),
        watchers: Arc::new(Mutex::new(Vec::new())),
        kernel: kernel.clone(),
        handover: handover.clone(),
        rules_dir: cli.rules.clone(),
    });

    let dns = {
        let daemon = daemon.clone();
        let kernel = kernel.clone();
        let handover = handover.clone();
        let connected = dns_connected.clone();
        let stop = stop.clone();
        sentineld::threads::start("dns", move || {
            sentineld::dns::run(daemon, kernel, handover, connected, stop)
        })?
    };
```

In the join block at the end of `main`, add `let _ = upkeep.join();` after `let _ = hb.join();`.

In the `tests` module of `main.rs`, append:

```rust
    #[test]
    fn the_wedge_trigger_parses_only_in_debug_builds() {
        let parsed = Cli::try_parse_from(["sentineld", "--test-wedge-drain-on", "/x"]);
        assert_eq!(parsed.is_ok(), cfg!(debug_assertions));
        let none = Cli::try_parse_from(["sentineld"]).unwrap();
        assert_eq!(wedge_trigger(&none), None);
    }
```

- [x] **Step 10: Run the unit tests**

Run: `cd sentinel && cargo test -p sentineld`
Expected: PASS, the thirteen new tests included (`heartbeat::tests` 3, `handover::tests` 4, `tests` in `lib.rs` 4, `the_heartbeat_handle_is_a_beat`, `the_wedge_trigger_parses_only_in_debug_builds`).

- [x] **Step 11: Run the scenario**

Run: `cd sentinel && cargo run -q -p xtask -- vmtest flood_heartbeat`
Expected: PASS — `flood: ran=N refused=0 other=0 / eperm=0 other=N; 20 LoadGenerations, the slowest M ms` (M < 1000), `the lockdown never armed under the flood`, `lockdown       false`, `a wedged drain: the heartbeat stopped and the lockdown armed`, `status: lockdown true`, `critical alerts: ` (empty), `flood_heartbeat: PASS`.

Run: `cd sentinel && cargo run -q -p xtask -- vmtest all`
Expected: `44/44 scenarios passed`.

- [x] **Step 12: README, gates and commit**

Add to `sentinel/tests/vm/README.md`'s table, after `exe_path`:

```markdown
| `flood_heartbeat` | Under an unpaced exec and connect flood the lockdown never arms (`lockdown_after` 2 s) and every `LoadGeneration` returns within 1 s: the heartbeat writes through its own handle with no daemon lock, and the drain hands the lock over between batches of at most 256 events or 10 ms. With the drain wedged (a debug-only trigger) the heartbeat stops and the lockdown arms, while varlink and the status tick go on. No critical alert. |
```

Run the gates. Expected: all PASS, `44/44 scenarios passed`.

```bash
git add sentinel/crates/sentineld/src/heartbeat.rs sentinel/crates/sentineld/src/handover.rs \
  sentinel/crates/sentineld/src/lib.rs sentinel/crates/sentineld/src/loader.rs \
  sentinel/crates/sentineld/src/main.rs sentinel/crates/sentineld/src/varlink.rs \
  sentinel/crates/sentineld/src/pinwatch.rs sentinel/crates/sentineld/src/dns.rs \
  sentinel/tests/vm/scenarios/flood_heartbeat.sh sentinel/tests/vm/README.md
git commit -F - <<'MSG'
fix(sentineld): a flood delays nothing that matters (S5 §2.6, Task 2)

The heartbeat writes through its own HEARTBEAT handle, takes no lock, and
beats only while the drain's iteration counter moves, so a wedged daemon
still lets the lockdown arm. The drain takes the locks once per batch (256
events or 10 ms) and hands them to registered waiters between batches;
the status snapshot moves to an upkeep thread that skips a busy tick.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---
## Task 3: The lockdown exempts PID 1 as `systemd-shutdown` — `lockdown_pid1`

**Files:**
- Create: `sentinel/tests/vm/payloads/pid1_call.c`, `sentinel/tests/vm/scenarios/lockdown_pid1.sh`
- Modify: `sentinel/crates/sentinel-ebpf/src/observe.rs` (the two lockdown conditions Task 1 wrote), `sentinel/tests/vm/README.md`

Spec 2.1. The lockdown's exec and connect checks skip the caller when it is PID 1 **and** PID 1's executable is `systemd-shutdown` — `guard::pid1_shutting_down()`, the predicate the signal and unmount exemptions already use (`SHUTDOWN_EXE`, a `FileId`, written by every start). The exitrd's `/run/initramfs/shutdown` and the NFS/iSCSI unmounts `systemd-shutdown` performs then work however long ago the daemon stopped, with no daemon cooperation and no IPC; PID 1 as the manager gets nothing. The predicate is evaluated only once `lockdown_active()` is true, so it costs nothing outside a lockdown.

The VM proof (binding amendment 9): PID 1 is virtme-ng-init, and the debug-only `--shutdown-exe` names the file `SHUTDOWN_EXE` records. `pid1_call` (built on `pid1_inject.c`'s injection, proven in `guard_cgroup`) makes PID 1 itself call `execve` on a `+x` text file — allowed: `ENOEXEC`, refused: `EPERM`, PID 1 survives both — and `connect` a UDP socket to 10.0.2.99:9 (refused: `EPERM`; allowed: the routing error, calibrated before any lockdown). Three arms: PID 1 when `SHUTDOWN_EXE` is another file (the manager: refused), a non-PID-1 process running the `SHUTDOWN_EXE` file (refused), and PID 1 after a restart names `/proc/1/exe` (exempt). The daemons run `--no-selfguard`, so the scenario may `kill -9` them and attach to PID 1; the exemption does not depend on the self-guard. Task 14 leaves `--shutdown-exe` out of the restart snapshot (amendment 3), so the restart's flag takes effect.

**Risky steps:** driving PID 1. A crash of PID 1 panics the VM (only the VM: the host is untouched). Never let the injected `execve` reach an executable file: the scenario only ever passes `$D/noexec`. The injection restores PID 1's registers and text, as `pid1_inject.c` does; the 4 KiB below PID 1's stack pointer that it writes are below the red zone and unused.

- [x] **Step 1: The probe**

Create `sentinel/tests/vm/payloads/pid1_call.c`:

```c
/* pid1_call: one system call, made by this process or by PID 1, for the
 * lockdown and shutdown scenarios (S5 §2.1, §2.2). x86-64 only.
 *   pid1_call self OP...        make the call in this process
 *   pid1_call pid1 OP...        seize PID 1 now and make it make the call
 *   pid1_call wait WHO GO OUT   WHO is self or pid1. pid1: seize PID 1 at
 *                               once -- an attach is judged only when it is
 *                               made, so this works under a self-guard that
 *                               comes up later -- and forward its signals;
 *                               self: just wait. Once the file GO holds a
 *                               line, make the call it names (the OP words).
 *                               OUT gets "seized pid 1" (pid1), then the
 *                               result.
 * OP: exec PATH          execve(PATH, {PATH, NULL}, {NULL})
 *     connect ADDR PORT  a UDP socket, connect(ADDR:PORT), close: the LSM
 *                        hook runs before routing, and UDP never blocks
 *     kill PID SIG       kill(PID, SIG)
 * The result is one line: "errno=N" when the call failed, "ret=N" when it
 * returned N >= 0. Exit 0 when the call was made, 1 when it could not be,
 * 2 on a usage error. Exec only a +x file in no executable format: the LSM
 * check (bprm_check_security) runs before the binfmt search, so an allowed
 * exec fails with ENOEXEC (8) and a refused one with EPERM (1), and the
 * caller -- PID 1 included -- lives on either way. The injection is
 * pid1_inject.c's: reuse the syscall instruction PID 1 stopped after, or
 * patch one in at its rip, and put everything back before detaching. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

static const pid_t T = 1;
static int pending_sig;

struct op {
	char kind; /* 'e' exec, 'c' connect, 'k' kill */
	char path[256];
	struct sockaddr_in sa;
	long pid, sig;
};

static int parse_op(int argc, char **argv, struct op *o)
{
	memset(o, 0, sizeof(*o));
	if (argc == 2 && !strcmp(argv[0], "exec") && strlen(argv[1]) < sizeof(o->path)) {
		o->kind = 'e';
		strcpy(o->path, argv[1]);
		return 0;
	}
	if (argc == 3 && !strcmp(argv[0], "connect")) {
		o->kind = 'c';
		o->sa.sin_family = AF_INET;
		o->sa.sin_port = htons((unsigned short)atoi(argv[2]));
		return inet_pton(AF_INET, argv[1], &o->sa.sin_addr) == 1 ? 0 : -1;
	}
	if (argc == 3 && !strcmp(argv[0], "kill")) {
		o->kind = 'k';
		o->pid = atol(argv[1]);
		o->sig = atol(argv[2]);
		return 0;
	}
	return -1;
}

/* An OP line from the GO file, split on blanks. */
static int parse_line(char *line, struct op *o)
{
	char *w[4];
	int n = 0;

	for (char *t = strtok(line, " \t\n"); t && n < 4; t = strtok(NULL, " \t\n"))
		w[n++] = t;
	return parse_op(n, w, o);
}

static void put(FILE *f, long r)
{
	if (r < 0)
		fprintf(f, "errno=%ld\n", -r);
	else
		fprintf(f, "ret=%ld\n", r);
	fflush(f);
}

/* The call in this process, as the raw system calls: -errno on failure. */
static long self_call(const struct op *o)
{
	long r;
	int s;

	switch (o->kind) {
	case 'e': {
		char *av[] = { (char *)o->path, NULL };
		char *ev[] = { NULL };

		r = syscall(SYS_execve, o->path, av, ev);
		return r < 0 ? -errno : r;
	}
	case 'c':
		s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (s < 0)
			return -errno;
		r = connect(s, (const struct sockaddr *)&o->sa, sizeof(o->sa)) < 0 ? -errno : 0;
		close(s);
		return r;
	case 'k':
		return kill((pid_t)o->pid, (int)o->sig) < 0 ? -errno : 0;
	}
	return -EINVAL;
}

static int poke_buf(unsigned long addr, const void *src, size_t n)
{
	const char *s = src;

	for (size_t i = 0; i < n; i += 8) {
		unsigned long w = 0;

		memcpy(&w, s + i, (n - i) < 8 ? (n - i) : 8);
		if (ptrace(PTRACE_POKEDATA, T, addr + i, w))
			return -1;
	}
	return 0;
}

/* The next stop of PID 1; a signal-delivery stop's signal is in *sig, an
 * interrupt or group stop is -1. */
static int next_stop(int *sig)
{
	int st;

	for (;;) {
		pid_t r = waitpid(T, &st, __WALL);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		break;
	}
	if (!WIFSTOPPED(st))
		return -1;
	*sig = WSTOPSIG(st);
	if ((st >> 16) == PTRACE_EVENT_STOP)
		*sig = -1;
	return 0;
}

/* One system call in PID 1, from the stopped registers `base`, through the
 * syscall instruction at sc_ip. Returns its rax, or <= -100000 when PID 1
 * could not be driven. */
static long inject(const struct user_regs_struct *base, unsigned long sc_ip, long nr, long a1,
		   long a2, long a3)
{
	struct user_regs_struct r = *base;

	r.rip = sc_ip;
	r.rax = nr;
	r.orig_rax = -1;
	r.rdi = a1;
	r.rsi = a2;
	r.rdx = a3;
	r.r10 = r.r8 = r.r9 = 0;
	for (int tries = 0; tries < 16; tries++) {
		int sig;

		if (ptrace(PTRACE_SETREGS, T, 0, &r))
			return -100000 - errno;
		if (ptrace(PTRACE_SINGLESTEP, T, 0, 0))
			return -200000 - errno;
		if (next_stop(&sig))
			return -300000;
		if (sig == SIGTRAP) {
			struct user_regs_struct after;

			if (ptrace(PTRACE_GETREGS, T, 0, &after))
				return -400000;
			if (after.rip == sc_ip + 2)
				return (long)after.rax;
			return -500000; /* stepped somewhere else */
		}
		if (sig > 0)
			pending_sig = sig; /* e.g. SIGCHLD: given back at detach */
	}
	return -600000;
}

static int seize(FILE *err)
{
	if (ptrace(PTRACE_SEIZE, T, 0, 0)) {
		fprintf(err, "seize failed: %s\n", strerror(errno));
		return -1;
	}
	return 0;
}

/* Stop the seized PID 1, make it make the call, put it back, detach. */
static long pid1_call(const struct op *o)
{
	struct user_regs_struct saved;
	unsigned long sc_ip, orig_word = 0, buf, w;
	int sig, patched = 0;
	long r = -700000;

	if (ptrace(PTRACE_INTERRUPT, T, 0, 0))
		return -800000;
	for (;;) {
		if (next_stop(&sig))
			return -300000;
		if (sig == -1)
			break;
		ptrace(PTRACE_CONT, T, 0, sig);
	}
	if (ptrace(PTRACE_GETREGS, T, 0, &saved))
		return -400000;
	errno = 0;
	w = ptrace(PTRACE_PEEKTEXT, T, saved.rip - 2, 0);
	if (!errno && (long)saved.orig_rax >= 0 && (w & 0xffff) == 0x050f) {
		sc_ip = saved.rip - 2;
	} else {
		errno = 0;
		orig_word = ptrace(PTRACE_PEEKTEXT, T, saved.rip, 0);
		if (errno ||
		    ptrace(PTRACE_POKETEXT, T, saved.rip, (orig_word & ~0xffffUL) | 0x050f))
			goto out;
		sc_ip = saved.rip;
		patched = 1;
	}
	buf = (saved.rsp - 4096) & ~15UL;
	switch (o->kind) {
	case 'e': {
		unsigned long argv_at = buf + 512, words[2] = { buf, 0 };

		if (poke_buf(buf, o->path, strlen(o->path) + 1) ||
		    poke_buf(argv_at, words, sizeof(words)))
			break;
		/* envp: the NULL that ends argv. */
		r = inject(&saved, sc_ip, SYS_execve, (long)buf, (long)argv_at, (long)(argv_at + 8));
		break;
	}
	case 'c': {
		long s;

		if (poke_buf(buf, &o->sa, sizeof(o->sa)))
			break;
		s = inject(&saved, sc_ip, SYS_socket, AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (s < 0) {
			r = s;
			break;
		}
		r = inject(&saved, sc_ip, SYS_connect, s, (long)buf, (long)sizeof(o->sa));
		inject(&saved, sc_ip, SYS_close, s, 0, 0);
		break;
	}
	case 'k':
		r = inject(&saved, sc_ip, SYS_kill, o->pid, o->sig, 0);
		break;
	}
	if (patched)
		ptrace(PTRACE_POKETEXT, T, saved.rip, orig_word);
out:
	ptrace(PTRACE_SETREGS, T, 0, &saved);
	ptrace(PTRACE_DETACH, T, 0, pending_sig);
	return r;
}

int main(int argc, char **argv)
{
	struct op o;
	long r;

	if (argc >= 3 && !strcmp(argv[1], "self")) {
		if (parse_op(argc - 2, argv + 2, &o))
			goto usage;
		put(stdout, self_call(&o));
		return 0;
	}
	if (argc >= 3 && !strcmp(argv[1], "pid1")) {
		if (parse_op(argc - 2, argv + 2, &o))
			goto usage;
		if (seize(stderr))
			return 1;
		r = pid1_call(&o);
		if (r <= -100000) {
			fprintf(stderr, "could not drive PID 1 (%ld)\n", r);
			return 1;
		}
		put(stdout, r);
		return 0;
	}
	if (argc == 5 && !strcmp(argv[1], "wait") &&
	    (!strcmp(argv[2], "self") || !strcmp(argv[2], "pid1"))) {
		int pid1 = !strcmp(argv[2], "pid1");
		char line[512];
		FILE *out = fopen(argv[4], "w");

		if (!out)
			return 2;
		setvbuf(out, NULL, _IONBF, 0);
		if (pid1) {
			if (seize(out))
				return 1;
			fprintf(out, "seized pid 1\n");
		}
		for (;;) {
			FILE *g;

			if (pid1) {
				int st;

				if (waitpid(T, &st, __WALL | WNOHANG) == T && WIFSTOPPED(st)) {
					int sig = WSTOPSIG(st);

					if ((st >> 16) == PTRACE_EVENT_STOP)
						sig = 0;
					ptrace(PTRACE_CONT, T, 0, sig);
					continue;
				}
			}
			g = fopen(argv[3], "r");
			if (g) {
				int ok = fgets(line, sizeof(line), g) != NULL;

				fclose(g);
				if (ok)
					break;
			}
			usleep(20000);
		}
		if (parse_line(line, &o)) {
			fprintf(out, "bad op: %s", line);
			return 2;
		}
		r = pid1 ? pid1_call(&o) : self_call(&o);
		if (r <= -100000) {
			fprintf(out, "could not drive PID 1 (%ld)\n", r);
			return 1;
		}
		put(out, r);
		return 0;
	}
usage:
	fprintf(stderr, "usage: pid1_call self|pid1 OP... | pid1_call wait self|pid1 GO OUT\n");
	return 2;
}
```

- [x] **Step 2: Write the failing scenario**

Create `sentinel/tests/vm/scenarios/lockdown_pid1.sh`:

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §2.1: during a lockdown the exec and
# connect checks exempt PID 1 only while it runs systemd-shutdown -- the
# exitrd's shutdown and the NFS/iSCSI unmounts systemd-shutdown performs
# must work however long ago the daemon stopped -- and nobody else: not
# PID 1 as the manager, not another process running the systemd-shutdown
# file. The VM has no systemd: PID 1 is virtme-ng-init, and the debug-only
# --shutdown-exe names the file the kernel compares PID 1's executable with
# (SHUTDOWN_EXE). pid1_call makes PID 1 itself call execve on a file in no
# executable format (allowed: ENOEXEC; refused: EPERM; PID 1 lives either
# way) and connect a UDP socket off the loopback (refused: EPERM). The old
# lockdown exempted nobody.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/lp
mkdir -p $D/rules $D/alerts $D/fs
mount -t tmpfs none $D/fs
cat >$D/rules/min.toml <<'TOML'
[[rule]]
id       = "module-load"
desc     = "a kernel module was loaded"
on       = "module"
severity = "medium"
action   = "alert"
match    = { any = true }
TOML
printf 'lockdown_after = "2s"\n' >$D/sentinel.toml

# PID 1's identity must be the one statx reports (S5 §1 spike row f):
# virtme-ng execs it from the root filesystem before it mounts the VM's
# overlays, and /proc/1/exe leads to that very file.
fs=$(stat -f -c %T /proc/1/exe)
echo "PID 1 runs $(readlink /proc/1/exe) from $fs"
[ "$fs" != overlayfs ] || {
    echo "ASSERT FAIL: PID 1's executable is on overlayfs: SHUTDOWN_EXE cannot match it"; exit 1; }

CC=$(command -v cc || command -v clang)
"$CC" -O2 -o $D/fs/pid1-call tests/vm/payloads/pid1_call.c
# During a lockdown only the /usr mount may exec: the probe and the daemon.
cp $D/fs/pid1-call /usr/bin/pid1-call-lp
cp ./target/debug/sentineld /usr/bin/sentineld-lp || {
    echo "ASSERT FAIL: cannot install the daemon on the /usr mount"; exit 1; }
P=/usr/bin/pid1-call-lp
printf 'not an executable\n' >$D/noexec
chmod +x $D/noexec
cp /bin/true $D/t

expect() { # expect WANT DESC CMD...
    want=$1
    desc=$2
    shift 2
    out=$(timeout 30 "$@" 2>$D/call.err) || true
    [ "$out" = "$want" ] || { echo "ASSERT FAIL: $desc: got '$out', want '$want'"; cat $D/call.err; exit 1; }
    echo "$desc: $out"
}
start() { # start N [FLAGS]: --no-selfguard, so the scenario may SIGKILL it
    n=$1
    shift
    /usr/bin/sentineld-lp --no-selfguard "$@" --config $D/sentinel.toml --rules $D/rules \
        --alerts $D/alerts --socket $D/sock --state $D/state >"$D/out$n" 2>"$D/err$n" &
    DAEMON=$!
    wait_ready "$D/err$n"
}
crash() {
    kill -9 "$DAEMON"
    wait "$DAEMON" || true
}
wait_lockdown() {
    i=0
    while $D/t 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -le 100 ] || { echo "ASSERT FAIL: no lockdown 20 s after the daemon died"; exit 1; }
        sleep 0.2
    done
    echo "lockdown: an exec off /usr is refused"
}
go() { # go FILE WORDS...: hand a waiting pid1_call its call, whole
    f=$1
    shift
    echo "$*" >"$f.tmp"
    mv "$f.tmp" "$f"
}
waited() { # waited WANT DESC PID OUT
    wait "$3" || true
    got=$(tail -n 1 "$4")
    [ "$got" = "$1" ] || { echo "ASSERT FAIL: $2: got '$got', want '$1'"; cat "$4"; exit 1; }
    echo "$2: $got"
}

# No daemon, no lockdown: allowed, here and in PID 1. With no route the
# connect fails on its own (ENETUNREACH in this VM): what an exempt PID 1
# gets later.
expect errno=8 "a process, no lockdown: exec" $P self exec $D/noexec
expect errno=8 "PID 1, no lockdown: exec" $P pid1 exec $D/noexec
OPEN=$(timeout 30 $P pid1 connect 10.0.2.99 9 2>$D/call.err) || true
case $OPEN in
    errno=1 | "") echo "ASSERT FAIL: PID 1's connect with no lockdown: '$OPEN'"; cat $D/call.err; exit 1 ;;
esac
echo "PID 1, no lockdown: connect: $OPEN"
expect "$OPEN" "a process, no lockdown: connect" $P self connect 10.0.2.99 9

# 1. systemd-shutdown is another file (pid1-call on the tmpfs): PID 1 is
#    the manager. Two processes running that file wait to make their calls.
$D/fs/pid1-call wait self $D/go-exec $D/self-exec.out &
SE=$!
$D/fs/pid1-call wait self $D/go-conn $D/self-conn.out &
SC=$!
start 1 --shutdown-exe $D/fs/pid1-call
crash
wait_lockdown
expect errno=1 "PID 1 as the manager, lockdown: exec" $P pid1 exec $D/noexec
expect errno=1 "PID 1 as the manager, lockdown: connect" $P pid1 connect 10.0.2.99 9
go $D/go-exec exec $D/noexec
waited errno=1 "the systemd-shutdown file not as PID 1, lockdown: exec" "$SE" $D/self-exec.out
go $D/go-conn connect 10.0.2.99 9
waited errno=1 "the systemd-shutdown file not as PID 1, lockdown: connect" "$SC" $D/self-conn.out

# 2. A restart on the pins names PID 1's own executable systemd-shutdown.
start 2 --shutdown-exe /proc/1/exe
assert_contains $D/err2 "reusing the pinned kernel side"
crash
wait_lockdown
expect errno=8 "PID 1 as systemd-shutdown, lockdown: exec" $P pid1 exec $D/noexec
expect "$OPEN" "PID 1 as systemd-shutdown, lockdown: connect" $P pid1 connect 10.0.2.99 9
expect errno=1 "a process, lockdown: exec" $P self exec $D/noexec
expect errno=1 "a process, lockdown: connect" $P self connect 10.0.2.99 9
expect_criticals $D/alerts/alerts.jsonl "lockdown-gap 1" "unguarded-start 2"
echo "lockdown_pid1: PASS"
```

- [x] **Step 3: Run it to verify it fails**

Run: `cd sentinel && cargo run -q -p xtask -- vmtest lockdown_pid1`
Expected: FAIL with `ASSERT FAIL: PID 1 as systemd-shutdown, lockdown: exec: got 'errno=1', want 'errno=8'`, after the lines `PID 1 runs … from <not overlayfs>`, the four no-lockdown lines, both `lockdown: an exec off /usr is refused` lines and the four refusals of arm 1. A failure earlier at `PID 1, no lockdown: exec` means the probe cannot drive PID 1 (read `call.err`): fix that before touching the kernel side. A failure at the overlayfs check means binding amendment 9 does not hold on this host's virtme-ng: stop and report.

- [x] **Step 4: The exemption**

In `sentinel/crates/sentinel-ebpf/src/observe.rs`, in the exec hook's body replace

```rust
    if have && crate::engine::lockdown_active() && mnt_id != crate::engine::usr_mnt_id() {
```

with

```rust
    // S5 §2.1: PID 1 running systemd-shutdown is exempt -- the exitrd's
    // shutdown must run however long ago the daemon stopped. PID 1 as the
    // manager is not, nor anything else running that file.
    if have
        && crate::engine::lockdown_active()
        && mnt_id != crate::engine::usr_mnt_id()
        && !crate::guard::pid1_shutting_down()
    {
```

and in `try_connect` replace

```rust
    if crate::engine::lockdown_active() {
```

with

```rust
    // S5 §2.1: systemd-shutdown's NFS and iSCSI unmounts reach the network.
    if crate::engine::lockdown_active() && !crate::guard::pid1_shutting_down() {
```

(the bodies of both `if`s are unchanged).

- [x] **Step 5: Run the scenario and the suite**

Run: `cd sentinel && cargo run -q -p xtask -- vmtest lockdown_pid1`
Expected: PASS, ending `PID 1 as systemd-shutdown, lockdown: exec: errno=8`, `PID 1 as systemd-shutdown, lockdown: connect: errno=101` (or whatever `$OPEN` was), `a process, lockdown: exec: errno=1`, `a process, lockdown: connect: errno=1`, `critical alerts: lockdown-gap 1 unguarded-start 2 `, `lockdown_pid1: PASS`.

Run: `cd sentinel && cargo run -q -p xtask -- vmtest all`
Expected: `45/45 scenarios passed`.

- [x] **Step 6: README, gates and commit**

Add to `sentinel/tests/vm/README.md`'s table, after `lockdown`:

```markdown
| `lockdown_pid1` | During a lockdown PID 1 may exec off `/usr` and connect off the loopback only while its executable is `SHUTDOWN_EXE` (here `--shutdown-exe /proc/1/exe` names virtme-ng-init; PID 1 is driven through `ptrace`, an allowed exec of a non-executable file failing with ENOEXEC): PID 1 as the manager, and another process running the `SHUTDOWN_EXE` file, are refused (EPERM), as is every other process. |
```

Run the gates. Expected: all PASS, `45/45 scenarios passed`.

```bash
git add sentinel/crates/sentinel-ebpf/src/observe.rs sentinel/tests/vm/payloads/pid1_call.c \
  sentinel/tests/vm/scenarios/lockdown_pid1.sh sentinel/tests/vm/README.md
git commit -F - <<'MSG'
feat(sentinel-ebpf): the lockdown exempts PID 1 only as systemd-shutdown (S5 §2.1, Task 3)

The exec and connect lockdown checks skip pid1_shutting_down() -- tgid 1
running the SHUTDOWN_EXE file -- so the exitrd's shutdown and
systemd-shutdown's network unmounts work however long ago the daemon
stopped. VM: lockdown_pid1 drives PID 1's execve and connect through
ptrace, as the manager and as systemd-shutdown.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 4: The final SIGTERM kills the quarantines and writes `stopped` — `sigterm_final`

**Files:**
- Create: `sentinel/crates/sentineld/src/lifecycle.rs`, `sentinel/tests/vm/scenarios/sigterm_final.sh`
- Modify: `sentinel/crates/sentineld/src/lib.rs` (`pub mod lifecycle;`), `sentinel/crates/sentineld/src/status.rs` (`STOPPED`, `write_stopped`, a test), `sentinel/crates/sentineld/src/main.rs` (`take_sigterm`, its spawn), `sentinel/tests/vm/README.md`

Spec 2.2, first bullet. §1 already blocks SIGTERM in every thread and decides it in one (`take_sigterm`), and the kernel lets only PID 1 as `systemd-shutdown` signal a guarded daemon. What is left: on that SIGTERM, `cgroup.kill` every quarantine — frozen tasks ignore SIGTERM, so `systemd-shutdown` would wait its timeout out on them — write `stopped` to the state file, and `_exit(0)` without joining a thread. The quarantines are found in cgroupfs (`aios-sentinel.slice/q-*`), not in the registry: the handler takes no lock, so a daemon wedged holding its own lock still clears the way. `std::process::exit(0)` today runs `atexit` handlers and flushes stdio while the other threads keep going; `_exit` does neither.

**Risky steps:** `_exit` while the drain may be mid-append to the alert store: the store's open truncates a torn tail (`alert.rs`, §1.4), and at this point the next start is the next boot. The `wait pid1` probe holds PID 1 seized from before the daemon starts until it sends the signal: keep it bounded (the scenario's waits are).

- [x] **Step 1: Write the failing unit tests**

Create `sentinel/crates/sentineld/src/lifecycle.rs` with its tests only:

```rust
//! The final SIGTERM (S5 §2.2).

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_common::wire::FileId;

    fn id(ino: u64) -> FileId {
        FileId {
            kind: 2,
            dev: 9,
            id: 9,
            ino,
        }
    }

    fn read(p: &std::path::Path) -> String {
        std::fs::read_to_string(p).unwrap()
    }

    #[test]
    fn the_final_sigterm_kills_every_quarantine_and_writes_stopped() {
        let d = tempfile::tempdir().unwrap();
        let slice = d.path().join("slice");
        for n in ["q-A", "q-B", "other"] {
            std::fs::create_dir_all(slice.join(n)).unwrap();
        }
        std::fs::write(slice.join("q-file"), "").unwrap();
        let state = d.path().join("state");
        std::fs::write(&state, "ok").unwrap();
        assert_eq!(
            on_sigterm(Some(id(5)), Some(id(5)), &slice, &state),
            Sigterm::Final(vec![])
        );
        for n in ["q-A", "q-B"] {
            assert_eq!(read(&slice.join(n).join("cgroup.kill")), "1", "{n}");
        }
        assert!(!slice.join("other/cgroup.kill").exists(), "not a quarantine");
        assert_eq!(read(&state), "stopped");
    }

    #[test]
    fn any_other_pid_1_is_ignored_and_touches_nothing() {
        let d = tempfile::tempdir().unwrap();
        let slice = d.path().join("slice");
        std::fs::create_dir_all(slice.join("q-A")).unwrap();
        let state = d.path().join("state");
        std::fs::write(&state, "ok").unwrap();
        for (pid1, shutdown) in [
            (Some(id(4)), Some(id(5))),
            (None, Some(id(5))),
            (Some(id(5)), None),
            (None, None),
        ] {
            assert_eq!(on_sigterm(pid1, shutdown, &slice, &state), Sigterm::Ignored);
        }
        assert!(!slice.join("q-A/cgroup.kill").exists());
        assert_eq!(read(&state), "ok");
    }

    #[test]
    fn no_quarantine_slice_is_nothing_to_kill() {
        let d = tempfile::tempdir().unwrap();
        assert!(kill_quarantines(&d.path().join("missing")).is_empty());
    }

    #[test]
    fn a_kill_that_fails_is_reported_and_the_rest_go_on() {
        let d = tempfile::tempdir().unwrap();
        let slice = d.path().join("slice");
        // cgroup.kill a directory: the write fails.
        std::fs::create_dir_all(slice.join("q-A/cgroup.kill")).unwrap();
        std::fs::create_dir_all(slice.join("q-B")).unwrap();
        let failed = kill_quarantines(&slice);
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert!(failed[0].contains("q-A"), "{failed:?}");
        assert_eq!(read(&slice.join("q-B/cgroup.kill")), "1");
    }
}
```

Add `pub mod lifecycle;` to `sentinel/crates/sentineld/src/lib.rs` after `pub mod kernel;`.

Append to the `tests` module of `sentinel/crates/sentineld/src/status.rs`:

```rust
    #[test]
    fn the_last_state_written_is_stopped() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state");
        write_state(&p, Health::Ok).unwrap();
        write_stopped(&p).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), STOPPED);
        assert_eq!(STOPPED, "stopped");
    }
```

- [x] **Step 2: Write the failing scenario**

Create `sentinel/tests/vm/scenarios/sigterm_final.sh`:

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §2.2: the final SIGTERM. With every guard
# on, only PID 1 running systemd-shutdown may signal the daemon (§1.2). Its
# SIGTERM makes the daemon cgroup.kill every quarantine (a frozen task
# ignores SIGTERM: systemd-shutdown would wait its timeout out on it),
# write `stopped` and _exit(0), joining nothing. Here PID 1 is
# virtme-ng-init, named systemd-shutdown by --shutdown-exe /proc/1/exe, and
# pid1_call makes it send the signal: it seized PID 1 before the guard came
# up (an attach is judged only when it is made). Root's own SIGTERM is
# refused by the kernel. The old daemon exited without killing the frozen
# quarantine or writing `stopped`.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/sf
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts $D/fs
mount -t tmpfs none $D/fs
cat >$D/rules/freeze.toml <<'TOML'
[[rule]]
id       = "freeze-marker"
desc     = "Freeze anything exec'ing the marker binary"
on       = "exec"
severity = "high"
action   = "freeze"
match    = { exe = ["/tmp/sf/marker"] }
TOML
cp /bin/sleep $D/marker
fs=$(stat -f -c %T /proc/1/exe)
[ "$fs" != overlayfs ] || {
    echo "ASSERT FAIL: PID 1's executable is on overlayfs: SHUTDOWN_EXE cannot match it"; exit 1; }
CC=$(command -v cc || command -v clang)
"$CC" -O2 -o $D/pid1_call tests/vm/payloads/pid1_call.c
# The trusted daemon, static as packaged, on a fresh tmpfs (spike row f).
BIN=$D/fs/sentineld
strip --strip-debug -o $BIN ./target/x86_64-unknown-linux-gnu/debug/sentineld

dead() { # dead PID: gone, or a zombie
    s=$(awk '{print $3}' "/proc/$1/stat" 2>/dev/null) || return 0
    [ -z "$s" ] || [ "$s" = Z ]
}
await() { # await PID DESC: until it has exited, 30 s at most
    i=0
    until dead "$1"; do
        i=$((i + 1))
        [ "$i" -le 150 ] || { echo "ASSERT FAIL: $2 still runs"; exit 1; }
        sleep 0.2
    done
}

# PID 1, seized before the guard is up.
$D/pid1_call wait pid1 $D/go $D/pid1.out &
CALLER=$!
i=0
until grep -qx "seized pid 1" $D/pid1.out 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: PID 1 not seized"; cat $D/pid1.out; exit 1; }
    sleep 0.1
done

$BIN --shutdown-exe /proc/1/exe --config /nonexistent/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state >$D/out 2>$D/err &
DAEMON=$!
wait_ready $D/err

# A quarantine, frozen.
$D/marker 300 &
VICTIM=$!
i=0
until timeout 20 $CLI quarantine list 2>/dev/null | grep -qF "root pid"; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: nothing quarantined"; cat $D/err; exit 1; }
    sleep 0.2
done
QID=$(timeout 20 $CLI quarantine list | awk '{print $1; exit}')
CG=/sys/fs/cgroup/aios-sentinel.slice/q-$QID
grep -qx 1 "$CG/cgroup.freeze" || { echo "ASSERT FAIL: $CG is not frozen"; exit 1; }
echo "quarantine $QID is frozen"

# Root's SIGTERM: refused by the kernel; the daemon runs on and says so.
if kill -TERM "$DAEMON" 2>/dev/null; then
    echo "ASSERT FAIL: root's SIGTERM reached the daemon"; exit 1
fi
i=0
until timeout 20 $CLI alerts --json 2>/dev/null | grep -qF '"guard": "signal"'; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: root's SIGTERM raised no self-guard alert"; exit 1; }
    sleep 0.2
done
dead "$DAEMON" && { echo "ASSERT FAIL: the daemon died of root's SIGTERM"; exit 1; }
echo "root's SIGTERM: refused and alerted"

# PID 1, as systemd-shutdown, sends the final one.
echo "kill $DAEMON 15" >$D/go.tmp
mv $D/go.tmp $D/go
await "$DAEMON" "the daemon"
rc=0
wait "$DAEMON" || rc=$?
[ "$rc" -eq 0 ] || { echo "ASSERT FAIL: the daemon exited $rc, want 0"; cat $D/err; exit 1; }
wait "$CALLER" || true
[ "$(tail -n 1 $D/pid1.out)" = "ret=0" ] || { echo "ASSERT FAIL: PID 1's kill: $(cat $D/pid1.out)"; exit 1; }
[ "$(cat $D/state)" = stopped ] || { echo "ASSERT FAIL: state is '$(cat $D/state)', want stopped"; exit 1; }
await "$VICTIM" "the quarantined process"
vrc=0
wait "$VICTIM" || vrc=$?
[ "$vrc" -eq 137 ] || { echo "ASSERT FAIL: the quarantined process ended with $vrc, want 137 (SIGKILL)"; exit 1; }
assert_contains $D/err "SIGTERM from systemd-shutdown; exiting"
echo "the final SIGTERM: exit 0, state stopped, the quarantine killed (137)"
expect_criticals $D/alerts/alerts.jsonl "self-guard 1"
echo "sigterm_final: PASS"
```

- [x] **Step 3: Run them to verify they fail**

Run: `cd sentinel && cargo test -p sentineld`
Expected: FAIL to compile — ``cannot find function `on_sigterm` ``, ``cannot find function `write_stopped` ``.

Run: `cd sentinel && cargo run -q -p xtask -- vmtest sigterm_final`
Expected: FAIL with `ASSERT FAIL: state is 'ok', want stopped` — the old handler `exit(0)`s at once (exit status 0 and PID 1's `ret=0` already pass), leaving the state and the frozen quarantine behind.

- [x] **Step 4: The lifecycle module and `stopped`**

Replace the first line of `sentinel/crates/sentineld/src/lifecycle.rs` (`//! The final SIGTERM (S5 §2.2).`) with:

```rust
//! The final SIGTERM (S5 §2.2). The kernel lets only PID 1 running
//! systemd-shutdown signal a guarded daemon; the daemon obeys only that
//! SIGTERM (with `--no-selfguard` anyone may send one, and it is ignored
//! unless PID 1 is systemd-shutdown). On it, every quarantine is
//! `cgroup.kill`ed -- frozen tasks ignore SIGTERM, and systemd-shutdown
//! would wait its timeout out on them -- and `stopped` is written; the
//! caller then `_exit(0)`s, joining nothing.

use std::path::Path;

use sentinel_common::wire::FileId;

/// What a SIGTERM led to.
#[derive(Debug, PartialEq, Eq)]
pub enum Sigterm {
    /// PID 1 runs systemd-shutdown: the quarantines were killed and
    /// `stopped` written. Holds one line per step that failed.
    Final(Vec<String>),
    /// Anything else.
    Ignored,
}

/// `cgroup.kill` every `q-*` cgroup directly under `slice`, read from the
/// filesystem rather than the daemon's registry: no lock is taken, so a
/// daemon wedged holding its own lock still clears the way. Returns one
/// line per failure.
pub fn kill_quarantines(slice: &Path) -> Vec<String> {
    let entries = match std::fs::read_dir(slice) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => return vec![format!("{}: {e}", slice.display())],
    };
    let mut failed = Vec::new();
    for e in entries.flatten() {
        let is_dir = e.file_type().is_ok_and(|t| t.is_dir());
        let name = e.file_name();
        if !is_dir || !name.to_str().is_some_and(|n| n.starts_with("q-")) {
            continue;
        }
        let kill = e.path().join("cgroup.kill");
        if let Err(err) = std::fs::write(&kill, "1") {
            failed.push(format!("{}: {err}", kill.display()));
        }
    }
    failed
}

/// Decide a SIGTERM and, when it is the final one, act on it -- all but the
/// `_exit`, which the caller makes. `pid1` is PID 1's executable now,
/// `shutdown` systemd-shutdown's as recorded at start.
pub fn on_sigterm(
    pid1: Option<FileId>,
    shutdown: Option<FileId>,
    slice: &Path,
    state: &Path,
) -> Sigterm {
    if !crate::loader::shutdown_matches(pid1, shutdown) {
        return Sigterm::Ignored;
    }
    let mut failed = kill_quarantines(slice);
    if let Err(e) = crate::status::write_stopped(state) {
        failed.push(format!("{}: {e}", state.display()));
    }
    Sigterm::Final(failed)
}
```

Keep the tests at the end.

In `sentinel/crates/sentineld/src/status.rs`, add after `write_state`:

```rust
/// What the daemon writes on its way out of a shutdown (S5 §2.2).
pub const STOPPED: &str = "stopped";

/// Write `stopped` where `aios-health.sh` reads the daemon's verdict.
pub fn write_stopped(path: &Path) -> std::io::Result<()> {
    std::fs::write(path, STOPPED)
}
```

- [x] **Step 5: `main`: the handler acts on it**

In `sentinel/crates/sentineld/src/main.rs`, replace `take_sigterm` (from `fn take_sigterm` through its closing brace) with:

```rust
fn take_sigterm(
    set: libc::sigset_t,
    shutdown: Option<sentinel_common::wire::FileId>,
    state: PathBuf,
) {
    loop {
        let mut sig = 0;
        // SAFETY: `set` is an initialised sigset_t; `sig` a valid out-pointer.
        if unsafe { libc::sigwait(&set, &mut sig) } != 0 || sig != libc::SIGTERM {
            continue;
        }
        let pid1 = sentinel_sys::fileid::of_path(std::path::Path::new("/proc/1/exe")).ok();
        match sentineld::lifecycle::on_sigterm(
            pid1,
            shutdown,
            std::path::Path::new(sentineld::action::QUARANTINE_SLICE),
            &state,
        ) {
            sentineld::lifecycle::Sigterm::Final(failed) => {
                for f in &failed {
                    eprintln!("sentineld: final SIGTERM: {f}");
                }
                eprintln!("sentineld: SIGTERM from systemd-shutdown; exiting");
                // SAFETY: _exit ends the process at once -- no destructor,
                // no join, no lock: the end of a shutdown (S5 §2.2).
                unsafe { libc::_exit(0) };
            }
            sentineld::lifecycle::Sigterm::Ignored => {
                eprintln!("sentineld: SIGTERM ignored: PID 1 is not systemd-shutdown")
            }
        }
    }
}
```

and in its spawn replace

```rust
        let shutdown = real.shutdown_exe;
        sentineld::threads::start("sigterm", move || take_sigterm(sigterm, shutdown))?;
```

with

```rust
        let shutdown = real.shutdown_exe;
        let state = cli.state.clone();
        sentineld::threads::start("sigterm", move || take_sigterm(sigterm, shutdown, state))?;
```

(`lockdown_report.sh` asserts both log lines; they are unchanged.)

- [x] **Step 6: Run the tests, the scenario and the suite**

Run: `cd sentinel && cargo test -p sentineld`
Expected: PASS, the five new tests included.

Run: `cd sentinel && cargo run -q -p xtask -- vmtest sigterm_final`
Expected: PASS — `quarantine <id> is frozen`, `root's SIGTERM: refused and alerted`, `the final SIGTERM: exit 0, state stopped, the quarantine killed (137)`, `critical alerts: self-guard 1 `, `sigterm_final: PASS`.

Run: `cd sentinel && cargo run -q -p xtask -- vmtest all`
Expected: `46/46 scenarios passed` (`lockdown_report`'s second daemon still logs `SIGTERM from systemd-shutdown; exiting`).

- [x] **Step 7: README, gates and commit**

Add to `sentinel/tests/vm/README.md`'s table, after `signal`:

```markdown
| `sigterm_final` | With every guard on and `--shutdown-exe /proc/1/exe`, root's SIGTERM is refused (a critical `self-guard` alert) and the daemon runs on; PID 1's SIGTERM (driven through `ptrace`, seized before the guard came up) makes it `cgroup.kill` the frozen quarantine (its process ends with 137), write `stopped` and exit 0. |
```

Run the gates. Expected: all PASS, `46/46 scenarios passed`.

```bash
git add sentinel/crates/sentineld/src/lifecycle.rs sentinel/crates/sentineld/src/lib.rs \
  sentinel/crates/sentineld/src/status.rs sentinel/crates/sentineld/src/main.rs \
  sentinel/tests/vm/scenarios/sigterm_final.sh sentinel/tests/vm/README.md
git commit -F - <<'MSG'
feat(sentineld): the final SIGTERM kills every quarantine, writes stopped, _exit(0) (S5 §2.2, Task 4)

On SIGTERM while PID 1 runs systemd-shutdown the handler cgroup.kills every
aios-sentinel.slice/q-* cgroup from cgroupfs, taking no lock (frozen tasks
ignore SIGTERM), writes stopped to the state file and _exits. VM:
sigterm_final has PID 1, seized before the guard, send the signal.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---
## Task 5: The default manifest masks `systemd-soft-reboot.service`

**Files:**
- Modify: `manifest/manifest.toml` (`[services] mask`)
- Test: `aios-cli/crates/aios-manifest/tests/default_manifest.rs`

Spec 2.2, second bullet. A soft reboot keeps the kernel and the pins and starts the next generation's `sentineld` — another executable, which the pins do not trust (§1.1) — while the kernel refuses the old daemon's stop to everyone but `systemd-shutdown`, which a soft reboot never runs. AIOS generations need a full reboot anyway (one UKI each). Masks are a manifest choice (`aios apply` runs `systemctl --root=<candidate> mask -- …`); the validator refuses only the core units there (`aios-manifest/src/validate.rs`), so the default manifest — the one `aios-base` ships and the installer copies — masks it. `default_manifest_is_valid_after_substitution` validates the file as a whole.

- [x] **Step 1: Write the failing test**

Append to `aios-cli/crates/aios-manifest/tests/default_manifest.rs`:

```rust
#[test]
fn default_manifest_masks_soft_reboot() {
    // S5 §2.2: a soft reboot would start the next generation's sentineld
    // over pins that do not trust it, and never run systemd-shutdown, the
    // only process the kernel lets stop the old one.
    let m = parse_ok(&substitute(&template(), ""));
    assert!(
        m.services
            .mask
            .iter()
            .any(|u| u == "systemd-soft-reboot.service"),
        "{:?}",
        m.services.mask
    );
}
```

- [x] **Step 2: Run it to verify it fails**

Run: `cd aios-cli && cargo test -p aios-manifest --all-features --test default_manifest`
Expected: FAIL — `default_manifest_masks_soft_reboot` panics with `[]`.

- [x] **Step 3: Mask it**

In `manifest/manifest.toml`, replace the line `mask    = []` with:

```toml
# A soft reboot keeps the kernel and Sentinel's pins but starts the next
# generation's sentineld, which they do not trust, and never runs
# systemd-shutdown, the only process the kernel lets stop the old one
# (S5 §2.2). A generation needs a full reboot anyway: each has its own UKI.
mask    = ["systemd-soft-reboot.service"]
```

- [x] **Step 4: Run the tests, the gates and commit**

Run: `cd aios-cli && cargo test --workspace --all-features`
Expected: PASS, including `default_manifest_is_valid_after_substitution` and the new test.

Run: `make check`
Expected: PASS. (No VM change: the VM suite is unaffected; skip it for this task.)

```bash
git add manifest/manifest.toml aios-cli/crates/aios-manifest/tests/default_manifest.rs
git commit -F - <<'MSG'
feat(manifest): mask systemd-soft-reboot.service by default (S5 §2.2, Task 5)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 6: A heartbeat left in reused pins is an `unclean-restart`

**Files:**
- Modify: `sentinel/crates/sentineld/src/lockdown.rs` (`unclean_restart`, tests), `sentinel/crates/sentineld/src/daemon.rs` (`raise_unclean_restart`, a test), `sentinel/crates/sentineld/src/main.rs` (after `lockdown::report`; the alert)
- Modify: `sentinel/tests/vm/scenarios/lockdown_report.sh`, `ring_full.sh`, `lockdown_pid1.sh`, `sentinel/tests/vm/README.md`

Spec 2.2, third bullet. The only clean exit is the final SIGTERM (Task 4), after which nothing restarts, so a non-zero `HEARTBEAT` at a start that reused the pins means the previous instance of this boot crashed or was killed — also when the restart came back inside `lockdown_after` and `lockdown::report` finds no gap. `report` keeps reporting the gap; `unclean_restart` reports every such start. The existing restart scenarios gain the alert in their critical counts, which is the VM proof (`ring_full` and `lockdown_pid1` fail on the old code at their `expect_criticals` once the new expectations are in).

- [x] **Step 1: Write the failing tests and expectations**

Append to the `tests` module of `sentinel/crates/sentineld/src/lockdown.rs`:

```rust
    #[test]
    fn a_fresh_boot_is_no_unclean_restart() {
        let mut k = FakeKernel::default();
        k.advance_ms(10_000);
        assert_eq!(unclean_restart(&k), None);
    }

    #[test]
    fn any_heartbeat_left_in_the_pins_is_an_unclean_restart() {
        let mut k = FakeKernel::default();
        k.advance_ms(10_000);
        k.heartbeat(9_000_000_000).unwrap();
        assert_eq!(unclean_restart(&k), Some(1_000));
        assert!(
            report(&mut k, 5_000_000_000).is_none(),
            "under the threshold there is no gap, and still the restart is unclean"
        );
    }
```

Add to the `tests` module of `sentinel/crates/sentineld/src/daemon.rs`:

```rust
    #[test]
    fn an_unclean_restart_is_a_critical_alert() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        d.raise_unclean_restart(1_500, 1_000);
        let alerts = d.read_view().alerts;
        let a = alerts
            .iter()
            .find(|a| a.rule == "unclean-restart")
            .expect("alerted");
        assert_eq!(a.severity, "critical");
        assert!(a.message.contains("1.5 s"), "{}", a.message);
        assert_eq!(a.event["sinceHeartbeatMs"], 1_500);
    }
```

In `sentinel/tests/vm/scenarios/lockdown_report.sh`, after `assert_contains /tmp/lk/alerts.json "critical"`, add:

```sh
assert_contains /tmp/lk/alerts.json '"rule": "unclean-restart"'
```

In `sentinel/tests/vm/scenarios/ring_full.sh`, replace `expect_criticals $D/alerts.json "lockdown-gap 1" "unguarded-start 2"` with `expect_criticals $D/alerts.json "lockdown-gap 1" "unclean-restart 1" "unguarded-start 2"`. In `sentinel/tests/vm/scenarios/lockdown_pid1.sh`, replace `expect_criticals $D/alerts/alerts.jsonl "lockdown-gap 1" "unguarded-start 2"` with `expect_criticals $D/alerts/alerts.jsonl "lockdown-gap 1" "unclean-restart 1" "unguarded-start 2"`.

- [x] **Step 2: Run them to verify they fail**

Run: `cd sentinel && cargo test -p sentineld`
Expected: FAIL to compile — ``cannot find function `unclean_restart` ``, ``no method named `raise_unclean_restart` ``.

Run: `cd sentinel && cargo run -q -p xtask -- vmtest lockdown_report`
Expected: FAIL with `ASSERT FAIL: '"rule": "unclean-restart"' not in /tmp/lk/alerts.json`.

- [x] **Step 3: Implement**

In `sentinel/crates/sentineld/src/lockdown.rs`, add after `report`:

```rust
/// A previous instance of this boot that did not exit cleanly (S5 §2.2):
/// its heartbeat is still in the pins. The only clean exit is the final
/// SIGTERM of a shutdown, after which nothing restarts, so a heartbeat at a
/// start that reused the pins means a crash, a kill or the OOM killer --
/// also when the restart came back inside `lockdown_after` and [`report`]
/// finds no gap. Returns the milliseconds since that heartbeat.
///
/// Call this **before** this instance's first heartbeat.
pub fn unclean_restart(k: &dyn Kernel) -> Option<u64> {
    let beat = k.heartbeat_value().ok()?;
    if beat == 0 {
        return None;
    }
    Some(k.monotonic_ns().saturating_sub(beat) / 1_000_000)
}
```

In `sentinel/crates/sentineld/src/daemon.rs`, add to `impl Daemon` after `raise_unguarded`:

```rust
    /// The previous instance of this boot died without a clean exit (S5 §2.2).
    pub fn raise_unclean_restart(&mut self, since_beat_ms: u64, now_ms: u64) {
        let mut a = self.blank_alert("unclean-restart", "critical", "alerted");
        a.ts = Self::format_ts(now_ms);
        a.message = format!(
            "the previous sentineld of this boot stopped without a clean exit; its last \
             heartbeat was {:.1} s ago",
            since_beat_ms as f64 / 1000.0
        );
        a.event = serde_json::json!({
            "on": "start",
            "sinceHeartbeatMs": since_beat_ms,
        });
        self.raise(a);
    }
```

In `sentinel/crates/sentineld/src/main.rs`, after `let gap = sentineld::lockdown::report(&mut real, lockdown_after_ns);` add:

```rust
    // A restart on pins whose heartbeat is still there (S5 §2.2).
    let unclean = if real.reused_pins {
        sentineld::lockdown::unclean_restart(&real)
    } else {
        None
    };
```

and immediately before `if let Some(g) = gap {` add:

```rust
    if let Some(ms) = unclean {
        let now = kernel.lock().map(|k| k.wall_ms()).unwrap_or(0);
        daemon.raise_unclean_restart(ms, now);
    }
```

- [x] **Step 4: Run the tests and the scenarios**

Run: `cd sentinel && cargo test -p sentineld`
Expected: PASS, the three new tests included.

Run: `cd sentinel && cargo run -q -p xtask -- vmtest lockdown_report && cargo run -q -p xtask -- vmtest ring_full && cargo run -q -p xtask -- vmtest lockdown_pid1`
Expected: all three PASS; the last two print `critical alerts: lockdown-gap 1 unclean-restart 1 unguarded-start 2 `.

Run: `cd sentinel && cargo run -q -p xtask -- vmtest all`
Expected: `46/46 scenarios passed` (`restart_trusted` and `guard_bpf_dead` now also store an `unclean-restart`; neither counts it).

- [x] **Step 5: README, gates and commit**

In `sentinel/tests/vm/README.md`, append to the `lockdown_report` row's text ` The restart also stores a critical \`unclean-restart\`.`

Run the gates. Expected: all PASS, `46/46 scenarios passed`.

```bash
git add sentinel/crates/sentineld/src/lockdown.rs sentinel/crates/sentineld/src/daemon.rs \
  sentinel/crates/sentineld/src/main.rs sentinel/tests/vm/scenarios/lockdown_report.sh \
  sentinel/tests/vm/scenarios/ring_full.sh sentinel/tests/vm/scenarios/lockdown_pid1.sh \
  sentinel/tests/vm/README.md
git commit -F - <<'MSG'
feat(sentineld): a heartbeat left in reused pins raises unclean-restart (S5 §2.2, Task 6)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---
## Task 7: `service_freeze_timeout` in the config, the manifest and the rendered file

**Files:**
- Modify: `sentinel/crates/sentinel-rules/src/config.rs` (struct, `Default`, `validate`), `sentinel/crates/sentinel-rules/src/diff.rs` (`diff_config`)
- Test: `sentinel/crates/sentinel-rules/tests/config.rs`, `sentinel/crates/sentinel-rules/tests/diff.rs`, `aios-cli/crates/aios-manifest/src/sentinel.rs` (`tests`), `aios-cli/crates/aios-render/tests/sentinel.rs`

Spec 2.3, second bullet: new config `service_freeze_timeout`, default `30s`, range 5 s–10 min, a duration string like `lockdown_after` (`sentinel_rules::validate::parse_duration_ms`). `aios-manifest` gets it through `#[serde(flatten)]` and `aios-render` serialises it from the same type, so neither needs code; their tests prove it. `diff_config` keeps its `Vec<String>` shape until Task 13 and only learns the field here, so a changed timeout is never silently left out of a plan. Every `SentinelConfig { … }` literal in the tree ends in `..Default::default()` (checked at `8165a82`), so the new field breaks none.

- [x] **Step 1: Write the failing tests**

Append to `sentinel/crates/sentinel-rules/tests/config.rs`:

```rust
#[test]
fn service_freeze_timeout_defaults_to_30s_and_is_bounded() {
    assert_eq!(SentinelConfig::default().service_freeze_timeout, "30s");
    let with = |t: &str| SentinelConfig {
        service_freeze_timeout: t.into(),
        ..Default::default()
    };
    for ok in ["5s", "30s", "90s", "10m"] {
        assert!(validate(&with(ok)).is_empty(), "{ok}: {:?}", validate(&with(ok)));
    }
    for bad in ["4s", "601s", "1h"] {
        assert!(
            validate(&with(bad))
                .iter()
                .any(|m| m.contains("service_freeze_timeout") && m.contains("5s..=10m")),
            "{bad}: {:?}",
            validate(&with(bad))
        );
    }
    assert!(validate(&with("soon"))
        .iter()
        .any(|m| m.starts_with("service_freeze_timeout:")));
}

#[test]
fn service_freeze_timeout_parses_from_toml() {
    let c = parse("service_freeze_timeout = \"2m\"\n").expect("parses");
    assert_eq!(c.service_freeze_timeout, "2m");
    assert!(validate(&c).is_empty());
}
```

Append to `sentinel/crates/sentinel-rules/tests/diff.rs`:

```rust
#[test]
fn a_changed_service_freeze_timeout_is_reported() {
    let old = SentinelConfig::default();
    let new = SentinelConfig {
        service_freeze_timeout: "1m".into(),
        ..SentinelConfig::default()
    };
    assert_eq!(diff_config(&old, &new), ["service_freeze_timeout 30s → 1m"]);
}
```

In `aios-cli/crates/aios-manifest/src/sentinel.rs`, add to the `tests` module:

```rust
    #[test]
    fn the_service_freeze_timeout_is_validated() {
        let ok: Sentinel = toml::from_str("service_freeze_timeout = \"2m\"\n").expect("parses");
        assert!(ok.problems().is_empty(), "{:?}", ok.problems());
        let short: Sentinel =
            toml::from_str("service_freeze_timeout = \"1s\"\n").expect("parses");
        let p = short.problems();
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].starts_with("[sentinel]: service_freeze_timeout"), "{p:?}");
    }
```

Append to `aios-cli/crates/aios-render/tests/sentinel.rs`:

```rust
#[test]
fn the_service_freeze_timeout_is_rendered_and_survives_the_round_trip() {
    let out = sentinel_toml(&manifest_from(MANIFEST));
    assert!(out.contains("service_freeze_timeout = \"30s\""), "{out}");
    let out = sentinel_toml(&with_sentinel(
        "[sentinel]\nservice_freeze_timeout = \"2m\"\n",
    ));
    let parsed = sentinel_rules::config::parse(&out).expect("the daemon can read it");
    assert_eq!(parsed.service_freeze_timeout, "2m");
    assert!(sentinel_rules::config::validate(&parsed).is_empty());
}
```

- [x] **Step 2: Run them to verify they fail**

Run: `cd sentinel && cargo test -p sentinel-rules`
Expected: FAIL to compile — ``no field `service_freeze_timeout` on type `SentinelConfig` ``.

Run: `cd aios-cli && cargo test -p aios-manifest -p aios-render --all-features`
Expected: FAIL — `the_service_freeze_timeout_is_validated` panics at `expect("parses")` (`unknown field`), and the render test fails its first `contains`.

- [x] **Step 3: Add the field**

In `sentinel/crates/sentinel-rules/src/config.rs`, add to `SentinelConfig` after `pub bpf_loaders: Vec<String>,`:

```rust
    /// How long a quarantine holding a service's process stays frozen before
    /// it is killed (S5 §2.3): a manager may be waiting on that process, and
    /// nobody is at the keyboard during boot or shutdown. 5s..=10m.
    pub service_freeze_timeout: String,
```

In `impl Default for SentinelConfig`, after `bpf_loaders: Vec::new(),` add:

```rust
            service_freeze_timeout: "30s".to_string(),
```

In `validate`, insert before the `// beacon` comment:

```rust
    // service_freeze_timeout (S5 §2.3)
    match parse_duration_ms(&c.service_freeze_timeout) {
        Ok(ms) if (5_000..=600_000).contains(&ms) => {}
        Ok(_) => e.push(format!(
            "service_freeze_timeout {:?} must be 5s..=10m",
            c.service_freeze_timeout
        )),
        Err(m) => e.push(format!("service_freeze_timeout: {m}")),
    }
```

In `sentinel/crates/sentinel-rules/src/diff.rs` `diff_config`, after the `bpf_loaders` block add:

```rust
    if old.service_freeze_timeout != new.service_freeze_timeout {
        c.push(format!(
            "service_freeze_timeout {} → {}",
            old.service_freeze_timeout, new.service_freeze_timeout
        ));
    }
```

- [x] **Step 4: Run the tests, the gates and commit**

Run: `cd sentinel && cargo test -p sentinel-rules && cd ../aios-cli && cargo test --workspace --all-features`
Expected: PASS, the five new tests included.

Run the gates (the VM suite is unaffected: `sentineld` reads no new field yet). Expected: PASS.

```bash
git add sentinel/crates/sentinel-rules aios-cli/crates/aios-manifest/src/sentinel.rs \
  aios-cli/crates/aios-render/tests/sentinel.rs
git commit -F - <<'MSG'
feat(sentinel-rules): [sentinel] service_freeze_timeout, 30s default, 5s..=10m (S5 §2.3, Task 7)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 8: The `Kernel` trait learns the boot clock and the cgroup listing

**Files:**
- Modify: `sentinel/crates/sentineld/src/kernel.rs` (trait, `FakeKernel`, tests), `sentinel/crates/sentineld/src/loader.rs` (`boottime_ns_now`, `child_dirs`, `parse_procs`, `impl Kernel for RealKernel`, tests)

Spec 2.3. What adoption and deadlines need from the kernel, behind the trait so the daemon logic is host-tested (spec 2.7): `CLOCK_BOOTTIME` for deadlines that keep counting through a suspend, the `q-*` children of the quarantine slice, their pids and their ids (the `QUARANTINE` map key).

- [x] **Step 1: Write the failing tests**

Append to the `tests` module of `sentinel/crates/sentineld/src/kernel.rs`:

```rust
    #[test]
    fn the_fake_lists_child_cgroups_with_their_pids_and_ids() {
        let mut k = FakeKernel::default();
        let a = k.cgroup_create("/s/q-A").unwrap();
        k.cgroup_create("/s/q-B").unwrap();
        k.cgroup_create("/s/q-B/inner").unwrap();
        k.cgroup_pids.insert("/s/q-A".to_string(), vec![5, 6]);
        assert_eq!(k.cgroup_children("/s").unwrap(), vec!["q-A", "q-B"]);
        assert_eq!(k.cgroup_procs("/s/q-A").unwrap(), vec![5, 6]);
        assert!(k.cgroup_procs("/s/q-B").unwrap().is_empty());
        assert_eq!(k.cgroup_id("/s/q-A").unwrap(), a);
        assert!(k.cgroup_id("/s/none").is_err());
        assert!(k.cgroup_children("/nowhere").unwrap().is_empty());
    }

    #[test]
    fn the_fake_boot_clock_follows_the_fake_clock() {
        let mut k = FakeKernel::default();
        k.advance_ms(2_500);
        assert_eq!(k.boottime_ns(), 2_500_000_000);
    }
```

Append to the `tests` module of `sentinel/crates/sentineld/src/loader.rs`:

```rust
    #[test]
    fn child_dirs_lists_only_directories_sorted() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("q-B")).unwrap();
        std::fs::create_dir(d.path().join("q-A")).unwrap();
        std::fs::write(d.path().join("cgroup.procs"), "").unwrap();
        assert_eq!(child_dirs(d.path()).unwrap(), vec!["q-A", "q-B"]);
        assert!(child_dirs(&d.path().join("missing")).is_err());
    }

    #[test]
    fn parse_procs_reads_one_pid_per_line() {
        assert_eq!(parse_procs("12\n345\n"), vec![12, 345]);
        assert!(parse_procs("").is_empty());
    }

    #[test]
    fn the_boot_clock_is_not_behind_the_monotonic_one() {
        assert!(boottime_ns_now() >= monotonic_ns_now());
    }
```

- [x] **Step 2: Run them to verify they fail**

Run: `cd sentinel && cargo test -p sentineld`
Expected: FAIL to compile — ``no method named `cgroup_children` ``, ``no field `cgroup_pids` ``, ``cannot find function `child_dirs` ``, ``cannot find function `boottime_ns_now` ``.

- [x] **Step 3: The trait and the fake**

In `sentinel/crates/sentineld/src/kernel.rs`, add to `pub trait Kernel`, after `fn wall_ms(&self) -> u64;`:

```rust
    /// `CLOCK_BOOTTIME` in ns: quarantine deadlines (S5 §2.3) keep counting
    /// through a suspend, which `CLOCK_MONOTONIC` does not.
    fn boottime_ns(&self) -> u64;
```

and after `fn cgroup_of(&self, pid: u32) -> Result<String, KernelError>;`:

```rust
    /// The names of the direct child cgroups of `path`, sorted (S5 §2.3:
    /// the `q-*` quarantines a previous instance left). A missing `path`
    /// is an error the caller reads as "none".
    fn cgroup_children(&self, path: &str) -> Result<Vec<String>, KernelError>;
    /// The pids in `path`'s `cgroup.procs`.
    fn cgroup_procs(&self, path: &str) -> Result<Vec<u32>, KernelError>;
    /// A cgroup's id (its inode): the key of the `QUARANTINE` map.
    fn cgroup_id(&self, path: &str) -> Result<u64, KernelError>;
```

Add to `pub struct FakeKernel`, after `pub pid_cgroups: HashMap<u32, String>,`:

```rust
    /// What `cgroup_procs` answers, per cgroup path.
    pub cgroup_pids: HashMap<String, Vec<u32>>,
```

In `impl Kernel for FakeKernel`, after `fn wall_ms`:

```rust
    fn boottime_ns(&self) -> u64 {
        self.now_ms * 1_000_000
    }
```

and after `fn cgroup_of`:

```rust
    fn cgroup_children(&self, path: &str) -> Result<Vec<String>, KernelError> {
        let prefix = format!("{path}/");
        let mut v: Vec<String> = self
            .cgroups
            .keys()
            .filter_map(|p| p.strip_prefix(prefix.as_str()))
            .filter(|rest| !rest.contains('/'))
            .map(str::to_string)
            .collect();
        v.sort();
        Ok(v)
    }
    fn cgroup_procs(&self, path: &str) -> Result<Vec<u32>, KernelError> {
        Ok(self.cgroup_pids.get(path).cloned().unwrap_or_default())
    }
    fn cgroup_id(&self, path: &str) -> Result<u64, KernelError> {
        self.cgroups
            .get(path)
            .copied()
            .ok_or_else(|| KernelError(format!("no cgroup {path}")))
    }
```

- [x] **Step 4: The real kernel**

In `sentinel/crates/sentineld/src/loader.rs`, add after `fn monotonic_ns_now()`:

```rust
/// `CLOCK_BOOTTIME` now, in ns.
fn boottime_ns_now() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is a valid out-pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// The subdirectories of `dir`, sorted: a cgroup's child cgroups.
pub fn child_dirs(dir: &Path) -> std::io::Result<Vec<String>> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        if e.file_type()?.is_dir() {
            if let Some(n) = e.file_name().to_str() {
                v.push(n.to_string());
            }
        }
    }
    v.sort();
    Ok(v)
}

/// The pids of a `cgroup.procs` body, one per line.
pub fn parse_procs(body: &str) -> Vec<u32> {
    body.lines().filter_map(|l| l.trim().parse().ok()).collect()
}
```

In `impl Kernel for RealKernel`, after `fn wall_ms`:

```rust
    fn boottime_ns(&self) -> u64 {
        boottime_ns_now()
    }
```

and after `fn cgroup_of`:

```rust
    fn cgroup_children(&self, path: &str) -> Result<Vec<String>, KernelError> {
        child_dirs(Path::new(path)).map_err(|e| KernelError(format!("cgroup_children {path}: {e}")))
    }

    fn cgroup_procs(&self, path: &str) -> Result<Vec<u32>, KernelError> {
        std::fs::read_to_string(format!("{path}/cgroup.procs"))
            .map(|b| parse_procs(&b))
            .map_err(|e| KernelError(format!("cgroup_procs {path}: {e}")))
    }

    fn cgroup_id(&self, path: &str) -> Result<u64, KernelError> {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path)
            .map(|m| m.ino())
            .map_err(|e| KernelError(format!("cgroup_id {path}: {e}")))
    }
```

- [x] **Step 5: Run the tests, the gates and commit**

Run: `cd sentinel && cargo test -p sentineld`
Expected: PASS, the five new tests included.

Run the gates. Expected: PASS, `46/46 scenarios passed` (nothing calls the new methods yet).

```bash
git add sentinel/crates/sentineld/src/kernel.rs sentinel/crates/sentineld/src/loader.rs
git commit -F - <<'MSG'
feat(sentineld): Kernel gains the boot clock and the cgroup listing (S5 §2.3, Task 8)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 9: The run directory, held and guarded; a quarantine is its record

**Files:**
- Modify: `sentinel/crates/sentinel-sys/src/dirfd.rs` (`impl Dir`: `subdir`, `replace`, `remove`, `write_atomic`, `read_to_string`; tests)
- Create: `sentinel/crates/sentineld/src/rundir.rs`
- Modify: `sentinel/crates/sentineld/src/lib.rs` (`pub mod rundir;`), `sentinel/crates/sentineld/src/action.rs` (`Quarantine`, `freeze`, `origin_is_service`, `holds_a_service`, tests), `sentinel/crates/sentineld/src/daemon.rs` (field `run`, `set_run_dir`), `sentinel/crates/sentineld/src/main.rs` (the run directory before the kernel side; `guarded`)

Spec 2.3, first bullet. `/run/aios-sentinel` becomes a guarded directory (§1.4: the walk from its mark covers every file created in it later) holding `quarantine/<alert-id>.json`; Task 14 adds `live/`. All I/O goes through held fds (`Dir`), each file replaced by write-then-rename, so a crash leaves the old record or the new one, never a torn one. `Quarantine` itself is the record (serde, camelCase) and gains its freeze time and deadline in `CLOCK_BOOTTIME`. The directory is a constant (binding amendment 6), opened after the `enable` check — `tests/disabled.rs` runs unprivileged and must exit before `/run` is touched — and before the kernel side, which marks it.

**Risky step:** guarding `/run/aios-sentinel` also guards what else lives there: the state file (written by the daemon only) and the varlink socket. Connecting to a unix socket opens nothing and writes no file, so neither `file_open` nor the cgroup guard's `inode_permission` check (it only acts on cgroup inodes) refuses a client; `aios-health.sh` only reads `state`. The directory must stay `0755`: `main` creates it before `Dir::open`, which would create it `0750` and cut the `wheel` group off the socket.

- [x] **Step 1: Write the failing tests**

Append to the `tests` module of `sentinel/crates/sentinel-sys/src/dirfd.rs`:

```rust
    #[test]
    fn write_atomic_replaces_whole_and_remove_forgets() {
        let d = tempfile::tempdir().unwrap();
        let dir = Dir::open(&d.path().join("run")).unwrap();
        dir.write_atomic("r.json", b"one").unwrap();
        dir.write_atomic("r.json", b"two").unwrap();
        assert_eq!(dir.read_to_string("r.json").unwrap(), "two");
        assert_eq!(
            dir.names().unwrap(),
            vec!["r.json".to_string()],
            "no temporary file is left"
        );
        dir.remove("r.json").unwrap();
        assert!(!dir.exists("r.json"));
        dir.remove("r.json")
            .expect("removing what is gone is not an error");
        assert!(dir.remove("../escape").is_err());
        assert!(dir.read_to_string("missing").is_err());
    }

    #[test]
    fn a_subdirectory_is_held_through_its_parent() {
        let d = tempfile::tempdir().unwrap();
        let dir = Dir::open(&d.path().join("run")).unwrap();
        let q = dir.subdir("quarantine").unwrap();
        q.write_atomic("a.json", b"x").unwrap();
        assert!(d.path().join("run/quarantine/a.json").is_file());
        assert_eq!(q.path(), d.path().join("run/quarantine"));
        let again = dir.subdir("quarantine").expect("an existing one is opened");
        assert_eq!(again.read_to_string("a.json").unwrap(), "x");
        std::os::unix::fs::symlink(d.path(), d.path().join("run/link")).unwrap();
        assert!(dir.subdir("link").is_err(), "a symlink is not followed");
        assert!(dir.subdir("../x").is_err());
    }

    #[test]
    fn replace_renames_over_an_existing_name() {
        let d = tempfile::tempdir().unwrap();
        let dir = Dir::open(&d.path().join("run")).unwrap();
        dir.write_atomic("a", b"a").unwrap();
        dir.write_atomic("b", b"b").unwrap();
        assert!(dir.rename("a", "b").is_err(), "rename never replaces");
        dir.replace("a", "b").unwrap();
        assert_eq!(dir.read_to_string("b").unwrap(), "a");
        assert!(!dir.exists("a"));
    }
```

Append to the `tests` module of `sentinel/crates/sentineld/src/action.rs`:

```rust
    #[test]
    fn a_service_origin_is_the_innermost_unit_being_a_service() {
        for s in [
            "/sys/fs/cgroup/system.slice/foo.service",
            "/sys/fs/cgroup/system.slice/run-u12.service",
            "/sys/fs/cgroup/system.slice/docker.service/inner",
            "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/foo.service",
            "/sys/fs/cgroup/qa-victim.service",
        ] {
            assert!(origin_is_service(s), "{s}");
        }
        for s in [
            "/sys/fs/cgroup/user.slice/user-1000.slice/session-2.scope",
            "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/app-x-1.scope",
            "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/init.scope",
            "/sys/fs/cgroup/init.scope",
            "/sys/fs/cgroup/fake.slice",
            "/sys/fs/cgroup",
            "",
        ] {
            assert!(!origin_is_service(s), "{s}");
        }
    }

    #[test]
    fn a_quarantine_holds_a_service_when_any_process_came_from_one() {
        let (t, mut k, src) = setup();
        let mut q = freeze(&mut k, &t, &src, "S1", 200, false).unwrap();
        assert!(!q.holds_a_service(), "both came from session-2.scope");
        q.original
            .insert(201, "/sys/fs/cgroup/system.slice/foo.service".to_string());
        assert!(q.holds_a_service());
        assert_eq!(q.frozen_at_ns, 0, "freeze leaves the clock to its caller");
        assert_eq!(q.deadline_ns, None);
    }

    #[test]
    fn a_quarantine_round_trips_as_its_record() {
        let (t, mut k, src) = setup();
        let mut q = freeze(&mut k, &t, &src, "S2", 200, false).unwrap();
        q.frozen_at_ns = 5;
        q.deadline_ns = Some(30_000_000_005);
        let text = serde_json::to_string(&q).unwrap();
        assert!(text.contains("\"alertId\":\"S2\""), "{text}");
        assert!(text.contains("\"deadlineNs\":30000000005"), "{text}");
        assert_eq!(serde_json::from_str::<Quarantine>(&text).unwrap(), q);
    }
```

Create `sentinel/crates/sentineld/src/rundir.rs` with its tests only:

```rust
//! The run directory (S5 §2.3, §2.4).

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    pub(crate) fn q(id: &str) -> Quarantine {
        Quarantine {
            alert_id: id.to_string(),
            cgroup: format!("/sys/fs/cgroup/aios-sentinel.slice/q-{id}"),
            cgroup_id: 41,
            pids: vec![200, 201],
            original: HashMap::from([(
                200,
                "/sys/fs/cgroup/system.slice/foo.service".to_string(),
            )]),
            root_pid: 200,
            killed: false,
            frozen_at_ns: 5,
            deadline_ns: Some(30_000_000_005),
        }
    }

    #[test]
    fn a_record_survives_a_reopen_and_is_forgotten_on_remove() {
        let d = tempfile::tempdir().unwrap();
        let run = RunDir::open(&d.path().join("run")).unwrap();
        run.save_record(&q("A")).unwrap();
        run.save_record(&q("B")).unwrap();
        let again = RunDir::open(&d.path().join("run")).unwrap();
        let (records, warnings) = again.records();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(records.len(), 2);
        assert_eq!(records["A"], q("A"));
        again.remove_record("A").unwrap();
        assert_eq!(again.records().0.keys().collect::<Vec<_>>(), vec!["B"]);
        assert!(d.path().join("run/quarantine/B.json").is_file());
    }

    #[test]
    fn a_file_that_is_not_a_record_is_a_warning_not_an_error() {
        let d = tempfile::tempdir().unwrap();
        let run = RunDir::open(&d.path().join("run")).unwrap();
        run.save_record(&q("A")).unwrap();
        let qdir = d.path().join("run/quarantine");
        std::fs::write(qdir.join("junk.json"), "not json").unwrap();
        std::fs::write(qdir.join("C.json"), serde_json::to_string(&q("D")).unwrap()).unwrap();
        std::fs::write(qdir.join(".A.json.tmp"), "half").unwrap();
        std::fs::write(qdir.join("notes.txt"), "x").unwrap();
        let (records, warnings) = run.records();
        assert_eq!(records.keys().collect::<Vec<_>>(), vec!["A"]);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("junk.json")), "{warnings:?}");
        assert!(
            warnings.iter().any(|w| w.contains("C.json") && w.contains("D")),
            "{warnings:?}"
        );
    }
}
```

and add `pub mod rundir;` to `sentinel/crates/sentineld/src/lib.rs` (after `pub mod resolve;`).

- [x] **Step 2: Run them to verify they fail**

Run: `cd sentinel && cargo test -p sentinel-sys -p sentineld`
Expected: FAIL to compile — ``no method named `write_atomic` ``, ``no method named `subdir` ``, ``cannot find function `origin_is_service` ``, ``no field `frozen_at_ns` ``, ``cannot find type `RunDir` ``.

- [x] **Step 3: `Dir` gains a held subdirectory, replace, remove, atomic write and read**

In `sentinel/crates/sentinel-sys/src/dirfd.rs`, add to `impl Dir` after `rename`:

```rust
    /// `renameat` within the directory, replacing `to` if it exists: the
    /// second half of [`Dir::write_atomic`].
    pub fn replace(&self, from: &str, to: &str) -> io::Result<()> {
        let (f, t) = (plain_name(from)?, plain_name(to)?);
        let dfd = self.fd.as_raw_fd();
        // SAFETY: a live dirfd and NUL-terminated names that outlive the call.
        if unsafe { libc::renameat(dfd, f.as_ptr(), dfd, t.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// `unlinkat` a file in the directory. A name that is not there is not
    /// an error: the caller wanted it gone.
    pub fn remove(&self, name: &str) -> io::Result<()> {
        let c = plain_name(name)?;
        // SAFETY: a live dirfd and a NUL-terminated name.
        if unsafe { libc::unlinkat(self.fd.as_raw_fd(), c.as_ptr(), 0) } != 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::NotFound {
                return Err(e);
            }
        }
        Ok(())
    }

    /// Replace `name` with `bytes` in one step: write `.name.tmp`, flush it
    /// and rename it over `name`. A reader, or a restart after a crash, sees
    /// the old file or the new one, never a torn one.
    pub fn write_atomic(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        use std::io::Write;
        plain_name(name)?;
        let tmp = format!(".{name}.tmp");
        let mut f = self.open_file(&tmp, libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC, 0o600)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        self.replace(&tmp, name)
    }

    /// The whole of `name`, as text.
    pub fn read_to_string(&self, name: &str) -> io::Result<String> {
        use std::io::Read;
        let mut s = String::new();
        self.open_file(name, libc::O_RDONLY, 0)?
            .read_to_string(&mut s)?;
        Ok(s)
    }

    /// Create the directory `name` in this one if missing (mode 0750) and
    /// hold it open -- relative to this fd, never through a path, never
    /// through a symlink -- under the ownership rule of [`Dir::open`].
    pub fn subdir(&self, name: &str) -> io::Result<Dir> {
        let c = plain_name(name)?;
        // SAFETY: a live dirfd and a NUL-terminated name.
        if unsafe { libc::mkdirat(self.fd.as_raw_fd(), c.as_ptr(), 0o750) } != 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::AlreadyExists {
                return Err(e);
            }
        }
        // SAFETY: as above; O_NOFOLLOW refuses a symlink planted there.
        let fd = owned(unsafe {
            libc::openat(
                self.fd.as_raw_fd(),
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?;
        let f = File::from(fd);
        let m = f.metadata()?;
        // SAFETY: geteuid cannot fail.
        let euid = unsafe { libc::geteuid() };
        if !m.is_dir() || m.uid() != euid || m.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{}: must be a directory of uid {euid} that no one else can write",
                    self.display_of(name)
                ),
            ));
        }
        Ok(Dir {
            fd: f.into(),
            path: self.path.join(name),
        })
    }
```

- [x] **Step 4: `Quarantine` is its record**

In `sentinel/crates/sentineld/src/action.rs`, replace the `Quarantine` struct (its doc comment through its closing brace) with:

```rust
/// One quarantine. Serialised, it is its record in the run directory
/// (`quarantine/<alert-id>.json`, S5 §2.3).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Quarantine {
    /// The alert that caused it; also the cgroup's name suffix.
    pub alert_id: String,
    pub cgroup: String,
    pub cgroup_id: u64,
    /// Every pid moved into the quarantine cgroup.
    pub pids: Vec<u32>,
    /// Where each pid came from, so `release` can put it back and the
    /// deadline knows which came from a service.
    pub original: HashMap<u32, String>,
    /// The process the rule actually hit.
    pub root_pid: u32,
    pub killed: bool,
    /// When it was frozen, `CLOCK_BOOTTIME` ns (S5 §2.3).
    #[serde(default)]
    pub frozen_at_ns: u64,
    /// When it is killed unless released first, `CLOCK_BOOTTIME` ns: set when
    /// it holds a service's process, or when it was adopted without a record.
    #[serde(default)]
    pub deadline_ns: Option<u64>,
}

/// Whether a process in this cgroup belongs to a service (S5 §2.3): the
/// innermost unit on the path -- the last component naming a `.service` or
/// a `.scope` -- is a `.service`. Under a user manager that is an app's own
/// service (`user@1000.service/app.slice/foo.service`), not the manager's
/// `user@1000.service` around a session's scope; transient `systemd-run`
/// units (`run-u12.service`) count; a delegated sub-cgroup inside a service
/// (`docker.service/inner`) counts as its service.
pub fn origin_is_service(cgroup: &str) -> bool {
    for part in cgroup.rsplit('/') {
        if part.ends_with(".scope") {
            return false;
        }
        if part.ends_with(".service") {
            return true;
        }
    }
    false
}

impl Quarantine {
    /// Any of its processes came from a service, so a manager may be waiting
    /// on it and it gets a deadline (S5 §2.3).
    pub fn holds_a_service(&self) -> bool {
        self.original.values().any(|c| origin_is_service(c))
    }
}
```

In `freeze`, add to the `Ok(()) => Ok(Quarantine { … })` literal, after `killed: kill,`:

```rust
            frozen_at_ns: 0,
            deadline_ns: None,
```

- [x] **Step 5: `RunDir`**

Replace the first line of `sentinel/crates/sentineld/src/rundir.rs` (`//! The run directory (S5 §2.3, §2.4).`) with:

```rust
//! The run directory, `/run/aios-sentinel` (S5 §2.3, §2.4): what must
//! outlive a restart of the daemon within one boot -- one record per
//! quarantine (and, from S5 §2.4, the restart snapshot). A guarded
//! directory (§1.4) on tmpfs, so a reboot starts it empty. Every file
//! operation goes through a held directory fd.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use sentinel_sys::dirfd::Dir;

use crate::action::Quarantine;

/// Where the daemon keeps its run-time state. A constant: a flag would let
/// a unit drop-in point a restart at a planted directory (S5 §2.4).
pub const SENTINEL_RUN: &str = "/run/aios-sentinel";
/// The quarantine records, one `<alert-id>.json` each.
pub const QUARANTINE_DIR: &str = "quarantine";

/// The run directory and its subdirectories, held open.
#[derive(Debug)]
pub struct RunDir {
    root: Dir,
    quarantine: Dir,
}

impl RunDir {
    /// Hold `path` open, and `path/quarantine` through it (both made if
    /// missing).
    pub fn open(path: &Path) -> io::Result<RunDir> {
        let root = Dir::open(path)?;
        let quarantine = root.subdir(QUARANTINE_DIR)?;
        Ok(RunDir { root, quarantine })
    }

    /// The path it was opened at, for messages.
    pub fn path(&self) -> &Path {
        self.root.path()
    }

    fn record_name(id: &str) -> String {
        format!("{id}.json")
    }

    /// Write, or rewrite, a quarantine's record.
    pub fn save_record(&self, q: &Quarantine) -> io::Result<()> {
        let body = serde_json::to_vec(q).map_err(io::Error::other)?;
        self.quarantine
            .write_atomic(&Self::record_name(&q.alert_id), &body)
    }

    /// Drop a quarantine's record.
    pub fn remove_record(&self, id: &str) -> io::Result<()> {
        self.quarantine.remove(&Self::record_name(id))
    }

    /// Every readable record by alert id, and one warning per `.json` file
    /// that is not one (unreadable, not a quarantine, or naming another id).
    /// Temporary files a crash left behind are skipped.
    pub fn records(&self) -> (BTreeMap<String, Quarantine>, Vec<String>) {
        let mut out = BTreeMap::new();
        let mut warnings = Vec::new();
        let names = match self.quarantine.names() {
            Ok(n) => n,
            Err(e) => {
                warnings.push(format!("{}: {e}", self.quarantine.path().display()));
                return (out, warnings);
            }
        };
        for name in names {
            if name.starts_with('.') {
                continue;
            }
            let Some(id) = name.strip_suffix(".json") else {
                continue;
            };
            let read = self
                .quarantine
                .read_to_string(&name)
                .map_err(|e| e.to_string())
                .and_then(|t| serde_json::from_str::<Quarantine>(&t).map_err(|e| e.to_string()));
            match read {
                Ok(q) if q.alert_id == id => {
                    out.insert(id.to_string(), q);
                }
                Ok(q) => warnings.push(format!(
                    "{}: holds quarantine {}",
                    self.quarantine.display_of(&name),
                    q.alert_id
                )),
                Err(e) => warnings.push(format!("{}: {e}", self.quarantine.display_of(&name))),
            }
        }
        (out, warnings)
    }
}
```

Keep the `#[cfg(test)] mod tests` from Step 1 at the end of the file.

- [x] **Step 6: The daemon holds it; `main` opens and guards it**

In `sentinel/crates/sentineld/src/daemon.rs`, add to `pub struct Daemon` after `pub last_wall_ms: u64,`:

```rust
    /// The run directory: quarantine records (S5 §2.3), the restart
    /// snapshot (§2.4). `None` in tests that do not need it.
    pub run: Option<crate::rundir::RunDir>,
```

add `run: None,` to the `Daemon { … }` literal in `Daemon::new` (after `last_wall_ms: 0,`), and in `impl Daemon` after `blank_alert`:

```rust
    /// Use this run directory for records and the snapshot.
    pub fn set_run_dir(&mut self, run: crate::rundir::RunDir) {
        self.run = Some(run);
    }
```

In `sentinel/crates/sentineld/src/main.rs`, immediately before `let lockdown_after_ns = sentinel_rules::validate::parse_duration_ms(&config.lockdown_after)` insert:

```rust
    // The run directory (S5 §2.3): held open before the kernel side, which
    // guards it. Made 0755 first -- Dir::open would make it 0750 -- as the
    // varlink socket in it serves the wheel group.
    let run_path = std::path::Path::new(sentineld::rundir::SENTINEL_RUN);
    std::fs::create_dir_all(run_path)
        .with_context(|| format!("cannot create {}", run_path.display()))?;
    let run = sentineld::rundir::RunDir::open(run_path)
        .with_context(|| format!("cannot open {}", run_path.display()))?;
```

replace

```rust
    let guarded = vec![
        cli.alerts.clone(),
        PathBuf::from(sentineld::loader::PIN_ROOT),
    ];
```

with

```rust
    let guarded = vec![
        cli.alerts.clone(),
        PathBuf::from(sentineld::loader::PIN_ROOT),
        PathBuf::from(sentineld::rundir::SENTINEL_RUN),
    ];
```

and after `daemon.seed_table();` add `daemon.set_run_dir(run);`.

- [x] **Step 7: Run the tests and the suites**

Run: `cd sentinel && cargo test -p sentinel-sys -p sentineld`
Expected: PASS, the eight new tests included; `tests/disabled.rs` still passes (it exits before the run directory).

Run: `cd sentinel && cargo run -q -p xtask -- vmtest all`
Expected: `46/46 scenarios passed`. Every daemon now creates and guards `/run/aios-sentinel` (a fresh tmpfs in each VM); its stderr shows a larger `file guard holds N marked inodes`.

- [x] **Step 8: Gates and commit**

Run the gates. Expected: PASS.

```bash
git add sentinel/crates/sentinel-sys/src/dirfd.rs sentinel/crates/sentineld/src/rundir.rs \
  sentinel/crates/sentineld/src/lib.rs sentinel/crates/sentineld/src/action.rs \
  sentinel/crates/sentineld/src/daemon.rs sentinel/crates/sentineld/src/main.rs
git commit -F - <<'MSG'
feat(sentineld): a guarded run directory on held fds; a quarantine is its record (S5 §2.3, Task 9)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 10: Records and service deadlines in the daemon

**Files:**
- Modify: `sentinel/crates/sentineld/src/daemon.rs` (`service_freeze_timeout_ns`, `record_quarantine`, `forget_quarantine`, `add_quarantine`, `expire_quarantines`; `apply` and `raise_detector`; tests)
- Modify: `sentinel/crates/sentineld/src/varlink.rs` (`handle`, the `Release`/`Kill` success arm), `sentinel/crates/sentineld/src/main.rs` (the `upkeep` thread)

Spec 2.3. Every quarantine gets its `CLOCK_BOOTTIME` freeze time and a record; one holding a service's process gets `frozen_at + service_freeze_timeout` as its deadline; Task 2's `upkeep` thread kills it at the deadline with a `quarantine-expired` alert (high; critical when the kill fails). The upkeep takes the daemon lock through `Handover` (a deadline is something that matters, spec 2.6), unlike the status refresh. `Release` drops the record; `Kill` rewrites it with `killed`. Processes from session scopes stay frozen until an operator acts.

- [x] **Step 1: Write the failing tests**

Add to the `tests` module of `sentinel/crates/sentineld/src/daemon.rs` (after `exec_event`):

```rust
    fn with_run(d: &mut Daemon, dir: &std::path::Path) {
        d.set_run_dir(crate::rundir::RunDir::open(&dir.join("run")).unwrap());
    }

    const SERVICE: &str = "/sys/fs/cgroup/system.slice/foo.service";

    #[test]
    fn a_frozen_service_gets_a_deadline_and_a_record() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        with_run(&mut d, tmp.path());
        k.pid_cgroups.insert(200, SERVICE.to_string());
        k.advance_ms(1_000);
        d.on_event(&exec_event(200), k.as_mut());
        let q = d.quarantines.list()[0].clone();
        assert_eq!(q.frozen_at_ns, 1_000_000_000);
        assert_eq!(q.deadline_ns, Some(31_000_000_000), "1 s + the 30 s default");
        let (records, warnings) = d.run.as_ref().unwrap().records();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(records[&q.alert_id], q);
    }

    #[test]
    fn a_frozen_session_process_gets_no_deadline() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        with_run(&mut d, tmp.path());
        d.on_event(&exec_event(200), k.as_mut());
        let q = d.quarantines.list()[0].clone();
        assert_eq!(q.deadline_ns, None, "session-2.scope is not a service");
        assert!(d.run.as_ref().unwrap().records().0.contains_key(&q.alert_id));
    }

    #[test]
    fn a_quarantine_past_its_deadline_is_killed_once_with_an_alert() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        with_run(&mut d, tmp.path());
        k.pid_cgroups.insert(200, SERVICE.to_string());
        d.on_event(&exec_event(200), k.as_mut());
        let id = d.quarantines.list()[0].alert_id.clone();
        let cgroup = d.quarantines.list()[0].cgroup.clone();

        k.advance_ms(29_999);
        d.expire_quarantines(k.as_mut());
        assert!(!k.killed.contains(&cgroup), "not before the deadline");

        k.advance_ms(1);
        d.expire_quarantines(k.as_mut());
        assert!(k.killed.contains(&cgroup));
        let q = d.quarantines.get(&id).unwrap().clone();
        assert!(q.killed);
        assert_eq!(q.deadline_ns, None);
        assert_eq!(d.run.as_ref().unwrap().records().0[&id], q, "the record says killed");
        let expired: Vec<Alert> = d
            .read_view()
            .alerts
            .into_iter()
            .filter(|a| a.rule == "quarantine-expired")
            .collect();
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].severity, "high");
        assert_eq!(expired[0].outcome, "killed");
        assert_eq!(expired[0].event["quarantine"], id.as_str());

        k.advance_ms(10_000);
        d.expire_quarantines(k.as_mut());
        let again = d
            .read_view()
            .alerts
            .iter()
            .filter(|a| a.rule == "quarantine-expired")
            .count();
        assert_eq!(again, 1, "an expired quarantine is killed once");
    }

    #[test]
    fn a_failed_expiry_kill_is_one_critical_alert() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        k.pid_cgroups.insert(200, SERVICE.to_string());
        d.on_event(&exec_event(200), k.as_mut());
        let id = d.quarantines.list()[0].alert_id.clone();
        k.fail_all_prefixed = Some("cgroup_kill".to_string());
        k.advance_ms(30_000);
        d.expire_quarantines(k.as_mut());
        d.expire_quarantines(k.as_mut());
        let failed: Vec<Alert> = d
            .read_view()
            .alerts
            .into_iter()
            .filter(|a| a.rule == "quarantine-expired")
            .collect();
        assert_eq!(failed.len(), 1, "a failed kill is not retried every tick");
        assert_eq!(failed[0].severity, "critical");
        assert_eq!(failed[0].outcome, "failed");
        let q = d.quarantines.get(&id).unwrap();
        assert!(!q.killed);
        assert_eq!(q.deadline_ns, None);
    }
```

- [x] **Step 2: Run them to verify they fail**

Run: `cd sentinel && cargo test -p sentineld`
Expected: FAIL to compile — ``no method named `expire_quarantines` ``.

- [x] **Step 3: The daemon**

In `sentinel/crates/sentineld/src/daemon.rs`, in `impl Daemon` after `set_run_dir`, add:

```rust
    /// `service_freeze_timeout` in force, in ns (validated at load).
    pub fn service_freeze_timeout_ns(&self) -> u64 {
        sentinel_rules::validate::parse_duration_ms(&self.config.service_freeze_timeout)
            .unwrap_or(30_000)
            * 1_000_000
    }

    /// Write a quarantine's record (S5 §2.3). A failure is logged: the
    /// quarantine itself stands, only a restart would not know it.
    pub fn record_quarantine(&self, q: &action::Quarantine) {
        if let Some(run) = &self.run {
            if let Err(e) = run.save_record(q) {
                eprintln!("sentineld: cannot record quarantine {}: {e}", q.alert_id);
            }
        }
    }

    /// Drop a released quarantine's record.
    pub fn forget_quarantine(&self, id: &str) {
        if let Some(run) = &self.run {
            if let Err(e) = run.remove_record(id) {
                eprintln!("sentineld: cannot drop the record of quarantine {id}: {e}");
            }
        }
    }

    /// Register a new quarantine (S5 §2.3): stamp its freeze time, give it a
    /// deadline when it holds a service's process, and record it.
    fn add_quarantine(&mut self, mut q: action::Quarantine, k: &dyn Kernel) {
        q.frozen_at_ns = k.boottime_ns();
        if !q.killed && q.holds_a_service() {
            q.deadline_ns = Some(q.frozen_at_ns + self.service_freeze_timeout_ns());
        }
        self.record_quarantine(&q);
        self.quarantines.insert(q);
    }

    /// Kill every quarantine past its deadline, with an alert each (S5
    /// §2.3). Called every upkeep tick. The deadline is dropped whatever the
    /// kill did, so a failed kill is one critical alert, not one per tick.
    pub fn expire_quarantines(&mut self, k: &mut dyn Kernel) {
        let now = k.boottime_ns();
        let due: Vec<String> = self
            .quarantines
            .list()
            .into_iter()
            .filter(|q| !q.killed && q.deadline_ns.is_some_and(|d| now >= d))
            .map(|q| q.alert_id.clone())
            .collect();
        for id in due {
            let Some(mut q) = self.quarantines.take(&id) else {
                continue;
            };
            let result = action::kill_quarantine(k, &q);
            q.deadline_ns = None;
            q.killed = result.is_ok();
            let (severity, outcome, message) = match &result {
                Ok(()) => (
                    "high",
                    "killed",
                    format!(
                        "quarantine {id} held a service's process past service_freeze_timeout \
                         ({}): killed",
                        self.config.service_freeze_timeout
                    ),
                ),
                Err(e) => (
                    "critical",
                    "failed",
                    format!(
                        "quarantine {id} is past service_freeze_timeout and could not be \
                         killed: {e}"
                    ),
                ),
            };
            let mut a = self.blank_alert("quarantine-expired", severity, outcome);
            a.ts = Self::format_ts(k.wall_ms());
            a.action = "kill".to_string();
            a.message = message;
            a.event = serde_json::json!({
                "on": "quarantine",
                "quarantine": id,
                "cgroup": q.cgroup,
                "pids": q.pids,
                "timeout": self.config.service_freeze_timeout,
            });
            self.record_quarantine(&q);
            self.quarantines.insert(q);
            self.raise(a);
        }
    }
```

In `apply` and in `raise_detector`, replace `self.quarantines.insert(q);` (inside `if let Some(q) = quarantine { … }`) with `self.add_quarantine(q, k);`.

- [x] **Step 4: `Release` and `Kill` keep the records**

In `sentinel/crates/sentineld/src/varlink.rs` `handle`, in the `"Release" | "Kill"` arm, replace the `Ok(()) => { … }` arm of `match r` with:

```rust
                Ok(()) => {
                    if method == "Kill" {
                        // A killed quarantine stays listed until its cgroup is
                        // gone, so put it back with the flag set, and record
                        // that, so a restart does not freeze it again.
                        let mut q = q;
                        q.killed = true;
                        q.deadline_ns = None;
                        d.record_quarantine(&q);
                        d.quarantines.insert(q);
                    } else {
                        d.forget_quarantine(id);
                    }
                    quarantine_result(Ok(()), id)
                }
```

- [x] **Step 5: The upkeep thread ticks the deadlines**

In `sentinel/crates/sentineld/src/main.rs`, in the `upkeep` thread: add `let handover = handover.clone();` to its clones, and before the status refresh (`if let Ok(mut d) = daemon.try_lock() {`) add:

```rust
                // Quarantine deadlines (S5 §2.3): through the hand-over, so
                // no flood holds one off.
                if let Ok(mut d) = handover.lock(&daemon) {
                    if let Ok(mut k) = kernel.lock() {
                        d.expire_quarantines(k.as_mut());
                    }
                }
```

After `daemon.set_run_dir(run);` nothing else changes here (adoption is Task 11).

- [x] **Step 6: Run the tests, the gates and commit**

Run: `cd sentinel && cargo test -p sentineld`
Expected: PASS, the four new tests included.

Run the gates. Expected: PASS, `46/46 scenarios passed` (`freeze` and `quarantine` release their quarantines; their records come and go).

```bash
git add sentinel/crates/sentineld/src/daemon.rs sentinel/crates/sentineld/src/varlink.rs \
  sentinel/crates/sentineld/src/main.rs
git commit -F - <<'MSG'
feat(sentineld): quarantine records and service_freeze_timeout deadlines (S5 §2.3, Task 10)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 11: A restart adopts the quarantines — `quarantine_adopt`

**Files:**
- Create: `sentinel/tests/vm/scenarios/quarantine_adopt.sh`
- Modify: `sentinel/crates/sentineld/src/daemon.rs` (`adopt_quarantines`, tests), `sentinel/crates/sentineld/src/action.rs` (`release`, a test), `sentinel/crates/sentineld/src/main.rs` (after `set_run_dir`), `sentinel/tests/vm/README.md`

Spec 2.3. At start the daemon lists `aios-sentinel.slice/q-*`: a cgroup with a record is adopted as recorded, deadline included; one without a record gets `now + service_freeze_timeout` and a critical `quarantine-orphan` alert; each is frozen and mapped in `QUARANTINE` again (both idempotent) unless it was killed; records whose cgroup is gone are dropped. A record-less quarantine knows no origin cgroups, so `Release` refuses it before changing anything (a thaw would leave its processes running inside the quarantine slice); `Kill` or the deadline ends it. Adoption runs on every start (a first start after the pins were lost finds a fresh, empty `QUARANTINE` map and must re-map).

- [x] **Step 1: Write the failing scenario**

Create `sentinel/tests/vm/scenarios/quarantine_adopt.sh`:

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §2.3: quarantines survive a restart. A
# process from a service is frozen and gets a record with a deadline; the
# daemon is SIGKILLed; a frozen q-* cgroup nobody recorded is added; the
# next daemon adopts both -- the first from its record, the orphan with a
# fresh deadline and a critical quarantine-orphan alert -- and kills each at
# its deadline (quarantine-expired). The old daemon kept quarantines in
# memory only: the next one knew nothing of them, and a frozen service
# stalled whatever waited on it.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/qa
CLI="./target/debug/sentinel --socket $D/sock"
SLICE=/sys/fs/cgroup/aios-sentinel.slice
mkdir -p $D/rules $D/alerts
cat >$D/rules/freeze.toml <<'TOML'
[[rule]]
id       = "freeze-marker"
desc     = "Freeze anything exec'ing the marker binary"
on       = "exec"
severity = "high"
action   = "freeze"
match    = { exe = ["/tmp/qa/marker"] }
TOML
cp /bin/sleep $D/marker
# The restart lands well inside lockdown_after; the deadlines are short.
printf 'lockdown_after = "30s"\nservice_freeze_timeout = "15s"\n' >$D/sentinel.toml

start() { # start N: --no-selfguard, so the scenario may SIGKILL it
    ./target/debug/sentineld --no-selfguard --config $D/sentinel.toml --rules $D/rules \
        --alerts $D/alerts --socket $D/sock --state $D/state >"$D/out$1" 2>"$D/err$1" &
    DAEMON=$!
    wait_ready "$D/err$1"
}
dead() { # dead PID: gone, or a zombie
    s=$(awk '{print $3}' "/proc/$1/stat" 2>/dev/null) || return 0
    [ -z "$s" ] || [ "$s" = Z ]
}

start 1
# A process from a service. The VM has no systemd: make the .service cgroup.
mkdir -p /sys/fs/cgroup/qa-victim.service
sh -c 'echo $$ >/sys/fs/cgroup/qa-victim.service/cgroup.procs; exec /tmp/qa/marker 300' &
VICTIM=$!
i=0
until timeout 20 $CLI quarantine list 2>/dev/null | grep -qF "root pid"; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: nothing quarantined"; cat $D/err1; exit 1; }
    sleep 0.2
done
QID=$(timeout 20 $CLI quarantine list | awk '{print $1; exit}')
echo "quarantine $QID"
REC=/run/aios-sentinel/quarantine/$QID.json
[ -f "$REC" ] || { echo "ASSERT FAIL: no record $REC"; ls -la /run/aios-sentinel/quarantine; exit 1; }
cat "$REC"; echo
grep -q '"deadlineNs":[0-9]' "$REC" || { echo "ASSERT FAIL: a service's quarantine has no deadline"; exit 1; }
grep -qF 'qa-victim.service' "$REC" || { echo "ASSERT FAIL: the record lacks the origin cgroup"; exit 1; }

# A frozen q-* cgroup nobody recorded.
mkdir $SLICE/q-orphan
sh -c 'echo $$ >'"$SLICE"'/q-orphan/cgroup.procs; exec sleep 300' &
ORPHAN=$!
i=0
until grep -qx "$ORPHAN" $SLICE/q-orphan/cgroup.procs; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: the orphan never joined its cgroup"; exit 1; }
    sleep 0.1
done
echo 1 >$SLICE/q-orphan/cgroup.freeze

# The first daemon dies without a word.
kill -9 "$DAEMON"
wait "$DAEMON" || true

start 2
cat $D/err2
assert_contains $D/err2 "adopted quarantine $QID"
assert_contains $D/err2 "adopted quarantine orphan"
timeout 20 $CLI quarantine list >$D/list2 2>&1
cat $D/list2
assert_contains $D/list2 "$QID"
assert_contains $D/list2 "orphan"
grep -qx 1 "$SLICE/q-$QID/cgroup.freeze" || { echo "ASSERT FAIL: the adopted quarantine is not frozen"; exit 1; }
dead "$VICTIM" && { echo "ASSERT FAIL: the victim died before its deadline"; exit 1; }

# The deadlines: the recorded one (15 s after the freeze), the orphan's
# (15 s after the restart).
i=0
until dead "$VICTIM" && dead "$ORPHAN"; do
    i=$((i + 1))
    [ "$i" -le 150 ] || { echo "ASSERT FAIL: a deadline did not kill its quarantine"; cat $D/err2; exit 1; }
    sleep 0.2
done
echo "both quarantines were killed at their deadlines"
timeout 20 $CLI alerts --json >$D/alerts.json 2>&1
n=$(grep -c '"rule": "quarantine-expired"' $D/alerts.json || true)
[ "$n" -eq 2 ] || { echo "ASSERT FAIL: $n quarantine-expired alerts, want 2"; exit 1; }
# The restart came back inside lockdown_after: no gap, but still news.
if grep -qF '"rule": "lockdown-gap"' $D/alerts.json; then
    echo "ASSERT FAIL: a quick restart reported a lockdown gap"; exit 1
fi
expect_criticals $D/alerts.json "quarantine-orphan 1" "unclean-restart 1" "unguarded-start 2"
echo "quarantine_adopt: PASS"
```

Run: `cd sentinel && cargo run -q -p xtask -- vmtest quarantine_adopt`
Expected: FAIL with `ASSERT FAIL: 'adopted quarantine <QID>' not in /tmp/qa/err2` (Task 10 records; nothing adopts yet).

- [x] **Step 2: Write the failing unit tests**

Add to the `tests` module of `sentinel/crates/sentineld/src/daemon.rs`:

```rust
    #[test]
    fn a_restart_adopts_a_recorded_quarantine_with_its_deadline() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d1, mut k) = daemon(tmp.path());
        with_run(&mut d1, tmp.path());
        k.pid_cgroups.insert(200, SERVICE.to_string());
        d1.on_event(&exec_event(200), k.as_mut());
        let q = d1.quarantines.list()[0].clone();
        drop(d1);

        // The next instance: the same kernel and run directory, its own store.
        let tmp2 = tempfile::tempdir().unwrap();
        let (mut d2, _unused) = daemon(tmp2.path());
        with_run(&mut d2, tmp.path());
        k.calls.clear();
        k.advance_ms(3_000);
        assert_eq!(d2.adopt_quarantines(k.as_mut()), 1);
        let got = d2.quarantines.get(&q.alert_id).expect("adopted");
        assert_eq!(got.deadline_ns, q.deadline_ns, "the deadline is kept, not restarted");
        assert_eq!(got.original, q.original);
        assert!(k.calls.contains(&format!("cgroup_freeze {} on", q.cgroup)), "{:?}", k.calls);
        assert!(k.calls.contains(&format!("quarantine_add {}", q.cgroup_id)), "{:?}", k.calls);
        assert!(!d2.read_view().alerts.iter().any(|a| a.rule == "quarantine-orphan"));
    }

    #[test]
    fn a_quarantine_cgroup_without_a_record_is_adopted_with_a_fresh_deadline() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        with_run(&mut d, tmp.path());
        let slice = crate::action::QUARANTINE_SLICE;
        let cg = format!("{slice}/q-ORPHAN");
        k.cgroup_create(&cg).unwrap();
        k.cgroup_pids.insert(cg.clone(), vec![300, 301]);
        k.cgroup_create(&format!("{slice}/not-a-quarantine")).unwrap();
        k.advance_ms(5_000);
        assert_eq!(d.adopt_quarantines(k.as_mut()), 1);
        let q = d.quarantines.get("ORPHAN").expect("adopted").clone();
        assert_eq!(q.pids, vec![300, 301]);
        assert_eq!(q.root_pid, 300);
        assert_eq!(q.deadline_ns, Some(35_000_000_000), "now + 30 s");
        assert!(q.original.is_empty());
        let alerts = d.read_view().alerts;
        let a = alerts
            .iter()
            .find(|a| a.rule == "quarantine-orphan")
            .expect("an orphan is news");
        assert_eq!(a.severity, "critical");
        assert_eq!(
            d.run.as_ref().unwrap().records().0["ORPHAN"],
            q,
            "and now it has a record"
        );
    }

    #[test]
    fn a_record_whose_cgroup_is_gone_is_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        with_run(&mut d, tmp.path());
        k.pid_cgroups.insert(200, SERVICE.to_string());
        d.on_event(&exec_event(200), k.as_mut());
        let q = d.quarantines.list()[0].clone();
        k.cgroup_remove(&q.cgroup).unwrap();
        let tmp2 = tempfile::tempdir().unwrap();
        let (mut d2, _unused) = daemon(tmp2.path());
        with_run(&mut d2, tmp.path());
        assert_eq!(d2.adopt_quarantines(k.as_mut()), 0);
        assert!(d2.run.as_ref().unwrap().records().0.is_empty());
    }

    #[test]
    fn an_adopted_killed_quarantine_is_not_frozen_again() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        with_run(&mut d, tmp.path());
        k.pid_cgroups.insert(200, SERVICE.to_string());
        d.on_event(&exec_event(200), k.as_mut());
        k.advance_ms(30_000);
        d.expire_quarantines(k.as_mut());
        let q = d.quarantines.list()[0].clone();
        assert!(q.killed);
        let tmp2 = tempfile::tempdir().unwrap();
        let (mut d2, _unused) = daemon(tmp2.path());
        with_run(&mut d2, tmp.path());
        k.calls.clear();
        assert_eq!(d2.adopt_quarantines(k.as_mut()), 1);
        assert!(d2.quarantines.get(&q.alert_id).unwrap().killed);
        assert!(!k.calls.iter().any(|c| c.starts_with("cgroup_freeze")), "{:?}", k.calls);
    }
```

Add to the `tests` module of `sentinel/crates/sentineld/src/action.rs`:

```rust
    #[test]
    fn a_quarantine_without_origins_is_not_released() {
        let mut k = FakeKernel::default();
        let q = Quarantine {
            alert_id: "O".to_string(),
            cgroup: format!("{QUARANTINE_SLICE}/q-O"),
            cgroup_id: 9,
            pids: vec![300],
            original: HashMap::new(),
            root_pid: 300,
            killed: false,
            frozen_at_ns: 0,
            deadline_ns: Some(1),
        };
        let e = release(&mut k, &q).unwrap_err();
        assert!(e.to_string().contains("without a record"), "{e}");
        assert!(k.calls.is_empty(), "nothing was thawed or moved: {:?}", k.calls);
    }
```

Run: `cd sentinel && cargo test -p sentineld`
Expected: FAIL to compile — ``no method named `adopt_quarantines` ``; once that exists, `a_quarantine_without_origins_is_not_released` fails (release thaws first).

- [x] **Step 3: Implement adoption**

In `sentinel/crates/sentineld/src/daemon.rs`, add after `expire_quarantines`:

```rust
    /// Take over the quarantines a previous instance of this boot left (S5
    /// §2.3): every `aios-sentinel.slice/q-*` cgroup, from its record when
    /// there is one, deadline included. A cgroup without a record gets a
    /// deadline of now + `service_freeze_timeout` and a critical alert. Each
    /// is frozen and mapped again (both idempotent) unless it was killed.
    /// Records whose cgroup is gone are dropped. Returns how many it adopted.
    pub fn adopt_quarantines(&mut self, k: &mut dyn Kernel) -> usize {
        let (mut records, warnings) = match self.run.as_ref() {
            Some(run) => run.records(),
            None => return 0,
        };
        for w in warnings {
            eprintln!("sentineld: ignoring quarantine record {w}");
        }
        let names = k
            .cgroup_children(action::QUARANTINE_SLICE)
            .unwrap_or_default();
        let now = k.boottime_ns();
        let timeout = self.service_freeze_timeout_ns();
        let mut adopted = 0;
        for name in names {
            let Some(id) = name.strip_prefix("q-") else {
                continue;
            };
            if self.quarantines.get(id).is_some() {
                continue;
            }
            let cgroup = format!("{}/{name}", action::QUARANTINE_SLICE);
            let cgroup_id = match k.cgroup_id(&cgroup) {
                Ok(i) => i,
                Err(e) => {
                    eprintln!("sentineld: cannot adopt {cgroup}: {e}");
                    continue;
                }
            };
            let pids = k.cgroup_procs(&cgroup).unwrap_or_default();
            let (mut q, orphan) = match records.remove(id) {
                Some(q) => (q, false),
                None => (
                    action::Quarantine {
                        alert_id: id.to_string(),
                        cgroup: cgroup.clone(),
                        cgroup_id,
                        pids: pids.clone(),
                        original: std::collections::HashMap::new(),
                        root_pid: pids.first().copied().unwrap_or(0),
                        killed: false,
                        frozen_at_ns: now,
                        deadline_ns: Some(now + timeout),
                    },
                    true,
                ),
            };
            // The cgroup is the truth: one made again under the same name
            // has a new id.
            q.cgroup = cgroup;
            q.cgroup_id = cgroup_id;
            if !q.killed {
                if let Err(e) = k.cgroup_freeze(&q.cgroup, true) {
                    eprintln!("sentineld: adopting quarantine {id}: {e}");
                }
                if let Err(e) = k.quarantine_add(q.cgroup_id) {
                    eprintln!("sentineld: adopting quarantine {id}: {e}");
                }
            }
            eprintln!(
                "sentineld: adopted quarantine {id} ({} pid(s){})",
                pids.len(),
                match q.deadline_ns {
                    Some(d) if !q.killed =>
                        format!(", killed in {} s", d.saturating_sub(now) / 1_000_000_000),
                    _ => String::new(),
                }
            );
            if orphan {
                let mut a = self.blank_alert("quarantine-orphan", "critical", "frozen");
                a.ts = Self::format_ts(k.wall_ms());
                a.message = format!(
                    "quarantine cgroup {} had no record: adopted, and killed in {} unless \
                     released",
                    q.cgroup, self.config.service_freeze_timeout
                );
                a.event = serde_json::json!({
                    "on": "quarantine",
                    "quarantine": id,
                    "cgroup": q.cgroup,
                    "pids": q.pids,
                });
                self.raise(a);
            }
            self.record_quarantine(&q);
            self.quarantines.insert(q);
            adopted += 1;
        }
        for id in records.keys() {
            self.forget_quarantine(id);
        }
        adopted
    }
```

In `sentinel/crates/sentineld/src/action.rs`, insert at the top of the body of `release` (before `k.quarantine_remove(q.cgroup_id)?;`):

```rust
    // A quarantine adopted without a record (S5 §2.3) does not know where its
    // processes came from: thawing them would leave them running inside the
    // quarantine slice. Refuse before changing anything.
    if q.original.is_empty() && !q.pids.is_empty() {
        return Err(KernelError(format!(
            "quarantine {} was adopted without a record of where its processes came from: \
             kill it, or let its deadline pass",
            q.alert_id
        )));
    }
```

In `sentinel/crates/sentineld/src/main.rs`, after `daemon.set_run_dir(run);` add:

```rust
    // Quarantines a previous instance of this boot left behind (S5 §2.3).
    // Before any thread exists: nothing else holds the kernel yet.
    {
        let mut k = kernel
            .lock()
            .map_err(|_| anyhow::anyhow!("the kernel handle is poisoned"))?;
        let n = daemon.adopt_quarantines(k.as_mut());
        if n > 0 {
            eprintln!("sentineld: adopted {n} quarantine(s)");
        }
    }
```

- [x] **Step 4: Run the tests, the scenario and the suite**

Run: `cd sentinel && cargo test -p sentineld`
Expected: PASS, the five new tests included.

Run: `cd sentinel && cargo run -q -p xtask -- vmtest quarantine_adopt`
Expected: PASS — `adopted quarantine <QID> (1 pid(s), killed in 1x s)` and `adopted quarantine orphan (1 pid(s), killed in 15 s)` in `err2`, `both quarantines were killed at their deadlines`, `critical alerts: quarantine-orphan 1 unclean-restart 1 unguarded-start 2 `, `quarantine_adopt: PASS`.

Run: `cd sentinel && cargo run -q -p xtask -- vmtest all`
Expected: `47/47 scenarios passed`.

- [x] **Step 5: README, gates and commit**

Add to `sentinel/tests/vm/README.md`'s table, after `quarantine`:

```markdown
| `quarantine_adopt` | A frozen service process gets a record with a deadline in `/run/aios-sentinel/quarantine`; after a SIGKILL the next daemon adopts it from the record and a record-less `q-*` cgroup with a fresh deadline (critical `quarantine-orphan`), and kills both at their deadlines (`quarantine-expired`). The restart, inside `lockdown_after`, raises `unclean-restart` and no `lockdown-gap`. |
```

Run the gates. Expected: PASS, `47/47 scenarios passed`.

```bash
git add sentinel/crates/sentineld/src/daemon.rs sentinel/crates/sentineld/src/action.rs \
  sentinel/crates/sentineld/src/main.rs sentinel/tests/vm/scenarios/quarantine_adopt.sh \
  sentinel/tests/vm/README.md
git commit -F - <<'MSG'
feat(sentineld): a restart adopts every q-* quarantine; orphans get a deadline (S5 §2.3, Task 11)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---
## Task 12: `LOADER_GEN` — revoking a loader revokes the marks it already gave

**Files:**
- Modify: `sentinel/crates/sentinel-common/src/wire.rs` (after `MARK_LOADER`; tests)
- Modify: `sentinel/crates/sentinel-ebpf/src/maps.rs` (`LOADER_GEN`), `sentinel/crates/sentinel-ebpf/src/guard.rs` (imports, `loader_gen`, `current_is_loader`, `marks_for`, the three loader checks)
- Modify: `sentinel/crates/sentineld/src/kernel.rs` (`revoke_loaders`, `FakeKernel`, a test), `sentinel/crates/sentineld/src/loader.rs` (`MAP_NAMES` 26, `remove_loaders_not_in`, `bump_loader_gen`, `reseed_loaders`, `impl Kernel`, the map-count test)
- Modify: `sentinel/crates/ebpf-loadtest/src/main.rs` (`MAP_NAMES` 26)

Spec 2.4, the `bpf_loaders` row: entries removed apply now, and a `LOADER_GEN` counter revokes existing loader marks. §1.3's loader mark is set at exec commit and copied to every child, so removing a path from `BPF_LOADERS` stops new execs only. `TRUST` stays a `u32`: bits 0–7 are the marks, bits 8–31 of a loader mark the `LOADER_GEN` value it was made under, and the three places that read the mark (`bpf_refusal`, `guard_prog_load`, `guard_bpf_prog`) count it only while `LOADER_GEN[0]` still holds that value. The daemon removes the entries first and bumps second; `exec_commit` reads the generation first and the list second, so a mark made from a list that still held a removed loader carries the generation the bump invalidates. A bump invalidates every loader mark, also those of loaders that stay listed: they count again after their next exec. `reseed_loaders` (every start) bumps too when it dropped an entry. The VM proof — a loader process running when it is removed — is in `live_config` (Task 13), since only `LoadGeneration` triggers it.

**Risky steps:** the ordering argument needs the two loads in `marks_for` to stay in program order: x86 (the only target, §1.8) keeps loads in order and the BPF JIT emits them as written; record it in §2.8 next to §1.8's "no store barrier precedes the flip". A loader mark from before the bump that a task carried across `fork` is invalidated with it (the bits ride along in `task_alloc`'s copy).

- [x] **Step 1: Write the failing tests**

Append to the `tests` module of `sentinel/crates/sentinel-common/src/wire.rs`:

```rust
    #[test]
    fn a_loader_mark_counts_only_under_its_own_generation() {
        let m = loader_mark(7);
        assert_ne!(m & MARK_LOADER, 0);
        assert_eq!(m & MARK_DAEMON, 0);
        assert!(loader_mark_counts(m, 7));
        assert!(!loader_mark_counts(m, 8));
        assert!(loader_mark_counts(loader_mark(0), 0));
        assert!(!loader_mark_counts(MARK_DAEMON, 0), "no loader bit, no loader");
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
```

Append to the `tests` module of `sentinel/crates/sentineld/src/kernel.rs`:

```rust
    #[test]
    fn revoking_loaders_keeps_the_list_and_bumps_the_generation() {
        use std::path::PathBuf;
        let mut k = FakeKernel::default();
        k.loaders = vec![PathBuf::from("/usr/bin/a"), PathBuf::from("/usr/bin/b")];
        k.revoke_loaders(&[PathBuf::from("/usr/bin/a")]).unwrap();
        assert_eq!(k.loaders, vec![PathBuf::from("/usr/bin/a")]);
        assert_eq!(k.loader_gen, 1);
        assert_eq!(k.calls, vec!["revoke_loaders /usr/bin/a".to_string()]);
        k.revoke_loaders(&[]).unwrap();
        assert!(k.loaders.is_empty());
        assert_eq!(k.loader_gen, 2);
    }
```

In the `tests` module of `sentinel/crates/sentineld/src/loader.rs`, in `the_trust_maps_and_links_are_pinned`, replace `assert_eq!(MAP_NAMES.len(), 25);` with:

```rust
        assert!(MAP_NAMES.contains(&"LOADER_GEN"));
        assert_eq!(MAP_NAMES.len(), 26);
```

- [x] **Step 2: Run them to verify they fail**

Run: `cd sentinel && cargo test -p sentinel-common -p sentineld`
Expected: FAIL to compile — ``cannot find function `loader_mark` ``, ``no method named `revoke_loaders` ``, ``no field `loaders` ``; and `the_trust_maps_and_links_are_pinned` would fail on the count.

- [x] **Step 3: The shared encoding**

In `sentinel/crates/sentinel-common/src/wire.rs`, after `pub const MARK_LOADER: u32 = 1 << 1;` add:

```rust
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
```

- [x] **Step 4: The kernel side**

In `sentinel/crates/sentinel-ebpf/src/maps.rs`, append:

```rust
/// The generation of loader marks (S5 §2.4): `exec_commit` folds it into a
/// loader mark, the loader checks count a mark only under the same value,
/// and the daemon bumps it when a loader is removed.
#[map]
pub static LOADER_GEN: Array<u32> = Array::with_max_entries(1, 0);
```

In `sentinel/crates/sentinel-ebpf/src/guard.rs`:

- In the `crate::maps` import, add `LOADER_GEN,` after `GUARDED_SYSFILES,`.
- In the `sentinel_common::wire` import, replace `MARK_DAEMON, MARK_LOADER,` with `MARK_DAEMON,`, and add `loader_mark, loader_mark_counts,` after `is_err_ptr,`.
- Replace `marks_for` (from its doc comment `/// The TRUST marks an executable earns:` through its closing brace) with:

```rust
/// The generation loader marks are made under (S5 §2.4).
#[inline(always)]
pub fn loader_gen() -> u32 {
    LOADER_GEN.get(0).copied().unwrap_or(0)
}

/// The current task holds a loader mark that still counts: made under the
/// `LOADER_GEN` in force (S5 §1.3, §2.4).
#[inline(always)]
pub fn current_is_loader() -> bool {
    loader_mark_counts(current_marks(), loader_gen())
}

/// The TRUST marks an executable earns: `MARK_DAEMON` for the recorded
/// `SENTINEL_EXE` (S5 §1.1), a loader mark for a `bpf_loaders` entry (§1.3)
/// carrying the `LOADER_GEN` it was made under (§2.4). `exec_commit` asks
/// only for an exec nobody else drives, so the loader mark is withheld from
/// a traced, fs-sharing or seccomp'd exec exactly as the daemon's is (plan
/// amendment 7). The generation is read before the list: the daemon removes
/// a loader and then bumps the generation, so a mark made from a list that
/// still held a removed loader carries the generation the bump invalidates.
fn marks_for(id: &FileId) -> u32 {
    let gen = loader_gen();
    let mut m = 0;
    if let Some(exe) = SENTINEL_EXE.get(0) {
        if exe.is_set() && exe == id {
            m |= MARK_DAEMON;
        }
    }
    if unsafe { BPF_LOADERS.get(id) }.is_some() {
        m |= loader_mark(gen);
    }
    m
}
```

- In `bpf_refusal`, replace `&& !(current_marks() & MARK_LOADER != 0 && loader_prog_type(prog_type)) =>` with `&& !(current_is_loader() && loader_prog_type(prog_type)) =>`.
- In `guard_prog_load`, replace `current_marks() & MARK_LOADER != 0 && loader_prog_type(prog_type),` with `current_is_loader() && loader_prog_type(prog_type),`.
- In `guard_bpf_prog`, replace `let loader = current_marks() & MARK_LOADER != 0;` with `let loader = current_is_loader();`.

Then `grep -n 'MARK_LOADER' crates/sentinel-ebpf/src/*.rs` prints only the two doc-comment mentions in `maps.rs`.

- [x] **Step 5: The user side**

In `sentinel/crates/sentineld/src/kernel.rs`, add to `pub trait Kernel`, after `fn cgroup_id`:

```rust
    /// Keep only these `bpf_loaders` in `BPF_LOADERS` and bump `LOADER_GEN`,
    /// so every loader mark already given stops counting (S5 §2.4). Called
    /// only when the list shrank.
    fn revoke_loaders(&mut self, keep: &[std::path::PathBuf]) -> Result<(), KernelError>;
```

add to `pub struct FakeKernel`, after `pub cgroup_pids: HashMap<String, Vec<u32>>,`:

```rust
    /// The loader list after the last `revoke_loaders`, and the generation.
    pub loaders: Vec<std::path::PathBuf>,
    pub loader_gen: u32,
```

and to `impl Kernel for FakeKernel`, after `fn cgroup_id`:

```rust
    fn revoke_loaders(&mut self, keep: &[std::path::PathBuf]) -> Result<(), KernelError> {
        self.record(format!(
            "revoke_loaders {}",
            keep.iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(",")
        ))?;
        self.loaders = keep.to_vec();
        self.loader_gen = sentinel_common::wire::next_loader_gen(self.loader_gen);
        Ok(())
    }
```

In `sentinel/crates/sentineld/src/loader.rs`: `MAP_NAMES` becomes `[&str; 26]` with `"LOADER_GEN",` appended after `"CGROUP_MOVE",`. Replace `reseed_loaders` (from `fn reseed_loaders` through its closing brace; keep its doc comment, adding the sentence `A start that drops an entry bumps LOADER_GEN (S5 §2.4).`) with:

```rust
fn reseed_loaders(bpf: &mut aya::Ebpf, loaders: &[PathBuf]) -> Result<(), KernelError> {
    let mut ids = Vec::with_capacity(loaders.len());
    for p in loaders {
        match sentinel_sys::fileid::of_path(p) {
            Ok(id) => {
                if sentinel_sys::fileid::on_overlayfs(p).unwrap_or(false) {
                    eprintln!(
                        "sentineld: warning: bpf loader {} is on overlayfs: no exec of it earns \
                         the loader mark",
                        p.display()
                    );
                }
                eprintln!("sentineld: bpf loader {} ({id:?})", p.display());
                ids.push(id);
            }
            Err(e) => eprintln!("sentineld: bpf loader {} skipped: {e}", p.display()),
        }
    }
    let removed = remove_loaders_not_in(bpf, &ids)?;
    {
        let mut m = hash_map::<PodFileId, u8>(bpf, "BPF_LOADERS")?;
        for id in &ids {
            m.insert(&PodFileId(*id), &1u8, 0)
                .map_err(|e| KernelError(format!("BPF_LOADERS: {}", chain(&e))))?;
        }
    }
    if removed > 0 {
        let gen = bump_loader_gen(bpf)?;
        eprintln!("sentineld: {removed} bpf loader(s) dropped; LOADER_GEN {gen}");
    }
    Ok(())
}

/// Remove every `BPF_LOADERS` entry whose identity is not in `keep`;
/// returns how many went. First of the two steps of a revocation (S5 §2.4).
fn remove_loaders_not_in(
    bpf: &mut aya::Ebpf,
    keep: &[sentinel_common::wire::FileId],
) -> Result<usize, KernelError> {
    let mut m = hash_map::<PodFileId, u8>(bpf, "BPF_LOADERS")?;
    let stale: Vec<PodFileId> = m
        .keys()
        .filter_map(Result::ok)
        .filter(|k| !keep.contains(&k.0))
        .collect();
    for k in &stale {
        m.remove(k)
            .map_err(|e| KernelError(format!("BPF_LOADERS: clear: {}", chain(&e))))?;
    }
    Ok(stale.len())
}

/// Bump `LOADER_GEN`, the second step (S5 §2.4): every loader mark made
/// before stops counting. Returns the new generation.
fn bump_loader_gen(bpf: &mut aya::Ebpf) -> Result<u32, KernelError> {
    let mut a = array::<u32>(bpf, "LOADER_GEN")?;
    let cur = a
        .get(&0, 0)
        .map_err(|e| KernelError(format!("LOADER_GEN: {e}")))?;
    let next = sentinel_common::wire::next_loader_gen(cur);
    a.set(0, next, 0)
        .map_err(|e| KernelError(format!("LOADER_GEN: {e}")))?;
    Ok(next)
}
```

and to `impl Kernel for RealKernel`, after `fn cgroup_id`:

```rust
    fn revoke_loaders(&mut self, keep: &[PathBuf]) -> Result<(), KernelError> {
        // Identified now; a path that no longer identifies counts as removed.
        let ids: Vec<sentinel_common::wire::FileId> = keep
            .iter()
            .filter_map(|p| sentinel_sys::fileid::of_path(p).ok())
            .collect();
        let removed = remove_loaders_not_in(&mut self.bpf, &ids)?;
        let gen = bump_loader_gen(&mut self.bpf)?;
        eprintln!("sentineld: bpf loaders now {keep:?} ({removed} removed); LOADER_GEN {gen}");
        Ok(())
    }
```

(`self.bpf` holds the live maps on both start paths: a restart loads the object onto the pins.)

In `sentinel/crates/ebpf-loadtest/src/main.rs`, `MAP_NAMES` becomes `[&str; 26]` with `"LOADER_GEN",` appended after `"CGROUP_MOVE",`.

- [x] **Step 6: Run the tests, the suites, and commit**

Run: `cd sentinel && cargo test -p sentinel-common -p sentineld`
Expected: PASS.

Run the gates. Expected: PASS; `47/47 scenarios passed` — `maps` finds `LOADER_GEN`, `bpf_loaders` still passes (generation 0 throughout: nothing bumps it).

```bash
git add sentinel/crates/sentinel-common/src/wire.rs sentinel/crates/sentinel-ebpf/src/maps.rs \
  sentinel/crates/sentinel-ebpf/src/guard.rs sentinel/crates/sentineld/src/kernel.rs \
  sentinel/crates/sentineld/src/loader.rs sentinel/crates/ebpf-loadtest/src/main.rs
git commit -F - <<'MSG'
feat(sentinel): LOADER_GEN rides in the loader mark; revoking a loader revokes its marks (S5 §2.4, Task 12)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 13: Live config only tightens — one wording, applied at once — `live_config`

**Files:**
- Modify: `sentinel/crates/sentinel-rules/src/diff.rs` (`Applies`, `ConfigChange`, `diff_config`, `config_summary`), `sentinel/crates/sentinel-rules/src/config.rs` (`tighten`)
- Test: `sentinel/crates/sentinel-rules/tests/diff.rs`, `sentinel/crates/sentinel-rules/tests/config.rs`
- Modify: `aios-cli/crates/aios-plan/src/plan.rs` (`sentinel_config_summary`), test `aios-cli/crates/aios-plan/tests/plan.rs`
- Modify: `sentinel/crates/sentineld/src/kernel.rs` (`MIN_LOCKDOWN_AFTER_NS`, `set_lockdown_after`, `#[cfg(test)] recorded`, `FakeKernel`), `sentinel/crates/sentineld/src/loader.rs` (`set_lockdown_after`)
- Modify: `sentinel/crates/sentineld/src/engine.rs` (`Policy::with_never_act_on`, a test), `sentinel/crates/sentineld/src/daemon.rs` (field `lockdown_after_ns`, `config_latest` doc, `load_generation`, `apply_config`, `pull_in_deadlines`, `live_config_failed`, tests), `sentinel/crates/sentineld/src/main.rs` (the upkeep's `lockdown_after_ns`)
- Modify: `sentinel/crates/sentinel/src/main.rs` (the `--config` help)
- Modify: `sentinel/tests/vm/payloads/bpf_ops.c` (`after FILE OP…`); Create: `sentinel/tests/vm/scenarios/live_config.sh`; Modify: `sentinel/tests/vm/README.md`

Spec 2.4, the table and its wording. `tighten(enforced, new)` is what may apply now: the shorter `lockdown_after` (written to `CONFIG`, never below 1 s) and `service_freeze_timeout`, and the `never_act_on`/`bpf_loaders` entries `new` still lists; everything else keeps its enforced value until a reboot. `diff_config` tags each line `Now` or `AfterReboot` by the same rule, and `config_summary` is the one wording `aios plan` and `LoadGeneration` share. The daemon applies the tightened config before it swaps the rules: `set_lockdown_after`, `revoke_loaders` (Task 12), a rebuilt `Policy`, deadlines pulled in. It words against `config_latest` and tightens against `config` (what it enforces, never looser than `config_latest`), so a `(now)` line after a deferred increase can leave the enforced value where it is — already at least as strict as the line says. A failed kernel write refuses the load with the rules untouched and raises a critical `live-config-failed`; what was applied before the failure is stricter and stays. Task 14 makes the result survive a restart.

**Risky steps:** the `lockdown_after` write is a read-modify-write of `CONFIG` by the daemon; nothing else writes `CONFIG` while it runs (the single-instance lock, §1.1), so it cannot race. A lowered `lockdown_after` takes effect at the next hook: if the daemon's last beat is already older than the new value (it cannot be: beats are 500 ms apart and the floor is 1 s), the lockdown would arm at once.

- [x] **Step 1: Write the failing tests**

In `sentinel/crates/sentinel-rules/tests/diff.rs`, change the import to `use sentinel_rules::diff::{config_summary, diff_config, diff_rules, Applies};`, and replace `config_change_is_reported` and `a_changed_service_freeze_timeout_is_reported` (Task 7) with:

```rust
#[test]
fn config_change_is_reported() {
    let old = SentinelConfig::default();
    let new = SentinelConfig {
        lockdown_after: "10s".into(),
        ..SentinelConfig::default()
    };
    assert_eq!(
        config_summary(&old, &new),
        ["[sentinel] lockdown_after 5s → 10s (after reboot)"]
    );
    assert!(config_summary(&old, &old).is_empty());
}

#[test]
fn a_changed_service_freeze_timeout_is_reported() {
    let old = SentinelConfig::default();
    let new = SentinelConfig {
        service_freeze_timeout: "1m".into(),
        ..SentinelConfig::default()
    };
    assert_eq!(
        config_summary(&old, &new),
        ["[sentinel] service_freeze_timeout 30s → 1m (after reboot)"]
    );
}

#[test]
fn only_what_tightens_applies_now() {
    let old = SentinelConfig {
        lockdown_after: "10s".into(),
        never_act_on: vec!["a.service".into(), "b.service".into()],
        bpf_loaders: vec!["/usr/bin/x".into()],
        service_freeze_timeout: "1m".into(),
        ..Default::default()
    };
    let new = SentinelConfig {
        lockdown_after: "5s".into(),
        never_act_on: vec!["b.service".into(), "c.service".into()],
        bpf_loaders: vec!["/usr/bin/y".into()],
        service_freeze_timeout: "20s".into(),
        storm_brake: 9,
        ..Default::default()
    };
    assert_eq!(
        config_summary(&old, &new),
        [
            "[sentinel] lockdown_after 10s → 5s (now)",
            "[sentinel] storm_brake 5 → 9 (after reboot)",
            "[sentinel] never_act_on removes \"a.service\" (now)",
            "[sentinel] never_act_on adds \"c.service\" (after reboot)",
            "[sentinel] bpf_loaders removes \"/usr/bin/x\" (now)",
            "[sentinel] bpf_loaders adds \"/usr/bin/y\" (after reboot)",
            "[sentinel] service_freeze_timeout 1m → 20s (now)",
        ]
    );
    assert_eq!(
        config_summary(&new, &old),
        [
            "[sentinel] lockdown_after 5s → 10s (after reboot)",
            "[sentinel] storm_brake 9 → 5 (after reboot)",
            "[sentinel] never_act_on removes \"c.service\" (now)",
            "[sentinel] never_act_on adds \"a.service\" (after reboot)",
            "[sentinel] bpf_loaders removes \"/usr/bin/y\" (now)",
            "[sentinel] bpf_loaders adds \"/usr/bin/x\" (after reboot)",
            "[sentinel] service_freeze_timeout 20s → 1m (after reboot)",
        ]
    );
}

#[test]
fn the_same_duration_in_other_units_is_no_change() {
    let old = SentinelConfig {
        service_freeze_timeout: "60s".into(),
        ..Default::default()
    };
    let new = SentinelConfig {
        service_freeze_timeout: "1m".into(),
        ..Default::default()
    };
    assert!(diff_config(&old, &new).is_empty());
}

#[test]
fn the_boot_only_fields_never_apply_now() {
    let old = SentinelConfig::default();
    let new = SentinelConfig {
        enable: false,
        rules: "other".into(),
        storm_brake: 1,
        beacon: sentinel_rules::config::Beacon {
            min_connects: 9,
            ..Default::default()
        },
        dns_tunnel: sentinel_rules::config::DnsTunnel {
            label_len: 30,
            ..Default::default()
        },
        ..Default::default()
    };
    let changes = diff_config(&old, &new);
    assert_eq!(changes.len(), 5, "{changes:?}");
    assert!(changes.iter().all(|c| c.applies == Applies::AfterReboot), "{changes:?}");
}
```

In `sentinel/crates/sentinel-rules/tests/config.rs`, change the import to `use sentinel_rules::config::{parse, tighten, validate, Beacon, SentinelConfig};` and append:

```rust
#[test]
fn tighten_takes_only_what_is_stricter() {
    let enforced = SentinelConfig {
        lockdown_after: "10s".into(),
        never_act_on: vec!["a.service".into(), "b.service".into()],
        bpf_loaders: vec!["/x".into(), "/y".into()],
        service_freeze_timeout: "1m".into(),
        ..Default::default()
    };
    let new = SentinelConfig {
        lockdown_after: "20s".into(),
        never_act_on: vec!["b.service".into(), "c.service".into()],
        bpf_loaders: vec!["/y".into(), "/z".into()],
        service_freeze_timeout: "20s".into(),
        storm_brake: 99,
        enable: false,
        ..Default::default()
    };
    let t = tighten(&enforced, &new);
    assert_eq!(t.lockdown_after, "10s", "a longer lockdown_after waits for a reboot");
    assert_eq!(t.service_freeze_timeout, "20s");
    assert_eq!(t.never_act_on, vec!["b.service".to_string()]);
    assert_eq!(t.bpf_loaders, vec!["/y".to_string()]);
    assert_eq!(t.storm_brake, enforced.storm_brake);
    assert!(t.enable);
    assert_eq!(tighten(&enforced, &enforced), enforced);
}

#[test]
fn tighten_changes_exactly_what_the_wording_says_applies_now() {
    use sentinel_rules::diff::{diff_config, Applies};
    let old = SentinelConfig {
        lockdown_after: "10s".into(),
        never_act_on: vec!["a.service".into(), "b.service".into()],
        bpf_loaders: vec!["/usr/bin/x".into()],
        ..Default::default()
    };
    let cases = [
        SentinelConfig { lockdown_after: "5s".into(), ..old.clone() },
        SentinelConfig { lockdown_after: "20s".into(), ..old.clone() },
        SentinelConfig { never_act_on: vec!["b.service".into()], ..old.clone() },
        SentinelConfig {
            never_act_on: vec!["a.service".into(), "b.service".into(), "c.service".into()],
            ..old.clone()
        },
        SentinelConfig { bpf_loaders: vec![], ..old.clone() },
        SentinelConfig { service_freeze_timeout: "10s".into(), ..old.clone() },
        SentinelConfig { service_freeze_timeout: "1m".into(), ..old.clone() },
        SentinelConfig { storm_brake: 1, enable: false, ..old.clone() },
    ];
    for new in cases {
        let now = diff_config(&old, &new)
            .iter()
            .any(|c| c.applies == Applies::Now);
        assert_eq!(tighten(&old, &new) != old, now, "{new:?}");
    }
}
```

In `aios-cli/crates/aios-plan/tests/plan.rs`, append:

```rust
#[test]
fn a_tightening_change_is_worded_now_and_a_loosening_one_after_reboot() {
    let old = sentinel_rules::config::SentinelConfig {
        lockdown_after: "10s".into(),
        ..Default::default()
    };
    let tighter = sentinel_rules::config::SentinelConfig {
        lockdown_after: "5s".into(),
        ..Default::default()
    };
    assert_eq!(
        sentinel_config_summary(&old, &tighter),
        ["[sentinel] lockdown_after 10s → 5s (now)"]
    );
    assert_eq!(
        sentinel_config_summary(&tighter, &old),
        ["[sentinel] lockdown_after 5s → 10s (after reboot)"]
    );
}
```

Add to the `tests` module of `sentinel/crates/sentineld/src/engine.rs`:

```rust
    #[test]
    fn a_policy_can_be_rebuilt_with_another_never_act_on() {
        let p = Policy::new(7, 9, vec!["a.service".to_string()]);
        let q = p.with_never_act_on(vec![]);
        assert!(p.is_protected(500, "a.service"));
        assert!(!q.is_protected(500, "a.service"));
        assert!(q.is_protected(7, ""), "the daemon itself stays protected");
        assert!(q.is_protected(9, ""), "and journald");
    }
```

Append to the `tests` module of `sentinel/crates/sentineld/src/kernel.rs`:

```rust
    #[test]
    fn a_lockdown_after_write_is_recorded_and_floored_at_one_second() {
        let mut k = FakeKernel::default();
        k.set_lockdown_after(3_000_000_000).unwrap();
        assert_eq!(k.lockdown_after_ns, 3_000_000_000);
        assert_eq!(k.recorded(), vec!["set_lockdown_after 3000000000".to_string()]);
        k.set_lockdown_after(10).unwrap();
        assert_eq!(k.lockdown_after_ns, MIN_LOCKDOWN_AFTER_NS);
        k.fail_all_prefixed = Some("set_lockdown_after".to_string());
        assert!(k.set_lockdown_after(2_000_000_000).is_err());
        assert_eq!(k.lockdown_after_ns, MIN_LOCKDOWN_AFTER_NS, "a failed write changes nothing");
    }
```

Add to the `tests` module of `sentinel/crates/sentineld/src/daemon.rs`:

```rust
    #[test]
    fn a_shorter_lockdown_after_is_written_to_the_kernel_at_once() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        let kernel = kernel_arc();
        let changes = d
            .load_generation(
                "gen-0020",
                &same_pack(),
                Some("lockdown_after = \"3s\"\n"),
                None,
                kernel.clone(),
            )
            .unwrap();
        assert_eq!(changes, vec!["[sentinel] lockdown_after 5s → 3s (now)"]);
        assert_eq!(d.config.lockdown_after, "3s");
        assert_eq!(d.lockdown_after_ns, 3_000_000_000);
        assert!(kernel
            .lock()
            .unwrap()
            .recorded()
            .contains(&"set_lockdown_after 3000000000".to_string()));
    }

    #[test]
    fn a_longer_lockdown_after_waits_for_a_reboot() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        let kernel = kernel_arc();
        let changes = d
            .load_generation(
                "gen-0021",
                &same_pack(),
                Some("lockdown_after = \"8s\"\n"),
                None,
                kernel.clone(),
            )
            .unwrap();
        assert_eq!(changes, vec!["[sentinel] lockdown_after 5s → 8s (after reboot)"]);
        assert_eq!(d.config.lockdown_after, "5s");
        assert_eq!(d.config_latest.lockdown_after, "8s");
        assert!(!kernel
            .lock()
            .unwrap()
            .recorded()
            .iter()
            .any(|c| c.starts_with("set_lockdown_after")));
    }

    #[test]
    fn a_deferred_increase_never_loosens_a_later_load() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        d.load_generation(
            "gen-0022",
            &same_pack(),
            Some("lockdown_after = \"8s\"\n"),
            None,
            kernel_arc(),
        )
        .unwrap();
        let kernel = kernel_arc();
        let changes = d
            .load_generation(
                "gen-0023",
                &same_pack(),
                Some("lockdown_after = \"6s\"\n"),
                None,
                kernel.clone(),
            )
            .unwrap();
        // Worded against the latest load (8 s); enforced against what is in
        // force (5 s), which is already stricter than 6 s.
        assert_eq!(changes, vec!["[sentinel] lockdown_after 8s → 6s (now)"]);
        assert_eq!(d.config.lockdown_after, "5s");
        assert!(!kernel
            .lock()
            .unwrap()
            .recorded()
            .iter()
            .any(|c| c.starts_with("set_lockdown_after")));
    }

    #[test]
    fn removing_a_never_act_on_entry_unprotects_it_at_once() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        d.policy = crate::engine::Policy::new(7, 9, d.config.never_act_on.clone());
        assert!(d.policy.is_protected(500, "dbus-broker.service"));
        let changes = d
            .load_generation(
                "gen-0024",
                &same_pack(),
                Some("never_act_on = [\"systemd-*.service\"]\n"),
                None,
                kernel_arc(),
            )
            .unwrap();
        assert_eq!(
            changes,
            vec!["[sentinel] never_act_on removes \"dbus-broker.service\" (now)"]
        );
        assert!(!d.policy.is_protected(500, "dbus-broker.service"));
        assert!(d.policy.is_protected(500, "systemd-logind.service"));
        let changes = d
            .load_generation(
                "gen-0025",
                &same_pack(),
                Some("never_act_on = [\"systemd-*.service\", \"dbus-broker.service\"]\n"),
                None,
                kernel_arc(),
            )
            .unwrap();
        assert_eq!(
            changes,
            vec!["[sentinel] never_act_on adds \"dbus-broker.service\" (after reboot)"]
        );
        assert!(!d.policy.is_protected(500, "dbus-broker.service"));
    }

    #[test]
    fn removing_a_bpf_loader_revokes_it_in_the_kernel() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        d.config.bpf_loaders = vec!["/usr/bin/a".to_string(), "/usr/bin/b".to_string()];
        d.config_latest = d.config.clone();
        let kernel = kernel_arc();
        let changes = d
            .load_generation(
                "gen-0026",
                &same_pack(),
                Some("bpf_loaders = [\"/usr/bin/a\"]\n"),
                None,
                kernel.clone(),
            )
            .unwrap();
        assert_eq!(changes, vec!["[sentinel] bpf_loaders removes \"/usr/bin/b\" (now)"]);
        assert!(kernel
            .lock()
            .unwrap()
            .recorded()
            .contains(&"revoke_loaders /usr/bin/a".to_string()));
        assert_eq!(d.config.bpf_loaders, vec!["/usr/bin/a".to_string()]);

        let kernel = kernel_arc();
        let changes = d
            .load_generation(
                "gen-0027",
                &same_pack(),
                Some("bpf_loaders = [\"/usr/bin/a\", \"/usr/bin/b\"]\n"),
                None,
                kernel.clone(),
            )
            .unwrap();
        assert_eq!(changes, vec!["[sentinel] bpf_loaders adds \"/usr/bin/b\" (after reboot)"]);
        assert!(!kernel
            .lock()
            .unwrap()
            .recorded()
            .iter()
            .any(|c| c.starts_with("revoke_loaders")));
        assert_eq!(d.config.bpf_loaders, vec!["/usr/bin/a".to_string()]);
    }

    #[test]
    fn a_shorter_service_freeze_timeout_pulls_existing_deadlines_in() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, mut k) = daemon(tmp.path());
        with_run(&mut d, tmp.path());
        k.pid_cgroups.insert(200, SERVICE.to_string());
        d.on_event(&exec_event(200), k.as_mut());
        let id = d.quarantines.list()[0].alert_id.clone();
        assert_eq!(d.quarantines.get(&id).unwrap().deadline_ns, Some(30_000_000_000));
        let changes = d
            .load_generation(
                "gen-0028",
                &same_pack(),
                Some("service_freeze_timeout = \"10s\"\n"),
                None,
                kernel_arc(),
            )
            .unwrap();
        assert_eq!(changes, vec!["[sentinel] service_freeze_timeout 30s → 10s (now)"]);
        assert_eq!(d.quarantines.get(&id).unwrap().deadline_ns, Some(10_000_000_000));
        assert_eq!(
            d.run.as_ref().unwrap().records().0[&id].deadline_ns,
            Some(10_000_000_000),
            "the record follows"
        );
    }

    #[test]
    fn a_failed_live_write_refuses_the_load_with_the_rules_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        // FakeKernel has private fields: no struct-update literal from here.
        let mut fake = FakeKernel::default();
        fake.fail_all_prefixed = Some("set_lockdown_after".to_string());
        let kernel: std::sync::Arc<std::sync::Mutex<Box<dyn Kernel>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Box::new(fake)));
        let errs = d
            .load_generation(
                "gen-0029",
                &files("p.toml", NEW_PACK),
                Some("lockdown_after = \"3s\"\n"),
                None,
                kernel.clone(),
            )
            .unwrap_err();
        assert!(errs[0].starts_with("live config: lockdown_after"), "{errs:?}");
        assert_eq!(d.config.lockdown_after, "5s");
        assert_eq!(d.rules.rules.len(), 2, "the rules were not swapped");
        assert!(!kernel
            .lock()
            .unwrap()
            .recorded()
            .iter()
            .any(|c| c.starts_with("swap_rules")));
        assert_ne!(d.generation, "gen-0029");
        let alerts = d.read_view().alerts;
        let a = alerts
            .iter()
            .find(|a| a.rule == "live-config-failed")
            .expect("a failed live write is alerted");
        assert_eq!(a.severity, "critical");
    }
```

- [x] **Step 2: A loader that waits, and the failing scenario**

In `sentinel/tests/vm/payloads/bpf_ops.c`, add to the header comment, after the `bpf_ops task …` entry:

```c
 *   bpf_ops after FILE OP...                   wait until FILE exists (30 s at
 *                                              most), then run OP: a process
 *                                              marked at its exec that acts later
```

and make the first statement of `main`:

```c
	if (argc >= 4 && !strcmp(argv[1], "after")) {
		for (int i = 0; i < 600 && access(argv[2], F_OK) != 0; i++)
			usleep(50000);
		return main(argc - 2, argv + 2);
	}
```

Create `sentinel/tests/vm/scenarios/live_config.sh`:

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §2.4: LoadGeneration puts in force at once
# only what makes Sentinel stricter, worded "(now)", and words every other
# change "(after reboot)":
#  (a) bpf_loaders: removing the loader revokes it now -- also the mark of a
#      loader process already running (LOADER_GEN) -- and adding it back
#      waits for a reboot;
#  (b) lockdown_after: 30 s at boot, lowered to 10 s now (raising it to 25 s
#      waits): after a crash the lockdown arms within 15 s.
# The daemon and the loader run from a fresh tmpfs: on the VM's overlayfs
# the kernel's and statx's FileId disagree and no exec mark would match
# (S5 §1 spike row f). The self-guard stays on: it is what refuses loaders;
# the daemon dies through the debug-only crash trigger. The old daemon
# applied nothing live and worded every line "(after reboot)".
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/lc
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts $D/fs
mount -t tmpfs none $D/fs
cat >$D/rules/min.toml <<'TOML'
[[rule]]
id       = "module-load"
desc     = "a kernel module was loaded"
on       = "module"
severity = "medium"
action   = "alert"
match    = { any = true }
TOML
BIN=$D/fs/sentineld
strip --strip-debug -o $BIN ./target/x86_64-unknown-linux-gnu/debug/sentineld
CC=$(command -v cc || command -v clang)
"$CC" -o $D/fs/loader tests/vm/payloads/bpf_ops.c
L=$D/fs/loader
printf 'lockdown_after = "30s"\nbpf_loaders = ["%s"]\n' "$L" >$D/boot.toml
cp /bin/true $D/t

start() { # start N
    $BIN --config $D/boot.toml --rules $D/rules --alerts $D/alerts --socket $D/sock \
        --state $D/state --test-crash-on "$D/crash$1" >"$D/out$1" 2>"$D/err$1" &
    DAEMON=$!
    wait_ready "$D/err$1"
}
expect() { # expect WANT DESC CMD...
    want=$1
    desc=$2
    shift 2
    out=$(timeout 40 "$@" 2>&1) || true
    [ "$out" = "$want" ] || { echo "ASSERT FAIL: $desc: got '$out', want '$want'"; exit 1; }
    echo "$desc: $out"
}
load() { # load GEN CONFIG OUT
    timeout 20 $CLI load-generation "$1" $D/rules --config "$2" >"$3" 2>&1 || {
        echo "ASSERT FAIL: load $1 failed"; cat "$3"; exit 1; }
    cat "$3"
}
crash_and_time_the_lockdown() { # N: crash daemon N, assert the lockdown arms in 8..15 s
    t0=$(date +%s%N)
    touch "$D/crash$1"
    wait "$DAEMON" || true
    i=0
    while $D/t 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -le 100 ] || { echo "ASSERT FAIL: no lockdown 20 s after the crash"; exit 1; }
        sleep 0.2
    done
    ms=$(( ($(date +%s%N) - t0) / 1000000 ))
    echo "the lockdown armed $ms ms after the crash"
    [ "$ms" -ge 8000 ] && [ "$ms" -lt 15000 ] || {
        echo "ASSERT FAIL: lockdown_after is not 10 s ($ms ms)"; exit 1; }
}

start 1
expect ok "a listed loader" "$L" prog kprobe

# A loader that is running when it is removed: marked at its exec, it waits.
"$L" after $D/go prog kprobe >$D/late.out 2>&1 &
LATE=$!
i=0
until [ "$(readlink /proc/$LATE/exe 2>/dev/null)" = "$L" ]; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: the waiting loader never ran"; exit 1; }
    sleep 0.1
done

# Tighten: lockdown_after 30 s -> 10 s, the loader removed.
printf 'lockdown_after = "10s"\n' >$D/tight.toml
load gen-2 $D/tight.toml $D/load2
assert_contains $D/load2 "[sentinel] lockdown_after 30s → 10s (now)"
assert_contains $D/load2 "[sentinel] bpf_loaders removes \"$L\" (now)"
touch $D/go
wait "$LATE" || true
[ "$(cat $D/late.out)" = "errno=1" ] || {
    echo "ASSERT FAIL: a loader running when it was removed kept its mark: $(cat $D/late.out)"; exit 1; }
echo "a loader running when it was removed: errno=1"
expect errno=1 "a removed loader, run again" "$L" prog kprobe

# Loosen: both wait for a reboot.
printf 'lockdown_after = "25s"\nbpf_loaders = ["%s"]\n' "$L" >$D/loose.toml
load gen-3 $D/loose.toml $D/load3
assert_contains $D/load3 "[sentinel] lockdown_after 10s → 25s (after reboot)"
assert_contains $D/load3 "[sentinel] bpf_loaders adds \"$L\" (after reboot)"
expect errno=1 "a loader added back before a reboot" "$L" prog kprobe

# Every refusal reached the store before the daemon goes.
i=0
until [ "$(timeout 20 $CLI alerts --json | grep -c '"guard": "bpf-load"')" -ge 3 ]; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: the three loader refusals were not alerted"; exit 1; }
    sleep 0.2
done
timeout 20 $CLI alerts --json >$D/alerts.json
expect_criticals $D/alerts.json "config-changed 2" "self-guard 3"

# (b) The kernel holds 10 s.
crash_and_time_the_lockdown 1
echo "live_config: PASS"
```

(`GuardReason::BpfLoad.name()` is `"bpf-load"`, as `guard_bpf_dead.sh` reads it.)

- [x] **Step 3: Run them to verify they fail**

Run: `cd sentinel && cargo test -p sentinel-rules -p sentineld`
Expected: FAIL to compile — ``cannot find function `config_summary` ``, ``cannot find function `tighten` ``, ``no method named `with_never_act_on` ``, ``no field `lockdown_after_ns` on type `Daemon` ``, ``no method named `set_lockdown_after` ``.

Run: `cd aios-cli && cargo test -p aios-plan --all-features`
Expected: FAIL — `a_tightening_change_is_worded_now_and_a_loosening_one_after_reboot` (every line ends in `(after reboot)` today).

Run: `cd sentinel && cargo run -q -p xtask -- vmtest live_config` (the harness builds without the test modules: it runs the old daemon)
Expected: FAIL with `ASSERT FAIL: '[sentinel] lockdown_after 30s → 10s (now)' not in /tmp/lc/load2`, after `a listed loader: ok`: the old reply says `(after reboot)`.

- [x] **Step 4: The shared wording and `tighten`**

In `sentinel/crates/sentinel-rules/src/diff.rs`, add `use crate::validate::parse_duration_ms;` to the imports and replace `diff_config` (its doc comment through its closing brace) with:

```rust
/// When a `[sentinel]` change takes effect (S5 §2.4): at once when it can
/// only make Sentinel stricter, otherwise at the next boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applies {
    Now,
    AfterReboot,
}

impl Applies {
    pub fn label(self) -> &'static str {
        match self {
            Applies::Now => "now",
            Applies::AfterReboot => "after reboot",
        }
    }
}

/// One changed `[sentinel]` field, or one entry of a list field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigChange {
    pub text: String,
    pub applies: Applies,
}

impl ConfigChange {
    /// The one wording `aios plan` prints and `LoadGeneration` returns:
    /// `[sentinel] <change> (now)` or `[sentinel] <change> (after reboot)`.
    pub fn line(&self) -> String {
        format!("[sentinel] {} ({})", self.text, self.applies.label())
    }
}

fn push(out: &mut Vec<ConfigChange>, text: String, applies: Applies) {
    out.push(ConfigChange { text, applies });
}

/// A duration field: shorter applies now, longer after a reboot. Equal
/// values in other units ("60s", "1m") are no change; a side that does not
/// parse (never valid config) is compared as text and waits for a reboot.
fn duration(out: &mut Vec<ConfigChange>, name: &str, old: &str, new: &str) {
    match (parse_duration_ms(old), parse_duration_ms(new)) {
        (Ok(o), Ok(n)) if o == n => {}
        (Ok(o), Ok(n)) => push(
            out,
            format!("{name} {old} → {new}"),
            if n < o {
                Applies::Now
            } else {
                Applies::AfterReboot
            },
        ),
        _ if old != new => push(out, format!("{name} {old} → {new}"), Applies::AfterReboot),
        _ => {}
    }
}

/// A list field: an entry removed applies now, one added after a reboot.
fn list(out: &mut Vec<ConfigChange>, name: &str, old: &[String], new: &[String]) {
    for e in old.iter().filter(|e| !new.contains(e)) {
        push(out, format!("{name} removes {e:?}"), Applies::Now);
    }
    for e in new.iter().filter(|e| !old.contains(e)) {
        push(out, format!("{name} adds {e:?}"), Applies::AfterReboot);
    }
}

/// Changed `[sentinel]` fields, each tagged with when it takes effect
/// (S5 §2.4), in field order.
pub fn diff_config(old: &SentinelConfig, new: &SentinelConfig) -> Vec<ConfigChange> {
    let mut c = Vec::new();
    if old.enable != new.enable {
        push(
            &mut c,
            format!("enable {} → {}", old.enable, new.enable),
            Applies::AfterReboot,
        );
    }
    if old.rules != new.rules {
        push(
            &mut c,
            format!("rules {} → {}", old.rules, new.rules),
            Applies::AfterReboot,
        );
    }
    duration(&mut c, "lockdown_after", &old.lockdown_after, &new.lockdown_after);
    if old.storm_brake != new.storm_brake {
        push(
            &mut c,
            format!("storm_brake {} → {}", old.storm_brake, new.storm_brake),
            Applies::AfterReboot,
        );
    }
    list(&mut c, "never_act_on", &old.never_act_on, &new.never_act_on);
    list(&mut c, "bpf_loaders", &old.bpf_loaders, &new.bpf_loaders);
    duration(
        &mut c,
        "service_freeze_timeout",
        &old.service_freeze_timeout,
        &new.service_freeze_timeout,
    );
    if old.beacon != new.beacon {
        push(&mut c, "beacon changed".to_string(), Applies::AfterReboot);
    }
    if old.dns_tunnel != new.dns_tunnel {
        push(&mut c, "dns_tunnel changed".to_string(), Applies::AfterReboot);
    }
    c
}

/// The lines `aios plan` shows and `LoadGeneration` returns for a config
/// change -- one function, so the plan says exactly what the daemon does.
pub fn config_summary(old: &SentinelConfig, new: &SentinelConfig) -> Vec<String> {
    diff_config(old, new).iter().map(ConfigChange::line).collect()
}
```

In `sentinel/crates/sentinel-rules/src/config.rs`, append:

```rust
/// What a running daemon may put in force from `new` while it enforces
/// `enforced` (S5 §2.4): only what can make Sentinel stricter -- a shorter
/// `lockdown_after` or `service_freeze_timeout`, and the `never_act_on` and
/// `bpf_loaders` entries of `enforced` that `new` still lists. Everything
/// else keeps its enforced value until the next boot. Never looser than
/// `enforced`, and `diff::diff_config` words exactly these changes "(now)".
pub fn tighten(enforced: &SentinelConfig, new: &SentinelConfig) -> SentinelConfig {
    let mut out = enforced.clone();
    out.lockdown_after = shorter(&enforced.lockdown_after, &new.lockdown_after);
    out.service_freeze_timeout = shorter(
        &enforced.service_freeze_timeout,
        &new.service_freeze_timeout,
    );
    out.never_act_on.retain(|e| new.never_act_on.contains(e));
    out.bpf_loaders.retain(|e| new.bpf_loaders.contains(e));
    out
}

/// `new` when it parses and is strictly shorter, else `enforced`.
fn shorter(enforced: &str, new: &str) -> String {
    match (parse_duration_ms(enforced), parse_duration_ms(new)) {
        (Ok(e), Ok(n)) if n < e => new.to_string(),
        _ => enforced.to_string(),
    }
}
```

In `aios-cli/crates/aios-plan/src/plan.rs`, replace `sentinel_config_summary` (doc comment through closing brace) with:

```rust
/// Changed `[sentinel]` fields, one line each, worded exactly as the daemon's `LoadGeneration`
/// reply words them (`sentinel_rules::diff::config_summary`): `[sentinel] <change> (now)` for a
/// change that can only make Sentinel stricter, which the daemon puts in force at once, and
/// `(after reboot)` for every other (S5 §2.4).
pub fn sentinel_config_summary(old: &SentinelConfig, new: &SentinelConfig) -> Vec<String> {
    sentinel_rules::diff::config_summary(old, new)
}
```

In `sentinel/crates/sentinel/src/main.rs`, replace the `--config` doc lines `/// The rendered sentinel.toml for this generation. Its changes are` / `/// reported and take effect after a reboot into it.` with `/// The rendered sentinel.toml for this generation. A change that only` / `/// tightens takes effect at once, every other after a reboot into it.`

- [x] **Step 5: The kernel writes**

In `sentinel/crates/sentineld/src/kernel.rs`, add after `pub const NHOOKS: usize = 8;`:

```rust
/// The lowest `lockdown_after` a live change may write (S5 §2.4): below a
/// second the 500 ms heartbeat would race it.
pub const MIN_LOCKDOWN_AFTER_NS: u64 = 1_000_000_000;
```

add to `pub trait Kernel`, after `fn revoke_loaders`:

```rust
    /// Rewrite `CONFIG.lockdown_after_ns`, never below
    /// [`MIN_LOCKDOWN_AFTER_NS`] (S5 §2.4: live, and only ever lower; the
    /// caller decides that).
    fn set_lockdown_after(&mut self, ns: u64) -> Result<(), KernelError>;

    /// Every call made so far, for tests that hold only the trait object.
    /// `FakeKernel` answers; nothing else records.
    #[cfg(test)]
    fn recorded(&self) -> Vec<String> {
        Vec::new()
    }
```

add to `pub struct FakeKernel`, after `pub loader_gen: u32,`:

```rust
    /// The last `set_lockdown_after`.
    pub lockdown_after_ns: u64,
```

and to `impl Kernel for FakeKernel`, after `fn revoke_loaders`:

```rust
    fn set_lockdown_after(&mut self, ns: u64) -> Result<(), KernelError> {
        self.record(format!("set_lockdown_after {ns}"))?;
        self.lockdown_after_ns = ns.max(MIN_LOCKDOWN_AFTER_NS);
        Ok(())
    }
    #[cfg(test)]
    fn recorded(&self) -> Vec<String> {
        self.calls.clone()
    }
```

In `sentinel/crates/sentineld/src/loader.rs`, add to `impl Kernel for RealKernel`, after `fn revoke_loaders`:

```rust
    fn set_lockdown_after(&mut self, ns: u64) -> Result<(), KernelError> {
        // A read-modify-write: nothing else writes CONFIG while this
        // instance holds the single-instance lock (S5 §1.1).
        let mut a = array::<PodConfig>(&mut self.bpf, "CONFIG")?;
        let mut cfg = a
            .get(&0, 0)
            .map_err(|e| KernelError(format!("CONFIG: {e}")))?;
        cfg.0.lockdown_after_ns = ns.max(crate::kernel::MIN_LOCKDOWN_AFTER_NS);
        a.set(0, cfg, 0)
            .map_err(|e| KernelError(format!("CONFIG: {e}")))
    }
```

- [x] **Step 6: The daemon applies it**

In `sentinel/crates/sentineld/src/engine.rs`, add to `impl Policy` after `new`:

```rust
    /// The same daemon and journald pids with another `never_act_on` list
    /// (S5 §2.4: a removed entry is unprotected at once).
    pub fn with_never_act_on(&self, never_act_on: Vec<String>) -> Policy {
        Policy::new(self.self_tgid, self.journald_pid, never_act_on)
    }
```

In `sentinel/crates/sentineld/src/daemon.rs`:

Replace the doc comment of `pub config_latest: SentinelConfig,` with:

```rust
    /// The `[sentinel]` config of the latest loaded generation: what the next
    /// `LoadGeneration` diffs against, so a repeated load reports nothing.
    /// `config` (what the daemon enforces) is the boot config tightened by
    /// every load since (S5 §2.4): a change that can only make Sentinel
    /// stricter is in force at once, every other waits for a reboot into
    /// that generation. `config` is therefore never looser than this.
```

Add to `pub struct Daemon`, after `pub run: Option<crate::rundir::RunDir>,`:

```rust
    /// What `CONFIG.lockdown_after_ns` holds (S5 §2.4): lowered by a live
    /// change, read by the status snapshot.
    pub lockdown_after_ns: u64,
```

In `Daemon::new`, after `let detectors = Detectors::new(&config.beacon, &config.dns_tunnel);` add

```rust
        let lockdown_after_ns =
            sentinel_rules::validate::parse_duration_ms(&config.lockdown_after).unwrap_or(5_000)
                * 1_000_000;
```

and add `lockdown_after_ns,` to the `Daemon { … }` literal after `run: None,`. (`main` sets it from the kernel's own `CONFIG` in Task 14.)

In `load_generation`'s doc comment replace `config lines marked "after reboot")` with `config lines marked "(now)" or "(after reboot)", S5 §2.4)`. In its body, replace the block from `if let Some(new) = &new_config {` (the one extending `changes` with `diff_config`) through the closing brace of the `let at = { … };` block with:

```rust
        if let Some(new) = &new_config {
            // One wording for this reply and `aios plan` (S5 §2.4).
            changes.extend(sentinel_rules::diff::config_summary(
                &self.config_latest,
                new,
            ));
        }

        let at = {
            let mut k = kernel.lock().map_err(|_| vec!["kernel busy".to_string()])?;
            // S5 §2.4: what can only make Sentinel stricter is put in force
            // now, before the rules change; everything else waits for a
            // reboot. A failure refuses the load with the rules untouched.
            if let Some(new) = &new_config {
                let tightened = sentinel_rules::config::tighten(&self.config, new);
                if let Err(e) = self.apply_config(tightened, k.as_mut()) {
                    self.live_config_failed(generation, &e);
                    return Err(vec![format!("live config: {e}")]);
                }
            }
            k.swap_rules(&next.tables)
                .map_err(|e| vec![e.to_string()])?
        };
```

Add to `impl Daemon`, after `adopt_quarantines`:

```rust
    /// Put a tightened configuration in force (S5 §2.4). `next` comes from
    /// `tighten(&self.config, …)`, so every step makes Sentinel stricter; a
    /// step that fails leaves the steps before it in force -- they are
    /// stricter too -- and `self.config` saying exactly that.
    pub fn apply_config(&mut self, next: SentinelConfig, k: &mut dyn Kernel) -> Result<(), String> {
        let ms = |s: &str| sentinel_rules::validate::parse_duration_ms(s).unwrap_or(u64::MAX);
        if ms(&next.lockdown_after) < ms(&self.config.lockdown_after) {
            let ns = ms(&next.lockdown_after)
                .saturating_mul(1_000_000)
                .max(crate::kernel::MIN_LOCKDOWN_AFTER_NS);
            k.set_lockdown_after(ns)
                .map_err(|e| format!("lockdown_after: {e}"))?;
            self.config.lockdown_after = next.lockdown_after.clone();
            self.lockdown_after_ns = ns;
        }
        if next.bpf_loaders != self.config.bpf_loaders {
            let keep: Vec<std::path::PathBuf> = next
                .bpf_loaders
                .iter()
                .map(std::path::PathBuf::from)
                .collect();
            k.revoke_loaders(&keep)
                .map_err(|e| format!("bpf_loaders: {e}"))?;
            self.config.bpf_loaders = next.bpf_loaders.clone();
        }
        if next.never_act_on != self.config.never_act_on {
            self.policy = self.policy.with_never_act_on(next.never_act_on.clone());
            self.config.never_act_on = next.never_act_on.clone();
        }
        if ms(&next.service_freeze_timeout) < ms(&self.config.service_freeze_timeout) {
            self.config.service_freeze_timeout = next.service_freeze_timeout.clone();
            self.pull_in_deadlines();
        }
        Ok(())
    }

    /// After `service_freeze_timeout` shrank: a deadline later than
    /// `frozen_at + timeout` comes in to it, and its record follows.
    fn pull_in_deadlines(&mut self) {
        let timeout = self.service_freeze_timeout_ns();
        let ids: Vec<String> = self
            .quarantines
            .list()
            .iter()
            .map(|q| q.alert_id.clone())
            .collect();
        for id in ids {
            let Some(mut q) = self.quarantines.take(&id) else {
                continue;
            };
            if let Some(d) = q.deadline_ns {
                let sooner = q.frozen_at_ns + timeout;
                if sooner < d {
                    q.deadline_ns = Some(sooner);
                    self.record_quarantine(&q);
                }
            }
            self.quarantines.insert(q);
        }
    }

    /// A stricter setting could not be written to the kernel (S5 §2.4).
    fn live_config_failed(&mut self, generation: &str, e: &str) {
        let mut a = self.blank_alert("live-config-failed", "critical", "failed");
        a.ts = Self::format_ts(self.last_wall_ms);
        a.message = format!(
            "{generation}: a stricter [sentinel] setting could not be put in force ({e}); \
             the load was refused, and what was applied before the failure stays in force"
        );
        a.event = serde_json::json!({
            "on": "config",
            "generation": generation,
            "error": e,
        });
        self.raise(a);
    }
```

In `sentinel/crates/sentineld/src/main.rs`'s `upkeep` thread, replace

```rust
                    if let Ok(k) = kernel.try_lock() {
                        d.refresh_status(
                            k.as_ref(),
                            dns_connected.load(Ordering::Relaxed),
                            lockdown_after_ns,
                        );
                    }
```

with

```rust
                    if let Ok(k) = kernel.try_lock() {
                        // What CONFIG holds now, after any live change.
                        let after = d.lockdown_after_ns;
                        d.refresh_status(k.as_ref(), dns_connected.load(Ordering::Relaxed), after);
                    }
```

- [x] **Step 7: Run the unit tests**

Run: `cd sentinel && cargo test -p sentinel-rules -p sentineld && cd ../aios-cli && cargo test --workspace --all-features`
Expected: PASS — the new tests, and the old wording tests unchanged (`storm_brake 5 → 9 (after reboot)`, `enable true → false (after reboot)`; `a_failed_kernel_swap_keeps_the_recorded_state` still fails the load on `swap_rules`, nothing having applied live).

- [x] **Step 8: Run the scenario and the suite**

Run: `cd sentinel && cargo run -q -p xtask -- vmtest live_config`
Expected: PASS — `a listed loader: ok`, the two `load2` lines, `a loader running when it was removed: errno=1`, `a removed loader, run again: errno=1`, the two `load3` lines, `a loader added back before a reboot: errno=1`, `critical alerts: config-changed 2 self-guard 3 `, `the lockdown armed ~10xxx ms after the crash`, `live_config: PASS`.

Run: `cd sentinel && cargo run -q -p xtask -- vmtest all`
Expected: `48/48 scenarios passed` (`apply_generation` still prints `[sentinel] storm_brake 5 → 7 (after reboot)`).

- [x] **Step 9: README, gates and commit**

Add to `sentinel/tests/vm/README.md`'s table, after `listen`:

```markdown
| `live_config` | `LoadGeneration` lowers `lockdown_after` and removes a `bpf_loaders` entry at once, worded "(now)" — a loader already running loses its mark (`LOADER_GEN`) — while raising it and adding the loader back are worded "(after reboot)" and change nothing; after a crash (debug-only trigger) the lockdown arms within 15 s, not 30. |
```

Run the gates. Expected: PASS, `48/48 scenarios passed`.

```bash
git add sentinel/crates/sentinel-rules sentinel/crates/sentineld/src/kernel.rs \
  sentinel/crates/sentineld/src/loader.rs sentinel/crates/sentineld/src/engine.rs \
  sentinel/crates/sentineld/src/daemon.rs sentinel/crates/sentineld/src/main.rs \
  sentinel/crates/sentinel/src/main.rs aios-cli/crates/aios-plan \
  sentinel/tests/vm/payloads/bpf_ops.c sentinel/tests/vm/scenarios/live_config.sh \
  sentinel/tests/vm/README.md
git commit -F - <<'MSG'
feat(sentinel): LoadGeneration applies only what tightens; one (now)/(after reboot) wording (S5 §2.4, Task 13)

tighten() picks a shorter lockdown_after or service_freeze_timeout and the
never_act_on and bpf_loaders entries still listed; the daemon writes CONFIG,
revokes loaders, rebuilds its policy and pulls deadlines in before it swaps
the rules. aios plan and the daemon share config_summary(). VM: live_config.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---
## Task 14: A restart re-runs from its snapshot (A) — `restart_snapshot`, `pinwatch`

**Files:**
- Modify: `sentinel/crates/sentinel-rules/src/lib.rs` (`read_files`; `load_dir` on it), test `sentinel/crates/sentinel-rules/tests/load_dir.rs`
- Modify: `sentinel/crates/sentineld/src/rundir.rs` (`live/`, `Settings`, `Snapshot`, `save_snapshot`, `snapshot`, `ignored_fields`, `StartPlan`, `plan_start`, `test_settings`; tests)
- Modify: `sentinel/crates/sentineld/src/loader.rs` (`restart_config`, its use in `restart`, `RealKernel::kconfig`; a test)
- Modify: `sentinel/crates/sentineld/src/daemon.rs` (field `snapshot`, `save_snapshot`, `load_generation`, `live_config_failed`, `raise_restart_ignored`, `raise_snapshot_missing`; tests)
- Modify: `sentinel/crates/sentineld/src/main.rs` (`read_config`, `rule_files_ok`; the start path through the kernel load; every later use of a path or flag)
- Create: `sentinel/tests/vm/scenarios/restart_snapshot.sh`, `sentinel/tests/vm/scenarios/pinwatch.sh`
- Modify: `sentinel/tests/vm/scenarios/{live_config,lockdown_report,restart_trusted,guard_bpf_dead}.sh`, `sentinel/tests/vm/README.md`

Spec 2.4 (A), §1.8 item A. The first start of a boot (no pins) writes a snapshot of its effective settings — the flags and paths a release build accepts, the parsed config and the rule files (binding amendment 3) — to `/run/aios-sentinel/live/snapshot.json` through the held run-directory fd, once its kernel side is up. A restart (pins present) ignores its own command line and `/etc` for every one of those and re-runs from the snapshot; `LoadGeneration` updates the snapshot with what it applied (the tightened config, the latest config, the rule files and the generation). A restart told something else than the snapshot's `boot` settings raises a critical `restart-config-ignored` naming the fields (amendment 5); `enable = false` in `/etc` on a restart is one of them, and the daemon stays up — `RestartPreventExitStatus=3` can no longer leave the unit off in lockdown. Loosening takes a reboot. Defence in depth: whatever it was told, a restart's `CONFIG` write is tightened against the pinned one (`restart_config`: a set `CFG_SELFGUARD`/`CFG_ENFORCE` stays set, `lockdown_after_ns` never rises), so a lost snapshot (amendment 4: `restart-snapshot-missing`) still cannot lower the guard flags or the lockdown. Scenarios that restarted with per-instance paths, or restarted to turn the guard off, change (amendment 7).

**Risky steps:** (a) the start path is rewritten — keep `tests/disabled.rs` green (a first start exits on `enable = false` before `/run` is touched) and keep every first-start error message as it was (`<path>: <error>`, `invalid rules: …`, `rules do not compile: …`). (b) `pins_complete` is read before `RealKernel::load` reads it again: pins that vanish in between turn the restart into a first start with the snapshot's settings (harmless: they are the boot's); pins that appear belong to another instance, which holds the single-instance lock, so this one fails there. (c) Every existing restart scenario is reviewed below; any other that restarts with different flags would now see them ignored.

- [x] **Step 1: Write the failing unit tests**

Append to `sentinel/crates/sentinel-rules/tests/load_dir.rs`:

```rust
#[test]
fn read_files_keeps_the_texts_a_restart_snapshot_needs() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("a.toml"), RULE).unwrap();
    std::fs::write(d.path().join(".hidden.toml"), "x").unwrap();
    std::fs::write(d.path().join("notes.txt"), "x").unwrap();
    std::fs::create_dir(d.path().join("b.toml")).unwrap();
    let (files, errors) = sentinel_rules::read_files(d.path()).unwrap();
    assert_eq!(files.keys().collect::<Vec<_>>(), vec!["a.toml"]);
    assert_eq!(files["a.toml"], RULE);
    assert_eq!(errors.len(), 1, "the directory named like a rule file: {errors:?}");
    assert!(sentinel_rules::read_files(&d.path().join("missing")).is_err());
    assert!(load_dir(d.path()).is_err(), "load_dir still reports the bad entry");
}
```

Append to the `tests` module of `sentinel/crates/sentineld/src/rundir.rs`:

```rust
    #[test]
    fn the_snapshot_round_trips_and_a_bad_one_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let run = RunDir::open(&d.path().join("run")).unwrap();
        assert!(run.snapshot().is_none(), "the first start of a boot has none");
        let s = Snapshot::first(&test_settings(), "gen-0007").unwrap();
        run.save_snapshot(&s).unwrap();
        assert_eq!(run.snapshot(), Some(Ok(s.clone())));
        assert!(d.path().join("run/live/snapshot.json").is_file());
        let mut bad = s.clone();
        bad.config.lockdown_after = "1ms".into();
        run.save_snapshot(&bad).unwrap();
        let e = run.snapshot().unwrap().unwrap_err();
        assert!(e.contains("lockdown_after"), "{e}");
        std::fs::write(d.path().join("run/live/snapshot.json"), "{").unwrap();
        assert!(run.snapshot().unwrap().is_err());
    }

    #[test]
    fn every_differing_setting_is_named() {
        let boot = test_settings();
        assert!(ignored_fields(&boot, &boot).is_empty());
        let mut own = boot.clone();
        own.no_selfguard = true;
        own.no_enforce = true;
        own.config_path = "/tmp/c.toml".into();
        own.rules_path = "/tmp/rules".into();
        own.alerts = "/tmp/a".into();
        own.socket = "/tmp/s".into();
        own.state = "/tmp/st".into();
        own.home_binds = None;
        own.generation_file = "/tmp/g".into();
        own.config = Some(SentinelConfig {
            lockdown_after: "30s".into(),
            ..Default::default()
        });
        own.rules = Some(BTreeMap::new());
        assert_eq!(
            ignored_fields(&boot, &own),
            vec![
                "--no-selfguard",
                "--no-enforce",
                "--config",
                "--rules",
                "--alerts",
                "--socket",
                "--state",
                "--home-binds",
                "--generation-file",
                "sentinel.toml",
                "rule files",
            ]
        );
        let mut unreadable = boot.clone();
        unreadable.config = None;
        assert_eq!(
            ignored_fields(&boot, &unreadable),
            vec!["sentinel.toml"],
            "an unreadable one differs too"
        );
    }

    #[test]
    fn a_first_start_writes_what_it_was_told() {
        let own = test_settings();
        let p = plan_start(false, &own, None, "gen-0003").unwrap();
        assert!(p.write);
        assert!(p.ignored.is_empty());
        assert_eq!(p.lost, None);
        assert_eq!(p.snapshot, Snapshot::first(&own, "gen-0003").unwrap());
        assert_eq!(Some(p.snapshot.config.clone()), own.config);
        assert_eq!(p.snapshot.latest, p.snapshot.config);
        let mut broken = own.clone();
        broken.config = None;
        assert!(plan_start(false, &broken, None, "").is_err());
    }

    #[test]
    fn a_restart_runs_from_the_snapshot_and_names_what_it_ignores() {
        let boot = test_settings();
        let mut saved = Snapshot::first(&boot, "gen-0003").unwrap();
        saved.config.lockdown_after = "3s".into(); // tightened live since
        let mut own = boot.clone();
        own.no_selfguard = true;
        own.config = Some(SentinelConfig {
            enable: false,
            ..Default::default()
        });
        let p = plan_start(true, &own, Some(Ok(saved.clone())), "gen-0009").unwrap();
        assert_eq!(p.snapshot, saved, "the snapshot, not what this start was told");
        assert_eq!(p.ignored, vec!["--no-selfguard", "sentinel.toml"]);
        assert!(!p.write);
        assert_eq!(p.lost, None);
        let p = plan_start(true, &boot, Some(Ok(saved)), "gen-0003").unwrap();
        assert!(p.ignored.is_empty(), "a live tighten since is no tampering");
    }

    #[test]
    fn a_restart_without_a_usable_snapshot_runs_from_its_own_settings() {
        let own = test_settings();
        for saved in [None, Some(Err("bad json".to_string()))] {
            let p = plan_start(true, &own, saved, "gen-0004").unwrap();
            assert!(p.write);
            assert!(p.lost.is_some());
            assert_eq!(p.snapshot.boot, own);
        }
        let mut broken = own.clone();
        broken.rules = None;
        let e = plan_start(true, &broken, None, "").unwrap_err();
        assert!(e.contains("no usable snapshot"), "{e}");
    }
```

Append to the `tests` module of `sentinel/crates/sentineld/src/loader.rs`:

```rust
    #[test]
    fn a_restart_never_writes_a_looser_config_than_the_pinned_one() {
        use sentinel_common::wire::{KConfig, CFG_ENFORCE, CFG_SELFGUARD};
        let cfg = |flags, after| KConfig {
            lockdown_after_ns: after,
            daemon_tgid: 7,
            flags,
            usr_mnt_id: 3,
            mnt_ns_inum: 4,
        };
        let pinned = cfg(CFG_ENFORCE | CFG_SELFGUARD, 5_000_000_000);
        let wanted = KConfig {
            daemon_tgid: 8,
            ..cfg(0, 30_000_000_000)
        };
        let got = restart_config(&pinned, &wanted);
        assert_eq!(got.flags, CFG_ENFORCE | CFG_SELFGUARD);
        assert_eq!(got.lockdown_after_ns, 5_000_000_000);
        assert_eq!(got.daemon_tgid, 8, "this instance's own tgid");
        let tighter = cfg(CFG_ENFORCE | CFG_SELFGUARD, 2_000_000_000);
        assert_eq!(restart_config(&pinned, &tighter).lockdown_after_ns, 2_000_000_000);
        let never_written = cfg(0, 0);
        assert_eq!(
            restart_config(&never_written, &wanted).lockdown_after_ns,
            30_000_000_000
        );
    }
```

Add to the `tests` module of `sentinel/crates/sentineld/src/daemon.rs`:

```rust
    #[test]
    fn a_load_updates_the_restart_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        with_run(&mut d, tmp.path());
        d.snapshot = Some(
            crate::rundir::Snapshot::first(&crate::rundir::test_settings(), "gen-0001").unwrap(),
        );
        d.load_generation(
            "gen-0040",
            &files("p.toml", NEW_PACK),
            Some("lockdown_after = \"3s\"\n"),
            None,
            kernel_arc(),
        )
        .unwrap();
        d.load_generation(
            "gen-0041",
            &files("p.toml", NEW_PACK),
            Some("lockdown_after = \"8s\"\n"),
            None,
            kernel_arc(),
        )
        .unwrap();
        let s = d
            .run
            .as_ref()
            .unwrap()
            .snapshot()
            .expect("saved")
            .expect("valid");
        assert_eq!(s.generation, "gen-0041");
        assert_eq!(s.rules["p.toml"], NEW_PACK);
        assert_eq!(s.config.lockdown_after, "3s", "the tightened config in force");
        assert_eq!(s.latest.lockdown_after, "8s");
        assert_eq!(s.boot, crate::rundir::test_settings(), "the boot settings never change");
    }

    #[test]
    fn a_restart_told_otherwise_and_a_lost_snapshot_are_critical_alerts() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut d, _k) = daemon(tmp.path());
        d.raise_restart_ignored(&["--no-selfguard", "sentinel.toml"], 1_000);
        d.raise_snapshot_missing("no snapshot", 1_000);
        let alerts = d.read_view().alerts;
        let a = alerts
            .iter()
            .find(|a| a.rule == "restart-config-ignored")
            .expect("alerted");
        assert_eq!(a.severity, "critical");
        assert!(a.message.contains("--no-selfguard, sentinel.toml"), "{}", a.message);
        assert_eq!(a.event["ignored"][0], "--no-selfguard");
        let m = alerts
            .iter()
            .find(|a| a.rule == "restart-snapshot-missing")
            .expect("alerted");
        assert_eq!(m.severity, "critical");
        assert!(m.message.contains("no snapshot"), "{}", m.message);
    }
```

- [x] **Step 2: Write the failing scenarios**

Create `sentinel/tests/vm/scenarios/restart_snapshot.sh`:

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §2.4 (A): a restart re-runs from the
# snapshot the boot's first start wrote, never from its own command line and
# /etc. Here a "drop-in" restarts the crashed daemon with --no-selfguard
# --no-enforce, an empty rule directory, another config (enable = false,
# lockdown_after 30 s, a bpf loader added) and other alert, socket and state
# paths. The restart keeps the guard (root's SIGKILL is refused), the
# enforcing rules (exec from /dev/shm still refused), lockdown_after 10 s
# and the first start's paths, stays up despite enable = false, and raises
# one critical restart-config-ignored naming every field. The old restart
# wrote CONFIG whole from its own flags: the drop-in turned the guard off.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/rs
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/empty $D/alerts $D/fs
mount -t tmpfs none $D/fs
cat >$D/rules/deny.toml <<'TOML'
[[rule]]
id       = "deny-shm"
desc     = "no exec from /dev/shm"
on       = "exec"
severity = "low"
action   = "deny"
match    = { exe_on = ["/dev/shm"] }
TOML
printf 'lockdown_after = "10s"\n' >$D/sentinel.toml
printf 'enable = false\nlockdown_after = "30s"\nbpf_loaders = ["/bin/sh"]\n' >$D/loose.toml
cp /bin/true /dev/shm/t
cp /bin/true $D/t
# The trusted daemon, static as packaged, on a fresh tmpfs (spike row f): a
# restart is trusted only from an exec of the recorded file.
BIN=$D/fs/sentineld
strip --strip-debug -o $BIN ./target/x86_64-unknown-linux-gnu/debug/sentineld

dead() { # dead PID: gone, or a zombie
    s=$(awk '{print $3}' "/proc/$1/stat" 2>/dev/null) || return 0
    [ -z "$s" ] || [ "$s" = Z ]
}

$BIN --config $D/sentinel.toml --rules $D/rules --alerts $D/alerts --socket $D/sock \
    --state $D/state --test-crash-on $D/crash1 >$D/out1 2>$D/err1 &
D1=$!
wait_ready $D/err1
rc=0
/dev/shm/t || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: exec from /dev/shm ran"; exit 1; }
[ -f /run/aios-sentinel/live/snapshot.json ] || {
    echo "ASSERT FAIL: the first start wrote no snapshot"; exit 1; }
echo "first start: exec from /dev/shm refused, snapshot written"

touch $D/crash1
wait "$D1" || true

# The drop-in's restart.
$BIN --no-selfguard --no-enforce --config $D/loose.toml --rules $D/empty --alerts $D/alerts2 \
    --socket $D/sock2 --state $D/state2 --test-crash-on $D/crash2 >$D/out2 2>$D/err2 &
D2=$!
wait_ready $D/err2
cat $D/err2
assert_contains $D/err2 "reusing the pinned kernel side"
assert_contains $D/err2 "restart: running from this boot's snapshot"
assert_contains $D/err2 "restart: ignoring --no-selfguard, --no-enforce, --config, --rules, --alerts, --socket, --state, sentinel.toml, rule files"
[ -S $D/sock ] || { echo "ASSERT FAIL: the restart does not serve the first start's socket"; exit 1; }
if [ -e $D/sock2 ] || [ -e $D/state2 ] || [ -e $D/alerts2 ]; then
    echo "ASSERT FAIL: the restart used a path of its own"; exit 1
fi
[ "$(cat $D/state)" = ok ] || { echo "ASSERT FAIL: state: $(cat $D/state)"; exit 1; }
echo "the restart serves the first start's socket, state and store"

# The guard stayed on.
if kill -9 "$D2" 2>/dev/null; then
    echo "ASSERT FAIL: --no-selfguard took effect: root killed the restart"; exit 1
fi
dead "$D2" && { echo "ASSERT FAIL: the restart is gone"; exit 1; }
echo "the guard stayed on: root's SIGKILL refused"
# The rules and enforce stayed.
rc=0
/dev/shm/t || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: --no-enforce or the empty rules took effect"; exit 1; }
echo "the rules and enforce stayed: exec from /dev/shm refused"

i=0
until timeout 20 $CLI alerts --json 2>/dev/null | grep -qF '"guard": "signal"'; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: the refused SIGKILL was not alerted"; exit 1; }
    sleep 0.2
done
timeout 20 $CLI alerts --json >$D/alerts.json
python3 - $D/alerts.json <<'PY'
import json
import sys

want = ["--no-selfguard", "--no-enforce", "--config", "--rules", "--alerts", "--socket",
        "--state", "sentinel.toml", "rule files"]
got = [a for a in json.load(open(sys.argv[1])) if a["rule"] == "restart-config-ignored"]
if len(got) != 1 or got[0]["event"].get("ignored") != want:
    print("ASSERT FAIL: restart-config-ignored:", [a["event"] for a in got])
    sys.exit(1)
print("restart-config-ignored names:", ", ".join(want))
PY
expect_criticals $D/alerts.json "restart-config-ignored 1" "self-guard 1" "unclean-restart 1"

# lockdown_after stayed 10 s, not the drop-in's 30 s.
t0=$(date +%s%N)
touch $D/crash2
wait "$D2" || true
i=0
while $D/t 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 150 ] || { echo "ASSERT FAIL: no lockdown 30 s after the crash"; exit 1; }
    sleep 0.2
done
ms=$(( ($(date +%s%N) - t0) / 1000000 ))
[ "$ms" -ge 8000 ] && [ "$ms" -lt 20000 ] || { echo "ASSERT FAIL: lockdown after $ms ms, want ~10 s"; exit 1; }
echo "the lockdown armed $ms ms after the restart crashed"
echo "restart_snapshot: PASS"
```

Create `sentinel/tests/vm/scenarios/pinwatch.sh` (the tail of `guard_bpf_dead`, on a first start: since this task a restart keeps the guard of the boot's first start, so it can no longer ride on that scenario's restart):

```sh
#!/bin/sh
# Runs inside the VM as root. S5 §1.2: the pins' mount watch. With the
# self-guard off -- a first start with --no-selfguard -- nothing refuses a
# mount over the pin directory or an unmount of the bpffs: the mount watch
# unmounts the one, and after the other pins every map and link again on a
# fresh bpffs from its held fds, each a critical bpffs-tamper alert. (Moved
# from guard_bpf_dead: since S5 §2.4 a restart keeps the first start's guard.)
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1),
# and makes / recursively shared before any service starts.
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf
mount --make-rshared /

D=/tmp/pw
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

./target/debug/sentineld --no-selfguard --config /nonexistent/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state >$D/out 2>$D/err &
DAEMON=$!
wait_ready $D/err

# A mount over the pin directory hides the pins until the mount watch
# unmounts it.
mount -t tmpfs none /sys/fs/bpf/aios-sentinel
i=0
until grep -qF "they are unmounted" $D/err; do
    i=$((i + 1))
    [ "$i" -le 100 ] || { echo "ASSERT FAIL: the mount watch left the pins covered"; cat $D/err; exit 1; }
    sleep 0.1
done
[ -e /sys/fs/bpf/aios-sentinel/maps/CONFIG ] || { echo "ASSERT FAIL: the pins are still hidden"; exit 1; }
echo "uncovered: a mount over the pin directory, by the mount watch"

# The bpffs unmounts: the mount watch pins again.
umount -l /sys/fs/bpf || { echo "ASSERT FAIL: with --no-selfguard the bpffs did not unmount"; exit 1; }
i=0
until grep -qF "is pinned again" $D/err; do
    i=$((i + 1))
    [ "$i" -le 100 ] || { echo "ASSERT FAIL: the mount watch did not pin again"; cat $D/err; exit 1; }
    sleep 0.1
done
grep -F "mount watch:" $D/err
[ -e /sys/fs/bpf/aios-sentinel/maps/CONFIG ] || { echo "ASSERT FAIL: no pins after the re-pin"; exit 1; }
[ -e /sys/fs/bpf/aios-sentinel/links/guard_umount ] || { echo "ASSERT FAIL: no link pins after the re-pin"; exit 1; }
echo "pinned again on a fresh bpffs"

i=0
until [ "$(timeout 20 $CLI alerts --json | grep -c '"rule": "bpffs-tamper"')" -ge 2 ]; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: want 2 bpffs-tamper alerts (the cover, the re-pin)"; exit 1; }
    sleep 0.2
done
timeout 20 $CLI alerts --json >$D/alerts.json
critical_counts $D/alerts.json >$D/crit
cat $D/crit
grep -qx "unguarded-start 1" $D/crit || { echo "ASSERT FAIL: no unguarded-start"; exit 1; }
n=$(sed -n 's/^bpffs-tamper //p' $D/crit)
[ "${n:-0}" -ge 2 ] || { echo "ASSERT FAIL: $n bpffs-tamper alerts, want at least 2"; exit 1; }
[ "$(wc -l <$D/crit)" -eq 2 ] || { echo "ASSERT FAIL: other critical alerts"; exit 1; }
[ "$(cat $D/state)" = "ok" ] || { echo "ASSERT FAIL: state is $(cat $D/state)"; exit 1; }
test -d "/proc/$DAEMON" || { echo "ASSERT FAIL: the daemon died"; cat $D/err; exit 1; }
echo "pinwatch: PASS"
```

(The mount watch may raise more than one `bpffs-tamper` per event — a propagation change is reported too — so the count is "at least 2", as `guard_bpf_dead` asserted it, and nothing else critical.)

In `sentinel/tests/vm/scenarios/live_config.sh`, replace the last two lines

```sh
# (b) The kernel holds 10 s.
crash_and_time_the_lockdown 1
```

with

```sh
# (b) A restart in the same boot keeps what was put in force: the loader
#     stays revoked and the kernel holds 10 s, not the boot file's 30 s.
touch $D/crash1
wait "$DAEMON" || true
start 2
cat $D/err2
assert_contains $D/err2 "reusing the pinned kernel side"
assert_contains $D/err2 "restart: running from this boot's snapshot (generation gen-3)"
expect errno=1 "a revoked loader after a restart" "$L" prog kprobe
crash_and_time_the_lockdown 2
```

and the expectations line before it, `expect_criticals $D/alerts.json "config-changed 2" "self-guard 3"`, stays (it is read before the restart).

- [x] **Step 3: Run them to verify they fail**

Run: `cd sentinel && cargo test -p sentinel-rules -p sentineld`
Expected: FAIL to compile — ``cannot find function `read_files` ``, ``cannot find type `Snapshot` ``, ``cannot find function `restart_config` ``, ``no method named `raise_restart_ignored` ``.

Run: `cd sentinel && cargo run -q -p xtask -- vmtest restart_snapshot`
Expected: FAIL with `ASSERT FAIL: the first start wrote no snapshot`.

Run: `cd sentinel && cargo run -q -p xtask -- vmtest live_config`
Expected: FAIL with `ASSERT FAIL: 'restart: running from this boot's snapshot (generation gen-3)' not in /tmp/lc/err2`.

(`pinwatch` passes on the old code — it moves existing coverage; `guard_bpf_dead` is changed in Step 8.)

- [x] **Step 4: `read_files`**

In `sentinel/crates/sentinel-rules/src/lib.rs`, rename `load_dir` to `read_files` and change its signature line and doc comment to:

```rust
/// The rule files ([`is_rule_file_name`]) directly under `dir`, name ->
/// text, and one error per matching entry that could not be read: a
/// matching entry must be a regular file of at most 1 MiB (a symlink -- to
/// `/dev/zero`, say --, fifo, device or directory is an error, not something
/// to open and read). `Err` when `dir` itself cannot be read. What
/// [`load_dir`] loads and a restart snapshot keeps (S5 §2.4).
pub fn read_files(
    dir: &Path,
) -> Result<(BTreeMap<String, String>, Vec<RuleError>), Vec<RuleError>> {
```

replace its tail

```rust
    match load_files(&files) {
        Ok(rules) if errors.is_empty() => Ok(rules),
        Ok(_) => Err(errors),
        Err(mut more) => {
            errors.append(&mut more);
            Err(errors)
        }
    }
}
```

with

```rust
    Ok((files, errors))
}

/// Read every rule file directly under `dir` ([`read_files`]) and load them
/// as [`load_files`]. Returns the rules in load order, or every problem
/// found.
pub fn load_dir(dir: &Path) -> Result<Vec<Rule>, Vec<RuleError>> {
    let (files, mut errors) = read_files(dir)?;
    match load_files(&files) {
        Ok(rules) if errors.is_empty() => Ok(rules),
        Ok(_) => Err(errors),
        Err(mut more) => {
            errors.append(&mut more);
            Err(errors)
        }
    }
}
```

and change `let mut errors = Vec::new();` at the top of `read_files` to `let mut errors: Vec<RuleError> = Vec::new();` if inference needs it.

- [x] **Step 5: The snapshot**

In `sentinel/crates/sentineld/src/rundir.rs`:

Replace the module doc's `quarantine (and, from S5 §2.4, the restart snapshot)` with `quarantine, and the restart snapshot`; replace the imports with:

```rust
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use sentinel_rules::config::SentinelConfig;
use sentinel_sys::dirfd::Dir;

use crate::action::Quarantine;
```

add after `pub const QUARANTINE_DIR: &str = "quarantine";`:

```rust
/// The restart snapshot's directory and file.
pub const LIVE_DIR: &str = "live";
pub const SNAPSHOT: &str = "snapshot.json";

/// What a start was told (S5 §2.4 (A)): the flags and paths a release build
/// accepts, the parsed `sentinel.toml` and the rule files. The debug-only
/// system paths and test triggers are no part of it: a release build parses
/// none of them, so no unit drop-in can use them.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub no_selfguard: bool,
    pub no_enforce: bool,
    pub config_path: PathBuf,
    pub rules_path: PathBuf,
    pub alerts: PathBuf,
    pub socket: PathBuf,
    pub state: PathBuf,
    pub home_binds: Option<PathBuf>,
    pub generation_file: PathBuf,
    /// The parsed, valid `sentinel.toml`; `None` when it was unusable.
    pub config: Option<SentinelConfig>,
    /// The rule files, name -> text; `None` when they could not all be read.
    pub rules: Option<BTreeMap<String, String>>,
}

/// The restart snapshot (S5 §2.4 (A)): what the first start of this boot
/// was told, and what is in force now. A restart runs from it.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    /// What the first start of this boot was told. Never changes.
    pub boot: Settings,
    /// The `[sentinel]` config in force: the boot config tightened by every
    /// `LoadGeneration` since.
    pub config: SentinelConfig,
    /// The latest `LoadGeneration`'s config: what the next one diffs against.
    pub latest: SentinelConfig,
    /// The rule files in force, and their generation.
    pub rules: BTreeMap<String, String>,
    pub generation: String,
}

impl Snapshot {
    /// The snapshot a start writes from what it was told: its config and
    /// rules must be usable.
    pub fn first(own: &Settings, generation: &str) -> Result<Snapshot, String> {
        let config = own
            .config
            .clone()
            .ok_or_else(|| "its own sentinel.toml is unusable".to_string())?;
        let rules = own
            .rules
            .clone()
            .ok_or_else(|| "its own rule files cannot be read".to_string())?;
        Ok(Snapshot {
            boot: own.clone(),
            latest: config.clone(),
            config,
            rules,
            generation: generation.to_string(),
        })
    }
}

/// The fields of `own` that differ from `boot`, by the name an operator
/// knows them by, in a fixed order.
pub fn ignored_fields(boot: &Settings, own: &Settings) -> Vec<&'static str> {
    let mut v = Vec::new();
    if own.no_selfguard != boot.no_selfguard {
        v.push("--no-selfguard");
    }
    if own.no_enforce != boot.no_enforce {
        v.push("--no-enforce");
    }
    if own.config_path != boot.config_path {
        v.push("--config");
    }
    if own.rules_path != boot.rules_path {
        v.push("--rules");
    }
    if own.alerts != boot.alerts {
        v.push("--alerts");
    }
    if own.socket != boot.socket {
        v.push("--socket");
    }
    if own.state != boot.state {
        v.push("--state");
    }
    if own.home_binds != boot.home_binds {
        v.push("--home-binds");
    }
    if own.generation_file != boot.generation_file {
        v.push("--generation-file");
    }
    if own.config != boot.config {
        v.push("sentinel.toml");
    }
    if own.rules != boot.rules {
        v.push("rule files");
    }
    v
}

/// How this start runs (S5 §2.4 (A)).
#[derive(Debug, Clone, PartialEq)]
pub struct StartPlan {
    pub snapshot: Snapshot,
    /// What this start was told that differs from the snapshot's boot
    /// settings, and is ignored.
    pub ignored: Vec<&'static str>,
    /// A restart found no usable snapshot: why.
    pub lost: Option<String>,
    /// Write `snapshot` once the kernel side is up: a first start, or a
    /// restart that lost it.
    pub write: bool,
}

/// Decide how a start runs (S5 §2.4 (A)): a first start (no pins) from
/// what it was told, a restart from the saved snapshot -- or, with none
/// usable, from what it was told, which must then be complete.
pub fn plan_start(
    restart: bool,
    own: &Settings,
    saved: Option<Result<Snapshot, String>>,
    generation: &str,
) -> Result<StartPlan, String> {
    match (restart, saved) {
        (true, Some(Ok(snapshot))) => Ok(StartPlan {
            ignored: ignored_fields(&snapshot.boot, own),
            snapshot,
            lost: None,
            write: false,
        }),
        (true, saved) => {
            let why = match saved {
                Some(Err(e)) => e,
                _ => "no snapshot".to_string(),
            };
            let snapshot = Snapshot::first(own, generation)
                .map_err(|e| format!("a restart with no usable snapshot ({why}), and {e}"))?;
            Ok(StartPlan {
                snapshot,
                ignored: Vec::new(),
                lost: Some(why),
                write: true,
            })
        }
        (false, _) => Ok(StartPlan {
            snapshot: Snapshot::first(own, generation)?,
            ignored: Vec::new(),
            lost: None,
            write: true,
        }),
    }
}

/// A complete set of settings, for tests.
#[cfg(test)]
pub(crate) fn test_settings() -> Settings {
    Settings {
        no_selfguard: false,
        no_enforce: false,
        config_path: "/etc/aios/sentinel/sentinel.toml".into(),
        rules_path: "/etc/aios/sentinel/rules.d".into(),
        alerts: "/var/log/aios/sentinel".into(),
        socket: "/run/aios-sentinel/io.aios.Sentinel".into(),
        state: "/run/aios-sentinel/state".into(),
        home_binds: Some("/etc/aios/sentinel/home-binds".into()),
        generation_file: "/etc/aios/generation.toml".into(),
        config: Some(SentinelConfig::default()),
        rules: Some(BTreeMap::from([(
            "p.toml".to_string(),
            "# no rules\n".to_string(),
        )])),
    }
}
```

In `pub struct RunDir`, add a field `live: Dir,`; in `RunDir::open` replace

```rust
        let root = Dir::open(path)?;
        let quarantine = root.subdir(QUARANTINE_DIR)?;
        Ok(RunDir { root, quarantine })
```

with

```rust
        let root = Dir::open(path)?;
        let quarantine = root.subdir(QUARANTINE_DIR)?;
        let live = root.subdir(LIVE_DIR)?;
        Ok(RunDir {
            root,
            quarantine,
            live,
        })
```

and add to `impl RunDir`, after `records`:

```rust
    /// Keep the snapshot for a restart in this boot.
    pub fn save_snapshot(&self, s: &Snapshot) -> io::Result<()> {
        let body = serde_json::to_vec_pretty(s).map_err(io::Error::other)?;
        self.live.write_atomic(SNAPSHOT, &body)
    }

    /// The saved snapshot: `None` when there is none (the first start of a
    /// boot), `Err` when it cannot be read or its config does not validate.
    pub fn snapshot(&self) -> Option<Result<Snapshot, String>> {
        if !self.live.exists(SNAPSHOT) {
            return None;
        }
        Some(
            self.live
                .read_to_string(SNAPSHOT)
                .map_err(|e| e.to_string())
                .and_then(|t| serde_json::from_str::<Snapshot>(&t).map_err(|e| e.to_string()))
                .and_then(|s| {
                    let mut p = sentinel_rules::config::validate(&s.config);
                    p.extend(sentinel_rules::config::validate(&s.latest));
                    if p.is_empty() {
                        Ok(s)
                    } else {
                        Err(p.join("; "))
                    }
                }),
        )
    }
```

(`self.root` is now read only by `path()`; it stays held: the snapshot's and the records' directories hang on it.)

- [x] **Step 6: The restart's `CONFIG`, tightened against the pin**

In `sentinel/crates/sentineld/src/loader.rs`, add after `restart_needs_self_mark`:

```rust
/// The `CONFIG` a restart writes (S5 §2.4 (A)): what it was told, never
/// looser than what the pinned kernel side holds -- a set `CFG_SELFGUARD` or
/// `CFG_ENFORCE` stays set, `lockdown_after_ns` never rises. Its own tgid,
/// `/usr` mount and namespace are taken as they are now. The snapshot says
/// the same as the pin; this is what holds when the snapshot was lost.
pub fn restart_config(
    pinned: &sentinel_common::wire::KConfig,
    wanted: &sentinel_common::wire::KConfig,
) -> sentinel_common::wire::KConfig {
    use sentinel_common::wire::{CFG_ENFORCE, CFG_SELFGUARD};
    let keep = pinned.flags & (CFG_ENFORCE | CFG_SELFGUARD);
    let after = if pinned.lockdown_after_ns != 0 {
        wanted.lockdown_after_ns.min(pinned.lockdown_after_ns)
    } else {
        wanted.lockdown_after_ns
    };
    sentinel_common::wire::KConfig {
        flags: wanted.flags | keep,
        lockdown_after_ns: after,
        ..*wanted
    }
}
```

In `RealKernel::restart`, replace `k.config(st.cfg)?;` with:

```rust
        // S5 §2.4 (A): never looser than the pinned kernel side.
        let pinned = array::<PodConfig>(&mut k.bpf, "CONFIG")?
            .get(&0, 0)
            .map_err(|e| KernelError(format!("pinned CONFIG: {e}")))?
            .0;
        let cfg = restart_config(&pinned, &st.cfg);
        if cfg.flags != st.cfg.flags || cfg.lockdown_after_ns != st.cfg.lockdown_after_ns {
            eprintln!("sentineld: restart: CONFIG kept no looser than the pinned kernel side");
        }
        k.config(cfg)?;
```

and add to `impl RealKernel`, after `heartbeat_writer`:

```rust
    /// The `CONFIG` the kernel holds now: after a restart, what
    /// `restart_config` made of this start's (S5 §2.4).
    pub fn kconfig(&mut self) -> Result<sentinel_common::wire::KConfig, KernelError> {
        array::<PodConfig>(&mut self.bpf, "CONFIG")?
            .get(&0, 0)
            .map(|c| c.0)
            .map_err(|e| KernelError(format!("CONFIG: {e}")))
    }
```

- [x] **Step 7: The daemon keeps the snapshot current**

In `sentinel/crates/sentineld/src/daemon.rs`:

Add to `pub struct Daemon`, after `pub lockdown_after_ns: u64,`:

```rust
    /// The restart snapshot (S5 §2.4 (A)), kept current by every
    /// `LoadGeneration`. `None` in tests that do not need it.
    pub snapshot: Option<crate::rundir::Snapshot>,
```

and `snapshot: None,` to the literal in `Daemon::new` after `lockdown_after_ns,`.

In `load_generation`, replace the block from `let loaded = match source {` through `let Some(next) = next.filter(|_| errors.is_empty()) else { return Err(errors); };` with:

```rust
        // The rule files themselves: the restart snapshot keeps them (S5 §2.4).
        let files = match source {
            RuleSource::Files(files) => Ok(files.clone()),
            RuleSource::Dir(dir) => match sentinel_rules::read_files(dir) {
                Ok((files, errs)) if errs.is_empty() => Ok(files),
                Ok((_, errs)) | Err(errs) => Err(errs),
            },
        }
        .map_err(|errs| errs.iter().map(|e| e.to_string()).collect::<Vec<_>>());
        let next = match files.and_then(|files| {
            sentinel_rules::load_files(&files)
                .map_err(|errs| errs.iter().map(|e| e.to_string()).collect::<Vec<_>>())
                .and_then(|rules| {
                    crate::engine::RuleSet::compile(rules)
                        .map(|n| (files, n))
                        .map_err(|errs| errs.iter().map(|e| e.to_string()).collect::<Vec<_>>())
                })
        }) {
            Ok(n) => Some(n),
            Err(mut e) => {
                errors.append(&mut e);
                None
            }
        };
        let Some((files, next)) = next.filter(|_| errors.is_empty()) else {
            return Err(errors);
        };
```

and replace `self.generation = generation.to_string();` (after `self.rules = next;` and the `config_latest` update) with:

```rust
        self.generation = generation.to_string();
        // What is in force now, for a restart in this boot (S5 §2.4 (A)).
        self.save_snapshot(Some(files), Some(generation));
```

At the start of `live_config_failed`'s body add `self.save_snapshot(None, None);` (a partial tightening must survive a restart too). Add to `impl Daemon`, after `live_config_failed`:

```rust
    /// Keep what is in force for a restart in this boot (S5 §2.4 (A)): the
    /// enforced and latest configs, and the rules and generation when they
    /// changed. A failure is logged; the snapshot on disk stays the last good one.
    fn save_snapshot(
        &mut self,
        rules: Option<std::collections::BTreeMap<String, String>>,
        generation: Option<&str>,
    ) {
        let (Some(run), Some(s)) = (&self.run, &mut self.snapshot) else {
            return;
        };
        if let Some(r) = rules {
            s.rules = r;
        }
        if let Some(g) = generation {
            s.generation = g.to_string();
        }
        s.config = self.config.clone();
        s.latest = self.config_latest.clone();
        if let Err(e) = run.save_snapshot(s) {
            eprintln!("sentineld: cannot keep the restart snapshot: {e}");
        }
    }

    /// A restart was told other settings than the boot's first start (S5
    /// §2.4 (A)): they are ignored until a reboot -- a unit drop-in plus a
    /// crash cannot lower the protection.
    pub fn raise_restart_ignored(&mut self, fields: &[&str], now_ms: u64) {
        let mut a = self.blank_alert("restart-config-ignored", "critical", "alerted");
        a.ts = Self::format_ts(now_ms);
        a.message = format!(
            "this restart was told other settings than the first start of this boot ({}); \
             it runs from that start's snapshot, and the change takes a reboot",
            fields.join(", ")
        );
        a.event = serde_json::json!({ "on": "start", "ignored": fields });
        self.raise(a);
    }

    /// A restart found no usable snapshot (S5 §2.4 (A)): it runs from its
    /// own settings, CONFIG kept no looser than the pinned kernel side.
    pub fn raise_snapshot_missing(&mut self, why: &str, now_ms: u64) {
        let mut a = self.blank_alert("restart-snapshot-missing", "critical", "alerted");
        a.ts = Self::format_ts(now_ms);
        a.message = format!(
            "this restart found no usable snapshot of the boot's first start ({why}): it runs \
             from its own command line and /etc, with CONFIG no looser than the pinned one"
        );
        a.event = serde_json::json!({ "on": "start", "error": why });
        self.raise(a);
    }
```

- [x] **Step 8: `main` runs from the plan**

In `sentinel/crates/sentineld/src/main.rs`:

Add `use sentinel_common::wire::{CFG_ENFORCE, CFG_SELFGUARD};` to the imports. Add after `fn wedge_trigger` (the release variant):

```rust
/// The `[sentinel]` config at `path`, validated; absent means the documented
/// defaults (§11.1). The error is what a first start exits with.
fn read_config(path: &std::path::Path) -> Result<sentinel_rules::config::SentinelConfig, String> {
    let config = match std::fs::read_to_string(path) {
        Ok(raw) => sentinel_rules::config::parse(&raw)
            .map_err(|e| format!("{}: {e}", path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            sentinel_rules::config::SentinelConfig::default()
        }
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let problems = sentinel_rules::config::validate(&config);
    if !problems.is_empty() {
        return Err(format!("{}: {}", path.display(), problems.join("; ")));
    }
    Ok(config)
}

/// What `sentinel_rules::read_files` returns.
type ReadRules = Result<
    (std::collections::BTreeMap<String, String>, Vec<sentinel_rules::RuleError>),
    Vec<sentinel_rules::RuleError>,
>;

/// The message a first start exits with when its rule files cannot all be read.
fn rule_files_ok(r: &ReadRules) -> Result<(), String> {
    let errs = match r {
        Ok((_, e)) | Err(e) => e,
    };
    if errs.is_empty() {
        return Ok(());
    }
    Err(format!(
        "invalid rules: {}",
        errs.iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("; ")
    ))
}
```

Replace everything in `main` from the comment `// 1. Configuration. An absent file means the documented defaults (§11.1).` through the closing brace of the block that starts the `sigterm` thread (`sentineld::threads::start("sigterm", move || take_sigterm(sigterm, shutdown, state))?;` and its `}`) with:

```rust
    // 1. What this start was told (S5 §2.4 (A)): its flags and paths, the
    //    config and the rule files. The first start of a boot runs from it
    //    and keeps it as the snapshot; a restart runs from the snapshot.
    let told_config = read_config(&cli.config);
    let told_rules = sentinel_rules::read_files(&cli.rules);
    let own = sentineld::rundir::Settings {
        no_selfguard: cli.no_selfguard,
        no_enforce: cli.no_enforce,
        config_path: cli.config.clone(),
        rules_path: cli.rules.clone(),
        alerts: cli.alerts.clone(),
        socket: cli.socket.clone(),
        state: cli.state.clone(),
        home_binds: cli.home_binds.clone(),
        generation_file: cli.generation_file.clone(),
        config: told_config.as_ref().ok().cloned(),
        rules: match &told_rules {
            Ok((files, errors)) if errors.is_empty() => Some(files.clone()),
            _ => None,
        },
    };
    let restart =
        sentineld::loader::pins_complete(std::path::Path::new(sentineld::loader::PIN_ROOT));
    if !restart {
        // A first start, as ever: an unusable config is fatal, and
        // `enable = false` exits before anything touches BPF or /run.
        let config = told_config.clone().map_err(|e| anyhow::anyhow!(e))?;
        if !config.enable {
            // Ready first: under `Type=notify` an exit before READY=1 is a failed start.
            status::notify(&status::disabled_payload());
            eprintln!("sentineld: disabled by configuration; exiting");
            std::process::exit(status::EXIT_DISABLED);
        }
        if let Err(e) = rule_files_ok(&told_rules) {
            bail!(e);
        }
    }

    // 1b. The run directory (S5 §2.3): held open before the kernel side,
    //     which guards it. Made 0755 first -- Dir::open would make it 0750
    //     -- as the varlink socket in it serves the wheel group.
    let run_path = std::path::Path::new(sentineld::rundir::SENTINEL_RUN);
    std::fs::create_dir_all(run_path)
        .with_context(|| format!("cannot create {}", run_path.display()))?;
    let run = sentineld::rundir::RunDir::open(run_path)
        .with_context(|| format!("cannot open {}", run_path.display()))?;

    // 1c. The start plan: a restart re-runs from the snapshot (S5 §2.4 (A)).
    let generation = std::fs::read_to_string(&cli.generation_file)
        .map_err(|e| e.to_string())
        .and_then(|t| sentineld::daemon::parse_generation(&t));
    if let Err(e) = &generation {
        eprintln!(
            "sentineld: no booted generation from {}: {e}",
            cli.generation_file.display()
        );
    }
    let saved = if restart { run.snapshot() } else { None };
    let plan = sentineld::rundir::plan_start(
        restart,
        &own,
        saved,
        generation.as_deref().unwrap_or(""),
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    if restart && plan.lost.is_none() {
        eprintln!(
            "sentineld: restart: running from this boot's snapshot (generation {})",
            plan.snapshot.generation
        );
    }
    if !plan.ignored.is_empty() {
        eprintln!("sentineld: restart: ignoring {}", plan.ignored.join(", "));
    }
    if let Some(why) = &plan.lost {
        eprintln!("sentineld: restart without a snapshot ({why}): running from its own settings");
    }
    let snap = plan.snapshot.clone();
    let boot = snap.boot.clone();
    let config = snap.config.clone();

    // 2. Rules: the snapshot's. Invalid rules are a load failure (§12).
    let loaded = sentinel_rules::load_files(&snap.rules).map_err(|errs| {
        anyhow::anyhow!(
            "invalid rules: {}",
            errs.iter()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("; ")
        )
    })?;
    let rules = RuleSet::compile(loaded).map_err(|errs| {
        anyhow::anyhow!(
            "rules do not compile: {}",
            errs.iter()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("; ")
        )
    })?;

    let lockdown_after_ns = sentinel_rules::validate::parse_duration_ms(&config.lockdown_after)
        .map(|ms| ms * 1_000_000)
        .map_err(|e| anyhow::anyhow!("lockdown_after: {e}"))?;

    // 3. Load the kernel object. A failure here exits, pinning nothing (§12).
    let guarded = vec![
        boot.alerts.clone(),
        PathBuf::from(sentineld::loader::PIN_ROOT),
        PathBuf::from(sentineld::rundir::SENTINEL_RUN),
    ];
    let loaders: Vec<PathBuf> = config.bpf_loaders.iter().map(PathBuf::from).collect();
    let mut real = RealKernel::load(
        lockdown_after_ns,
        !boot.no_enforce,
        !boot.no_selfguard,
        &rules.tables,
        &guarded,
        &loaders,
        &system_paths(&cli).as_paths(),
    )
    .map_err(|e| anyhow::anyhow!("cannot start the kernel side: {e}"))?;
    if plan.write {
        // Kept once the kernel side is up: a failed first start leaves none.
        if let Err(e) = run.save_snapshot(&snap) {
            eprintln!("sentineld: warning: cannot keep the restart snapshot: {e}");
        }
    }
    // What the kernel holds: on a restart, never looser than the pin.
    let kconfig = real
        .kconfig()
        .map_err(|e| anyhow::anyhow!("cannot read CONFIG back: {e}"))?;
    {
        let shutdown = real.shutdown_exe;
        let state = boot.state.clone();
        sentineld::threads::start("sigterm", move || take_sigterm(sigterm, shutdown, state))?;
    }
```

Then, further down in `main`:

- `let binds = match &cli.home_binds {` → `let binds = match &boot.home_binds {`.
- `let mut store = Store::open(&cli.alerts)` → `let mut store = Store::open(&boot.alerts)`.
- After the `let mut daemon = Daemon::new( … );` statement add:

```rust
    // The snapshot's view of the latest load, what CONFIG holds, and the
    // snapshot itself, kept current by LoadGeneration (S5 §2.4).
    daemon.config_latest = snap.latest.clone();
    daemon.lockdown_after_ns = kconfig.lockdown_after_ns;
    daemon.snapshot = Some(snap.clone());
```

- Replace the `match std::fs::read_to_string(&cli.generation_file) … { Ok(g) => daemon.generation = g, Err(e) => eprintln!(…), }` statement with `daemon.generation = snap.generation.clone();` (its error was logged in step 1c).
- Replace `daemon.raise_unguarded(cli.no_enforce, cli.no_selfguard, now);` with:

```rust
        // What the kernel holds, not what this start was told.
        daemon.raise_unguarded(
            kconfig.flags & CFG_ENFORCE == 0,
            kconfig.flags & CFG_SELFGUARD == 0,
            now,
        );
        if !plan.ignored.is_empty() {
            daemon.raise_restart_ignored(&plan.ignored, now);
        }
        if let Some(why) = &plan.lost {
            daemon.raise_snapshot_missing(why, now);
        }
```

- `sentineld::varlink::bind(&cli.socket)` and its `.with_context(|| format!("cannot bind {}", cli.socket.display()))` → `&boot.socket` and `boot.socket.display()`.
- `rules_dir: cli.rules.clone(),` → `rules_dir: boot.rules_path.clone(),`.
- `status::write_state(&cli.state, health)` and its context → `&boot.state` and `boot.state.display()`.

`grep -n 'cli\.\(alerts\|socket\|state\|rules\|home_binds\|no_selfguard\|no_enforce\)' crates/sentineld/src/main.rs` then prints only lines of step 1 (`read_files(&cli.rules)` and the `own` literal).

- [x] **Step 9: The restart scenarios run one set of paths**

In `sentinel/tests/vm/scenarios/lockdown_report.sh`: in `start()`, replace `--socket "/tmp/lk/sock$n" \` with `--socket /tmp/lk/sock \`; replace both `--socket /tmp/lk/sock2` with `--socket /tmp/lk/sock`. (The second daemon's `--shutdown-exe /proc/1/exe` is a debug-only flag outside the snapshot: it still takes effect.)

In `sentinel/tests/vm/scenarios/restart_trusted.sh`: in the restart (`# (b) the restart, on the pins, with the guard on`), replace `--socket $D/sock2 --state $D/state >$D/out2 2>$D/err2 &` with `--socket $D/sock1 --state $D/state >$D/out2 2>$D/err2 &`; replace both `$CLI --socket $D/sock2` with `$CLI --socket $D/sock1`. (Its other starts are refused at the kernel side before they open anything, as before; they now log `restart: ignoring …` first.)

In `sentinel/tests/vm/scenarios/guard_bpf_dead.sh`:

- In the header comment, replace

```sh
# ran as critical self-guard alerts. Started with --no-selfguard, nothing
# refuses a mount over the pin directory (with the guard on, the file guard
# does): the restart's mount watch unmounts it; nor an unmount of the bpffs:
# the watch pins every map and link again on a fresh bpffs. Each is a
# critical bpffs-tamper alert.
```

with

```sh
# ran as critical self-guard alerts. (The mount watch with the guard off is
# pinwatch: since S5 §2.4 a restart keeps the first start's guard.)
```

- In `start()`, replace `--socket "$D/sock$n" --state "$D/state$n" >"$D/out$n" 2>"$D/err$n" &` with `--socket $D/sock --state $D/state >"$D/out$n" 2>"$D/err$n" &`.
- Replace

```sh
# A trusted restart reuses the pins and stores what was refused meanwhile.
# --no-selfguard: for the re-pin below.
start 2 --no-selfguard
```

with

```sh
# A trusted restart reuses the pins and stores what was refused meanwhile.
start 2
```

- Replace `$CLI --socket $D/sock2 alerts --json >$D/alerts.json 2>&1 || {` with `$CLI --socket $D/sock alerts --json >$D/alerts.json 2>&1 || {`.
- Delete everything from the line `# With the guard off, a mount over the pin directory hides the pins until` through the line `[ "$(cat $D/state2)" = "ok" ] || { echo "ASSERT FAIL: state is $(cat $D/state2)"; exit 1; }` and put in its place:

```sh
[ "$(cat $D/state)" = "ok" ] || { echo "ASSERT FAIL: state is $(cat $D/state)"; exit 1; }
```

(The remaining `test -d "/proc/$PID"`, `# D2 stays up; VM teardown reaps it.` and `echo "guard_bpf_dead: PASS"` stay.)

- [x] **Step 10: Run the tests, the scenarios and the suite**

Run: `cd sentinel && cargo test --workspace`
Expected: PASS, the ten new tests included; `tests/disabled.rs` passes (a first start on the host: no pins).

Run: `cd sentinel && cargo run -q -p xtask -- vmtest restart_snapshot && cargo run -q -p xtask -- vmtest live_config && cargo run -q -p xtask -- vmtest pinwatch`
Expected: all PASS. `restart_snapshot` prints `first start: exec from /dev/shm refused, snapshot written`, `the restart serves the first start's socket, state and store`, `the guard stayed on: root's SIGKILL refused`, `the rules and enforce stayed: exec from /dev/shm refused`, `restart-config-ignored names: --no-selfguard, …, rule files`, `critical alerts: restart-config-ignored 1 self-guard 1 unclean-restart 1 `, `the lockdown armed ~10xxx ms after the restart crashed`, `restart_snapshot: PASS`; `live_config` adds `a revoked loader after a restart: errno=1` before its lockdown timing.

Run: `cd sentinel && cargo run -q -p xtask -- vmtest all`
Expected: `50/50 scenarios passed` — `lockdown_report`, `restart_trusted` and `guard_bpf_dead` with one socket per boot; `lockdown_pid1`, `ring_full`, `quarantine_adopt` unchanged (their restarts differ from the first start only in debug-only flags).

- [x] **Step 11: README, gates and commit**

In `sentinel/tests/vm/README.md`: in the `guard_bpf_dead` row replace `A trusted restart stores those refusals as critical \`self-guard\` alerts, and with \`--no-selfguard\` its mount watch unmounts a mount over the pin directory and pins every map and link again on a fresh bpffs after the bpffs is unmounted (each a critical \`bpffs-tamper\` alert).` with `A trusted restart stores those refusals as critical \`self-guard\` alerts.`; append to the `live_config` row ` A daemon restarted on the pins keeps both (from the snapshot).`; add after `ptrace`:

```markdown
| `pinwatch` | With the guard off (a first start with `--no-selfguard`), the mount watch unmounts a mount over the pin directory and, after the bpffs is unmounted, pins every map and link again on a fresh bpffs; each is a critical `bpffs-tamper` alert. |
```

and after `restart_trusted`:

```markdown
| `restart_snapshot` | A restart told `--no-selfguard --no-enforce`, an empty rule directory, `enable = false`, a longer `lockdown_after`, a new loader and other paths runs from the boot's snapshot instead: its kill is refused, exec from `/dev/shm` is still refused, it serves the first start's socket, state and store, stays up, raises one critical `restart-config-ignored` naming every field, and after its crash the lockdown arms at the snapshot's 10 s. |
```

Run the gates. Expected: PASS, `50/50 scenarios passed`, `ls sentinel/tests/vm/scenarios/*.sh | wc -l` prints 50.

```bash
git add sentinel/crates/sentinel-rules/src/lib.rs sentinel/crates/sentinel-rules/tests/load_dir.rs \
  sentinel/crates/sentineld/src/rundir.rs sentinel/crates/sentineld/src/loader.rs \
  sentinel/crates/sentineld/src/daemon.rs sentinel/crates/sentineld/src/main.rs \
  sentinel/tests/vm/scenarios/restart_snapshot.sh sentinel/tests/vm/scenarios/pinwatch.sh \
  sentinel/tests/vm/scenarios/live_config.sh sentinel/tests/vm/scenarios/lockdown_report.sh \
  sentinel/tests/vm/scenarios/restart_trusted.sh sentinel/tests/vm/scenarios/guard_bpf_dead.sh \
  sentinel/tests/vm/README.md
git commit -F - <<'MSG'
feat(sentineld): a restart re-runs from the boot's snapshot, never its own flags (S5 §2.4, Task 14)

The first start of a boot keeps what it was told and what is in force in
/run/aios-sentinel/live/snapshot.json; LoadGeneration keeps it current. A
restart runs from it, ignores its own command line and /etc with a critical
restart-config-ignored, and writes CONFIG no looser than the pinned one.
VM: restart_snapshot; live_config restarts; the guard-off mount watch moves
from guard_bpf_dead to pinwatch.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---
## Task 15: Full verification, the installed system, the ABI notes and the spec

**Files:**
- Modify: `sentinel/crates/sentinel-ebpf/README.md`, `docs/superpowers/specs/2026-12-02-sentinel-s5-design.md` (§1.8's three **→ §2** items; *As built* notes under §2.1–§2.6; a new §2.8), `sentinel/tests/vm/README.md` (check), this plan's Status line

Shutdown behaviour changed (Tasks 3, 4, 9, 14: the lockdown exemption, the final SIGTERM, the guarded run directory, the start path), so besides the gates this task builds the ISO and runs the installed-system session, whose tests reboot four times (`tests/e2e/test_e2e.py`: tests 03, 06, 07, 08) — a stalled shutdown or a daemon that does not come back fails them.

**Risky steps:** `make e2e` is the first run of the new code under systemd 262: the unit's `Type=notify` readiness (the start path moved), the guarded `/run/aios-sentinel` next to systemd-created entries, and `systemd-shutdown`'s final SIGTERM. A failure there is a finding for the as-built notes, not something to paper over: fix it in its own commit before this one.

- [x] **Step 1: The whole suite**

Run:

```bash
cd sentinel && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
cd ../aios-cli && cargo fmt --all -- --check && cargo test --workspace --all-features
cd .. && make check
```

Expected: PASS throughout — fmt and clippy clean in both workspaces, every test, the eBPF object build, the static `sentineld` check, shellcheck (the eight new scenarios included), bats, `unit-check`, pytest.

- [x] **Step 2: Every VM scenario**

Run: `cd sentinel && cargo run -q -p xtask -- vmtest all 2>&1 | tail -60`
Expected: `50/50 scenarios passed` — the 42 after §1 plus `ring_full`, `flood_heartbeat`, `lockdown_pid1`, `sigterm_final`, `quarantine_adopt`, `live_config`, `restart_snapshot`, `pinwatch`. `ls sentinel/tests/vm/scenarios/*.sh | wc -l` prints 50, and `grep -c '^| \`' sentinel/tests/vm/README.md` prints 50.

- [x] **Step 3: The installed system** (2026-12-04: `make iso SUDO=` + `make e2e` 9/9 on 5198624's code; two earlier runs failed on transient VM network — mirror DNS, package retrieval — and passed on rerun with the same ISO)

Run:

```bash
export PATH="$PWD/build/hosttools/bin:$PWD/build/hosttools/root/usr/bin:$PATH"
make iso SUDO=
make e2e
```

Expected: the ISO builds unprivileged; `make e2e` passes every test of `tests/e2e/test_e2e.py` (install, gen-1 boot with `aios-sentinel` active and state `ok`, the reboots of tests 03, 06, 07 and 08 completing with no stall, the gen-2 apply reporting its Sentinel lines). If a reboot times out, read the serial log the harness keeps for the shutdown: `systemd-shutdown` must send its SIGTERM and the daemon must be gone at once (no `Waiting for process: sentineld`).

- [x] **Step 4: The kernel ABI notes**

In `sentinel/crates/sentinel-ebpf/README.md`:

- Line 9: `25 maps (\`MAP_NAMES\`)` → `26 maps (\`MAP_NAMES\`)`.
- In the `## Maps` table, after the `BPF_LOADERS` row, add:

```markdown
| `LOADER_GEN` | array | `u32` → `u32` | 1 | daemon | the generation loader marks are made under; a bump revokes every loader mark already given (S5 §2.4) |
```

- In `## TRUST marks and exec safety`, replace the first bullet's `` `MARK_LOADER` if it is in `BPF_LOADERS` `` with `` a loader mark if it is in `BPF_LOADERS` — `MARK_LOADER` with the `LOADER_GEN` value of the moment in bits 8–31 (`loader_mark`); the loader checks (`bpf_refusal`, `guard_prog_load`, `guard_bpf_prog`) count it only while `LOADER_GEN[0]` still holds that value (`current_is_loader`, S5 §2.4) ``.
- In `## Load sequence`, restart step 6: `Write \`CONFIG\`` → `Write \`CONFIG\`, never looser than the pinned one (\`restart_config\`: \`CFG_SELFGUARD\`/\`CFG_ENFORCE\` kept, \`lockdown_after_ns\` never raised; S5 §2.4)`, and `\`BPF_LOADERS\`, \`DENY_KFUNCS\`` → `\`BPF_LOADERS\` (an entry dropped bumps \`LOADER_GEN\`), \`DENY_KFUNCS\``. After the restart list's last paragraph (the `main.rs` one), add: `What a start runs from (S5 §2.4 (A)): the first start of a boot from its command line and \`/etc\`, kept in \`/run/aios-sentinel/live/snapshot.json\` once its kernel side is up; a restart from that snapshot, whatever it was told (\`restart-config-ignored\`). \`LoadGeneration\` keeps the snapshot current.`
- Replace the whole `## Heartbeat and lockdown` list with:

```markdown
- The daemon's heartbeat thread writes `HEARTBEAT[0] = CLOCK_MONOTONIC` ns every 500 ms through its own fd on the map, taking no lock, and only while the drain thread made progress since its last tick (S5 §2.6): a wedged daemon lets the lockdown arm.
- The kernel is locked down while `HEARTBEAT[0] != 0` and `now - HEARTBEAT[0] > CONFIG.lockdown_after_ns`. Then `exec` refuses every exec not from the `/usr` mount (`LOCKDOWN_COUNTS[1]`) and `connect` every non-loopback, non-`AF_UNIX` connect (`LOCKDOWN_COUNTS[0]`) — except PID 1 while it runs `SHUTDOWN_EXE` (systemd-shutdown: the exitrd's shutdown and its network unmounts, S5 §2.1). `LoadGeneration` may lower `lockdown_after_ns` at once (never below 1 s), never raise it (S5 §2.4).
- Every hook that can deny — exec, connect, listen, device open, ptrace, bpf, task_kill — decides before it reserves ring space: the lockdown, then the rules over 28 bytes of facts built on the BPF stack (`facts_kern::judge`: one `ACTIVE_SET` read, the task core) with no per-CPU scratch. The reservation only records: a full ring loses the record (counted in `DROPS`), never the verdict (S5 §2.5).
- The pinned programs keep every self-guard while no daemon runs; the lockdown is what answers a dead daemon. The final SIGTERM (PID 1 as systemd-shutdown) makes the daemon `cgroup.kill` every quarantine, write `stopped` and `_exit(0)` (S5 §2.2).
```

- [x] **Step 5: The spec**

In `docs/superpowers/specs/2026-12-02-sentinel-s5-design.md`:

In §1.8, append to each of the three **→ §2** bullets: to the `CONFIG`-overwrite one ` *Closed by §2.4 (A): a restart runs from the boot's snapshot, and its \`CONFIG\` write is tightened against the pin.*`; to the drain-lock one ` *Closed by §2.6.*`; to the full-ring one ` *Closed by §2.5.*`

After the last paragraph of §2.1, add:

```markdown
*As built.* `guard::pid1_shutting_down()` -- tgid 1 in the initial pid namespace, PID 1's `mm->exe_file` `FileId` equal to `SHUTDOWN_EXE` -- is evaluated only once `lockdown_active()` holds, in the exec and connect checks. The VM scenario `lockdown_pid1` names virtme-ng-init (`--shutdown-exe /proc/1/exe`: virtme-ng execs it from the root filesystem before it mounts the VM's overlays, so the kernel's and `statx`'s identities agree) and drives PID 1's `execve` and `connect` through `ptrace`.
```

After the last bullet of §2.2, add:

```markdown
*As built.* The SIGTERM thread of §1 calls `lifecycle::on_sigterm`: PID 1's executable (`statx` of `/proc/1/exe`) must be the start's systemd-shutdown; it then writes `cgroup.kill` in every `aios-sentinel.slice/q-*` directory it finds in cgroupfs -- not the registry, and with no lock, so a wedged daemon still clears the way -- writes `stopped` and calls `_exit(0)`. The mask is the default manifest's `[services] mask`, where every unit choice lives (the validator refuses only core units there). `unclean-restart` is raised by every start on reused pins whose `HEARTBEAT` is non-zero.
```

After the last bullet of §2.3, add:

```markdown
*As built.* The run directory is a constant, `/run/aios-sentinel`, created `0755` (the varlink socket in it serves `wheel`) and opened before the kernel side, which marks it as a guarded directory; files made in it later are covered by the walk. I/O goes through held fds (`Dir::subdir`; `write_atomic`: `.name.tmp`, `fsync`, `renameat` over). A record is the `Quarantine` itself, as camelCase JSON. A process's origin is a service when the innermost unit on its cgroup path is a `.service` (`user@1000.service/app.slice/x.service` is, `…/x.scope` and `session-2.scope` are not). An orphan raises a critical `quarantine-orphan`; `Release` refuses a quarantine that knows no origins (`Kill` and the deadline end it). Deadlines run on the `upkeep` thread through the lock hand-over of §2.6; expiry raises `quarantine-expired` (high; critical when the kill fails, once). Adoption runs on every start.
```

After the last bullet of §2.4 (the (A) paragraph), add:

```markdown
*As built.* `sentinel_rules::config::tighten` and `diff::config_summary` (`(now)`/`(after reboot)`) are shared with `aios plan`. A live `lockdown_after` is a read-modify-write of `CONFIG`; `never_act_on` rebuilds the policy; a shorter `service_freeze_timeout` pulls deadlines in; a failed write refuses the load (critical `live-config-failed`) and keeps what was applied. `LOADER_GEN` rides in bits 8–31 of the loader mark; the daemon removes entries before it bumps and `exec_commit` reads the generation before the list; a start that drops a loader bumps it too. The snapshot (`live/snapshot.json`) holds the boot's settings (the flags and paths a release build parses: the debug-only system paths and test triggers are not part of it), the enforced and latest configs, the rule files and the generation; a first start writes it once its kernel side is up. `restart-config-ignored` compares with the boot's settings, so a live tightening since is no alert. A restart with no usable snapshot runs from its own settings with a critical `restart-snapshot-missing`; whatever it runs from, its `CONFIG` write keeps a set `CFG_SELFGUARD`/`CFG_ENFORCE` and never raises `lockdown_after_ns` (`loader::restart_config`).
```

After the last paragraph of §2.5, add:

```markdown
*As built.* `facts_kern::judge()` returns a `Judge { set, core, facts }` on the stack; the hooks add their own facts (`dest_facts`, `port_facts`, the flag, device and ptrace bits), call `engine::evaluate`, decide with `engine::deny_of`, and only then reserve; `fill_header_judged` writes the same set and facts into the record and `record_verdict` its outcome. The lockdown is decided before the rules: a lockdown refusal of a connect no longer carries the rules' match. The observe-only hooks (memfd, module, write_refused, fork, exit) still reserve first. `ring_full` fills the ring with no daemon draining it, so it stays full.
```

After the last bullet of §2.6, add:

```markdown
*As built.* The heartbeat thread holds a dup of the daemon's `HEARTBEAT` fd (`RealKernel::heartbeat_writer`); its `ProgressGate` beats on its first tick and then only when the drain's counter (bumped per `poll` return and per batch) moved. The drain takes both locks per batch (`take_batch`: 256 events, 10 ms) and, between batches, waits for threads registered through `handover::Handover` (varlink, the mount watch, the DNS detector, quarantine deadlines), at most 50 ms. The status snapshot moved to an `upkeep` thread that `try_lock`s. A debug-only `--test-wedge-drain-on` stops the drain for the VM scenario `flood_heartbeat`.
```

Insert after §2.7 (before `## 3. Detection accuracy, build, cleanup (S5a)`):

```markdown
### 2.8 Known limits and accepted costs

Checked against the code at the end of §2.

- A restart with no usable snapshot runs from its own command line and `/etc`: it can change the rules and add a loader (the guard flags and `lockdown_after` stay as pinned). The snapshot lives in the guarded run directory, so losing it takes a daemon started `--no-selfguard` or a bug; it raises a critical `restart-snapshot-missing`.
- The debug-only flags (`--shutdown-exe`, `--etc-dir`, `--run-dir`, `--root-dir`, `--test-crash-on`, `--test-wedge-drain-on`) are outside the snapshot; a release build parses none of them.
- Soft reboot is masked, not refused: `systemctl --force soft-reboot` calls the manager directly, and a manifest may drop the mask. PID 1 stays the manager, so the kernel refuses it the old daemon's stop, and the next generation's `sentineld` is refused the pins (§1.1): the old generation's daemon keeps guarding until a full reboot. Not verified (the VM harness has no systemd).
- A `LOADER_GEN` bump invalidates every loader mark, also those of loaders that stay listed, until they exec again. Its ordering rests on x86 keeping two loads in order, as §1.8's flip does.
- The heartbeat's progress gate reads a drain starved of CPU for longer than `lockdown_after` as wedged: the lockdown arms.
- A full ring loses the records of what it refused: they are counted (`DROPS`, `sensor-overflow`; `LOCKDOWN_COUNTS`), not named.
- `aios plan` words a config change against the booted generation's file, the daemon against the latest loaded one: after an applied generation the next plan and the daemon's reply can differ, each saying what its side does.
- A service is recognised by its cgroup's name: root can move a process into a cgroup named `*.scope` before its freeze, and the quarantine then has no deadline (a stall, not an escape).
- `ListQuarantine` and `sentinel quarantine list` show no deadline.
```

- [x] **Step 6: The plan's status**

In this file, replace the first status line with `> **Status (<date>): complete.** Tasks 1–15 are done. The code is at \`<commit>\`: \`MAP_NAMES\` 26, \`LSM_PROGRAMS\` 39, \`PINNED_LINKS\` 47, 50 VM scenarios. Where the text below differs, the code, \`sentinel/crates/sentinel-ebpf/README.md\` and the spec's §2 *As built* notes and §2.8 are current.` with the real date and commit.

- [x] **Step 7: Re-run the suite and commit**

Run: `make check`
Expected: PASS (documentation only since Step 1).

```bash
git add sentinel/crates/sentinel-ebpf/README.md docs/superpowers/specs/2026-12-02-sentinel-s5-design.md \
  docs/superpowers/plans/2026-12-03-sentinel-s5-2-daemon-lifecycle.md sentinel/tests/vm/README.md
git commit -F - <<'MSG'
docs(sentinel): S5 §2 as-built notes, known limits and the kernel ABI (S5 §2, Task 15)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Self-review

### Spec coverage

| Spec item | What it requires | Task(s) |
|---|---|---|
| 2.1 | the lockdown's exec **and** connect checks skip PID 1 running `SHUTDOWN_EXE`; PID 1 as the manager gets nothing | 3 (kernel, `lockdown_pid1`: manager refused, the file not as PID 1 refused, PID 1 as systemd-shutdown exempt), 15 |
| 2.2 SIGTERM | from systemd-shutdown: `cgroup.kill` every quarantine, `stopped`, `_exit(0)` without joins | 4 (`lifecycle`, `sigterm_final` with every guard on) |
| 2.2 soft reboot | base masks `systemd-soft-reboot.service` | 5, 15 (§2.8) |
| 2.2 unclean restart | non-zero `HEARTBEAT` in reused pins → critical alert, also inside `lockdown_after` | 6 (`lockdown_report`, and in the counts of `ring_full`, `lockdown_pid1`, `quarantine_adopt`, `restart_snapshot`) |
| 2.3 records | `/run/aios-sentinel/quarantine/<id>.json` (origin cgroups, freeze time, deadline, `CLOCK_BOOTTIME`) through the held run-directory fd; `/run/aios-sentinel` guarded; adoption from records, orphans get now + timeout | 8, 9, 10, 11 (`quarantine_adopt`) |
| 2.3 deadline | any process from a `.service` (system, user, `systemd-run`) → `service_freeze_timeout` (30 s, 5 s–10 min); expiry kills + alert; scopes stay frozen | 7, 9, 10, 11 |
| 2.4 table | `lockdown_after` decrease → `CONFIG` (≥ 1 s); `never_act_on` removals; `bpf_loaders` removals + `LOADER_GEN`; `service_freeze_timeout` decrease; rules per §1.6; the rest after reboot | 12, 13 (`live_config`) |
| 2.4 wording | one shared function for `aios plan` and the daemon | 13 |
| 2.4 (A) | first start writes the snapshot through the held fd; a restart ignores its command line and `/etc` and re-runs from it; `LoadGeneration` updates it; `restart-config-ignored`; `enable = false` on a restart ignored | 14 (`restart_snapshot`, `live_config` restart) |
| 2.5 (B) | lockdown, then 28-byte stack facts and the walk, then the reservation; a failed reservation counts `DROPS`; an unfillable header still applies the verdict; no per-CPU scratch | 1 (`ring_full`) |
| 2.6 (C) | heartbeat on its own `HEARTBEAT` handle, no lock, progress-gated; drain batches ≤ 256 events / 10 ms with fair hand-over; status refresh `try_lock` | 2 (`flood_heartbeat`), 10 (deadlines through the hand-over), 13 (status reads the live `lockdown_after`) |
| 2.7 unit tests | SIGTERM, adoption from records and orphans, expiry, tighten/loosen and wording, the snapshot, the gate, the batch bound | 4, 11, 10, 13, 14, 2 |
| 2.7 VM | `sigterm_final`, `lockdown_pid1`, `quarantine_adopt`, `live_config`, `restart_snapshot`, `ring_full`, `flood_heartbeat` | 4, 3, 11, 13+14, 14, 1, 2 (+ `pinwatch`, moved coverage) |
| 2.7 S5b | clean reboot through the exitrd, no stall with a frozen service, `systemctl kill -s TERM` refused | the S5b plan (spec §4); Task 15 runs today's `make e2e` reboots |

Every new scenario is run first and shown to fail on the old code: `ring_full` (a full ring lets the exec through), `flood_heartbeat` (the wedge trigger is unknown; the gate's own failing proof is its unit test), `lockdown_pid1` (PID 1 as systemd-shutdown refused), `sigterm_final` (`state` stays `ok`), `quarantine_adopt` (nothing adopted), `live_config` (`(after reboot)` wording; then, in Task 14, no snapshot line), `restart_snapshot` (no snapshot written). `pinwatch` moves passing coverage.

### Placeholder scan

No "TBD", "TODO", "similar to Task N" or "add error handling" steps. Edit sites are named by quoted text as well as by `file:line` at `8165a82`.

### Type and name consistency

- eBPF: `Judge`, `judge`, `fill_header_judged`, `uid_facts`, `dest_facts`, `port_facts` (1); `deny_of`, `record_verdict` (1); `LOADER_GEN`, `loader_gen`, `current_is_loader` (12).
- `sentinel-common`: `LOADER_GEN_SHIFT`, `LOADER_GEN_MASK`, `loader_mark`, `loader_mark_counts`, `next_loader_gen` (12). `MAP_NAMES` 25 → 26 in `sentineld` and `ebpf-loadtest` (12).
- `sentineld`: `heartbeat::{Beat, ProgressGate, tick, run, monotonic_ns}`, `handover::{Handover, HANDOVER_MAX}`, `BATCH_EVENTS`, `BATCH_NS`, `take_batch`, `drain(…, handover, progress, stop, wedge_on)`, `HeartbeatWriter`, `RealKernel::heartbeat_writer` (2); `lifecycle::{Sigterm, kill_quarantines, on_sigterm}`, `status::{STOPPED, write_stopped}` (4); `lockdown::unclean_restart`, `Daemon::raise_unclean_restart` (6); `Kernel::{boottime_ns, cgroup_children, cgroup_procs, cgroup_id}`, `FakeKernel.cgroup_pids`, `child_dirs`, `parse_procs` (8); `rundir::{SENTINEL_RUN, QUARANTINE_DIR, RunDir}`, `Dir::{subdir, replace, remove, write_atomic, read_to_string}`, `Quarantine.{frozen_at_ns, deadline_ns}`, `origin_is_service`, `holds_a_service`, `Daemon.run`, `set_run_dir` (9); `service_freeze_timeout_ns`, `record_quarantine`, `forget_quarantine`, `add_quarantine`, `expire_quarantines` (10); `adopt_quarantines` (11); `Kernel::revoke_loaders`, `FakeKernel.{loaders, loader_gen}`, `remove_loaders_not_in`, `bump_loader_gen` (12); `MIN_LOCKDOWN_AFTER_NS`, `Kernel::{set_lockdown_after, recorded}`, `FakeKernel.lockdown_after_ns`, `Daemon.lockdown_after_ns`, `apply_config`, `pull_in_deadlines`, `live_config_failed`, `Policy::with_never_act_on` (13); `rundir::{LIVE_DIR, SNAPSHOT, Settings, Snapshot, StartPlan, plan_start, ignored_fields, test_settings}`, `RunDir::{save_snapshot, snapshot}`, `restart_config`, `RealKernel::kconfig`, `Daemon.snapshot`, `save_snapshot`, `raise_restart_ignored`, `raise_snapshot_missing` (14).
- `sentinel-rules`: `service_freeze_timeout` (7); `config::tighten`, `diff::{Applies, ConfigChange, diff_config, config_summary}` (13; `diff_config` returns `Vec<String>` until Task 13, `Vec<ConfigChange>` after, and Task 13 rewrites every caller: `daemon.rs`, `aios-plan`, `tests/diff.rs`); `read_files` (14).
- Alert rules: `unclean-restart` (6), `quarantine-expired` (10), `quarantine-orphan` (11), `live-config-failed` (13), `restart-config-ignored`, `restart-snapshot-missing` (14).
- VM count: 42 → 43 (1) → 44 (2) → 45 (3) → 46 (4) → 47 (11) → 48 (13) → 50 (14).
