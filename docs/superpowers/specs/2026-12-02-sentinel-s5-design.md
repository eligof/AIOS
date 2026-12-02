# Sentinel S5 — hardening and the end-to-end gauntlet

Status: design approved section by section on 2026-12-02; each section is reviewed by a
four-voice council before it is planned, and the council's changes are recorded in the
section's "Council" note.

Parent spec: `2026-11-12-sentinel-core-design.md` (§14 gauntlet, §17.10 known gaps).

## 0. Scope and structure

S5 closes every known gap recorded at the end of S4 (§17.10), two more found while
mapping them, and then proves the whole of Sentinel on an installed system.

- **S5a — hardening.** Sections 1–3. Each fix is proven by a VM scenario (virtme-ng,
  ~2 s boots) and, where possible, by a scenario that fails on the old code.
- **S5b — end-to-end gauntlet.** Section 4. Runs on the installed ISO in the existing
  `make e2e` session and re-checks every S5a fix on the real system.

Decisions taken before the sections:

- The Sliver implant of §14 is replaced by a **simulated beacon** built from the repo: a
  small benign program that connects to a host listener every 5 s ± 10 % from `/tmp`. It
  exercises the same detections (`exec-tmp`, the beacon detector) with no third-party
  offensive binary, no download, and a reproducible build.
- **All** known gaps are in scope, not only those the gauntlet hits.
- Delivery: one section at a time — council review, plan, implementation, tests, then a
  PR. PRs are stacked: section 1 targets `feat/sentinel`, each later section targets the
  previous section's branch.

Gaps found while mapping the code (not in §17.10):

- **G-new-1.** Sentinel's own BPF objects can be reached by any root process: the maps are
  pinned under `/sys/fs/bpf/aios-sentinel`, and nothing refuses another process an fd to
  them (`observe.rs` still carries the S2 note deferring the `*_GET_FD_BY_ID` / detach /
  map-update clause of §8.2). With an fd, root could zero `RULE_COUNT` or disarm the
  lockdown in `CONFIG`.
- **G-new-2.** `[sentinel] bpf_loaders` is parsed and diffed but has no consumer in
  `sentineld`; the BPF self-guard exempts only `sentineld` and PID 1.
- `sentineld` installs no SIGTERM handler: an orderly stop kills it without any kernel
  write, which is why the lockdown fires 5 s after a clean shutdown stop.

## 1. Kernel self-protection (S5a)

**Council (2026-12-02).** Architect, Skeptic, Pragmatist and Critic reviewed the first
draft. Three of them independently found that it locked the daemon out of its own maps
on restart (the new daemon has a new tgid while `CONFIG` still names the old one), and the
review found four tamper paths the draft missed: unmounting bpffs detaches every program
(links are held only by their pins), `cgroup.kill` kills the daemon without passing
`task_kill`, a hardlink to a guarded file escapes the parent-directory check, and
`BPF_OBJ_GET` on a pinned link has no LSM hook of its own. The section below is the
revised design; the strongest dissent (the Pragmatist: drop the atomic swap, the window
is milliseconds at a moment root chooses) is answered in 1.6.

### 1.1 Trust comes from an exec-time mark, not a tgid

Every self-guard exemption (signals, ptrace, BPF fds, guarded files, cgroup files) keys
on a **trust mark in BPF task storage** (`BPF_MAP_TYPE_TASK_STORAGE`), never on
`CONFIG.sentineld_tgid`:

- On first start the daemon records the identity `(mnt_id, ino)` of its own executable
  (`/proc/self/exe`) in `SENTINEL_EXE`, and marks itself through a pidfd-keyed task
  storage update before it spawns any thread or attaches any guard.
- `bprm_committed_creds` (after the exec is committed, so a failed exec leaves no mark)
  sets the mark when the new executable is the recorded identity and clears it
  otherwise. A restarted daemon is therefore trusted from its first instruction, and
  can reopen its pins.
- The mark is copied from parent to child on fork and thread creation, so the daemon's
  threads and short-lived helpers inherit it until they exec something else. Task
  storage dies with the task: no tgid reuse.
- `sentineld` is linked statically, so `LD_PRELOAD` or `/etc/ld.so.preload` cannot load
  code into a trusted process. `/usr` is the read-only generation snapshot, so the
  binary itself changes only through `aios apply`, which alerts.
- Starting with `--no-enforce` or `--no-selfguard` (VM-test flags) raises a critical
  alert.

### 1.2 Guard Sentinel's BPF objects

- `security_bpf` refuses untrusted callers `BPF_MAP_GET_FD_BY_ID`,
  `BPF_PROG_GET_FD_BY_ID` and `BPF_LINK_GET_FD_BY_ID` for any id in `GUARDED_BPF` (the id
  is read from the kernel's copy of `attr`, so there is no user-memory race), and
  `BPF_OBJ_GET` outright, except PID 1. Nothing else on the system needs to open pins.
- `bpf_map` and `bpf_prog` hooks refuse fds to guarded objects as a backstop.
- `sb_umount` of the bpffs superblock is refused except for PID 1 (shutdown). The daemon
  also keeps its link fds open instead of dropping them after pinning, so the programs
  stay attached while it runs even if a pin is removed.
- Every refusal raises a critical self-guard alert.

### 1.3 `bpf_loaders`

Listed executables get a separate **loader mark**, set and cleared at exec commit like
the trust mark. A loader-marked process may load `kprobe`, `tracepoint`,
`raw_tracepoint` and `perf_event` programs only — never `tracing` (`fentry`/`fexit`/
`fmod_ret`, which could override Sentinel's verdicts), `lsm` or `ext` — and never obtains
fds to Sentinel's objects. The default stays empty. (`bpf_probe_write_user` is already
refused by `lockdown=integrity`.)

### 1.4 File guard keyed by inode storage, hardlinks included

- Guard marks live in BPF inode storage (`BPF_MAP_TYPE_INODE_STORAGE`), set by the
  daemon through fd-keyed updates on directory and file fds it opened at start: the
  guarded directories and the daemon's own files in them. The daemon holds those fds
  for its lifetime, so the inodes (and the marks) stay alive; no kernel addresses are
  stored or exposed.
- The path hooks and write-mode `file_open` check the target inode and its ancestors (up
  to eight) for a mark, so every bind mount, mount namespace and detached clone reaches
  the same marks. A write-open of a marked file is refused however the file was reached
  — through an old hardlink or `open_by_handle_at`.
- `path_link` checks the source as well as the destination, so no new hardlink to a
  guarded file can be made.
- The daemon does all its file I/O through the directory fds it holds (`openat`), so a
  mount over a guarded directory or one of its ancestors cannot redirect its writes; such
  a mount raises a critical alert (`sb_mount`, `move_mount`) rather than being refused,
  because mounts over `/var` or `/var/log` ancestors have legitimate uses.

### 1.5 The daemon's cgroup

The daemon marks its own cgroup directory (writes to any file in it are refused for
untrusted callers except PID 1: `cgroup.kill`, `cgroup.freeze`, `memory.max`,
`pids.max`, `cgroup.procs`) and, with a narrower flag, each ancestor cgroup, where only
`cgroup.kill` and `cgroup.freeze` are refused. `cgroup.kill` signals from inside the
kernel and never reaches `task_kill`.

### 1.6 Atomic rule swap

`RULES` and the lookup arrays (`CIDRS`, `PORTS`, `UID_LITERALS`) are doubled and `MOUNTS`
is keyed by `(set, mnt_id)`; the active set index lives in its own map `ACTIVE_SET`. A
hook reads `ACTIVE_SET` once and passes the set number to the `bpf_loop` callback as a
plain integer. `LoadGeneration` writes the inactive set, flips `ACTIVE_SET` with one
4-byte update, then waits for an RCU grace period — through a dummy update of a small
`ARRAY_OF_MAPS`, whose syscall returns only after `synchronize_rcu` (verified on 7.3 in
a VM spike) — before the old set may be rewritten. A fixed sleep would be racy on a
preemptible kernel. Kernel rules are never off during a swap, and a failed write leaves
the old set active.

Answer to the dissent: the window is short, but a swap is exactly when the system is in
flux, the cost is small (tables are at most 64 rules × 2), and "kernel rules are
never off" is a property the gauntlet can assert.

Known limit: any root process can call `LoadGeneration` with an empty rule set through
the daemon's own varlink interface — the designed update path. It raises the critical
`config-changed` alert naming the generation and commit.

### 1.7 Tests

VM scenarios, the first one being **restart with every guard on**:

- `restart_trusted`: the daemon restarts and reopens its pins while the guard is on
  (negative control: the draft design is locked out).
- `guard_bpf_fd`: map, program and link by id, and `BPF_OBJ_GET` on a pin, are refused
  for root; `umount /sys/fs/bpf` is refused.
- `guard_hardlink`, `guard_bindmount`, `guard_mountns`: writes through a new hardlink,
  an old hardlink, a bind mount and a foreign mount namespace are refused.
- `guard_cgroup`: `cgroup.kill`, `cgroup.freeze` and `memory.max` writes on the daemon's
  cgroup are refused for root.
- `bpf_loaders`: a listed loader loads a kprobe program but not `fentry`/`lsm`; an
  unlisted one loads neither.
- `swap_atomic`: exec and connect run in a tight loop during repeated swaps; no event is
  evaluated against an empty or half-written set.

## 2. Daemon lifecycle (S5a)

### 2.1 SIGTERM

`sentineld` handles SIGTERM. If systemd reports the system `stopping` (a real shutdown;
the S4 logs show the manager stopping the unit ~2.5 s before `systemd-shutdown` takes
over): kill every quarantine with an alert each, disarm the lockdown
(`lockdown_after_ns = 0` in `CONFIG`), write `stopped` to `/run/aios-sentinel/state`,
exit 0. Otherwise (e.g. `systemctl kill -s TERM`): ignore the signal and raise a critical
alert — this closes the SIGTERM half of follow-up 5; SIGKILL stays covered by the
lockdown. The system state is read through a trait; unit tests use a fake, and S5b's
reboot covers the real path (the VM harness has no systemd).

### 2.2 Frozen system services

A quarantine whose tree contains a process under `system.slice` gets a deadline, new
config `system_freeze_timeout` (default `60s`). On expiry the quarantine is killed and an
alert records it. User-session freezes stay until an operator releases or kills them.
Reason: systemd may be waiting on that process (a oneshot has no start timeout) and
nobody is at the keyboard during boot or shutdown; the worst case becomes a 60 s stall.

### 2.3 Live config

`LoadGeneration` applies every config field except `enable` immediately:
`lockdown_after` is written to the kernel; the storm brake, `never_act_on`,
`bpf_loaders` and `system_freeze_timeout` are rebuilt; the beacon and DNS detectors keep
their history and use the new thresholds from their next evaluation. `enable` stays
boot-only. The plan and the daemon's alert drop "(after reboot)" except on the `enable`
line, through one shared wording function.

### 2.4 Shutdown path

The unreachable join block in `main.rs` becomes the real shutdown path.

## 3. Detection accuracy, build, cleanup (S5a)

### 3.1 argv and environment at exec commit

A new `sched_process_exec` BTF tracepoint emits an exec-commit event with argv (first
256 bytes, read from the new mm) and `LD_PRELOAD` / `LD_LIBRARY_PATH` flags (scanned in
the kernel over the first 64 environment strings). The daemon evaluates user exec rules
on the commit event; kernel deny rules still decide at `bprm_check_security`. A denied
exec has no commit event, so its alert keeps the executable only.

### 3.2 Home-bind resolution

Open events carry the kernel-resolved path of the opened file. For refused writes the
daemon resolves the parent directory through the writer's `/proc/<pid>/root` and cwd with
`openat2(RESOLVE_IN_ROOT)`; if the process is gone it falls back to lexical matching and
marks the alert detail unresolved. Whether the path helper is allowed in the open hook on
kernel 7.3 is settled by a VM spike first.

### 3.3 `/var/tmp` as its own mount

Base adds `var-tmp.mount`, a bind of `/var/tmp` onto itself with `nosuid,nodev`, still on
the throwaway root. It gets its own mount id, so `exe_on = ["/tmp", "/var/tmp"]` matches
and the startup warning disappears.

### 3.4 Quiet boot

`module-load` gains exceptions for boot-time loading (the `systemd-udevd` and
`systemd-modules-load` units) and kernel-requested module loads. Other loaders still
alert at medium. The exact matchers are taken from the alerts of a real boot.

### 3.5 Reproducible eBPF build

The duplicated aya-build code in `sentineld/build.rs` and `ebpf-loadtest/build.rs` moves
to one shared build helper that runs the inner cargo `--frozen` with
`--remap-path-prefix`; a test asserts the embedded object contains no build-host path;
`PKGBUILD` `prepare()` fetches everything the inner build needs.

### 3.6 Small items

Review finding F10 (a malformed or oversized reply gets its own warning, distinct from no
answer); remove dead `shim_filename`; VM scenarios for the two S2 paths never exercised
(the quarantine `socket_sendmsg` refusal, and the daemon writing its own guarded files).

## 4. End-to-end gauntlet (S5b)

`tests/e2e/test_sentinel.py`, in the same VM session after the existing nine tests;
`make e2e` runs both files.

- **Assets.** A read-only CD-ROM image built on the host (xorriso) and attached on every
  post-install boot: scripts, small static C helpers built on the host (the installed
  system has no compiler), the simulated beacon.
- **Host side.** pytest fixtures run TCP listeners reachable from the VM at `10.0.2.2`
  and a stub DNS server answering NXDOMAIN; the DNS-tunnel row points `resolved` at it,
  so random lookups never leave the host.
- **Assertions.** Each row asserts rule id and outcome from `sentinel alerts --json`
  after a cursor taken just before the row.
- **Order.**
  1. Quiet start: zero alerts of severity `medium`+ since boot; a benign workload
     (`git clone`, `journalctl`, `usbguard list-rules`, the earlier apply) adds none.
  2. The §14 detection rows (the simulated beacon replaces Sliver).
  3. New rows for S5a: BPF fd refused, bind-mount / foreign-namespace write refused,
     `/var/tmp` exec raises `exec-tmp`, live config change takes effect, frozen system
     service killed after `system_freeze_timeout`, SIGTERM outside shutdown ignored.
  4. The §14 tamper rows.
  5. Budget: `sentineld` idle CPU < 1 % over 60 s, RSS ≤ 64 MiB.
  6. Lockdown (SIGKILL gap) last.
  7. Clean reboot: the exitrd is reached with no stall and no lockdown counts; the next
     boot is `ok`.
- **Spec updates.** §14's table replaces the Sliver row and its `make tools` fetch,
  drops `man` from the benign workload, and gains the new rows; §17 gets S5 amendments.
