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

### 1.1 Guard Sentinel's BPF objects (G-new-1)

At startup the daemon records the ids of every map, program and link it owns in a kernel
set `GUARDED_BPF`. Any other process trying to obtain an fd to one of those objects — by
id or by opening a pin under `/sys/fs/bpf/aios-sentinel` — is refused, with a critical
self-guard alert. Without an fd nothing can update a map, detach a program or update a
link. Which hook covers opening a pinned *link* on kernel 7.3 is settled by a VM spike
before implementation.

### 1.2 `bpf_loaders` (G-new-2)

The daemon resolves each listed executable to its `(mnt_id, ino)` identity and writes it
to a kernel set. The exec hook marks a process allowed when it execs a listed binary; the
mark is dropped when the process execs anything else or exits. The BPF self-guard allows
marked processes alongside `sentineld` and PID 1.

### 1.3 Close the bind-mount bypass of the file guard

Guarded directories are identified by the kernel inode object instead of
`(mnt_id, ino)`, so every bind mount, mount namespace and detached clone of a guarded
directory reaches the same identity. The daemon holds an open fd on each guarded
directory, which keeps the inode alive and its identity stable; the kernel records the
identity the first time the daemon itself opens a seeded directory. Mounting over a
guarded directory is refused as well (`sb_mount`, `move_mount`).

### 1.4 Atomic rule swap

Each kernel rule table is double-buffered with an "active set" switch. `LoadGeneration`
writes the inactive set and flips the switch with one 4-byte map write; each hook reads
the switch once. The next swap waits a grace period after a flip, so no in-flight hook
can see a half-written set. Kernel rules are never off during a swap, and a failed write
leaves the old set active.

### 1.5 Tests

One VM scenario per fix, each with a negative control that fails on the old code where
possible (as `guard_collision` did in S4).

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
