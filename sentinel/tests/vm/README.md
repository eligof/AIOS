# Sentinel VM tests

Each scenario in `scenarios/` boots a throwaway VM, loads the real eBPF object
-- with `ebpf-loadtest`, or by running `sentineld` itself -- provokes the
behaviour under test and asserts on the event stream, on the daemon's alerts
and status (read with the `sentinel` CLI), or on enforcement results.

## Requirements

- KVM: `/dev/kvm` must be accessible to your user (world-rw here, so no root needed).
- virtme-ng, fetched on demand via `uvx --from virtme-ng vng`.
- `busybox` on `PATH` (`build/hosttools/root/usr/bin` is appended by the harness and the Makefile).
- A built toolchain for the object (`make tools`: bpf-linker, clang).
- Host tools the scenarios run inside the VM: a C compiler and `clang -target bpf`
  (payloads), `bpftool`, `python3`, `unshare`, `strip`, `readelf`, `mkfs.btrfs`,
  `chattr`/`lsattr`, `setfattr`/`getfattr`.

## How it works

- The VM runs the **host kernel** (`vng --run $(uname -r)`) with `--user root`;
  the host filesystem is shared at identical absolute paths.
- `ebpf-loadtest`, `sentineld` and the `sentinel` CLI are built on the host **before**
  boot (`cargo build -p ebpf-loadtest -p sentineld -p sentinel`).
- `sentineld` is also built statically linked, as it is packaged
  (`target/x86_64-unknown-linux-gnu/debug/sentineld`): the trusted daemon that
  `restart_trusted`, `guard_bpf_dead`, `guard_cgroup` and `guard_hardlink` copy onto a
  fresh btrfs or tmpfs (the VM's `/tmp`, `/usr` and the shared tree are overlayfs, where
  no exec earns the trust mark).
- Each scenario boots its own VM once and runs `scenarios/<name>.sh` inside it.
- `lib.sh` provides the helpers: `assert_contains`, `wait_attached` (the loader's
  programs are attached), `wait_ready` (the daemon is ready).
- `lib.sh` also has `critical_counts FILE` (critical alerts per rule, from
  `sentinel alerts --json` output or a store's `alerts.jsonl`) and
  `expect_criticals FILE "rule n"...` (exactly those; none when no pair is given).
  Every scenario added from S5 §2 on that reads alerts asserts its critical
  alerts with it.

## Running

```sh
cd sentinel
cargo run -p xtask -- vmtest <scenario>   # one scenario, e.g. exec
cargo run -p xtask -- vmtest all          # whole suite, fail-fast, prints a summary
make sentinel-vmtest                      # same as `all`, from the repo root
```

`all` runs `maps` and `selftest` first, then the rest in byte order; it stops at
the first failure, prints PASS/FAIL/SKIP per scenario and exits non-zero on failure.
`make sentinel-vmtest` needs KVM and is **not** part of `make check` (nor CI).

## Scenarios

| Scenario | Asserts |
|---|---|
| `selftest` | The object loads and attaches ("loaded object with ..."). |
| `maps` | All expected BPF maps are found (`CONFIG`, `ACTIVE_SET`, `RCU_BARRIER`, `RCU_INNER`; none MISSING). |
| `bpf` | A socket-filter `BPF_PROG_LOAD` surfaces as a Bpf event. |
| `bpf_loaders` | A `bpf_loaders` executable (on a fresh tmpfs) loads kprobe, tracepoint, raw tracepoint and perf event programs, with helper and bpf-to-bpf calls, but not one calling `bpf_send_signal`, `bpf_send_signal_thread`, `bpf_override_return`, `bpf_probe_write_user` or any kfunc -- each of which loads before Sentinel does -- nor a uprobe program that writes its context (pt_regs), nor tracing, lsm or ext programs, and gets no fd to Sentinel's maps, programs, links or pins; an unlisted copy of it, and a traced or seccomp'd exec of it, load nothing. Each refusal is a critical `self-guard` alert. |
| `connect` | Non-loopback `connect()` attempts emit Connect events; loopback does not. |
| `deny` | In enforce mode, memfd exec is denied (a Denied exec event); exec from `/tmp` runs and is a WouldDeny of the audit rule `exec-tmp`. |
| `apply_generation` | `LoadGeneration` with the rule files (and the config and manifest commit), as `aios apply` sends them, swaps a valid set and raises a critical alert only when something changed; an invalid set or config is refused and the running rules stay loaded. |
| `rule_swap_mounts` | A swap that shifts the `exe_on` mount slots replaces `MOUNTS` exactly: /tmp is not denied by the DENY rule that now owns another slot, /dev/shm still is. |
| `daemon` | `sentineld` starts, pins its maps and links, serves varlink; the CLI reads status, alerts and the chain. |
| `exe_on` | `exe_on` rules: exec from `/dev/shm` is denied, from `/tmp` only audited. |
| `exe_path` | An `exe` rule matches the executable's canonical path, not the caller's spelling: `/bin/bash`, `/bin/sh` (a symlink to bash), `/usr/bin/../bin/bash` and `/usr/bin/bash` each add an alert of the rule written for `/usr/bin/bash`. |
| `flood_heartbeat` | Under an unpaced exec and connect flood the lockdown never arms (`lockdown_after` 2 s) and every `LoadGeneration` returns within 1 s: the heartbeat writes through its own handle with no daemon lock, and the drain hands the lock over between batches of at most 256 events or 10 ms. Once the drain has caught up with the flood's backlog (a marker exec's alert), it is wedged (a debug-only trigger): the heartbeat stops and the lockdown arms, while varlink and the status tick go on. No critical alert. |
| `store_reads` | Against a 32 MiB alert store, with `lockdown_after` 2 s, five `Status` calls take under 1 s each (Status reads no store) and `ListAlerts`, `GetAlert` and `VerifyChain` read and verify the store with the daemon lock released: an exec off `/usr` every 0.1 s is never refused, `status` shows no lockdown, the chain verifies. No critical alert. |
| `panic_exit` | With every guard on, a debug-only thread holding no lock panics: the panic hook ends the daemon with exit status 70 (for systemd's `Restart=always`) and it is no longer running. |
| `exec` | Exec events carry `flags_memfd` true for memfd exec and false for a normal one. |
| `freeze` | A freeze rule on `exe` quarantines the process that exec'd `/tmp/marker`, and its alert names `/tmp/marker`, not the forking shell; the cgroup exists, is frozen and holds the pid; `release` removes it. |
| `guard_bpf` | With `--selfguard`, a kprobe `BPF_PROG_LOAD` gets EPERM; a socket filter is allowed. |
| `guard_files` | With `--selfguard`, writing or removing a guarded file gets EPERM and the file survives. |
| `guard_bpf_fd` | With every guard on and `/` rshared, root is refused an fd to Sentinel's maps, programs and links by id, any `BPF_OBJ_GET`, a kprobe load, unmounting the pins' bpffs or `/sys` above it (from the daemon's mount namespace or a peer one, even after making the copy private), a lazy unmount of a tmpfs holding a recursive bind of `/sys`, moving the bpffs (`mount(MS_MOVE)`, `move_mount(2)`) and making it private with `mount(2)`, each a critical `self-guard` alert; a map of its own, a socket filter, unmounting the bpffs' copy in a private mount namespace and an unrelated bpffs are allowed. A mount on the pin directory is refused by the file guard (a critical `mount` refusal). The daemon's mount watch guards a `mount_setattr(2)` propagation change as it is, a critical `bpffs-tamper` alert. |
| `guard_bpf_calls` | Every program load but the daemon's is scanned before the verifier (plan amendment 15). With the guard on, root is refused -- each a critical `self-guard` alert, the daemon alive -- a `SYSCALL` program run through `BPF_PROG_TEST_RUN` that signals the daemon with `bpf_task_from_pid` + `bpf_send_signal_task` (before Sentinel, the same program kills a `sleep`), and a `sched_cls` and a socket-filter program calling `bpf_send_signal_task`; the daemon logs the deny set's BTF ids, matching bpftool's. Allowed: a `SYSCALL` program that takes and releases the daemon's task (and runs), a kfunc outside the set, the `cgroup_skb`, `cgroup_sock`, `cgroup_device` and `cgroup_sock_addr` programs systemd loads per unit, and a `cgroup_skb` object loaded through libbpf (the scan refuses none of its feature probes). No sched_ext scheduler loads while the guard is on: a struct_ops program for `sched_ext_ops` or `sched_ext_ops_cid` (and for `sched_ext_ops` through a vmlinux BTF fd) is refused, one for `tcp_congestion_ops` is not. |
| `guard_bpf_dead` | With `/` rshared and the daemon crashed (a debug-only crash trigger), the pinned programs alone refuse a lazy unmount of a tmpfs holding a recursive `mount(2)` bind of `/sys`, and, after `mount_setattr(2)` peer-group churn, a lazy unmount of a peer's copy of the bpffs or `/sys`; the kernel side lives (a kprobe load is refused, the pins stay); binds and mounts on `/` come and go. A trusted restart stores those refusals as critical `self-guard` alerts, and with `--no-selfguard` its mount watch unmounts a mount over the pin directory and pins every map and link again on a fresh bpffs after the bpffs is unmounted (each a critical `bpffs-tamper` alert). |
| `guard_cgroup` | With production's names (the daemon alone in `aios-sentinel.service` under `aios_sentinel.slice` -- no dash, so no implicit parent slice -- here inside `vm.slice`, standing in for the root slice's place; the daemon on a fresh tmpfs), root is refused every write in the daemon's cgroup (`cgroup.kill`, `cgroup.freeze`, `memory.max`, `pids.max`, `cgroup.procs`, `cgroup.subtree_control`, `cgroup.type`), `open_by_handle_at` of its `memory.max`, a child cgroup and `clone3(CLONE_INTO_CGROUP)` into it; every write in the slice, guarded whole (`cgroup.kill`, `cgroup.freeze`, `memory.max`, `cpu.max`, `pids.max`, `io.max`, `cgroup.subtree_control`, a handle on its `cgroup.kill`, another cgroup in it, spawning into it); `cgroup.kill`/`cgroup.freeze` of the parent above the slice (also by handle); moving the daemon (to another cgroup or the root) or one of its threads out, and PID 1 moving it (PID 1 seized before the guard, made to write the daemon's pid as `AttachProcessesToUnit` would); renicing, `SCHED_IDLE`, pinning or idle-I/O-classing the daemon (plan amendment 12) and writing its `/proc` `autogroup` or `timerslack_ns`; and mounting a cgroup v1 hierarchy with `mount(2)`, with `fsconfig(2)` and in a new mount namespace. The parent's other files and limits, freezing a sibling of the slice, other processes' moves, scheduling and autogroup, `CLONE_INTO_CGROUP` elsewhere and cgroup2 mounts (both APIs) are allowed; an unprivileged writer's move of the daemon (refused by DAC) leaves its next `mkdir` alone. A move to a v1 freezer mounted before the daemon started passes no hook: it is allowed and raised as a `cgroup-v1` alert. Exactly 27 `cgroup`, 6 `sched` and 3 `cgroup-v1-mount` refusals and 1 `cgroup-v1` alert, all critical; the daemon stays in its cgroup, unfrozen, unlimited and at nice 0. PID 1's `cgroup.kill`/`cgroup.freeze` rule (only as systemd-shutdown) is unit-tested. |
| `guard_collision` | The self-guard marks inodes by their filesystem identity (`FileId`): every write, create, rename, link, truncate and unlink under (or nested in) a guarded directory is refused, a sibling is not, and files and directories on other mounts with the guarded directory's inode number are untouched. |
| `guard_hardlink` | On a fresh tmpfs, with every guard on: a guarded file is refused through a hardlink made before Sentinel started (append, `: >`, `truncate(2)`, an `O_RDONLY\|O_TRUNC` open) and through `open_by_handle_at`; no new hardlink to it can be made; reading it and writing beside it are allowed. `chattr +i` and `+a` on the alert file, `chattr +i` on the store directory, and setting or removing an extended attribute of the alert file are refused; no flag or attribute changes. sentineld's own executable is a guarded file: removing, renaming, replacing, linking, chmod'ing or `chattr +i` of it is refused. The daemon logs every file PID 1 maps as a guarded file (here virtme's init, read through `/proc/1/map_files`, on the host's virtiofs), and a bind on that file, through a bind of the virtiofs root, is refused. Exactly 17 `file` and 1 `mount` refusals, all critical; the store still writes them all (the last refusal is its last record) and the chain stays intact. The old hardlink itself is reported, not refused: one medium `alert-store-links` alert. |
| `guard_bindmount` | Writes, creates, unlinks and renames through a bind mount of the guarded directory are refused; so are a tmpfs on it (new mount API and `mount(2)`) and a bind on a file in it. A tmpfs over its ancestor is a critical `mount` alert, not refused, and the daemon keeps writing to the directory it holds; a tmpfs beside them is not reported. Exactly 4 `file` and 3 `mount` refusals and 1 `mount` report. |
| `guard_mountns` | Writes, creates and unlinks from a new mount namespace (and through a bind mount made there) are refused; a mount on the guarded directory in a private namespace (new mount API and `mount(2)`) is allowed and raises no alert; one in a namespace whose copy is a peer of the daemon's, which would propagate, is refused. Exactly 4 `file` and 1 `mount` refusals. |
| `guard_kill` | With `--selfguard`, a signal to the daemon from another process is denied and the daemon lives. |
| `guard_ptrace_read` | With every guard on, root reads the daemon's `/proc/<pid>/exe`, `cmdline` and fd links (as journald, ps, htop and lsof do) with no self-guard alert; `ptrace(PTRACE_ATTACH)` and `pidfd_getfd(2)` of a map fd are refused as critical `self-guard` alerts, and reopening a map handle through `/proc/<pid>/fd/N` fails. |
| `guard_system` | With every guard on, root is refused `PTRACE_ATTACH` and `pidfd_getfd` of PID 1; in the directories the daemon was told are `/etc` and `/run` (tmpfs stand-ins), creating, writing (also through an older hardlink), renaming, hardlinking or symlinking `ld.so.preload`/`ld.so.cache`, a `ManagerEnvironment=LD_PRELOAD=` drop-in in `etc/systemd/system.conf.d`, writing `system.conf` or an existing drop-in, making `run/systemd/system.conf.d` (directory or symlink), moving `etc`, either `systemd` directory or `system.conf.d`, and mounting over `etc`, `run` or `ld.so.cache`; a bind over `/usr/lib/systemd/systemd` or a tmpfs on `/usr/lib` or `/usr` (new mount API and `mount(2)`); `umount -l /usr` when `/usr` is a mount of its own; making `run/nextroot` (directory, symlink, file or rename); in the directory it was told is `/` (a tmpfs stand-in laid out as AIOS's), `ln -sfn` over `lib64` and removing, moving away or renaming over `lib64`, `lib`, `bin`, `sbin`, `usr`, `etc` or `run`; `umount -l` of `etc` or `run`, each a mount of its own; `pivot_root` in PID 1's mount namespace onto a tree with its own `etc/ld.so.preload`; and write-opens of `/proc/sysrq-trigger`, `hard_offline_page` and `soft_offline_page` -- each a critical `self-guard` alert. Other files in those directories stay writable, a tmpfs on a fresh directory under `/tmp` mounts and unmounts, a new entry of `/` is made, renamed and removed, and `pivot_root` inside `unshare -m` works. |
| `guard_ptrace` | With `--selfguard`, `PTRACE_ATTACH` on the daemon is denied and the daemon lives. |
| `heartbeat` | Heartbeat lockdown self-test passes (`heartbeat-lockdown: PASS`). |
| `listen` | Non-loopback `listen()` emits a Listen event; loopback does not. |
| `lockdown` | After the heartbeat stops, non-loopback connect and non-`/usr` exec are denied; before, they work. |
| `lockdown_report` | After a SIGKILLed daemon, a non-`/usr` exec is refused during the gap, and the next daemon reports the gap as a critical alert. The daemon ignores SIGTERM unless PID 1 runs systemd-shutdown (here PID 1's own executable stands in for it, and SIGTERM ends the daemon). |
| `memfd` | `memfd_create` emits a Memfd event with the memfd name. |
| `module` | A module load attempt emits a Module event with a module name. |
| `open` | Opening camera and input device nodes emits Open events; a regular file does not. |
| `proctree` | Fork and Exit events are emitted, with an exit matching a fork's child pid. |
| `ptrace` | `PTRACE_ATTACH` of an unrelated pid emits a Ptrace event with `p_non_descendant` true, of its own child one with it false; procfs reads of PID 1 (`environ`, `fd`, `exe`) emit none. |
| `quarantine` | A process in the quarantine cgroup gets EPERM on connect; its parent does not. |
| `restart_trusted` | With every guard on, root cannot raise the daemon's `oom_score_adj` or `oom_adj`, and the daemon (statically linked and on btrfs, as in production) dies as a crash would (a debug-only crash trigger), a new process takes its pid and is still refused a guarded write (trust is the exec-time mark, not a tgid), and a second daemon reuses the pins, is guarded, and stores the refusals as critical `self-guard` alerts. A third instance, held before its first read, is already guarded, and started with `--no-selfguard` it is stopped by the single-instance lock. Nothing else earns the mark: a copy of the binary, the same subvolume and inode on a second btrfs, a traced exec (its injected `kill` of the daemon is refused) and an exec under seccomp are all killable; a `SIGKILL` through `F_SETOWN`/`F_SETSIG` does not reach the daemon and its critical `signal` refusal names the daemon it was aimed at (header pid and `target_pid`, signal 9), its `RLIMIT_CPU` cannot be changed, and no perf event with `sigtrap` can be aimed at its threads. No code runs before the binary's own in a marked exec of it: a library in `LD_PRELOAD` or `/etc/ld.so.preload`, or a program interpreter bind-mounted in a private mount namespace, each trying to kill the daemon, runs in `/usr/bin/true` (its kill refused) and not in `sentineld`. Another build of `sentineld` (another inode) is refused the pins; nothing mounts over the pins' bpffs or on the pin directory; the trusted binary in a private mount namespace does not start, shown a fresh bpffs where the pins were (through a tmpfs over `/sys/fs`, an ancestor, reported and not refused) refuses to load a second kernel side, and shown a forged pin set there refuses to drive it; a decoy `GUARDED_BPF`, bound to an LSM program that is not Sentinel's, stops no restart and is a medium `guard-decoy` alert. |
| `ring_full` | With no daemon draining it, one flood fills the ring for good; then exec from `/dev/shm` and connects to 10.0.2.99:9 are still refused every time by their kernel rules, an allowed exec and connect never are, and once the lockdown arms every exec off `/usr` and every non-loopback connect is refused with the ring still full; the lost records are counted in `DROPS`, and a restart reports them (`sensor-overflow`, `ring drops`). The old hooks reserved first and let what found no room through. |
| `rules` | An exec event's `matched_rule` resolves to the `exec-memfd` rule. |
| `signal` | A signal to the daemon is reported; one to an unrelated pid is not. |
| `swap_atomic` | During 100 `LoadGeneration` swaps between two rule sets that both deny exec from `/dev/shm` and connects to 10.0.2.99:9 at different rule positions and slots, an exec loop never runs the binary and a connect loop is refused every time, with no ring drop (the loops are paced so every denial is recorded: a full ring loses records, not verdicts, S5 §2.5). The swaps alternate between the kernel's two rule sets (51 flips to set 0, 52 to set 1, the start's own load included) and each waits out the hooks still reading the old set. Every refused exec and connect has its denial alert, named by the rule of the set that judged it (`deny-shm`, `deny-net`), never by the other set's rule at that position (`shift-*`) and never dropped. The old swap, which zeroed `RULE_COUNT` while it wrote, let execs and connects through. The maps the swap added (`ACTIVE_SET`, `RCU_BARRIER`, `RCU_INNER`) are pinned and refused by `BPF_OBJ_GET` and by id. |
| `write_refused` | A refused write (EROFS) on a read-only mount emits a WriteRefused event with the path. |
