# AIOS Sub-project 2a — Sentinel Core Design

Date: 2026-11-12
Status: Approved section by section during brainstorming (scope, actions, prevention, rule format, tamper resistance, test bar, approach, and design sections 1–4).
Parent: `2026-11-03-aios-vision.md` (§4 Sentinel preview). Builds on `2026-11-03-base-iso-design.md`.

## 1. Goal

An always-on host defense daemon, `sentineld`, that detects remote access trojans and intrusions on an AIOS host with eBPF, can stop them in the kernel before they act, and protects itself from being killed or blinded.

1. **See:** process execution, network connects and listeners, access to camera, microphone and input devices, ptrace, module and BPF loads, DNS queries.
2. **Decide:** declarative rules in the manifest, plus built-in detectors for C2 beacons and DNS tunnels.
3. **Act:** per rule, `alert`, `deny` (BPF-LSM refuses the syscall), `freeze` (quarantine cgroup, network cut) or `kill`.
4. **Resist tampering:** a root process can't kill, ptrace or blind `sentineld` within a boot. If it stops anyway, the kernel falls back to a narrow lockdown until it returns.
5. **Report:** a tamper-evident local alert log, the journal, the TTY, and a varlink API for the later Cockpit.

Sentinel data never leaves the machine (vision §2).

**Success criteria (v0.1):**

- `make check` passes without root, now including the `sentinel/` workspace (unit tests, clippy, the kernel crate's build).
- `make e2e` still passes (a)–(g) of the Base ISO spec with Sentinel enabled, and the Sentinel e2e (§14) passes: every gauntlet technique is detected with the expected rule and outcome, the Sliver implant is caught, every tamper attempt is refused or ends in lockdown, and a benign workload raises no alert of severity `medium` or above.

**Out of scope (later Sentinel specs):**

- **2b `rat-check` sweep:** persistence baseline/diff of `/persist`, `/home` and the manifest, YARA-X, abuse.ch IOC feeds, the cross-view hidden-process check, running processes whose executable was deleted after start.
- **2c interactive:** app-firewall prompts for new outbound connections and live HUD indicators. Both need the Cockpit (sub-project 3).
- **2d readable alerts:** `sentinel explain`, a timeline, a guide and safe commands for every alert, in plain code (`2026-12-23-sentinel-explain-design.md`; it replaces the local-model summaries first planned here, for the reasons in its §1.1). Joining several alerts into one incident is still open.
- Screencast detection (needs the compositor), per-process DNS attribution.

## 2. Threat model

- **In scope:** code running on the host as the user or as root, delivered by any means (phishing download, malicious package, exploited service, physical USB): reverse and bind shells, fileless loaders, C2 implants that beacon, keyloggers and input injectors, camera and microphone spying, process injection, BPF rootkits, attempts to stop or blind Sentinel.
- **Guarantee within one boot:** while Sentinel is enabled in the booted generation, no process, root included, can stop `sentineld`, detach its programs, load its own tracing or LSM BPF programs, or edit its alert log, without either being refused (critical alert) or triggering the lockdown (§8.3).
- **Across reboots:** root can change the manifest and run `aios apply`, the legitimate path for any system change. Sentinel raises a critical alert whenever a newly built generation changes Sentinel's configuration (§11.3), and the next boot of the old generation still has the old rules.
- **Not in scope:** a kernel exploit (an attacker in ring 0 wins), firmware and pre-boot attacks (Secure Boot and the TPM cover those, Base ISO §5.1), and hardware keyloggers.

## 3. Architecture

```
manifest repo (git)                                  generation /etc (read-only snapshot)
 [sentinel] + sentinel/rules/*.toml ── plan/apply ──▶ /etc/aios/sentinel/{sentinel.toml,rules.d/}
                                                         │ at boot, or LoadGeneration after apply
 kernel (pinned in /sys/fs/bpf/aios-sentinel/)           ▼
 ┌ sentinel-ebpf (Aya) ──────────────────────┐ ringbuf ┌ sentineld (root, Rust) ──────────────┐
 │ observe: exec/fork/exit, connect, listen, │ ──────▶ │ process table (events + /proc scan)  │
 │          sensitive opens, ptrace, bpf, …  │         │ rule engine: kernel tables + user    │
 │ enforce: LSM deny for kernel-side rules   │ ◀────── │ detectors: beacon, DNS tunnel        │
 │ guard:   LSM self-guard                   │  maps   │ actions: freeze / kill / net cut     │
 │ heartbeat check ⇒ lockdown                │         │ alert store (hash-chained JSONL)     │
 └───────────────────────────────────────────┘         │ varlink io.aios.Sentinel             │
 systemd-resolved Monitor (varlink) ── query names ───▶ └──────────┬───────────────────────────┘
                                             `sentinel` CLI · journal · TTY broadcast · Cockpit (later)
```

### 3.1 Code layout (`sentinel/`, its own Cargo workspace)

A separate workspace, because the kernel crate needs a nightly toolchain and the `bpfel-unknown-none` target, which the `aios-cli` workspace must not pick up.

| Crate | Purpose | Depends on |
|---|---|---|
| `sentinel-common` | `no_std` event structs, map keys and values, flags shared by kernel and user space | — |
| `sentinel-ebpf` | The Aya kernel programs (§4, §8). Nightly, `bpf-linker`, CO-RE via BTF, so one object runs on `linux-cachyos` and `linux-cachyos-lts` | `sentinel-common`, `aya-ebpf` |
| `sentinel-rules` | TOML schema, validation, compilation into kernel tables and user-space matchers. Pure: no I/O, no clock | `sentinel-common` |
| `sentinel-detect` | Beacon and DNS-tunnel detectors. Pure, time passed in | — |
| `sentineld` | The daemon: loads and pins programs, reads the ring buffer, keeps the process table, runs rules and detectors, acts, stores alerts, serves varlink. The kernel object is embedded at build time | all of the above, `aya`, `tokio`, a varlink crate (`zlink` or equivalent) |
| `sentinel` | The CLI, a varlink client; `rules check` validates offline | `sentinel-common`, `sentinel-rules` |
| `xtask` | Builds the kernel object, then the user-space crates | — |

`aios-cli` path-depends on `sentinel-rules` so `aios plan` validates rules before anything is built (§11.2).

The kernel side is Rust (Aya). If one program can't be expressed in Aya, that program alone may be written in C and loaded with libbpf-rs; the plan must name it and say why.

## 4. Sensors

One BPF ring buffer (8 MiB) carries fixed-size events defined in `sentinel-common`. A per-CPU drop counter counts events the ring buffer refused; `sentineld` reports any increase as a `sensor-overflow` alert (flooding the sensor is a blinding technique). The kernel can also skip a tracing program: when a task is put aside in the middle of one (Linux 7.4 allows that in a tracepoint), the same program does not run for any other task on that processor until the first goes on. So the fork, exit and exec tracepoints have two programs each. The record is made without letting another task in, and the second program makes it when the first was skipped. Neither wakes the daemon: that puts a program aside on the spot, and with twelve programs that fork without end on two processors about 3 of 100 forks counted as dropped. A third program wakes it. With that fewer than 1 of 1,000 did where it was measured, and `unseen_forks` holds it to 1 of 200. When the third is skipped too, the record waits until something else wakes the daemon, or until it looks by itself, 250 ms after it fell asleep. A user who arranges for that delays the answer to a fork, exit or exec by as much, and to nothing else: every other record wakes the daemon by itself. The price: with that many forks the daemon falls behind more easily, and the ring can overflow, which is counted and reported as before. An event is lost only if the second was skipped, so each time it was counts as dropped: never too few, and at times one too many. An end that is lost leaves a dead entry in the process table; every 30 s the entries go that `/proc` did not know at two looks in a row.

| Event | Hook | Captured | Filtered in the kernel |
|---|---|---|---|
| `exec` | `tp_btf/sched_process_exec`, LSM `bprm_check_security` | pid, ppid, uid/euid, cgroup id, exe path, first 256 bytes of argv, flags: `memfd`, `deleted` (link count 0), `outside_usr` (the file's mount is not the read-only `/usr`), `stdio_socket` (fd 0, 1 or 2 is a socket), `env_ld` (`LD_PRELOAD` or `LD_LIBRARY_PATH` in the first 4 KiB of the new environment) | — |
| `fork`, `exit` | `tp_btf/sched_process_fork`, `sched_process_exit` | pid, ppid, exit code; per process: a thread's creation, and the end of a thread that leaves others running, are not reported (code scanning alert #63) | — |
| `connect` | LSM `socket_connect` | pid, family, protocol, destination address and port | AF_UNIX, loopback and netlink sockets skipped |
| `listen` | LSM `socket_listen` | pid, local address and port; the rules' `port` predicates judge the bound port, as `connect`'s judge the destination's (code scanning alert #75) | AF_UNIX skipped |
| `listen` | LSM `socket_bind` | the same, for a datagram socket bound to a port it names on an address not loopback: UDP never calls listen(2), and the bound socket takes datagrams from anywhere the firewall lets them in (code scanning alert #102) | stream sockets (judged at their listen), port 0 (code scanning alert #109, decided by a review council: the kernel picks the port after this hook, so it cannot be judged here, and a socket's first `sendto` or `connect` gets the same wildcard socket on a kernel-picked port with no bind at all, so a check here would catch only WebRTC, voice and games that bind first, and stop no one. The firewall is the boundary: the default input chain drops all but established and related traffic, so such a socket hears only from peers it sent to first, and those sends are watched) |
| `open` | LSM `file_open` | pid, path, access mode, device class | Only device classes (camera: V4L2 major 81; mic: ALSA capture PCMs `/dev/snd/pcmC*D*c`; input: evdev major 13; `uinput`; `hidraw`) and Sentinel's own files. A device is classed by its number, not the name it was opened under (code scanning alert #105: root's `mknod` gives any device any name): the daemon reads the kernel's names in sysfs (`/sys/class/sound`, `/sys/class/hidraw`, `/sys/class/misc/uinput`) into `DEV_CLASSES` at start and on each 500 ms tick that finds a change; the opened name decides only for a device plugged in since |
| `write_refused` | `fexit/do_filp_open` returning `-EROFS` with write intent | pid, path as passed, dirfd; `sentineld` resolves it against the process's cwd or dirfd | Only `-EROFS` with `O_WRONLY`, `O_RDWR`, `O_CREAT` or `O_TRUNC`. A write to a read-only bind (the manifest-managed home targets of Base ISO §4.4) fails in the VFS before any LSM hook runs, so `file_open` never sees it |
| `memfd` | tracepoint `syscalls/sys_enter_memfd_create` | pid, name, flags | — |
| `ptrace` | LSM `ptrace_access_check` (also covers `/proc/<pid>/mem` and `process_vm_*`) | tracer, tracee, mode | Self-access skipped |
| `module` | LSM `kernel_read_file`, `kernel_load_data` | pid, file, type | Module loads only |
| `bpf` | LSM `bpf`, `bpf_prog_load` | pid, command, program type | — |
| `signal` | LSM `task_kill` | sender, target, signal | Only signals to `sentineld` |
| `dns` | systemd-resolved `io.systemd.Resolve.Monitor` (varlink, user space) | query name, type, response code | Host-level: no pid in v0.1 |

At start, `sentineld` builds the process table from `/proc`, then keeps it up to date from `exec`, `fork` and `exit`. Each entry keeps its ancestor chain and its unit (from the cgroup). The events that say what a program did are kept for five minutes, for alert context (§7). Raw events live only in memory and are never written to disk.

The kernel's files hold names that users choose: of a program, a control group, a mount point. Nothing makes those UTF-8, so `sentineld` reads the files as bytes and keeps a byte that is no text as a character that stands for it, which gives the exact path back (`sentinel_sys::names`). Read as text, one such byte had the whole file refused, and any user could use that until 2026-12-23: a process in a control group with such a name was taken for gone, so no freeze or kill reached it; and one FUSE mount on a folder with such a name took the rules on `/dev/shm`, `/tmp` and `/var/tmp` out of the kernel, without an alert, and kept the daemon from starting again. A program's path, its arguments and the libraries it loads are kept the same way: with U+FFFD for each such byte two names were one, and a link called as both looked put a harmless program's name into another's alert. A control group nested so deep that no path is long enough for it goes by the nearest above it that has one. The thread that handles the events, under the daemon's lock, waits for nothing that a program decides on. The kernel answers most questions at once. For some it takes a lock that a program can keep for good, with a page of a file on a FUSE mount of its user's, whose server does not answer: the lock of its memory (`/proc/<pid>/cmdline`), of a process of it that is in an `execve` (`/proc/<pid>/stat`, and the links `exe`, `cwd` and `fd/N` there), of a socket in a `send` (closing it), of a terminal. Until 2026-12-23 any user could stop the daemon that way, and with it every rule outside the kernel and the heartbeat, so that the lockdown came down on everybody. So:

- An exec's record alone says what a program was started with. What the daemon needs of a process it reads from `/proc/<pid>/status` and `cgroup`.
- A path is looked up in what the kernel has at hand (`RESOLVE_CACHED`), which holds that of a program that has just started, and without following a link of `/proc` into a process (`RESOLVE_NO_MAGICLINKS`). A disk or a server is not waited for. The canonical name is read from the open file, not part by part: `realpath` took up to seconds for a long and winding one. An `exe_on` path and the target of a home bind are looked at under the daemon's lock as well, and a user can have the way to one of those lead to a disk that hangs: such a look is an errand, and without an answer the path is what it was.
- The rest runs as an errand (`sentineld::errands`): on another thread, which is left behind after 100 ms. A process that owes an answer is asked nothing else. All of them together may cost half a second, then each has 2 ms, and after half a second more nobody is asked; a tenth of the time that passes comes back. An answer that does not come is a thing not known, never a reason to stop. The first look at `/proc`, when the daemon starts, asks root's processes first, and what it could not find out is asked again soon.
- Sixteen threads at most are left behind for each kind of question (what a process runs and since when, its command line, a path, its connections, a terminal). When all that ask what a process runs are, for ten seconds on end, the high `kept-waiting` tells of the processes, at most every ten minutes. No rule on a program of the system depends on such an answer: an exec's record has the identity of the image, and the daemon compares it with that of the file at the path it was started by, and with those of `/usr/bin`. Only when the path is not enough is the process asked. So `cd /usr/bin; ./bash`, a bind mount in a namespace of its own and a program that has ended by then are `/usr/bin/bash`.
- A thread that closes a connection ends for no signal while it waits, and the kernel lets no process go before its last thread: a daemon that died then would be followed by the next only once that wait is over. The lockdown (§8.3) holds meanwhile.
- Terminals are written to from a thread of their own, those of the user an alert is about last.

An `exe_on` path that cannot be looked at now stands for what it last named: an error takes no rule away. Each look, the first after a load too, is compared with what the rules in force have for the path, and when it differs they are swapped in again.

## 5. Rules

### 5.1 Location and format

Rules are TOML files in the manifest repo, under the directory `[sentinel] rules` names (default `sentinel/rules/`). `aios apply` renders them into the generation as `/etc/aios/sentinel/rules.d/*.toml`, so they are versioned, reviewed through `aios plan`, and rolled back with the generation.

```toml
[[rule]]
id       = "exec-memfd"                  # unique, [a-z0-9-]+
desc     = "Fileless execution from a memfd"
on       = "exec"                        # exec | connect | listen | open | write_refused | memfd | ptrace | module
severity = "critical"                    # info | low | medium | high | critical
action   = "deny"                        # alert | deny | freeze | kill
mode     = "enforce"                     # enforce | audit (default enforce)
match    = { exe_memfd = true }

[[rule]]
id       = "reverse-shell"
on       = "exec"
severity = "high"
action   = "freeze"
match    = { exe = ["/usr/bin/{bash,sh,zsh,dash}", "/usr/bin/python3*"], stdio_socket = true }
except   = { ancestors = ["/usr/bin/sshd"] }
```

- `match`: every listed predicate must hold. A list value matches if any element does.
- `except`: the rule does not fire if any listed predicate holds.
- `window = { count = 5, within = "60s", by = "exe" }` (optional): fire only when `count` matching events with the same `by` key (`exe`, `uid`, `unit` or `dest`) occur within `within`. Windows make a rule user-space only (§5.3). A window keeps only the latest `count` events per key, and at most 4096 keys per rule: keys whose window has passed are dropped first, then those with the fewest events in the window, the least recently seen among equals (code scanning alerts #62, #103). Only a key not tracked yet makes room. Evicting keys still inside the window restarts their counts, so a process spreading its events over 4096 keys could stay under the threshold: that is reported, at most once a window, as an alert-only hit of the rule (severity `medium`, "window saturated"), whatever the rule's action.
- `mode = "audit"`: the action is not taken. The alert says what would have happened (`outcome = "would-deny"` and so on). New rules can be trialed this way.
- Rule files that fail to parse, unknown keys, duplicate ids, predicates that don't apply to the rule's `on`, empty matches, and globs that don't compile are errors.

### 5.2 Predicates

| Predicate | Applies to | Meaning | Kernel-evaluable |
|---|---|---|---|
| `exe_memfd`, `exe_deleted`, `exe_outside_usr`, `stdio_socket`, `env_ld` | exec | The flags of §4 | yes |
| `exe_on` | exec | The executable lives on one of these mount points (matched by mount identity, not path text, so symlinks and renames can't dodge it) | yes |
| `uid` | all | Real uid, or a list, or `"user"` (≥ 1000) / `"system"` (< 1000) | yes |
| `dest` | connect | CIDR list | yes |
| `port` | connect, listen | Port list or ranges | yes |
| `listen_scope` | listen | `non-loopback` | yes |
| `device` | open | `camera`, `mic`, `input`, `uinput`, `hidraw` | yes |
| `ptrace_target` | ptrace | `other-uid`, `non-descendant`, `any` | yes |
| `exe` | all | Glob on the resolved executable path | no |
| `argv` | exec | Glob on the joined argv | no |
| `parent`, `ancestors` | all | Glob on the parent's / any ancestor's executable | no |
| `unit` | all | Glob on the systemd unit of the process's cgroup | no |
| `path` | open, write_refused | Glob on the opened path | no |

### 5.3 Kernel rules and user-space rules

`deny` must be decided synchronously inside the LSM hook. So:

- A rule whose `match` and `except` use only kernel-evaluable predicates and has no `window` is a **kernel rule**. `sentinel-rules` compiles it into map entries the hook programs evaluate. A kernel rule may have any action.
- Every other rule is a **user-space rule**, evaluated by `sentineld` on the event. Its action may be `alert`, `freeze` or `kill`. `action = "deny"` on a user-space rule is a validation error that names the predicate that needs user space.

Kernel rules also emit their event with the verdict, so the alert carries full context from user space.

### 5.4 Built-in detectors

Configured in `[sentinel.beacon]` and `[sentinel.dns_tunnel]` (§11.1). Each has a `severity` and an `action` (`alert`, `freeze` or `kill`; default `alert`).

- **beacon:** per (executable, destination address, port), the intervals between connects over a sliding hour. Fires when there are at least `min_connects` (default 6) and the coefficient of variation of the intervals is at most `max_cov` (default 0.2, so up to about 20 % jitter is still periodic). `allow` lists destinations (CIDRs) and executables that are never reported (NTP, mirror checks, the resolver). A key keeps at most its latest 64 connects (`min_connects`, if larger), and a key in its refire cooldown is not re-scored, so a flood of connects to one destination costs the same per event as a handful (code scanning alert #52). At most `max_keys` keys (4096) are tracked; only a key not tracked yet makes room, by evicting the least recently seen, so a key keeps its history however full the table is (code scanning alert #100: keys visited in turn used to evict their own history first). An eviction of a key still inside the window means the detector no longer sees every key: it alerts `beacon` at `medium` with `reason = "saturated"`, at most once a window, and never acts.
- **dns_tunnel:** per registered domain (public-suffix aware), from the resolved monitor: labels at least `label_len` long (default 20) with Shannon entropy above `entropy` bits per character (default 3.5), or more than `unique_per_min` distinct subdomains per minute (default 30). Host-level: the alert names the domain, not a process. A domain holds each subdomain once, as a per-process keyed hash with its last query time, and at most `unique_per_min + 1` of them -- one past the threshold is all the trigger needs -- so a query costs O(threshold) however many came before (code scanning alert #55). As for `beacon`, only a domain not tracked yet evicts the least recently queried one (code scanning alert #101), and an evicted domain queried within the last minute raises `dns-tunnel` at `medium` with `reason = "saturated"`, at most once per refire period, never acting.

### 5.5 Default rule pack

Shipped in the default manifest as `sentinel/rules/default.toml` (copied by the installer like the rest of the defaults).

| id | on | match (except) | action | mode | severity |
|---|---|---|---|---|---|
| `exec-memfd` | exec | `exe_memfd` | deny | enforce | critical |
| `exec-deleted` | exec | `exe_deleted` | deny | enforce | high |
| `exec-shm` | exec | `exe_on = ["/dev/shm"]` | deny | enforce | high |
| `exec-tmp` | exec | `exe_on = ["/tmp", "/var/tmp"]` | deny | audit | medium |
| `reverse-shell` | exec | shells and interpreters with `stdio_socket` (ancestors `sshd`) | freeze | enforce | high |
| `ld-preload` | exec | `env_ld` | alert | — | medium |
| `ptrace-other` | ptrace | `ptrace_target = "non-descendant"` (exe: debuggers `/usr/bin/{gdb,lldb,strace}`) | alert | — | high |
| `camera-open` | open | `device = "camera"` | alert | — | low |
| `mic-open` | open | `device = "mic"` (exe: `pipewire`, `wireplumber`) | alert | — | low |
| `input-read` | open | `device = "input"` (exe: `systemd-logind`, the compositor once there is one) | alert | — | high |
| `uinput-open` | open | `device = "uinput"` | alert | — | high |
| `module-load` | module | any | alert | — | medium |
| `user-listener` | listen | `uid = "user"`, `listen_scope = "non-loopback"` | alert | — | medium |
| `persistence-write` | write_refused | `path` is one of the manifest-managed home targets (Base ISO §4.4; `sentineld` fills the list from the rendered home binds) | alert | — | medium |

`kernel.yama.ptrace_scope = 1` (Base ISO §5.2) already limits ptrace to descendants for non-root; `ptrace-other` catches root and the debugger exceptions.

## 6. Actions

- **deny:** the LSM hook returns `-EPERM`. The event carries the verdict and becomes an alert with `outcome = "denied"`.
- **freeze:** `sentineld` takes the process and all its descendants from the process table, creates `/sys/fs/cgroup/aios-sentinel.slice/q-<alert-id>/`, sets its `cgroup.freeze = 1`, writes each pid to its `cgroup.procs` (a process moved into a frozen cgroup is frozen on the way in), and rescans `/proc` until no new descendant appears. The table holds only the events already handled, so a process of the tree that forked and exited before the freeze ran leaves a child the kernel gave to pid 1 or a subreaper, which neither the table nor `/proc` ties to the tree; only its fork record, still queued behind the triggering event, does. So the freeze first holds the tree where it is: it freezes the cgroups the tree's processes are in (their origins) and waits, at most 100 ms in all, until they are frozen. A user may thaw the cgroups below their own and move processes from one to the next, and PID 1 moves them between the user's sessions when asked (`AttachProcessesToUnit`). So what is frozen for an origin is the innermost cgroup around it that only root can thaw or move a process out of, and for one in a user's session the whole `user-UID.slice`: all of that user's programs, for that moment. A process that forks and exits without a pause is gone whenever it is looked for, so its origin is also taken from the cgroup id its events carry. Nothing there can fork or exit after that, and every fork made before is in the ring; the drain hands the freeze the forks queued behind the event (taking them out of `EVENTS`, at most 16 384, and handing them on in order afterwards), and the freeze takes every child they add, judged by its own fork's stamp. A newly seen origin is held and the queue read again, up to four rounds. A freeze that hangs in the kernel holds nobody for good: a thread of its own lets go once it has not got on for 2 s. The freeze learns of that: it holds the tree again and starts over, up to three times, within a third of `lockdown_after` (2 s by default) for all of it: nothing else is handled meanwhile, and the lockdown must not arm for it. A tree of thousands may need longer: each try then takes what it can, and the outcome is `failed` until all of it is held. So the freeze holds what the triggering process and the events lead to before it looks at the rest, asks a cgroup once for all that run in it (`cgroup.threads`) instead of each process several times, and takes those first that forked or were forked last: until 2026-12-29 it took the live end of a chain after thousands that slept, ran out of time before it, and let it run on. If it was let go of each time, or was not done in time, the outcome is `failed`, a critical alert, and never `frozen`, though the quarantine keeps what it caught (2026-12-28). A chain of forks can have a gap, which any user can bring about: the full ring dropped records, or the user left the table so many dead processes that it let go of the oldest. So the freeze also takes every process in what it holds that began after the tree's first process and that no record accounts for: its known chain begins, with a fork from a process no longer known or with an exec that was the first sign of it, after that first process did. What `/proc` calls a parent accounts for nothing. One of those may be an unrelated program the same user started: the alert's message says how many there are, and with any, a `kill` only freezes and the quarantine gets no deadline (S5 §2.3). The tree is marked in the process table, and every later fork of a marked process is, however long the chain gets. For a minute afterwards the thread that reads the rings looks for marked processes outside the quarantine, once the table is past the last try or the rings are empty, and takes them into the same quarantine: one try a call, and after each, whichever quarantine it was for, a pause thrice as long, so that the user's programs run in between. `freeze-escaped` tells of it: critical when a try fails or three did not end it, and when Sentinel stops trying after that minute, high once a later look finds that nothing runs any more. What is held is never a quarantine, the cgroup root, PID 1's or the daemon's own cgroup or one above those, and one already frozen is left as it is; it thaws once the quarantine holds the tree (code scanning alert #81). It is noted on the quarantine's cgroup first (`trusted.aios-sentinel.held`), and after a crash in between the next instance thaws it before it does anything else. The cgroup id goes into the `quarantine` map, before the first process moves in: LSM `socket_connect` and `socket_sendmsg` deny for it, nobody but the daemon moves a process out of it (in any other cgroup it would run again, and until 2026-12-23 any user could ask PID 1 for that: `AttachProcessesToUnit` checks only that the process and the target unit are the caller's own; refused with a critical `self-guard` alert, `event.guard` `quarantine`, with the self-guard off too), and its existing TCP and UDP sockets are destroyed (`bpf_sock_destroy` from a socket iterator), those of every process the quarantine holds. The original cgroup of each process is recorded. A sibling process can't thaw it, unlike `SIGSTOP`. The table is as of the triggering event, so a pid in it whose process has since exited may belong to another by the time the freeze runs: a pid whose current process started (`/proc/<pid>/stat` field 22, on `CLOCK_BOOTTIME`) after the event is left alone (code scanning alert #54). When that start cannot be read, because a program holds up the answer, the process is the tree's if it runs in what is held for the tree. A process that ends on its way in undoes nothing, and a quarantine that holds no live process in the end is a failed freeze. A program may end its main thread and go on in another. The number of the process names the main thread, which the kernel leaves in the cgroup it was in when the process is moved, so the daemon goes by the threads: what a quarantine holds is the processes of the threads in it (`cgroup.threads`), and a process is judged, in the kernel too, by the cgroup of a thread that runs. All of this has to fit into two seconds, whatever any user runs: taking two thousand processes needs about a tenth of a second of the processor, and the daemon has to wait for its turn. As the equal of each of another user's busy programs (a test outside systemd, 2026-12-29) it waited until the time was over, and the first try failed. In a slice of its own with the default weight, as systemd set it up until then, it had as much as all users together: no first try failed in 96, the slowest took a second. That was nobody's decision and left half of the time to spare, so its slice has the highest weight now, `CPUWeight=10000`, against 100 for all users together. It does not help against real-time programs, which only root starts, nor against a shortage of memory or a slow disk; a freeze that comes too late for those says `failed`. The price: a user who floods Sentinel with events can take up to about 99 % of one busy processor from the others that way, where it was half.
- **kill:** the same move, then `cgroup.kill = 1`, which kills the tree atomically even while it forks.
- **release** (`sentinel quarantine release <id>`, root): unfreeze, remove from the `quarantine` map, move the processes back to their recorded cgroups. **kill** (`sentinel quarantine kill <id>`): `cgroup.kill = 1`.
- **Never acted on:** PID 1, `sentineld`, `systemd-journald`, kernel threads, and units matching `never_act_on`. A rule that hits one alerts with `outcome = "suppressed"`. `systemd-journald` is the process the daemon found at start running `/usr/lib/systemd/systemd-journald` as the system manager's `systemd-journald.service`, held by its pid and its start time: once another process holds the pid (journald was killed and the pid taken, `clone3` with `set_tid`), the pid is forgotten and acted on like any other, and a journald started since is covered by `never_act_on` alone (code scanning alert #96). A kernel thread is one with `PF_KTHREAD` in `/proc/<pid>/stat`'s flags, never one whose executable reads empty: a multithreaded process whose main thread has exited has no `/proc/<pid>/exe` either, and its image is read through a thread that runs (`/proc/<pid>/task/<tid>/exe`; code scanning alert #94). `never_act_on` matches only a unit of the system manager: the first non-slice unit on the process's cgroup path, with no unit below it (code scanning alert #1). Whoever owns a delegated tree names what is in it, so `systemd-evil.service` under `user@1000.service`, or `systemd-logind.service` inside a container's tree, is acted on like any process. `unit` in alerts and rules is still the last unit on the path.
- **Storm brake:** more than 5 automatic freezes or kills within a minute (configurable) and further hits only alert (`outcome = "braked"`), with a critical alert when the brake engages. A bad rule can't freeze the whole system.
- A failed action (a write to the cgroup filesystem fails, say) is a critical alert naming the error. The process is then neither frozen nor killed.

## 7. Process table and context

`sentineld` resolves for each event: executable path, argv, uid, unit (parsed from the cgroup path), parent and ancestor chain up to PID 1. User-space rules and detectors see the resolved event. Alerts include the ancestor chain and, as context, up to 20 events from the five minutes before: what the process, its ancestors and the programs it started did (starts, connections, listeners, devices, ptrace, modules, refused writes to home binds, self-guard refusals), each with its program and its age. An alert says how many it leaves out, and when others may be missing (`2026-12-23-sentinel-explain-design.md` §3).

## 8. Self-guard and lockdown

### 8.1 Pinning and lifetime

Programs, links and maps are pinned under `/sys/fs/bpf/aios-sentinel/`. A restarted `sentineld` reuses the pins instead of detaching and reattaching, so a restart leaves no gap. bpffs is a tmpfs: every reboot starts with nothing loaded, and nothing is enforced before `sentineld` first starts.

### 8.2 Self-guard (always on while Sentinel is enabled)

| Hook | Refuses |
|---|---|
| `task_kill` | Any user-sent signal to `sentineld`'s threads, except from PID 1 and from `sentineld` itself (kernel-generated signals don't pass this hook) |
| `ptrace_access_check` | `PTRACE_MODE_ATTACH` on `sentineld` from anyone; `PTRACE_MODE_READ` (`/proc/<pid>/exe`, `environ`, `mem` reads) except from PID 1 and `systemd-journald`, which read process metadata for the journal |
| `bpf`, `bpf_prog_load` | Loading programs of type kprobe, tracepoint, raw tracepoint, tracing (fentry/fexit/iter), LSM, perf event or extension, except by `sentineld`, PID 1 (systemd's `RestrictFileSystems=` is an LSM program) and the executables in `bpf_loaders`. Cgroup and socket-filter programs stay allowed for everyone (systemd's `IPAddressDeny=`, `DevicePolicy=`, socket filters). Also any `BPF_LINK_DETACH`, `BPF_*_GET_FD_BY_ID` or map update aimed at Sentinel's objects from another process |
| `file_open`, `inode_unlink`, `inode_rename`, `path_truncate` | Writing, renaming, truncating or unlinking anything under `/sys/fs/bpf/aios-sentinel/` or `/var/log/aios/sentinel/`, except by `sentineld` |

Every refusal is a critical alert with the actor's process tree. The unit adds `RefuseManualStop=yes`, `Restart=always`, `RestartSec=1`, `StartLimitIntervalSec=0` and `OOMScoreAdjust=-1000` (§11.4).

**Known limit:** PID 1 may still signal `sentineld` (`systemctl kill`). The lockdown covers that case.

### 8.3 Heartbeat lockdown

- `sentineld` writes the monotonic clock (ns, the clock `bpf_ktime_get_ns` reads) into the `heartbeat` map every second.
- Every enforcement hook first checks `ktime - heartbeat > lockdown_after` (default 5 s, allowed 2–30 s). No BPF timer is involved: the check runs lazily on each hook call.
- While stale, the lockdown is on:
  - `socket_connect` is denied for everything but AF_UNIX, loopback and netlink sockets (the kernel's own interface: `ip` connects one since iproute2 7.4; the socket's family decides, not the address's);
  - `bprm_check_security` is denied for executables not on the read-only `/usr`.
  - `/usr` programs still run, so a TTY login and recovery work. Self-guard and kernel rules stay in force.
- Lockdown denials are counted per hook in a pinned map. The next `sentineld` reports the gap's length and the counts as a critical alert, then resumes the heartbeat, which ends the lockdown.
- Before the first heartbeat of a boot there is no lockdown (nothing is loaded). If `sentineld` keeps crashing until systemd's start limit, the lockdown stays on for the rest of that boot. Recovery: reboot, and boot the previous generation if the new one's rules are at fault. The health check (§11.5) already makes that automatic for a generation whose Sentinel never starts.

## 9. Alerts

```json
{"id":"01JC…","ts":"2026-11-12T16:42:51.123Z","rule":"reverse-shell","severity":"high",
 "action":"freeze","mode":"enforce","outcome":"frozen",
 "desc":"Shell or interpreter with stdio on a socket","boot":"6c0f…",
 "process":{"pid":4242,"exe":"/usr/bin/bash","system":true,"argv":"bash -i","uid":1000,"unit":"session-2.scope","started_ns":812340000000},
 "ancestors":[{"pid":4100,"exe":"/home/user/Downloads/x"},{"pid":1,"exe":"/usr/lib/systemd/systemd","system":true}],
 "event":{"on":"exec","stdio_socket":true,"by":"/home/user/Downloads/x"},
 "context":[{"on":"exec","pid":4100,"exe":"/home/user/Downloads/x","by":"/usr/bin/zsh","by_system":true,"ago_ms":2100},
            {"on":"connect","pid":4100,"exe":"/home/user/Downloads/x","addr":"203.0.113.7","port":4444,"ago_ms":900}],
 "prev_hash":"9f2c…","hash":"51ab…"}
```

- `system` marks a program whose file is on the verified `/usr`, decided by the file and not by its name; `started_ns` and `boot` tell its process from a later one with the same pid. Fields that are empty or do not hold are left out, and a field a version does not know is kept and hashed, so a daemon from an earlier generation still verifies the records of a later one (`2026-12-23-sentinel-explain-design.md` §3).

- `id` is a ULID. `hash` = SHA-256 over the record without `hash`, in canonical JSON (sorted keys, no whitespace), which includes `prev_hash`. The first record of a fresh store chains from 64 zeros.
- Store: `/var/log/aios/sentinel/alerts.jsonl` (`/var/log` is persistent, Base ISO §2). It rotates at 64 MiB to `alerts.<n>.jsonl`, and the new file's first record chains from the old file's last hash. The four newest rotated files are kept and older ones removed, so the store never takes more than 320 MiB of the filesystem it shares, however many alerts a user provokes (code scanning alert #68); the journal keeps its own copy of each alert. A removed file's file-guard mark and the daemon's fd to it go with its name (code scanning alert #106): the guard holds every marked inode open (S5 §1.4), and held, a removed file kept its blocks until the daemon exited. The store's marker takes over the guard's fds to the files already in the store at start, so those are let go of too. `sentinel verify` checks the whole chain that is kept, from its oldest record. Self-guard keeps other writers out (§8.2).
- An alert that says the same as one raised within the last minute is a repeat. It is stored with `repeat_of` (the first one's id) and `repeat` (its number), reaches the journal and the watchers, and no terminal. After 100 of a kind only a few more are stored, so a loop of one program cannot push older alerts out (§17.13, `2026-12-23-sentinel-alert-grouping-design.md`).
- Journal: each alert that is stored is also logged (`SYSLOG_IDENTIFIER=sentineld`, `PRIORITY` from severity: critical 2, high 3, medium 4, low 5, info 6, `AIOS_SENTINEL_ALERT=<id>`).
- The journal gets them over journald's native socket, non-blocking: a send that would block (journald stopped, or not reading) is dropped, and the store and the TTYs still have the alert. A blocking send held the event loop, and the daemon's lock, for as long as the queue stayed full (code scanning alert #97).
- `high` and `critical` alerts, but not repeats, are also written to every logged-in TTY (wall-style), with the `sentinel explain` command for the alert below. What a program chose is quoted there, and starts no line. The Cockpit replaces this later. Each terminal is opened write-only, non-blocking and `O_NOCTTY`: the daemon is a session leader without a controlling terminal, and must never gain one a user's pty could hang up (code scanning alert #51).

## 10. Interfaces

### 10.1 varlink `io.aios.Sentinel`

Socket `/run/aios-sentinel/io.aios.Sentinel`. The peer's credentials (`SO_PEERCRED`) decide access: root and the `wheel` group may read, only root may change anything. `wheel` peers together hold at most 32 connections, and one `wheel` user at most 8 of them (the next gets `TooManyConnections` on the accepting thread and costs no thread of its own, code scanning alerts #61, #65 and #83), each closed after 60 s without a call and limited to 64 KiB of unfinished frame; root's connections are not counted or timed, so the operator is never shut out (code scanning alert #60). Every frame written to a `wheel` peer -- a reply or an error -- must be written within 10 s in all, and a `WatchAlerts` item within 10 s: a client that stops reading is dropped at the first that is not, so it cannot hold its thread and slot in a blocked write (code scanning alert #83). A client that keeps a connection open between calls (the Cockpit) reconnects when it is closed. The store-reading methods walk the alert store one record at a time and keep only what they answer with: `ListAlerts` the newest matches, at most 1000 per reply (a bigger or missing `limit` gets 1000) and at most 8 MiB of records, `GetAlert` its record, `VerifyChain` a running hash. One such walk runs at a time across all connections, so what they hold in memory is that of one walk however many peers ask (code scanning alert #71).

| Method | Access | |
|---|---|---|
| `Status` | read | Version, programs attached, heartbeat age, lockdown state and counts, rules loaded (by kind and mode), loaded generation, ring buffer drops, quarantines |
| `ListAlerts(since?, min_severity?, limit?, grouped?, of?)`, `GetAlert(id)` | read | Every stored alert. With `grouped` each alert once, `limit` counting those, and in `times` how often it came; with `of` one alert and its repeats (alert grouping §6.1) |
| `WatchAlerts` | read | Streams the alerts that are stored, as they are raised (`more: true`); the Cockpit's feed. Each subscriber has a queue of 64 alerts, shared copies, and is dropped once it is full; `wheel` peers together hold at most 16 subscribers (a 17th gets `TooManyWatchers`), root's are not counted, so it is never shut out; a stream leaves at once when it ends, a quiet one checks every 5 s that its client is still there, and a write gives up after 10 s (code scanning alert #50) |
| `ListQuarantine` | read | |
| `Release(id)`, `Kill(id)` | root | §6 |
| `LoadGeneration(gen, files)` | root | §11.3 |
| `VerifyChain` | read | §9 |

### 10.2 CLI `sentinel`

`sentinel status` · `sentinel alerts [--since 1h] [--min high] [--all] [--of <id>] [--json]` (one line for an alert that came again and again, with how often; `--all` and `--json` give every record, `--of` one alert with its repeats) · `sentinel explain [<id>]` (what happened, what it means and what to do, in words; the newest alert without an id: `2026-12-23-sentinel-explain-design.md` §4) · `sentinel show <id>` (the record) · `sentinel watch` · `sentinel quarantine list|release <id>|kill <id>` · `sentinel rules list` · `sentinel rules check <dir>` (offline, the same validation as `aios plan`) · `sentinel verify`. Mutating commands need `run0`.

## 11. Base ISO integration

### 11.1 Manifest

```toml
[sentinel]
enable         = true
rules          = "sentinel/rules"      # directory in the manifest repo
lockdown_after = "5s"
storm_brake    = 5                      # automatic freezes/kills per minute
never_act_on   = ["systemd-*.service", "dbus-broker.service"]
bpf_loaders    = []                     # executables that may load tracing/LSM BPF besides sentineld

[sentinel.beacon]
min_connects = 6
max_cov      = 0.2
allow        = ["9.9.9.9/32", "149.112.112.112/32", "1.1.1.1/32"]

[sentinel.dns_tunnel]
label_len      = 20
entropy        = 3.5
unique_per_min = 30
```

The section is optional. Without it, Sentinel is enabled with these defaults. `aios-manifest` validates the section; `sentinel-rules` validates the rule files.

### 11.2 `aios plan`

Rule validation errors fail the plan like any manifest error. The diff prints a Sentinel summary: rules added, removed and changed, naming changed fields (`reverse-shell: action freeze → kill`), and any change to the `[sentinel]` section. Disabling Sentinel (`enable = false`) prints a warning, like `lockdown = "none"` does.

### 11.3 `aios apply` and rendering

- The renderer writes `/etc/aios/sentinel/sentinel.toml` (the `[sentinel]` section, resolved with defaults) and copies the rule files to `/etc/aios/sentinel/rules.d/`. Both are managed files of the generation.
- After a generation is built, `aios apply` calls `LoadGeneration(gen, files)` with those files as read from the new generation. `sentineld` validates them; if valid it swaps the kernel tables and user-space rules atomically, records the generation, and raises a critical alert "Sentinel configuration changed by gen-N (manifest commit X)" with the diff summary. If invalid it keeps the current rules, alerts, and returns the error, which `aios apply` prints as a warning (the generation is still built). If `sentineld` isn't running, `aios apply` warns and the rules take effect at the next boot.
- `enable = false` and changes to `lockdown_after` take effect only after a reboot into that generation; the apply-time alert still fires.

### 11.4 Package and unit

- `packaging/aios-sentinel/PKGBUILD` builds the workspace (`cargo xtask build --release`) and installs `/usr/bin/sentineld`, `/usr/bin/sentinel` and `/usr/lib/systemd/system/aios-sentinel.service`. Added to the Makefile `PACKAGES` and to the AIOS core package set; the unit joins the services AIOS always enables.
- Build host needs: the nightly toolchain pinned by `sentinel/rust-toolchain.toml` (with `rust-src`) and `bpf-linker` at a pinned version. `make tools` installs both without root (`rustup toolchain install`, `cargo install --locked`).
- `aios-sentinel.service`: `Type=notify` (ready once programs are attached and the first heartbeat is written), `DefaultDependencies=no`, `After=local-fs.target`, `Before=sysinit.target network-pre.target`, `Wants=network-pre.target`, `RefuseManualStop=yes`, `Restart=always`, `RestartSec=1`, `StartLimitIntervalSec=0` (by default systemd gives up after five deaths in ten seconds, and without a daemon the kernel side stays locked down until a reboot), `OOMScoreAdjust=-1000`, `WantedBy=sysinit.target`. Starting before the network and before any login means a home-directory autostart is watched from its first instruction.
- `/var/log/aios/sentinel/` is created by `sentineld` (mode 0700). The unit sets no `LogsDirectory=`: that adds `Requires=` on the mount of `/var/log`, whose stop at every shutdown reached the unit (S5 §4.5).

### 11.5 Health check

`aios-health.sh` gains one check: when `/etc/aios/sentinel/sentinel.toml` has `enable = true`, `aios-sentinel.service` must be active and `/run/aios-sentinel/state` must read `ok` (`sentineld` writes `ok` or `degraded` there once it is ready, §12). `aios-health.service` is ordered `After=aios-sentinel.service`. A generation whose Sentinel can't start (bad rules, failed program load) therefore fails its health check, and the existing three-boot fallback (Base ISO §3) returns to the previous generation.

**Login gate (code scanning alert #110).** The health check only leaves the boot unblessed, and the unit is pulled in with `Wants=`, so a Sentinel that failed to start or came up degraded left a usable, unprotected system. Until `sentineld` runs with its LSM programs attached, no user but root logs in: `tmpfiles.d` (`aios-sentinel-access.conf`, in the aios-sentinel package) makes `/run/aios/sentinel-access.conf` at every boot holding `-:ALL EXCEPT root:ALL`, the package links it as `/etc/security/access.d/aios-sentinel.conf` for the `pam_access` of `system-login` (every console, SSH and display-manager login and every `user@.service`), and `sentineld --login-gate` replaces it with a comment-only file at ready when the state is `ok`, or when `enable = false` turns Sentinel off. A start that never reaches ready, or reaches it `degraded`, leaves it shut (a degraded restart shuts it again); root still logs in to repair, as with the home binds (base ISO §4.4).

## 12. Error handling

| Failure | Behaviour |
|---|---|
| BTF or BPF-LSM missing, or the kernel object fails to load | `sentineld` exits with the verifier or loader error. Nothing is pinned, so there is no lockdown. systemd retries; the health check fails the generation (§11.5) |
| LSM programs fail to attach, tracing programs work | Degraded observe-only mode: `Status` and the journal say so, a critical alert is raised, no `deny`, no self-guard, no lockdown. The health check counts degraded as failed |
| Rules invalid at boot (can't pass `aios plan`, but a hand-edited runtime `/etc` could) | Exit with the validation error; same path as a load failure |
| Rules invalid at `LoadGeneration` | Keep the current rules, alert, return the error (§11.3) |
| Ring buffer full | Events dropped in the kernel, counted, `sensor-overflow` alert. Kernel rules and self-guard are unaffected (they decide in the hook) |
| User space falls behind | Oldest context events are dropped first; the kernel is never blocked |
| Action fails | Critical alert with the error (§6) |
| Alert store can't be written (disk full) | Alerts still go to the journal and the TTY; `Status` reports the store as failing; critical alert once the store works again |
| resolved monitor unavailable | DNS detection off, `Status` says so, retried every 30 s |

## 13. Resource budget

Measured on the e2e VM (4 GiB RAM) after the gauntlet: `sentineld` idle CPU below 1 % of one core averaged over 60 s, RSS at most 64 MiB, ring buffer 8 MiB, alert context at most 32 MiB (a queue of 4 MiB per kind of event, §17.12). The e2e asserts the CPU and RSS limits.

## 14. Testing

| Layer | Tooling | What |
|---|---|---|
| Rust unit | `cargo test` in `sentinel/` (no root) | `sentinel-rules`: every validation error, kernel/user classification, compilation into map entries, match semantics on synthetic events, `except` and `window`. `sentinel-detect`: beacon on synthetic timelines (periodic, jittered, random, too few), DNS entropy and rate. `sentineld` logic behind a `Kernel` trait (maps, ring buffer, cgroupfs) with a fake, as `aios-exec` does with its `Runner`: process table upkeep, rule dispatch, freeze/kill/release sequences, storm brake, protected processes, `LoadGeneration` swap and rejection, heartbeat writes, alert chain, rotation and `verify` |
| Kernel build | `cargo xtask build` in `make check` | The kernel object builds; the verifier only runs in the VM |
| `aios-cli` | existing golden tests | `[sentinel]` validation, rule-file validation through `sentinel-rules`, plan diff summary, rendered `/etc/aios/sentinel/`, the `LoadGeneration` call after apply (fake runner) |
| Shell | bats | `aios-health.sh` with Sentinel enabled/disabled, active/inactive/degraded |
| E2E | `tests/e2e/test_sentinel.py`, a suite of its own on a fresh install (`make e2e` after the Base ISO tests, `make e2e-gauntlet` alone) | below |

**E2E gauntlet** (S5 §4). `tests/e2e/test_sentinel.py` is a suite of its own: it installs the newest ISO into a VM of its own (`build/e2e/gauntlet/`, with a virtio keyboard and a QMP socket), attaches a read-only CD-ROM image (xorriso) holding static test helpers built on the host, the simulated beacon and guest drivers, and runs every row in that installation. Each row asserts its alert by rule id and its own pid or token, after a cursor, and its effect; after every row until the SysRq row the daemon it started with must still run, never restarted. User rows run in a scope of the test user's own manager.

| Technique | Expected |
|---|---|
| Quiet start: Secure Boot `enabled (user)`, lockdown `[integrity]`; a benign workload (`git clone` of the manifest repo, `journalctl`, `usbguard list-rules`) | no alert of severity `medium` or above in this boot |
| memfd loader (`memfd_create` + `fexecve`) | `exec-memfd`, denied |
| Binary copied to `/dev/shm` and run; the same inside `unshare -Urm` | `exec-shm`, denied |
| Binary run from `/tmp`, from `/var/tmp`, from a btrfs subvolume nested under `/var/tmp` | `exec-tmp`, would-deny, still runs |
| The user runs a binary from `/tmp` three times in a row | three `exec-tmp` records, one line of `sentinel alerts`, one page of `sentinel explain` |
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
| Refusal sweep (23 cases): `kill -9`; `systemctl kill -s KILL`/`TERM`; `systemctl stop` of the unit and its slice; `cgroup.kill`/`cgroup.freeze`/`memory.max` on its cgroup and slice; moving it; `oom_score_adj`; ptrace attach; a BPF fd by id; `BPF_OBJ_GET`; a kprobe load, and libbpf's two-instruction feature probe; bpffs unmount; a write to, a hardlink of, a bind-mount write into, and `chattr +i` on the alert store | each refused: with a critical `self-guard` alert (the ptrace attach `ptrace-other` too), the feature probe with a low `bpf-probe-refused`, the stops by systemd with none; the daemon untouched |
| Budget, idle, after the beacon stops | CPU < 1 % of one core over 60 s; own memory (`RssAnon + RssShmem`) ≤ 64 MiB (§13, §17.11); `VmRSS` reported |
| SysRq-i through QMP (`kernel.sysrq=64`), the restart held off 20 s | during the gap a connect to the host and an exec off `/usr` fail with EPERM and `/usr` runs in a namespace copy; systemd restarts the daemon; after the restart `unclean-restart` and `lockdown-gap` with both counts; `sentinel verify` passes |
| Clean reboot, a probe outliving the daemon to `systemd-shutdown`'s broadcast | at ~1 s an exec off `/usr` and a connect succeed, at ~7 s both fail with EPERM; no exitrd; no stall; the next boot quiet |

Nothing is fetched: the simulated beacon replaces the Sliver implant and its `make tools` download (S5 §0).

## 15. Repository layout additions

```
AIOS/
├─ sentinel/                     Cargo workspace (§3.1), rust-toolchain.toml, xtask/
├─ manifest/sentinel/rules/      default.toml (§5.5)
├─ packaging/aios-sentinel/      PKGBUILD
├─ base/aios-health.sh           + Sentinel check (§11.5)
└─ tests/e2e/                    test_sentinel.py, rows.py, hostnet.py, assets.py, gauntlet/ (src/: static helpers, drivers/: guest drivers)
```

## 16. Follow-ups (tracked, not blocking v0.1)

1. 2b `rat-check` sweep, 2c firewall prompts and HUD, several alerts shown as one incident (§1).
2. Per-process DNS attribution (hook the resolver's peer, or parse DNS in `socket_sendmsg`).
3. Screencast and screenshot detection once the compositor exists.
4. Multi-event sequence rules (`exec` then `connect` then `open camera`).
5. PID 1 signals to `sentineld` (§8.2 known limit): a systemd drop-in can't stop `systemctl kill`; a tighter answer needs knowing in the hook whether the system is shutting down.
6. Signing `aios-sentinel` together with repo signing (Base ISO follow-up #2): until then a root compromise can plant a modified package in `/persist/aios/repo` for the next apply, which the apply-time alert would show.

## 17. Implementation amendments

Recorded during S1 (plan `docs/superpowers/plans/2026-11-13-sentinel-s1-core-crates.md`). These refine the design where the toolchain or the chosen crates differ from the original text; the guarantees of §1–§2 are unchanged.

1. **CO-RE via C shims (§3.1, §4).** Rust eBPF cannot emit CO-RE relocations today (rustc has no `.BTF.ext` for `preserve_access_index`; rust#158412, aya#349). Kernel-struct field reads that must survive a kernel version change are done in a small C file (`sentinel-ebpf/c/`), compiled with `clang -target bpfel -O2 -g -emit-llvm` and linked by bpf-linker `--btf`; the Aya loader relocates it. Everything else stays Rust (Aya). This is the §3.1 "written in C … name it and say why" allowance. Verified working in a virtme-ng VM during S1 pre-work.

2. **Socket destruction from user space (§6 freeze).** Aya exposes no socket-iterator program type, so the "`bpf_sock_destroy` from a socket iterator" step runs in `sentineld` instead: for each quarantined pid it enumerates sockets via `sock_diag` and destroys them with `SOCK_DESTROY` (`INET_DIAG_DESTROY`, present on the host kernel). The `socket_connect`/`socket_sendmsg` LSM deny for the quarantine cgroup still runs in the kernel, so no new connection is possible during the race.

3. **`aya-build` instead of `cargo xtask build` for the package (§11.4).** The kernel object is built by an `aya-build` build-script step, so a plain `cargo build --release --locked` (what the PKGBUILD runs) produces everything. `xtask` is kept for the S2 VM tests, not the package build.

4. **New predicate `any = true` (§5.2).** A rule that should match every event of its `on` (e.g. `module-load`) sets `any = true`. It is kernel-evaluable and satisfies the "empty match is an error" rule. Applies to all event kinds.

5. **New predicate `managed_home = true` (§5.2, §5.5 `persistence-write`).** The protected home files are known only to `sentineld` (it fills the list from the rendered home binds). `managed_home = true` is a user-space predicate on `write_refused` that holds when the resolved path is one of them.

6. **`exe_on` matches by mount id (§5.2).** Btrfs subvolumes share one `s_dev`, so `exe_on` is matched on the VFS mount's `mnt_id`, not on `s_dev` or path text. `sentineld` resolves each `exe_on` path to its mount at load time and warns when a path is not a mount point (the rule would then never match).

Recorded during S3 (plan `docs/superpowers/plans/2026-11-13-sentinel-s3-daemon.md`).

7. **No tokio, no varlink crate (§3.1).** `sentineld` is synchronous and thread-per-concern, and the varlink transport is implemented directly (`varlink.rs`, over `std::os::unix::net::UnixListener`). Reasons: the §10.1 access rule is per-peer (`SO_PEERCRED`, root versus `wheel`), which a service macro does not express; `WatchAlerts` needs raw `continues: true` framing; everything else the daemon does (cgroupfs writes, `/proc` reads, the alert store) is blocking; and the rest of AIOS (`aios-cli`) is synchronous. The §13 budget (RSS at most 64 MiB) is easier to hold without an async runtime. The wire protocol is unchanged, so `varlinkctl` and any varlink client still work.

8. **`env_ld` and `stdio_socket` are user-space predicates (§5.2, §5.3).** S2 does not fill these two facts in the kernel (§17.7), so a rule matching only on them compiled to a kernel rule that could never fire — `ld-preload` in the default pack (§5.5) is exactly that, and §14 expects it to alert. `classify` now counts both as user-space, so such rules become user rules that `sentineld` evaluates after filling the facts from `/proc`. Consequence, by the existing §5.3 rule: `action = "deny"` together with only these predicates is now a validation error naming the predicate. No default-pack rule uses `deny` with them.

9. **Alert context is a time-bounded global ring (§7).** "The last 20 events of the process tree" is served from one process-wide ring of recent events (5 minutes, capped at 200 000 entries, within the §13 budget), filtered to the tree at alert time, newest 20 kept. A per-tree ring would hold memory for every short-lived process. Replaced on 2026-12-23 by one queue per kind (§17.12).

10. **TTY broadcast enumerates `/dev/pts/*` and `/dev/tty[1-12]` (§9).** There is no utmp reader in the dependency set; `sentineld` writes high and critical alerts to each of those that opens for writing. Equivalent to `wall` for the VM and the desktop case.

11. **An exited process keeps its place in the ancestry (§7).** The process table keeps an exited pid as a tombstone while anything alive is still below it, rather than dropping it as the kernel's reparenting would. Matching the kernel is what creates a blind spot: fork, let the middle process exit, and the orphan has no `sshd` left in its chain, so `parent` and `ancestors` conditions stop matching and a `freeze` of the original process no longer takes it along. For the same reason an exec keeps the parent the table recorded while the table still holds it: by then `/proc` and the commit record name the reaper, and taking it would cut the dead parent out of the chain just before the exec rules read it (fork, let the parent exit, exec: code scanning alert #77); `/proc`'s parent only repairs a link to a parent the table never held. A tombstone is dropped with its last descendant, and so is the whole dead chain above it, however long. Tombstones are bounded (code scanning alert #76: a fork-exit loop kept one per generation, with only one live process): one whose nearest live descendant is more than 64 generations below it (`MAX_ANCESTORS`, past any walk) is spliced out, its children hanging from its parent, so no chain changes and a freeze from above still reaches below; and past `MAX_TOMBSTONES` (4096) the oldest is evicted, its children's parent becoming unknown: their chain ends there, and no process given the pid later is taken for it. An entry keeps at most 4 KiB of `/proc/<pid>/cmdline` (`MAX_PROC_ARGV`): a process can rewrite its argument area to megabytes after its exec, and a fork copies the entry.

12. **One lock order: daemon before kernel (§13).** Every thread that needs both the daemon state and the kernel handle takes them in that order. The ring drain and the varlink methods need the daemon first, so the heartbeat thread and the resolved monitor follow suit; taking the kernel first deadlocked the daemon in the VM, after exactly one `Status` call.

13. **The exec path comes from `bprm`, not from `/proc` (§4, §5.2).** The exec hook runs at `bprm_check_security`, before the new image is installed, so `/proc/<pid>/exe` still names the *caller's* image: resolving an exec event's executable in user space matched every `exe` glob against the forking shell, and the `exe`-keyed rules of §5.5 (`reverse-shell` among them) could not fire. Verified in the VM, where every exec event resolved to `/usr/bin/bash`. A CO-RE shim (`shim_exec_path`) now reads `bprm->filename` into `ExecPayload::exe`, and `resolve` prefers it whenever the kernel supplied an absolute path, falling back to the process table for a relative one. This reverses the "S3 resolves exe/argv from /proc" note of §17.7 for `exe` only; argv still comes from `/proc`. The `freeze` VM scenario is keyed on `exe` and is the regression test.

### 17.7 S2 outcomes (eBPF kernel object)

Recorded at the end of S2 (plan `docs/superpowers/plans/2026-11-13-sentinel-s2-ebpf.md`). The kernel ABI S3 inherits is documented in `sentinel/crates/sentinel-ebpf/README.md`.

**Deferred to S3 (`sentineld`):**

- Exec `exe`/`argv` strings are **not** filled in-kernel; S3 resolves them from `/proc/<pid>/exe` and `/proc/<pid>/cmdline`. The kernel-critical facts (memfd, deleted, `exe_on` mount) are complete in the event header.
- The `env_ld` / `stdio_socket` facts are computed in user space (S3) for the alert/freeze rules that use them.
- Self-guard's BPF map-detach / `*_GET_FD_BY_ID` clause and the `SOCK_DESTROY` half of freeze (§17.2) are S3. S2 implemented the program-load self-guard (`bpf` LSM, `task_kill`, guarded-inode unlink/rename/truncate) and the QUARANTINE `socket_connect`/`socket_sendmsg` deny.

**Settled implementation choices:**

- `write_refused` uses `#[fexit(function = "path_openat")]` filtering on `-EROFS`. `do_filp_open` is not in this kernel's BTF, so it cannot be used.
- Chained LSM verdicts (the previous program's return value) must be read as `i64`; a deny is detected by the sign of `-EPERM`.
- `Lsm::load` takes the **kernel hook name** (e.g. `bprm_check_security`), not the program name.
- `security_bpf` and `task_kill` are 4-argument hooks: the chained verdict is at `arg(4)`.
- The kernel rule walk uses `bpf_loop`; an inlined matcher over `MAX_RULES` exceeded the verifier instruction limit.
- Module loads on this kernel report `READING_MODULE_COMPRESSED = 7` for `.ko.zst`.
- `exe_on` mount resolution requires an **exact** mount-point match (longest-prefix would map everything to `/`).
- `UID_LITERALS` unused slots are padded with `u32::MAX` (an unwritten Array slot reads 0, which would match root).

**Cleanups and unexercised paths for S3:**

- An unused `shim_filename` dead-code warning remains in the eBPF build.
- The `socket_sendmsg` quarantine deny and the "daemon can still write guarded files" path were not exercised in the VM suite (behavior is by construction, mirroring the tested `socket_connect` / self-guard paths).

### 17.8 S3 outcomes (`sentineld` and the CLI)

Recorded at the end of S3.

**Settled implementation choices:**

- The daemon is synchronous and thread-per-concern; the varlink transport is hand-written (amendment 7). Threads: ring drain (blocking `poll` on the ring fd), heartbeat (500 ms, which also refreshes the `Status` snapshot), varlink listener (one thread per client), resolved monitor.
- Every kernel effect goes through the `Kernel` trait, so dispatch, actions, the alert chain and `LoadGeneration` are unit-tested on the host with `FakeKernel` (160 unit tests).
- `env_ld` and `stdio_socket` moved to user space (amendment 8); `ld-preload` is a user rule now.
- An exec event's executable comes from the kernel's read of `bprm->filename` (amendment 13); argv still comes from `/proc`.
- Alert ids are ULIDs, and a freeze names its cgroup `q-<alert-id>`, so an alert and its quarantine share one identifier.
- Alert context comes from one time-bounded ring filtered to the tree (amendment 9).
- `SOCK_DESTROY` is issued over `NETLINK_SOCK_DIAG` after matching `/proc/<pid>/fd` socket inodes against a `sock_diag` dump. Each destroy sets `NLM_F_ACK`, since the kernel answers a destroy that succeeded only when asked, and replies are matched by sequence number; the whole pass -- the fd scan, the four dumps and every destroy -- ends within 500 ms however many sockets the tree holds. The freeze runs while the event loop holds both locks and the heartbeat waits on the drain, so neither an unanswered request nor a tree holding hundreds of loopback connections may stall the daemon toward a lockdown (code scanning alert #74); a socket the pass leaves is still cut off by the quarantine's `connect`/`sendmsg` deny.
- A failed action rolls back. A freeze that fails part-way unmaps, unfreezes, puts every moved pid back in its recorded cgroup and removes the quarantine cgroup before reporting, so §6's "neither frozen nor killed" also means "not left in a cgroup nothing has a record of".
- `hdr.matched_rule` is a position in the kernel's `RULES` map, not an index into the source list; an alert names its rule through `KRule.index`.
- `sentineld` takes `--no-enforce` and `--no-selfguard`, mirroring `ebpf-loadtest`. Both default to on; the VM gap scenario needs the self-guard opt-out, because with it on nothing may signal the daemon (§8.2).

**Deferred to S4 and S5:**

- The systemd unit, the PKGBUILD, the manifest `[sentinel]` wiring, the plan/apply rendering, the `LoadGeneration` call from `aios apply`, and the health check (all §11) are S4. `sentineld` already implements the daemon half of each: `Type=notify` readiness, `/run/aios-sentinel/state`, and the `LoadGeneration` varlink method.
- `--home-binds` is a file of manifest-managed home targets; S4 renders it from the home binds so `managed_home` and `persistence-write` work (§5.5, amendment 5). Until then the list is empty and `persistence-write` cannot fire.
- The resolved DNS monitor is implemented but exercised only by the S5 gauntlet; no VM scenario covers it.
- §13's CPU and RSS numbers are not measured here; the assertions live in the S5 e2e, as §13 says.

**Known gaps:**

- PID 1 may still signal the daemon (§8.2 known limit, follow-up 5). The lockdown covers that case and the `lockdown_report` scenario proves it.
- A `memfd` link cannot be pinned (aya gives no `FdLink` for a perf-event `TracePointLink`), so a restart that reuses the pins re-attaches that one program; the other 16 links survive untouched.

### 17.9 S4 design decisions (Base ISO integration)

Settled by brainstorming before S4 was planned. §11 specifies *what* the
integration does; these record the three choices it leaves open, with the
reasoning, so the plan does not relitigate them.

1. **`aios-manifest` links `sentinel-rules` directly.** The `[sentinel]`
   section is modelled by reusing `sentinel_rules::config::SentinelConfig`,
   and rule files are validated at plan time through
   `sentinel_rules::{config::validate, load_dir}` — a path dependency across
   the two workspaces. §11.2 requires rule errors to fail the plan, which
   rules out leaving rule validation to apply time, and one validator means
   `aios plan` reports exactly what the daemon would. Verified before
   choosing: `cargo +stable check -p sentinel-rules` passes, so the crate
   does not drag `sentinel`'s pinned nightly into `aios-cli`. It does add
   globset, ipnet and psl to the CLI's dependency set.

2. **One varlink client, in `sentinel/crates/sentinel-client`.** The framing
   and call logic S3 wrote in the CLI moves into its own crate, used by both
   the `sentinel` CLI and `aios-exec`. `aios apply` has to distinguish the
   three §11.3 outcomes — rules rejected, daemon absent, success with a change
   summary — which a shell-out would have to recover from exit codes or
   stdout; a typed client returns them directly, and the wire format then has
   a single implementation that cannot drift between the two callers.

3. **S4 is one stage covering all of §11.** The manifest section, the plan
   diff, the renderer, the `LoadGeneration` call, the package, the unit and
   the health check all serve one outcome: a generation carries its Sentinel
   configuration, and a generation whose Sentinel cannot start fails its
   health check and rolls back. Splitting them would ship a unit with nothing
   rendering its config, or rendering with nothing running it.

### 17.10 S4 outcomes (Base ISO integration)

Recorded at the end of S4. Where S4 differs from its plan, the reason is the evidence named here.

**Settled implementation choices:**

- The `[sentinel]` section is `Option<Sentinel>` on `Manifest`, wrapping `sentinel_rules::config::SentinelConfig`, so the section has one definition. Absent means the §11.1 defaults, whose rule directory `sentinel/rules` must exist in the manifest repo. The installer copies the whole default manifest tree, so a new install has it; an older repo gets an error with a hint to copy the default pack from `/usr/share/aios/defaults/manifest/sentinel/rules`.
- Validation runs in `aios-manifest`'s `Validator`: the section's own problems, then `load_dir`, then `compile_all`, so a rule set that does not fit the kernel tables fails the plan exactly as it would fail the daemon. Errors are positioned at the `[sentinel]` header (line 1 when the section is absent). `rules` must stay inside the repo. `[files]` may not write at or under `/etc/aios/`, which is entirely aios-owned; before this an `[files]` entry could place an unvalidated or symlinked rule file in `rules.d`. The core units (`aios-health.service`, `aios-sentinel.service`) may not be disabled or masked in `[services]`; turning Sentinel off is `[sentinel] enable = false`.
- The renderer writes three managed files: `/etc/aios/sentinel/sentinel.toml`, serialised from the same type the daemon parses (the renderer's test asserts the round trip; its `rules` value is the repo-relative manifest value, which the daemon ignores because `--rules` names the rendered directory); `/etc/aios/sentinel/rules.d/*.toml`; and `/etc/aios/sentinel/home-binds`, one managed home target per line with directories keeping a trailing `/`. The plan omitted the last one although §17.8 assigned it to S4; without it `persistence-write` could not fire. Because persistence means creating a new file inside a bound directory, `HomeBinds` matches a directory entry by prefix. `MANAGED_FILES` lists all three because the desired map's keys build it.
- The `aios plan` Sentinel section reuses `sentinel_rules::diff`: rule lines such as `r: action freeze → kill` (a Unicode arrow) and config lines `[sentinel] storm_brake 5 → 9 (after reboot)`, worded exactly as the daemon's alert. The old side is read from the booted generation's `managed-files` list, because the probe has no directory listing. `enable = false` adds a warning.
- One predicate, `sentinel_rules::is_rule_file_name` (`<stem>.toml`, no `/`, not hidden), decides what a rule file is in the daemon, the plan, the apply capture and the client. `load_dir` loads only regular files of at most 1 MiB, so a symlink to `/dev/zero` cannot stall it.
- `sentinel-client` is the only implementation of the wire format. It returns error replies rather than interpreting them, so the CLI and `aios apply` word them for their own readers, and it bounds a call with `set_timeout`.
- **`LoadGeneration` carries the files, not a path** (§10.2's `LoadGeneration(gen, files)`). The plan passed `dir = /etc/aios/sentinel/rules.d`, which names the *booted* generation's rules; and `aios apply` runs in a private mount namespace, so no path into the new generation is visible to `sentineld` at all. `aios apply` captures the rendered rule files and `sentinel.toml` from its desired map at render time and, after the commit point, sends `{gen, files, config, commit}`. All four outcomes — swapped (each change printed), rejected, not running, no answer within 30 s — are warnings on `ApplyOutcome`, never apply failures. The call is skipped during bootstrap, and made even when the new manifest disables Sentinel, so the running daemon records the change; a disabled generation with no daemon running adds no warning. The daemon keeps `dir` as a fallback for the new `sentinel load-generation` command.
- The daemon diffs the incoming config against the last one it saw and reports the changes, but applies none of them live in this version: they take effect after a reboot into the generation. The critical `config-changed` alert fires only when the rules or the config changed, and names the generation and the manifest commit; before this, every apply raised it.
- A rule swap replaces every kernel table exactly. S3's loader OR-ed `MOUNTS` slot bits without deleting old ones and left `CIDRS`/`PORTS` tails marked used, which S4 made reachable on every apply: adding one earlier-sorting `exe_on` rule shifted the slots so that `exec-shm`'s deny matched `/tmp`. The planner now computes every map's full contents, checks every capacity before the first write, and the apply sets `RULE_COUNT = 0` first and the new count last; a failed write leaves kernel rules off and says so. The VM scenario `rule_swap_mounts` reproduces the stale-slot deny and fails on the old loader.
- The unit uses `AssertPathIsMountPoint=/sys/fs/bpf`, not `Requires=sys-fs-bpf.mount`: PID 1 mounts bpffs as an API filesystem and exposes no mount unit for it, so the `Requires=` would have failed every boot. A disabled `sentineld` sends `READY=1` and exits 3, which the unit lists in `SuccessExitStatus=` and `RestartPreventExitStatus=`; under `Type=notify` and `Restart=always` an early exit 0 would have been a restart loop and a failed unit. `ExecStart` passes `--home-binds`. The unit is a core unit, enabled even in a generation that disables Sentinel, because the config is read at boot.
- `aios-sentinel` is in the Makefile's `PACKAGES` and in `CORE_PACKAGES`. Its PKGBUILD reads the unit from the repository root, because `make repo` copies only the PKGBUILD. `make tools` installs the pinned toolchain with `rustup toolchain install` in `sentinel/`.
- `aios-health.sh` checks Sentinel after every other check: an enabled generation needs the unit active and the state `ok`; `degraded` fails; a disabled or pre-Sentinel generation is not checked.
- `make check` runs the aios-cli tests with `--all-features`; a plain `cargo test --workspace` misses the `aios` CLI's integration tests.

**Found by the first end-to-end run on an installed system, and fixed:**

- The first e2e boot ran `sentineld` active and `ok` under Secure Boot and `lockdown=integrity`, and its first reboot hung. `stdio_socket` counted any socket, and every systemd service's stdout is an AF_UNIX stream to journald, so `reverse-shell` froze `mkinitcpio-generate-shutdown-ramfs.service` — a shutdown oneshot that systemd waits on with no timeout. `stdio_socket` now means an INET or INET6 TCP/UDP socket in the process's network namespace; a shell relayed over a local AF_UNIX socket is out of scope.
- The ptrace observer emitted on every `ptrace_access_check`, including the `PTRACE_MODE_READ` checks procfs makes, so `sentineld`'s own `/proc` reads (and any root `ps`/`htop`) raised about 600 `ptrace-other` alerts per boot. Rules now see only `PTRACE_MODE_ATTACH`; the self-guard is unchanged.
- Exec rules matched the path as spelled (`bprm->filename`), so `/bin/bash` evaded a rule on `/usr/bin/bash` (`/bin` is a symlink on Arch). The resolver canonicalises absolute exec paths; memfd and deleted images keep the raw string.
- `managed_home` matched the raw open path, so a relative or non-canonical spelling missed. The path is now joined to the actor's cwd and normalised.
- `Status` reports the booted generation, read from `/etc/aios/generation.toml`, instead of an empty one until the first apply.
- The file self-guard (§8.2) keyed `GUARDED_INODES` by bare inode number and checked the victim's inode, so it guarded only the two directory inodes themselves while refusing writes, renames and unlinks of *any* file, on any filesystem, that shared one of their inode numbers. On the installed system `/var/log/aios/sentinel` was inode 267 on the `@log` subvolume; the 250th file created in `/tmp` got inode 267 and could be neither written nor removed, and `aios apply` failed when mkinitcpio's work directory hit it. AIOS's subvolumes each restart inode numbers, so `(st_dev, ino)` would still collide. The guard is now keyed by `(mnt_id, ino)` of each guarded directory (`GUARDED_DIRS`, seeded with `statx(STATX_MNT_ID)` and cleared on every start) and checked against the target's parent, and up to eight ancestors on the same mount, in the path hooks — `path_unlink`, `path_rmdir`, `path_rename`, `path_truncate`, `path_link`, `path_mkdir`, `path_mknod`, `path_symlink` — and in write-mode `file_open`. It now refuses "anything under" the directories, as §8.2 states, which supersedes the `inode_unlink`/`inode_rename` hooks listed there. The VM scenario `guard_collision` forces the cross-mount inode collision and fails on the old code.

**S5 inherits:**

- The package `aios-sentinel`, the unit `aios-sentinel.service`, and `/run/aios-sentinel/state`, which `aios-health.sh` reads. A `degraded` generation fails its health check and falls back after three boots; bats covers that check, while the e2e fallback test still uses `aios.test.fail_health`.
- The resolved DNS monitor has no VM or e2e coverage; S5 exercises it first. §13's CPU and RSS budgets are unmeasured.
- The e2e suite (`make e2e`, nine ordered tests) now covers Sentinel on an installed system under Secure Boot and `lockdown=integrity`: the unit active and `ok` on gen-1, the three rendered files and their `managed-files` entries, a `persistence-write` alert from a real refused write into `~/.config/autostart/`, a broken rule failing `aios plan` with the validator's message, a changed rule summarised in the plan, and `aios apply` swapping the rules on the running daemon with no warning and the generation recorded. All nine pass, alongside the reboot, rollback, three-boot fallback and second-apply tests. The VM suite has 30 scenarios.

**Known gaps:**

- `argv` and `env_ld` are read from `/proc` while the exec hook is still in flight, so they can be the caller's or empty; detecting the plain `LD_PRELOAD=x cmd` form is racy. The fix needs a later exec hook or a retry in the daemon.
- A freeze of a unit's main process that systemd waits on — a oneshot's `ExecStart`, which has no start timeout — stalls boot or shutdown. The false positive that triggered it is fixed; a true positive in such a unit would still stall.
- The lockdown starts 5 s after the daemon's orderly stop at shutdown. On slow hardware the exec of `/run/initramfs/shutdown` (tmpfs, not `/usr`) could be denied and the exitrd lost. Not observed: the e2e VM entered the exitrd about one second after the stop.
- Config changes are reported at apply time but take effect only at the next boot.
- The kernel table swap is not atomic: kernel rules are off while the tables are written (fail-open, as a deny is when the daemon is absent).
- `exe_on = ["/var/tmp"]` cannot match on AIOS, where `/var/tmp` is not its own mount; the daemon says so at startup.
- Every boot raises medium `module-load` alerts for the modules udev and `systemd-modules-load` load; S5 tunes the default pack.
- aya-build's inner cargo build is not `--frozen`, so on a clean build host `-Z build-std` may fetch; and the embedded eBPF object keeps build paths, because the path remaps do not reach that build.
- Home-bind matching is lexical: a path reached through a symlink, or seen from another mount namespace, is not resolved.
- The file self-guard is keyed by mount: a bind mount of a guarded directory, a new mount namespace or a detached mount clone gets a new `mnt_id` and writes through it are not refused. All need `CAP_SYS_ADMIN`; refusing `mount`, `move_mount` and `open_tree` on the guarded directories would close it.

### 17.11 S5 outcomes (hardening and the end-to-end gauntlet)

Recorded at the end of S5 (spec `2026-12-02-sentinel-s5-design.md`; plans
`docs/superpowers/plans/2026-12-02-sentinel-s5-1-self-protection.md`,
`2026-12-03-sentinel-s5-2-daemon-lifecycle.md`, `2026-12-04-sentinel-s5-3-detection-accuracy.md`,
`2026-12-04-sentinel-s5-4-e2e-gauntlet.md`). Each section records its own notes and limits
(S5 §1.8, §2.8, §3.9, §4.5); this is what S5 changed here.

- §8.2's self-guard keys every exemption on an exec-time trust mark, guards Sentinel's BPF
  objects, bpffs, its cgroup and its slice, and keys files by filesystem identity (`FileId`,
  a hash — inode storage could not be walked in `file_open` on 7.3), so hardlinks,
  bind mounts and mount namespaces cannot dodge it; the kill switches and the kill routes
  past task_kill are refused (S5 §1). §8.3's lockdown exempts PID 1 as systemd-shutdown; a
  manual stop of the unit and, since S5 §4.0, of its slice is refused (a stop another
  unit's start pulls in is not: S5 §4.5), SIGTERM is obeyed only from systemd-shutdown,
  quarantines survive restarts and a service's is killed at a deadline, a restart runs from
  its boot's snapshot, and live config only tightens (S5 §2). `exe_on` and the lockdown
  match filesystems, exec rules run on one exec-commit record, refused writes match the
  refusing mount, `/var/tmp` is a subvolume of its own, and `/usr` module loads are silent
  (S5 §3).
- The gauntlet on the installed system found five bugs the VM suite could not, fixed in
  S5 §4 (S5 §4.5): the cgroup guard refused `systemd-executor`'s attach to the unit's
  cgroup, so systemd could not restart a dead daemon and a crash held the lockdown until a
  reboot (the attach is now let through from a direct child of PID 1 running
  `systemd-executor` while no daemon beats); a refused write-open is seen at `vfs_open`, not
  `mnt_get_write_access`, so a read of a home bind, which asks for atime write access, raises
  nothing; a refused BPF
  load that can only be a feature probe is the low `bpf-probe-refused`, not a critical
  `self-guard`; the unit's `LogsDirectory=` gave it `Requires=` on the mount of `/var/log`,
  so every shutdown stopped it and the guard refused the manager's signals (the daemon makes
  its log directory now, and the unit requires no other unit); and systemd-shutdown's
  private remount of every mount raised a critical `bpffs-tamper` (the pin watch raises
  nothing while PID 1 runs systemd-shutdown).
- §13's RSS budget is the daemon's own memory, `RssAnon + RssShmem`, at most 64 MiB;
  `VmRSS`, whose `RssFile` holds the `EVENTS` and `COMMITS` ring mappings, is reported, not
  limited. The CPU budget is unchanged.
- §14's gauntlet is a suite of its own on a fresh install, not in the Base ISO suite's VM; the
  simulated beacon replaces the Sliver implant and nothing is fetched; the release daemon's
  one real kill is SysRq-i, which the gauntlet uses on purpose (S5 §0, §4).
- The default manifest masks mkinitcpio's exitrd generator (S5 §4.5).
- The gauntlet's runs on the installed system, under Secure Boot and `lockdown=integrity`,
  and §13's budget as measured there, are recorded in S5 §4.5.

### 17.12 Readable alerts (2026-12-23)

Design `2026-12-23-sentinel-explain-design.md`; plans
`docs/superpowers/plans/2026-12-23-sentinel-explain-1-alert-data.md` and its second part.

- The one ring of amendment 9 is now one queue per kind of event, 4 MiB each, and holds only
  events that say what a program did: in 83 alerts of the VM tests, 8 % of the context did. A
  flood of one kind no longer pushes out the others, and an alert says what it leaves out.
- An alert's family is found from the ancestors each event had at the time, by serial numbers
  the process table gives each process. The old walk lost the events of a child that had ended,
  and took a reused pid for the process before.
- Ages are differences of kernel stamps. The old ring used the wall clock of when the daemon
  handled an event, which a step of the clock or a backlog changed.
- After lost exec records the daemon asks `/proc` again what every process runs, at most every
  30 s: an entry could keep naming its parent's program.
- `verify` hashed a record as this version had parsed it, so a rollback would have reported the
  records of a later version as tampered with. Unknown fields are now kept.
- `sentinel explain` tells an alert in words, with a guide for each of the 40 alert types. The
  daemon's own alerts are an enum of `sentinel-rules` (`Builtin`), which the guides match
  exhaustively. `ListQuarantine` gives a service's deadline, so the page can say how long is left.

### 17.13 Repeated alerts (2026-12-23)

Design `2026-12-23-sentinel-alert-grouping-design.md`; plan
`docs/superpowers/plans/2026-12-23-sentinel-alert-grouping.md`.

- One `bpftool feature probe` raised 74 critical alerts, 148 lines on every terminal; a loop of a
  program in `/tmp`, which any user can run, filled the 320 MiB log in about six minutes.
- Each record is compared with those of the last minutes in everything but a short list of fields,
  so a field added later is compared until somebody lists it. The daemon keeps a digest per group.
- The records say which alert they repeat, so nothing is written at the end of a group and nothing
  is lost in a crash.
- `swap_atomic` counts every denial, so it now goes through more programs and addresses than any of
  them comes again.
- An independent review found where the first version hid something: a live shell after a hundred
  dead ones, a module after 200 made-up names, a process that had gone on to run another program.
  Whatever may differ and matter is now stored and told, or the page says what it does not know.
