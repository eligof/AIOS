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

*As built.* The identity is a filesystem `FileId {kind, dev, id, ino}` — on btrfs the
subvolume's device and id, elsewhere the superblock's `s_dev` — not `(mnt_id, ino)`: mount
ids change in every mount-namespace copy. Only the first start marks itself through the
pidfd; a restart is marked at exec commit or refused (overlayfs, where the kernel's and
`statx`'s identities differ, excepted: a dev and VM case). Exec commit grants no mark to
an exec someone else can drive: traced (`LSM_UNSAFE_PTRACE`), sharing its fs_struct
(`LSM_UNSAFE_SHARE`), or under seccomp; the unit installs no seccomp filter (a bats test
forbids the directives). One instance at a time: an exclusive `flock` on the pin
directory, taken before any shared map is written. The daemon runs only in the initial pid
namespace and PID 1's mount namespace, a restart drives its pins only when they are the
live kernel side and the pinned `SENTINEL_EXE` is its own executable, and a first start is
refused while another kernel side is live. `CONFIG` keeps the daemon's tgid for protection
only (its `/proc` knobs, perf events aimed at it), never for trust.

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

*As built.* `GUARDED_BPF` is keyed by `(kind, id)` — maps, programs and links are separate
id spaces — and also holds the mounts the pins hang on (bpffs and every mount above it, by
never-reused unique id) and the own mounts of `/usr`, `/etc` and `/run`. The unmount guard
covers all of them and any peer's copy (found by its mountpoint, `GUARDED_MNTPTS`), and
also refuses moving them (`move_mount`, `MS_MOVE`), mounting over them and changing their
propagation; an unmount is left to PID 1 running systemd-shutdown alone, the rest to it
and the daemon. `mount_setattr(2)` reaches no LSM hook: the daemon's pin watch re-guards
changed mounts and re-pins from its held fds on a fresh bpffs (critical `bpffs-tamper`).
PID 1 lost its exemptions — code injected into PID 1 would inherit them — and keeps only
`BPF_OBJ_GET`, the cgroup writes systemd's realize makes, kfunc calls while the deny set
is unresolved and, as systemd-shutdown, signals, unmounts, mount moves, `pivot_root`,
`cgroup.kill` and `cgroup.freeze`. The guards grew to keep code out of PID 1's next start:
`ld.so.preload`, `ld.so.cache`, `system.conf`, `system.conf.d`, `/run/nextroot`, the root
names `lib64`, `lib`, `bin`, `sbin`, `usr`, `etc`, `run`, mounts on or under `/usr` and
the own mounts of `/usr`, `/etc`, `/run`, and `pivot_root(2)` in PID 1's namespace;
attach-mode ptrace of PID 1 is refused. Kill switches (`/proc/sysrq-trigger`,
`hard_offline_page`, `soft_offline_page`) and the kill routes past task_kill
(`F_SETOWN`/`F_SETSIG`, `RLIMIT_CPU`, a perf event with `sigtrap`,
`oom_score_adj`/`oom_adj`) are refused. Read-mode ptrace checks of the daemon (procfs,
journald, `ps`) pass unreported; attach mode is refused.

### 1.3 `bpf_loaders`

Listed executables get a separate **loader mark**, set and cleared at exec commit like
the trust mark. A loader-marked process may load `kprobe`, `tracepoint`,
`raw_tracepoint` and `perf_event` programs only — never `tracing` (`fentry`/`fexit`/
`fmod_ret`, which could override Sentinel's verdicts), `lsm` or `ext` — and never obtains
fds to Sentinel's objects. The default stays empty. (`bpf_probe_write_user` is already
refused by `lockdown=integrity`.)

*As built.* The loader mark is keyed by `FileId` in `BPF_LOADERS` and withheld from a
driven exec, as the trust mark is. The program check is wider than the type list: every
program load but the daemon's, of every type, is scanned in the kernel's copy of its
instructions before the verifier runs (`bpf_prog_load`). Nobody may call
`bpf_probe_write_user`, `bpf_override_return`, `bpf_send_signal` or
`bpf_send_signal_thread`, nor a kfunc in the deny set (`bpf_send_signal_task`, the
`bpf_task_work_schedule_*` pair, `crash_kexec`, the `bpf_binprm_*` setters), whose BTF ids
the daemon resolves at every start; a loader loading its own types may call no kfunc. A
root `SYSCALL` program run through `BPF_PROG_TEST_RUN` had killed the daemon. A program
the verifier lets write its context (a uprobe's pt_regs) is refused at `bpf_prog`, and a
struct_ops program for `sched_ext_ops`/`sched_ext_ops_cid` at load: a sched_ext scheduler
can starve the daemon under its watchdog.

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

*As built.* Marks are a `FileId`-keyed hash, `GUARD_IDS`, not inode storage: on 7.3 the
verifier treats `file->f_path.dentry` as untrusted, so `bpf_inode_storage_get` cannot be
called on the dentries a walk reaches (spike row c). The walk covers the target and seven
ancestors. Entries up to two levels below a guarded directory are marked one by one, and
guarded files are marked by their own identity: the daemon's executable, systemd-shutdown,
the ELF interpreter and every file PID 1 maps. Attribute changes are refused too:
`inode_setattr`, `inode_file_setattr` (`chattr`), `inode_setxattr`, `inode_removexattr`. A
mount directly on a guarded inode is refused; a mount over an ancestor, or on anything
else under a guarded directory, is reported. Either counts only where it reaches the
daemon's mount namespace, directly or through a shared peer. The store opens its files
through the held directory fd with `O_NOFOLLOW`; a live file with more than one link is a
medium `alert-store-links` alert, not a refusal.

### 1.5 The daemon's cgroup

The daemon marks its own cgroup directory (writes to any file in it are refused for
untrusted callers except PID 1: `cgroup.kill`, `cgroup.freeze`, `memory.max`,
`pids.max`, `cgroup.procs`) and, with a narrower flag, each ancestor cgroup, where only
`cgroup.kill` and `cgroup.freeze` are refused. `cgroup.kill` signals from inside the
kernel and never reaches `task_kill`.

*As built.* The marks ride on `GUARD_IDS` (`GM_CG_SELF`, `GM_CG_ANCESTOR`, `GM_CG_CTL`).
The daemon runs alone in `aios-sentinel.service` under `aios_sentinel.slice` (no dash: no
implicit parent slices), and the slice, as its parent, is guarded whole. PID 1 keeps the
writes systemd's realize and daemon-reload make (limits, `cgroup.procs`), not
`cgroup.kill` or `cgroup.freeze` unless it runs systemd-shutdown. A `cgroup.procs` write
lands in the destination, not the daemon's cgroup, so a migration guard judges the move
itself: `cgroup_procs_write_start` (fexit) names the task, and the write check without an
open (`inode_permission`) is refused for a move of any of the daemon's tasks, PID 1
included. Child cgroups and `CLONE_INTO_CGROUP` into the daemon's cgroup are refused. A
cgroup v1 hierarchy cannot be mounted while the guard is up: its writes pass no hook; a
move into one mounted earlier is reported (`cgroup-v1`). The daemon's scheduling (policy,
affinity, nice, I/O priority, `/proc` `autogroup` and `timerslack_ns`) and its rlimits are
the daemon's alone. When the daemon runs in the root cgroup no cgroup is marked; the move
and v1-mount guards stay.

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

*As built.* As specified. `RCU_BARRIER` and its inner map are defined in the object,
pinned and guarded with the other maps. The swap waits twice: before writing the inactive
set (a reader from the flip before last may still walk it) and after the flip; a failed
first wait fails the swap with nothing changed, a failed second one is logged. Events
carry the set that judged them (`EventHeader.set`) and their time, so user space names a
kernel hit by the generation in force then, across later swaps. A first start writes set 1
and flips before anything is attached.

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

### 1.8 Known limits and accepted costs

Collected over the §1 reviews and checked against the code at the end of §1; routes closed
since are not listed. Items marked **→ §2** are carried into the daemon lifecycle section
as binding amendments.

**Daemon death and the restart window.**

- **→ §2** A restart writes `CONFIG` whole from its own command line and config. Root can
  add a drop-in to `aios-sentinel.service` (`--no-selfguard`, `--no-enforce`, another
  `--rules` or `lockdown_after`), `daemon-reload`, and wait for a crash: the restarted
  daemon lowers the pinned protection. Gated on a daemon crash. To do in §2: a restart
  reads the pinned `CONFIG` first and never clears `CFG_SELFGUARD`/`CFG_ENFORCE` nor
  raises `lockdown_after_ns` (lowering needs a reboot), or the flags become debug-only.
- **→ §2** The drain thread takes the daemon's lock per event: an event flood can delay
  `LoadGeneration` and the heartbeat, which share that lock.
- After a crash no daemon runs for about a second (`RestartSec=1`). The pinned programs
  keep every guard, but an unmount can race `sb_umount`'s mount walk: a bind grafted after
  the walk and before `namespace_lock` goes with the unmount. A test won the race in 12 of
  335 tries, with no alert: the pins go and, with no daemon holding it, the whole kernel
  side with them, until the restart loads afresh. No LSM hook runs under `namespace_sem`,
  so the kernel side cannot close it; it needs the daemon dead first, which the guard
  refuses to everyone.
- `CONFIG.daemon_tgid` names the dead daemon until the next start: a process that reuses
  its pid meanwhile is refused writes to its `/proc` knobs and perf events aimed at it.
- A first start marks itself through the pidfd whatever drives it (traced, under seccomp);
  only a restart's exec is checked. A first start happens at boot, from PID 1, or after
  the pins are gone.
- An fd to a map or a file write-opened before the guard came up stays valid (core §8.1's
  pre-start window).
- A mount over an ancestor of the alert store or the pin directory is reported, not
  refused, and outlives the daemon: a restart resolving the path then writes a fresh,
  empty chain on the mount (the pins are safe: a restart drives only the live kernel
  side).
- Soft reboot is unverified with the guard on.

**PID 1 and boot integrity.** Code running inside PID 1 has what PID 1 may do:
`BPF_OBJ_GET` (a pinned link reaches no LSM hook of its own, so Sentinel's links
included), the cgroup writes systemd's realize makes. PID 1's integrity is load-bearing;
§1 keeps code out of its next start, not out of the boot chain.

- Out of scope: the boot chain, unsigned modules, raw block-device writes, kernel bugs,
  the physical SysRq keys once root raises `kernel.sysrq`, the debugfs hwpoison and EINJ
  injectors on a kernel without `lockdown=integrity`.
- PID 1's mapped files are read at daemon start: a library PID 1 maps later (after a
  `daemon-reexec`) is guarded from the next start. The ELF interpreter path is x86-64's.
- The systemd-shutdown exemption keys on PID 1's executable, not on the interpreter that
  loaded it; the root-name and loader-file guards keep another interpreter out.
- `/sys`, `/proc` and `/dev` are not in the root name set: renaming one from another mount
  namespace breaks a restart's pin lookup (a restart denial, not a kill).
- Mounts that propagate under a separately mounted `/usr` stay hidden, as its unmount is
  refused.
- Accepted costs: `systemd-sysext`/`confext` cannot merge onto `/usr` at runtime;
  top-level symlinks of `/`, `ld.so.cache` and `system.conf.d` drop-ins cannot be
  replaced, moved or removed at runtime (AIOS rebuilds `/` each boot and changes `/usr`
  only at boot); `pivot_root(2)` and `MS_MOVE` are refused in PID 1's mount namespace.

**BPF.**

- Programs loaded before the guard came up are never scanned: root can open one by id and
  run it (`BPF_PROG_TEST_RUN`). A sched_ext scheduler loaded before it is not taken down;
  none can load while it is up (AIOS ships none). Both rest on boot-order integrity.
- `DENY_KFUNC_NAMES` and `DENY_STRUCT_OPS_NAMES` are tied to the kernel version (audited
  on 7.3.5): re-audit them on every kernel bump.
- Programs that are not hostile types still reach the daemon's I/O: cgroup, netfilter and
  sock_addr programs (`bpf_sock_addr_set_sun_path` can redirect clients of its socket) and
  nftables can deny or redirect it; that degrades, it does not stop it.
- A listed loader running injected code (`LD_PRELOAD`, ptrace after exec) keeps its mark:
  the four loader types, minus the refused helpers and kfuncs. Its uprobes can read the
  daemon's memory (confidentiality only).
- Non-BPF uprobes (the perf uprobe PMU system-wide, tracefs `uprobe_events`) in
  `sentineld`'s code are not refused (`guard_perf` refuses per-task events at the daemon);
  not probed.
- Accepted costs: `BPF_OBJ_GET` is refused to all but PID 1 and the daemon (iproute2's
  pinned objects, `bpftool` on pins, Cilium); `bpftool prog`/`map` listings raise a
  critical alert per Sentinel object; `systemd-nsresourced`, which loads an LSM program
  when it starts, does not run with the guard on; after a manual `daemon-reexec` PID 1
  cannot reload `RestrictFileSystems=`'s LSM program, and libbpf's kprobe/tracepoint
  feature probes are refused (one or two `bpf-load` alerts per re-exec). Read-mode procfs
  access to the daemon is allowed (plan amendment 14).

**Files and mounts.**

- POSIX ACLs of guarded inodes are not guarded (`inode_set_acl`, `inode_remove_acl`).
- `GUARD_IDS` entries of files deleted while no guard ran are never pruned; a reused inode
  number on the same filesystem inherits the mark.
- The daemon's held fds keep `/usr`, the store's filesystem and bpffs busy: a non-lazy
  unmount of them fails.
- Any unmount, in any mount namespace, of a subtree of more than 512 mounts or 32 levels
  is refused: `sb_umount` walks every unmounted subtree for a peer's copy of a guarded
  mount, and fails closed.

**Cgroups and scheduling.**

- PID 1 still writes the unit's and slice's limits (`systemctl set-property`, re-applied
  by `daemon-reload`): they can stall or throttle the daemon. `OOMScoreAdjust=-1000` keeps
  the OOM killer off it; the heartbeat lockdown answers a stall.
- A `SCHED_FIFO` hog cannot starve it below the fair server's share (~5 %; debugfs, which
  sets that, is closed by `lockdown=integrity`).
- A cgroup v1 hierarchy mounted before the guard came up stays usable: a move of the
  daemon there is reported (`cgroup-v1`), not refused.
- Write fds opened before the marks still write. A controller file enabled after the start
  is protected through its directory's mark only, which a handle opened after its dentry
  was evicted bypasses.
- Renaming the daemon's cgroup directory is not refused (it confuses systemd, it does not
  stop the daemon). BPF programs attached to its cgroup (`cgroup_skb`, `cgroup_device`)
  degrade it.
- `inode_permission` is a hot hook; every check but a write check without an open returns
  at the mask test.
- Accepted cost: no cgroup v1 hierarchy while the guard is up (a container that needs one
  does not run; systemd 262 mounts only cgroup2).

**Alert store.**

- A live alert file with a second link made before the daemon started is reported
  (`alert-store-links`, medium), not refused; writes through the other link are refused.
- A read-only remount of the store's filesystem (`mount(2)` remounts pass the guard;
  `mount_setattr(2)` has no LSM hook) or a full filesystem stops the store; alerts still
  reach the journal and the TTYs (core §12).

**Kernel rules and the swap.**

- **→ §2** A full ring lets a kernel rule's deny through: every hook that judges kernel
  rules (exec, connect, listen, device opens, ptrace, bpf, task_kill) reserves its slot
  before it decides, and exec's and connect's lockdown decides there too (core §8; an
  unpaced flood let 5.6 M connects through). The self-guards decide first.
- A hit judged by a set this instance never loaded (the previous instance's, across a
  restart), or by a generation older than the 256 kept, is named `previous-generation`.
- `exe_on` mount ids are reusable 32-bit ids resolved at swap time: mounting the path
  anew stops the rule matching until the next swap, and a reused id can match another
  mount.
- No store barrier precedes the flip: sound on x86, the only target, not on weakly ordered
  CPUs.

**Dev and VM only: overlayfs.** In the VMs `/tmp`, `/usr` and the shared tree are
overlayfs, where the kernel's `FileId` of a regular file is the backing layer's (spike row
f).

- No exec there earns a mark: a restart marks itself, so a traced or seccomp'd restart is
  not refused, and with the guard on it cannot open its pins (`BPF_OBJ_GET` comes first).
  Scenarios that restart run `--no-selfguard` or from tmpfs or btrfs. A listed loader
  there never gets its mark (a warning).
- File marks on regular files do not match: old hardlinks, `open_by_handle_at`, and an
  unlink or rename through the overlay of a backing-keyed mark are not refused.

## 2. Daemon lifecycle (S5a)

**Council (2026-12-02).** All three external voices found that the draft's disarm
(`lockdown_after_ns = 0`) *arms* the lockdown: the kernel tests `now - hb > after`. The
Critic showed "system is stopping" can be faked by root, and that after
`systemctl --force reboot` no manager answers. The Skeptic replaced the disarm with a
kernel exemption; the Pragmatist and Skeptic showed the join block can hang and the
quarantine registry is lost on restart; the Critic asked that live config only tighten.

**Council re-run after §1 (2026-12-03).** §1 already delivered the unit's own slice
(`aios_sentinel.slice`, dash-free, `IgnoreOnIsolate=yes`, `TimeoutStopSec=5s`), a SIGTERM
thread that exits only when PID 1 is `systemd-shutdown`, and a kernel that refuses every
signal to the daemon (PID 1 included) unless PID 1 is `systemd-shutdown` — so "the manager
never stops `sentineld`" and the "ignore and alert" SIGTERM path are done or moot. Three
§1.8 items are this section's to close: (A) a restart overwrites the pinned `CONFIG`
wholesale, so a unit drop-in plus a crash lowers protection; (B) a full ring lets a
kernel rule's deny and the lockdown through; (C) the drain holds the daemon's lock per
event, so a flood delays `LoadGeneration` and the heartbeat. All voices agreed a full ring
must cost only the record, never cause a deny (an unprivileged flood would otherwise
block every exec, boot included). Strongest dissent (Critic), adopted: "stricter of old
and new" cannot order rule sets or the daemon-only settings, so a restart re-runs from a
snapshot instead of merging.

### 2.1 The lockdown exempts `systemd-shutdown`

The lockdown's exec and connect checks skip the caller when it is PID 1 **and** PID 1's
executable is `systemd-shutdown` (§1's `SHUTDOWN_EXE` `FileId`, already used by the
signal guard). The exitrd's `/run/initramfs/shutdown` and the NFS/iSCSI unmounts
`systemd-shutdown` performs therefore work however long ago the daemon stopped, with no
daemon cooperation and no IPC. PID 1 as the manager gets no exemption.

### 2.2 Shutdown, soft-reboot and unclean restarts

- On SIGTERM from `systemd-shutdown` (the only SIGTERM the kernel lets through) the
  daemon kills every quarantine with `cgroup.kill` (frozen tasks ignore SIGTERM, so
  `systemd-shutdown` would otherwise wait for them), writes `stopped` to
  `/run/aios-sentinel/state` and `_exit(0)` without joining threads.
- Base masks `systemd-soft-reboot.service`: a soft reboot keeps the kernel and the pins
  but starts the next generation's `sentineld`, a different executable identity with no
  trust mark (§1.1), and the kernel now refuses the old daemon's stop. AIOS generations
  need a full reboot (one UKI each).
- At start, a non-zero `HEARTBEAT` in reused pins means the previous instance died in
  this boot: critical `unclean-restart` alert, even when it came back within
  `lockdown_after`.

### 2.3 Quarantines survive restarts; services get a deadline

- Each freeze writes a record `/run/aios-sentinel/quarantine/<alert-id>.json` (origin
  cgroup per process, freeze time and deadline in `CLOCK_BOOTTIME`), through the run
  directory's held fd; `/run/aios-sentinel` is a guarded directory (§1.4). At start the
  daemon adopts every existing quarantine cgroup from its record; a cgroup without a
  record gets a deadline of now + timeout.
- A quarantine holding any process that came from a `.service` cgroup (system or user
  manager, transient `systemd-run` units included) gets a deadline, new config
  `service_freeze_timeout` (default `30s`, range 5 s–10 min). On expiry it is killed and
  an alert records it. Processes from session scopes stay frozen until an operator
  releases or kills them.

### 2.4 Live config only tightens; a restart re-runs from its snapshot

- `LoadGeneration` applies a config change at once only when it can only make Sentinel
  stricter; anything else takes effect after a reboot:

| Field | Applied now | After reboot |
|---|---|---|
| `lockdown_after` | decrease (written to `CONFIG`, never below 1 s) | increase |
| `never_act_on` | entries removed | entries added |
| `bpf_loaders` | entries removed (a `LOADER_GEN` counter revokes existing loader marks) | entries added |
| `service_freeze_timeout` | decrease | increase |
| rules | per §1.6 (the designed update path, `config-changed` alert) | — |
| `storm_brake`, `beacon`, `dns_tunnel`, `enable` | — | any change |

  The plan and the daemon word each line "(now)" or "(after reboot)" through one shared
  function, so `aios plan` shows exactly what the daemon will do.
- **(A) Restart snapshot.** The first start of a boot (no pins) writes a snapshot of its
  effective settings — command-line flags (`--no-selfguard`, `--no-enforce`, every path),
  the parsed config and the rule generation — to `/run/aios-sentinel/live/` through the
  held run-directory fd. A restart (pins present) ignores its command line and `/etc`
  for every one of those settings and re-runs from the snapshot; `LoadGeneration` updates
  the snapshot with what it applied. A restart whose own arguments or config differ from
  the snapshot raises a critical `restart-config-ignored` alert naming the fields. A
  restart that reads `enable = false` from the snapshot cannot happen (the first start
  would not have loaded); `enable = false` in `/etc` on a restart is ignored with that
  alert, so `RestartPreventExitStatus` can no longer leave the unit off in lockdown.
  Loosening any of these takes a reboot.

### 2.5 Decide before the ring (B)

Every kernel hook that can deny decides before it reserves ring space: (1) the lockdown
check (it needs only the mount id or the socket address), (2) the rule facts — 28 bytes,
built on the BPF stack from the hook's arguments, the one `ACTIVE_SET` read and the task
core — and the rule walk, then (3) the reservation, which only records. A failed
reservation increments `DROPS` and leaves the verdict standing; a header that cannot be
filled still applies the verdict computed from what was readable. No per-CPU scratch: a
non-sleepable LSM program can be preempted on a fully preemptible kernel, and another
task on the same CPU would overwrite it mid-evaluation.

### 2.6 A flood delays nothing that matters (C)

- The heartbeat thread owns its own handle to the pinned `HEARTBEAT` map and takes no
  daemon or kernel lock. It beats only while the drain loop shows progress (an iteration
  counter that moved since the last tick), so a wedged daemon still lets the lockdown arm.
- The drain takes the daemon lock once per bounded batch (at most 256 events or 10 ms)
  and hands it over fairly, so `LoadGeneration` and the status refresh (`try_lock`, a
  tick skipped when busy) are never starved.

### 2.7 Tests

- Unit tests (FakeKernel, a fake PID-1 identity): SIGTERM from `systemd-shutdown`,
  registry adoption from records and orphans, deadline expiry, tighten/loosen per field
  and its wording, the restart snapshot (ignored flags, `restart-config-ignored`), the
  heartbeat's progress gate, the drain batch bound.
- VM scenarios (no systemd in the harness; the PID-1 identity is a command-line override
  in debug builds): `sigterm_final`, `lockdown_pid1` (exempt only as `systemd-shutdown`,
  exec and connect), `quarantine_adopt`, `live_config`, `restart_snapshot` (a restart
  with `--no-selfguard` keeps the guard and alerts), `ring_full` (an unpaced flood fills
  the ring; every denied exec and connect stays denied, drops counted, no spurious
  deny), `flood_heartbeat` (a flood does not arm the lockdown; `LoadGeneration` returns
  within its bound).
- S5b re-checks on the installed system: clean reboot through the exitrd, no stall with a
  frozen service, `systemctl kill -s TERM` refused.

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
