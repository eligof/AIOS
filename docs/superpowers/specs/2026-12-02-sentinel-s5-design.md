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
  can reopen its pins. The exec must also be by real uid 0 (in the initial user
  namespace): the daemon runs as root, and an unprivileged user's run of the binary,
  held at a FIFO given as its config, would otherwise be a process no one may signal
  (code scanning alert #66).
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
propagation; an unmount is left to systemd-shutdown alone — PID 1 running it, or a fork
it made that has exec'd nothing since (`MARK_SHUTDOWN`, set at fork: systemd 262 unmounts
from `(sd-umount)`, a fork of PID 1) — the rest to PID 1 as systemd-shutdown and the daemon. `mount_setattr(2)` reaches no LSM hook: the daemon's pin watch re-guards
changed mounts and re-pins from its held fds on a fresh bpffs (critical `bpffs-tamper`).
PID 1 lost its exemptions — code injected into PID 1 would inherit them — and keeps only
`BPF_OBJ_GET`, the cgroup writes systemd's realize makes, kfunc calls while the deny set
is unresolved and, as systemd-shutdown, signals, unmounts, mount moves, `pivot_root`,
`cgroup.kill` and `cgroup.freeze`. The guards grew to keep code out of PID 1's next start:
`ld.so.preload`, `ld.so.cache`, `system.conf`, `system.conf.d`, `/run/nextroot`, the root
names `lib64`, `lib`, `bin`, `sbin`, `usr`, `etc`, `run`, mounts on or under `/usr` and
the own mounts of `/usr`, `/etc`, `/run`, and `pivot_root(2)` in PID 1's namespace;
attach-mode ptrace of PID 1 is refused. Kill switches (`/proc/sysrq-trigger`,
`hard_offline_page`, `soft_offline_page`, `kernel.ftrace_enabled`), recognised by name in every mount of procfs and
sysfs (each mount of procfs is a file system of its own, and sysfs has one for each network
namespace, so an identity names only one copy), and the kill routes past task_kill
(`F_SETOWN`/`F_SETSIG`, `RLIMIT_CPU`, a perf event with `sigtrap`,
`oom_score_adj`/`oom_adj`) are refused. Read-mode ptrace checks of the daemon (procfs,
journald, `ps`) pass unreported; attach mode is refused. Signal 0, which only asks
whether the process is there, passes unreported too: systemd sends it at every daemon-reload.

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
the checks on names (unlink, rmdir, rename, link, create, mkdir, mknod, symlink) sit on the
`inode_*` hooks, not on the `path_*` ones: overlayfs changes the files of its upper layer
without a path hook, and root may mount an overlay whose upper layer is any directory.
Renaming, exchanging or removing a directory above a guarded one is refused, and where such a
directory is a mount point the one under the mount is marked as well: a private mount
namespace can take the mount off its own copy, and a rename or a removal there would move or
detach the mount in every namespace. Whether the store's path still leads to the store is
looked at whenever the mount table changes and every five seconds; if not, a critical
`store-moved` says so, once (never at the final shutdown).
Guarded files are marked by their own identity: the daemon's executable, systemd-shutdown,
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
included -- and, with the guard off too, for a move of a quarantined process (core spec
§6). Child cgroups and `CLONE_INTO_CGROUP` into the daemon's cgroup are refused. A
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
  *Closed by §2.4 (A): a restart runs from the boot's snapshot, whatever it is told, and
  its `CONFIG` write is tightened against the pin (`loader::restart_config`).*
- **→ §2** The drain thread takes the daemon's lock per event: an event flood can delay
  `LoadGeneration` and the heartbeat, which share that lock. *Closed by §2.6: the
  heartbeat writes through its own handle and takes no lock, and the drain hands the lock
  over between bounded batches.*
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
  side). So is a lazy unmount of the store's own file system, which the shutdown makes too.
  `store-moved` tells of either.
- Soft reboot is unverified with the guard on.

**PID 1 and boot integrity.** Code running inside PID 1 has what PID 1 may do:
`BPF_OBJ_GET` (a pinned link reaches no LSM hook of its own, so Sentinel's links
included), the cgroup writes systemd's realize makes. PID 1's integrity is load-bearing;
§1 keeps code out of its next start, not out of the boot chain.

- Out of scope: the boot chain, unsigned modules, raw block-device writes, deleting the
  btrfs subvolume of `/var/log` (`BTRFS_IOC_SNAP_DESTROY` works on a mounted one and passes no
  LSM hook that names it), kernel bugs,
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
  unpaced flood let 5.6 M connects through). The self-guards decide first. *Closed by
  §2.5: every hook that can deny decides before it reserves, and a full ring costs only
  the record.*
- A hit judged by a set this instance never loaded (the previous instance's, across a
  restart), or by a generation older than the 256 kept, is named `previous-generation`.
- `exe_on` mount ids are reusable 32-bit ids resolved at swap time: mounting the path
  anew stops the rule matching until the next swap, and a reused id can match another
  mount. *Closed by §3.1: `exe_on` matches filesystem identity, re-resolved on every
  mount-table change.*
- No store barrier precedes the flip: sound on x86, the only target, not on weakly ordered
  CPUs.

**Dev and VM only: overlayfs.** In the VMs `/tmp`, `/usr` and the shared tree are
overlayfs, where the kernel's `FileId` of a regular file is the backing layer's (spike row
f).

- No exec there earns a mark: a restart marks itself, so a traced or seccomp'd restart is
  not refused, and with the guard on it cannot open its pins (`BPF_OBJ_GET` comes first).
  Scenarios that restart run `--no-selfguard` or from tmpfs or btrfs. A listed loader
  there never gets its mark (a warning).
- File marks on regular files that are themselves on an overlay do not match: old hardlinks
  and `open_by_handle_at` are not refused there. The other way round, an overlay over guarded
  files that are not on one, is refused (§1.4, `inode_*` hooks).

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

*As built.* `guard::pid1_shutting_down()` — tgid 1 in the initial pid namespace, running a
file whose `FileId` (PID 1's `mm->exe_file`) is `SHUTDOWN_EXE` — is evaluated only once
`lockdown_active()` holds, in the exec and connect checks and in the send check the §2
review added (§2.5); an exempt PID 1 still goes through the rule walk. The exitrd's
shutdown is exec'd while PID 1 still runs systemd-shutdown, so that exec is exempt; what
runs after it is not (§2.8). The VM scenario `lockdown_pid1` names virtme-ng-init as
systemd-shutdown (`--shutdown-exe /proc/1/exe`: virtme-ng execs it from the root
filesystem, virtiofs, before it mounts the VM's overlays, so the kernel's and `statx`'s
identities agree) and drives PID 1's `execve` and `connect` through `ptrace`: PID 1 as the
manager and another process running that file are refused.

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

*As built.* The SIGTERM thread of §1 calls `lifecycle::on_sigterm`: PID 1's executable
(`statx` of `/proc/1/exe`) must be the start's systemd-shutdown, else the signal is logged
and ignored. It then writes `cgroup.kill` in every `aios-sentinel.slice/q-*` directory it
finds in cgroupfs — not the registry, and with no lock, so a wedged daemon still clears
the way — writes `stopped` and calls `_exit(0)`. The mask is the default manifest's
`[services] mask`, where every unit choice lives; the validator refuses only the core
units there. `unclean-restart` is raised by every start on reused pins whose `HEARTBEAT`
is non-zero, read before its own first beat. A start reuses the pins when every map and
the anchor link (`guard_umount`) are pinned, so a crashed degraded instance — one whose
start an LSM program refused — restarts onto the live side it left, degraded too; it had
refused to load a second kernel side on every restart, and the lockdown armed for the rest
of the boot (§2 review). A pin set without the anchor is no live side, and a first start
replaces it.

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

*As built.* The run directory is a constant, `/run/aios-sentinel` (a flag would let a unit
drop-in point a restart at a planted one), created `0755` (the varlink socket in it serves
`wheel`) and opened before the kernel side, which guards it with the alert store and the
pins; files made in it later are covered by the walk. `quarantine/` and `live/` are made
`0750`. I/O goes through held fds (`Dir::subdir`; `write_atomic`: `.name.tmp`, `fsync`,
`renameat` over it). A record is the `Quarantine` itself, as camelCase JSON with
`frozenAtNs` and `deadlineNs`. A process's origin is a service when the innermost unit on
its cgroup path is a `.service` (`user@1000.service/app.slice/x.service` is, `…/x.scope`
and `session-2.scope` are not). Adoption runs on every start, and the cgroup is the truth:
its id, and its pids from `cgroup.procs`, go into the record written back; a record whose
cgroup is gone is removed. An orphan raises a critical `quarantine-orphan` and cannot be
released, since where its processes came from is unknown: `Kill` or the deadline ends it.
`Release` moves back the processes the quarantine still holds, read from its
`cgroup.procs`, while it is still frozen and mapped (§2 review, code scanning alert #113): a
process that ends leaves a pid the kernel may give to an unrelated process, which a release
by number would move into its origin, a cgroup its user may `cgroup.kill`. A pidfd proves each
move: opened before it, and still answering after it, so the number named that process
throughout. A move without that proof raises a critical `quarantine-release-race`. Until it is
released, `task_kill` refuses a quarantined process every signal of a user other than root.
A release that cannot finish leaves what it has not moved frozen in the quarantine. Deadlines run on the
`upkeep` thread through the lock hand-over of §2.6; expiry raises `quarantine-expired`
(high; critical when the kill fails, once).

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

*As built.* `sentinel_rules::config::tighten` and `diff::config_summary` (the "(now)" and
"(after reboot)" wording) are shared with `aios plan`. The steps that tighten are applied
in order: a lower `lockdown_after` is a read-modify-write of `CONFIG.lockdown_after_ns`,
never below a second and never above what the kernel holds (after a lost snapshot it may
hold less than the config says); `bpf_loaders` removals leave `BPF_LOADERS` and bump
`LOADER_GEN`; `never_act_on` removals rebuild the policy; a shorter
`service_freeze_timeout` pulls the deadlines in. A failed step refuses the load with the
rules untouched (critical `live-config-failed`) and keeps the steps before it, which are
stricter too. `LOADER_GEN` rides in bits 8–31 of the loader mark; the daemon removes
entries before it bumps, and `exec_commit` reads the generation before the list; a start
whose list drops a loader bumps it too. The snapshot (`live/snapshot.json`) holds the
boot's settings — the flags and paths a release build parses (`--no-selfguard`,
`--no-enforce`, `--config`, `--rules`, `--alerts`, `--socket`, `--state`, `--home-binds`,
`--generation-file`), the parsed `sentinel.toml` and the rule files — then the enforced
and the latest config, the rule files in force and the generation. The debug-only system
paths and test triggers are not part of it: a release build parses none of them. A first
start writes it once its kernel side is up; `LoadGeneration` rewrites it.
`restart-config-ignored` names what a restart was told differently from the boot's
settings, not from the live-tightened config: after `aios apply` lowers `lockdown_after`,
`/etc` still holds the booted generation's file, and a restart reading it is not
tampering. A restart with no usable snapshot (none, unreadable, invalid) runs from its own
settings, which must then be complete and valid or it exits as a first start would; it
raises a critical `restart-snapshot-missing` and writes a fresh snapshot. Whatever it runs
from, a restart's `CONFIG` write keeps a set `CFG_SELFGUARD`/`CFG_ENFORCE` and never
raises `lockdown_after_ns` (`loader::restart_config`).

### 2.5 Decide before the ring (B)

Every kernel hook that can deny decides before it reserves ring space: (1) the lockdown
check (it needs only the mount id or the socket address), (2) the rule facts — 28 bytes,
built on the BPF stack from the hook's arguments, the one `ACTIVE_SET` read and the task
core — and the rule walk, then (3) the reservation, which only records. A failed
reservation increments `DROPS` and leaves the verdict standing; a header that cannot be
filled still applies the verdict computed from what was readable. No per-CPU scratch: a
non-sleepable LSM program can be preempted on a fully preemptible kernel, and another
task on the same CPU would overwrite it mid-evaluation.

*As built.* `facts_kern::judge()` returns a `Judge { set, uid, pid, known, facts }` on the
stack, not the whole task core: with the core in it the deepest program, `file_open`, went
past the 512-byte stack, so the record's header reads the task again
(`fill_header_judged`) and then writes the set and the facts that judged. The hooks add
their own facts (`dest_facts`, `port_facts`, the flag, device and ptrace bits), call
`engine::evaluate`, decide with `engine::deny_of`, and only then reserve;
`engine::record_verdict` writes the outcome. The lockdown is decided before the rules: its
refusal is recorded with no rule match and the uid facts only. The observe-only hooks
(memfd, module, write_refused, fork, exit) still reserve first, and never deny. The §2
review added a hook that decides: `socket_sendmsg` judges a send that names its
destination — UDP `sendto`, `sendmsg` and `sendmmsg`, TCP `MSG_FASTOPEN` (which connects
without `socket_connect`), io_uring's `SENDMSG` and `SEND` — as a connect to it: the
quarantine, the lockdown (counted in `LOCKDOWN_COUNTS` slot 2), then the connect rules'
destinations and ports. A refusal or a rule hit is recorded as a Connect event, an
unreadable destination is refused, a connected socket's send names none and passes, and
only IPv4 and IPv6 are judged. The same review made an IPv4-mapped IPv6 address the IPv4
host it reaches: the shims report `::ffff:a.b.c.d` as `AF_INET`, so the IPv4 rules, the
lockdown and its loopback exemption judge it (a dual-stack socket had passed an IPv4 deny
rule, and the lockdown had refused `::ffff:127.0.0.1`), and a rule written as
`::ffff:a.b.c.d/n` (n ≥ 96) is compiled as the IPv4 CIDR it names. Stack after §2 (the
verifier's 16-byte frames, of 512): open 464, connect 400, sendmsg 400, listen 352, exec
320, ptrace 320, bpf 240, signal 224. `ring_full` fills the ring with no daemon draining
it, so it stays full; on the old hooks the same flood ran 888 execs from `/dev/shm` and
let 602,091 denied connects through.

### 2.6 A flood delays nothing that matters (C)

- The heartbeat thread owns its own handle to the pinned `HEARTBEAT` map and takes no
  daemon or kernel lock. It beats only while the drain loop shows progress (an iteration
  counter that moved since the last tick), so a wedged daemon still lets the lockdown arm.
- The drain takes the daemon lock once per bounded batch (at most 256 events or 10 ms)
  and hands it over fairly, so `LoadGeneration` and the status refresh (`try_lock`, a
  tick skipped when busy) are never starved.

*As built.* The heartbeat thread holds a dup of the daemon's `HEARTBEAT` fd
(`RealKernel::heartbeat_writer`); its `ProgressGate` beats on its first tick and then only
when the drain's counter (bumped per `poll` return and per batch) moved. The drain takes
both locks per batch (`take_batch`: 256 events, 10 ms) and, between batches, waits for the
threads registered through `handover::Handover` (varlink, the mount watch, the DNS
detector, the quarantine deadlines), at most 50 ms. The status refresh moved to an
`upkeep` thread and takes the lock with `Handover::try_lock`, registered and trying for at
most 50 ms: a bare `Mutex::try_lock` got the lock 0 times in 200 against a busy drain. A
tick it still misses is skipped. The review found reads under the lock: `Status`,
`ListAlerts`, `GetAlert`, `VerifyChain` and `ListQuarantine` read and re-verified the
alert store holding the daemon lock (1.5–1.8 s for a 64 MiB file, a store an unprivileged
user can grow), and a few `sentinel status` calls armed the lockdown. A read method now
holds the lock only to copy what it needs (`Daemon::read_source`): `Status` is served from
the snapshot the `upkeep` thread keeps and `ListQuarantine` from the registry, neither
reading the store; the others take a store snapshot (its files open, with their lengths)
and read and verify it once the lock is released. A thread that panics, or a poisoned
lock, ends the daemon with exit status 70 before any unwinding (`threads::exit_on_panic`,
`threads::fatal`), for `Restart=always` to bring it back onto its pins: a dead drain had
left a lockdown no restart cleared, the process living on in its accept loop. `_exit`, not
`abort`: the self-guard refuses the daemon's own `SIGABRT`. A debug-only
`--test-wedge-drain-on` stops the drain for the VM scenario `flood_heartbeat`.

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

*As built.* Every scenario above, plus `pinwatch` (the mount-watch tail of
`guard_bpf_dead`, moved out when restarts began to run from the snapshot) and those the
two §2 reviews added: `connect_mapped`, `sendto_deny`, `degraded_start`,
`snapshot_missing`, `store_reads` and `panic_exit` — 56 VM scenarios in all, each listed
in `sentinel/tests/vm/README.md`. Every new one that reads alerts asserts its critical
alerts rule by rule (`expect_criticals`; `pinwatch` bounds the one count the mount watch
makes variable).
`flood_heartbeat`'s flood half passes on the old code too (`LoadGeneration` took 369 ms
there, 37–52 ms now); its wedge half, with the gate's unit test, is the proof (the
lockdown arms about 2.2 s after the wedge). The S5b re-checks are §4's.

### 2.8 Known limits and accepted costs

Collected over the §2 tasks and its two reviews, and checked against the code at the end
of §2 (`9a63aea`); routes closed since are not listed.

**Ring and flood.**

- A full ring loses the records of what the hooks refused: they are counted (`DROPS`, the
  high `sensor-overflow` alert; `LOCKDOWN_COUNTS`), not named.
- A program preempted between its reservation and its submit holds a ring slot the
  consumer cannot pass: the drain keeps polling, and beating, while the records behind it
  wait and, once the ring is full, are dropped and counted.
- The observe-only hooks (memfd, module, write_refused, fork, exit) still reserve first
  and never deny: a `deny` rule `on` `memfd`, `module` or `write_refused` validates and
  only ever records. *Closed by §3.2's compiler check (`validate::deny_problem`): deny
  rules on these kinds, and on any rule a user-space predicate decides, are refused.*

**Heartbeat and drain.**

- Anything that holds the daemon lock for longer than `lockdown_after` stops the drain,
  and so the heartbeat: the lockdown arms. By design (a daemon that cannot drain is
  wedged), and it includes a freeze whose `/proc` rescans run long under a fork bomb.
- The progress gate reads a drain starved of CPU for longer than `lockdown_after` as
  wedged: the lockdown arms.
- Every panic ends the daemon (exit 70) and systemd restarts it onto its pins, with an
  `unclean-restart` (and a `lockdown-gap` past `lockdown_after`): a panic is a restart,
  not a dead thread. Two such panics are known: `eprintln!` when stderr is gone (`EPIPE`;
  not reachable unprivileged), and the beacon detector subtracts wall-clock times
  unchecked (`sentinel-detect`'s `beacon::coefficient_of_variation`), which a clock
  stepped back makes overflow: a panic in a debug build, a wrong interval in a release
  one. *Both closed by §3.7: `sentineld`'s `eprintln!` drops a failed write, and the
  beacon detector saturates.*

**Lockdown and shutdown.**

- The exemption ends when PID 1 stops running systemd-shutdown: the exitrd's
  `/run/initramfs/shutdown` is exec'd exempt, but neither it nor what it starts is, so
  during a lockdown its execs off `/usr` and its network are refused. AIOS ships no exitrd
  today (the installed `mkinitcpio.conf` has no `shutdown` hook); one that needs them must
  be done within `lockdown_after` of the daemon's last beat, or the exemption must grow.
- The exec check needs the exec's mount (`shim::exec_info`): an exec whose mount cannot be
  read skips the lockdown and is judged by the rules alone.
- Soft reboot is masked, not refused: `systemctl --force soft-reboot` calls the manager
  directly, and a manifest may drop the mask. PID 1 stays the manager, so the kernel
  refuses it the old daemon's stop, and the next generation's `sentineld` is refused the
  pins (§1.1): the old generation's daemon keeps guarding until a full reboot. Not
  verified (the VM harness has no systemd).

**Quarantines.**

- A service is recognised by its cgroup's name: root can move a process into a cgroup
  named `*.scope` before its freeze, and the quarantine then has no deadline (a stall, not
  an escape).
- An orphan (a `q-*` cgroup with no record) cannot be released: where its processes came
  from is unknown. It is killed at its deadline, now plus `service_freeze_timeout`, unless
  an operator kills it first.
- `ListQuarantine` and `sentinel quarantine list` show no deadline.

**Live config and the restart snapshot.**

- A restart with no usable snapshot runs from its own command line and `/etc`: it can
  change the rules and add a loader (the guard flags and `lockdown_after` stay as pinned),
  and with an unusable config or rule set of its own it exits, as a first start would,
  until the snapshot is back or the boot ends. The snapshot lives in the guarded run
  directory, so losing it takes a daemon started `--no-selfguard` or a bug; it raises a
  critical `restart-snapshot-missing`.
- The debug-only flags (`--shutdown-exe`, `--etc-dir`, `--run-dir`, `--root-dir`,
  `--test-crash-on`, `--test-wedge-drain-on`, `--test-panic-on`, `--test-skip-attach`) are
  outside the snapshot; a release build parses none of them.
- A `LOADER_GEN` bump invalidates every loader mark, also those of loaders that stay
  listed, until they exec again; its 24 bits wrap after 16 M bumps. Its ordering rests on
  x86 keeping two loads in order, as §1.8's flip does.
- `aios plan` words a config change against the booted generation's file, the daemon
  against the latest loaded one: after an applied generation the next plan and the
  daemon's reply can differ, each saying what its side does. Neither loosens.

**Network judging.**

- A refused send is recorded as a Connect event: the records do not tell a send from a
  connect.
- Only IPv4 and IPv6 sends are judged. Packet sockets (`AF_PACKET`) send unjudged, by the
  rules and the lockdown alike, and netlink and the other non-IP families are not refused
  during the lockdown (systemd and `ip` need netlink).
- A connect of a netlink socket passes as its sends do, unjudged and unrecorded, by the
  socket's own family: a TCP socket whose address says `AF_NETLINK` is still judged. Until
  2026-12-26 it was refused during the lockdown, and iproute2 7.4, whose `ip` connects,
  showed it.
- Every send that names its destination (every unconnected UDP send) pays the rule walk;
  only a refused or matched one is recorded.
- A prefix rule shorter than /96 that covers `::ffff:0:0/96` (`::/0`, say) no longer
  matches IPv4-mapped addresses, which are IPv4 now: an IPv4 rule covers them.

## 3. Detection accuracy, build, cleanup (S5a)

**Council (2026-12-02).** The Critic showed that matching `exe_on` and the lockdown's
`/usr` check by `mnt_id` is evadable: every mount-namespace copy (`unshare -Urm` needs no
privilege; also PrivateTmp, ProtectSystem, bwrap) gives the same mounts new ids. The
Skeptic showed that for refused writes no `struct file` exists and `nd->path` is already
cleared at `path_openat`'s return. All three rejected exempting kernel-requested module
loads and the in-kernel 64-string environment scan. Strongest dissent (Pragmatist): keep
aya-build — adopted in 3.6.

**Council re-run after §1 and §2 (2026-12-04).** `FileId` now carries `dev`, so every key
is `(kind, dev, id)`: `(kind, id)` alone would let any btrfs whose subvolume id matches
`/usr`'s (a udisks-mounted stick) pass the lockdown. The Skeptic showed that the lockdown
change is also an availability fix — today's `mnt_id` check refuses every exec inside a
PrivateTmp/ProtectSystem service during a lockdown. Skeptic and Critic agreed that
filesystem identity closes namespace *copies* but not *fresh* mounts made inside
`unshare -Urm` (a new `s_dev`); treating every user-namespace filesystem as an `exe_on`
match would deny rootless podman, flatpak and bwrap, so it becomes an alert-only fact.
The Critic found the commit event's fixed reads overrun a short environment (EFAULT
zeroes the buffer, hiding `env -i LD_PRELOAD=x`), that ~4.5 KiB commit events would let
an exec storm crowd the kernel-rule alerts out of the shared ring, and that
`RequiresMountsFor=/var/tmp` would keep Sentinel from starting if the mount failed. The
Skeptic simplified 3.3 (emit from the refusing hook, no per-task scratch) and replaced
3.4's tmpfs with a disk-backed nested subvolume (a 25% tmpfs breaks podman/buildah
staging), and asked that `ld-preload` be narrowed before the commit event makes it see
every short-lived exec. Strongest dissent (Pragmatist): move 3.3 to S6 — rejected, the
simplified 3.3 is small; it ships last.

### 3.1 Filesystem identity instead of mount ids

- `exe_on` matches the executable's filesystem `(kind, dev, id)` (§1's `FileId` minus the
  inode). The kernel table `MOUNTS` becomes `FILESYSTEMS`, keyed `(set, kind, dev, id)`
  (§1.6's double buffer). Mount-namespace copies and bind mounts keep the same identity;
  this also closes §1.8's mount-id reuse and remount limits.
- An `exe_on` path must be a mount root (`STATX_ATTR_MOUNT_ROOT`); any other path would
  widen to its whole filesystem (`/home/x/dl` would cover `/home`), so the compiler
  rejects it at plan time and the daemon drops it with a critical alert at load — never
  a wider match.
- The lockdown's "exec only from `/usr`" check compares the executable's filesystem with
  `/usr`'s generation subvolume. Before arming, the daemon cross-checks that identity
  with PID 1's executable; on a mismatch it keeps the old `mnt_id` check and raises a
  critical alert. The daemon re-resolves both when `/proc/self/mountinfo` changes.
- New kernel fact `exe_userns_fs`: the executable's superblock was mounted in a
  non-initial user namespace (`s_user_ns != &init_user_ns`). Available to rules; no
  default rule uses it (rootless containers and flatpak exec from such filesystems
  constantly). A fresh mount inside `unshare -Urm` therefore evades `exe_on` — a
  documented limit; the lockdown's allowlist is unaffected.

*As built.* `FsId { kind, dev, id }` (§1's `FileId` without `ino`, 16 bytes) keys
`FILESYSTEMS` as `FsKey { set, _pad, fs }`; the exec check and the exec-commit record read
it from `bprm->file` (`shim_exec_info`, which no longer copies the image's name) and share
the image's facts (`facts_kern::exec_file_facts`). "A mount root" is read as "the root of
a filesystem identity" (`fileid::fs_root`; plan amendments 3 and 11a): on btrfs a
subvolume root (inode 256), mounted or nested -- §3.4's `/var/tmp` is nested; elsewhere a
mount that shows its superblock's root (`STATX_ATTR_MOUNT_ROOT`, and `/` in mountinfo's
field 4). A bind of a subdirectory is a mount root, not the root of an identity. The
compiler's plan-time check is lexical (absolute, no empty, `.` or `..` component, no
trailing `/`), because `aios bootstrap` validates the manifest inside the ISO; the
daemon's check is the authority. At start, on `LoadGeneration` and on every pin-watch
wake-up (each mount-table change, and every 5 s; `Daemon::filesystems_changed`) it
re-resolves every path, swaps the same rules in again when one moved, leaves a failing
path out of the kernel tables and raises a critical `exe-on-not-root` once per path that
newly fails -- or a low `exe-on-root-gone` for a path that was a root and was unmounted
after the load, since `tmp.mount` stops before the daemon at every shutdown (review F5). A
path that does not exist matches nothing and is logged.

`exe_on` also follows btrfs subvolume nesting (review F1, `exe_on_subvolume`): any user
can create a subvolume inside an `exe_on` root, an identity of its own, so the kernel
walks the image's dentry ancestors (`bpf_loop`, at most 1024) and adds the slots of every
subvolume the image is nested in; a walk that cannot finish fails closed, with every slot
set.

The `/usr` check (`loader::usr_check`) compares `fs_root(/usr)` with `statx` of the
directory holding PID 1's executable (a directory's identity is the kernel's even on
overlayfs). A PID 1 outside `/usr` -- only the VM's virtme-ng-init -- vouches for nothing,
and the filesystem check stands; a mismatch, or a `/usr` that is no filesystem root, keeps
the mount-id check (`KConfig.usr_fs = FsId::NONE`) and raises a critical `usr-identity`.
`KConfig` grew to 40 bytes (`usr_fs`). Exec events carry `F_OUTSIDE_USR` from the same
comparison (`engine::on_usr`). `exe_userns_fs` is `F_USERNS_FS`: `s_user_ns->level != 0`.
A debug-only `--usr-dir` names a btrfs stand-in for the lockdown and module scenarios. A
namespace copy and a bind keep the identity (`exe_on_namespace`, `lockdown_namespace`).

### 3.2 One exec event, at commit

- A `sched_process_exec` BTF tracepoint emits the **exec-commit event**, the single
  complete record of an exec: executable path, `FileId`, argv (read clamped to
  `arg_end`, never past the stack top), every `LD_*` entry of the environment (the
  kernel walks the whole block with `bpf_loop`, code scanning alert #85), the full
  environment length, and `stdio_socket` flags computed in the kernel. Commit events go
  to **their own ring**, so an exec storm drops commit records (counted) but never the
  kernel-rule and guard records.
- `bprm_check_security` records only on a kernel rule hit (deny or alert), as every
  denying hook does since §2.5. User rules are evaluated on the commit event.
- The daemon parses the window with `environ_has_ld`, extended to `LD_AUDIT`. The window
  holds up to 8 `LD_*` entries, each starting in its first 2 KiB and shorter than 2 KiB;
  more, a longer one, or a walk that cannot finish (unreadable, over 128 Ki steps) is
  `env_incomplete`, which is `env_truncated` in the alert detail and fails closed:
  `env_ld` (code scanning alert #85: until then the window was the first 4 KiB, and
  padding before an `LD_PRELOAD` hid it).
- `ld-preload` is narrowed in the same change: `LD_PRELOAD`/`LD_AUDIT` only (not
  `LD_LIBRARY_PATH`), and only when a named library lies outside `/usr` — fakeroot,
  gamemode and MangoHud stay quiet.
- The rule compiler rejects `action = "deny"` on rules only user space can evaluate
  (closes the §2.8 item "deny rules on user-space kinds validate but never deny").

*As built.* `process_exec` (BTF tracepoint) writes an `ExecCommit` (4736 bytes) to
`COMMITS` (4 MiB, about 880 records); a lost commit is counted in `DROPS[1]` and raised as
a `sensor-overflow` with `"ring": "commits"`. The image's facts are
`facts_kern::exec_file_facts`, shared with the check, which records only a kernel hit or a
lockdown refusal. The drain polls both rings and merges them by the kernel's `ts_ns`,
`EVENTS` winning ties (`sentineld::Heads`; plan amendment 12 overruled "`EVENTS` first in
every batch"): a new program's own events -- its connect, its open, a guard refusal --
must come after its commit, or they are judged against the pre-exec image.
`Daemon::on_commit` updates the table (`Table::on_commit`; fork, exit and commit are
ordered by the kernel's stamps, review F4) and runs the user exec rules, which run on
commits only (`RuleSet::decide`). A commit's executable is resolved in the process's
context, not the daemon's (review F3): the name of the image the process runs while it
runs it (`proc::exe_name`), else the path as spelled unless it names the reader's own files (`/dev/fd`,
`/proc/self`, `/proc/thread-self`, `/dev/std*`), else the image the table held (what
`/proc/self/exe` re-runs), each checked against the record's `exe_id` (on overlayfs by
inode); failing all, the spelling, with `exe_unresolved`. `/proc/<pid>/exe` is always
the image, but in a mount namespace of the process's own a bind mount gives the image any
name, and the link shows that one (code scanning alert #87): `/usr/bin/bash` bound on
`/tmp/x` and run with stdio on a socket dodged `reverse-shell`. So the name is what is
checked, canonical here, its last component not followed; one that is not the image is
replaced by the image's own name here, found by its file handle (`fileid::own_name`:
`name_to_handle_at` on the link, `open_by_handle_at` through each mount of its device in
the daemon's `mountinfo`). A filesystem without file handles (overlayfs without
`nfs_export`) keeps the shown name, unresolved. A check record (a kernel hit) is
resolved the same way (`resolve::check_exe`): such a spelling is read through the
process's own `/proc` entries (its fd, while still open), the image's name vouches once
the exec has run (never for a denied one, unless it re-ran the caller's own image), and
each candidate is checked against the record's filesystem, the only identity it carries.

`env_ld` is `proc::ld_outside_usr` over the window: the libraries of `LD_PRELOAD` and
`LD_AUDIT`, of which a name with a `/` counts unless it is under `/usr/` once `.` and `..`
are resolved lexically, and a bare name counts when any `LD_LIBRARY_PATH` directory lies
outside `/usr`. Every occurrence of each variable counts, a superset of ld.so's last-wins
(review F2), and `$ORIGIN` is never under `/usr`. A `/usr/...` name is the system's
`/usr` only to a process whose root is PID 1's: one in a mount namespace of its own, or a
chroot, can put any library at that name (a bind mount over `/usr/lib/x`), so the kernel
marks its commit `F_FOREIGN_ROOT` (its root is not the root of the mount `KConfig.root_mnt_id`
names) and every library such a commit names counts (code scanning alert #99). `env_truncated` is
the kernel's `env_incomplete`, and sets `env_ld`. `stdio_socket` is the kernel's (`stdio_inet`: fds 0-2 that are
`AF_INET` or `AF_INET6` sockets). The compiler's deny check is `validate::deny_problem`
(the observe-only kinds `memfd`, `write_refused` and `module`, and any rule a user-space
predicate decides), shared by `validate`, `compile_all` and `compile_kernel`.

### 3.3 Refused writes matched by the refusing mount

Home binds are read-only bind mounts. An fexit on `mnt_get_write_access` emits a
`write_refused` record directly when it returns `-EROFS` and the refusing mount root's
`FileId` is in a small `HOME_BINDS` map the daemon fills (statx of the bind sources at
start and on `LoadGeneration`). No per-task scratch, no pairing with `path_openat`; it
also catches `unlink`, `rename` and `chmod` attempts, which `path_openat` never sees. The
existing `path_openat` record still carries the path string when there is one.

*As built.* Two fexits, on `vfs_open` and on `mnt_want_write` (`write_refused_open`,
`write_refused_want`; plan amendment 10 as revised by the first §4 gauntlet run). Not on
`mnt_get_write_access`: `touch_atime` asks it for write access on every read of a file or
directory whose atime is due, and a read-only bind refuses that with `-EROFS`, which the
kernel drops -- so every login's shell and generators raised `persistence-write` by
reading their home binds. On 7.3.5 (read from the built `vmlinux`), `mnt_get_write_access`
is called out of line only by `do_dentry_open` and `touch_atime`; `mnt_want_write` only by
modifications (create, mkdir, unlink, rmdir, rename, chmod, chown, xattrs, truncate,
utimes) and by a write-open's `lookup_open` (a name not in the dentry cache) and `O_TRUNC`.
A write-open of an existing, cached name goes from `lookup_fast_for_open` straight to
`do_open` and meets the mount only in `vfs_open` → `do_dentry_open`, whose `-EROFS` the
`vfs_open` fexit reports with `path->mnt`, still held. A write-open of an uncached name is
refused by both; the daemon takes a thread's second record for the same mount root within
1 ms as the same refusal: one `persistence-write` per refused write. Since Linux 7.4
`do_open` calls `vfs_open_consume` instead, which gives the path away before it asks the
mount. `vfs_open` is still there, so nothing failed, and no write to an existing file was
reported (2026-12-23). There an fentry stands in for the fexit: a file opened for writing on
a read-only mount is about to be refused. `HOME_BINDS`
(64 entries) holds the `FileId` of each `--home-binds` target that is a mount root now
(`fileid::bind_root`: `statx` with `AT_SYMLINK_NOFOLLOW`, so the bind in place, never what
a planted symlink names) -- the bind's source, which `vfsmount.mnt_root` names in every
namespace's copy, so the daemon needs no knowledge of the render's source layout. It is
refreshed at start, on `LoadGeneration` and on every pin-watch wake-up. `managed_home`
comes from that record alone (`OpenPayload.mount_root`); the `path_openat` record keeps
its path for `path` rules and the alert context.

### 3.4 `/var/tmp` as its own filesystem

`initrd/aios-root.sh` creates `var/tmp` as a nested subvolume of the fresh root
(best-effort, never fatal; it is deleted with the root at the next boot). It is disk
backed (no RAM cap for podman/buildah staging) and has its own `(kind, dev, id)`, so
`exe_on = ["/tmp", "/var/tmp"]` matches, PrivateTmp copies included. No
`RequiresMountsFor`.

*As built.* `make_var_tmp` in `initrd/aios-root.sh`, right after `@root-live` is
snapshotted from `@blank`: `rmdir` the empty directory `@blank` gave,
`btrfs subvolume create`, mode 1777. A directory with content is left alone, and a failed
create puts the 1777 directory back; either way `/var/tmp` stays on the root subvolume and
the boot goes on. The next boot's recursive delete of `@root-live` takes the subvolume
with it. bats cover the three paths; `tests/e2e` test 03 checks inode 256, a device of its
own and mode 1777 on the installed system.

### 3.5 Module loads

- `module-load` (medium) fires only for a module loaded from memory (`init_module`,
  `kernel_load_data`) or from a file whose filesystem is not `/usr`'s generation
  subvolume. Signed modules from `/usr` loaded by udev at boot raise nothing.
- New observer on LSM `kernel_module_request` and rule `module-autoload-user` (medium): a
  non-root process caused a module autoload.

*As built.* `ModulePayload.source` (`MODULE_FROM_FILE`, `MODULE_FROM_MEMORY`,
`MODULE_REQUEST`). `module_outside_usr` is `F_OUTSIDE_USR` on module events, set for every
memory load and for a file whose filesystem is not `/usr`'s (`engine::on_usr`, so it
follows the `/usr` check's fallback to the mount id). `module_request` (LSM
`kernel_module_request`, run in the requester's context) sets `F_MODULE_REQUEST`. Module
events judge the effective uid (review F6): a setuid-root helper's request, such as
`fusermount3` asking for `fuse`, is root's; `module-autoload-user` excepts uid 0 by a
literal-uid `except`. The default pack has 15 rules, 9 kernel and 6 user.

### 3.6 Reproducible eBPF build

One shared build helper for both crates; aya-build stays. Build paths removed with
nightly `trim-paths` (eBPF crate) and `-ffile-prefix-map` (C shim); the inner build runs
offline; `PKGBUILD` `prepare()` fetches from `sentinel-ebpf/`. A test asserts the
embedded object contains no build-host path.

*As built.* The crate `sentinel-ebpf-build` (`build()`, `TOOLCHAIN`) is the one build
script of `sentineld` and `ebpf-loadtest`: aya-build kept, the pinned nightly, the inner
build offline (`CARGO_NET_OFFLINE=true`). aya-build's `CARGO_ENCODED_RUSTFLAGS` overrides
`RUSTFLAGS`, so `--remap-path-prefix` cannot reach the inner build: `sentinel-ebpf`'s
release profile sets `trim-paths = "all"` instead. `trim-paths` is stable on the pinned
toolchain (cargo 1.101), so the manifest needs no `cargo-features` line and the plan's
fallback was not taken. The shim is compiled with `-ffile-prefix-map`.
`PKGBUILD prepare()` and the Makefile's `build/tools/.sentinel-ebpf-fetch` stamp fetch the
eBPF crate's dependencies from `sentinel-ebpf/`, where its `.cargo/config.toml` (target,
build-std) is read. `the_embedded_object_names_no_build_host_path` holds, and the object
is byte-identical when built from another directory.

### 3.7 Small items

Review finding F10 (a malformed or oversized reply gets its own warning); remove the dead
Rust wrapper of `shim_filename`; a VM scenario for the quarantine `socket_sendmsg`
refusal; `beacon.rs` subtraction saturates; `eprintln!` on a closed stderr cannot panic.

*As built.* `sentinel_client::{MAX_REPLY, BadReply, is_bad_reply}` and `aios-exec`'s
`Loaded::BadReply` (F10); the Rust `shim::filename` wrapper is gone (the C `shim_filename`
stays, for `shim_nd_filename`); `beacon.rs` subtracts with `saturating_sub`; `sentineld`
defines its own `eprintln!`, which drops a failed write; `quarantine_sendmsg` runs
`ebpf-loadtest quarantine-selftest --probe sendmsg`.

### 3.8 Order and tests

Order: compiler deny check → 3.1 → 3.4 → 3.5 → 3.2 → 3.6/3.7 → 3.3. VM scenarios:
`exe_on_namespace` (a namespace copy of `/dev/shm` is still matched; a fresh userns
tmpfs sets `exe_userns_fs`), `exe_on_mount_root` (a non-root `exe_on` path is dropped
with a critical alert), `lockdown_namespace` (a PrivateTmp-style namespace exec from
`/usr` is allowed during a lockdown — fails on the old code), `exec_commit` (argv and
`LD_PRELOAD`/`LD_AUDIT` of a short-lived `/usr/bin/true`; `env -i LD_PRELOAD=x` seen;
an `LD_PRELOAD` after 5000 bytes of padding raises `ld-preload`, and nine `LD_*`
entries are `env_truncated` and `env_ld`; a commit storm drops no kernel record),
`stdio_socket_kernel`, `write_refused_identity` (symlinked path, foreign namespace,
writer exited, unlink/rename), `module_sources` (memory load alerts, `/usr` load
silent), `module_autoload_user`, plus the 3.7 scenarios. The lockdown and module
scenarios run on a btrfs loop image so the btrfs identity branch is exercised.

*As built.* The order held, then one review round (NEEDS-FIX: F1-F6), each finding fixed
in a commit of its own. Every scenario named above exists -- `exe_on_mount_root` also
covers the re-resolve after a mount-table change and `exe-on-root-gone` -- plus
`exe_on_subvolume` (F1) and §3.7's `quarantine_sendmsg`: 66 VM scenarios, all passing at
the end of §3. The lockdown and module scenarios run on a btrfs loop image (`--usr-dir`).
The PID 1 cross-check has no VM witness (virtme-ng-init runs outside `/usr`): it is
unit-tested.

### 3.9 Known limits and accepted costs

Collected over the §3 tasks and its review, and checked against the code at the end of §3
(`6f7363c`); routes closed since are not listed.

**Identity and `exe_on`.**

- A fresh mount made inside `unshare -Urm` (a new `s_dev`) is not followed by `exe_on`: an
  exec from a tmpfs mounted over `/dev/shm` in a user namespace escapes `exec-shm`.
  `exe_userns_fs` reports such executables; no default rule uses it, as rootless podman,
  flatpak and bwrap exec from them all the time.
- An unprivileged user can also make a fresh mount in the initial user namespace: a FUSE
  filesystem mounted through the setuid `fusermount3` has a new `s_dev` and an
  initial-namespace superblock, so it escapes `exe_on` without setting `exe_userns_fs`.
- The compiler checks an `exe_on` path lexically only; whether it is a filesystem root is
  the daemon's to say, at start, on `LoadGeneration` and on mount-table changes, so
  `aios plan` does not show it. s3-v2's "a mount root" is read as "the root of a
  filesystem identity": nested btrfs subvolumes are accepted, binds of subdirectories
  refused. A path that does not exist matches nothing, with a log line and no alert, until
  it does.
- A rule swap that fails during a re-resolve keeps the old tables and the old view, so the
  next look raises `exe-on-not-root` again for the same path.
- The subvolume walk climbs at most 1024 dentries. An executable nested deeper on btrfs,
  or one whose ancestors cannot be read, takes every `exe_on` slot: every `exe_on` deny
  refuses it, and an `except` on `exe_on` does not spare it. Every exec from btrfs pays
  the walk.
- Every shutdown that unmounts an `exe_on` root before the daemon stops (`/tmp`, for the
  default pack's `exec-tmp`) raises one low `exe-on-root-gone` (low, not medium: one per
  reboot is noise, not news). The path stays critical at load, and when it never was a
  root; its match is never widened.
- `/var/tmp` as a subvolume is best effort: when `aios-root.sh` cannot make it, `/var/tmp`
  is a directory of the root subvolume and `exec-tmp`'s `/var/tmp` raises
  `exe-on-not-root` at every start.

**Lockdown.**

- When `/usr`'s identity cannot be trusted (`usr-identity`), the lockdown compares mount
  ids as before §3: a service in a copied mount namespace is refused every exec during a
  lockdown.
- The PID 1 cross-check is path-based: PID 1's executable vouches only when its path lies
  under `/usr` (a mount over `/usr` that would make it lie is refused by §1's mount
  guard). A PID 1 outside `/usr` vouches for nothing (only in the VM), and the cross-check
  has no VM witness: it is unit-tested.
- The generation's `/usr` subvolume is trusted, as before §3, because it is read-only: §3
  compares its identity, it does not check what is on it.
- `flood_heartbeat` failed once in a full run of the suite (the lockdown armed at tick 9
  of 20, with a rebuild running beside it); five isolated runs and two full runs passed.

**Exec commit and environment.**

- `COMMITS` holds about 880 records: an exec storm loses commits (counted; a
  `sensor-overflow` naming the ring), and the user exec rules do not see those execs;
  kernel rules and the lockdown still decide every one. With no daemon draining,
  `exec_commit`'s 5000 chained execs lost 4122 commits.
- The ring's pages count in the daemon's RSS once touched: `exec_commit` measured a
  `VmRSS` of 68436 kB after its storm (both rings touched, debug build), above the 64 MiB
  S5b holds the installed system to.
- A commit still being written hides the records behind it on `COMMITS`, so newer `EVENTS`
  records can overtake it: a new program's first events can be judged against its pre-exec
  image. Closing it needs a per-event exec sequence number (the task's exec count in every
  record).
- Exits are remembered (`table::MAX_RECENT_EXITS`, 16384) so that a commit handled after
  its pid's exit raises its alerts and leaves no entry; a commit lagging more than 16384
  exits behind would re-insert a dead pid until the pid is reused.
- A `freeze` or `kill` rule that matches the commit of a program already gone fails with
  §6's critical "nothing to freeze": unchanged behaviour, now reachable for short-lived
  programs.
- `env_ld` fails closed on an environment whose `LD_*` entries the window cannot hold
  (more than 8, or one of 2 KiB or more): such an exec alerts whatever it preloads.
  `env_ld` resolves a bare library name through
  `LD_LIBRARY_PATH` only (not the binary's `RPATH`/`RUNPATH`); `/etc/ld.so.preload` and
  executable mappings of files outside `/usr` (`mmap_file`) are not seen. The `/usr` test
  is lexical: inside a user namespace with a mount namespace of its own,
  `LD_PRELOAD=/usr/lib/x.so` can name a file the process mounted there.
- Running the loader directly (`ld-linux-x86-64.so.2 --preload /tmp/x.so prog`, or
  `ld.so /tmp/x`) escapes both `ld-preload` (no `LD_*` variable) and `exe_on` (the image
  is ld.so, on `/usr`).
- A fexecve'd program that has exited, or exec'd again, before the daemon reads its commit
  keeps `/dev/fd/N`, with `exe_unresolved: true`; a reverse shell stays connected, so it
  is named.
- A kernel exec hit's alert (the check record) names the program the exec named in
  `process.exe`; it keeps the caller's `process.argv`, and the table keeps the caller's
  image (a denied exec never runs). A denied fexecve whose process has exited, or closed
  the fd, by the time the daemon reads the record keeps `/dev/fd/N`, with
  `exe_unresolved: true`.
- Across a restart, kernel refusals the killed daemon's rules judged are named
  `previous-generation` (critical when denied), not by their rule (§1.8).

**Modules.**

- Module autoloads with an effective uid of 0, and those the kernel makes itself, are not
  reported (`except` uid 0); a setuid-root helper's request is root's.
- Rootless podman's autoloads (`veth`, `nft`, `overlay`, `tun`) are requested with a
  non-root effective uid: each raises `module-autoload-user` until the module is loaded.
- The module source check follows the `/usr` check: with `usr_fs` unset it compares mount
  ids, and a module file reached through a namespace copy of `/usr` counts as outside it.

**Refused writes.**

- One thread's two refused writes to the same bind within 1 ms are one
  `persistence-write`.
- `HOME_BINDS` holds 64 binds. A bind mounted after the last look is matched from the next
  pin-watch wake-up, which its own mount-table change causes (the 5 s idle check bounds
  it).
- A refused write on a read-only mount that is no home bind is seen only through the
  `path_openat` record (opens and creates), as before §3.

**Build.**

- `trim-paths` is a release-profile setting (aya-build builds the object in release) and
  needs cargo 1.101 or later, which the pinned nightly is; a toolchain bump must keep
  `the_embedded_object_names_no_build_host_path` passing.
- The inner build is offline: a change to the eBPF crate's dependencies needs `make tools`
  (the `.sentinel-ebpf-fetch` stamp, keyed on its lock) or `PKGBUILD prepare()` to fetch
  them first.

## 4. End-to-end gauntlet (S5b)

**Council (2026-12-02).** The gauntlet runs in its own suite, never after the nine base
tests in their session (module-scoped fixture, per-file xfail, and the state the nine
leave: a lowered `persistence-write`, a `config-changed` alert, a pending generation).
False passes named then: an alert asserted without its effect, beacon connects counted on
attempt. Rows match by rule id **and** a per-row token; timing rows run as guest-side
drivers. Strongest dissent (Pragmatist): move kernel-mechanism rows to the VM suite —
rejected: the gauntlet is the proof on the shipped unit, kernel, Secure Boot and
`lockdown=integrity`.

**Council re-run after §1–§3 (2026-12-04).** §1 made the daemon unkillable outside
shutdown (every signal refused unless PID 1 is `systemd-shutdown`; cgroup kill, freeze,
limits and migration refused; release builds have no crash hook), so the old lockdown row
("SIGKILL the daemon") and its second-kill reboot cannot run, the `systemctl stop` row
hits `RefuseManualStop` before any signal. (The plan found that mkinitcpio's
shutdown-ramfs generator does build an exitrd at every shutdown, whose programs run from
`/run` and are not exempt from the lockdown; §4 masks the generator, so `systemd-shutdown`
stays PID 1 to the end.) The Critic found a real §1 hole: `systemctl stop aios_sentinel.slice` carries a
stop to the unit (the slice has no `RefuseManualStop`), which ends `failed` while the
daemon keeps running unsupervised, and a later `start` loops on the instance lock. The
Critic also showed per-row token checks pass a daemon that crashes and restarts in 1 s,
that a golden qcow2 without its OVMF vars and TPM state boots in Setup Mode, and that the
host's UDP 5353 is taken by mDNS. The Skeptic proved the lockdown on the shipped system
at shutdown (a probe service that outlives the daemon); the Critic found the one real kill
of the release daemon: QEMU's `sysrq-i` (kernel-sent SIGKILL, no `task_kill` hook, enabled
by `kernel.sysrq=64` — the §1.8 physical-access residual, used on purpose). Strongest
dissent (Pragmatist): SysRq-i kills the serial shell and every service, heavy and
flake-prone — accepted as a risk; the row runs last and the harness logs back in. The
golden disk is dropped (Pragmatist): the gauntlet installs its own system (about 2 min).

### 4.0 Fix first: the slice refuses a manual stop

`aios_sentinel.slice` gets `RefuseManualStop=yes` (and the unit keeps its own), so neither
`systemctl stop aios_sentinel.slice` nor any dependency stop job reaches the daemon
outside shutdown. A gauntlet row asserts it.

### 4.1 Harness

- **Own suite, own install.** `tests/e2e/test_sentinel.py` has its own module fixture: a
  fresh unattended install from the newest ISO (the base suite's installer path), then
  the gauntlet rows in one boot, then the reboot rows. `make e2e` runs the base suite then
  the gauntlet; `make e2e-gauntlet` runs only the gauntlet.
- **Assets.** A read-only CD-ROM image (xorriso) with static C helpers built on the host,
  the simulated beacon, and guest-side driver scripts.
- **QEMU** gains `-device virtio-keyboard-pci` (input-device rows) and a QMP socket
  (`sysrq-i`).
- **Host side.** TCP listeners that count accepted connections; a stub DNS server on a
  free host port (never 5353) answering NXDOMAIN, wired with `resolvectl dns <link>
  10.0.2.2:<port>` and routing domain `~.`; the row asserts the stub saw its queries.
- **User context.** User rows run in the user's own slice through `systemd-run --user
  --scope` (a `.service` would get §2.3's 30 s deadline mid-row); one row runs
  deliberately as a `system.slice` service to exercise that deadline.

### 4.2 Assertions

- **Cursor and match.** The hash of the last alert before the row; poll until the expected
  alert appears, settle, then check no other alert carried the row's token. Match by rule
  id and the row's pid or argv token, never by rule id alone.
- **Effect.** A denied row asserts the helper's errno and that its success marker never
  printed; a would-deny row asserts the marker printed; a freeze row asserts
  `cgroup.freeze` reads 1, then `release` thaws and `kill` empties it.
- **Global invariants after every row** (until the SysRq row): `NRestarts=0`, the
  daemon's MainPID and start time unchanged, and no `unclean-restart`, `sensor-overflow`,
  `kept-waiting` or `lockdown-gap` alert since the gauntlet started.
- **Lockdown probes** exec a `/usr` binary from a writable path's copy and connect to the
  host, each with a positive control before the lockdown and an exact errno after.
- **Failure dump.** `sentinel alerts --json`, `sentinel status` and the journal since the
  row's cursor.
- **Storm brake.** At most four automatic actions in any minute.

### 4.3 Order

1. **Quiet start** (boot id filtered): Secure Boot `enabled (user)` and lockdown
   `[integrity]` re-asserted; zero alerts of severity `medium`+ in this boot; a benign
   workload adds none. The simulated beacon starts in the background.
2. **Detection rows**, each its own test: memfd, `/dev/shm`, `/tmp`, `/var/tmp` and
   deleted-file execs; reverse shell (frozen, released, killed); `ld-preload`/`LD_AUDIT`
   on a short-lived binary; ptrace attach; input device and `uinput`; user listener;
   `persistence-write` through a symlinked path; DNS tunnel; and last the beacon detector
   (host counted ≥ 6 accepts).
3. **S5a re-checks on the installed system:** exec from a nested subvolume under
   `/var/tmp` still matches; `/dev/shm` exec inside `unshare -Urm` matches; a
   `PrivateTmp` service exec from `/usr` is allowed while the lockdown checks run; module
   sources (a `/usr` module load silent); a frozen `system.slice` service killed after
   `service_freeze_timeout`; a tighten-only config change applied live, a loosening one
   reported "(after reboot)".
4. **Refusal sweep** (one table-driven test, each case refused with its alert and the
   daemon untouched): `kill -9`, `systemctl kill -s KILL`/`TERM`, `systemctl stop` of the
   unit and of `aios_sentinel.slice`, `cgroup.kill`/`cgroup.freeze`/`memory.max` on its
   cgroup and slice, a move of its pid, `oom_score_adj`, ptrace attach, a BPF fd by id,
   `BPF_OBJ_GET` of a pin, a kprobe load, bpffs unmount, a write to the alert log, a
   hardlink and a bind-mount write into a guarded directory, `chattr +i` on the alert log.
5. **Budget**, after the beacon stops: `sentineld` idle CPU < 1 % over 60 s, and its own
   memory (`RssAnon` + `RssShmem`) ≤ 64 MiB. Its `VmRSS`, whose `RssFile` holds the `EVENTS`
   and `COMMITS` ring mappings once their pages are touched, is reported, not limited
   (controller decision after the first gauntlet run, 2026-12-04: `VmRSS` 71.6 MiB, of it
   41.6 MiB anonymous and 30.0 MiB the ring mappings).
6. **Crash → lockdown → unclean restart (SysRq-i, last row of the boot):** a `/run`
   drop-in sets `RestartSec=20`; `kernel.sysrq=64`; QMP `send-key alt-sysrq-i` (the kernel
   SIGKILLs every process but PID 1). A probe unit armed beforehand with `Restart=always`,
   `RestartSec=0` comes back first, reads the kill time it recorded, and at ~7 s after it
   checks that an exec off `/usr` and a connect to the host fail with EPERM (positive
   controls ran before the kill); it writes one JSON line to the console. After the
   daemon's restart: a critical `unclean-restart` and `lockdown-gap` with both counts, the
   restart ran from its snapshot, and `sentinel verify` passes. The harness logs back in
   over serial; the global invariants end here.
7. **Clean reboot with the lockdown probe:** a `DefaultDependencies=no` transient service
   that ignores SIGTERM and holds `/dev/ttyS0` probes after `systemd-shutdown`'s broadcast:
   at ~1 s exec off `/usr` and a connect succeed, at ~7 s both fail with EPERM; it prints
   one JSON line. Assert no stall, `/run/initramfs/shutdown` absent (the generator is masked; an exitrd
   added later trips this), the next boot is the expected generation with Sentinel `ok`, and the only
   `medium`+ alerts of the shutdown are none (`exe-on-root-gone` is `low` since §3).

### 4.4 Spec updates

§14's table: the simulated beacon replaces the Sliver row and its `make tools` fetch;
`man` leaves the benign workload; the virtio keyboard and QMP become explicit; the new
rows are added. §17 gets the S5 amendments.

### 4.5 Known limits and accepted costs

Recorded at the end of S5b (plan `docs/superpowers/plans/2026-12-04-sentinel-s5-4-e2e-gauntlet.md`)
and checked against the code at the end of §4 (`250461c`). Where the harness differs from
4.1–4.4, the reason is here; so are the product bugs the gauntlet found on the installed
system, which the VM suite could not see, and what their fixes leave open.

*As built.*

- **A fresh install per run.** The gauntlet's module fixture installs the newest ISO into
  `build/e2e/gauntlet/` through the base suite's install (`install_from_iso`), then runs rows
  1–6 in its first boot and row 7 across one reboot. Only the install is retried, and only
  at a step that downloads (below). No row touches the package mirrors.
- **The gauntlet's VM** has a virtio keyboard and a QMP socket on every boot; the base
  suite's command line is unchanged (plan amendment 13(d)).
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
  10 s. The CLI's output also holds the daemon's broadcast of its critical `config-changed`
  to every pty, the harness's shell among them; the row compares the `[sentinel]` lines.
- **The PrivateTmp-from-`/usr` re-check during a lockdown is the SysRq probe's**
  (`PrivateTmp=yes`, `ProtectSystem=strict`): `/usr/bin/true` ran during the gap, its copy in
  `/run` was refused. Outside a lockdown the same service shape matches `exec-tmp` from its
  `/tmp` and raises nothing from `/usr`.
- **The global invariants** (`NRestarts=0`, the same `MainPID` and start time, no
  `unclean-restart`, `sensor-overflow`, `kept-waiting` or `lockdown-gap`) are checked in every row's
  teardown until the SysRq row; a breach fails that row once. The quiet start sets them and
  starts the beacon before it reports the boot's alerts, so a loud boot fails that row
  alone.
- **The refusal sweep has 23 cases**: 4.3's 22, the kprobe load three instructions (a
  program: the critical `bpf-load` refusal), and libbpf's two-instruction feature probe as a
  case of its own, refused with the low `bpf-probe-refused` (P3, below). A root ptrace
  attach to anything matches `ptrace-other` too, so the sweep's attach raises both.
- **The exitrd generator is masked** in the default manifest's `[services] mask` (plan
  amendment 13(a)): mkinitcpio 42 builds `/run/initramfs/shutdown` at every reboot, where
  PID 1 runs a copy of systemd-shutdown that neither the guard nor the lockdown exempts.
  Masked, `systemd-shutdown` stays PID 1 to the end and §2.8's "AIOS ships no exitrd" holds;
  the reboot row's probe asserts no exitrd at the broadcast, so one added later trips it.
  The cost: `/etc` is never unmounted. glibc 2.44's loader keeps `/etc/ld.so.cache` mapped in
  every dynamic process, and systemd-shutdown execs with `/etc` mounted, so its unmount (and
  that of the copy systemd-shutdown moves it to, `/run/shutdown/mounts/<hex>`) fails
  `EBUSY` — after `/etc` was remounted read-only with the rest of its btrfs superblock, so
  nothing is left writable (gauntlet run 5). The reboot row allows that one busy unmount
  and fails on any other, and on a refused one: the unmount guard exempts systemd-shutdown's
  `(sd-umount)` forks (§1.2).
- **§13's RSS budget is the daemon's own memory** (plan amendment 14, decided after run 1):
  `RssAnon + RssShmem` ≤ 64 MiB. `VmRSS` is reported in the row's message and in
  `budget.json`, not limited: its `RssFile` holds the `EVENTS` and `COMMITS` ring mappings
  once their pages are touched (§3.9). The CPU budget is unchanged: under 1 % of one core,
  idle, over 60 s.

*Runs on the installed ISO.*

- **Run 1** (`18035c0`, 2026-12-04): the Base ISO suite 9 of 9, the gauntlet 16 of 24. P1–P3
  (below) failed rows 100, 206, 600 and 700, and row 213, whose beacon row 100 never
  started; row 306 misread the CLI's output and row 400 did not expect `ptrace-other`
  (harness, fixed); row 500 measured `VmRSS` over 64 MiB, which led to amendment 14. Idle
  budget: CPU 0.08 % of one core over 60 s; `VmRSS` 71.6 MiB, of it 41.6 MiB anonymous,
  30.0 MiB file (the ring mappings), no shmem.
- **Run 2** (`126bd35`, 2026-12-04): on the run-1 fixes, the Base ISO suite 9 of 9 and the
  gauntlet 23 of 24, twice: row 700 first lost its probe's line (the harness held the tty,
  below), then the shutdown raised P4 and P5. On their fixes, `make e2e`: the Base ISO
  suite 9 of 9, the gauntlet 24 of 24; then `make e2e-gauntlet` alone, on a fresh install,
  24 of 24. Idle budget (`make e2e`): CPU 0.06 % of one core over 60 s; own memory
  (`RssAnon + RssShmem`) 46.2 MiB; `VmRSS` 76.3 MiB, of it 30.0 MiB file (the ring
  mappings), no shmem (the gauntlet alone: 0.07 %, 45.9 MiB, 75.9 MiB). Each gauntlet
  install started over once or twice at step 1, whose network check ran before QEMU's user
  network answered (`serial-attempt<N>.log`); step 1 changes nothing on the disk.

*Found by the gauntlet, and fixed.* The VM suite runs the daemon with no systemd, no login
and no user manager; these five needed the installed system (P1–P3 in run 1, P4–P5 in
run 2).

- **P1, critical: systemd could not restart a dead daemon** (`fbe7e44`). systemd 262 spawns
  `systemd-executor` into the unit's cgroup (PID 1's `CLONE_INTO_CGROUP`, exempt), and the
  executor then writes its own pid to the unit's `cgroup.procs` (`cg_attach`). §1.5's guard
  refused that write (the dead daemon's cgroup marks stay in the pinned maps, and the
  writer is not PID 1), so after SysRq-i every restart failed with `219/CGROUP` and a crash
  meant a lockdown until the next boot. The VM suite has no systemd and never took this
  path. The guard now lets that write-open, and the migration's check of the cgroup the
  executor is already in, through when the writer is a direct child of PID 1 running
  `systemd-executor` (by `FileId`, in a new pinned map `EXECUTOR_EXE` that every start
  records, as `SHUTDOWN_EXE`) and no daemon beats (`HEARTBEAT` older than 750 ms). VM
  scenario `guard_cgroup_restart`, with a stand-in executor.
- **P2: a read of a home bind raised `persistence-write`** (`ea0cc77`; §3.3 *As built*).
  `touch_atime` asks `mnt_get_write_access` for write access on every read whose atime is
  due; a read-only bind refuses it with `-EROFS`, which the kernel drops, and the fexit on
  `mnt_get_write_access` took it for a refused write. Every login raised medium alerts for
  its zsh rc files, the `environment.d` and xdg-autostart generators and the user
  manager's unit directories, and `bash -i` one for `.bashrc`. The fexit is on `vfs_open`
  now. VM scenario `write_refused_identity`: reads of a bound file and an exec of a bound
  script raise nothing.
- **P3: libbpf's feature probes raised critical alerts** (`f2134bf`). `systemd --user`
  probes BPF features at every login: three refused tracepoint loads, three critical
  `self-guard` alerts per login. Still refused, but a refused load of at most two
  instructions of a kprobe, tracepoint or perf_event program can only be a feature probe
  (it can neither observe nor blind) and raises the low `bpf-probe-refused`. VM scenario
  `guard_bpf_calls`.
- **P4: every shutdown stopped the daemon's unit** (`126bd35`). `LogsDirectory=aios/sentinel`
  gives a unit `Requires=` and `After=` on the mounts its path needs (systemd.exec's implicit
  dependencies, whatever `DefaultDependencies=` says), here `var-log.mount`. The shutdown
  stops that mount and `Requires=` carries the stop to `aios-sentinel.service`: the manager
  walked its stop states — SIGTERM, SIGKILL, SIGTERM, SIGKILL — each refused by §1's guard
  as a critical `self-guard` alert, at every reboot, and the unit counted as stopped while
  the daemon ran on (§2.2's "the manager never stops sentineld" did not hold). The unit sets
  no `LogsDirectory=` now; the alert store makes `/var/log/aios/sentinel` itself, mode 0700;
  bats pins that the unit sets no directive that requires another unit or makes one stop it
  (`Requires`, `BindsTo`, `PartOf`, `RequiresMountsFor`, the `*Directory=` settings, …).
- **P5: systemd-shutdown's first act raised `bpffs-tamper`** (`7fe0bb9`). Before its SIGTERM
  broadcast, systemd-shutdown makes every mount private (`mount(NULL, "/", NULL,
  MS_REC|MS_PRIVATE)`, since systemd 253). The guard lets PID 1 as systemd-shutdown change
  propagation, but the daemon still runs then, and its pin watch saw the peer groups of the
  mounts its pins hang on drop to 0: a critical alert at every reboot. While PID 1 runs the
  recorded systemd-shutdown, the watch re-guards the mounts as they are and raises nothing
  (`Daemon::on_pin_watch`, a unit test).
- **Harness: the reboot row's probe held its tty** (`c00c386`). `serial-getty@ttyS0` stops
  during the shutdown and its `TTYVHangup=yes` hangs the tty up; the probe's fd, opened at
  arming, then wrote `EIO` and its line was lost. It opens the tty only to write, as the
  SysRq probe does.

*Known limits and accepted costs.*

- **The restart window (P1's fix).** While no daemon beats, the unit's `cgroup.procs` takes
  a write from any direct child of PID 1 running `systemd-executor` (an orphan is one): root,
  running a crafted `systemd-executor` invocation, can plant a process of its own in
  `aios-sentinel.service`'s cgroup before systemd starts the daemon there. Root only, and
  only after the daemon died. `cgroup.kill`, `cgroup.freeze`, the limits and every other
  cgroup of the slice stay refused, and the same attach is refused while the daemon beats.
- **Dependency stop jobs.** `RefuseManualStop` refuses a stop asked for by name — of the unit,
  and since 4.0 of its slice — not one another unit's start pulls in: a transient unit with
  `Conflicts=aios-sentinel.service` (or the slice) still enqueues the stop, so 4.0's "nor any
  dependency stop job" does not hold. The manager's SIGTERM and SIGKILL are refused, the
  unit ends `failed`, and the daemon runs on guarding but unsupervised: a later crash is not
  restarted, and the lockdown then holds until a reboot. Root only; no row runs it (it would
  leave the unit failed for every later row). systemd has no "refuse any stop" (plan
  amendment 13(b)).
- **A scope's only process cannot be released.** A freeze empties the scope, systemd stops it
  and removes its cgroup, and `Release` has nowhere to return the process: it says so and
  leaves the quarantine as it is, for `Kill`. The gauntlet's reverse shells are children
  of their scope's first process, as from a terminal, so the row tests release where it
  works. Open product item: release into the origin's nearest existing ancestor, or make
  the scope again (plan amendment 13(c)).
- **SysRq.** Once root raises `kernel.sysrq` to include 64, SysRq-i — a keyboard's, or a
  hypervisor's — kills the release daemon with no hook: §1.8's physical-access residual,
  which the gauntlet uses on purpose, as the one real kill of the release daemon.
  `/proc/sysrq-trigger` stays refused.
- **Feature probes are low.** A refused load of at most two instructions of a kprobe,
  tracepoint or perf_event program raises the low `bpf-probe-refused`, not a critical
  `self-guard`: still refused, one low alert each.
- **The install needs the package mirrors**, through QEMU's user networking, which flakes:
  installs have failed at the preflight's mirror check (DNS: `no network:
  https://geo.mirror.pkgbuild.com is unreachable`) and in the bootstrap's package retrieval
  (pacstrap: `failed to retrieve some files`). An install that fails at either step (1 and
  9) starts over on a fresh disk, at most three attempts, each failed transcript kept as
  `serial-attempt<N>.log`; any other failure and any timeout fail at once, and no row is
  retried. Three network failures in a row fail the suite before any row runs.
- **Boot filtering by timestamp.** A clock step between a boot's start and a read misfiles the
  alerts at the boundary.
- **One `ListAlerts` reply holds at most 8 MiB of records**, the newest (since 2026-12-23; past
  the client's 16 MiB it used to fail): the driver narrows every read with `--since`.
- **The shutdown probe** relies on the network staying configured after NetworkManager stops
  and on `systemd-shutdown` waiting for the processes it signalled (up to 90 s).
- **The user's module autoloads** load whatever `net-pf-N` modules the kernel finds; each run
  installs afresh, so they do not accumulate.
- **The gauntlet's VM differs from the base suite's** by its keyboard and QMP socket; the base
  suite's boots are not covered by the input rows.
