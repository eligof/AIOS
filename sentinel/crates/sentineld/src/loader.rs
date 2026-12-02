//! The real [`Kernel`]: loads the embedded object, attaches every program,
//! pins everything under `/sys/fs/bpf/aios-sentinel/` (spec §8.1, §12).

use std::path::{Path, PathBuf};

use crate::kernel::{Kernel, KernelError, NHOOKS};
use crate::plan::{apply_tables, TableSink};
use sentinel_common::rule::KRule;
use sentinel_common::wire::{CidrEntry, PortRange};

/// Where programs, links and maps are pinned (spec §8.1).
pub const PIN_ROOT: &str = "/sys/fs/bpf/aios-sentinel";

/// Every map the daemon binds, from the S2 ABI and S5 §1.
pub const MAP_NAMES: [&str; 16] = [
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
    "GUARDED_BPF",
];

/// LSM programs as `(program name, kernel hook name)`. `Lsm::load` takes the
/// **hook** name (§17.7). The trust programs come first: a thread spawned
/// before `task_alloc` is attached would not be the daemon (S5 §1.1). `bpf`
/// is last on purpose: attaching it earlier would make the loader observe
/// its own setup `bpf()` calls; the BPF-object and bpffs guards come just
/// before it (S5 §1.2).
pub const LSM_PROGRAMS: [(&str, &str); 25] = [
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
    ("guard_sigio", "file_send_sigiotask"),
    ("guard_rlimit", "task_setrlimit"),
    ("guard_unlink", "path_unlink"),
    ("guard_rmdir", "path_rmdir"),
    ("guard_rename", "path_rename"),
    ("guard_truncate", "path_truncate"),
    ("guard_link", "path_link"),
    ("guard_mkdir", "path_mkdir"),
    ("guard_mknod", "path_mknod"),
    ("guard_symlink", "path_symlink"),
    ("guard_bpf_map", "bpf_map"),
    ("guard_bpf_prog", "bpf_prog"),
    ("guard_umount", "sb_umount"),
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
pub const PINNED_LINKS: [&str; 28] = [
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
    "guard_sigio",
    "guard_rlimit",
    "guard_unlink",
    "guard_rmdir",
    "guard_rename",
    "guard_truncate",
    "guard_link",
    "guard_mkdir",
    "guard_mknod",
    "guard_symlink",
    "guard_bpf_map",
    "guard_bpf_prog",
    "guard_umount",
    "bpf",
    "fork",
    "exit",
    "write_refused",
];

pub fn map_pin_path(name: &str) -> PathBuf {
    Path::new(PIN_ROOT).join("maps").join(name)
}

pub fn link_pin_path(program: &str) -> PathBuf {
    Path::new(PIN_ROOT).join("links").join(program)
}

/// Is a complete pin set already in place — that is, did a previous instance
/// attach everything (spec §8.1)?
pub fn pins_complete(root: &Path) -> bool {
    MAP_NAMES.iter().all(|m| root.join("maps").join(m).exists())
        && PINNED_LINKS
            .iter()
            .all(|p| root.join("links").join(p).exists())
}

/// The cgroup v2 path out of a `/proc/<pid>/cgroup` body.
pub fn cgroup_rel(body: &str) -> String {
    body.lines()
        .next()
        .and_then(|l| l.rsplit("::").next())
        .filter(|s| !s.is_empty())
        .unwrap_or("/")
        .to_string()
}

fn ke<T>(msg: impl Into<String>) -> Result<T, KernelError> {
    Err(KernelError(msg.into()))
}

/// An error and its causes on one line: aya's `SyscallError` keeps the errno
/// ("Operation not permitted") in its source, which `Display` alone drops.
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

/// Local newtypes, because `aya::Pod` is a foreign trait and the wire types
/// are foreign too (the same workaround `ebpf-loadtest` uses).
#[derive(Clone, Copy)]
#[repr(transparent)]
struct PodConfig(sentinel_common::wire::KConfig);
// SAFETY: KConfig is repr(C), Copy, fully initialised plain data.
unsafe impl aya::Pod for PodConfig {}

#[derive(Clone, Copy)]
#[repr(transparent)]
struct PodGuardKey(sentinel_common::wire::GuardKey);
// SAFETY: GuardKey is repr(C), Copy, and has no padding (`_pad` is explicit).
unsafe impl aya::Pod for PodGuardKey {}

#[derive(Clone, Copy)]
#[repr(transparent)]
struct PodRule(sentinel_common::rule::KRule);
// SAFETY: KRule is repr(C), Copy, fully initialised plain data.
unsafe impl aya::Pod for PodRule {}

#[derive(Clone, Copy)]
#[repr(transparent)]
struct PodCidr(sentinel_common::wire::CidrEntry);
// SAFETY: CidrEntry is repr(C), Copy, plain data with no padding.
unsafe impl aya::Pod for PodCidr {}

#[derive(Clone, Copy)]
#[repr(transparent)]
struct PodPort(sentinel_common::wire::PortRange);
// SAFETY: PortRange is repr(C), Copy, with an explicit padding field.
unsafe impl aya::Pod for PodPort {}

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

/// Whether a restart on the pins has to mark itself (S5 §1.1). `exec_commit`
/// marks the recorded executable at exec, and withholds the mark from an
/// exec someone else can drive: traced, sharing its fs_struct, or under
/// seccomp. Marking itself then would hand that someone a trusted process,
/// so an unmarked restart is refused — except from overlayfs, where the
/// kernel's identity of the file never matches (spike row f) and the self-mark
/// is the only way to be trusted (a dev and VM limit; production `/usr` is
/// btrfs).
fn restart_needs_self_mark(marked_at_exec: bool, on_overlayfs: bool) -> Result<bool, KernelError> {
    if marked_at_exec {
        return Ok(false);
    }
    if on_overlayfs {
        return Ok(true);
    }
    ke(
        "this sentineld was not marked at exec: it is traced, shares its fs_struct, or runs \
        under seccomp, and a process someone else can drive does not take the kernel side",
    )
}

/// The start-up warning for an executable on overlayfs (S5 §1 spike row f).
pub fn trust_warning(on_overlayfs: bool) -> Option<String> {
    on_overlayfs.then(|| {
        "sentineld runs from overlayfs: the kernel's identity of a file there is not the one \
         statx reports, so no exec of it earns the trust mark; a restart is trusted only once \
         it marks itself, and a traced or seccomp-confined restart is not refused"
            .to_string()
    })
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

/// Whether the LSM half attached (spec §12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Full,
    /// Tracing works, LSM does not: no deny, no self-guard, no lockdown.
    Degraded,
}

pub struct RealKernel {
    bpf: aya::Ebpf,
    pub mode: Mode,
    pub attached: Vec<String>,
    /// Taken out of `bpf` so the drain thread can own it.
    pub ring: Option<aya::maps::RingBuf<aya::maps::MapData>>,
    /// True when this instance re-used a previous instance's pins and so did
    /// not attach anything itself (spec §8.1: a restart leaves no gap). Every
    /// map access then has to go through the pins, because the freshly loaded
    /// object's own maps are not the ones the attached programs read.
    pub reused_pins: bool,
    /// Set when this executable cannot earn its exec-time trust mark
    /// (overlayfs); shown at start and in Status.
    pub trust_warning: Option<String>,
    /// The single-instance lock on the pin directory, held for the
    /// daemon's lifetime.
    _instance_lock: std::os::fd::OwnedFd,
    /// Every pinned link, held for the daemon's lifetime: if a pin is
    /// removed or bpffs goes away, the programs stay attached while the
    /// daemon runs (S5 §1.2).
    links: Vec<aya::programs::links::FdLink>,
}

impl RealKernel {
    /// Load, configure, attach and pin. `enforce` and `selfguard` set the
    /// `CONFIG` flags; `guarded` seeds `GUARDED_DIRS` (spec §8.2).
    pub fn load(
        lockdown_after_ns: u64,
        enforce: bool,
        selfguard: bool,
        tables: &sentinel_rules::compile::Tables,
        guarded: &[PathBuf],
    ) -> Result<RealKernel, KernelError> {
        use aya::programs::{BtfTracePoint, FExit, Lsm};

        // The identity the kernel side trusts (S5 §1.1): this executable's
        // filesystem FileId, the same in every mount namespace.
        let exe = sentinel_sys::fileid::of_path(Path::new("/proc/self/exe"))
            .map_err(|e| KernelError(format!("cannot identify /proc/self/exe: {e}")))?;
        let on_overlayfs = sentinel_sys::fileid::on_overlayfs(Path::new("/proc/self/exe"))
            .map_err(|e| KernelError(format!("cannot statfs /proc/self/exe: {e}")))?;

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

        let reuse = pins_complete(Path::new(PIN_ROOT));
        // A trusted exec whose bpffs does not hold the live pins (a fresh
        // bpffs in a private mount namespace, or the pins removed) must not
        // load a second kernel side next to the live one (S5 §1.2).
        if !reuse {
            settle_kernel_sides(None)?;
        }

        let data = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/sentinel-ebpf"));
        // aya 0.16 refuses a task-storage map (TRUST) unless asked to keep
        // it as `Map::Unsupported` (S5 §1 spike, toolchain finding 1).
        let mut bpf = match aya::EbpfLoader::new().allow_unsupported_maps().load(data) {
            Ok(b) => b,
            Err(e) => return ke(format!("cannot load the eBPF object: {e}")),
        };
        let btf = match aya::Btf::from_sys_fs() {
            Ok(b) => b,
            Err(e) => return ke(format!("BTF is unavailable: {e}")),
        };

        for sub in ["maps", "links"] {
            if let Err(e) = std::fs::create_dir_all(Path::new(PIN_ROOT).join(sub)) {
                // The usual cause is no bpffs at all: a pin directory cannot
                // be created anywhere else, and the error alone does not say
                // so (spec §12 wants the reason, not just the errno).
                let hint = if std::fs::metadata("/sys/fs/bpf").is_err() {
                    " (is bpffs mounted on /sys/fs/bpf?)"
                } else {
                    ""
                };
                return ke(format!("cannot create {PIN_ROOT}/{sub}: {e}{hint}"));
            }
        }

        // A complete pin set means the previous instance is still attached.
        // Re-open its maps rather than attaching again, so a restart leaves no
        // window in which nothing is observing (spec §8.1). Only `memfd` is
        // attached here, because a perf-event link cannot be pinned.
        if reuse {
            eprintln!("sentineld: reusing the pinned kernel side under {PIN_ROOT}");
            // The pins must be the live kernel side, not a forged set in a
            // bpffs of this process's own (S5 §1.2). The first BPF_OBJ_GET:
            // an untrusted process is refused it here.
            let pinned_guard = aya::maps::MapInfo::from_pin(map_pin_path("GUARDED_BPF"))
                .map_err(|e| KernelError(format!("pinned GUARDED_BPF: {}", chain(&e))))?
                .id();
            settle_kernel_sides(Some(pinned_guard))?;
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
            // Before anything else touches a shared map, this process's own
            // mark included: a second instance stops here.
            let lock = instance_lock(Path::new(PIN_ROOT))?;
            // Exec commit marked this process, unless the exec was one
            // someone else can drive (or overlayfs hides its identity).
            let trust = aya::maps::MapData::from_pin(map_pin_path("TRUST"))
                .map_err(|e| KernelError(format!("pinned TRUST: {}", chain(&e))))?;
            let marked_at_exec = {
                use std::os::fd::AsFd;
                sentinel_sys::bpfsys::task_storage_get(trust.fd().as_fd(), std::process::id())
                    .map_err(|e| KernelError(format!("pinned TRUST: {e}")))?
                    .is_some_and(|m| m & sentinel_common::wire::MARK_DAEMON != 0)
            };
            if restart_needs_self_mark(marked_at_exec, on_overlayfs)? {
                mark_self(&trust)?;
            }
            let mut links = Vec::with_capacity(PINNED_LINKS.len());
            for name in PINNED_LINKS {
                let l = aya::programs::links::PinnedLink::from_pin(link_pin_path(name))
                    .map_err(|e| KernelError(format!("pinned link {name}: {}", chain(&e))))?;
                links.push(aya::programs::links::FdLink::from(l));
            }
            let ring = aya::maps::RingBuf::try_from(pinned_map("EVENTS")?)
                .map_err(|e| KernelError(format!("pinned EVENTS: {e}")))?;
            let mut k = RealKernel {
                bpf,
                mode: Mode::Full,
                attached: PINNED_LINKS.iter().map(|p| (*p).to_string()).collect(),
                ring: Some(ring),
                reused_pins: true,
                trust_warning: trust_warning(on_overlayfs),
                _instance_lock: lock,
                links,
            };
            k.config(cfg)?;
            k.swap_rules(tables)?;
            k.seed_guarded(guarded)?;
            k.attach_memfd()?;
            k.guard_own_objects()?;
            return Ok(k);
        }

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

        // 1. CONFIG, before attaching anything.
        set_array(&mut bpf, "CONFIG", 0, PodConfig(cfg))?;

        // 2. Rules and lookup tables.
        write_tables(&mut bpf, tables)?;

        // 3. Guarded directories (the alert store and the pin directory).
        seed_guarded_dirs(&mut bpf, guarded)?;

        // 4. Pin every map, before EVENTS is taken for the drain thread: a
        //    `RingBuf` has no pin of its own, only the `Map` it came from.
        pin_maps(&bpf)?;

        // 5. Attach. The tracing programs first: if LSM fails we still observe.
        let mut attached = Vec::new();
        let mut links = Vec::new();
        for (name, tp) in [
            ("fork", "sched_process_fork"),
            ("exit", "sched_process_exit"),
        ] {
            let prog: &mut BtfTracePoint =
                match bpf.program_mut(name).and_then(|p| p.try_into().ok()) {
                    Some(p) => p,
                    None => return ke(format!("program {name} missing")),
                };
            prog.load(tp, &btf)
                .map_err(|e| KernelError(format!("{name}: {e}")))?;
            let id = prog
                .attach()
                .map_err(|e| KernelError(format!("{name}: {e}")))?;
            let link = prog
                .take_link(id)
                .map_err(|e| KernelError(format!("{name}: {e}")))?;
            links.push(pin_link(link.into(), name)?);
            attached.push(name.to_string());
        }
        {
            let prog: &mut FExit = match bpf
                .program_mut("write_refused")
                .and_then(|p| p.try_into().ok())
            {
                Some(p) => p,
                None => return ke("program write_refused missing"),
            };
            prog.load("path_openat", &btf)
                .map_err(|e| KernelError(format!("write_refused: {e}")))?;
            let id = prog
                .attach()
                .map_err(|e| KernelError(format!("write_refused: {e}")))?;
            let link = prog
                .take_link(id)
                .map_err(|e| KernelError(format!("write_refused: {e}")))?;
            links.push(pin_link(link.into(), "write_refused")?);
            attached.push("write_refused".to_string());
        }
        attach_memfd_on(&mut bpf)?;
        attached.push("memfd".to_string());

        // The ring is taken before the bpf self-guard attaches, exactly as the
        // reference loader does.
        let ring = aya::maps::RingBuf::try_from(
            bpf.take_map("EVENTS")
                .ok_or_else(|| KernelError("EVENTS missing".to_string()))?,
        )
        .map_err(|e| KernelError(format!("EVENTS: {e}")))?;

        let mut mode = Mode::Full;
        for (name, hook) in LSM_PROGRAMS {
            let Some(prog) = bpf.program_mut(name) else {
                return ke(format!("program {name} missing"));
            };
            let prog: &mut Lsm = match prog.try_into() {
                Ok(p) => p,
                Err(e) => return ke(format!("{name} is not an LSM program: {e}")),
            };
            let one = prog
                .load(hook, &btf)
                .map_err(|e| e.to_string())
                .and_then(|()| prog.attach().map_err(|e| e.to_string()));
            match one {
                Ok(id) => {
                    let link = prog
                        .take_link(id)
                        .map_err(|e| KernelError(format!("{name}: {e}")))?;
                    links.push(pin_link(link.into(), name)?);
                    attached.push(name.to_string());
                }
                Err(e) => {
                    // Spec §12: tracing works, LSM does not — observe only.
                    eprintln!("sentineld: LSM {name} ({hook}) did not attach: {e}");
                    mode = Mode::Degraded;
                    break;
                }
            }
        }

        let mut k = RealKernel {
            bpf,
            mode,
            attached,
            ring: Some(ring),
            reused_pins: false,
            trust_warning: trust_warning(on_overlayfs),
            _instance_lock: lock,
            links,
        };
        k.guard_own_objects()?;
        Ok(k)
    }

    /// Attach `memfd`, the one program whose link cannot be pinned.
    fn attach_memfd(&mut self) -> Result<(), KernelError> {
        attach_memfd_on(&mut self.bpf)
    }

    /// Write `CONFIG`: a restart may run with other flags than the instance
    /// whose pins it reuses.
    fn config(&mut self, cfg: sentinel_common::wire::KConfig) -> Result<(), KernelError> {
        if self.reused_pins {
            let mut m = pinned_array::<PodConfig>("CONFIG")?;
            return m
                .set(0, &PodConfig(cfg), 0)
                .map_err(|e| KernelError(format!("pinned CONFIG: {e}")));
        }
        set_array(&mut self.bpf, "CONFIG", 0, PodConfig(cfg))
    }

    fn seed_guarded(&mut self, guarded: &[PathBuf]) -> Result<(), KernelError> {
        if !self.reused_pins {
            return seed_guarded_dirs(&mut self.bpf, guarded);
        }
        // The pinned map outlives the previous daemon: drop its entries so
        // a directory that moved or was recreated does not stay guarded.
        let mut m = pinned_hash::<PodGuardKey, u8>("GUARDED_DIRS")?;
        reseed_guarded(&mut m, guarded)
    }

    /// Take the ring buffer for the drain thread.
    pub fn take_ring(&mut self) -> Option<aya::maps::RingBuf<aya::maps::MapData>> {
        self.ring.take()
    }

    /// Fill `GUARDED_BPF` with this instance's maps (every pin), the links it
    /// holds and their programs, the memfd program, and the mounts its pins
    /// hang on (S5 §1.2). What a previous instance left is dropped, after
    /// the new set is in. The ids are printed, so an operator (and the VM
    /// scenarios) can see what is guarded.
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
        let mounts = guarded_mounts()?;
        let keys = guard_keys(&maps, &progs, &links, &mounts)?;
        if self.reused_pins {
            let mut m = pinned_hash::<u64, u8>("GUARDED_BPF")?;
            reseed_bpf(&mut m, &keys)?;
        } else {
            let mut m = hash_map::<u64, u8>(&mut self.bpf, "GUARDED_BPF")?;
            reseed_bpf(&mut m, &keys)?;
        }
        let list = |v: &[u32]| v.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
        eprintln!(
            "sentineld: guarding BPF objects: maps {} programs {} links {} mounts {}",
            list(&maps),
            list(&progs),
            list(&links),
            list(&mounts)
        );
        Ok(())
    }
}

/// Pin every map so the kernel side outlives this process (spec §8.1).
/// Already-pinned paths are left alone.
fn pin_maps(bpf: &aya::Ebpf) -> Result<(), KernelError> {
    for name in MAP_NAMES {
        let path = map_pin_path(name);
        if path.exists() {
            continue;
        }
        if let Some(m) = bpf.map(name) {
            if let Err(e) = m.pin(&path) {
                return ke(format!("cannot pin map {name}: {e}"));
            }
        }
    }
    Ok(())
}

/// Load and attach the memfd tracepoint. Its link is a perf event, which has
/// no `FdLink`, so there is nothing to pin and a restart re-attaches it.
fn attach_memfd_on(bpf: &mut aya::Ebpf) -> Result<(), KernelError> {
    let prog: &mut aya::programs::TracePoint =
        match bpf.program_mut("memfd").and_then(|p| p.try_into().ok()) {
            Some(p) => p,
            None => return ke("program memfd missing"),
        };
    prog.load()
        .map_err(|e| KernelError(format!("memfd: {e}")))?;
    prog.attach("syscalls", "sys_enter_memfd_create")
        .map(|_| ())
        .map_err(|e| KernelError(format!("memfd: {e}")))
}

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

fn array<'a, T: aya::Pod>(
    bpf: &'a mut aya::Ebpf,
    name: &'static str,
) -> Result<aya::maps::Array<&'a mut aya::maps::MapData, T>, KernelError> {
    let m = bpf
        .map_mut(name)
        .ok_or_else(|| KernelError(format!("{name} missing")))?;
    aya::maps::Array::try_from(m).map_err(|e| KernelError(format!("{name}: {e}")))
}

/// One map re-opened from its pin. `Map::from_map_data` is aya's documented
/// route from a `MapData` obtained with `from_pin` to a typed handle.
fn pinned_map(name: &str) -> Result<aya::maps::Map, KernelError> {
    let data = aya::maps::MapData::from_pin(map_pin_path(name))
        .map_err(|e| KernelError(format!("pinned {name}: {}", chain(&e))))?;
    aya::maps::Map::from_map_data(data)
        .map_err(|e| KernelError(format!("pinned {name}: {}", chain(&e))))
}

/// An array map re-opened from its pin, for the restart path.
fn pinned_array<T: aya::Pod>(
    name: &'static str,
) -> Result<aya::maps::Array<aya::maps::MapData, T>, KernelError> {
    aya::maps::Array::try_from(pinned_map(name)?)
        .map_err(|e| KernelError(format!("pinned {name}: {e}")))
}

/// A hash map re-opened from its pin, for the restart path.
fn pinned_hash<K: aya::Pod, V: aya::Pod>(
    name: &'static str,
) -> Result<aya::maps::HashMap<aya::maps::MapData, K, V>, KernelError> {
    aya::maps::HashMap::try_from(pinned_map(name)?)
        .map_err(|e| KernelError(format!("pinned {name}: {e}")))
}

fn hash_map<'a, K: aya::Pod, V: aya::Pod>(
    bpf: &'a mut aya::Ebpf,
    name: &'static str,
) -> Result<aya::maps::HashMap<&'a mut aya::maps::MapData, K, V>, KernelError> {
    let m = bpf
        .map_mut(name)
        .ok_or_else(|| KernelError(format!("{name} missing")))?;
    aya::maps::HashMap::try_from(m).map_err(|e| KernelError(format!("{name}: {e}")))
}

fn set_array<T: aya::Pod>(
    bpf: &mut aya::Ebpf,
    name: &'static str,
    index: u32,
    value: T,
) -> Result<(), KernelError> {
    let mut a = array::<T>(bpf, name)?;
    a.set(index, &value, 0)
        .map_err(|e| KernelError(format!("{name}[{index}]: {e}")))
}

fn seed_guarded_dirs(bpf: &mut aya::Ebpf, guarded: &[PathBuf]) -> Result<(), KernelError> {
    let mut m = hash_map::<PodGuardKey, u8>(bpf, "GUARDED_DIRS")?;
    reseed_guarded(&mut m, guarded)
}

/// `GuardKey` of a directory as `statx` reports it: the id of the mount that
/// holds it (the `mnt_id` of `/proc/self/mountinfo`, which is also what the
/// kernel programs read) and its inode number on that mount.
pub fn guard_key_of(path: &Path) -> Result<sentinel_common::wire::GuardKey, KernelError> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| KernelError(format!("{}: path contains NUL", path.display())))?;
    // SAFETY: statx writes into `sx`, which is a plain zeroed C struct.
    let mut sx: libc::statx = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::statx(
            libc::AT_FDCWD,
            c.as_ptr(),
            0,
            libc::STATX_INO | libc::STATX_MNT_ID,
            &mut sx,
        )
    };
    if rc != 0 {
        return ke(format!(
            "statx {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    sentinel_common::wire::GuardKey::from_statx(sx.stx_mask, sx.stx_mnt_id, sx.stx_ino).ok_or_else(
        || {
            KernelError(format!(
                "statx {}: no mount id (kernel too old?)",
                path.display()
            ))
        },
    )
}

/// Replace the contents of `GUARDED_DIRS` with the keys of `guarded`. Each
/// directory is created if missing: an unguarded alert store on the first boot
/// (the store opens it only after the kernel side is loaded) is exactly the gap
/// the self-guard exists to close.
fn reseed_guarded<T: std::borrow::BorrowMut<aya::maps::MapData>>(
    m: &mut aya::maps::HashMap<T, PodGuardKey, u8>,
    guarded: &[PathBuf],
) -> Result<(), KernelError> {
    let stale: Vec<PodGuardKey> = m.keys().filter_map(Result::ok).collect();
    for k in stale {
        m.remove(&k)
            .map_err(|e| KernelError(format!("GUARDED_DIRS: clear: {e}")))?;
    }
    for p in guarded {
        if let Err(e) = std::fs::create_dir_all(p) {
            eprintln!("sentineld: cannot create guarded dir {}: {e}", p.display());
            continue;
        }
        match guard_key_of(p) {
            Ok(k) => m
                .insert(&PodGuardKey(k), &1u8, 0)
                .map_err(|e| KernelError(format!("GUARDED_DIRS: {}: {e}", p.display())))?,
            Err(e) => eprintln!("sentineld: not guarding {}: {e}", p.display()),
        }
    }
    Ok(())
}

/// `GUARDED_BPF` keys for Sentinel's maps, programs and links and the mounts
/// its pins hang on (S5 §1.2), sorted and without duplicates; an error when
/// they would not fit.
pub fn guard_keys(
    maps: &[u32],
    progs: &[u32],
    links: &[u32],
    mounts: &[u32],
) -> Result<Vec<u64>, KernelError> {
    use sentinel_common::wire::{
        bpf_guard_key, BPF_KIND_LINK, BPF_KIND_MAP, BPF_KIND_MOUNT, BPF_KIND_PROG, MAX_GUARDED_BPF,
    };
    let mut keys: Vec<u64> = maps
        .iter()
        .map(|&i| bpf_guard_key(BPF_KIND_MAP, i))
        .chain(progs.iter().map(|&i| bpf_guard_key(BPF_KIND_PROG, i)))
        .chain(links.iter().map(|&i| bpf_guard_key(BPF_KIND_LINK, i)))
        .chain(mounts.iter().map(|&i| bpf_guard_key(BPF_KIND_MOUNT, i)))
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

/// The keys of `existing` that `keys` (sorted) no longer holds.
fn stale_keys(existing: &[u64], keys: &[u64]) -> Vec<u64> {
    existing
        .iter()
        .copied()
        .filter(|k| keys.binary_search(k).is_err())
        .collect()
}

/// Make the contents of `GUARDED_BPF` exactly `keys`: the new keys go in
/// first and the stale ones come out after, so an object both sets guard is
/// never unguarded in between.
fn reseed_bpf<T: std::borrow::BorrowMut<aya::maps::MapData>>(
    m: &mut aya::maps::HashMap<T, u64, u8>,
    keys: &[u64],
) -> Result<(), KernelError> {
    for k in keys {
        m.insert(k, &1u8, 0)
            .map_err(|e| KernelError(format!("GUARDED_BPF: {}", chain(&e))))?;
    }
    let existing: Vec<u64> = m.keys().filter_map(Result::ok).collect();
    for k in stale_keys(&existing, keys) {
        m.remove(&k)
            .map_err(|e| KernelError(format!("GUARDED_BPF: clear: {}", chain(&e))))?;
    }
    Ok(())
}

/// `id` and the mounts above it, from a `/proc/<pid>/mountinfo` body: each
/// line's first two fields are the mount's id and its parent's. The walk
/// stops at a parent the body does not list (the namespace's root hangs on
/// a mount outside it).
pub fn mount_chain(mountinfo: &str, id: u32) -> Vec<u32> {
    let parent: std::collections::HashMap<u32, u32> = mountinfo
        .lines()
        .filter_map(|l| {
            let mut f = l.split(' ');
            Some((f.next()?.parse().ok()?, f.next()?.parse().ok()?))
        })
        .collect();
    let mut chain = vec![id];
    let mut cur = id;
    while let Some(&p) = parent.get(&cur) {
        if !parent.contains_key(&p) || chain.contains(&p) {
            break;
        }
        chain.push(p);
        cur = p;
    }
    chain
}

/// The mounts whose unmount would take the pins with them (S5 §1.2): the
/// bpffs mount `PIN_ROOT` is on and every mount above it, in this process's
/// mount namespace. A lazy unmount of an ancestor detaches the bpffs without
/// `sb_umount` ever seeing it.
fn guarded_mounts() -> Result<Vec<u32>, KernelError> {
    let id = sentinel_sys::fileid::mount_id_of(Path::new(PIN_ROOT))
        .map_err(|e| KernelError(format!("statx {PIN_ROOT}: {e}")))?;
    let info = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| KernelError(format!("mountinfo: {e}")))?;
    Ok(mount_chain(&info, id))
}

/// Whether this start may go on, given every live Sentinel kernel side on
/// the host (`live`: the map ids of each `GUARDED_BPF` that holds objects)
/// and, on a restart, the id of the `GUARDED_BPF` it found pinned (S5 §1.2).
/// A first start needs none live: the trusted binary exec'd over a fresh
/// bpffs (a private mount namespace) would otherwise load a second kernel
/// side next to the live one. A restart needs its pins to be the live side:
/// a forged pin set would otherwise feed a trusted process its maps.
pub fn check_kernel_sides(live: &[u32], pinned: Option<u32>) -> Result<(), KernelError> {
    let list = |v: &[u32]| v.iter().map(u32::to_string).collect::<Vec<_>>().join(", ");
    match pinned {
        None if live.is_empty() => Ok(()),
        None => ke(format!(
            "a Sentinel kernel side is already loaded (GUARDED_BPF map {}), and {PIN_ROOT} \
             does not hold its pins (a bpffs of another mount namespace, or the pins were \
             removed): refusing to load a second one",
            list(live)
        )),
        Some(p) if live.iter().all(|&l| l == p) => Ok(()),
        Some(p) => {
            let others: Vec<u32> = live.iter().copied().filter(|&l| l != p).collect();
            ke(format!(
                "the pin set under {PIN_ROOT} (GUARDED_BPF map {p}) is not the live kernel \
                 side (GUARDED_BPF map {}): refusing to drive it",
                list(&others)
            ))
        }
    }
}

/// The map ids of every `GUARDED_BPF` on the host that holds objects: one
/// per live Sentinel kernel side. A map this process may not open (the
/// guard refuses an untrusted caller) is skipped; such a process cannot
/// load or drive a kernel side anyway.
fn live_guard_maps() -> Vec<u32> {
    use sentinel_common::wire::MAX_GUARDED_BPF;
    let mut live = Vec::new();
    for info in aya::maps::loaded_maps().flatten() {
        if info.name_as_str() != Some("GUARDED_BPF")
            || !matches!(info.map_type(), Ok(aya::maps::MapType::Hash))
            || info.key_size() != 8
            || info.value_size() != 1
            || info.max_entries() as usize != MAX_GUARDED_BPF
        {
            continue;
        }
        let Ok(data) = aya::maps::MapData::from_id(info.id()) else {
            continue;
        };
        let Ok(map) = aya::maps::Map::from_map_data(data) else {
            continue;
        };
        let Ok(m) = aya::maps::HashMap::<_, u64, u8>::try_from(map) else {
            continue;
        };
        if m.keys().any(|k| k.is_ok()) {
            live.push(info.id());
        }
    }
    live
}

/// `check_kernel_sides` against the host, for up to two seconds: a kernel
/// side whose daemon died and whose pins are gone is freed only after an RCU
/// grace period and a workqueue pass.
fn settle_kernel_sides(pinned: Option<u32>) -> Result<(), KernelError> {
    const TRIES: u32 = 20;
    for attempt in 1..=TRIES {
        match check_kernel_sides(&live_guard_maps(), pinned) {
            Ok(()) => return Ok(()),
            Err(e) if attempt == TRIES => return Err(e),
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(100)),
        }
    }
    Ok(())
}

/// mnt_id of the mount holding `/usr/bin` (longest matching mount point).
/// Copied from the reference loader; lockdown allows exec only from here.
fn usr_mnt_id() -> Result<u32, KernelError> {
    let info = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| KernelError(format!("mountinfo: {e}")))?;
    let target = "/usr/bin";
    let mut best: Option<(usize, u32)> = None;
    for line in info.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 5 {
            continue;
        }
        let mp = f[4];
        let is_prefix = mp == "/"
            || target == mp
            || (target.starts_with(mp) && target.as_bytes().get(mp.len()) == Some(&b'/'));
        if is_prefix && best.is_none_or(|(l, _)| mp.len() >= l) {
            if let Ok(id) = f[0].parse() {
                best = Some((mp.len(), id));
            }
        }
    }
    best.map(|(_, id)| id)
        .ok_or_else(|| KernelError("no mount found for /usr".to_string()))
}

/// The swap's map writes against the loaded object.
struct BpfSink<'a>(&'a mut aya::Ebpf);

fn map_err(name: &str, i: impl std::fmt::Display, e: impl std::fmt::Display) -> KernelError {
    KernelError(format!("{name}[{i}]: {e}"))
}

impl TableSink for BpfSink<'_> {
    fn set_rule_count(&mut self, n: u32) -> Result<(), KernelError> {
        set_array(self.0, "RULE_COUNT", 0, n)
    }
    fn set_rule(&mut self, i: u32, r: &KRule) -> Result<(), KernelError> {
        set_array(self.0, "RULES", i, PodRule(*r))
    }
    fn mount_keys(&mut self) -> Result<Vec<u64>, KernelError> {
        let m = hash_map::<u64, u32>(self.0, "MOUNTS")?;
        Ok(m.keys().filter_map(Result::ok).collect())
    }
    fn mount_set(&mut self, id: u64, bits: u32) -> Result<(), KernelError> {
        let mut m = hash_map::<u64, u32>(self.0, "MOUNTS")?;
        m.insert(&id, &bits, 0)
            .map_err(|e| map_err("MOUNTS", id, e))
    }
    fn mount_del(&mut self, id: u64) -> Result<(), KernelError> {
        let mut m = hash_map::<u64, u32>(self.0, "MOUNTS")?;
        m.remove(&id).map_err(|e| map_err("MOUNTS", id, e))
    }
    fn set_cidr(&mut self, i: u32, e: &CidrEntry) -> Result<(), KernelError> {
        set_array(self.0, "CIDRS", i, PodCidr(*e))
    }
    fn set_port(&mut self, i: u32, p: &PortRange) -> Result<(), KernelError> {
        set_array(self.0, "PORTS", i, PodPort(*p))
    }
    fn set_uid(&mut self, i: u32, v: u32) -> Result<(), KernelError> {
        set_array(self.0, "UID_LITERALS", i, v)
    }
}

/// The same writes against the pinned maps, for a restart that reused the
/// pins: the loaded object's own maps are not the ones the attached programs
/// read. Every map is opened up front, so a missing pin fails before any write.
struct PinnedSink {
    count: aya::maps::Array<aya::maps::MapData, u32>,
    rules: aya::maps::Array<aya::maps::MapData, PodRule>,
    mounts: aya::maps::HashMap<aya::maps::MapData, u64, u32>,
    cidrs: aya::maps::Array<aya::maps::MapData, PodCidr>,
    ports: aya::maps::Array<aya::maps::MapData, PodPort>,
    uids: aya::maps::Array<aya::maps::MapData, u32>,
}

impl PinnedSink {
    fn open() -> Result<PinnedSink, KernelError> {
        Ok(PinnedSink {
            count: pinned_array("RULE_COUNT")?,
            rules: pinned_array("RULES")?,
            mounts: pinned_hash("MOUNTS")?,
            cidrs: pinned_array("CIDRS")?,
            ports: pinned_array("PORTS")?,
            uids: pinned_array("UID_LITERALS")?,
        })
    }
}

impl TableSink for PinnedSink {
    fn set_rule_count(&mut self, n: u32) -> Result<(), KernelError> {
        self.count
            .set(0, &n, 0)
            .map_err(|e| map_err("RULE_COUNT", 0, e))
    }
    fn set_rule(&mut self, i: u32, r: &KRule) -> Result<(), KernelError> {
        self.rules
            .set(i, &PodRule(*r), 0)
            .map_err(|e| map_err("RULES", i, e))
    }
    fn mount_keys(&mut self) -> Result<Vec<u64>, KernelError> {
        Ok(self.mounts.keys().filter_map(Result::ok).collect())
    }
    fn mount_set(&mut self, id: u64, bits: u32) -> Result<(), KernelError> {
        self.mounts
            .insert(&id, &bits, 0)
            .map_err(|e| map_err("MOUNTS", id, e))
    }
    fn mount_del(&mut self, id: u64) -> Result<(), KernelError> {
        self.mounts
            .remove(&id)
            .map_err(|e| map_err("MOUNTS", id, e))
    }
    fn set_cidr(&mut self, i: u32, e: &CidrEntry) -> Result<(), KernelError> {
        self.cidrs
            .set(i, &PodCidr(*e), 0)
            .map_err(|e| map_err("CIDRS", i, e))
    }
    fn set_port(&mut self, i: u32, p: &PortRange) -> Result<(), KernelError> {
        self.ports
            .set(i, &PodPort(*p), 0)
            .map_err(|e| map_err("PORTS", i, e))
    }
    fn set_uid(&mut self, i: u32, v: u32) -> Result<(), KernelError> {
        self.uids
            .set(i, &v, 0)
            .map_err(|e| map_err("UID_LITERALS", i, e))
    }
}

/// `mount_id_for`, warning about an `exe_on` path that is not a mount point.
fn resolve_mount(path: &str) -> Option<u64> {
    let id = mount_id_for(path);
    if id.is_none() {
        eprintln!("sentineld: exe_on path {path} is not a mount point; rules on it cannot match");
    }
    id
}

fn write_tables(
    bpf: &mut aya::Ebpf,
    t: &sentinel_rules::compile::Tables,
) -> Result<(), KernelError> {
    apply_tables(&mut BpfSink(bpf), t, resolve_mount)
}

fn write_tables_pinned(t: &sentinel_rules::compile::Tables) -> Result<(), KernelError> {
    apply_tables(&mut PinnedSink::open()?, t, resolve_mount)
}

/// mnt_id of the mount whose mount point is exactly `path` (`exe_on` needs an
/// exact match; longest-prefix would map everything to `/`, §17.7).
fn mount_id_for(path: &str) -> Option<u64> {
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.into());
    let canon = canon.to_string_lossy().into_owned();
    let info = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    let mut found = None;
    for line in info.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        if f.len() < 5 {
            continue;
        }
        if f[4].replace("\\040", " ") == canon {
            found = f[0].parse::<u64>().ok();
        }
    }
    found
}

fn monotonic_ns_now() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is a valid out-pointer; CLOCK_MONOTONIC matches bpf_ktime_get_ns.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

impl Kernel for RealKernel {
    fn monotonic_ns(&self) -> u64 {
        monotonic_ns_now()
    }

    fn wall_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    fn heartbeat(&mut self, ns: u64) -> Result<(), KernelError> {
        if self.reused_pins {
            let mut a = pinned_array::<u64>("HEARTBEAT")?;
            return a
                .set(0, &ns, 0)
                .map_err(|e| KernelError(format!("pinned HEARTBEAT: {e}")));
        }
        set_array(&mut self.bpf, "HEARTBEAT", 0, ns)
    }

    fn heartbeat_value(&self) -> Result<u64, KernelError> {
        if self.reused_pins {
            let a = pinned_array::<u64>("HEARTBEAT")?;
            return a
                .get(&0, 0)
                .map_err(|e| KernelError(format!("pinned HEARTBEAT: {e}")));
        }
        let m = self
            .bpf
            .map("HEARTBEAT")
            .ok_or_else(|| KernelError("HEARTBEAT missing".to_string()))?;
        let a = aya::maps::Array::<_, u64>::try_from(m)
            .map_err(|e| KernelError(format!("HEARTBEAT: {e}")))?;
        a.get(&0, 0)
            .map_err(|e| KernelError(format!("HEARTBEAT: {e}")))
    }

    fn drops(&self) -> Result<u64, KernelError> {
        let per_cpu = if self.reused_pins {
            let a = aya::maps::PerCpuArray::<_, u64>::try_from(pinned_map("DROPS")?)
                .map_err(|e| KernelError(format!("pinned DROPS: {e}")))?;
            a.get(&0, 0)
                .map_err(|e| KernelError(format!("DROPS: {e}")))?
        } else {
            let m = self
                .bpf
                .map("DROPS")
                .ok_or_else(|| KernelError("DROPS missing".to_string()))?;
            let a = aya::maps::PerCpuArray::<_, u64>::try_from(m)
                .map_err(|e| KernelError(format!("DROPS: {e}")))?;
            a.get(&0, 0)
                .map_err(|e| KernelError(format!("DROPS: {e}")))?
        };
        Ok(per_cpu.iter().sum())
    }

    fn lockdown_counts(&self) -> Result<[u64; NHOOKS], KernelError> {
        let mut out = [0u64; NHOOKS];
        if self.reused_pins {
            let a = pinned_array::<u64>("LOCKDOWN_COUNTS")?;
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = a.get(&(i as u32), 0).unwrap_or(0);
            }
            return Ok(out);
        }
        let m = self
            .bpf
            .map("LOCKDOWN_COUNTS")
            .ok_or_else(|| KernelError("LOCKDOWN_COUNTS missing".to_string()))?;
        let a = aya::maps::Array::<_, u64>::try_from(m)
            .map_err(|e| KernelError(format!("LOCKDOWN_COUNTS: {e}")))?;
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = a.get(&(i as u32), 0).unwrap_or(0);
        }
        Ok(out)
    }

    fn swap_rules(&mut self, tables: &sentinel_rules::compile::Tables) -> Result<(), KernelError> {
        if self.reused_pins {
            return write_tables_pinned(tables);
        }
        write_tables(&mut self.bpf, tables)
    }

    fn quarantine_add(&mut self, cgroup_id: u64) -> Result<(), KernelError> {
        if self.reused_pins {
            let mut m = pinned_hash::<u64, u8>("QUARANTINE")?;
            return m
                .insert(&cgroup_id, &1u8, 0)
                .map_err(|e| KernelError(format!("QUARANTINE insert: {e}")));
        }
        let mut m = hash_map::<u64, u8>(&mut self.bpf, "QUARANTINE")?;
        m.insert(&cgroup_id, &1u8, 0)
            .map_err(|e| KernelError(format!("QUARANTINE insert: {e}")))
    }

    fn quarantine_remove(&mut self, cgroup_id: u64) -> Result<(), KernelError> {
        if self.reused_pins {
            let mut m = pinned_hash::<u64, u8>("QUARANTINE")?;
            return m
                .remove(&cgroup_id)
                .map_err(|e| KernelError(format!("QUARANTINE remove: {e}")));
        }
        let mut m = hash_map::<u64, u8>(&mut self.bpf, "QUARANTINE")?;
        m.remove(&cgroup_id)
            .map_err(|e| KernelError(format!("QUARANTINE remove: {e}")))
    }

    fn cgroup_create(&mut self, path: &str) -> Result<u64, KernelError> {
        use std::os::unix::fs::MetadataExt;
        if let Err(e) = std::fs::create_dir_all(path) {
            return ke(format!("cgroup_create {path}: {e}"));
        }
        std::fs::metadata(path)
            .map(|m| m.ino())
            .map_err(|e| KernelError(format!("cgroup_create {path}: {e}")))
    }

    fn cgroup_remove(&mut self, path: &str) -> Result<(), KernelError> {
        std::fs::remove_dir(path).map_err(|e| KernelError(format!("cgroup_remove {path}: {e}")))
    }

    fn cgroup_attach(&mut self, path: &str, pid: u32) -> Result<(), KernelError> {
        std::fs::write(format!("{path}/cgroup.procs"), pid.to_string())
            .map_err(|e| KernelError(format!("cgroup_attach {path} {pid}: {e}")))
    }

    fn cgroup_freeze(&mut self, path: &str, on: bool) -> Result<(), KernelError> {
        std::fs::write(format!("{path}/cgroup.freeze"), if on { "1" } else { "0" })
            .map_err(|e| KernelError(format!("cgroup_freeze {path}: {e}")))
    }

    fn cgroup_kill(&mut self, path: &str) -> Result<(), KernelError> {
        std::fs::write(format!("{path}/cgroup.kill"), "1")
            .map_err(|e| KernelError(format!("cgroup_kill {path}: {e}")))
    }

    fn cgroup_of(&self, pid: u32) -> Result<String, KernelError> {
        let body = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .map_err(|e| KernelError(format!("cgroup_of {pid}: {e}")))?;
        Ok(format!("/sys/fs/cgroup{}", cgroup_rel(&body)))
    }

    fn destroy_sockets(&mut self, pids: &[u32]) -> Result<usize, KernelError> {
        crate::sockdestroy::destroy_for_pids(pids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_paths_live_under_the_sentinel_directory() {
        assert_eq!(
            map_pin_path("EVENTS"),
            std::path::Path::new("/sys/fs/bpf/aios-sentinel/maps/EVENTS")
        );
        assert_eq!(
            link_pin_path("exec"),
            std::path::Path::new("/sys/fs/bpf/aios-sentinel/links/exec")
        );
    }

    #[test]
    fn the_pin_set_is_complete_only_with_every_map_and_link() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("maps")).unwrap();
        std::fs::create_dir_all(dir.path().join("links")).unwrap();
        assert!(
            !pins_complete(dir.path()),
            "an empty directory is not a pin set"
        );
        for m in MAP_NAMES {
            std::fs::write(dir.path().join("maps").join(m), b"").unwrap();
        }
        assert!(!pins_complete(dir.path()), "maps alone are not enough");
        for (prog, _) in LSM_PROGRAMS {
            std::fs::write(dir.path().join("links").join(prog), b"").unwrap();
        }
        for p in OTHER_PROGRAMS {
            std::fs::write(dir.path().join("links").join(p), b"").unwrap();
        }
        assert!(pins_complete(dir.path()));
    }

    #[test]
    fn guard_key_uses_the_statx_inode_and_a_mount_id() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let k = guard_key_of(dir.path()).unwrap();
        assert_eq!(k.ino, std::fs::metadata(dir.path()).unwrap().ino());
        assert_eq!(k._pad, 0);
        // The mount id is the one /proc/self/mountinfo lists for the mount
        // that holds the directory: a different mount, a different key.
        let proc = guard_key_of(Path::new("/proc")).unwrap();
        let root = guard_key_of(Path::new("/")).unwrap();
        assert_ne!(proc.mnt_id, root.mnt_id);
        let info = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        assert!(info
            .lines()
            .any(|l| l.split_whitespace().next() == Some(&proc.mnt_id.to_string())));
    }

    #[test]
    fn guard_key_of_a_missing_path_is_an_error() {
        assert!(guard_key_of(Path::new("/nonexistent/sentinel-guard")).is_err());
    }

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
        assert_eq!(by_prog["guard_sigio"], "file_send_sigiotask");
        assert_eq!(by_prog["guard_rlimit"], "task_setrlimit");
        assert_eq!(LSM_PROGRAMS.len(), 25);
    }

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
        assert!(PINNED_LINKS.contains(&"guard_sigio"));
        assert!(PINNED_LINKS.contains(&"guard_rlimit"));
        assert_eq!(MAP_NAMES.len(), 16);
        assert_eq!(PINNED_LINKS.len(), 28);
    }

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
        let k = guard_keys(&[3, 4], &[10, 10], &[3], &[3]).unwrap();
        // prog 10 once; map 3, link 3 and mount 3 are different objects.
        assert_eq!(k.len(), 5);
        assert!(k.windows(2).all(|w| w[0] < w[1]), "sorted, no duplicates");
    }

    #[test]
    fn more_objects_than_guarded_bpf_holds_is_an_error() {
        let maps: Vec<u32> = (0..300).collect();
        assert!(guard_keys(&maps, &[], &[], &[]).is_err());
    }

    #[test]
    fn a_reseed_drops_only_what_is_no_longer_guarded() {
        // New keys go in before stale ones come out: an object guarded by
        // both the old and the new set is never unguarded in between.
        assert_eq!(stale_keys(&[1, 2, 3], &[2, 3, 4]), vec![1]);
        assert!(stale_keys(&[], &[1]).is_empty());
        assert_eq!(stale_keys(&[5], &[]), vec![5]);
    }

    const MOUNTINFO: &str = "\
22 1 0:21 / / rw,relatime shared:1 - btrfs /dev/nvme0n1p2 rw
23 22 0:22 / /sys rw,nosuid shared:2 - sysfs sysfs rw
24 23 0:23 / /sys/fs/bpf rw,nosuid shared:3 - bpf bpf rw,mode=700
25 23 0:24 / /sys/fs/cgroup rw,nosuid shared:4 - cgroup2 cgroup2 rw
26 22 0:25 / /tmp rw shared:5 - tmpfs tmpfs rw
";

    #[test]
    fn the_guarded_mounts_are_the_pins_mount_and_every_mount_above_it() {
        assert_eq!(mount_chain(MOUNTINFO, 24), vec![24, 23, 22]);
        assert_eq!(mount_chain(MOUNTINFO, 22), vec![22]);
        // A mount mountinfo does not list (another namespace's) is not followed.
        assert_eq!(mount_chain(MOUNTINFO, 99), vec![99]);
    }

    #[test]
    fn a_parent_loop_in_mountinfo_ends() {
        let looped = "5 6 0:1 / /a rw - tmpfs t rw\n6 5 0:2 / /b rw - tmpfs t rw\n";
        assert_eq!(mount_chain(looped, 5), vec![5, 6]);
    }

    #[test]
    fn a_first_start_is_refused_while_a_kernel_side_is_live() {
        assert!(check_kernel_sides(&[], None).is_ok());
        let err = check_kernel_sides(&[7], None).unwrap_err();
        assert!(err.0.contains("is already loaded"), "{}", err.0);
    }

    #[test]
    fn a_restart_drives_only_the_live_kernel_side() {
        assert!(check_kernel_sides(&[7], Some(7)).is_ok());
        // The previous instance died before it filled GUARDED_BPF.
        assert!(check_kernel_sides(&[], Some(7)).is_ok());
        // Forged pins, or the live side and a second one.
        for live in [&[7][..], &[7, 9][..]] {
            let err = check_kernel_sides(live, Some(9)).unwrap_err();
            assert!(err.0.contains("is not the live kernel side"), "{}", err.0);
        }
    }

    #[test]
    fn an_error_names_its_causes() {
        let e = std::io::Error::other("outer");
        assert_eq!(chain(&e), "outer");
        let aya_like = aya::maps::MapError::SyscallError(aya::sys::SyscallError {
            call: "BPF_OBJ_GET",
            io_error: std::io::Error::from_raw_os_error(libc::EPERM),
        });
        let s = chain(&aya_like);
        assert!(s.contains("Operation not permitted"), "{s}");
    }

    #[test]
    fn a_restart_is_trusted_only_by_its_exec_mark() {
        // Marked at exec: nothing to add.
        assert!(!restart_needs_self_mark(true, false).unwrap());
        assert!(!restart_needs_self_mark(true, true).unwrap());
        // Unmarked on overlayfs: the documented limit, it marks itself.
        assert!(restart_needs_self_mark(false, true).unwrap());
        // Unmarked anywhere else: the exec was traced, shared its fs_struct
        // or ran under seccomp, and marking itself would undo the refusal.
        let err = restart_needs_self_mark(false, false).unwrap_err();
        assert!(err.0.contains("not marked at exec"), "{}", err.0);
    }

    #[test]
    fn only_an_overlayfs_executable_gets_a_trust_warning() {
        assert!(trust_warning(false).is_none());
        let w = trust_warning(true).unwrap();
        assert!(w.contains("overlayfs"), "{w}");
    }

    #[test]
    fn a_second_instance_cannot_take_the_kernel_side() {
        let d = tempfile::tempdir().unwrap();
        let first = instance_lock(d.path()).unwrap();
        let err = instance_lock(d.path()).unwrap_err();
        assert!(err.0.contains("another sentineld"), "{}", err.0);
        drop(first);
        assert!(
            instance_lock(d.path()).is_ok(),
            "the lock goes with its holder"
        );
    }

    #[test]
    fn the_bpf_self_guard_is_attached_last() {
        assert_eq!(
            LSM_PROGRAMS.last().map(|(p, _)| *p),
            Some("bpf"),
            "attaching it earlier would make the loader observe its own setup calls"
        );
    }

    #[test]
    fn the_cgroup_path_of_a_pid_is_read_from_proc_cgroup() {
        assert_eq!(
            cgroup_rel("0::/user.slice/user-1000.slice/session-2.scope\n"),
            "/user.slice/user-1000.slice/session-2.scope"
        );
        assert_eq!(cgroup_rel("0::/\n"), "/");
        assert_eq!(cgroup_rel(""), "/");
    }
}
