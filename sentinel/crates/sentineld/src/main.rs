//! The `sentineld` binary: configuration, threads and the §12 exit paths.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use clap::Parser;

use sentinel_common::wire::{CFG_ENFORCE, CFG_SELFGUARD};
use sentinel_rules::builtin::Builtin;
use sentineld::alert::Store;
use sentineld::daemon::Daemon;
use sentineld::engine::{find_journald, Policy, RuleSet};
use sentineld::eprintln;
use sentineld::kernel::Kernel;
use sentineld::loader::{Mode, RealKernel};
use sentineld::proc::RealProc;
use sentineld::report::SystemSink;
use sentineld::resolve::HomeBinds;
use sentineld::status::{self, Health};

/// How often the heartbeat is refreshed (spec §8.3 asks for every second; the
/// reference loader uses 500 ms, which leaves margin under a 2 s minimum),
/// and the Status snapshot with it.
const HEARTBEAT_INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);

#[derive(Parser)]
#[command(about = "AIOS Sentinel daemon")]
struct Cli {
    /// The rendered `[sentinel]` section.
    #[arg(long, default_value = "/etc/aios/sentinel/sentinel.toml")]
    config: PathBuf,
    /// The rendered rule directory.
    #[arg(long, default_value = "/etc/aios/sentinel/rules.d")]
    rules: PathBuf,
    /// Where alerts are stored.
    #[arg(long, default_value = "/var/log/aios/sentinel")]
    alerts: PathBuf,
    /// The varlink socket.
    #[arg(long, default_value = sentineld::varlink::SOCKET_PATH)]
    socket: PathBuf,
    /// Where the daemon writes `ok` or `degraded`.
    #[arg(long, default_value = status::STATE_PATH)]
    state: PathBuf,
    /// The manifest-managed home targets, one per line (S4 fills this in).
    #[arg(long)]
    home_binds: Option<PathBuf>,
    /// The login gate to open once running with the LSM programs attached,
    /// or when the configuration turns Sentinel off (code scanning alert
    /// #110; `status::LOGIN_GATE` on an installed system). None: no gate.
    #[arg(long)]
    login_gate: Option<PathBuf>,
    /// The booted generation's metadata, for `Status` until the first
    /// `LoadGeneration`. Missing or unreadable is not fatal.
    #[arg(long, default_value = sentineld::daemon::GENERATION_FILE)]
    generation_file: PathBuf,
    /// Clear `CFG_ENFORCE`: the hooks observe and report but never deny.
    #[arg(long)]
    no_enforce: bool,
    /// Clear `CFG_SELFGUARD`: let a user signal reach the daemon (spec §8.2).
    ///
    /// On by default, which is what makes the daemon unkillable short of
    /// `systemctl kill`. The VM scenarios need the opt-out to simulate an
    /// instance dying, the same way `ebpf-loadtest` takes `--selfguard`.
    #[arg(long)]
    no_selfguard: bool,
    /// Debug builds only, like the three below: systemd-shutdown, which as
    /// PID 1 -- the end of a shutdown -- is the only process besides the
    /// daemon that may signal it (S5 §1.2). A release build parses none of
    /// them, so a unit drop-in cannot repoint the guards at a restart.
    #[cfg(debug_assertions)]
    #[arg(long, default_value = SHUTDOWN_EXE, hide = true)]
    shutdown_exe: PathBuf,
    /// systemd-executor, which as a child of PID 1 places a restarted
    /// daemon in its unit's cgroup (S5 §4 gauntlet, P1); a stand-in in the
    /// VM scenarios, which have no systemd.
    #[cfg(debug_assertions)]
    #[arg(long, default_value = EXECUTOR_EXE, hide = true)]
    executor_exe: PathBuf,
    /// The directory whose ld.so.preload and ld.so.cache PID 1's dynamic
    /// loader reads (S5 §1.2). The VM scenarios name a stand-in: their /etc
    /// is read-only.
    #[cfg(debug_assertions)]
    #[arg(long, default_value = ETC_DIR, hide = true)]
    etc_dir: PathBuf,
    /// The directory whose systemd/system.conf.d PID 1 reads (S5 §1.2); a
    /// stand-in in the VM scenarios, like --etc-dir.
    #[cfg(debug_assertions)]
    #[arg(long, default_value = RUN_DIR, hide = true)]
    run_dir: PathBuf,
    /// The directory whose lib64, lib, bin, sbin, usr, etc and run PID 1's
    /// next exec goes through (S5 §1.2); a stand-in in the VM scenarios,
    /// like --etc-dir.
    #[cfg(debug_assertions)]
    #[arg(long, default_value = ROOT_DIR, hide = true)]
    root_dir: PathBuf,
    /// Debug builds only: the directory whose filesystem the lockdown and
    /// the module source check take for /usr's (S5 §3.1, §3.5). The VM
    /// scenarios name a btrfs subvolume of a loop image, so the btrfs
    /// identity is the one they compare.
    #[cfg(debug_assertions)]
    #[arg(long, default_value = sentineld::loader::USR_DIR, hide = true)]
    usr_dir: PathBuf,
    /// Debug builds only: exit at once, as a crash would, when this path
    /// appears. The VM scenarios need the daemon dead with its guard on, and
    /// nothing else may kill it.
    #[cfg(debug_assertions)]
    #[arg(long, hide = true)]
    test_crash_on: Option<PathBuf>,
    /// Debug builds only: when this path appears the drain thread stops
    /// iterating, holding no lock, as a wedged daemon would (S5 §2.6): the
    /// heartbeat must stop with it. For the VM scenario of the gate.
    #[cfg(debug_assertions)]
    #[arg(long, hide = true)]
    test_wedge_drain_on: Option<PathBuf>,
    /// Debug builds only: a thread that holds no lock panics when this path
    /// appears (S5 §2.6, review): the daemon must exit, not lose the thread.
    #[cfg(debug_assertions)]
    #[arg(long, hide = true)]
    test_panic_on: Option<PathBuf>,
    /// Debug builds only: do not attach this LSM program, as if the kernel
    /// had refused it -- a degraded start, for the VM scenario of the pin
    /// watch.
    #[cfg(debug_assertions)]
    #[arg(long, hide = true)]
    test_skip_attach: Option<String>,
    /// Debug builds only: how long a freeze may go without getting on before
    /// it counts as hung, in ms. For the VM scenario of one that takes longer.
    #[cfg(debug_assertions)]
    #[arg(long, hide = true)]
    test_longest_hold_ms: Option<u64>,
}

/// Where PID 1's files are on the system (S5 §1.2).
const SHUTDOWN_EXE: &str = "/usr/lib/systemd/systemd-shutdown";
const EXECUTOR_EXE: &str = "/usr/lib/systemd/systemd-executor";
const ETC_DIR: &str = "/etc";
const RUN_DIR: &str = "/run";
const ROOT_DIR: &str = "/";

/// The paths `RealKernel::load` guards, owned.
struct SystemFiles {
    shutdown_exe: PathBuf,
    executor_exe: PathBuf,
    etc_dir: PathBuf,
    run_dir: PathBuf,
    root_dir: PathBuf,
    usr_dir: PathBuf,
    skip_attach: Option<String>,
}

impl SystemFiles {
    fn as_paths(&self) -> sentineld::loader::SystemPaths<'_> {
        sentineld::loader::SystemPaths {
            shutdown_exe: &self.shutdown_exe,
            executor_exe: &self.executor_exe,
            etc_dir: &self.etc_dir,
            run_dir: &self.run_dir,
            root_dir: &self.root_dir,
            usr_dir: &self.usr_dir,
            skip_attach: self.skip_attach.as_deref(),
        }
    }
}

/// A debug build: what the flags name (the VM scenarios' stand-ins).
#[cfg(debug_assertions)]
fn system_paths(cli: &Cli) -> SystemFiles {
    SystemFiles {
        shutdown_exe: cli.shutdown_exe.clone(),
        executor_exe: cli.executor_exe.clone(),
        etc_dir: cli.etc_dir.clone(),
        run_dir: cli.run_dir.clone(),
        root_dir: cli.root_dir.clone(),
        usr_dir: cli.usr_dir.clone(),
        skip_attach: cli.test_skip_attach.clone(),
    }
}

/// A release build: the system's own, always.
#[cfg(not(debug_assertions))]
fn system_paths(_cli: &Cli) -> SystemFiles {
    SystemFiles {
        shutdown_exe: PathBuf::from(SHUTDOWN_EXE),
        executor_exe: PathBuf::from(EXECUTOR_EXE),
        etc_dir: PathBuf::from(ETC_DIR),
        run_dir: PathBuf::from(RUN_DIR),
        root_dir: PathBuf::from(ROOT_DIR),
        usr_dir: PathBuf::from(sentineld::loader::USR_DIR),
        skip_attach: None,
    }
}

/// How long a freeze may hang: as the flag says in a debug build, never in a release one.
#[cfg(debug_assertions)]
fn longest_hold(cli: &Cli) -> std::time::Duration {
    let ms = cli.test_longest_hold_ms;
    ms.map_or(
        sentineld::loader::LONGEST_HOLD,
        std::time::Duration::from_millis,
    )
}

#[cfg(not(debug_assertions))]
fn longest_hold(_cli: &Cli) -> std::time::Duration {
    sentineld::loader::LONGEST_HOLD
}

/// The drain's wedge trigger: the flag in a debug build, never in a release one.
#[cfg(debug_assertions)]
fn wedge_trigger(cli: &Cli) -> Option<PathBuf> {
    cli.test_wedge_drain_on.clone()
}

#[cfg(not(debug_assertions))]
fn wedge_trigger(_cli: &Cli) -> Option<PathBuf> {
    None
}

/// The `[sentinel]` config at `path`, validated; absent means the documented
/// defaults (§11.1). The error is what a first start exits with.
fn read_config(path: &std::path::Path) -> Result<sentinel_rules::config::SentinelConfig, String> {
    let config = match std::fs::read_to_string(path) {
        Ok(raw) => {
            sentinel_rules::config::parse(&raw).map_err(|e| format!("{}: {e}", path.display()))?
        }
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
    (
        std::collections::BTreeMap<String, String>,
        Vec<sentinel_rules::RuleError>,
    ),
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

/// SIGTERM, blocked in every thread and taken by one (S5 §1.2): the
/// self-guard lets only PID 1 running systemd-shutdown send it, and the
/// daemon exits for nothing else -- with `--no-selfguard` too.
fn block_sigterm() -> libc::sigset_t {
    // SAFETY: a zeroed sigset_t initialised by sigemptyset; plain libc calls.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        set
    }
}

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

fn main() -> Result<()> {
    // Before any thread exists, so every thread inherits the mask.
    let sigterm = block_sigterm();
    // A panic in any thread ends the daemon, for systemd to restart it.
    sentineld::threads::exit_on_panic();
    let cli = Cli::parse();
    // Before anything that can fail.
    sentineld::loader::let_go_of_held();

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
        sentineld::loader::pins_reusable(std::path::Path::new(sentineld::loader::PIN_ROOT));
    if !restart {
        // A first start, as ever: an unusable config is fatal, and
        // `enable = false` exits before anything touches BPF or /run.
        let config = told_config.clone().map_err(|e| anyhow::anyhow!(e))?;
        if !config.enable {
            // Nothing is loaded, so nothing is enforced and there is no lockdown.
            // Ready first: under `Type=notify` an exit before READY=1 is a failed start.
            status::notify(&status::disabled_payload());
            // Turned off on purpose: nothing to wait for (code scanning
            // alert #110).
            if let Some(gate) = &cli.login_gate {
                if let Err(e) = status::set_login_gate(gate, true) {
                    eprintln!(
                        "sentineld: cannot open the login gate {}: {e}",
                        gate.display()
                    );
                }
            }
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
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(run_path)
            .with_context(|| format!("cannot create {}", run_path.display()))?;
    }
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
    let plan =
        sentineld::rundir::plan_start(restart, &own, saved, generation.as_deref().unwrap_or(""))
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
    sentineld::loader::watch_hold(longest_hold(&cli))?;
    // systemd-shutdown's identity, for the SIGTERM thread and the pin watch.
    let shutdown_id = real.shutdown_exe;
    {
        let state = boot.state.clone();
        sentineld::threads::start("sigterm", move || take_sigterm(sigterm, shutdown_id, state))?;
    }
    #[cfg(debug_assertions)]
    if let Some(path) = cli.test_crash_on.clone() {
        sentineld::threads::start("test-crash", move || loop {
            if path.exists() {
                eprintln!("sentineld: test crash ({} appeared)", path.display());
                // SAFETY: _exit ends the process at once, as a crash would.
                unsafe { libc::_exit(137) };
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        })?;
    }
    #[cfg(debug_assertions)]
    if let Some(path) = cli.test_panic_on.clone() {
        sentineld::threads::start("test-panic", move || loop {
            if path.exists() {
                panic!("test panic ({} appeared)", path.display());
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        })?;
    }
    let degraded = real.mode == Mode::Degraded;
    let rules_at = real.rules_at;
    let attached = real.attached.clone();
    let trust_warning = real.trust_warning.clone();
    let decoys = real.decoys.clone();
    let usr_alert = real.usr_alert.clone();
    if let Some(w) = &trust_warning {
        eprintln!("sentineld: warning: {w}");
    }
    let ring = real.take_ring();
    let commits = real.take_commits();
    // The store's marker (S5 §1.4), taken before `real` becomes the shared
    // Kernel.
    let marker = real.store_marker(&boot.alerts);
    // The heartbeat's own handle on HEARTBEAT (S5 §2.6), taken before `real`
    // becomes the shared Kernel.
    let mut beat = real
        .heartbeat_writer()
        .map_err(|e| anyhow::anyhow!("cannot hold HEARTBEAT: {e}"))?;

    // 4. Report whatever the kernel did while nobody was watching (§8.3).
    //    Read it before the first heartbeat of this instance.
    let gap = sentineld::lockdown::report(&mut real, lockdown_after_ns);
    // A restart on pins whose heartbeat is still there (S5 §2.2).
    let unclean = if real.reused_pins {
        sentineld::lockdown::unclean_restart(&real)
    } else {
        None
    };

    let kernel: Arc<Mutex<Box<dyn Kernel>>> = Arc::new(Mutex::new(Box::new(real)));

    // 5. Build the daemon.
    let binds = match &boot.home_binds {
        Some(p) => {
            HomeBinds::parse(&std::fs::read_to_string(p).with_context(|| p.display().to_string())?)
        }
        None => HomeBinds::default(),
    };
    let policy = Policy::new(
        std::process::id(),
        find_journald(&RealProc),
        config.never_act_on.clone(),
    );
    let mut store = Store::open(&boot.alerts).map_err(|e| anyhow::anyhow!("alert store: {e}"))?;
    match marker {
        Ok(m) => store.set_marker(m),
        Err(e) => {
            eprintln!("sentineld: warning: alert files created from now on are not marked: {e}")
        }
    }

    let mut daemon = Daemon::new(
        rules,
        config.clone(),
        Box::new(RealProc),
        Box::new(SystemSink::new()),
        store,
        policy,
        binds,
    );
    daemon.boot = sentineld::proc::boot_id();
    daemon.limit_later_rules();
    // The snapshot's view of the latest load, what CONFIG holds, and the
    // snapshot itself, kept current by LoadGeneration (S5 §2.4).
    daemon.config_latest = snap.latest.clone();
    daemon.lockdown_after_ns = kconfig.lockdown_after_ns;
    daemon.snapshot = Some(snap.clone());
    // Name kernel hits by the rules the kernel holds, and where (S5 §1.6).
    daemon.kernel_loaded(rules_at);
    // exe_on paths that name no filesystem root were left out of the boot
    // rules' tables (S5 §3.1): say so, once each. S5 §3.3: the home binds
    // in place, by identity.
    if let Ok(mut k) = kernel.lock() {
        daemon.check_exe_on(k.as_mut());
        daemon.refresh_binds(k.as_mut());
    }
    daemon.seed_table();
    daemon.set_run_dir(run);
    // Quarantines a previous instance of this boot left behind (S5 §2.3).
    // Before the daemon is shared: no other thread uses the kernel yet.
    {
        let mut k = kernel
            .lock()
            .map_err(|_| anyhow::anyhow!("the kernel handle is poisoned"))?;
        let n = daemon.adopt_quarantines(k.as_mut());
        if n > 0 {
            eprintln!("sentineld: adopted {n} quarantine(s)");
        }
    }
    // The snapshot's generation (a missing generation file was logged in 1c).
    daemon.generation = snap.generation.clone();

    if let Some(ms) = unclean {
        let now = kernel.lock().map(|k| k.wall_ms()).unwrap_or(0);
        daemon.raise_unclean_restart(ms, now);
    }
    if let Some(g) = gap {
        let now = kernel.lock().map(|k| k.wall_ms()).unwrap_or(0);
        let mut a = daemon.blank_alert(Builtin::LockdownGap, "critical", "alerted");
        a.ts = sentinel_rules::record::format_ts(now);
        a.message = g.message();
        a.event = g.event();
        daemon.raise(a);
    }
    if degraded {
        let now = kernel.lock().map(|k| k.wall_ms()).unwrap_or(0);
        let mut a = daemon.blank_alert(Builtin::Degraded, "critical", "alerted");
        a.ts = sentinel_rules::record::format_ts(now);
        a.message = sentineld::loader::degraded_message(&attached);
        let (on, off) = sentineld::loader::lsm_attached(&attached);
        a.event = serde_json::json!({ "on": "start", "attached": on, "missing": off });
        daemon.raise(a);
    }
    if let Some(w) = daemon.store.damaged.clone() {
        let now = kernel.lock().map(|k| k.wall_ms()).unwrap_or(0);
        let mut a = daemon.blank_alert(Builtin::StoreDamaged, "critical", "alerted");
        a.ts = sentinel_rules::record::format_ts(now);
        a.message = w;
        daemon.raise(a);
    }
    if let Some(w) = daemon.store.links_warning.clone() {
        // Medium: the store keeps writing, and the file guard refuses
        // writes through the other link; only reads through it remain.
        let now = kernel.lock().map(|k| k.wall_ms()).unwrap_or(0);
        let mut a = daemon.blank_alert(Builtin::AlertStoreLinks, "medium", "alerted");
        a.ts = sentinel_rules::record::format_ts(now);
        a.message = w;
        daemon.raise(a);
    }
    {
        let now = kernel.lock().map(|k| k.wall_ms()).unwrap_or(0);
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
        daemon.raise_decoys(&decoys, now);
        if let Some(why) = &usr_alert {
            daemon.raise_usr_identity(why, now);
        }
    }

    // 6. The Status snapshot the varlink thread serves. Its live fields are
    //    kept current by the upkeep thread from here on.
    let health = if degraded {
        Health::Degraded
    } else {
        Health::Ok
    };
    let (kernel_rules, user_rules) = daemon.rules.counts();
    daemon.status = Some(sentineld::status::Status {
        version: env!("CARGO_PKG_VERSION").to_string(),
        health,
        programs: attached,
        heartbeat_age_ms: 0,
        lockdown_active: false,
        lockdown_counts: vec![0; sentineld::kernel::NHOOKS],
        kernel_rules,
        user_rules,
        audit_rules: 0,
        generation: daemon.generation.clone(),
        drops: 0,
        quarantines: 0,
        dns_monitor: false,
        store_error: None,
        trust_warning,
    });

    // The hub the daemon publishes every alert to, and `WatchAlerts` reads.
    let watchers = daemon.watch.clone();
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

    // The Status snapshot (§10.1): a tick the daemon stays busy for is
    // skipped; a flood's drain makes room for it (S5 §2.6).
    let upkeep = {
        let kernel = kernel.clone();
        let daemon = daemon.clone();
        let handover = handover.clone();
        let stop = stop.clone();
        let dns_connected = dns_connected.clone();
        // What this thread last wrote to DEV_CLASSES (code scanning alert
        // #105): nothing yet, so the first tick writes what it finds, a
        // device that came or went since the start's own look included.
        let sys = std::path::Path::new("/sys");
        let mut dev_classes = None;
        sentineld::threads::start("upkeep", move || {
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(HEARTBEAT_INTERVAL);
                // The char devices' classes by number (code scanning alert
                // #105): sysfs read again each tick, DEV_CLASSES rewritten
                // when a device came or went. Until then the open hook
                // classes a new device by the name it is opened under.
                let now = sentinel_sys::devclass::scan(sys);
                if dev_classes.as_ref() != Some(&now) {
                    if let Ok(mut k) = kernel.lock() {
                        match k.set_dev_classes(&now) {
                            Ok(()) => dev_classes = Some(now),
                            Err(e) => eprintln!("sentineld: device classes: {e}"),
                        }
                    }
                }
                // Quarantine deadlines (S5 §2.3): through the hand-over, so
                // no flood holds one off. Daemon before kernel, the one lock
                // order.
                if let Ok(mut d) = handover.lock(&daemon) {
                    if let Ok(mut k) = kernel.lock() {
                        d.expire_quarantines(k.as_mut());
                    }
                }
                // Daemon before kernel, the one lock order.
                if let Some(mut d) = handover.try_lock(&daemon) {
                    if let Ok(k) = kernel.try_lock() {
                        // What CONFIG holds now, after any live change.
                        let after = d.lockdown_after_ns;
                        d.refresh_status(k.as_ref(), dns_connected.load(Ordering::Relaxed), after);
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
            sentineld::pinwatch::run(daemon, kernel, handover, stop, shutdown_id)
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
        })?
    };

    let listener = sentineld::varlink::bind(&boot.socket)
        .with_context(|| format!("cannot bind {}", boot.socket.display()))?;
    let svc = Arc::new(sentineld::varlink::Service {
        daemon: daemon.clone(),
        watchers,
        conns: Arc::new(sentineld::varlink::ConnSlots::default()),
        kernel: kernel.clone(),
        handover: handover.clone(),
        rules_dir: boot.rules_path.clone(),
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

    // 8. Ready.
    status::write_state(&boot.state, health)
        .with_context(|| format!("cannot write {}", boot.state.display()))?;
    // The login gate (code scanning alert #110): open only with the LSM
    // programs attached. Degraded enforces nothing, so it stays (or goes)
    // shut, and only root logs in until a start that attaches them.
    if let Some(gate) = &cli.login_gate {
        let open = health == Health::Ok;
        match status::set_login_gate(gate, open) {
            Ok(()) if !open => eprintln!(
                "sentineld: degraded: logins stay refused to all but root ({})",
                gate.display()
            ),
            Ok(()) => {}
            Err(e) => eprintln!(
                "sentineld: cannot set the login gate {}: {e}",
                gate.display()
            ),
        }
    }
    status::notify_ready();
    eprintln!("sentineld: ready ({})", health.as_str());

    // 9. Serve until a signal arrives. `RefuseManualStop` means this is only
    //    reached on shutdown or `systemctl kill` (spec §8.2 known limit).
    for conn in listener.incoming() {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        match conn {
            Ok(c) => {
                // The connection cap first, here: one past it costs no
                // thread (code scanning alerts #60, #61, #65).
                let Some(a) = sentineld::varlink::admit(c, &svc.conns) else {
                    continue;
                };
                // A thread per client; none to be had (a pids.max reached)
                // drops this client, never the daemon (S5 §1.5, review).
                let svc = svc.clone();
                sentineld::threads::serve_or_drop(
                    Box::new(move || sentineld::varlink::serve_admitted(a, svc)),
                    sentineld::threads::connection_thread,
                );
            }
            Err(e) => eprintln!("sentineld: accept failed: {e}"),
        }
    }

    stop.store(true, Ordering::Relaxed);
    let _ = hb.join();
    let _ = upkeep.join();
    let _ = drain.join();
    let _ = dns.join();
    let _ = pins.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_path_flags_parse_only_in_debug_builds() {
        for flag in [
            "--shutdown-exe",
            "--etc-dir",
            "--run-dir",
            "--root-dir",
            "--usr-dir",
            "--executor-exe",
        ] {
            let parsed = Cli::try_parse_from(["sentineld", flag, "/x"]);
            assert_eq!(parsed.is_ok(), cfg!(debug_assertions), "{flag}");
        }
        // Without them: the system's own.
        let p = system_paths(&Cli::try_parse_from(["sentineld"]).unwrap());
        assert_eq!(p.shutdown_exe, PathBuf::from(SHUTDOWN_EXE));
        assert_eq!(p.executor_exe, PathBuf::from(EXECUTOR_EXE));
        assert_eq!(p.etc_dir, PathBuf::from("/etc"));
        assert_eq!(p.run_dir, PathBuf::from("/run"));
        assert_eq!(p.root_dir, PathBuf::from("/"));
        assert_eq!(p.usr_dir, PathBuf::from("/usr"));
    }

    #[test]
    fn the_skip_attach_flag_parses_only_in_debug_builds() {
        let parsed = Cli::try_parse_from(["sentineld", "--test-skip-attach", "open"]);
        assert_eq!(parsed.is_ok(), cfg!(debug_assertions));
        let none = Cli::try_parse_from(["sentineld"]).unwrap();
        assert_eq!(system_paths(&none).skip_attach, None);
    }

    #[test]
    fn the_longest_hold_can_be_told_only_in_debug_builds() {
        let parsed = Cli::try_parse_from(["sentineld", "--test-longest-hold-ms", "7"]);
        assert_eq!(parsed.is_ok(), cfg!(debug_assertions));
        if let Ok(cli) = parsed {
            assert_eq!(longest_hold(&cli).as_millis(), 7);
        }
        let none = Cli::try_parse_from(["sentineld"]).unwrap();
        assert_eq!(longest_hold(&none), sentineld::loader::LONGEST_HOLD);
    }

    #[test]
    fn the_wedge_trigger_parses_only_in_debug_builds() {
        let parsed = Cli::try_parse_from(["sentineld", "--test-wedge-drain-on", "/x"]);
        assert_eq!(parsed.is_ok(), cfg!(debug_assertions));
        let none = Cli::try_parse_from(["sentineld"]).unwrap();
        assert_eq!(wedge_trigger(&none), None);
    }

    #[test]
    fn the_panic_trigger_parses_only_in_debug_builds() {
        let parsed = Cli::try_parse_from(["sentineld", "--test-panic-on", "/x"]);
        assert_eq!(parsed.is_ok(), cfg!(debug_assertions));
    }
}
