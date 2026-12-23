# Sentinel `explain`, part 1: alert data — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An alert carries the events worth reading, each with its program and time, and enough to
tell later whether the same program still runs.

**Architecture:** A new module, `sentineld/src/context.rs`, decides which events are kept, holds
them in one bounded queue per kind, and builds an alert's context from them. It replaces the ring in
`table.rs`. The rest are new optional fields on the alert record, filled where the daemon already
builds alerts.

**Tech Stack:** Rust (`sentinel/` workspace, pinned nightly), serde_json, the virtme-ng VM harness.

Spec: `docs/superpowers/specs/2026-12-23-sentinel-explain-design.md` §3.

Commands run from `sentinel/` with `PATH=$HOME/.cargo/bin:$PATH`. "Tests" below means
`cargo test -p <crate> <filter>`.

---

## Files

| File | Change |
|---|---|
| `crates/sentineld/src/alert.rs` | new optional fields, unknown fields kept, `Default` |
| `crates/sentineld/src/proc.rs` | `Proc::system`; `RealProc::read` fills it |
| `crates/sentineld/src/table.rs` | `on_commit` takes `system`; the ring moves out |
| `crates/sentineld/src/resolve.rs` | `Resolved::{system, by}`; `by`, `target_exe` in the detail |
| `crates/sentineld/src/context.rs` | new: `entry`, `Ring`, `Context` |
| `crates/sentineld/src/daemon.rs`, `main.rs` | wiring; `boot`, `desc`, `started_ns` |
| `crates/sentinel-detect/src/beacon.rs`, `sentineld/src/engine.rs` | `interval_ms` |
| `tests/vm/scenarios/alert_context.sh`, `tests/vm/README.md` | new VM scenario |
| `docs/superpowers/specs/2026-11-12-sentinel-core-design.md` | §1, §7, §9, §13, §17.12 |

---

### Task 1: The record keeps what it does not know

**Files:** modify `crates/sentineld/src/alert.rs`

- [ ] **Step 1: failing tests** (in `alert.rs` `mod tests`)

```rust
/// Spec 2026-12-23 §3.8: a record written before the new fields existed parses, and hashes
/// to what it was sealed with.
#[test]
fn a_record_from_before_the_new_fields_keeps_its_hash() {
    let line = sealed_by_hand(&serde_json::json!({
        "id": "A1", "ts": "2026-11-12T10:00:00.000Z", "rule": "reverse-shell",
        "severity": "high", "action": "freeze", "mode": "enforce", "outcome": "frozen",
        "process": {"pid": 7, "exe": "/usr/bin/bash", "uid": 1000},
        "event": {"on": "exec"}, "context": [{"on": "fork", "child_pid": 8}],
        "prev_hash": GENESIS,
    }));
    let a: Alert = serde_json::from_str(&line).unwrap();
    assert_eq!(a.compute_hash(), a.hash);
}

/// Spec §3.8: a later daemon's fields survive parsing here, so a rollback does not report an
/// untouched record as tampered with; a changed one still fails.
#[test]
fn a_record_with_unknown_fields_verifies_and_a_changed_one_does_not() {
    let mut v = serde_json::json!({
        "id": "A1", "ts": "", "rule": "r", "severity": "low", "action": "alert",
        "mode": "enforce", "outcome": "alerted", "event": {}, "prev_hash": GENESIS,
        "from_the_future": {"n": 1.5, "s": "x"},
        "process": {"pid": 7, "exe": "/x", "uid": 0, "later": true},
    });
    let a: Alert = serde_json::from_str(&sealed_by_hand(&v)).unwrap();
    assert_eq!(a.compute_hash(), a.hash);
    let sealed = a.hash.clone();
    v["from_the_future"]["n"] = 2.5.into();
    v["hash"] = sealed.into();
    let changed: Alert = serde_json::from_value(v).unwrap();
    assert_ne!(changed.compute_hash(), changed.hash);
}

/// `v` as a stored line: hashed over its canonical form, as any version of the daemon does.
fn sealed_by_hand(v: &serde_json::Value) -> String {
    let mut h = Sha256::new();
    h.update(canonical(v).as_bytes());
    let mut v = v.clone();
    v["hash"] = h.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>().into();
    v.to_string()
}
```

- [ ] **Step 2:** tests `alert::tests::a_record_with`; expect the second to FAIL (hash mismatch).
- [ ] **Step 3:** derive `Default` on `ProcRef` and `Alert`; add the fields:

```rust
// ProcRef
/// The file it runs is on the generation's verified `/usr` (spec 2026-12-23 §3.4).
#[serde(default, skip_serializing_if = "std::ops::Not::not")]
pub system: bool,
/// When it started, `CLOCK_BOOTTIME` ns as `/proc/<pid>/stat` gives it; 0: not known (§3.6).
#[serde(default, skip_serializing_if = "is_zero")]
pub started_ns: u64,
/// Fields a later version wrote: kept, so the record still hashes to what it was sealed with.
#[serde(flatten)]
pub extra: serde_json::Map<String, serde_json::Value>,

// Alert
/// The rule's description when the alert was raised (§3.7).
#[serde(default, skip_serializing_if = "String::is_empty")]
pub desc: String,
/// The boot it was raised in (`/proc/sys/kernel/random/boot_id`, §3.6).
#[serde(default, skip_serializing_if = "String::is_empty")]
pub boot: String,
/// Events of the process's family the context's limit left out (§3.3).
#[serde(default, skip_serializing_if = "is_zero")]
pub context_left_out: u64,
/// Events from the context's five minutes were already gone: a flood (§3.3).
#[serde(default, skip_serializing_if = "std::ops::Not::not")]
pub context_overflow: bool,
#[serde(flatten)]
pub extra: serde_json::Map<String, serde_json::Value>,

fn is_zero(n: &u64) -> bool { *n == 0 }
```

  End every `Alert`/`ProcRef` literal with `..Default::default()`.
- [ ] **Step 4:** tests `-p sentineld`; expect PASS. Commit `feat(sentineld): keep a later version's alert fields when hashing`.

### Task 2: Which programs are the system's

**Files:** modify `proc.rs`, `table.rs`, `resolve.rs`, `daemon.rs`

- [ ] **Step 1: failing tests**
  - `resolve.rs` `a_program_is_the_systems_by_its_file_not_its_name`: a commit of `/usr/bin/bash`
    whose file resolves is `system`; the same with `F_OUTSIDE_USR`, with an unresolved name, with
    `F_DELETED`, and one of `/home/u/usr/bin/bash` are not.
  - `resolve.rs` `a_start_names_the_program_that_made_it`: after a fork of zsh the child's commit
    of `/home/u/x` has `by = "/usr/bin/zsh"`, `by_system = true`; its commit of `/usr/bin/bash`
    in place then has `by = "/home/u/x"` and no `by_system`; a check record names the caller.
  - `resolve.rs` `a_ptrace_names_its_target`: `target_exe`, `target_system` from the table;
    neither for a pid the table does not hold.
  - `table.rs` `a_fork_is_the_systems_if_its_parent_is`.
  - `proc.rs` `a_real_process_of_usr_is_the_systems`: `RealProc.read` of a `/usr/bin/sleep` child
    is `system`; of a copy in a temporary directory is not.
- [ ] **Step 2:** expect compile errors, then FAIL.
- [ ] **Step 3:** `Proc::system: bool`;
  `ProcSource::exe_link` keeps its form, and `proc::exe_name` splits into
  `exe_name_vouched(pid) -> Option<(String, bool)>`; `RealProc::read`:

```rust
// The name is this very file here, under /usr, and on /usr's filesystem: another mount
// below /usr is not the generation's.
let system = vouched
    && exe.starts_with("/usr/")
    && usr_fs().is_some_and(|fs| self.is_on(&exe, &fs));

/// The filesystem `/usr` is on, read once: a generation's does not change while it runs.
fn usr_fs() -> Option<sentinel_common::wire::FsId> {
    static USR: std::sync::OnceLock<Option<sentinel_common::wire::FsId>> = std::sync::OnceLock::new();
    *USR.get_or_init(|| sentinel_sys::fileid::of_path(std::path::Path::new("/usr")).ok().map(|f| f.fs()))
}
```

  `resolve.rs`:

```rust
/// Is the image an exec names a file of the generation's `/usr` (spec 2026-12-23 §3.4)?
/// `resolved`: the daemon found that very file at `exe`.
fn is_system(exe: &str, resolved: bool, facts: &Facts) -> bool {
    resolved
        && exe.starts_with("/usr/")
        && ![F_OUTSIDE_USR, F_MEMFD, F_DELETED].iter().any(|f| facts.has(G_FLAGS, *f))
}
/// The program a process ran before an exec: what `by` names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Image { pub exe: String, pub system: bool }
```

  `Resolved` gains `system: bool`. `from_commit_with(c, exe, resolved, prev: Option<Image>, table)`.
  `Table::on_commit(.., exe: Option<(&str, bool)>, ..)` sets `p.system` with `p.exe`. `ProcRef`
  copies `system`; for a check record, `process_ref` takes both from `Resolved`.
- [ ] **Step 4:** tests; PASS. Commit `feat(sentineld): say which programs are the system's and who started what`.

### Task 3: The context

**Files:** create `context.rs`; modify `table.rs` (remove the ring and its three tests), `lib.rs`

- [ ] **Step 1: failing tests** (`context.rs`), each on `Resolved` values built by `from_raw`/`from_commit`:
  - `only_telling_events_are_kept`: one row per line of spec §3.1's table.
  - `a_refused_start_is_kept_and_an_allowed_check_record_is_not`.
  - `a_guard_refusal_is_kept_whatever_its_kind_but_a_probe_is_not`.
  - `times_are_the_kernels`: `ago_ms` follows `ts_ns`.
  - `the_alerts_own_event_is_not_in_its_context`.
  - `an_ended_childs_events_stay` and `a_siblings_do_not_appear`.
  - `repeats_become_one_entry`: 14 equal connects → `times: 14`, `first_ago_ms`, `ago_ms`.
  - `a_flood_of_connects_does_not_push_out_the_keyboard`: 5000 different connects after one
    `input` open → the open is there, 19 connects, `left_out == 4981`.
  - `its_own_starts_outlive_those_of_what_it_started`: 5000 starts by descendants after its own.
  - `events_older_than_five_minutes_are_gone`.
  - `a_queue_is_bounded_by_size_and_says_when_it_cut`: a filled connect queue sets `overflow`,
    leaves the exec queue alone, and the flag clears once the cut is older than the window.
- [ ] **Step 2:** FAIL. **Step 3:** implement:

```rust
pub const MAX_CONTEXT: usize = 20;
pub const CONTEXT_WINDOW_NS: u64 = 5 * 60 * 1_000_000_000;
pub const MAX_QUEUE_BYTES: usize = 4 * 1024 * 1024;
const MAX_LINES: usize = 512;

pub struct Context { pub entries: Vec<Value>, pub left_out: u64, pub overflow: bool }

pub fn entry(r: &Resolved, guard: Option<GuardReason>) -> Option<Value>;
impl Ring {
    pub fn record(&mut self, r: &Resolved, guard: Option<GuardReason>);
    pub fn before(&self, r: &Resolved) -> Context;
}
```

  `Kept { pid, ts_ns, ancestors: Box<[u32]>, json: Box<str> }`; `Queue { events, bytes, cut_ns }`,
  one per slot in the order connections, starts, modules, listeners, ptrace, devices, home
  writes, guard. An event belongs to the alert's family when its pid is the process or an
  ancestor of it, or when the process is among the event's own ancestors.
- [ ] **Step 4:** PASS. Commit `feat(sentineld): keep the events that explain an alert`.

### Task 4: Alerts carry it

**Files:** modify `daemon.rs`, `main.rs`

- [ ] **Step 1: failing tests** (`daemon.rs`)
  - `an_alert_tells_the_story_before_it`: fork, commit of `/home/u/x`, connect, fork, commit of
    bash with stdio on a socket → two entries, in order, with ages; `event.by` is `/home/u/x`.
  - `an_alert_names_its_boot_and_its_rules_words`.
  - `an_alert_records_when_its_process_started`; `a_start_after_the_event_is_another_process`.
  - `a_guard_and_a_detector_alert_have_a_context_too`.
- [ ] **Step 2:** FAIL. **Step 3:** `Daemon` gains `pub context: Ring` and `pub boot: String`;
  `on_event_with` and `on_commit_with` record at their end, after the alerts; `alert_for`,
  `raise_guard` and `raise_detector` take the context from `self.context.before(r)`; `raise`
  fills `boot`; `main.rs` reads `/proc/sys/kernel/random/boot_id`.

```rust
/// When the process `r` is about started (spec 2026-12-23 §3.6), or 0. One that started after
/// the event is another process given the number (code scanning alert #54).
fn started_ns(&self, r: &Resolved, k: &dyn Kernel) -> u64 {
    let to_boot = k.boottime_ns().saturating_sub(k.monotonic_ns());
    self.procs
        .start_boot_ns(r.pid)
        .filter(|s| *s <= r.ts_ns.saturating_add(to_boot))
        .unwrap_or(0)
}
```

- [ ] **Step 4:** PASS. Commit `feat(sentineld): alerts say what led to them`.

### Task 5: The beacon's rhythm

**Files:** modify `sentinel-detect/src/beacon.rs`, `sentinel-detect/tests/beacon.rs`, `sentineld/src/engine.rs`

- [ ] Test: connects every 60 s give `interval_ms == 60_000`, in the hit and in the alert's event.
  `BeaconReason::Periodic { count, cov, interval_ms }`; `coefficient_of_variation` becomes
  `spacing(times) -> (mean, cov)`. Commit `feat(sentinel): a beacon alert says how often`.

### Task 6: In a VM, and on paper

- [ ] `tests/vm/scenarios/alert_context.sh`: the real daemon; a payload in `/tmp` runs a helper
  that exits, connects out, then execs `/usr/bin/bash` with stdio on a TCP socket. Assert the
  `reverse-shell` alert's context by kind, program, `system`, `by` and age; `started_ns` equal
  to the live process's; `boot`; then a flood of 3000 connects after an `input` open keeps the
  open and counts what it left out. `verify` passes. Add its row to `README.md`.
- [ ] Run it, `store_reads`, `exec_commit`, `freeze`, `lockdown_report` and `daemon`.
- [ ] Core spec: §1 (2d points to the new spec), §7 (context), §9 (fields and an example), §13
  (the context bound), §17.12 (this change).
- [ ] `make check` from the repository root; PR; CI; alerts; e2e; merge.

### Review (2026-12-23)

An independent review of tasks 1 to 5 found six weaknesses against a hostile user, all fixed with
tests before the pull request: programs buried deeper than 64 were left out without a word; a
process number given again brought the past of the process before; after lost start records a
program kept its parent's `system`; `started_ns` was read after a kill; the beacon's interval used
the daemon's clock; and events later than the alert's own could be shown as before it.
`context_overflow` became `context_incomplete`, and `Proc` gained a `serial`.
