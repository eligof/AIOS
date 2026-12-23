# Sentinel `explain`, part 2: the command — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `sentinel explain [ID]` turns an alert into a timeline, a guide and commands that are safe
to paste.

**Architecture:** Four small modules in the `sentinel` CLI: `words` (quoting and naming what programs
chose), `state` (is the program still there), `guide` (what each alert means), `explain` (the page).
The daemon's own alerts become an enum in `sentinel-rules`, raised by the daemon and matched
exhaustively by the guides. The daemon's only other change is a second line on the terminal.

**Tech Stack:** Rust, serde_json, the virtme-ng VM harness, the pytest e2e gauntlet.

Spec: `docs/superpowers/specs/2026-12-23-sentinel-explain-design.md` §4 to §6. Part 1
(`2026-12-23-sentinel-explain-1-alert-data.md`) must be merged first.

## Files

| File | Change |
|---|---|
| `crates/sentinel-rules/src/builtin.rs` | new: `Builtin`, the 25 alerts of the daemon's own |
| `crates/sentineld/src/{daemon,engine,main}.rs` | raise from `Builtin`; `blank_alert(Builtin, ..)` |
| `crates/sentineld/src/report.rs` | the terminal line that points to `explain` |
| `crates/sentinel/src/{words,state,guide,explain}.rs` | new |
| `crates/sentinel/src/guide-commands.txt` | new: the fixed commands, run by the e2e suite |
| `crates/sentinel/src/main.rs` | `explain [ID]` |
| `tests/vm/scenarios/{harmless,explain}.sh` | new, with rows in `README.md` |
| `tests/e2e/test_sentinel.py` | `explain` on the reverse shell; the fixed commands |
| `docs/…/2026-11-12-sentinel-core-design.md`, `README.md` | §10.2, §9, §14, §17.12; the command |

## Tasks

- [ ] **1. `Builtin`.** The enum with `id()`, `from_id()`, `ALL`. `blank_alert` takes it, `DetectorHit`
  carries it, `PREVIOUS_GENERATION` is its id. Tests: ids are unique and read back; the daemon's
  tests pass unchanged but for the calls.
- [ ] **2. `words`.** `quoted`, `program`, `plain`, `address`, `span`, `count`. Tests: a path that ends
  its quotes and goes on, escape codes, line breaks, bidirectional controls, look-alike quotes, a
  long text cut by characters; a download called `systemd`; private, local and public addresses.
- [ ] **3. `state`.** `now(alert, quarantines, machine)`. Tests: every row of spec §4.4, a reused
  number, a zombie, a process name with parentheses.
- [ ] **4. `guide`.** A guide for each of the 40 alerts. Tests: all present, short and whole; every
  harmless cause names a case of `harmless.sh` or a gauntlet test; the commands used are exactly
  those of `guide-commands.txt`.
- [ ] **5. `explain`.** The page. Tests: the spec's example as a golden text; one alert per kind of
  event; hostile text in every field a program chooses never leaves its quotes, reaches the
  terminal raw or enters a command; malformed records do not panic; every line but a long word
  fits 80 columns.
- [ ] **6. The terminal line.** Only on terminals, only with an id. Test in `report.rs`.
- [ ] **7. VM.** `harmless.sh` does each everyday cause with the real program and checks its
  explanation. `explain.sh` runs a program called `systemd` and one with a hostile name, and
  stops a frozen shell and a running program with the commands `explain` printed.
- [ ] **8. E2E.** `explain` on the reverse-shell row; every command of `guide-commands.txt` as the test
  user succeeds and raises nothing of severity `medium` or above.
- [ ] **9.** Docs, `make check`, review, PR, CI, alerts, e2e, merge.

### Review (2026-12-23)

An independent review found no way out of the quotes and none into a command. What it found was
wrong advice, all fixed with tests: a `kill` for whoever filled a detector's table; "until you
decide" for services, which are killed after 30 s; Steam's library, which anyone can plant, as a
harmless cause; an expiry that failed told as one that worked; a list of changes the page did not
show; `aios rollback` without its number; "ended" where `/proc` or the boot could not be read. The
page also broke lines by characters instead of columns, and ignored narrow terminals.
