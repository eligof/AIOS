# Sentinel alert grouping — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An alert that comes again and again is told once, with a count, and a flood of it cannot
overwrite the log.

**Architecture:** `Daemon::raise`, the one way every alert goes, asks a small table (`repeats.rs`)
whether the alert is one it raised a moment ago. The table marks the record (`repeat_of`, `repeat`) and
says whether to store it. `ListAlerts` can return groups. The CLI shows a group as one line and one
page.

**Tech Stack:** Rust, serde_json, sha2, the virtme-ng VM harness, the pytest e2e gauntlet.

Spec: `docs/superpowers/specs/2026-12-23-sentinel-alert-grouping-design.md`. All paths below are in
`sentinel/` unless they start with `docs/` or `tests/e2e/`.

## Files

| File | Change |
|---|---|
| `crates/sentinel-rules/src/record.rs` | new: `format_ts`, `parse_ts` (moved here from the daemon and the CLI, which each had their own) and `ALL_STORED` |
| `crates/sentineld/src/alert.rs` | `Alert::repeat_of`, `Alert::repeat` |
| `crates/sentineld/src/repeats.rs` | new: `Repeats`, what is a repeat and what of a flood is stored |
| `crates/sentineld/src/daemon.rs` | `raise` and `raise_about` ask it; the context is built only for what is stored |
| `crates/sentineld/src/report.rs` | no terminal line for a repeat; its number in the journal |
| `crates/sentineld/src/varlink.rs` | `ListAlerts`: `grouped`, `of` |
| `crates/sentinel/src/{main,client}.rs` | `alerts` groups, `--all`, `--of`; `watch` |
| `crates/sentinel/src/explain.rs` | the page of a group |
| `tests/vm/payloads/{exec_loop,connect_loop}.c`, `tests/vm/scenarios/swap_atomic.sh` | attempts that differ |
| `tests/vm/scenarios/repeats.sh`, `tests/vm/README.md` | new scenario |
| `tests/e2e/test_sentinel.py` | a program run three times |
| `docs/…/2026-11-12-sentinel-core-design.md`, `…-sentinel-explain-design.md` | §9, §10, §17.13; §4.5, §8 |

## Tasks

- [ ] **1. One place for timestamps.** `record.rs` with both functions and their tests; the daemon's
  `format_ts`, `format_ts_pub` and the CLI's `format_ts`, `parse_ts` go. No behaviour changes.
- [ ] **2. `Repeats`.** `mark(&mut self, a: &mut Alert) -> bool`: sets `repeat_of` and `repeat`, and says
  whether to store. Tests first, one per rule of spec §3.2 to §4. The main one takes a full record
  apart: it changes every value in turn and expects a repeat exactly for the listed ones.
- [ ] **3. The daemon.** `raise` returns at once for what is not stored; `raise_about(a, r)` adds the
  context of `r` after that. Tests: a repeat is stored with its mark, reaches the journal and the
  watchers, and no terminal; what is not stored reaches none of them; the chain verifies.
- [ ] **4. varlink.** `Rows` collects the newest `limit` groups in one walk; `of` filters. Tests:
  counts, `limit`, `since`, a first that is gone, an old caller.
- [ ] **5. `sentinel alerts` and `watch`.** `alert_line(a, times)`. Tests: the column, the `+`, a program
  called `x ×9`.
- [ ] **6. `sentinel explain`.** The page takes the alerts of a group. Tests: a golden text per kind of
  group; `Right now` and `kill` with several processes; a page of one alert is unchanged.
- [ ] **7. VM.** `repeats.sh`; `swap_atomic.sh` with 64 names and 250 addresses. The flood's stored
  records, bytes and delay are printed, and compared with the daemon of `main`.
- [ ] **8. E2E.** One row on the installed system.
- [ ] **9.** Docs, `make check`, all VM scenarios, review, PR, CI, alerts, e2e, merge.
