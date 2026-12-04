"""The gauntlet's row mechanics (S5 §4.2), kept apart from the VM so `make e2e-unit` covers
them: tokens, the shell lines that run a row as root or in the test user's own slice, unit
properties, the helpers' output protocol, the alert cursor and matching (poll, settle,
nothing else carries the row), the global invariants, the storm brake, the refusal table,
the budget, SysRq, shutdown and beacon arithmetic, and the failure dump."""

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
