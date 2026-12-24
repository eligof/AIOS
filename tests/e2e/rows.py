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
import statistics
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable, Sequence

from .serial import Result, Shell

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
EACCES = 13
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


# For a service the harness waits for: its output is the serial console itself, so journalctl or
# systemctl cat would page there and wait for a key, and the pager would then take the lines the
# harness types for later rows. The root shell's own PAGER=cat (serial.login_root_shell) does not
# reach a service, which starts with a fresh environment.
ON_THE_CONSOLE = ("--pipe", "--wait", "--setenv=PAGER=cat")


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
        outer += ON_THE_CONSOLE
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
        cmd += ON_THE_CONSOLE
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


def driver_result(output: str) -> dict:
    """The last line of `output` that is a JSON object: a driver's result. An alert it provoked
    may be broadcast to the console after it."""
    lines = [line for line in output.splitlines() if line.startswith("{")]
    assert lines, f"no result in {output!r}"
    return json.loads(lines[-1])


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
FORBIDDEN_RULES = ("unclean-restart", "sensor-overflow", "kept-waiting", "alert-flood", "lockdown-gap")


@dataclass(frozen=True)
class Invariants:
    """The daemon the gauntlet started with, and the cursor of that moment."""

    main_pid: str
    start: str
    cursor: Cursor


def invariant_problems(base: Invariants, props: dict[str, str], alerts: Sequence[dict]) -> list[str]:
    """What breaks S5 §4.2's global invariants: a restart, another daemon, a unit not active,
    or an unclean-restart, sensor-overflow, kept-waiting, alert-flood or lockdown-gap alert since the gauntlet
    started."""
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


class StormBrake:
    """At most `limit` automatic actions (freezes and kills) in any `window` seconds: one
    under the daemon's default storm_brake of 5 per minute (core spec §6), so no row is braked
    by the rows before it (S5 §4.2)."""

    def __init__(
        self,
        limit: int = 4,
        window: float = 60.0,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.limit, self.window, self.clock, self.sleep = limit, window, clock, sleep
        self.times: list[float] = []

    def acquire(self, n: int = 1) -> float:
        """Wait until `n` more actions fit, record them now, return the seconds waited."""
        if not 1 <= n <= self.limit:
            raise ValueError(f"{n} actions never fit in {self.limit} per window")
        waited = 0.0
        while True:
            now = self.clock()
            self.times = [t for t in self.times if now - t < self.window]
            if len(self.times) + n <= self.limit:
                self.times += [now] * n
                return waited
            # The oldest actions that must age out before n more fit.
            wait = self.times[len(self.times) + n - self.limit - 1] + self.window - now
            self.sleep(wait)
            waited += wait


BUDGET_CPU_PERCENT = 1.0  # of one core, idle, over 60 s (core spec §13)
# The daemon's own memory, RssAnon + RssShmem (core spec §13; plan amendment 14, after gauntlet
# run 1): the EVENTS and COMMITS ring mappings count in VmRSS as RssFile once touched, and are
# reported, not limited.
BUDGET_RSS_KIB = 64 * 1024
RINGS = "the EVENTS and COMMITS ring mappings, not limited"


def cpu_percent(m: dict) -> float:
    """sentineld's CPU over drivers/budget.py's measurement, in % of one core."""
    return (m["usage_usec1"] - m["usage_usec0"]) / 1e6 / m["wall_s"] * 100


def own_rss_kib(m: dict) -> int:
    """sentineld's own memory: its anonymous and shared pages, not the rings' file pages."""
    return m["rss_anon_kib"] + m["rss_shmem_kib"]


def _mib(kib: int) -> str:
    return f"{kib / 1024:.1f} MiB"


def budget_summary(m: dict) -> str:
    """drivers/budget.py's numbers in one line, VmRSS and the ring mappings included."""
    return (
        f"CPU {cpu_percent(m):.2f} % of one core; own memory {_mib(own_rss_kib(m))} "
        f"(anon {_mib(m['rss_anon_kib'])}, shmem {_mib(m['rss_shmem_kib'])}; budget ≤ 64 MiB); "
        f"VmRSS {_mib(m['rss_kib'])} with file {_mib(m['rss_file_kib'])} ({RINGS})"
    )


def budget_problems(m: dict) -> list[str]:
    """What drivers/budget.py's numbers say is over core spec §13's budget: CPU, and the
    daemon's own memory (plan amendment 14). A memory breach names the whole VmRSS too."""
    problems = []
    if m["pid0"] != m["pid1"]:
        problems.append(f"sentineld restarted during the measurement (pid {m['pid0']} → {m['pid1']})")
    if m["wall_s"] < 55:
        problems.append(f"the measurement lasted {m['wall_s']:.1f} s, not 60")
    cpu = cpu_percent(m)
    if cpu >= BUDGET_CPU_PERCENT:
        problems.append(f"idle CPU {cpu:.2f} % of one core (budget < {BUDGET_CPU_PERCENT} %)")
    own = own_rss_kib(m)
    if own > BUDGET_RSS_KIB:
        problems.append(
            f"own memory {_mib(own)} (RssAnon + RssShmem) is over the budget of 64 MiB: "
            f"anon {_mib(m['rss_anon_kib'])}, shmem {_mib(m['rss_shmem_kib'])}; "
            f"VmRSS {_mib(m['rss_kib'])} with file {_mib(m['rss_file_kib'])} ({RINGS})"
        )
    return problems


def sysrq_problems(r: dict, *, lockdown_after: float = 5.0, restart_sec: float = 20.0) -> list[str]:
    """What drivers/sysrq_probe.py's result says went wrong (S5 §4.3 step 6): the positive
    controls ran before the kill; the probe came back at once (RestartSec=0) and probed inside
    the gap — past lockdown_after, well before the daemon's RestartSec — where the copy in
    /run and the connect were refused with EPERM and /usr ran in the probe's namespace copy
    (PrivateTmp, ProtectSystem: S5 §3.1, binding amendment 8)."""
    problems = []
    if r["controls"] != {"copy": 0, "usr": 0, "connect": 0}:
        problems.append(f"the positive controls before the kill failed: {r['controls']}")
    if r["restarted_after"] > 3:
        problems.append(f"the probe came back {r['restarted_after']:.1f} s after the kill, not at once")
    if not lockdown_after + 1 <= r["probe_at"] <= restart_sec - 5:
        problems.append(
            f"the probes ran {r['probe_at']:.1f} s after the kill, outside the gap "
            f"({lockdown_after + 1:.0f}–{restart_sec - 5:.0f} s)"
        )
    if r["copy"] != EPERM:
        problems.append(f"an exec off /usr during the gap gave errno {r['copy']}, not EPERM")
    if r["connect"] != EPERM:
        problems.append(f"a connect to the host during the gap gave errno {r['connect']}, not EPERM")
    if r["usr"] != 0:
        problems.append(
            f"/usr/bin/true in the PrivateTmp, ProtectSystem probe gave errno {r['usr']} during the gap: the "
            "lockdown refused /usr in a namespace copy (S5 §3.1)"
        )
    return problems


def shutdown_problems(r: dict, *, lockdown_after: float = 5.0) -> list[str]:
    """What drivers/shutdown_probe.py's line says went wrong (S5 §4.3 step 7): before the
    lockdown could arm after systemd-shutdown's broadcast an exec off /usr and a connect went
    through; after it both were refused with EPERM; and no exitrd was built (open question
    12a)."""
    problems = []
    early, late = r["early"], r["late"]
    if early["at"] > lockdown_after - 1.5:
        problems.append(f"the early probes ran {early['at']:.1f} s after the broadcast: too late to see the lockdown off")
    if (early["copy"], early["connect"]) != (0, 0):
        problems.append(
            f"at {early['at']:.1f} s an exec off /usr and a connect gave errno {early['copy']} and "
            f"{early['connect']}: the positive controls failed"
        )
    if late["at"] < lockdown_after + 1:
        problems.append(f"the late probes ran {late['at']:.1f} s after the broadcast: too early for the lockdown")
    if (late["copy"], late["connect"]) != (EPERM, EPERM):
        problems.append(
            f"at {late['at']:.1f} s an exec off /usr and a connect gave errno {late['copy']} and "
            f"{late['connect']}, not EPERM: the lockdown did not hold after the broadcast"
        )
    if r["exitrd"]:
        problems.append(
            "/run/initramfs/shutdown existed at the broadcast: an exitrd runs after the lockdown arms "
            "(S5 §2.8; open question 12a)"
        )
    return problems


REMOUNT_FAILED = re.compile(r"Failed to remount '([^']*)' read-only: ([^\r\n]*)")
UNMOUNT_FAILED = re.compile(r"Failed to unmount (\S+): ([^\r\n]*)")
OPTION_REJECTED = re.compile(r"[a-z0-9]+: Bad value for '[^']*'")
# /etc, or where systemd-shutdown moves it once it is busy (umount.c: a random u64 in hex).
ETC_OR_MOVED = re.compile(r"/etc|/run/shutdown/mounts/[0-9a-f]{16}")


def final_mount_failures(console: str) -> list[str]:
    """What the console says the final shutdown could not do with its mounts: each mount
    systemd-shutdown could not remount read-only, then each it could not unmount, with its
    error, then each option the filesystem rejected and how often. systemd-shutdown passes a
    mount's options back from mountinfo, so an option the kernel shows but does not take
    (btrfs's empty "compress=", which a top-level mount without compress in the initrd made)
    fails every remount. It unmounts from a fork of PID 1, (sd-umount), which Sentinel's
    unmount guard refused /etc until it let systemd-shutdown's forks through. Only the last
    try's failures reach the console (earlier ones are logged at info level), so each line is
    one the shutdown gave up on. "Unable to finalize remaining file systems" is not counted:
    it also covers the DM devices, the encrypted root's among them.

    One failure is expected and left out: /etc busy (or its moved copy, which systemd-shutdown
    makes of a busy mount, busy still). AIOS builds no exitrd (S5 §2.8), so systemd-shutdown
    is PID 1 to the end, and glibc's loader keeps /etc/ld.so.cache mapped in every dynamic
    process -- systemd-shutdown too, which execs with /etc mounted (gauntlet run 5). /etc
    was remounted read-only with the rest of its btrfs superblock first, so nothing is left
    writable. A refusal (EPERM) of it, or a second busy mount, is still reported."""
    problems = [
        f"remount {m.group(1)} read-only: {m.group(2).strip()}" for m in REMOUNT_FAILED.finditer(console)
    ]
    etc_pinned = False
    for m in UNMOUNT_FAILED.finditer(console):
        path, err = m.group(1), m.group(2).strip()
        if not etc_pinned and err == "Device or resource busy" and ETC_OR_MOVED.fullmatch(path):
            etc_pinned = True
            continue
        problems.append(f"unmount {path}: {err}")
    rejected = OPTION_REJECTED.findall(console)
    for what in dict.fromkeys(rejected):
        problems.append(f"{what} ({rejected.count(what)} times)")
    return problems


def gap_in(low_ms: int, high_ms: int) -> Callable[[dict], bool]:
    """A lockdown-gap alert's key: a gap of a length only the row's RestartSec drop-in makes."""

    def key(alert: dict) -> bool:
        event = alert.get("event") or {}
        return event.get("on") == "lockdown" and low_ms <= event.get("gapMs", -1) <= high_ms

    return key


def since_beat_in(low_ms: int, high_ms: int) -> Callable[[dict], bool]:
    """An unclean-restart alert's key: a last heartbeat as old as only the drop-in makes it."""

    def key(alert: dict) -> bool:
        event = alert.get("event") or {}
        return event.get("on") == "start" and low_ms <= event.get("sinceHeartbeatMs", -1) <= high_ms

    return key


def beacon_problems(report: dict, accepted: int, pid: int, interval_ms: int = 5000) -> list[str]:
    """What drivers/beacon_report.py's attempts and the host's accept count say went wrong: at
    least six connections the host accepted (never counted on the guest's attempt), a mean
    interval within 15 % of the beacon's, a coefficient of variation at most 0.2 (the
    detector's default max_cov)."""
    problems = []
    if report["pid"] != pid:
        problems.append(f"the log is pid {report['pid']}'s, not the beacon's ({pid})")
    opened = [t for _, t, err in report["attempts"] if err == 0]
    if len(opened) < 6:
        problems.append(f"{len(opened)} connects opened in the guest, want ≥ 6")
    if accepted < 6:
        problems.append(f"the host accepted {accepted} connections, want ≥ 6")
    times = [t for _, t, _ in report["attempts"]]
    gaps = [b - a for a, b in zip(times, times[1:])]
    if len(gaps) >= 2:
        mean = statistics.fmean(gaps)
        cov = statistics.pstdev(gaps) / mean
        if not 0.85 * interval_ms <= mean <= 1.15 * interval_ms:
            problems.append(f"mean interval {mean:.0f} ms, want {interval_ms} ± 15 %")
        if cov > 0.2:
            problems.append(f"interval CoV {cov:.3f} > 0.2")
    return problems


@dataclass(frozen=True)
class Refusal:
    """One case of the refusal sweep (S5 §4.3 step 4). `argv`, `setup` and `cleanup` may name
    {pid} (the daemon), {cgroup} and {slice} (its cgroup directories), {store} (the alert log),
    {pin} (one of Sentinel's pins), {token}, {dest} (a cgroup to move it to), {view} (a bind
    of the store's directory) and {link}.
      helper   a gauntlet helper, refused at `step` with EPERM, no success marker
      maps     bpf_tamper map-ids: it runs, and Sentinel's maps are refused with EPERM
      command  a stock command under as_pid.sh: it fails, `output` in what it printed
      manager  systemctl kill: PID 1 sends the signal, so the alert's process is PID 1
      systemd  refused by systemd before anything reaches the daemon: no alert
    `rule` is the refusal's alert: the critical self-guard, or the low bpf-probe-refused for
    libbpf's two-instruction feature probe (S5 §4 gauntlet, P3); `guard` its event.guard (None:
    systemd refuses first); `also` the alerts the case raises besides it, keyed by the row the
    same way (a root ptrace of anything matches the ptrace-other rule too)."""

    name: str
    kind: str
    argv: tuple[str, ...]
    guard: str | None
    step: str | None = None
    output: str = ""
    setup: str = ""
    cleanup: str = ""
    also: tuple[Expect, ...] = ()
    rule: str = "self-guard"


def _write(target: str) -> tuple[str, ...]:
    return (f"{BIN}/try_write", "open", target, "{token}")


REFUSALS: tuple[Refusal, ...] = (
    Refusal("kill -9", "command", ("/usr/bin/kill", "-9", "{pid}"), "signal", output="not permitted"),
    Refusal("systemctl kill -s KILL", "manager", ("systemctl", "kill", "-s", "KILL", UNIT), "signal"),
    Refusal("systemctl kill -s TERM", "manager", ("systemctl", "kill", "-s", "TERM", UNIT), "signal"),
    Refusal("systemctl stop the unit", "systemd", ("systemctl", "stop", UNIT), None, output="Operation refused"),
    # S5 §4.0: the slice refuses a manual stop too.
    Refusal("systemctl stop the slice", "systemd", ("systemctl", "stop", SLICE), None, output="Operation refused"),
    Refusal("cgroup.kill of its cgroup", "helper", _write("{cgroup}/cgroup.kill"), "cgroup", "open"),
    Refusal("cgroup.kill of its slice", "helper", _write("{slice}/cgroup.kill"), "cgroup", "open"),
    Refusal("cgroup.freeze of its cgroup", "helper", _write("{cgroup}/cgroup.freeze"), "cgroup", "open"),
    Refusal("cgroup.freeze of its slice", "helper", _write("{slice}/cgroup.freeze"), "cgroup", "open"),
    Refusal("memory.max of its cgroup", "helper", _write("{cgroup}/memory.max"), "cgroup", "open",
            setup="test -e {cgroup}/memory.max"),
    Refusal("memory.max of its slice", "helper", _write("{slice}/memory.max"), "cgroup", "open",
            setup="test -e {slice}/memory.max"),
    # The destination's cgroup.procs is nobody's: the move is refused at the write (S5 §1.5).
    Refusal("a move of its pid", "helper", (f"{BIN}/try_write", "write", "{dest}/cgroup.procs", "{token}", "{pid}"),
            "cgroup", "write", setup="mkdir {dest}", cleanup="rmdir {dest}"),
    Refusal("oom_score_adj", "helper", _write("/proc/{pid}/oom_score_adj"), "oom-adj", "open"),
    Refusal("ptrace attach", "helper", (f"{BIN}/ptrace_attach", "{pid}", "{token}"), "ptrace", "attach",
            also=(Expect("ptrace-other", "alerted"),)),
    Refusal("a BPF fd by id", "maps", (f"{BIN}/bpf_tamper", "map-ids", "{token}"), "bpf-fd"),
    Refusal("BPF_OBJ_GET of a pin", "helper", (f"{BIN}/bpf_tamper", "obj-get", "{pin}", "{token}"), "bpf-fd", "obj-get"),
    # Three instructions: the shape of a program, the critical bpf-load (S5 §4 gauntlet, P3).
    Refusal("a kprobe load", "helper", (f"{BIN}/bpf_tamper", "prog-kprobe", "{token}"), "bpf-load", "prog-load"),
    # libbpf's two-instruction feature probe, as systemd --user makes at every login: still
    # refused, with the low bpf-probe-refused.
    Refusal("a kprobe feature probe", "helper", (f"{BIN}/bpf_tamper", "prog-probe", "{token}"), "bpf-probe", "prog-load",
            rule="bpf-probe-refused"),
    Refusal("bpffs unmount", "command", ("umount", "/sys/fs/bpf"), "umount"),
    Refusal("a write to the alert log", "helper", _write("{store}"), "file", "open"),
    Refusal("a hardlink to the alert log", "command", ("ln", "{store}", "{link}"), "file", output="not permitted",
            cleanup="rm -f {link}"),
    Refusal("a write through a bind mount of the store", "helper",
            (f"{BIN}/try_write", "create", "{view}/{token}", "{token}"), "file", "open",
            setup="mkdir -p {view} && mount --bind /var/log/aios/sentinel {view}", cleanup="umount {view}; rmdir {view}"),
    Refusal("chattr +i on the alert log", "command", ("chattr", "+i", "{store}"), "file", output="not permitted"),
)


def fill(text: str, values: dict[str, str]) -> str:
    """A refusal's argv word or shell line with its placeholders filled."""
    return text.format_map(values)


def suggested(page: str, command: str) -> str:
    """The one line of a `sentinel explain` page that suggests `command`, without its run0: the
    harness runs it on root's console."""
    lines = [line.strip().removeprefix("run0 ") for line in page.splitlines()]
    hits = [line for line in lines if line.startswith(command)]
    assert len(hits) == 1, f"{command!r} is suggested {len(hits)} times in:\n{page}"
    return hits[0]


def dump_commands(cursor: Cursor | None) -> list[tuple[str, str]]:
    """S5 §4.2's failure dump: the daemon's alerts (the newest 50, to keep the serial console
    short), its status, and the journal since the row's cursor."""
    cmds = [
        ("sentinel alerts --json (newest 50)", "sentinel alerts --json --limit 50"),
        ("sentinel status", "sentinel status"),
    ]
    if cursor is not None and cursor.journal:
        cmds.append((
            "journal since the row's cursor",
            f"journalctl --no-pager --after-cursor={shlex.quote(cursor.journal)} | tail -n 400",
        ))
    else:
        cmds.append(("journal of this boot (last 400 lines)", "journalctl -b --no-pager | tail -n 400"))
    return cmds


def render_dump(name: str, sections: Sequence[tuple[str, int | None, str]]) -> str:
    parts = [f"# gauntlet failure dump: {name}\n"]
    for title, rc, output in sections:
        status = "" if rc is None else f" (exit {rc})"
        parts.append(f"\n## {title}{status}\n\n{output}\n")
    return "".join(parts)


def resync(shell: Shell, timeout: float = 15.0) -> None:
    """After a failed row the shell may still be running its command: interrupt it and wait
    for a fresh numbered result (serial.py's protocol skips the stale output)."""
    shell.serial.send("\x03")
    time.sleep(0.5)
    shell.run("true", timeout)
