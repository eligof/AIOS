"""The gauntlet's row mechanics (S5 §4.2), kept apart from the VM so `make e2e-unit` covers
them: tokens, the shell lines that run a row as root or in the test user's own slice, unit
properties, the helpers' output protocol, the alert cursor and matching (poll, settle,
nothing else carries the row), the global invariants, the storm brake, the refusal table,
the budget, SysRq, shutdown and beacon arithmetic, and the failure dump."""

from __future__ import annotations

import re
import secrets
import shlex
import time
from dataclasses import dataclass
from typing import Callable, Sequence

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
