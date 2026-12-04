"""Guest driver: the SysRq row's lockdown probe (S5 §4.3 step 6).

It runs as gauntlet-sysrq-probe.service with Restart=always, RestartSec=0, PrivateTmp=yes,
ProtectSystem=strict and ReadWritePaths=DIR: a mount namespace copy, in which the lockdown
must still let /usr run (S5 §3.1; the pre-§3 mount-id check refused it).

First start (no DIR/state.json): copies /usr/bin/true to DIR/true and runs the positive
controls — the copy runs, /usr/bin/true runs, a connect to HOST:PORT opens — writes
DIR/state.json, then stamps its CLOCK_MONOTONIC into DIR/alive every 100 ms until SysRq-i
SIGKILLs it with everything else.
Second start (a state, no result): the kill came at most 100 ms after the last stamp. It
quiets the console (SysRq-i raised the kernel's console loglevel to 8), sleeps until
--probe-at seconds after the kill, runs the same three probes, writes DIR/result.json and
one line "GAUNTLET-SYSRQ <json>" to --console.
A start that finds a result idles: Restart=always must not probe twice.

    sysrq_probe.py --dir DIR --host H --port P [--probe-at 7] [--console /dev/console]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable

TRUE = "/usr/bin/true"
PRINTK = Path("/proc/sys/kernel/printk")


def connect_errno(host: str, port: int, timeout: float = 2.0) -> int:
    """0 when a TCP connection opens, else its errno."""
    try:
        socket.create_connection((host, port), timeout=timeout).close()
    except OSError as err:
        return err.errno or -1
    return 0


def exec_errno(path: str) -> int:
    """0 when `path` starts (whatever it then does), else the errno of its execve."""
    try:
        subprocess.run(
            [path], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=10, check=False,
        )
    except OSError as err:
        return err.errno or -1
    return 0


def probes(d: Path, host: str, port: int) -> dict:
    return {"copy": exec_errno(str(d / "true")), "usr": exec_errno(TRUE), "connect": connect_errno(host, port)}


def write_json(path: Path, value: dict) -> None:
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(json.dumps(value))
    os.replace(tmp, path)


def arm(d: Path, host: str, port: int, beats: int | None = None, beat: float = 0.1) -> None:
    shutil.copyfile(TRUE, d / "true")
    os.chmod(d / "true", 0o755)
    write_json(d / "state.json", {"controls": probes(d, host, port)})
    n = 0
    while beats is None or n < beats:
        (d / ".alive.tmp").write_text(f"{time.monotonic():.3f}")
        os.replace(d / ".alive.tmp", d / "alive")
        n += 1
        time.sleep(beat)


def quiet(printk: Path = PRINTK) -> None:
    """Console loglevel 1, as the harness's login sets it (dmesg -n 1)."""
    try:
        printk.write_text("1")
    except OSError:
        pass


def report(
    d: Path,
    host: str,
    port: int,
    probe_at: float,
    console: str,
    *,
    now: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    printk: Path = PRINTK,
) -> dict:
    started = now()
    quiet(printk)
    killed = float((d / "alive").read_text())
    wait = killed + probe_at - now()
    if wait > 0:
        sleep(wait)
    at = now() - killed
    result = {
        "restarted_after": started - killed,
        "probe_at": at,
        **probes(d, host, port),
        "controls": json.loads((d / "state.json").read_text())["controls"],
    }
    write_json(d / "result.json", result)
    fd = os.open(console, os.O_WRONLY | os.O_APPEND | os.O_NOCTTY)
    try:
        os.write(fd, f"GAUNTLET-SYSRQ {json.dumps(result)}\r\n".encode())
    finally:
        os.close(fd)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dir", type=Path, required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--probe-at", type=float, default=7.0)
    parser.add_argument("--console", default="/dev/console")
    parser.add_argument("--beats", type=int, default=None, help="tests: stop arming after N stamps")
    parser.add_argument("--once", action="store_true", help="tests: return instead of idling")
    args = parser.parse_args(argv)
    if (args.dir / "result.json").exists():
        pass
    elif (args.dir / "state.json").exists():
        report(args.dir, args.host, args.port, args.probe_at, args.console)
    else:
        arm(args.dir, args.host, args.port, args.beats)
    while not args.once:
        signal.pause()
    return 0


if __name__ == "__main__":
    sys.exit(main())
