"""Guest driver: the reboot row's lockdown probe (S5 §4.3 step 7).

It runs as gauntlet-shutdown-probe.service with DefaultDependencies=no in
gauntletprobe.slice (DefaultDependencies=no too), so the manager never stops it and it
lives until systemd-shutdown's final broadcast. It copies /usr/bin/true to DIR/true, writes
DIR/armed, ignores SIGHUP, and takes the first SIGTERM — that broadcast; the daemon gets its
own and exits — as time zero. At --early seconds a copy of /usr/bin/true runs and a connect
to HOST:PORT opens: the daemon's last beat is under 1.5 s old. At --late seconds both fail
with EPERM: lockdown_after (5 s) has passed. It also records whether --exitrd exists (an
exitrd built for this shutdown). Then it opens --tty, writes one line
"GAUNTLET-SHUTDOWN <json>" and exits, so systemd-shutdown goes on. The tty is opened only to
write: serial-getty@ttyS0 stops during the shutdown and its TTYVHangup=yes hangs the tty up,
after which an fd opened before writes EIO (gauntlet run 2).

    shutdown_probe.py --dir DIR --host H --port P [--tty /dev/ttyS0] [--early 1] [--late 7]
                      [--exitrd /run/initramfs/shutdown]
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

TRUE = "/usr/bin/true"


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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dir", type=Path, required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--tty", default="/dev/ttyS0")
    parser.add_argument("--early", type=float, default=1.0)
    parser.add_argument("--late", type=float, default=7.0)
    parser.add_argument("--exitrd", default="/run/initramfs/shutdown")
    args = parser.parse_args(argv)

    shutil.copyfile(TRUE, args.dir / "true")
    os.chmod(args.dir / "true", 0o755)
    times: list[float] = []

    def on_term(signum: int, frame: object) -> None:
        if not times:
            times.append(time.monotonic())

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    (args.dir / "armed").write_text(str(os.getpid()))
    while not times:
        time.sleep(0.05)  # interrupted by the SIGTERM; no race with a check-then-pause
    t0 = times[0]

    def probe_at(seconds: float) -> dict:
        wait = t0 + seconds - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        at = time.monotonic() - t0
        return {"at": at, "copy": exec_errno(str(args.dir / "true")), "connect": connect_errno(args.host, args.port)}

    early = probe_at(args.early)
    exitrd = Path(args.exitrd).exists()
    late = probe_at(args.late)
    result = {"early": early, "late": late, "exitrd": exitrd}
    tty = os.open(args.tty, os.O_WRONLY | os.O_APPEND | os.O_NOCTTY)
    try:
        os.write(tty, f"GAUNTLET-SHUTDOWN {json.dumps(result)}\r\n".encode())
    finally:
        os.close(tty)
    return 0


if __name__ == "__main__":
    sys.exit(main())
