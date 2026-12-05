"""Guest driver: the budget row (S5 §4.3 step 5, core spec §13), timed in the guest.

sentineld's CPU time over --seconds from its unit cgroup's cpu.stat (usage_usec; the cgroup
holds sentineld alone), and its VmRSS with RssAnon, RssFile and RssShmem from
/proc/<pid>/status (read-mode procfs access to the daemon passes unreported since S5 §1).
RssFile holds the BPF ring mappings (EVENTS 8 MiB and COMMITS 4 MiB) once their pages
are touched. Prints one JSON line of raw numbers; the harness does the arithmetic
(rows.budget_problems).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

RSS_KEYS = ("VmRSS", "RssAnon", "RssFile", "RssShmem")


def prop(unit: str, name: str, systemctl: str) -> str:
    out = subprocess.run(
        [systemctl, "show", f"--property={name}", "--value", unit], capture_output=True, text=True, check=True
    )
    return out.stdout.strip()


def usage_usec(cpu_stat: str) -> int:
    for line in cpu_stat.splitlines():
        key, _, value = line.partition(" ")
        if key == "usage_usec":
            return int(value)
    raise ValueError("no usage_usec in cpu.stat")


def rss_kib(status: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in status.splitlines():
        key, _, rest = line.partition(":")
        if key in RSS_KEYS:
            out[key] = int(rest.split()[0])
    if "VmRSS" not in out:
        raise ValueError("no VmRSS in status")
    return out


def measure(args: argparse.Namespace) -> dict:
    pid0 = int(prop(args.unit, "MainPID", args.systemctl))
    cgroup = Path(args.cgroup_root) / prop(args.unit, "ControlGroup", args.systemctl).lstrip("/")
    usage0 = usage_usec((cgroup / "cpu.stat").read_text())
    t0 = time.monotonic()
    time.sleep(args.seconds)
    usage1 = usage_usec((cgroup / "cpu.stat").read_text())
    wall = time.monotonic() - t0
    pid1 = int(prop(args.unit, "MainPID", args.systemctl))
    rss = rss_kib((Path(args.proc) / str(pid1) / "status").read_text())
    return {
        "reader_pid": os.getpid(), "pid0": pid0, "pid1": pid1, "cgroup": str(cgroup),
        "usage_usec0": usage0, "usage_usec1": usage1, "wall_s": wall,
        "rss_kib": rss["VmRSS"], "rss_anon_kib": rss.get("RssAnon", 0),
        "rss_file_kib": rss.get("RssFile", 0), "rss_shmem_kib": rss.get("RssShmem", 0),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--unit", default="aios-sentinel.service")
    parser.add_argument("--systemctl", default="systemctl")
    parser.add_argument("--cgroup-root", default="/sys/fs/cgroup")
    parser.add_argument("--proc", default="/proc")
    parser.add_argument("--seconds", type=float, default=60.0)
    print(json.dumps(measure(parser.parse_args(argv))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
