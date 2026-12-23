"""Guest driver: Sentinel's alerts, read for the gauntlet (S5 §4.2).

ListAlerts serves the whole hash-chained store (S5 §2.6), so `sentinel alerts --json` is the
source and a daemon restart forgets nothing; --since narrows what the daemon sends. Output is
one compact JSON object per line with the fields rows match on: context, ancestors and
prev_hash are dropped to keep the serial console short.

    alerts.py cursor                         {"hash": H, "ts": T} of the newest alert
    alerts.py after HASH TS [--rule R]...    every alert after the one whose hash is HASH
    alerts.py since-boot [--min SEV]         every alert of this boot (ts >= /proc/stat btime)
    alerts.py window FROM TO [--min SEV]     every alert with FROM <= ts < TO; TO "boot" is
                                             this boot's start

`after` asks from a minute before TS: alerts are stamped when they are raised and may be
stored a little out of time order. It exits 3 when HASH is not among them. Run as
/usr/bin/python3 -I alerts.py.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import subprocess
import sys
from pathlib import Path

ZERO = "0" * 64  # the cursor of an empty store: everything is after it
EPOCH = "1970-01-01T00:00:00.000Z"
MARGIN_S = 60
FIELDS = (
    "id", "ts", "rule", "severity", "action", "mode", "outcome", "message", "repeat_of", "repeat", "process", "event",
    "hash",
)
SEVERITY = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def iso(epoch: float) -> str:
    """The daemon's timestamp format: UTC, to the millisecond."""
    t = dt.datetime.fromtimestamp(epoch, dt.UTC)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def ts_seconds(ts: str) -> float:
    return dt.datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def minus(ts: str, seconds: float) -> str:
    return iso(max(0.0, ts_seconds(ts) - seconds))


def boot_time(stat: Path) -> float:
    for line in stat.read_text().splitlines():
        if line.startswith("btime "):
            return float(line.split()[1])
    raise SystemExit(f"no btime in {stat}")


def fetch(cli: str, *args: str) -> list[dict]:
    proc = subprocess.run([cli, "alerts", "--json", *args], capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"{cli} alerts --json {' '.join(args)} exited {proc.returncode}: {proc.stderr.strip()}")
    return json.loads(proc.stdout or "[]")


def reduce(alert: dict) -> dict:
    return {k: alert[k] for k in FIELDS if k in alert}


def after(alerts: list[dict], cursor: str) -> list[dict] | None:
    if cursor == ZERO:
        return alerts
    for i, alert in enumerate(alerts):
        if alert.get("hash") == cursor:
            return alerts[i + 1 :]
    return None


def at_least(alerts: list[dict], minimum: str) -> list[dict]:
    floor = SEVERITY[minimum]
    return [a for a in alerts if SEVERITY.get(a.get("severity", ""), 0) >= floor]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cli", default="sentinel")
    parser.add_argument("--stat", type=Path, default=Path("/proc/stat"))
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("cursor")
    after_cmd = sub.add_parser("after")
    after_cmd.add_argument("hash")
    after_cmd.add_argument("ts")
    after_cmd.add_argument("--rule", action="append", default=[])
    boot_cmd = sub.add_parser("since-boot")
    boot_cmd.add_argument("--min", default="info", choices=list(SEVERITY))
    window_cmd = sub.add_parser("window")
    window_cmd.add_argument("start")
    window_cmd.add_argument("end")
    window_cmd.add_argument("--min", default="info", choices=list(SEVERITY))
    args = parser.parse_args(argv)

    if args.cmd == "cursor":
        newest = fetch(args.cli, "--limit", "1")
        last = newest[-1] if newest else {"hash": ZERO, "ts": EPOCH}
        print(json.dumps({"hash": last["hash"], "ts": last["ts"]}))
        return 0
    if args.cmd == "after":
        out = after(fetch(args.cli, "--since", minus(args.ts, MARGIN_S)), args.hash)
        if out is None:
            print(json.dumps({"error": "cursor not among the alerts", "hash": args.hash, "ts": args.ts}))
            return 3
        if args.rule:
            out = [a for a in out if a.get("rule") in args.rule]
    elif args.cmd == "since-boot":
        out = at_least(fetch(args.cli, "--since", iso(boot_time(args.stat))), args.min)
    else:
        end = iso(boot_time(args.stat)) if args.end == "boot" else args.end
        out = [a for a in at_least(fetch(args.cli, "--since", args.start), args.min) if a["ts"] < end]
    for alert in out:
        print(json.dumps(reduce(alert), separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
