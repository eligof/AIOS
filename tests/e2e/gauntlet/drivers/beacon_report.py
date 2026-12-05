"""Guest driver: the simulated beacon's log as one JSON line (S5 §4.2, a timing row).

    beacon_report.py LOG   {"pid": P, "token": T, "attempts": [[n, ms, errno], ...]}

errno 0 is a connection that opened. Times are the beacon's own CLOCK_MONOTONIC
milliseconds; the harness computes the intervals (rows.beacon_problems).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path


def parse(text: str) -> dict:
    head = re.match(r"# pid=(\d+) token=(\S+)", text)
    if head is None:
        raise ValueError("no '# pid=… token=…' line: not a beacon log")
    attempts = []
    for line in text.splitlines()[1:]:
        n, ms, result = line.split()
        attempts.append([int(n), int(ms), 0 if result == "ok" else int(result.removeprefix("errno="))])
    return {"pid": int(head.group(1)), "token": head.group(2), "attempts": attempts}


if __name__ == "__main__":
    print(json.dumps(parse(Path(sys.argv[1]).read_text())))
