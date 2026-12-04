"""Guest driver: the DNS-tunnel row's lookups (S5 §4.1). COUNT lookups of a random
24-character [a-z0-9] label under DOMAIN through the system resolver (NSS → resolved), which
the row has pointed at the host's stub. Each label carries about 4.2 bits of entropy per
character, above the detector's 3.5. Prints one JSON line.

    dns_burst.py --count 50 --domain g212-ab12cd34.test
"""

from __future__ import annotations

import argparse
import json
import math
import random
import socket
import sys
from collections import Counter

ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"


def label(rng: random.Random, length: int = 24) -> str:
    return "".join(rng.choice(ALPHABET) for _ in range(length))


def shannon(text: str) -> float:
    counts = Counter(text)
    return -sum(c / len(text) * math.log2(c / len(text)) for c in counts.values())


def run(count: int, domain: str, resolve=socket.getaddrinfo, rng: random.Random | None = None) -> dict:
    rng = rng or random.SystemRandom()
    answered = failed = 0
    bits = []
    for _ in range(count):
        first = label(rng)
        bits.append(shannon(first))
        try:
            resolve(f"{first}.{domain}", None)
            answered += 1
        except socket.gaierror:
            failed += 1
    return {"sent": count, "answered": answered, "failed": failed, "min_bits": min(bits)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--count", type=int, default=50)
    parser.add_argument("--domain", required=True)
    args = parser.parse_args(argv)
    print(json.dumps(run(args.count, args.domain)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
