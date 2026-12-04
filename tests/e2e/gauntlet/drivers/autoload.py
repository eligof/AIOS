"""Guest driver: the module-autoload-user row (S5 §3.5), run as the user. It announces its pid
in the helpers' protocol, then asks for sockets of protocol families no loaded module
provides, so the kernel requests "net-pf-N" modules in this process's context (as the VM
scenario's autoload.c does), and prints how many were refused.

    autoload.py TOKEN
"""

from __future__ import annotations

import os
import socket
import sys
from typing import Callable, TextIO

FAMILIES = (4, 5, 9, 12, 19, 21, 29, 30, 35, 36, 37, 41, 42, 43)


def run(token: str, families: tuple[int, ...] = FAMILIES, make_socket: Callable = socket.socket, out: TextIO = sys.stdout) -> int:
    print(f"GAUNTLET pid={os.getpid()} token={token}", file=out, flush=True)
    refused = 0
    for family in families:
        try:
            make_socket(family, socket.SOCK_DGRAM, 0).close()
        except OSError:
            refused += 1
    print(f"GAUNTLET autoload refused={refused} of={len(families)}", file=out)
    print(f"GAUNTLET-OK {token}", file=out, flush=True)
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: autoload.py TOKEN", file=sys.stderr)
        sys.exit(2)
    sys.exit(run(sys.argv[1]))
