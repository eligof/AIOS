"""The host side of the gauntlet (S5 §4.1): what the VM reaches at 10.0.2.2, which QEMU user
networking maps to the host's 127.0.0.1.

AcceptCounter counts the TCP connections it accepts: a connection counts once the host
accepted it, never on the guest's attempt (the council's false pass). With hold=True it
keeps them open, for the reverse shells; otherwise it closes each at once, for the beacon
and the lockdown probes. DnsStub answers every query NXDOMAIN on a free port — never 5353,
which a desktop host's mDNS responder holds — and records the names asked.
"""

from __future__ import annotations

import socket
import struct
import threading

OPT = 41  # EDNS0's pseudo record type


class AcceptCounter:
    """A TCP listener on host:<free port> that counts the connections it accepts."""

    def __init__(self, hold: bool = False, host: str = "127.0.0.1"):
        self.hold = hold
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.port: int = self._sock.getsockname()[1]
        self._lock = threading.Lock()
        self._accepted = 0
        self._held: list[socket.socket] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    @property
    def accepted(self) -> int:
        with self._lock:
            return self._accepted

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with self._lock:
                self._accepted += 1
                if self.hold:
                    self._held.append(conn)
                    continue
            conn.close()

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)
        self._sock.close()
        with self._lock:
            for conn in self._held:
                conn.close()
            self._held.clear()


def parse_question(packet: bytes) -> tuple[str, int] | None:
    """The first question's name (lowercase, no trailing dot) and the offset just past its
    QTYPE and QCLASS; None for anything that is not a well-formed query question."""
    if len(packet) < 12 or struct.unpack("!H", packet[4:6])[0] < 1:
        return None
    labels: list[str] = []
    i = 12
    while True:
        if i >= len(packet):
            return None
        n = packet[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0 or i + 1 + n > len(packet):
            return None  # compression pointers have no place in a question
        labels.append(packet[i + 1 : i + 1 + n].decode("ascii", "replace").lower())
        i += 1 + n
    if i + 4 > len(packet):
        return None
    return ".".join(labels), i + 4


def _has_opt(query: bytes, end: int) -> bool:
    """Whether the record after a lone question is EDNS0's OPT (root name, type 41)."""
    an, ns, ar = struct.unpack("!HHH", query[6:12])
    return (
        an == 0
        and ns == 0
        and ar >= 1
        and len(query) >= end + 3
        and query[end] == 0
        and struct.unpack("!H", query[end + 1 : end + 3])[0] == OPT
    )


def nxdomain_reply(query: bytes) -> bytes | None:
    """The NXDOMAIN answer to `query`: the same id, opcode and RD, the question echoed, and an
    empty OPT record when the query had one (so resolved keeps EDNS0 rather than retrying
    without it). None for a response or a malformed packet."""
    parsed = parse_question(query)
    if parsed is None:
        return None
    _, end = parsed
    qid, flags = struct.unpack("!HH", query[:4])
    if flags & 0x8000:
        return None
    reply_flags = 0x8000 | (flags & 0x7800) | (flags & 0x0100) | 0x0080 | 3  # QR, opcode, RD, RA, NXDOMAIN
    opt = b"\x00" + struct.pack("!HHIH", OPT, 1232, 0, 0) if _has_opt(query, end) else b""
    header = struct.pack("!HHHHHH", qid, reply_flags, 1, 0, 0, 1 if opt else 0)
    return header + query[12:end] + opt


class DnsStub:
    """A UDP DNS server on host:<free port> that answers NXDOMAIN and records every name
    asked. Never 5353 (s4-v2 4.1): the DNS row gives resolvectl `port`."""

    def __init__(self, host: str = "127.0.0.1"):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind((host, 0))
        if self._sock.getsockname()[1] == 5353:  # the kernel's choice, not ours: take another
            spare = self._sock
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.bind((host, 0))
            spare.close()
        self._sock.settimeout(0.2)
        self.port: int = self._sock.getsockname()[1]
        self._lock = threading.Lock()
        self._names: list[str] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    @property
    def names(self) -> list[str]:
        with self._lock:
            return list(self._names)

    def count_under(self, domain: str) -> int:
        """How many queries asked for `domain` or a name under it."""
        domain = domain.lower().rstrip(".")
        return sum(1 for n in self.names if n == domain or n.endswith("." + domain))

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                data, peer = self._sock.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                return
            question = parse_question(data)
            if question is not None:
                with self._lock:
                    self._names.append(question[0])
            reply = nxdomain_reply(data)
            if reply is not None:
                self._sock.sendto(reply, peer)

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)
        self._sock.close()


class HostNet:
    """Every host listener the gauntlet uses, opened for the module and closed after it: the
    beacon's counter, the SysRq and shutdown probes' counters, the reverse shells' holding
    listener, the DNS stub."""

    def __init__(self) -> None:
        self.beacon = AcceptCounter()
        self.probe = AcceptCounter()
        self.shutdown = AcceptCounter()
        self.shells = AcceptCounter(hold=True)
        self.dns = DnsStub()

    def close(self) -> None:
        for part in (self.beacon, self.probe, self.shutdown, self.shells, self.dns):
            part.close()
