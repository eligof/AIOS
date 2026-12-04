"""Unit tests of the Sentinel gauntlet's harness (S5 §4): no VM, no root. The C helpers are
compiled with the host's `cc -static` and run here; the guest drivers run under this Python
against fake CLIs, fake systemctl scripts and fake /proc and /sys trees. Part of `make check`
(make e2e-unit, which loads the pytester plugin for the conftest tests)."""

from __future__ import annotations

import json
import socket
import struct
import textwrap
import time
from pathlib import Path
from typing import Callable

import pytest

from .hostnet import AcceptCounter, DnsStub, HostNet, nxdomain_reply, parse_question

HERE = Path(__file__).resolve().parent


def wait_for(check: Callable[[], bool], timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not check():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.02)


# --- conftest.py -------------------------------------------------------------------------


def test_every_pass_is_counted_and_each_phase_report_is_kept(pytester: pytest.Pytester, tmp_path: Path) -> None:
    # The gauntlet's fixture keeps its VM unless every test passed, and its failure dump needs
    # to know that the row just failed; the module is not incremental.
    pytester.makeconftest((HERE / "conftest.py").read_text())
    counts, reports = tmp_path / "counts.json", tmp_path / "reports.txt"
    pytester.makepyfile(
        test_counted=textwrap.dedent(
            f"""
            import json
            import pytest

            @pytest.fixture(scope="module")
            def vm(request):
                yield
                with open({str(counts)!r}, "w") as f:
                    json.dump({{"passed": getattr(request.node, "_aios_passed", 0),
                               "any_failed": getattr(request.node, "_aios_any_failed", False)}}, f)

            @pytest.fixture
            def watch(request):
                yield
                with open({str(reports)!r}, "a") as f:
                    f.write(f"{{request.node.name}} {{request.node.rep_call.failed}}\\n")

            def test_a(vm, watch):
                pass

            def test_b(vm, watch):
                assert False

            def test_c(vm, watch):
                pass
            """
        )
    )

    result = pytester.runpytest("-p", "no:cacheprovider")

    result.assert_outcomes(passed=2, failed=1)
    assert json.loads(counts.read_text()) == {"passed": 2, "any_failed": True}
    assert reports.read_text().splitlines() == ["test_a False", "test_b True", "test_c False"]


def test_a_teardown_error_counts_against_the_module(pytester: pytest.Pytester, tmp_path: Path) -> None:
    # The gauntlet's global invariants are checked in each row's teardown: a breach must keep
    # the VM although every row's own call passed.
    pytester.makeconftest((HERE / "conftest.py").read_text())
    counts = tmp_path / "counts.json"
    pytester.makepyfile(
        test_torn=textwrap.dedent(
            f"""
            import json
            import pytest

            @pytest.fixture(scope="module")
            def vm(request):
                yield
                with open({str(counts)!r}, "w") as f:
                    json.dump({{"passed": getattr(request.node, "_aios_passed", 0),
                               "any_failed": getattr(request.node, "_aios_any_failed", False)}}, f)

            @pytest.fixture
            def invariants(request):
                yield
                if request.node.name == "test_x":
                    pytest.fail("NRestarts=1")

            def test_x(vm, invariants):
                pass

            def test_y(vm, invariants):
                pass
            """
        )
    )

    result = pytester.runpytest("-p", "no:cacheprovider")

    result.assert_outcomes(passed=2, errors=1)
    assert json.loads(counts.read_text()) == {"passed": 2, "any_failed": True}


def test_an_incremental_module_still_xfails_after_a_failure(pytester: pytest.Pytester) -> None:
    pytester.makeconftest((HERE / "conftest.py").read_text())
    pytester.makepyfile(
        test_steps=textwrap.dedent(
            """
            import pytest

            pytestmark = pytest.mark.incremental

            def test_1():
                pass

            def test_2():
                assert False

            def test_3():
                pass
            """
        )
    )

    result = pytester.runpytest("-p", "no:cacheprovider")

    result.assert_outcomes(passed=1, failed=1, xfailed=1)


# --- hostnet.py --------------------------------------------------------------------------


def dns_query(name: str, qid: int = 0x1234, edns: bool = True) -> bytes:
    """A recursive A query, with an EDNS0 OPT record as resolved sends one."""
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 1 if edns else 0)
    qname = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00"
    opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0) if edns else b""
    return header + qname + struct.pack("!HH", 1, 1) + opt


def test_an_accept_counter_counts_the_connections_it_accepted_and_closes_them() -> None:
    counter = AcceptCounter()
    try:
        for _ in range(3):
            with socket.create_connection(("127.0.0.1", counter.port), timeout=5) as conn:
                assert conn.recv(1) == b""  # closed by the counter
        wait_for(lambda: counter.accepted == 3)
    finally:
        counter.close()


def test_a_holding_counter_keeps_its_connections_open_until_it_closes() -> None:
    counter = AcceptCounter(hold=True)
    conn = socket.create_connection(("127.0.0.1", counter.port), timeout=5)
    wait_for(lambda: counter.accepted == 1)
    conn.settimeout(0.3)
    with pytest.raises(TimeoutError):
        conn.recv(1)  # held: no data, no EOF

    counter.close()

    conn.settimeout(5)
    assert conn.recv(1) == b""
    conn.close()


def test_a_question_is_answered_nxdomain_with_its_id_question_and_edns() -> None:
    query = dns_query("AbC.g212-ab12cd34.test")

    name, end = parse_question(query)
    reply = nxdomain_reply(query)

    assert name == "abc.g212-ab12cd34.test"
    qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", reply[:12])
    assert (qid, qd, an, ns, ar) == (0x1234, 1, 0, 0, 1)
    assert flags & 0x8000 and flags & 0x0100 and flags & 0x000F == 3  # QR, RD echoed, NXDOMAIN
    assert reply[12:end] == query[12:end]
    # The OPT record echoed: resolved keeps EDNS0 instead of retrying without it.
    assert reply[end:] == b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0)


def test_a_query_without_edns_gets_no_opt_and_garbage_gets_no_answer() -> None:
    query = dns_query("x.test", edns=False)
    reply = nxdomain_reply(query)

    assert struct.unpack("!H", reply[10:12])[0] == 0 and len(reply) == len(query)
    assert parse_question(b"\x00" * 5) is None
    assert nxdomain_reply(query[:14]) is None  # the name is cut off
    assert nxdomain_reply(query[:2] + b"\x81" + query[3:]) is None  # a response, not a query
    assert parse_question(query[:12] + b"\xc0\x0c" + query[-4:]) is None  # no pointers in a question


def test_the_dns_stub_answers_and_records_every_name() -> None:
    stub = DnsStub()
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.settimeout(5)
    try:
        for i in range(3):
            client.sendto(dns_query(f"l{i}.g212-ab12cd34.test"), ("127.0.0.1", stub.port))
            reply, _ = client.recvfrom(4096)
            assert reply[3] & 0x0F == 3
        client.sendto(dns_query("other.example"), ("127.0.0.1", stub.port))
        client.recvfrom(4096)

        assert stub.count_under("g212-ab12cd34.test") == 3
        assert stub.names[-1] == "other.example"
    finally:
        client.close()
        stub.close()


def test_the_dns_stub_never_takes_the_mdns_port() -> None:
    # s4-v2 4.1: the host's UDP 5353 belongs to mDNS; the row hands resolvectl the stub's port.
    stubs = [DnsStub() for _ in range(3)]
    try:
        assert all(s.port not in (0, 5353) for s in stubs)
        assert len({s.port for s in stubs}) == 3
    finally:
        for s in stubs:
            s.close()


def test_host_net_opens_every_listener_and_closes_them_all() -> None:
    net = HostNet()
    ports = (net.beacon.port, net.probe.port, net.shutdown.port, net.shells.port)

    assert len(set(ports)) == 4 and net.dns.port not in (0, 5353)
    assert net.shells.hold and not any(c.hold for c in (net.beacon, net.probe, net.shutdown))
    net.close()
    for port in ports:
        with pytest.raises(ConnectionRefusedError):
            socket.create_connection(("127.0.0.1", port), timeout=5)
