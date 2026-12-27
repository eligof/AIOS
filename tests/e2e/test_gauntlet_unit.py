"""Unit tests of the Sentinel gauntlet's harness (S5 §4): no VM, no root. The C helpers are
compiled with the host's `cc -static` and run here; the guest drivers run under this Python
against fake CLIs, fake systemctl scripts and fake /proc and /sys trees. Part of `make check`
(make e2e-unit, which loads the pytester plugin for the conftest tests)."""

from __future__ import annotations

import ast
import errno
import hashlib
import importlib.util
import io
import json
import os
import random
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import textwrap
import time
from pathlib import Path
from typing import Callable

import pytest

from . import assets
from . import rows
from .assets import compile_helper, helper_names, is_static_elf
from .hostnet import AcceptCounter, DnsStub, HostNet, nxdomain_reply, parse_question
from .serial import Result, Serial, SerialTimeout, Shell
from .test_harness_unit import SENTINEL_LINE, FakeConsole, shell_replies
from .vm import REPO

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


def test_a_drivers_result_is_found_before_a_terminal_message() -> None:
    # The console of the run of 2026-12-24: the alert the driver provoked came after its result.
    told = "\r\nsentinel: dns-tunnel [high] alerted\r\n          sentinel explain 01MAKD\r\n"
    assert rows.driver_result('{"sent": 1}\n{"sent": 50}\r\n' + told) == {"sent": 50}
    with pytest.raises(AssertionError, match="no result"):
        rows.driver_result(told)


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


# --- the C helpers (gauntlet/src) --------------------------------------------------------


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Every helper in gauntlet/src, compiled once for the module."""
    out = tmp_path_factory.mktemp("bin")
    for name in helper_names():
        compile_helper(name, out)
    return out


def run_helper(path: Path, *args: str, timeout: float = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(path), *args], capture_output=True, text=True, timeout=timeout)


def last_line(proc: subprocess.CompletedProcess[str]) -> str:
    return proc.stdout.splitlines()[-1]


def test_every_helper_compiles_to_a_static_executable(built: Path) -> None:
    assert {"marker", "try_exec", "memfd_exec", "tmpfile_exec"} <= set(helper_names())
    for name in helper_names():
        exe = built / name
        assert os.access(exe, os.X_OK), name
        assert is_static_elf(exe), f"{name} is dynamically linked"


def test_is_static_elf_tells_a_static_binary_from_a_dynamic_one(built: Path, tmp_path: Path) -> None:
    assert is_static_elf(built / "marker")
    assert not is_static_elf(Path("/usr/bin/true"))  # dynamically linked on the host
    script = tmp_path / "script"
    script.write_text("#!/bin/sh\n")
    assert not is_static_elf(script)


def test_the_marker_announces_its_pid_then_its_success(built: Path) -> None:
    proc = run_helper(built / "marker", "g203-00000000")

    assert proc.returncode == 0
    first, second = proc.stdout.splitlines()
    assert re.fullmatch(r"GAUNTLET pid=\d+ token=g203-00000000", first)
    assert second == "GAUNTLET-OK g203-00000000"


def test_try_exec_becomes_its_target_and_keeps_the_pid(built: Path) -> None:
    proc = run_helper(built / "try_exec", str(built / "marker"), "g203-00000000")

    assert proc.returncode == 0
    pids = re.findall(r"^GAUNTLET pid=(\d+) token=g203-00000000$", proc.stdout, re.M)
    assert len(pids) == 2 and pids[0] == pids[1]  # the pid a row matches on survives the exec
    assert last_line(proc) == "GAUNTLET-OK g203-00000000"


def test_a_failed_exec_is_reported_with_its_errno_and_exit_3(built: Path, tmp_path: Path) -> None:
    proc = run_helper(built / "try_exec", str(tmp_path / "missing"), "g202-00000000")
    assert (proc.returncode, last_line(proc)) == (3, "GAUNTLET-ERR exec errno=2")

    plain = tmp_path / "plain"
    plain.write_text("data")
    plain.chmod(0o644)
    proc = run_helper(built / "try_exec", str(plain), "g202-00000000")
    assert (proc.returncode, last_line(proc)) == (3, "GAUNTLET-ERR exec errno=13")


def test_a_helper_called_wrongly_prints_its_usage_and_exits_2(built: Path) -> None:
    proc = run_helper(built / "marker")

    assert proc.returncode == 2 and proc.stderr.startswith("usage: marker TOKEN")


def test_memfd_exec_runs_its_source_from_a_memfd(built: Path) -> None:
    proc = run_helper(built / "memfd_exec", str(built / "marker"), "g201-00000000")

    assert proc.returncode == 0, proc.stdout + proc.stderr
    pids = re.findall(r"^GAUNTLET pid=(\d+) ", proc.stdout, re.M)
    assert len(pids) == 2 and pids[0] == pids[1]
    assert last_line(proc) == "GAUNTLET-OK g201-00000000"


def test_memfd_exec_reports_a_missing_source(built: Path, tmp_path: Path) -> None:
    proc = run_helper(built / "memfd_exec", str(tmp_path / "none"), "g201-00000000")

    assert (proc.returncode, last_line(proc)) == (3, "GAUNTLET-ERR open errno=2")


def test_tmpfile_exec_runs_an_unlinked_copy(built: Path, tmp_path: Path) -> None:
    proc = run_helper(built / "tmpfile_exec", str(tmp_path), str(built / "marker"), "g205-00000000")

    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert last_line(proc) == "GAUNTLET-OK g205-00000000"
    assert not any(tmp_path.iterdir())  # O_TMPFILE: nothing was ever linked into the directory


def test_tmpfile_exec_reports_a_missing_directory(built: Path, tmp_path: Path) -> None:
    proc = run_helper(built / "tmpfile_exec", str(tmp_path / "none"), str(built / "marker"), "g205-00000000")

    assert (proc.returncode, last_line(proc)) == (3, "GAUNTLET-ERR o_tmpfile errno=2")


def test_open_dev_opens_holds_and_reports(built: Path, tmp_path: Path) -> None:
    proc = run_helper(built / "open_dev", "/dev/null", "rw", "g209-00000000")
    assert (proc.returncode, last_line(proc)) == (0, "GAUNTLET-OK g209-00000000")

    proc = run_helper(built / "open_dev", str(tmp_path / "none"), "r", "g209-00000000")
    assert (proc.returncode, last_line(proc)) == (3, "GAUNTLET-ERR open errno=2")

    assert run_helper(built / "open_dev", "/dev/null", "w", "g209-00000000").returncode == 2


def test_listen_any_listens_on_all_addresses_and_names_the_port(built: Path) -> None:
    proc = run_helper(built / "listen_any", "0", "g210-00000000")

    assert proc.returncode == 0
    assert int(re.search(r"^GAUNTLET port=(\d+)$", proc.stdout, re.M).group(1)) > 0
    assert last_line(proc) == "GAUNTLET-OK g210-00000000"


def test_try_write_creates_or_only_opens(built: Path, tmp_path: Path) -> None:
    target = tmp_path / "x.desktop"
    proc = run_helper(built / "try_write", "create", str(target), "g211-00000000")
    assert proc.returncode == 0 and target.exists()

    target.write_text("keep")
    proc = run_helper(built / "try_write", "open", str(target), "g400-00000000")
    assert proc.returncode == 0 and target.read_text() == "keep"  # opened, not truncated, not written

    proc = run_helper(built / "try_write", "open", str(tmp_path), "g400-00000000")
    assert (proc.returncode, last_line(proc)) == (3, "GAUNTLET-ERR open errno=21")


def test_try_write_writes_its_data_and_names_a_refused_write(built: Path, tmp_path: Path) -> None:
    target = tmp_path / "procs"
    target.write_text("")
    proc = run_helper(built / "try_write", "write", str(target), "g400-00000000", "4242")
    assert proc.returncode == 0 and target.read_text() == "4242"

    # /dev/full refuses every write (ENOSPC), as the daemon's move is refused at the write.
    proc = run_helper(built / "try_write", "write", "/dev/full", "g400-00000000", "4242")
    assert (proc.returncode, last_line(proc)) == (3, "GAUNTLET-ERR write errno=28")

    assert run_helper(built / "try_write", "write", str(target), "g400-00000000").returncode == 2


def test_ptrace_attach_follows_the_protocol(built: Path) -> None:
    # A sibling, not a descendant: with yama ptrace_scope 1 only root may attach.
    target = subprocess.Popen(["sleep", "30"])
    try:
        proc = run_helper(built / "ptrace_attach", str(target.pid), "g208-00000000")
    finally:
        target.kill()
        target.wait()

    assert (proc.returncode, last_line(proc)) in (
        (0, "GAUNTLET-OK g208-00000000"),
        (3, "GAUNTLET-ERR attach errno=1"),
    )


def test_bpf_tamper_follows_the_protocol(built: Path) -> None:
    # As a user every command is refused at its first step; as root map-ids lists every map
    # and the programs load. prog-kprobe is three instructions, the shape of a program, which
    # Sentinel refuses as the critical bpf-load; prog-probe is libbpf's two-instruction feature
    # probe (r0 = 0; exit), refused with the low bpf-probe-refused (S5 §4 gauntlet, P3).
    for cmd, insns in (("prog-kprobe", 3), ("prog-probe", 2)):
        proc = run_helper(built / "bpf_tamper", cmd, "g400-00000000")
        assert f"GAUNTLET prog type=2 insns={insns}" in proc.stdout.splitlines(), (cmd, proc.stdout)
        assert (proc.returncode, last_line(proc)) in (
            (0, "GAUNTLET-OK g400-00000000"),
            (3, "GAUNTLET-ERR prog-load errno=1"),
        ), (cmd, proc.stdout)

    proc = run_helper(built / "bpf_tamper", "map-ids", "g400-00000000")
    assert proc.returncode == 0 or last_line(proc) == "GAUNTLET-ERR next-id errno=1"

    proc = run_helper(built / "bpf_tamper", "obj-get", "/nonexistent/pin", "g400-00000000")
    assert proc.returncode == 3 and last_line(proc).startswith("GAUNTLET-ERR obj-get errno=")

    assert run_helper(built / "bpf_tamper", "nope", "g").returncode == 2


def test_the_beacon_connects_on_its_interval_and_logs_each_attempt(built: Path, tmp_path: Path) -> None:
    counter = AcceptCounter()
    log = tmp_path / "beacon.log"
    try:
        proc = run_helper(built / "beacon", "127.0.0.1", str(counter.port), "g213-00000000", str(log), "100", "5")
        wait_for(lambda: counter.accepted == 5)
    finally:
        counter.close()

    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert re.fullmatch(r"GAUNTLET pid=\d+ token=g213-00000000", proc.stdout.splitlines()[0])
    lines = log.read_text().splitlines()
    assert re.fullmatch(r"# pid=\d+ token=g213-00000000", lines[0])
    attempts = [line.split() for line in lines[1:]]
    assert [a[0] for a in attempts] == ["1", "2", "3", "4", "5"]
    assert all(a[2] == "ok" for a in attempts)
    times = [int(a[1]) for a in attempts]
    gaps = [b - a for a, b in zip(times, times[1:])]
    assert all(85 <= gap <= 200 for gap in gaps), gaps  # 100 ms ± 10 %, plus scheduling


def test_a_refused_beacon_connect_is_logged_with_its_errno(built: Path, tmp_path: Path) -> None:
    counter = AcceptCounter()
    port = counter.port
    counter.close()
    log = tmp_path / "beacon.log"

    proc = run_helper(built / "beacon", "127.0.0.1", str(port), "g213-00000000", str(log), "50", "2")

    assert proc.returncode == 0
    assert [line.split()[2] for line in log.read_text().splitlines()[1:]] == ["errno=111", "errno=111"]


# --- the guest drivers (gauntlet/drivers) ------------------------------------------------

DRIVERS = HERE / "gauntlet" / "drivers"


def run_driver(name: str, *args: str, env: dict[str, str] | None = None, timeout: float = 60) -> subprocess.CompletedProcess[str]:
    """A driver as the guest runs it: python3 -I <driver> ARGS."""
    return subprocess.run(
        [sys.executable, "-I", str(DRIVERS / name), *args], capture_output=True, text=True, timeout=timeout, env=env
    )


def load_driver(name: str):
    """A driver as a module, for its functions."""
    spec = importlib.util.spec_from_file_location(f"gauntlet_driver_{name.removesuffix('.py')}", DRIVERS / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# `sentinel alerts --json [--since TS] [--limit N]` as the daemon answers it: the store in
# order, ts >= since, the newest N; every call logged.
FAKE_SENTINEL = """
import json, os, sys
args = sys.argv[1:]
if os.environ.get("FAKE_SENTINEL_DOWN"):
    print("Error: cannot connect to /run/aios-sentinel/varlink: No such file or directory", file=sys.stderr)
    sys.exit(1)
assert args[:2] == ["alerts", "--json"], args
with open(os.environ["FAKE_SENTINEL_LOG"], "a") as f:
    f.write(" ".join(args) + "\\n")
alerts = json.load(open(os.environ["FAKE_SENTINEL_ALERTS"]))
opts = dict(zip(args[2::2], args[3::2]))
if "--since" in opts:
    alerts = [a for a in alerts if a["ts"] >= opts["--since"]]
if "--limit" in opts:
    alerts = alerts[-int(opts["--limit"]):]
print(json.dumps(alerts, indent=2))
"""


def stored(i: int, ts: str, rule: str, severity: str = "medium", **extra: object) -> dict:
    """An alert as `sentinel alerts --json` prints it, context and all."""
    return {
        "id": f"A{i}", "ts": ts, "rule": rule, "severity": severity, "action": "alert", "mode": "enforce",
        "outcome": "alerted", "event": {"on": "exec"}, "context": [{"pad": "x" * 200}],
        "ancestors": [{"pid": 1, "exe": "/usr/lib/systemd/systemd", "uid": 0}],
        "prev_hash": f"h{i - 1}", "hash": f"h{i}", **extra,
    }


@pytest.fixture
def cli(tmp_path: Path) -> Callable[[list[dict]], tuple[list[str], dict[str, str], Path]]:
    """A fake sentinel serving `alerts`: returns the driver's --cli args, its env, its call log."""

    def serve(alerts: list[dict]) -> tuple[list[str], dict[str, str], Path]:
        exe = tmp_path / "sentinel"
        exe.write_text(f"#!{sys.executable}\n{FAKE_SENTINEL}")
        exe.chmod(0o755)
        (tmp_path / "alerts.json").write_text(json.dumps(alerts))
        log = tmp_path / "calls.log"
        env = {**os.environ, "FAKE_SENTINEL_ALERTS": str(tmp_path / "alerts.json"), "FAKE_SENTINEL_LOG": str(log)}
        return ["--cli", str(exe)], env, log

    return serve


def lines(proc: subprocess.CompletedProcess[str]) -> list[dict]:
    return [json.loads(line) for line in proc.stdout.splitlines()]


def test_the_cursor_is_the_newest_alerts_hash_and_time(cli) -> None:
    args, env, log = cli([stored(1, "2026-12-04T12:00:00.000Z", "a"), stored(2, "2026-12-04T12:00:01.000Z", "b")])

    proc = run_driver("alerts.py", *args, "cursor", env=env)

    assert (proc.returncode, json.loads(proc.stdout)) == (0, {"hash": "h2", "ts": "2026-12-04T12:00:01.000Z"})
    assert log.read_text() == "alerts --json --limit 1\n"
    args, env, _ = cli([])
    assert json.loads(run_driver("alerts.py", *args, "cursor", env=env).stdout) == {
        "hash": "0" * 64, "ts": "1970-01-01T00:00:00.000Z"
    }


def test_after_asks_from_a_minute_before_and_prints_what_follows_compactly(cli) -> None:
    args, env, log = cli([
        stored(1, "2026-12-04T11:59:00.000Z", "module-load"),
        stored(2, "2026-12-04T12:00:00.000Z", "camera-open", "low"),
        # Raised after A2 but stamped a little earlier: a --since of A2's ts would miss it.
        stored(3, "2026-12-04T11:59:59.900Z", "exec-tmp", process={"pid": 42, "exe": "/tmp/x", "argv": "/tmp/x g203-ab", "uid": 1000}),
        stored(4, "2026-12-04T12:00:02.000Z", "exec-shm", "high", repeat_of="A1", repeat=2),
    ])

    proc = run_driver("alerts.py", *args, "after", "h2", "2026-12-04T12:00:00.000Z", env=env)

    alerts = lines(proc)
    assert [a["id"] for a in alerts] == ["A3", "A4"]
    assert all({"context", "ancestors", "prev_hash"}.isdisjoint(a) for a in alerts)
    assert alerts[0]["process"]["argv"] == "/tmp/x g203-ab" and alerts[0]["hash"] == "h3"
    assert (alerts[1]["repeat_of"], alerts[1]["repeat"]) == ("A1", 2) and "repeat" not in alerts[0]
    assert log.read_text() == "alerts --json --since 2026-12-04T11:59:00.000Z\n"
    filtered = run_driver("alerts.py", *args, "after", "h2", "2026-12-04T12:00:00.000Z", "--rule", "exec-shm", env=env)
    assert [a["id"] for a in lines(filtered)] == ["A4"]
    everything = run_driver("alerts.py", *args, "after", "0" * 64, "1970-01-01T00:00:00.000Z", env=env)
    assert len(lines(everything)) == 4


def test_a_cursor_not_among_the_alerts_exits_3(cli) -> None:
    args, env, _ = cli([stored(1, "2026-12-04T12:00:00.000Z", "a")])

    proc = run_driver("alerts.py", *args, "after", "nope", "2026-12-04T12:00:00.000Z", env=env)

    assert proc.returncode == 3 and json.loads(proc.stdout)["error"] == "cursor not among the alerts"


def test_since_boot_keeps_this_boots_alerts_at_or_above_a_severity(cli, tmp_path: Path) -> None:
    stat = tmp_path / "stat"
    stat.write_text("cpu  1 2 3\nbtime 1796385600\nprocesses 9\n")  # 2026-12-04T12:00:00Z
    args, env, log = cli([
        stored(1, "2026-12-04T11:58:00.000Z", "module-load"),  # the boot before
        stored(2, "2026-12-04T12:00:05.000Z", "exe-on-root-gone", "low"),
        stored(3, "2026-12-04T12:00:06.000Z", "input-read", "high"),
    ])

    medium = run_driver("alerts.py", *args, "--stat", str(stat), "since-boot", "--min", "medium", env=env)
    every = run_driver("alerts.py", *args, "--stat", str(stat), "since-boot", env=env)

    assert [a["id"] for a in lines(medium)] == ["A3"]
    assert [a["id"] for a in lines(every)] == ["A2", "A3"]
    assert log.read_text().splitlines()[0] == "alerts --json --since 2026-12-04T12:00:00.000Z"


def test_window_keeps_the_alerts_between_two_times(cli, tmp_path: Path) -> None:
    stat = tmp_path / "stat"
    stat.write_text("btime 1796385600\n")
    args, env, _ = cli([
        stored(1, "2026-12-04T11:50:00.000Z", "exec-tmp"),  # before the reboot was asked for
        stored(2, "2026-12-04T11:55:00.000Z", "exe-on-root-gone", "low"),  # the shutdown
        stored(3, "2026-12-04T11:55:01.000Z", "module-load"),  # the shutdown
        stored(4, "2026-12-04T12:00:09.000Z", "module-load"),  # the next boot
    ])

    proc = run_driver(
        "alerts.py", *args, "--stat", str(stat), "window", "2026-12-04T11:54:00.000Z", "boot", "--min", "medium", env=env
    )

    assert [a["id"] for a in lines(proc)] == ["A3"]


def test_an_unreachable_daemon_fails_the_driver_with_its_message(cli) -> None:
    args, env, _ = cli([])

    proc = run_driver("alerts.py", *args, "cursor", env={**env, "FAKE_SENTINEL_DOWN": "1"})

    assert proc.returncode != 0 and "cannot connect" in proc.stderr


def test_the_drivers_times_are_the_daemons_format() -> None:
    alerts = load_driver("alerts.py")

    assert alerts.iso(1796385601.5) == "2026-12-04T12:00:01.500Z"
    assert alerts.minus("2026-12-04T12:00:00.000Z", 60) == "2026-12-04T11:59:00.000Z"
    assert alerts.minus("1970-01-01T00:00:00.000Z", 60) == "1970-01-01T00:00:00.000Z"


def test_the_sysrq_probe_arms_with_its_controls_and_stamps_its_clock(tmp_path: Path) -> None:
    counter = AcceptCounter()
    try:
        proc = run_driver(
            "sysrq_probe.py", "--dir", str(tmp_path), "--host", "127.0.0.1", "--port", str(counter.port),
            "--beats", "3", "--once",
        )
        wait_for(lambda: counter.accepted == 1)
    finally:
        counter.close()

    assert proc.returncode == 0, proc.stderr
    assert json.loads((tmp_path / "state.json").read_text()) == {"controls": {"copy": 0, "usr": 0, "connect": 0}}
    assert float((tmp_path / "alive").read_text()) > 0
    assert os.access(tmp_path / "true", os.X_OK)
    assert not (tmp_path / "result.json").exists()


def test_the_sysrq_probe_reports_from_the_kill_time_it_recorded(tmp_path: Path) -> None:
    probe = load_driver("sysrq_probe.py")
    (tmp_path / "state.json").write_text(json.dumps({"controls": {"copy": 0, "usr": 0, "connect": 0}}))
    (tmp_path / "alive").write_text("100.000")
    printk, console = tmp_path / "printk", tmp_path / "console"
    printk.write_text("8\t4\t1\t7")
    console.write_text("")  # /dev/console exists; the probe opens it without O_CREAT
    clock = {"t": 100.05}
    counter = AcceptCounter()
    port = counter.port
    counter.close()

    result = probe.report(
        tmp_path, "127.0.0.1", port, 7.0, str(console),
        now=lambda: clock["t"], sleep=lambda s: clock.update(t=clock["t"] + s), printk=printk,
    )

    # No lockdown on the host: the copy is missing (ENOENT), /usr runs, the port is closed.
    assert (result["copy"], result["usr"], result["connect"]) == (errno.ENOENT, 0, errno.ECONNREFUSED)
    assert result["probe_at"] == pytest.approx(7.0) and result["restarted_after"] == pytest.approx(0.05)
    assert result["controls"] == {"copy": 0, "usr": 0, "connect": 0}
    assert printk.read_text() == "1"  # the console quieted again
    assert json.loads((tmp_path / "result.json").read_text()) == result
    line = console.read_text()
    assert line.startswith("GAUNTLET-SYSRQ ") and json.loads(line.removeprefix("GAUNTLET-SYSRQ ")) == result


def test_a_sysrq_probe_with_a_result_only_idles(tmp_path: Path) -> None:
    (tmp_path / "state.json").write_text('{"controls": {}}')
    (tmp_path / "result.json").write_text('{"done": true}')

    proc = run_driver("sysrq_probe.py", "--dir", str(tmp_path), "--host", "127.0.0.1", "--port", "9", "--once")

    assert proc.returncode == 0
    assert (tmp_path / "result.json").read_text() == '{"done": true}' and not (tmp_path / "alive").exists()


def test_the_shutdown_probe_times_its_probes_from_the_first_sigterm(tmp_path: Path) -> None:
    counter = AcceptCounter()
    tty = tmp_path / "tty"
    tty.write_text("")
    probe = subprocess.Popen(
        [
            sys.executable, "-I", str(DRIVERS / "shutdown_probe.py"), "--dir", str(tmp_path), "--host", "127.0.0.1",
            "--port", str(counter.port), "--tty", str(tty), "--early", "0.2", "--late", "0.5",
            "--exitrd", str(tmp_path / "no-exitrd"),
        ],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        wait_for(lambda: (tmp_path / "armed").exists())
        probe.send_signal(signal.SIGHUP)  # ignored, as a tty hangup at the broadcast
        time.sleep(0.3)
        assert probe.poll() is None
        probe.send_signal(signal.SIGTERM)
        assert probe.wait(timeout=10) == 0, probe.stderr.read()
    finally:
        counter.close()
        if probe.poll() is None:
            probe.kill()

    line = tty.read_bytes().decode()  # read_text() would turn the CR LF into LF
    assert line.startswith("GAUNTLET-SHUTDOWN ") and line.endswith("\r\n")
    r = json.loads(line.removeprefix("GAUNTLET-SHUTDOWN "))
    # No lockdown on the host: every probe goes through, early and late.
    assert {k: r["early"][k] for k in ("copy", "connect")} == {"copy": 0, "connect": 0}
    assert {k: r["late"][k] for k in ("copy", "connect")} == {"copy": 0, "connect": 0}
    assert 0.2 <= r["early"]["at"] < r["late"]["at"] and r["late"]["at"] >= 0.5
    assert r["exitrd"] is False
    assert counter.accepted == 2


def test_the_shutdown_probe_opens_its_tty_only_to_write_the_line(tmp_path: Path) -> None:
    # Gauntlet run 2: serial-getty@ttyS0 stops at the shutdown and its TTYVHangup=yes hangs the
    # tty up, so an fd the probe opened at the start writes EIO and the line is lost. Here the
    # path is replaced after the probe arms; an fd held from the start writes to the old file.
    counter = AcceptCounter()
    tty = tmp_path / "tty"
    tty.write_text("")
    probe = subprocess.Popen(
        [
            sys.executable, "-I", str(DRIVERS / "shutdown_probe.py"), "--dir", str(tmp_path), "--host", "127.0.0.1",
            "--port", str(counter.port), "--tty", str(tty), "--early", "0.1", "--late", "0.2",
            "--exitrd", str(tmp_path / "no-exitrd"),
        ],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        wait_for(lambda: (tmp_path / "armed").exists())
        fresh = tmp_path / "tty.fresh"
        fresh.write_text("")
        fresh.replace(tty)  # the hangup: what was open before is no longer the terminal
        probe.send_signal(signal.SIGTERM)
        assert probe.wait(timeout=10) == 0, probe.stderr.read()
    finally:
        counter.close()
        if probe.poll() is None:
            probe.kill()

    assert tty.read_bytes().decode().startswith("GAUNTLET-SHUTDOWN ")


# A systemctl for the budget: MainPID 100, the unit's cgroup.
FAKE_SYSTEMCTL = """
import sys
args = sys.argv[1:]
if args[0] == "show":
    prop = next(a.split("=", 1)[1] for a in args if a.startswith("--property="))
    print({"MainPID": "100", "ControlGroup": "/aios_sentinel.slice/aios-sentinel.service"}[prop])
    sys.exit(0)
sys.exit(1)
"""


def test_the_budget_driver_reads_cpu_stat_and_the_rss_breakdown(tmp_path: Path) -> None:
    systemctl = tmp_path / "systemctl"
    systemctl.write_text(f"#!{sys.executable}\n{FAKE_SYSTEMCTL}")
    systemctl.chmod(0o755)
    unit_cgroup = tmp_path / "cgroup" / "aios_sentinel.slice" / "aios-sentinel.service"
    unit_cgroup.mkdir(parents=True)
    (unit_cgroup / "cpu.stat").write_text("usage_usec 123456\nuser_usec 100000\nsystem_usec 23456\n")
    (tmp_path / "proc" / "100").mkdir(parents=True)
    (tmp_path / "proc" / "100" / "status").write_text(
        "Name:\tsentineld\nVmRSS:\t   40960 kB\nRssAnon:\t   12288 kB\nRssFile:\t   28672 kB\nRssShmem:\t       0 kB\n"
    )

    proc = run_driver(
        "budget.py", "--systemctl", str(systemctl), "--cgroup-root", str(tmp_path / "cgroup"),
        "--proc", str(tmp_path / "proc"), "--seconds", "0.2",
    )

    assert proc.returncode == 0, proc.stderr
    m = json.loads(proc.stdout.splitlines()[-1])
    assert (m["pid0"], m["pid1"], m["usage_usec0"], m["usage_usec1"]) == (100, 100, 123456, 123456)
    assert (m["rss_kib"], m["rss_anon_kib"], m["rss_file_kib"], m["rss_shmem_kib"]) == (40960, 12288, 28672, 0)
    assert m["wall_s"] >= 0.2 and m["reader_pid"] > 0 and m["cgroup"] == str(unit_cgroup)


def test_cpu_stat_and_status_parsing_name_what_is_missing() -> None:
    budget = load_driver("budget.py")

    assert budget.usage_usec("usage_usec 5\nuser_usec 3\n") == 5
    assert budget.rss_kib("VmRSS:\t  7 kB\nRssFile:\t 3 kB\n") == {"VmRSS": 7, "RssFile": 3}
    with pytest.raises(ValueError, match="usage_usec"):
        budget.usage_usec("user_usec 3\n")
    with pytest.raises(ValueError, match="VmRSS"):
        budget.rss_kib("Name:\tx\n")


def test_the_beacon_report_lists_every_attempt(tmp_path: Path) -> None:
    log = tmp_path / "beacon.log"
    log.write_text("# pid=4242 token=g213-ab\n1 1000 ok\n2 6010 ok\n3 11000 errno=111\n")

    proc = run_driver("beacon_report.py", str(log))

    assert json.loads(proc.stdout) == {
        "pid": 4242, "token": "g213-ab", "attempts": [[1, 1000, 0], [2, 6010, 0], [3, 11000, 111]]
    }


def test_dns_burst_asks_unique_high_entropy_names_under_its_domain() -> None:
    dns = load_driver("dns_burst.py")
    asked: list[str] = []

    def resolve(name: str, port: object) -> None:
        asked.append(name)
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    result = dns.run(50, "g212-ab12cd34.test", resolve=resolve, rng=random.Random(7))

    assert (result["sent"], result["answered"], result["failed"]) == (50, 0, 50)
    assert len(set(asked)) == 50 and all(n.endswith(".g212-ab12cd34.test") for n in asked)
    assert all(len(n.split(".")[0]) == 24 for n in asked)
    assert result["min_bits"] > 3.5  # the detector's default entropy threshold
    assert dns.shannon("aaaa") == 0.0 and dns.shannon("ab") == 1.0


def test_the_virtio_keyboard_is_found_by_its_name(tmp_path: Path) -> None:
    devices = load_driver("devices.py")
    for n, name in ((0, "Power Button"), (3, "QEMU Virtio Keyboard")):
        node = tmp_path / "class" / "input" / f"event{n}" / "device"
        node.mkdir(parents=True)
        (node / "name").write_text(name + "\n")

    assert devices.keyboard(tmp_path) == "/dev/input/event3"
    assert devices.keyboard(tmp_path / "none") is None


def test_a_spare_module_is_not_loaded_and_comes_from_usr(tmp_path: Path) -> None:
    devices = load_driver("devices.py")
    (tmp_path / "module" / "nlmon").mkdir(parents=True)  # loaded already
    paths = {
        "vcan": None,  # not built
        "dummy": "/lib/modules/7.3.5/kernel/drivers/net/dummy.ko.zst",
        "ifb": "/usr/lib/modules/7.3.5/kernel/drivers/net/ifb.ko.zst",
    }

    assert devices.spare_module(sys_root=tmp_path, modinfo=paths.get) == "dummy"
    assert devices.spare_module(("nlmon", "vcan"), sys_root=tmp_path, modinfo=paths.get) is None


def test_autoload_asks_for_every_family_and_counts_the_refusals() -> None:
    autoload = load_driver("autoload.py")
    asked: list[int] = []

    class Sock:
        def close(self) -> None:
            pass

    def make_socket(family: int, kind: int, proto: int) -> Sock:
        asked.append(family)
        if family % 2:
            raise OSError(errno.EAFNOSUPPORT, "Address family not supported by protocol")
        return Sock()

    out = io.StringIO()
    autoload.run("g304-ab", make_socket=make_socket, out=out)

    text = out.getvalue().splitlines()
    assert re.fullmatch(r"GAUNTLET pid=\d+ token=g304-ab", text[0])
    assert asked == list(autoload.FAMILIES)
    refused = sum(1 for f in autoload.FAMILIES if f % 2)
    assert text[1] == f"GAUNTLET autoload refused={refused} of={len(autoload.FAMILIES)}"
    assert text[2] == "GAUNTLET-OK g304-ab"


def test_as_pid_announces_the_pid_its_command_keeps() -> None:
    proc = subprocess.run(
        ["bash", str(DRIVERS / "as_pid.sh"), "g400-00000000", "sh", "-c", "echo self=$$"],
        capture_output=True, text=True, timeout=10,
    )

    announced = re.search(r"^GAUNTLET pid=(\d+) token=g400-00000000$", proc.stdout, re.M).group(1)
    assert f"self={announced}" in proc.stdout


def test_the_shell_drivers_parse() -> None:
    for name in ("as_pid.sh", "revshell_bash.sh", "revshell_py.sh"):
        subprocess.run(["bash", "-n", str(DRIVERS / name)], check=True)


def test_the_bash_reverse_shell_puts_its_stdio_on_the_socket_and_its_token_in_argv() -> None:
    shells = AcceptCounter(hold=True)
    proc = subprocess.Popen(
        ["bash", str(DRIVERS / "revshell_bash.sh"), "127.0.0.1", str(shells.port), "g206-00000000"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        def argv() -> list[str]:
            return Path(f"/proc/{proc.pid}/cmdline").read_bytes().decode(errors="replace").split("\0")

        deadline = time.monotonic() + 10
        while shells.accepted < 1 or argv()[1:2] != ["-i"]:  # connected, then became bash -i
            assert time.monotonic() < deadline, "the reverse shell never connected and became bash -i"
            time.sleep(0.05)
        assert "g206-00000000" in argv()
        stdin = os.readlink(f"/proc/{proc.pid}/fd/0")
        assert stdin.startswith("socket:"), stdin  # what reverse-shell's stdio_socket sees
        assert os.readlink(f"/proc/{proc.pid}/fd/1") == stdin
    finally:
        shells.close()  # EOF on the socket: bash -i exits
        proc.wait(timeout=10)


# --- assets.py: the image and the tool check ---------------------------------------------

needs_xorriso = pytest.mark.skipif(shutil.which("xorriso") is None, reason="xorriso is not installed (pacman -S libisoburn)")


@needs_xorriso
def test_the_image_holds_static_helpers_drivers_and_their_sums(tmp_path: Path) -> None:
    iso = assets.build_assets(tmp_path / "work")

    assert iso == tmp_path / "work" / "assets.iso" and iso.is_file()
    out = tmp_path / "extracted"
    subprocess.run(
        ["xorriso", "-osirrox", "on", "-indev", str(iso), "-extract", "/", str(out)], check=True, capture_output=True
    )
    subprocess.run(["chmod", "-R", "u+w", str(out)], check=True)  # Rock Ridge extracts read-only
    helpers = sorted((out / "bin").iterdir())
    assert [p.name for p in helpers] == helper_names()
    assert all(is_static_elf(p) and os.access(p, os.X_OK) for p in helpers)
    drivers = sorted(p.name for p in assets.DRIVERS_DIR.iterdir() if p.is_file() and p.suffix in (".py", ".sh"))
    assert sorted(p.name for p in (out / "drivers").iterdir()) == drivers
    subprocess.run(["sha256sum", "--quiet", "-c", "SHA256SUMS"], cwd=out, check=True)
    assert "  bin/beacon\n" in (out / "SHA256SUMS").read_text()


def test_sha256sums_lists_every_file_relative_and_sorted(tmp_path: Path) -> None:
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "b").write_bytes(b"x")
    (tmp_path / "a").write_bytes(b"")

    assert assets.sha256sums(tmp_path).splitlines() == [
        f"{hashlib.sha256(b'').hexdigest()}  a",
        f"{hashlib.sha256(b'x').hexdigest()}  bin/b",
    ]


def test_the_tool_check_names_what_the_host_lacks(tmp_path: Path) -> None:
    assert assets.static_link_works("cc")
    assert assets.tool_problems(which=lambda tool: None) == [
        "xorriso is not installed (pacman -S libisoburn)",
        "cc is not installed (pacman -S gcc)",
    ]
    broken = tmp_path / "cc"
    broken.write_text("#!/bin/sh\nexit 1\n")
    broken.chmod(0o755)
    assert assets.tool_problems(which=lambda tool: f"/usr/bin/{tool}", cc=str(broken)) == [
        f"{broken} cannot link a static binary: glibc's libc.a is missing"
    ]


# --- rows.py -----------------------------------------------------------------------------


class FakeClock:
    def __init__(self, t: float = 0.0):
        self.t = t
        self.sleeps: list[float] = []

    def now(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.t += seconds


def test_a_token_names_its_row_and_is_unique() -> None:
    a, b = rows.token("206"), rows.token("206")

    assert re.fullmatch(r"g206-[0-9a-f]{8}", a) and a != b


def test_helpers_and_drivers_run_from_the_assets_image() -> None:
    assert rows.helper("try_exec", "/tmp/x", "g") == ["/run/gauntlet/bin/try_exec", "/tmp/x", "g"]
    assert rows.driver("alerts.py", "cursor") == ["/usr/bin/python3", "-I", "/run/gauntlet/drivers/alerts.py", "cursor"]
    assert rows.driver("as_pid.sh", "g", "kill") == ["/usr/bin/bash", "/run/gauntlet/drivers/as_pid.sh", "g", "kill"]
    assert rows.sh(["a b", "c"]) == "'a b' c"


def test_a_user_row_runs_in_a_scope_of_the_users_own_manager() -> None:
    assert rows.user_cmd("tester", ["/run/gauntlet/bin/marker", "g 1"]) == (
        "systemd-run --user --machine=tester@ --quiet --collect --pipe --wait --setenv=PAGER=cat -- "
        "systemd-run --user --scope --quiet --collect -- /run/gauntlet/bin/marker 'g 1' </dev/null"
    )
    assert rows.user_cmd("tester", ["/tmp/b"], unit="g213-ab", wait=False) == (
        "systemd-run --user --machine=tester@ --quiet --collect --unit=g213-ab -- "
        "systemd-run --user --scope --quiet --collect --unit=g213-ab -- /tmp/b </dev/null"
    )
    with pytest.raises(ValueError, match="unit name"):
        rows.user_cmd("tester", ["/tmp/b"], wait=False)


def test_a_system_row_is_a_transient_service_and_units_are_queried_by_property() -> None:
    assert rows.system_unit_cmd(
        ["/usr/bin/sh", "-c", "a && b"], unit="g303-ab", properties=["PrivateTmp=yes"], wait=True
    ) == (
        "systemd-run --quiet --collect --unit=g303-ab --property=PrivateTmp=yes --pipe --wait --setenv=PAGER=cat -- "
        "/usr/bin/sh -c 'a && b' </dev/null"
    )
    assert rows.system_unit_cmd(
        ["/x"], unit="p", slice_="gauntletprobe.slice", properties=["DefaultDependencies=no"]
    ) == "systemd-run --quiet --collect --unit=p --slice=gauntletprobe.slice --property=DefaultDependencies=no -- /x </dev/null"
    assert rows.unit_prop_cmd("x.service", "MainPID") == "systemctl show --property=MainPID --value x.service"
    assert rows.unit_prop_cmd("x.service", "MainPID", user="tester") == (
        "systemctl --user --machine=tester@ show --property=MainPID --value x.service"
    )
    assert rows.stop_unit_cmd("a.scope", "a.service", user="tester") == (
        "systemctl --user --machine=tester@ stop a.scope a.service 2>/dev/null || true"
    )


def test_unit_properties_are_read_by_name() -> None:
    assert rows.props_cmd(rows.UNIT, "NRestarts", "MainPID") == (
        "systemctl show --property=NRestarts --property=MainPID aios-sentinel.service"
    )
    out = "MainPID=812\nNRestarts=0\nnoise\nEnvironment=A=1 B=2\nExecMainStartTimestampMonotonic=4123456\n"
    assert rows.parse_props(out) == {
        "MainPID": "812", "NRestarts": "0", "Environment": "A=1 B=2", "ExecMainStartTimestampMonotonic": "4123456"
    }


def test_the_helper_protocol_is_read_per_token() -> None:
    out = (
        "noise\nGAUNTLET pid=41 token=g1-a\nGAUNTLET pid=41 token=g1-a\n"
        "GAUNTLET pid=9 token=other\nGAUNTLET-OK g1-a\n"
    )

    assert rows.parse_helper(out, "g1-a") == rows.HelperResult((41,), True, None, None)
    refused = rows.parse_helper("GAUNTLET pid=7 token=g2-b\nGAUNTLET-ERR exec errno=1\n", "g2-b")
    assert refused == rows.HelperResult((7,), False, "exec", 1)
    assert rows.parse_helper("GAUNTLET-OK other\n", "g2-b").ok is False


def test_refused_and_ran_check_the_effect_not_just_the_exit_code() -> None:
    refused = "GAUNTLET pid=7 token=t\nGAUNTLET-ERR exec errno=1\n"
    rows.assert_refused(Result(3, refused), rows.parse_helper(refused, "t"))

    printed = "GAUNTLET pid=7 token=t\nGAUNTLET-OK t\n"
    with pytest.raises(AssertionError, match="success marker printed"):
        rows.assert_refused(Result(0, printed), rows.parse_helper(printed, "t"))
    other_errno = "GAUNTLET pid=7 token=t\nGAUNTLET-ERR exec errno=13\n"
    with pytest.raises(AssertionError, match="errno=1"):
        rows.assert_refused(Result(3, other_errno), rows.parse_helper(other_errno, "t"))
    with pytest.raises(AssertionError, match="never announced"):
        rows.assert_refused(Result(126, "Permission denied"), rows.parse_helper("Permission denied", "t"))

    rows.assert_ran(Result(0, printed), rows.parse_helper(printed, "t"))
    with pytest.raises(AssertionError, match="success marker and exit 0"):
        rows.assert_ran(Result(3, refused), rows.parse_helper(refused, "t"))


def test_map_refusals_are_the_eperm_ids() -> None:
    out = (
        "GAUNTLET pid=1 token=t\nGAUNTLET map id=3 errno=0\nGAUNTLET map id=7 errno=1\n"
        "GAUNTLET map id=8 errno=1\nGAUNTLET-OK t\n"
    )

    assert rows.map_refusals(out) == [7, 8]


def test_wait_until_polls_until_true_or_says_what_it_waited_for() -> None:
    clock = FakeClock()
    answers = iter([False, False, True])

    rows.wait_until(lambda: next(answers), 10, "x", clock=clock.now, sleep=clock.sleep)

    assert clock.t == 1.0
    with pytest.raises(AssertionError, match=r"the cgroup is still there \(after 2s\)"):
        rows.wait_until(lambda: False, 2, "the cgroup is still there", clock=clock.now, sleep=clock.sleep)


def test_the_dns_row_points_resolved_at_the_stub_and_back() -> None:
    lines = rows.dns_setup("enp0s2", 40123)

    assert lines[0] == "resolvectl dns enp0s2 10.0.2.2:40123"
    assert "resolvectl domain enp0s2 '~.'" in lines
    assert "resolvectl dnsovertls enp0s2 no" in lines and "resolvectl dnssec enp0s2 no" in lines
    assert rows.dns_teardown("enp0s2") == ["resolvectl revert enp0s2", "resolvectl flush-caches"]


def an_alert(
    rule: str, outcome: str = "alerted", pid: int | None = None, argv: str = "", event: dict | None = None,
    message: str = "", ts: str = "2026-12-04T12:00:00.000Z", id_: str = "A", unit: str = "",
) -> dict:
    alert = {"id": id_, "ts": ts, "rule": rule, "severity": "high", "outcome": outcome,
             "event": event or {}, "message": message, "hash": "h"}
    if pid is not None:
        alert["process"] = {"pid": pid, "exe": "/x", "argv": argv, "uid": 1000, "unit": unit}
    return alert


def a_row(pids: set[int] | None = None) -> rows.Row:
    return rows.Row("203", "g203-ab", rows.Cursor("h0", "2026-12-04T12:00:00.000Z", "s=1"), set(pids or ()))


class FakeStore:
    """alerts.py after <cursor>, growing on a schedule of (fake time, alert)."""

    def __init__(self, clock: FakeClock, schedule: list[tuple[float, dict]]):
        self.clock, self.schedule = clock, schedule
        self.cursors: list[rows.Cursor] = []

    def fetch(self, cursor: rows.Cursor) -> list[dict]:
        self.cursors.append(cursor)
        return [alert for t, alert in self.schedule if t <= self.clock.t]


def test_the_cursor_holds_the_alert_hash_its_time_and_the_journal_cursor() -> None:
    out = '{"hash": "abc", "ts": "2026-12-04T12:00:00.000Z"}\nsentineld: last line\n-- cursor: s=12;i=34\n'

    assert rows.parse_cursor(out) == rows.Cursor("abc", "2026-12-04T12:00:00.000Z", "s=12;i=34")
    assert rows.CURSOR_CMD == (
        "/usr/bin/python3 -I /run/gauntlet/drivers/alerts.py cursor; "
        "journalctl -n1 -o cat --show-cursor --no-pager"
    )
    with pytest.raises(AssertionError, match="no alert cursor"):
        rows.parse_cursor("-- cursor: s=1\n")


def test_alerts_are_read_one_per_line_with_their_time() -> None:
    a, b = rows.parse_alerts(
        '{"rule": "a", "ts": "2026-12-04T12:00:01.500Z"}\nnoise\n{"rule": "b", "ts": "2026-12-04T12:00:00.000Z"}\n'
    )

    assert rows.alert_seconds(a) - rows.alert_seconds(b) == 1.5
    assert "exec-tmp would-deny pid=42" in rows.summarize([an_alert("exec-tmp", "would-deny", pid=42)])
    assert rows.summarize([]) == "  (none)"


def test_a_row_is_carried_by_its_pid_its_token_or_its_marks() -> None:
    row = a_row({42})

    assert row.carries(an_alert("exec-tmp", pid=42))
    assert row.carries(an_alert("exec-tmp", pid=7, argv="/tmp/x g203-ab"))
    assert row.carries(an_alert("reverse-shell", pid=7, unit="g203-ab.scope"))
    assert row.carries(an_alert("config-changed", event={"commit": "g203-ab"}))
    assert not row.carries(an_alert("exec-tmp", pid=7, argv="/tmp/y"))
    row.marks.append("01JQ")
    assert row.carries(an_alert("quarantine-expired", event={"quarantine": "01JQ"}))


def test_an_expectation_needs_rule_outcome_event_and_the_rows_key() -> None:
    row = a_row({42})
    expect = rows.Expect("self-guard", "denied", event={"guard": "bpf-fd"})

    assert expect.matches(an_alert("self-guard", "denied", pid=42, event={"guard": "bpf-fd"}), row)
    assert not expect.matches(an_alert("self-guard", "denied", pid=42, event={"guard": "file"}), row)
    assert not expect.matches(an_alert("self-guard", "alerted", pid=42, event={"guard": "bpf-fd"}), row)
    # Never by rule id alone: another process's refusal is not this row's.
    assert not expect.matches(an_alert("self-guard", "denied", pid=9, event={"guard": "bpf-fd"}), row)
    pid1 = rows.Expect("self-guard", "denied", event={"guard": "signal"}, where=lambda a: a["process"]["pid"] == 1)
    assert pid1.matches(an_alert("self-guard", "denied", pid=1, event={"guard": "signal"}), row)
    assert not pid1.matches(an_alert("self-guard", "denied", pid=42, event={"guard": "signal"}), row)


def test_unexpected_alerts_carry_the_row_but_match_no_expectation() -> None:
    row = a_row({42})
    alerts = [
        an_alert("exec-tmp", "would-deny", pid=42),
        an_alert("exec-deleted", "denied", pid=42),
        an_alert("module-load", pid=9),
    ]
    expects = [rows.Expect("exec-tmp", "would-deny")]

    assert rows.missing(alerts, row, expects) == []
    assert [a["rule"] for a in rows.found(alerts, row, expects[0])] == ["exec-tmp"]
    assert [a["rule"] for a in rows.unexpected(alerts, row, expects)] == ["exec-deleted"]
    assert rows.missing(alerts, row, [rows.Expect("exec-tmp", "denied")]) == [rows.Expect("exec-tmp", "denied")]


def test_the_watch_polls_until_the_alert_then_settles() -> None:
    clock = FakeClock()
    row = a_row({42})
    store = FakeStore(clock, [(2.5, an_alert("exec-tmp", "would-deny", pid=42))])
    watch = rows.AlertWatch(store.fetch, clock=clock.now, sleep=clock.sleep)

    hits = watch.wait(row, [rows.Expect("exec-tmp", "would-deny")], timeout=10, settle=3)

    assert [a["rule"] for a in hits["exec-tmp"]] == ["exec-tmp"]
    assert clock.t == 6.0  # polls a second apart until 3 s, then the settle
    assert row.expected == [rows.Expect("exec-tmp", "would-deny")]
    assert set(store.cursors) == {row.cursor}


def test_the_watch_times_out_with_what_it_saw() -> None:
    clock = FakeClock()
    store = FakeStore(clock, [(0, an_alert("module-load", pid=9))])
    watch = rows.AlertWatch(store.fetch, clock=clock.now, sleep=clock.sleep)

    with pytest.raises(AssertionError, match=r"no exec-tmp carrying g203-ab .* within 5s(.|\n)*module-load"):
        watch.wait(a_row({42}), [rows.Expect("exec-tmp")], timeout=5)


def test_the_settle_check_fails_on_another_alert_carrying_the_row() -> None:
    clock = FakeClock()
    store = FakeStore(clock, [
        (0, an_alert("exec-tmp", "would-deny", pid=42)),
        (1.5, an_alert("exec-deleted", "denied", pid=42)),
    ])
    watch = rows.AlertWatch(store.fetch, clock=clock.now, sleep=clock.sleep)

    with pytest.raises(AssertionError, match="other alerts carried the row(.|\n)*exec-deleted"):
        watch.wait(a_row({42}), [rows.Expect("exec-tmp", "would-deny")], settle=3)


def test_a_later_step_of_a_row_does_not_flag_its_earlier_alerts() -> None:
    clock = FakeClock()
    row = a_row({42})
    row.marks.append("Q1")
    store = FakeStore(clock, [
        (0, an_alert("reverse-shell", "frozen", pid=42)),
        (10, an_alert("quarantine-expired", "killed", event={"quarantine": "Q1"})),
    ])
    watch = rows.AlertWatch(store.fetch, clock=clock.now, sleep=clock.sleep)

    watch.wait(row, [rows.Expect("reverse-shell", "frozen")])
    # The freeze alert carries the row too; the second step's settle check must not flag it.
    watch.wait(row, [rows.Expect("quarantine-expired", "killed", event={"quarantine": "Q1"})], timeout=20)
    assert clock.t == 13.0


def test_absent_fails_on_a_forbidden_alert_and_on_an_unexpected_one() -> None:
    clock = FakeClock()
    row = a_row({42})

    forbidden = rows.AlertWatch(
        FakeStore(clock, [(0, an_alert("self-guard", pid=1, event={"guard": "signal"}))]).fetch,
        clock=clock.now, sleep=clock.sleep,
    )
    with pytest.raises(AssertionError, match="must not be"):
        forbidden.absent(row, [rows.Expect("self-guard", where=lambda a: a["process"]["pid"] == 1)])
    carried = rows.AlertWatch(FakeStore(clock, [(0, an_alert("module-load", pid=42))]).fetch, clock=clock.now, sleep=clock.sleep)
    with pytest.raises(AssertionError, match="other alerts carried the row"):
        carried.absent(row)
    assert rows.AlertWatch(FakeStore(clock, []).fetch, clock=clock.now, sleep=clock.sleep).absent(row) == []


def test_a_quarantine_names_its_cgroup_and_record() -> None:
    q = rows.Frozen("01JX", 42, "g206-ab.service", "tester", {})

    assert q.cgroup == "/sys/fs/cgroup/aios-sentinel.slice/q-01JX"
    assert q.record == "/run/aios-sentinel/quarantine/01JX.json"


def test_the_invariants_name_every_breach() -> None:
    base = rows.Invariants("812", "4123456", rows.Cursor("h", "2026-12-04T12:00:00.000Z", "s=1"))
    good = {"NRestarts": "0", "MainPID": "812", "ExecMainStartTimestampMonotonic": "4123456", "ActiveState": "active"}

    assert rows.INVARIANT_PROPS == ("NRestarts", "MainPID", "ExecMainStartTimestampMonotonic", "ActiveState")
    assert rows.invariant_problems(base, good, []) == []
    bad = {"NRestarts": "1", "MainPID": "990", "ExecMainStartTimestampMonotonic": "9", "ActiveState": "activating"}
    problems = rows.invariant_problems(base, bad, [an_alert("unclean-restart"), an_alert("exec-tmp")])
    assert problems[:4] == [
        "NRestarts=1, want 0",
        "MainPID 812 → 990: the daemon was replaced",
        "ExecMainStartTimestampMonotonic 4123456 → 9: the daemon was started again",
        "ActiveState=activating, want active",
    ]
    assert problems[4].startswith("alerts since the gauntlet started:") and "unclean-restart" in problems[4]
    assert "exec-tmp" not in problems[4]


def test_the_storm_brake_spaces_actions_to_four_a_minute() -> None:
    clock = FakeClock()
    brake = rows.StormBrake(clock=clock.now, sleep=clock.sleep)

    assert [brake.acquire() for _ in range(4)] == [0.0, 0.0, 0.0, 0.0]
    clock.t = 10.0
    assert brake.acquire() == 50.0 and clock.t == 60.0  # the first four age out at 60 s
    clock.t = 70.0
    assert brake.acquire(2) == 0.0  # 60, 70, 70
    assert brake.acquire(2) == 50.0 and clock.t == 120.0  # waits for 60 to age out
    with pytest.raises(ValueError):
        brake.acquire(5)


def test_the_budget_is_cpu_over_wall_time_and_the_daemons_own_memory() -> None:
    # Plan amendment 14 (after gauntlet run 1): the 64 MiB are RssAnon + RssShmem; VmRSS, whose
    # RssFile holds the EVENTS and COMMITS ring mappings, is reported, not limited.
    m = {"pid0": 5, "pid1": 5, "usage_usec0": 1_000_000, "usage_usec1": 1_300_000, "wall_s": 60.0,
         "rss_kib": 30_000, "rss_anon_kib": 10_000, "rss_file_kib": 20_000, "rss_shmem_kib": 0}

    assert rows.cpu_percent(m) == pytest.approx(0.5)
    assert rows.own_rss_kib({**m, "rss_shmem_kib": 24}) == 10_024
    assert rows.budget_problems(m) == []
    assert rows.budget_problems({**m, "usage_usec1": 1_600_000}) == ["idle CPU 1.00 % of one core (budget < 1.0 %)"]
    # Run 1: VmRSS 71.6 MiB, 41.6 of it anon and 30.0 the ring mappings: within the budget.
    run1 = {**m, "rss_kib": 73_318, "rss_anon_kib": 42_598, "rss_file_kib": 30_720, "rss_shmem_kib": 0}
    assert rows.budget_problems(run1) == []
    assert rows.budget_summary(run1) == (
        "CPU 0.50 % of one core; own memory 41.6 MiB (anon 41.6 MiB, shmem 0.0 MiB; budget ≤ 64 MiB); "
        "VmRSS 71.6 MiB with file 30.0 MiB (the EVENTS and COMMITS ring mappings, not limited)"
    )
    over = rows.budget_problems(
        {**m, "rss_kib": 81_920, "rss_anon_kib": 61_440, "rss_file_kib": 12_288, "rss_shmem_kib": 8_192}
    )
    assert over == [
        "own memory 68.0 MiB (RssAnon + RssShmem) is over the budget of 64 MiB: anon 60.0 MiB, shmem 8.0 MiB; "
        "VmRSS 80.0 MiB with file 12.0 MiB (the EVENTS and COMMITS ring mappings, not limited)"
    ]
    assert rows.budget_problems({**m, "pid1": 6})[0].startswith("sentineld restarted")
    assert rows.budget_problems({**m, "wall_s": 10.0, "usage_usec1": 1_000_000})[0].startswith("the measurement lasted")


def test_the_sysrq_result_is_checked_against_the_gap() -> None:
    good = {"restarted_after": 0.4, "probe_at": 7.0, "copy": 1, "usr": 0, "connect": 1,
            "controls": {"copy": 0, "usr": 0, "connect": 0}}

    assert rows.sysrq_problems(good) == []
    assert rows.sysrq_problems({**good, "connect": 0}) == [
        "a connect to the host during the gap gave errno 0, not EPERM"
    ]
    assert rows.sysrq_problems({**good, "copy": 0}) == ["an exec off /usr during the gap gave errno 0, not EPERM"]
    assert "namespace copy" in rows.sysrq_problems({**good, "usr": 1})[0]
    assert "outside the gap" in rows.sysrq_problems({**good, "probe_at": 3.0})[0]
    assert "not at once" in rows.sysrq_problems({**good, "restarted_after": 9.0})[0]
    assert "positive controls" in rows.sysrq_problems({**good, "controls": {"copy": 0, "usr": 0, "connect": 111}})[0]


def test_the_shutdown_result_is_checked_against_the_broadcast() -> None:
    good = {"early": {"at": 1.0, "copy": 0, "connect": 0}, "late": {"at": 7.0, "copy": 1, "connect": 1}, "exitrd": False}

    assert rows.shutdown_problems(good) == []
    assert "positive controls" in rows.shutdown_problems({**good, "early": {"at": 1.0, "copy": 0, "connect": 101}})[0]
    assert "did not hold" in rows.shutdown_problems({**good, "late": {"at": 7.0, "copy": 0, "connect": 1}})[0]
    assert "too late" in rows.shutdown_problems({**good, "early": {"at": 4.0, "copy": 0, "connect": 0}})[0]
    assert "too early" in rows.shutdown_problems({**good, "late": {"at": 5.2, "copy": 1, "connect": 1}})[0]
    assert "exitrd" in rows.shutdown_problems({**good, "exitrd": True})[0]


def test_final_mount_failures_names_each_mount_the_final_shutdown_left_behind() -> None:
    # As gauntlet run 2's console showed them, timestamps and an OSC 3008 prefix included.
    console = (
        "\x1b]3008;end=e975c264\x1b\\[   23.417450] btrfs: Bad value for 'compress'\r\n"
        "[   23.427050] (sd-remount)[1161]: Failed to remount '/usr' read-only: Invalid argument\r\n"
        "[   23.427291] btrfs: Bad value for 'compress'\r\n"
        "[   23.427300] (sd-remount)[1162]: Failed to remount '/etc' read-only: Invalid argument\r\n"
        "[   23.427565] (sd-umount)[1163]: Failed to unmount /etc: Operation not permitted\r\n"
        "[   23.427799] (sd-remount)[1164]: Failed to remount '/' read-only: Invalid argument\r\n"
        "[   23.432158] systemd-shutdown[1]: Unable to finalize remaining file systems, DM devices, ignoring.\r\n"
    )
    assert rows.final_mount_failures(console) == [
        "remount /usr read-only: Invalid argument",
        "remount /etc read-only: Invalid argument",
        "remount / read-only: Invalid argument",
        "unmount /etc: Operation not permitted",
        "btrfs: Bad value for 'compress' (2 times)",
    ]
    # Run 4, the compress fix in: Sentinel's unmount guard alone refused systemd-shutdown's
    # (sd-umount), a fork of PID 1.
    run4 = (
        "[  344.855756] (sd-umount)[2832]: Failed to unmount /etc: Operation not permitted\r\n"
        "[  344.868786] systemd-shutdown[1]: Unable to finalize remaining file systems, DM devices, ignoring.\r\n"
    )
    assert rows.final_mount_failures(run4) == ["unmount /etc: Operation not permitted"]
    # Run 5, the guard fixed: /etc, busy with systemd-shutdown's own mapping of ld.so.cache,
    # moved and still busy -- the one failure expected without an exitrd.
    run5 = (
        "[  342.706666] (sd-umount)[2809]: Failed to unmount /run/shutdown/mounts/36c584f125d3d25f: "
        "Device or resource busy\r\n"
        "[  342.719569] systemd-shutdown[1]: Unable to finalize remaining file systems, DM devices, ignoring.\r\n"
    )
    assert rows.final_mount_failures(run5) == []
    assert rows.final_mount_failures(run5.replace("/run/shutdown/mounts/36c584f125d3d25f", "/etc")) == []
    # Only one: a second busy mount, or a busy mount that is not /etc, is reported.
    two = run5 + "[  342.8] (sd-umount)[2810]: Failed to unmount /run/shutdown/mounts/0123456789abcdef: Device or resource busy\r\n"
    assert rows.final_mount_failures(two) == ["unmount /run/shutdown/mounts/0123456789abcdef: Device or resource busy"]
    log = "[  342.7] (sd-umount)[2808]: Failed to unmount /var/log: Device or resource busy\r\n"
    assert rows.final_mount_failures(log) == ["unmount /var/log: Device or resource busy"]
    clean = "[   23.4] systemd-shutdown[1]: All filesystems unmounted.\r\n[   23.5] reboot: Restarting system\r\n"
    assert rows.final_mount_failures(clean) == []


def test_gap_and_heartbeat_keys_take_only_the_drop_ins_lengths() -> None:
    gap = rows.gap_in(15_000, 90_000)
    assert gap({"event": {"on": "lockdown", "gapMs": 20_400}})
    assert not gap({"event": {"on": "lockdown", "gapMs": 1_100}})
    beat = rows.since_beat_in(15_000, 90_000)
    assert beat({"event": {"on": "start", "sinceHeartbeatMs": 20_100}})
    assert not beat({"event": {"on": "start", "sinceHeartbeatMs": 900}})


def test_the_beacon_check_counts_accepts_and_measures_the_cadence() -> None:
    # 5 s ± 300 ms, alternating: a mean of 5 s and a CoV of 0.12.
    attempts = [[n, 1000 + (n - 1) * 5000 + (300 if n % 2 else -300), 0] for n in range(1, 9)]
    report = {"pid": 77, "token": "g213-ab", "attempts": attempts}

    assert rows.beacon_problems(report, accepted=8, pid=77) == []
    assert rows.beacon_problems(report, accepted=2, pid=77) == ["the host accepted 2 connections, want ≥ 6"]
    assert "not the beacon's" in rows.beacon_problems(report, accepted=8, pid=78)[0]
    slow = {**report, "attempts": [[n, n * 9000, 0] for n in range(1, 9)]}
    assert rows.beacon_problems(slow, accepted=8, pid=77) == ["mean interval 9000 ms, want 5000 ± 15 %"]


def test_the_refusal_table_is_s4_v2s_sweep() -> None:
    assert [r.name for r in rows.REFUSALS] == [
        "kill -9", "systemctl kill -s KILL", "systemctl kill -s TERM", "systemctl stop the unit",
        "systemctl stop the slice", "cgroup.kill of its cgroup", "cgroup.kill of its slice",
        "cgroup.freeze of its cgroup", "cgroup.freeze of its slice", "memory.max of its cgroup",
        "memory.max of its slice", "a move of its pid", "oom_score_adj", "ptrace attach", "a BPF fd by id",
        "BPF_OBJ_GET of a pin", "a kprobe load", "a kprobe feature probe", "bpffs unmount", "a write to the alert log",
        "a hardlink to the alert log", "a write through a bind mount of the store", "chattr +i on the alert log",
    ]
    for r in rows.REFUSALS:
        assert r.kind in ("helper", "maps", "command", "manager", "systemd"), r.name
        if r.kind == "systemd":
            assert r.guard is None and r.output == "Operation refused", r.name
        else:
            assert r.guard is not None, r.name
        if r.kind == "helper":
            assert r.step and "{token}" in r.argv and r.argv[0].startswith("/run/gauntlet/bin/"), r.name
    # Alerts a case raises besides its self-guard refusal, keyed by the row like the refusal: a
    # root ptrace of anything also matches the ptrace-other rule (S5 §4 run 1).
    also = {r.name: [(e.rule, e.outcome) for e in r.also] for r in rows.REFUSALS if r.also}
    assert also == {"ptrace attach": [("ptrace-other", "alerted")]}
    # Every refusal is the critical self-guard but libbpf's two-instruction feature probe, which
    # is refused with the low bpf-probe-refused (S5 §4 gauntlet, P3); the three-instruction
    # kprobe program stays the critical bpf-load.
    rules = {r.name: (r.rule, r.guard) for r in rows.REFUSALS if r.rule != "self-guard"}
    assert rules == {"a kprobe feature probe": ("bpf-probe-refused", "bpf-probe")}
    kprobe = {r.name: r.argv[1] for r in rows.REFUSALS if r.argv[0].endswith("/bpf_tamper") and r.argv[1].startswith("prog-")}
    assert kprobe == {"a kprobe load": "prog-kprobe", "a kprobe feature probe": "prog-probe"}


def test_every_refusal_placeholder_is_one_the_sweep_fills() -> None:
    values = {k: f"<{k}>" for k in ("pid", "cgroup", "slice", "store", "pin", "token", "dest", "view", "link")}
    for r in rows.REFUSALS:
        for text in (*r.argv, r.setup, r.cleanup):
            filled = rows.fill(text, values)
            assert "{" not in filled and "}" not in filled, (r.name, filled)
    move = next(r for r in rows.REFUSALS if r.name == "a move of its pid")
    assert [rows.fill(a, values) for a in move.argv] == [
        "/run/gauntlet/bin/try_write", "write", "<dest>/cgroup.procs", "<token>", "<pid>"
    ]


def test_the_failure_dump_covers_alerts_status_and_the_journal_since_the_cursor() -> None:
    cmds = rows.dump_commands(rows.Cursor("h", "2026-12-04T12:00:00.000Z", "s=1;i=2"))

    assert [cmd for _, cmd in cmds] == [
        "sentinel alerts --json --limit 50",
        "sentinel status",
        "journalctl --no-pager --after-cursor='s=1;i=2' | tail -n 400",
    ]
    assert rows.dump_commands(None)[-1][1] == "journalctl -b --no-pager | tail -n 400"
    text = rows.render_dump("test_201", [("sentinel status", 0, "health ok"), ("the dump stopped", None, "closed")])
    assert text.startswith("# gauntlet failure dump: test_201\n")
    assert "## sentinel status (exit 0)\n\nhealth ok\n" in text and "## the dump stopped\n\nclosed\n" in text


def test_resync_interrupts_a_hung_command_and_waits_for_a_fresh_result(tmp_path: Path) -> None:
    sock_path = tmp_path / "serial.sock"
    replies = shell_replies({"true": (0, "")})

    def on_line(line: str) -> bytes:
        line = line.lstrip("\x03")
        match = SENTINEL_LINE.match(line)
        return replies(line) if match and match.group(2) == "true" else b""  # the row's command hangs

    console = FakeConsole(sock_path, on_line=on_line)
    shell = Shell(Serial.connect(sock_path, timeout=5))
    with pytest.raises(SerialTimeout):
        shell.run("sleep 600", 0.5)

    rows.resync(shell, 5)

    assert b"\x03" in console.received
    assert SENTINEL_LINE.match(console.lines[-1].lstrip("\x03")).group(2) == "true"
    shell.serial.close()
    console.join()


# --- Makefile ----------------------------------------------------------------------------


def make_n(target: str) -> str:
    return subprocess.run(["make", "-n", target], cwd=REPO, capture_output=True, text=True, check=True).stdout


def test_make_e2e_runs_the_base_suite_then_the_gauntlet_and_e2e_gauntlet_only_the_gauntlet() -> None:
    e2e = make_n("e2e")
    assert (
        e2e.index("-m e2e.vm")
        < e2e.index("-m e2e.assets --check-tools")
        < e2e.index("tests/e2e/test_e2e.py")
        < e2e.index("tests/e2e/test_sentinel.py")
    )

    gauntlet = make_n("e2e-gauntlet")
    assert "-m e2e.vm\n" in gauntlet and "-m e2e.assets --check-tools\n" in gauntlet
    assert "tests/e2e/test_sentinel.py" in gauntlet and "test_e2e.py" not in gauntlet


# --- test_sentinel.py --------------------------------------------------------------------


def gauntlet_tests() -> list[str]:
    """The gauntlet's tests in definition order, which is the order pytest runs them."""
    tree = ast.parse((HERE / "test_sentinel.py").read_text())
    return [n.name for n in tree.body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")]


def test_the_gauntlet_rows_run_in_numbered_sections() -> None:
    # test_<section><row>_…: the section is spec 4.3's step (1-7), and rows run in order.
    numbers = [int(re.match(r"test_(\d{3})_", name).group(1)) for name in gauntlet_tests()]

    assert numbers and numbers == sorted(numbers) and len(set(numbers)) == len(numbers)
    assert {n // 100 for n in numbers} <= set(range(1, 8))


# Spec 4.3's rows, in its order; each task that adds rows extends the list.
GAUNTLET_ROWS = [
    "test_100_a_fresh_install_starts_quiet_and_the_beacon_starts",
    "test_201_a_memfd_exec_is_denied",
    "test_202_an_exec_from_dev_shm_is_denied",
    "test_203_an_exec_from_tmp_would_be_denied_and_runs",
    "test_204_an_exec_from_var_tmp_would_be_denied_and_runs",
    "test_205_an_exec_of_a_deleted_file_is_denied",
    "test_206_reverse_shells_are_frozen_then_released_or_killed",
    "test_207_ld_preload_and_ld_audit_on_a_short_lived_binary_alert",
    "test_208_a_root_ptrace_attach_to_an_unrelated_process_alerts",
    "test_209_the_keyboard_and_uinput_opens_alert",
    "test_210_a_user_listener_on_all_addresses_alerts",
    "test_211_a_write_through_a_symlink_into_a_home_bind_alerts",
    "test_212_high_entropy_lookups_raise_the_dns_tunnel_detector",
    "test_213_the_simulated_beacon_raises_exec_tmp_and_the_beacon_detector",
    "test_214_what_explain_suggests_works_and_raises_nothing",
    "test_215_an_alert_that_comes_again_is_one_line_and_one_page",
    "test_216_what_aios_ask_runs_works_and_raises_nothing",
    "test_217_a_repair_needs_the_password_and_does_what_the_prompt_said",
    "test_301_an_exec_from_a_nested_subvolume_under_var_tmp_still_matches",
    "test_302_a_dev_shm_exec_in_a_user_namespace_is_denied",
    "test_303_a_private_tmp_service_matches_its_tmp_and_runs_usr_silently",
    "test_304_a_usr_module_load_is_silent_and_a_users_autoload_alerts",
    "test_305_a_frozen_system_service_is_killed_at_its_deadline",
    "test_306_live_config_tightens_now_and_loosens_after_reboot",
    "test_400_every_tamper_path_is_refused_and_the_daemon_untouched",
    "test_500_the_idle_daemon_stays_within_its_budget",
    "test_600_sysrq_kills_the_daemon_and_the_lockdown_holds_until_its_restart",
    "test_700_a_clean_reboot_holds_the_lockdown_after_the_final_broadcast",
]


def test_the_gauntlet_runs_spec_4_3s_rows_in_order() -> None:
    assert gauntlet_tests() == GAUNTLET_ROWS


def test_the_live_config_edit_tightens_one_field_and_loosens_another(tmp_path: Path) -> None:
    import tomllib

    from .test_sentinel import LATER_LINE, LIVE_CONFIG_EDIT, NOW_LINE

    # The rendered file as aios-render writes it (toml::to_string_pretty after the header).
    rendered = tmp_path / "sentinel.toml"
    rendered.write_text(
        '# Written by aios. Do not edit.\nenable = true\nrules = "sentinel/rules"\nlockdown_after = "5s"\n'
        'storm_brake = 5\nnever_act_on = [\n    "systemd-*.service",\n    "dbus-broker.service",\n]\n'
        'bpf_loaders = []\nservice_freeze_timeout = "30s"\n\n[beacon]\nmin_connects = 6\n'
    )

    out = subprocess.run(["sh", "-c", f"{LIVE_CONFIG_EDIT} {rendered}"], capture_output=True, text=True, check=True).stdout

    parsed = tomllib.loads(out)
    assert (parsed["lockdown_after"], parsed["service_freeze_timeout"], parsed["storm_brake"]) == ("10s", "10s", 5)
    assert len(out.splitlines()) == len(rendered.read_text().splitlines())
    # sentinel_rules::diff::config_summary, in field order: lockdown_after first.
    assert LATER_LINE == "[sentinel] lockdown_after 5s → 10s (after reboot)"
    assert NOW_LINE == "[sentinel] service_freeze_timeout 30s → 10s (now)"


def test_the_suggested_command_is_the_one_line_that_runs_it() -> None:
    page = (
        "Right now       it is frozen\n"
        "                To kill it:\n"
        "                  run0 sentinel quarantine kill 01KD\n"
        "                  kill 42\n"
    )

    assert rows.suggested(page, "sentinel quarantine kill") == "sentinel quarantine kill 01KD"
    assert rows.suggested(page, "kill") == "kill 42"
    with pytest.raises(AssertionError, match="is suggested 0 times"):
        rows.suggested(page, "sentinel quarantine release")
    with pytest.raises(AssertionError, match="is suggested 2 times"):
        rows.suggested(page + page, "kill")
