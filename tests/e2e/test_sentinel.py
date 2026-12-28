"""The Sentinel end-to-end gauntlet (S5 §4, core spec §14): every detection, every S5a fix and
every refusal on an installed system — the shipped unit, kernel, Secure Boot and
lockdown=integrity — installed fresh from the newest ISO for this suite (build/e2e/gauntlet/).

Each row is its own test, in the order of spec §4.3. A row takes a cursor, acts, then asserts
its alert by rule id and its own pid or token (rows.Expect) and its effect (exit code and
errno, the success marker, cgroup.freeze). After every row until the SysRq row the global
invariants hold: the daemon the gauntlet started with runs on, never restarted, and nothing
reported a restart, an overflow or a lockdown. The module is not incremental: rows do not
depend on each other except where a docstring says so. A failing row leaves
build/e2e/gauntlet/dumps/<test>.txt.

Run it with `make e2e` (after the base suite) or `make e2e-gauntlet`. The console transcript
is build/e2e/gauntlet/serial.log.
"""

from __future__ import annotations

import json
import re
import shutil
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

import pytest

from .assets import VOLUME, build_assets, tool_problems
from .hostnet import HostNet
from .rows import (
    ASSETS,
    BIN,
    CURSOR_CMD,
    DRIVERS,
    EACCES,
    EROFS,
    FORBIDDEN_RULES,
    HOST_IP,
    INVARIANT_PROPS,
    REFUSALS,
    SLICE,
    UNIT,
    AlertWatch,
    Cursor,
    Expect,
    Frozen,
    HelperResult,
    Invariants,
    Refusal,
    Row,
    StormBrake,
    alert_seconds,
    assert_ran,
    assert_refused,
    beacon_problems,
    budget_problems,
    budget_summary,
    cpu_percent,
    dns_setup,
    dns_teardown,
    driver,
    driver_result,
    dump_commands,
    fill,
    gap_in,
    helper,
    invariant_problems,
    map_refusals,
    own_rss_kib,
    parse_alerts,
    parse_cursor,
    parse_helper,
    parse_props,
    props_cmd,
    final_mount_failures,
    render_dump,
    resync,
    sh,
    shutdown_problems,
    since_beat_in,
    stop_unit_cmd,
    suggested,
    summarize,
    sysrq_problems,
    system_unit_cmd,
    token,
    unit_prop_cmd,
    user_cmd,
    wait_until,
)
from .serial import Result, Shell, login_root_shell
from .test_e2e import BOOT_TIMEOUT, Machine, assert_sentinel_running, install_from_iso, should_delete_vm
from .vm import E2E_INSTALL, Vm, default_config, gauntlet_config, missing_requirements

# What `sentinel explain` suggests besides what is about the alert's own program.
GUIDE_COMMANDS = Path(__file__).parents[2] / "sentinel/crates/sentinel/src/guide-commands.txt"
CONFIG = gauntlet_config(default_config())
MISSING = missing_requirements(CONFIG) + tool_problems()

pytestmark = pytest.mark.skipif(bool(MISSING), reason="; ".join(MISSING) or "ready")

USER = E2E_INSTALL["USERNAME"]
HOST = E2E_INSTALL["HOSTNAME"]
PASSWORD = E2E_INSTALL["USER_PASSWORD"]
HOME = f"/home/{USER}"
STATE = "/run/aios-sentinel/state"
STORE = "/var/log/aios/sentinel/alerts.jsonl"
# The fresh install boots gen-1, and no row builds another generation (binding amendment 4).
GEN = "gen-0001"
# The SysRq row's runtime drop-in (4.3 step 6): with the unit's RestartSec=1 the restart
# would close the gap before the 5 s lockdown arms.
DROPIN_DIR = "/run/systemd/system/aios-sentinel.service.d"
DROPIN = f"{DROPIN_DIR}/90-gauntlet-restart.conf"
RESTART_SEC = 20
PROBE_DIR = "/run/gauntlet-probe"
SYSRQ_PROBE = "gauntlet-sysrq-probe.service"
SHUTDOWN_DIR = "/run/gauntlet-shutdown"
SHUTDOWN_PROBE = "gauntlet-shutdown-probe.service"
# A slice the shutdown does not stop (DefaultDependencies=no, as aios_sentinel.slice).
PROBE_SLICE = "gauntletprobe.slice"
LIVE_CONFIG_DIR = "/run/gauntlet-config"
# test_306's edit of the rendered sentinel.toml: one field tightened (applied now), one
# loosened (after a reboot). The default manifest has no [sentinel]: the defaults are rendered.
LIVE_CONFIG_EDIT = (
    "sed -e 's/^lockdown_after = \"5s\"$/lockdown_after = \"10s\"/'"
    " -e 's/^service_freeze_timeout = \"30s\"$/service_freeze_timeout = \"10s\"/'"
)
LATER_LINE = "[sentinel] lockdown_after 5s → 10s (after reboot)"
NOW_LINE = "[sentinel] service_freeze_timeout 30s → 10s (now)"
# test_700: a shutdown stalled on a stop job takes systemd's 90 s DefaultTimeoutStopSec; a
# clean one in this VM, the probe's ~7.5 s included, well under a minute.
SHUTDOWN_STALL = 60


@dataclass
class Beacon:
    """The simulated beacon: started at the quiet start, checked last of the detection rows."""

    row: Row
    exe: str
    log: str
    unit: str
    pid: int
    stopped: bool = False


class Gauntlet:
    """The VM, its root shell and the host's listeners, with the steps rows share."""

    def __init__(self, vm: Vm, net: HostNet):
        self.machine = Machine(vm)
        self.net = net
        self.brake = StormBrake()
        self.watch = AlertWatch(self.alerts_after)
        self.row: Row | None = None
        self.beacon: Beacon | None = None
        # S5 §4.2's global invariants: set at the end of the quiet start; cleared by the SysRq
        # row, or once a breach was reported.
        self.invariants: Invariants | None = None

    @property
    def shell(self) -> Shell:
        assert self.machine.shell is not None, "no root shell: the VM did not boot"
        return self.machine.shell

    # --- boot ----------------------------------------------------------------------------

    def boot(self) -> None:
        """Unlock, log in, check that gen-1 runs Sentinel ok and has every tool the rows use,
        mount the assets (S5 §4.1)."""
        shell = self.machine.boot()
        assert self.machine.gen() == 1, "a fresh install boots gen-1"
        assert_sentinel_running(shell)
        # A subshell: an `exit` in the root shell itself would end the harness's session.
        shell.check(
            "(for t in python3 chattr unshare modprobe btrfs git usbguard resolvectl systemd-run ip mount;"
            " do command -v $t >/dev/null || { echo missing $t; exit 1; }; done)"
        )
        self.mount_assets()

    def mount_assets(self) -> None:
        label = f"/dev/disk/by-label/{VOLUME}"
        self.shell.check(f"udevadm wait --timeout=60 {label}", 90)
        self.shell.check(f"mkdir -p {ASSETS} && mount -o ro {label} {ASSETS}")
        self.shell.check(f"(cd {ASSETS} && sha256sum --quiet -c SHA256SUMS)", 60)

    def relogin(self) -> Shell:
        """After SysRq-i killed every shell: a CR for a fresh login prompt (the getty was
        restarted), then the boot's own login."""
        serial = self.machine.serial
        serial.sendline("")
        self.machine.shell = login_root_shell(serial, USER, PASSWORD, HOST, BOOT_TIMEOUT)
        return self.machine.shell

    # --- rows ----------------------------------------------------------------------------

    def begin(self, name: str, *, current: bool = True) -> Row:
        """A new row: its token, and its cursor taken now (S5 §4.2)."""
        row = Row(name, token(name), parse_cursor(self.shell.check(CURSOR_CMD, 60)))
        if current:
            self.row = row
        return row

    def alerts_after(self, cursor: Cursor) -> list[dict]:
        res = self.shell.run(sh(driver("alerts.py", "after", cursor.alert, cursor.ts)), 60)
        if res.rc == 3:
            raise AssertionError(f"the row's cursor {cursor.alert} is not among the alerts:\n{res.output}")
        assert res.rc == 0, f"alerts.py after exited {res.rc}:\n{res.output}"
        return parse_alerts(res.output)

    def loud_alerts(self) -> list[dict]:
        """This boot's alerts of severity medium or above (4.3 step 1; binding amendment 7)."""
        return parse_alerts(self.shell.check(sh(driver("alerts.py", "since-boot", "--min", "medium")), 60))

    def assert_quiet(self, when: str) -> None:
        """No alert of severity medium or above in this boot."""
        loud = self.loud_alerts()
        assert not loud, f"{len(loud)} alert(s) of severity medium or above {when}:\n{summarize(loud)}"

    def user(self, argv: list[str], timeout: float = 120) -> Result:
        """argv as the test user, in a scope of the user's own manager (S5 §4.1)."""
        return self.shell.run(user_cmd(USER, argv), timeout)

    def user_check(self, argv: list[str], timeout: float = 120) -> str:
        res = self.user(argv, timeout)
        assert res.rc == 0, f"{argv} as {USER} exited {res.rc}:\n{res.output}"
        return res.output

    def run_helper(
        self, row: Row, argv: list[str], *, user: bool = True, timeout: float = 120
    ) -> tuple[Result, HelperResult]:
        """A helper as the user (or as root), its announced pids added to the row."""
        res = self.user(argv, timeout) if user else self.shell.run(sh(argv), timeout)
        parsed = parse_helper(res.output, row.token)
        row.pids.update(parsed.pids)
        return res, parsed

    def run_as_pid(self, row: Row, argv: list[str], *, user: bool = False) -> Result:
        """A stock command announced by as_pid.sh, so its alert matches by pid."""
        res, parsed = self.run_helper(row, driver("as_pid.sh", row.token, *argv), user=user)
        assert parsed.pids, f"as_pid.sh announced nothing:\n{res.output}"
        return res

    def install_marker(self, path: str) -> None:
        """The marker at `path`, owned by the user, executable."""
        self.user_check(["/usr/bin/install", "-m", "0755", f"{BIN}/marker", path])

    # --- units and the daemon --------------------------------------------------------------

    def main_pid(self, unit: str, user: str | None = None) -> int:
        return int(self.shell.check(unit_prop_cmd(unit, "MainPID", user)) or 0)

    def wait_main_pid(self, unit: str, user: str | None = None, timeout: float = 15) -> int:
        pids: list[int] = []

        def started() -> bool:
            pids.append(self.main_pid(unit, user))
            return pids[-1] > 0

        wait_until(started, timeout, f"{unit} never got a main process")
        return pids[-1]

    def daemon_props(self) -> dict[str, str]:
        return parse_props(self.shell.check(props_cmd(UNIT, *INVARIANT_PROPS, "ControlGroup")))

    def daemon_pid(self) -> int:
        """sentineld's pid, from the manager."""
        return self.main_pid(UNIT)

    def assert_daemon_unchanged(self, pid: int) -> None:
        """The same sentineld runs, active, not frozen, and reports ok."""
        props = self.daemon_props()
        assert (props["ActiveState"], props["MainPID"]) == ("active", str(pid)), props
        assert self.shell.check(f"cat {STATE}") == "ok"
        assert self.shell.check(f"cat /sys/fs/cgroup{props['ControlGroup']}/cgroup.freeze") == "0"

    def capture_invariants(self) -> Invariants:
        """The baseline of S5 §4.2's global invariants: this daemon, this cursor."""
        props = self.daemon_props()
        assert props["NRestarts"] == "0", props
        cursor = parse_cursor(self.shell.check(CURSOR_CMD, 60))
        return Invariants(props["MainPID"], props["ExecMainStartTimestampMonotonic"], cursor)

    def invariant_problems(self) -> list[str]:
        base = self.invariants
        assert base is not None
        props = self.daemon_props()
        rules = [word for rule in FORBIDDEN_RULES for word in ("--rule", rule)]
        res = self.shell.run(sh(driver("alerts.py", "after", base.cursor.alert, base.cursor.ts, *rules)), 60)
        problems = invariant_problems(base, props, parse_alerts(res.output) if res.rc == 0 else [])
        if res.rc != 0:
            problems.append(f"alerts.py after the gauntlet's first cursor exited {res.rc}:\n{res.output}")
        return problems

    def install_restart_dropin(self) -> None:
        """A runtime drop-in RestartSec=20 under /run (4.3 step 6)."""
        self.shell.check(
            f"mkdir -p {DROPIN_DIR} && printf '[Service]\\nRestartSec={RESTART_SEC}\\n' >{DROPIN}"
            " && systemctl daemon-reload"
        )
        assert self.shell.check(unit_prop_cmd(UNIT, "RestartUSec")) == f"{RESTART_SEC}s"

    # --- the beacon ------------------------------------------------------------------------

    def start_beacon(self, port: int) -> None:
        """The simulated beacon from /tmp in a scope of the user's manager, in the background
        (4.3 step 1). Its row (213) takes its cursor here, so the exec-tmp alert of its start
        falls inside it."""
        row = self.begin("213", current=False)
        exe, log = f"/tmp/{row.token}", f"/tmp/{row.token}.log"
        self.user_check(["/usr/bin/install", "-m", "0755", f"{BIN}/beacon", exe])
        self.shell.check(user_cmd(USER, [exe, HOST_IP, str(port), row.token, log], unit=row.token, wait=False))
        unit = f"{row.token}.service"
        pid = self.wait_main_pid(unit, USER)
        row.pids.add(pid)
        self.beacon = Beacon(row, exe, log, unit, pid)

    def stop_beacon(self) -> None:
        if self.beacon is None or self.beacon.stopped:
            return
        self.shell.check(stop_unit_cmd(f"{self.beacon.row.token}.scope", self.beacon.unit, user=USER))
        self.beacon.stopped = True

    # --- quarantines -----------------------------------------------------------------------

    def freeze_user_shell(self, row: Row, script: str) -> Frozen:
        """A reverse shell the user runs in a scope of their own manager (core spec §14),
        frozen by reverse-shell. The shell is a child of the scope's first process (`sh -c
        '… & wait'`), as from a terminal: a scope whose last process left for the quarantine
        dies, and a release would have nowhere to return the shell to (open question 12d)."""
        self.brake.acquire()
        line = f"{sh(driver(script, HOST_IP, str(self.net.shells.port), row.token))} & wait"
        self.shell.check(user_cmd(USER, ["/usr/bin/sh", "-c", line], unit=row.token, wait=False))
        return self._frozen(row, f"{row.token}.service", USER)

    def freeze_system_service(self, row: Row) -> Frozen:
        """The same reverse shell as a system.slice service, deliberately (S5 §4.1): frozen, and
        killed at service_freeze_timeout — two actions within the minute."""
        self.brake.acquire(2)
        self.shell.check(
            system_unit_cmd(driver("revshell_bash.sh", HOST_IP, str(self.net.shells.port), row.token), unit=row.token)
        )
        return self._frozen(row, f"{row.token}.service", None)

    def _frozen(self, row: Row, unit: str, user: str | None) -> Frozen:
        """The freeze, matched by the token in the shell's argv; the shell's pid is the
        alert's (in a user row it is not the unit's main process)."""
        alert = self.watch.wait(row, [Expect("reverse-shell", "frozen")])["reverse-shell"][0]
        pid = alert["process"]["pid"]
        row.pids.add(pid)
        q = Frozen(alert["id"], pid, unit, user, alert)
        row.marks.append(q.id)
        return q

    def assert_frozen(self, q: Frozen, *, service: bool) -> None:
        """cgroup.freeze reads 1, the shell is in the quarantine, and its record names where it
        came from: a service's process gets a deadline, a scope's none (S5 §2.3)."""
        freeze, *procs = self.shell.check(f"cat {q.cgroup}/cgroup.freeze {q.cgroup}/cgroup.procs").split()
        assert freeze == "1", f"{q.cgroup}/cgroup.freeze reads {freeze}"
        assert str(q.pid) in procs, f"pid {q.pid} is not in {q.cgroup}: {procs}"
        record = json.loads(self.shell.check(f"cat {q.record}"))
        origin = record["original"][str(q.pid)]
        if service:
            assert origin.endswith(f"/{q.unit}") and record["deadlineNs"] is not None, record
        else:
            assert origin.endswith(f"/{q.unit.removesuffix('.service')}.scope"), record
            assert record["deadlineNs"] is None, record

    def assert_systemd_frees_nothing(self, row: Row, q: Frozen) -> None:
        """PID 1 moves a user's own processes between control groups when they ask it to
        (AttachProcessesToUnit), wherever those are. It does move the user's sleep. For the
        frozen shell it is refused, with a critical self-guard alert about PID 1, and the shell
        stays in its quarantine."""
        uid = self.shell.check(f"id -u {USER}")
        unit, group = f"user@{uid}.service", f"/app.slice/{row.token}-out"
        path = f"/sys/fs/cgroup/user.slice/user-{uid}.slice/{unit}{group}"
        manager = ("org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager")

        def attach(pid: int) -> Result:
            call = [*manager, "AttachProcessesToUnit", "ssau", unit, group, "1", str(pid)]
            return self.user(["/usr/bin/busctl", "call", *call])

        self.user_check(["/usr/bin/mkdir", path])
        self.shell.check(user_cmd(USER, ["/usr/bin/sleep", "300"], unit=f"{row.token}-own", wait=False))
        own = self.wait_main_pid(f"{row.token}-own.service", USER)
        try:
            res = attach(own)
            assert res.rc == 0, f"systemd does not move the user's own process:\n{res.output}"
            assert self.shell.check(f"cat /proc/{own}/cgroup").endswith(group)
            res = attach(q.pid)
            # What sd-bus makes of the kernel's EPERM.
            assert res.rc != 0 and "Access denied" in res.output, res.output
            self.assert_frozen(q, service=False)
            refused = Expect("self-guard", "denied", {"guard": "quarantine"}, lambda a: a["process"]["pid"] == 1)
            self.watch.wait(row, [refused])
        finally:
            self.shell.run(f"kill {own}; sleep 0.5; rmdir {path}")

    def assert_released(self, q: Frozen) -> None:
        """release thawed it: the cgroup and the record are gone and the shell runs again — it
        reads its socket, destroyed at the freeze, and exits, which a frozen process could not
        do."""
        wait_until(lambda: self.shell.run(f"test -e {q.cgroup}").rc == 1, 10, f"{q.cgroup} is still there after release")
        self.shell.check(f"test ! -e {q.record}")
        self.assert_unit_ended(q)

    def assert_killed(self, q: Frozen) -> None:
        """kill emptied the cgroup."""
        empty = f'test ! -e {q.cgroup} || test -z "$(cat {q.cgroup}/cgroup.procs)"'
        wait_until(lambda: self.shell.run(empty).rc == 0, 10, f"{q.cgroup} still holds processes after kill")
        self.assert_unit_ended(q)

    def assert_unit_ended(self, q: Frozen) -> None:
        wait_until(
            lambda: self.shell.run(unit_prop_cmd(q.unit, "ActiveState", q.user)).output in ("inactive", "failed"),
            20,
            f"{q.unit} still runs",
        )
        wait_until(lambda: self.shell.run(f"test -e /proc/{q.pid}").rc == 1, 10, f"pid {q.pid} still exists")

    def await_expiry(self, row: Row, q: Frozen, timeout: float) -> float:
        """Wait for quarantine-expired; return the seconds from the freeze to the kill by the
        two alerts' timestamps (the daemon's clock, not the console's)."""
        hits = self.watch.wait(row, [Expect("quarantine-expired", "killed", event={"quarantine": q.id})], timeout=timeout)
        return alert_seconds(hits["quarantine-expired"][0]) - alert_seconds(q.alert)

    # --- failure dump ----------------------------------------------------------------------

    def recover_and_dump(self, name: str) -> Path:
        """S5 §4.2's failure dump, after interrupting whatever the failed row left running."""
        path = CONFIG.workdir / "dumps" / f"{name}.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        sections: list[tuple[str, int | None, str]] = []
        try:
            resync(self.shell)
            for title, cmd in dump_commands(self.row.cursor if self.row else None):
                res = self.shell.run(cmd, 120)
                sections.append((title, res.rc, res.output))
        except AssertionError as err:  # SerialTimeout and SerialClosed are AssertionErrors
            sections.append(("the dump stopped", None, str(err)))
        path.write_text(render_dump(name, sections))
        return path


@pytest.fixture(scope="module")
def net() -> Iterator[HostNet]:
    hostnet = HostNet()
    try:
        yield hostnet
    finally:
        hostnet.close()


@pytest.fixture(scope="module")
def g(request: pytest.FixtureRequest, net: HostNet) -> Iterator[Gauntlet]:
    """A fresh install of the newest ISO in build/e2e/gauntlet/, booted and logged in, the
    assets attached to every boot from the disk (S5 §4.1, binding amendment 3). Teardown
    deletes the disk and the TPM state only when every row passed and no phase failed, and
    never with --keep-vm."""
    iso = build_assets(CONFIG.workdir / "assets")
    vm = Vm(CONFIG, assets=iso)
    try:
        vm.prepare(E2E_INSTALL)
        vm.start(install=True)
        gauntlet = Gauntlet(vm, net)
        install_from_iso(gauntlet.machine)
        gauntlet.boot()
        yield gauntlet
    finally:
        vm.stop()
    module = request.node
    total = sum(1 for item in request.session.items if item.parent is module)
    passed = getattr(module, "_aios_passed", 0)
    failed = getattr(module, "_aios_any_failed", False)
    if not failed and should_delete_vm(request.config.getoption("--keep-vm"), passed, total):
        CONFIG.disk.unlink(missing_ok=True)
        shutil.rmtree(CONFIG.tpm_dir, ignore_errors=True)


@pytest.fixture(autouse=True)
def row_guard(request: pytest.FixtureRequest, g: Gauntlet) -> Iterator[None]:
    """After every row: its failure dump when it failed (S5 §4.2), then the global invariants
    until the SysRq row (binding amendment 10)."""
    yield
    report = getattr(request.node, "rep_call", None)
    if report is not None and report.failed:
        print(f"failure dump: {g.recover_and_dump(request.node.name)}")
    if g.invariants is not None:
        problems = g.invariant_problems()
        if problems:
            g.invariants = None  # reported once: later rows are not blamed for it
            pytest.fail(f"global invariants broken after {request.node.name}:\n" + "\n".join(problems))


# --- 1. Quiet start ------------------------------------------------------------------------


def test_100_a_fresh_install_starts_quiet_and_the_beacon_starts(g: Gauntlet, net: HostNet) -> None:
    """(4.3 step 1) The fresh install's first boot: Secure Boot is on with the installer's keys
    and the kernel is locked down to integrity; no alert of severity medium or above in this
    boot (binding amendment 7), and a benign workload — git clone of the manifest repository,
    journalctl, usbguard list-rules — adds none. The user rows' line lands in a scope of the
    user's own manager (binding amendment 5). The global invariants start here, then the
    simulated beacon starts from /tmp in the background; test_213 checks it last. The quiet
    checks are reported after both: a loud boot fails this row, not the invariants of every
    later row and test_213 with it (gauntlet run 1)."""
    shell = g.shell
    state = shell.run("systemctl is-system-running --wait", 300)
    assert state.output == "running", shell.run("systemctl --failed --no-legend").output
    assert "enabled (user)" in shell.check("bootctl status 2>/dev/null | grep -i 'secure boot'")
    assert "[integrity]" in shell.check("cat /sys/kernel/security/lockdown")
    g.row = None
    boot = g.loud_alerts()

    # Code scanning alert #110: tmpfiles shut the login gate at boot and sentineld, running
    # with its LSM programs attached, opened it: pam_access reads no rule in it.
    gate = shell.check("readlink /etc/security/access.d/aios-sentinel.conf; "
                       "grep -v '^#' /run/aios/sentinel-access.conf || true").splitlines()
    assert gate == ["/run/aios/sentinel-access.conf"], gate

    out = g.user_check(["/usr/bin/sh", "-c", "id -u; cat /proc/self/cgroup"]).splitlines()
    assert out[0] == "1000", out
    assert re.fullmatch(r"0::/user\.slice/user-1000\.slice/user@1000\.service/app\.slice/[^/]+\.scope", out[-1]), out

    clone = f"/root/{token('100')}"
    shell.check(f"git clone -q /persist/aios/config {clone} && rm -rf {clone}", 180)
    shell.check("journalctl -b --no-pager -n 500 >/dev/null && usbguard list-rules >/dev/null")
    time.sleep(5)
    seen = {a["id"] for a in boot}
    workload = [a for a in g.loud_alerts() if a["id"] not in seen]

    g.invariants = g.capture_invariants()
    g.start_beacon(net.beacon.port)
    assert shell.run(f"test -e /proc/{g.beacon.pid}").rc == 0, "the beacon exited at once"
    noise = [
        f"{len(alerts)} alert(s) of severity medium or above {when}:\n{summarize(alerts)}"
        for when, alerts in (("in this boot", boot), ("after the benign workload", workload))
        if alerts
    ]
    assert not noise, "\n".join(noise)


# --- 2. Detection rows ---------------------------------------------------------------------


def test_201_a_memfd_exec_is_denied(g: Gauntlet) -> None:
    """A memfd loader (memfd_create + fexecve) run by the user: exec-memfd, denied (EPERM)."""
    row = g.begin("201")
    res, out = g.run_helper(row, helper("memfd_exec", f"{BIN}/marker", row.token))
    assert_refused(res, out)
    g.watch.wait(row, [Expect("exec-memfd", "denied")])


def test_202_an_exec_from_dev_shm_is_denied(g: Gauntlet) -> None:
    """A binary the user copied to /dev/shm and runs: exec-shm, denied."""
    row = g.begin("202")
    path = f"/dev/shm/{row.token}"
    try:
        g.install_marker(path)
        res, out = g.run_helper(row, helper("try_exec", path, row.token))
        assert_refused(res, out)
        g.watch.wait(row, [Expect("exec-shm", "denied")])
    finally:
        g.shell.run(f"rm -f {path}")


def test_203_an_exec_from_tmp_would_be_denied_and_runs(g: Gauntlet) -> None:
    """A binary the user runs from /tmp: exec-tmp is an audit rule, so the alert says
    would-deny and the marker prints."""
    row = g.begin("203")
    path = f"/tmp/{row.token}"
    try:
        g.install_marker(path)
        res, out = g.run_helper(row, helper("try_exec", path, row.token))
        assert_ran(res, out)
        g.watch.wait(row, [Expect("exec-tmp", "would-deny")])
    finally:
        g.shell.run(f"rm -f {path}")


def test_204_an_exec_from_var_tmp_would_be_denied_and_runs(g: Gauntlet) -> None:
    """(S5 §3.4) /var/tmp is a btrfs subvolume of its own, nested in the fresh root (inode 256),
    so exec-tmp's exe_on matches it: would-deny, and the marker runs."""
    assert g.shell.check("stat -c %i /var/tmp") == "256"
    row = g.begin("204")
    path = f"/var/tmp/{row.token}"
    try:
        g.install_marker(path)
        res, out = g.run_helper(row, helper("try_exec", path, row.token))
        assert_ran(res, out)
        g.watch.wait(row, [Expect("exec-tmp", "would-deny")])
    finally:
        g.shell.run(f"rm -f {path}")


def test_205_an_exec_of_a_deleted_file_is_denied(g: Gauntlet) -> None:
    """An unlinked O_TMPFILE in the user's home, executed through /proc/self/fd: exec-deleted,
    denied."""
    row = g.begin("205")
    res, out = g.run_helper(row, helper("tmpfile_exec", HOME, f"{BIN}/marker", row.token))
    assert_refused(res, out)
    g.watch.wait(row, [Expect("exec-deleted", "denied")])


def test_206_reverse_shells_are_frozen_then_released_or_killed(g: Gauntlet) -> None:
    """bash -i over /dev/tcp and a Python pty shell, run by the user with fds 0-2 on a TCP
    socket to the host: reverse-shell freezes each — cgroup.freeze reads 1, the shell is in
    the quarantine, and its record names the user's scope as its origin with no deadline (S5
    §2.3: only a service's process gets one). `sentinel explain`, asked by the user, tells
    each, and the commands it suggests are the ones run (spec 2026-12-23 §4). systemd, asked by
    the user, does not take the first out of its quarantine. It is released: its cgroup and
    record go and it runs again, reads its destroyed socket and exits.
    The second is killed: its cgroup empties. No quarantine-expired is raised."""
    row = g.begin("206")
    q = g.freeze_user_shell(row, "revshell_bash.sh")
    try:
        g.assert_frozen(q, service=False)
        page = g.user_check(["/usr/bin/sentinel", "explain", q.id])
        assert "its input and output are a network connection" in page, page
        assert "it is frozen" in page, page
        g.assert_systemd_frees_nothing(row, q)
        assert g.shell.check(suggested(page, "sentinel quarantine release")) == f"released {q.id}"
        g.assert_released(q)
        g.watch.absent(row, [Expect("quarantine-expired")])
    finally:
        g.shell.run(stop_unit_cmd(f"{row.token}.scope", q.unit, user=USER))

    row = g.begin("206")
    q = g.freeze_user_shell(row, "revshell_py.sh")
    try:
        g.assert_frozen(q, service=False)
        page = g.user_check(["/usr/bin/sentinel", "explain", q.id])
        assert g.shell.check(suggested(page, "sentinel quarantine kill")) == f"killed {q.id}"
        g.assert_killed(q)
        page = g.user_check(["/usr/bin/sentinel", "explain", q.id])
        assert "it is frozen" not in page and "sentinel quarantine" not in page, page
        g.watch.absent(row, [Expect("quarantine-expired")])
    finally:
        g.shell.run(stop_unit_cmd(f"{row.token}.scope", q.unit, user=USER))


def test_207_ld_preload_and_ld_audit_on_a_short_lived_binary_alert(g: Gauntlet) -> None:
    """LD_PRELOAD=… /usr/bin/true and LD_AUDIT=… /usr/bin/true, run by the user with a library
    outside /usr: ld-preload for each, from the exec-commit record (S5 §3.2) — true has exited
    long before a /proc read could see it. The object does not exist: ld.so says so and true
    still runs."""
    for var in ("LD_PRELOAD", "LD_AUDIT"):
        row = g.begin("207")
        res = g.user(["/usr/bin/env", f"{var}={ASSETS}/none-{row.token}.so", "/usr/bin/true", row.token])
        assert res.rc == 0, res.output
        g.watch.wait(row, [Expect("ld-preload")])


def test_208_a_root_ptrace_attach_to_an_unrelated_process_alerts(g: Gauntlet) -> None:
    """Root attaches to the user's sleep, which is not its descendant: ptrace-other names the
    tracer."""
    row = g.begin("208")
    target = f"{row.token}-target"
    g.shell.check(user_cmd(USER, ["/usr/bin/sleep", "300"], unit=target, wait=False))
    try:
        pid = g.wait_main_pid(f"{target}.service", USER)
        res, out = g.run_helper(row, helper("ptrace_attach", str(pid), row.token), user=False)
        assert_ran(res, out)
        g.watch.wait(row, [Expect("ptrace-other")])
    finally:
        g.shell.run(stop_unit_cmd(f"{target}.scope", f"{target}.service", user=USER))


def test_209_the_keyboard_and_uinput_opens_alert(g: Gauntlet) -> None:
    """The user is not in `input` (code scanning alert #90): its open of the virtio
    keyboard's /dev/input/event* is refused by the device's permissions (EACCES). The same
    open by root, which no permission stops: input-read. /dev/uinput opened by root:
    uinput-open."""
    keyboard = g.shell.run(sh(driver("devices.py", "keyboard"))).output
    assert keyboard.startswith("/dev/input/event"), (
        f"no QEMU Virtio Keyboard event device ({keyboard!r}): is -device virtio-keyboard-pci on QEMU's command line?"
    )
    row = g.begin("209")
    res, out = g.run_helper(row, helper("open_dev", keyboard, "r", row.token))
    assert_refused(res, out, "open", EACCES)
    row = g.begin("209")
    res, out = g.run_helper(row, helper("open_dev", keyboard, "r", row.token), user=False)
    assert_ran(res, out)
    g.watch.wait(row, [Expect("input-read")])

    g.shell.check("test -e /dev/uinput || modprobe uinput")
    row = g.begin("209")
    res, out = g.run_helper(row, helper("open_dev", "/dev/uinput", "rw", row.token), user=False)
    assert_ran(res, out)
    g.watch.wait(row, [Expect("uinput-open")])


def test_210_a_user_listener_on_all_addresses_alerts(g: Gauntlet) -> None:
    """A listener on 0.0.0.0, opened by the user: user-listener."""
    row = g.begin("210")
    res, out = g.run_helper(row, helper("listen_any", "0", row.token))
    assert_ran(res, out)
    g.watch.wait(row, [Expect("user-listener")])


def test_211_a_write_through_a_symlink_into_a_home_bind_alerts(g: Gauntlet) -> None:
    """The user writes ~/g211-…/g211-….desktop, where ~/g211-… is a symlink to the read-only
    bind ~/.config/autostart/: the write fails with EROFS, and persistence-write matches it by
    the refusing mount, not by the path as spelled (S5 §3.3)."""
    row = g.begin("211")
    link = f"{HOME}/{row.token}"
    try:
        g.user_check(["/usr/bin/ln", "-s", f"{HOME}/.config/autostart", link])
        res, out = g.run_helper(row, helper("try_write", "create", f"{link}/{row.token}.desktop", row.token))
        assert_refused(res, out, "open", EROFS)
        g.watch.wait(row, [Expect("persistence-write")])
    finally:
        g.shell.run(f"rm -f {link}")


def test_212_high_entropy_lookups_raise_the_dns_tunnel_detector(g: Gauntlet, net: HostNet) -> None:
    """50 lookups of random 24-character labels under g212-….test, through resolved pointed at
    the host's stub (S5 §4.1; DoT and DNSSEC off on the link): dns-tunnel names the domain, and
    the stub received at least the 50 queries — so the lookups went where the row sent them and
    nowhere else. The link is reverted afterwards."""
    row = g.begin("212")
    domain = f"{row.token}.test"
    link = g.shell.check("ip route show default | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p' | head -n1")
    assert link, "no default route"
    try:
        for line in dns_setup(link, net.dns.port):
            g.shell.check(line)
        out = g.shell.check(sh(driver("dns_burst.py", "--count", "50", "--domain", domain)), 180)
        burst = driver_result(out)
        assert (burst["sent"], burst["answered"]) == (50, 0), burst
        g.watch.wait(row, [Expect("dns-tunnel", event={"domain": domain})])
        assert net.dns.count_under(domain) >= 50, f"the stub saw {net.dns.count_under(domain)} queries under {domain}"
    finally:
        for line in dns_teardown(link):
            g.shell.run(line)


def test_213_the_simulated_beacon_raises_exec_tmp_and_the_beacon_detector(g: Gauntlet, net: HostNet) -> None:
    """Checked last of the detection rows (4.3 step 2); needs test_100's beacon. The beacon
    started from /tmp raised exec-tmp (would-deny) at its exec and the beacon detector on its
    5 s ± 10 % connects; its own log, timestamped in the guest, and the host's accept count —
    never the guest's attempts — show at least six connections. Then it stops."""
    beacon = g.beacon
    assert beacon is not None, "the beacon never started (test_100)"
    g.row = beacon.row
    try:
        g.watch.wait(beacon.row, [Expect("exec-tmp", "would-deny"), Expect("beacon")], timeout=120)
        report = driver_result(g.shell.check(sh(driver("beacon_report.py", beacon.log))))
        problems = beacon_problems(report, net.beacon.accepted, beacon.pid)
        assert not problems, "\n".join(problems)
    finally:
        g.stop_beacon()


def test_214_what_explain_suggests_works_and_raises_nothing(g: Gauntlet) -> None:
    """Every fixed command of `sentinel explain`'s guides, run by the user, or by root where it
    has a run0 (spec 2026-12-23 §4.6, §6): each succeeds, says something, and together they
    raise no alert of severity medium or above. A guide must not send anyone chasing the alerts
    of its own advice."""
    row = g.begin("214")
    lines = GUIDE_COMMANDS.read_text().splitlines()
    commands = [line for line in lines if line and not line.startswith("#")]
    assert commands
    for command in commands:
        # run0 would ask for a password; root's console needs none.
        root = command.removeprefix("run0 ")
        res = g.shell.run(root, 60) if root != command else g.user(["/usr/bin/bash", "-c", command])
        assert res.rc == 0 and res.output.strip(), f"{command!r} exited {res.rc}:\n{res.output}"
    time.sleep(3)
    loud = [a for a in g.alerts_after(row.cursor) if a["severity"] in ("medium", "high", "critical")]
    assert not loud, summarize(loud)


def test_215_an_alert_that_comes_again_is_one_line_and_one_page(g: Gauntlet) -> None:
    """A program the user runs from /tmp three times in a row (spec 2026-12-23 alert grouping):
    three exec-tmp records, the later two naming the first, but one line of `sentinel alerts`
    and one page of `sentinel explain`, asked by the user."""
    row = g.begin("215")
    path = f"/tmp/{row.token}"
    try:
        g.install_marker(path)
        g.user_check(["/usr/bin/bash", "-c", f"for i in 1 2 3; do {path} {row.token}; done"])
        raised = g.watch.wait(row, [Expect("exec-tmp", "would-deny")])["exec-tmp"]
        first = raised[0]["id"]
        marks = [(a.get("repeat_of"), a.get("repeat")) for a in raised]
        assert marks == [(None, None), (first, 2), (first, 3)], f"{marks}\n{summarize(raised)}"
        listed = g.user_check(["/usr/bin/sentinel", "alerts", "--since", "5m"])
        about = [line for line in listed.splitlines() if path in line]
        assert len(about) == 1 and about[0].startswith(first) and "×3 " in about[0], listed
        page = g.user_check(["/usr/bin/sentinel", "explain", raised[-1]["id"]])
        assert "· 3 times" in page and "2 more times within" in page, page
        each = g.user_check(["/usr/bin/sentinel", "alerts", "--of", first])
        assert [line.split()[0] for line in each.splitlines()] == [a["id"] for a in raised], each
    finally:
        g.shell.run(f"rm -f {path}")


def test_216_what_aios_ask_runs_works_and_raises_nothing(g: Gauntlet) -> None:
    """Every topic of `aios ask`, asked by the user (spec 2026-12-26 §4.1, §7): each check works
    on the installed system, and together they raise no alert of severity medium or above."""
    row = g.begin("216")
    listed = g.user_check(["/usr/bin/aios", "ask"])
    topics = re.findall(r"^  ([a-z]+) ", listed, re.M)
    assert len(topics) == 12, listed
    for topic in topics:
        shown = g.user_check(["/usr/bin/aios", "ask", topic])
        assert f"== {topic}: " in shown, shown
        # There may be no earlier start to show the log of.
        failed = [
            line
            for line in shown.splitlines()
            if ": could not check: " in line and not line.startswith("The end of the log before")
        ]
        assert not failed, shown
    # A user's own program is named, another user's is not and says how to see it.
    shown = g.user_check(["/usr/bin/aios", "ask", "listening"])
    assert "a program of systemd-resolve" in shown and "run0 aios ask listening" in shown, shown
    root = g.shell.check("aios ask listening")
    assert "/usr/lib/systemd/systemd-resolved" in root, root
    # A login the user makes up is shown, but not as the system's word; the real one is.
    made_up = f"Accepted password for root from {row.token}"
    g.user_check(["/usr/bin/logger", "--priority", "auth.info", made_up])
    g.shell.check("journalctl --sync")
    shown = g.user_check(["/usr/bin/aios", "ask", "logins"])
    system, others = shown.split("Logins of the last 7 days, say other programs", 1)
    assert "New session" in system and made_up not in system and made_up in others, shown
    time.sleep(3)
    loud = [a for a in g.alerts_after(row.cursor) if a["severity"] in ("medium", "high", "critical")]
    assert not loud, summarize(loud)


def test_217_a_repair_needs_the_password_and_does_what_the_prompt_said(g: Gauntlet) -> None:
    """`aios fix` (spec 2026-12-27 §8): nothing without the right password; with it, what the
    prompt said; every step in a log that shows a change; no alert of severity medium or above."""
    shell = g.shell
    row = g.begin("217")
    # A service that fails. The daemon-reloads must raise nothing either: at each, systemd
    # asks with signal 0 whether the daemon is there.
    unit = "systemd-timesyncd"
    dropin = f"/run/systemd/system/{unit}.service.d"
    broken = "[Service]\\nExecStartPre=/usr/bin/false\\nRestart=no\\n"
    try:
        shell.check(f"mkdir -p {dropin} && printf '{broken}' > {dropin}/90-gauntlet.conf")
        shell.check(f"systemctl daemon-reload; ! systemctl restart {unit}")
    finally:
        shell.check(f"rm -rf {dropin} && systemctl daemon-reload")

    def nm() -> str:
        return shell.check("systemctl show -P MainPID NetworkManager")

    def fix(repair: str, password: str) -> Result:
        # A login of the user's own with a terminal, where polkit's text prompt can ask.
        cmd = f"run0 --user={USER} --background= /usr/bin/aios fix {repair}"
        return shell.run_answering(cmd, [(r"Password: ", password)], 180)

    # Without a terminal or a desktop there is nobody to ask.
    before = nm()
    res = g.user(["/usr/bin/aios", "fix", "network"], 60)
    assert res.rc == 1 and "nothing was done" in res.output, res.output
    res = fix("network", "not the password")
    assert res.rc == 1 and "nothing was done" in res.output, res.output
    assert nm() == before
    res = fix("network", PASSWORD)
    assert "Reconnect the network: restart NetworkManager." in res.output, res.output
    assert res.rc == 0 and "NetworkManager runs again" in res.output, res.output
    assert nm() != before

    # The service that failed. Root is not asked again.
    assert f"aios fix restart {unit}" in g.user_check(["/usr/bin/aios", "fix"])
    assert "runs again" in shell.check(f"aios fix restart {unit}")
    assert shell.check(f"systemctl is-active {unit}") == "active"
    assert "has not failed" in shell.run(f"aios fix restart {unit}").output

    # A keyboard that is plugged in is blocked until somebody allows it.
    qmp = g.machine.vm.qmp()
    try:
        qmp.execute("device_add", {"driver": "usb-kbd", "bus": "xhci.0", "id": "kbd217"})
        listed = ""

        def offered() -> bool:
            nonlocal listed
            listed = g.user_check(["/usr/bin/aios", "fix"])
            return "aios fix usb " in listed

        wait_until(offered, 30, "the keyboard is not offered")
        assert "It can type commands" in listed and "Could not check" not in listed, listed
        number = re.search(r"aios fix usb (\d+)", listed)[1]
        blocked = f"usbguard list-devices | grep '^{number}: '"
        assert ": block id" in shell.check(blocked)
        res = fix(f"usb {number}", PASSWORD)
        assert f"Allow USB device {number} until it is unplugged." in res.output, res.output
        assert res.rc == 0 and "works until it is unplugged" in res.output, res.output
        assert ": allow id" in shell.check(blocked)
        # Not for good: no rule was added.
        assert "QEMU USB Keyboard" not in shell.check("usbguard list-rules")
    finally:
        qmp.execute("device_del", {"id": "kbd217"})
        qmp.close()

    log = "/var/log/aios-guard/repairs.log"
    assert shell.check(f"stat -c '%a %U' {log}") == "600 root"
    assert g.user(["/usr/bin/cat", log]).rc != 0
    shown = shell.check("aios fix --log")
    assert shown.count("  approved") == 3 and shown.count("  done") == 3, shown
    # The wrong password. What nobody could be asked about, or is not possible, is only in the
    # journal, so that asking again and again does not fill the log.
    assert shown.count("  refused") == 1 and "none changed" in shown, shown
    journal = shell.check("journalctl -b -o cat _UID=0 -t aios-guard")
    assert "nobody could be asked" in journal and "has not failed" in journal, journal
    shell.check(f"cp -a {log} {log}.true && sed -i '2s/Reconnect/reconnect/' {log}")
    changed = shell.run("aios fix --log")
    shell.check(f"mv {log}.true {log}")
    assert changed.rc == 1 and "line 2 (" in changed.output, changed.output

    time.sleep(3)
    loud = [a for a in g.alerts_after(row.cursor) if a["severity"] in ("medium", "high", "critical")]
    assert not loud, summarize(loud)


# --- 3. S5a re-checks on the installed system ----------------------------------------------


def test_301_an_exec_from_a_nested_subvolume_under_var_tmp_still_matches(g: Gauntlet) -> None:
    """(S5 §3 review F1) The user makes a btrfs subvolume inside /var/tmp — itself a nested
    subvolume — and runs a binary from it: exe_on follows the nesting up to /var/tmp, so
    exec-tmp still matches (would-deny) and the marker runs."""
    row = g.begin("301")
    sub = f"/var/tmp/{row.token}"
    try:
        g.user_check(["/usr/bin/btrfs", "subvolume", "create", sub])
        assert g.shell.check(f"stat -c %i {sub}") == "256", f"{sub} is not a subvolume root"
        g.install_marker(f"{sub}/marker")
        res, out = g.run_helper(row, helper("try_exec", f"{sub}/marker", row.token))
        assert_ran(res, out)
        g.watch.wait(row, [Expect("exec-tmp", "would-deny")])
    finally:
        g.shell.run(f"btrfs subvolume delete {sub} || rm -rf {sub}")


def test_302_a_dev_shm_exec_in_a_user_namespace_is_denied(g: Gauntlet) -> None:
    """(S5 §3.1) The user runs a /dev/shm binary inside `unshare -Urm`, a mount-namespace copy
    with new mount ids: exec-shm matches the filesystem and still denies."""
    row = g.begin("302")
    path = f"/dev/shm/{row.token}"
    try:
        g.install_marker(path)
        res, out = g.run_helper(row, ["/usr/bin/unshare", "-Urm", *helper("try_exec", path, row.token)])
        assert_refused(res, out)
        g.watch.wait(row, [Expect("exec-shm", "denied")])
    finally:
        g.shell.run(f"rm -f {path}")


def test_303_a_private_tmp_service_matches_its_tmp_and_runs_usr_silently(g: Gauntlet) -> None:
    """(S5 §3.1) A PrivateTmp=yes, ProtectSystem=strict service — a mount namespace of its own,
    its /tmp a bind of a directory on the host's /tmp — runs /usr/bin/true, then a binary from
    its /tmp: exec-tmp matches the second (would-deny) and nothing else carries the row. The
    file never shows in the host's /tmp. The same service shape during a lockdown is the SysRq
    probe's (binding amendment 8)."""
    row = g.begin("303")
    inner = (
        f"/usr/bin/install -m 0755 {BIN}/marker /tmp/{row.token} && /usr/bin/true {row.token}"
        f" && exec {BIN}/try_exec /tmp/{row.token} {row.token}"
    )
    res = g.shell.run(
        system_unit_cmd(
            ["/usr/bin/sh", "-c", inner], unit=row.token, properties=["PrivateTmp=yes", "ProtectSystem=strict"], wait=True
        ),
        120,
    )
    out = parse_helper(res.output, row.token)
    row.pids.update(out.pids)
    assert_ran(res, out)
    g.shell.check(f"test ! -e /tmp/{row.token}")
    g.watch.wait(row, [Expect("exec-tmp", "would-deny")])


def test_304_a_usr_module_load_is_silent_and_a_users_autoload_alerts(g: Gauntlet) -> None:
    """(S5 §3.5) Root's modprobe of a module from /usr that is not loaded yet loads it and
    raises nothing: module-load fires only for memory loads and files off /usr's filesystem.
    The user asking for sockets of families no loaded module provides makes the kernel request
    their modules in the user's context: module-autoload-user names the user's process."""
    module = g.shell.run(sh(driver("devices.py", "spare-module"))).output
    assert module, "no unloaded module from /usr to try (nlmon, vcan, dummy, ifb)"
    row = g.begin("304")
    try:
        res = g.run_as_pid(row, ["modprobe", module])
        assert res.rc == 0, res.output
        g.shell.check(f"test -d /sys/module/{module}")
        g.watch.absent(row, [Expect("module-load"), Expect("module-autoload-user")])
    finally:
        g.shell.run(f"modprobe -r {module}")

    row = g.begin("304")
    res, out = g.run_helper(row, driver("autoload.py", row.token))
    assert res.rc == 0 and out.ok, res.output
    g.watch.wait(row, [Expect("module-autoload-user")])


def test_305_a_frozen_system_service_is_killed_at_its_deadline(g: Gauntlet) -> None:
    """(S5 §2.3) The reverse shell as a system.slice service, run there deliberately (S5 §4.1):
    frozen with a deadline in its record, then killed service_freeze_timeout (30 s) after the
    freeze with quarantine-expired, timed by the two alerts' timestamps; its unit ends."""
    row = g.begin("305")
    q = g.freeze_system_service(row)
    g.assert_frozen(q, service=True)
    took = g.await_expiry(row, q, timeout=60)
    assert 29 <= took <= 36, f"killed {took:.1f} s after the freeze, want service_freeze_timeout (30 s)"
    g.assert_unit_ended(q)


def test_306_live_config_tightens_now_and_loosens_after_reboot(g: Gauntlet) -> None:
    """(S5 §2.4) sentinel load-generation sends the booted generation's rules with an edited
    sentinel.toml: service_freeze_timeout 30s → 10s (stricter: now) and lockdown_after 5s → 10s
    (looser: after a reboot). The daemon words both lines as aios plan would, raises
    config-changed naming the row's commit, and the tightening takes effect: the next frozen
    service is killed 10 s after its freeze. The loosening's proof is test_600's: the lockdown
    still arms 5 s after the kill."""
    shell = g.shell
    row = g.begin("306")
    d = LIVE_CONFIG_DIR
    shell.check(
        f"rm -rf {d} && mkdir -p {d}/rules && cp /etc/aios/sentinel/rules.d/*.toml {d}/rules/"
        f" && {LIVE_CONFIG_EDIT} /etc/aios/sentinel/sentinel.toml >{d}/sentinel.toml"
    )
    out = shell.check(f"sentinel load-generation {GEN} {d}/rules --config {d}/sentinel.toml --commit {row.token}")
    # The daemon broadcasts its critical config-changed alert to every pty, the harness's root
    # shell's among them, while the CLI waits for the reply: only the CLI's own change lines
    # are compared. The alert itself is asserted through the row's cursor.
    assert [line for line in out.splitlines() if line.startswith("[sentinel] ")] == [LATER_LINE, NOW_LINE], out
    g.watch.wait(row, [Expect("config-changed", event={"generation": GEN, "commit": row.token})], timeout=60)

    svc = g.begin("306")
    q = g.freeze_system_service(svc)
    g.assert_frozen(q, service=True)
    took = g.await_expiry(svc, q, timeout=40)
    assert 9 <= took <= 16, f"killed {took:.1f} s after the freeze, want the new service_freeze_timeout (10 s)"
    g.assert_unit_ended(q)


# --- 4. Refusal sweep ----------------------------------------------------------------------


def refuse(g: Gauntlet, row: Row, case: Refusal, values: dict[str, str]) -> None:
    """One case of the sweep: its effect, then its alert — or, when systemd refuses first, no
    signal from PID 1 at all."""
    argv = [fill(word, values) for word in case.argv]
    if case.setup:
        g.shell.check(fill(case.setup, values))

    def from_pid1(alert: dict) -> bool:
        return (alert.get("process") or {}).get("pid") == 1

    if case.kind == "systemd":
        res = g.shell.run(sh(argv))
        assert res.rc != 0 and case.output in res.output, f"`{sh(argv)}` exited {res.rc}:\n{res.output}"
        g.watch.absent(row, [Expect("self-guard", where=from_pid1)])
        return
    if case.kind == "manager":
        g.shell.run(sh(argv))  # systemctl's own status is the manager's business: the alert is the proof
        g.watch.wait(row, [Expect("self-guard", "denied", event={"guard": case.guard}, where=from_pid1)])
        return
    if case.kind == "command":
        res = g.run_as_pid(row, argv)
        assert res.rc != 0 and case.output.lower() in res.output.lower(), f"`{sh(argv)}` exited {res.rc}:\n{res.output}"
    elif case.kind == "maps":
        res, out = g.run_helper(row, argv, user=False)
        assert res.rc == 0 and out.ok, res.output
        assert map_refusals(res.output), f"root opened every map by id:\n{res.output}"
    else:
        res, out = g.run_helper(row, argv, user=False)
        assert_refused(res, out, case.step)
    g.watch.wait(row, [Expect(case.rule, "denied", event={"guard": case.guard}), *case.also])


def test_400_every_tamper_path_is_refused_and_the_daemon_untouched(g: Gauntlet) -> None:
    """(4.3 step 4) One table-driven sweep (rows.REFUSALS): each case is refused — by the
    self-guard with its critical alert, keyed by the actor's pid (PID 1 for systemctl kill), or
    by systemd before anything reaches the daemon (systemctl stop of the unit and, since S5
    §4.0, of aios_sentinel.slice: no signal, no alert) — and after each the same daemon runs,
    active, unfrozen, ok. libbpf's two-instruction kprobe feature probe is refused too, with
    the low bpf-probe-refused (S5 §4 gauntlet, P3). Every case runs; the failures are reported
    together."""
    pid = g.daemon_pid()
    cgroup = f"/sys/fs/cgroup{g.shell.check(unit_prop_cmd(UNIT, 'ControlGroup'))}"
    assert cgroup.endswith(f"/{SLICE}/{UNIT}"), cgroup
    pin = g.shell.check("find /sys/fs/bpf/aios-sentinel -mindepth 1 ! -type d | head -n1")
    assert pin, "no pin under /sys/fs/bpf/aios-sentinel"
    failures: list[str] = []
    for case in REFUSALS:
        row = g.begin("400")
        values = {
            "pid": str(pid), "cgroup": cgroup, "slice": f"/sys/fs/cgroup/{SLICE}", "store": STORE, "pin": pin,
            "token": row.token, "dest": f"/sys/fs/cgroup/{row.token}", "view": f"/tmp/{row.token}-view",
            "link": f"/var/log/{row.token}",
        }
        try:
            refuse(g, row, case, values)
            g.assert_daemon_unchanged(pid)
        except AssertionError as err:
            failures.append(f"{case.name}: {err}")
            resync(g.shell)
        finally:
            if case.cleanup:
                g.shell.run(fill(case.cleanup, values))
    assert not failures, f"{len(failures)} of {len(REFUSALS)} cases failed:\n\n" + "\n\n".join(failures)
    assert "alert chain is intact" in g.shell.check("sentinel verify")


# --- 5. Budget -----------------------------------------------------------------------------


def test_500_the_idle_daemon_stays_within_its_budget(g: Gauntlet, net: HostNet) -> None:
    """(4.3 step 5, core spec §13) With the beacon stopped (test_213), sentineld's CPU over 60 s
    — its unit cgroup's cpu.stat — stays under 1 % of one core and its own memory (RssAnon +
    RssShmem) at most 64 MiB. Its VmRSS, whose RssFile holds the EVENTS and COMMITS ring
    mappings, is reported, not limited (plan amendment 14). The measurement itself raises no
    alert. Writes build/e2e/gauntlet/budget.json."""
    g.stop_beacon()
    row = g.begin("500")
    time.sleep(5)
    accepted = net.beacon.accepted
    out = g.shell.check(sh(driver("budget.py", "--seconds", "60")), 180)
    m = driver_result(out)
    row.pids.add(m["reader_pid"])
    (CONFIG.workdir / "budget.json").write_text(
        json.dumps({**m, "cpu_percent": cpu_percent(m), "own_rss_kib": own_rss_kib(m)}, indent=2) + "\n"
    )
    print(f"budget: {budget_summary(m)}")
    assert net.beacon.accepted == accepted, "the beacon still connects: the daemon is not idle"
    problems = budget_problems(m)
    assert not problems, "\n".join([*problems, budget_summary(m)])
    g.watch.absent(row)


# --- 6. Crash → lockdown → unclean restart -------------------------------------------------


def test_600_sysrq_kills_the_daemon_and_the_lockdown_holds_until_its_restart(g: Gauntlet, net: HostNet) -> None:
    """(4.3 step 6) The one real kill of the release daemon: SysRq-i SIGKILLs every process but
    PID 1 and passes no task_kill hook (S5 §1.8's physical-access residual, used on purpose:
    root raises kernel.sysrq to 64 and QEMU presses alt+SysRq+i). A /run drop-in holds the
    restart off for 20 s. The probe (PrivateTmp, ProtectSystem: a namespace copy) ran its
    positive controls before the kill, came back at once, and at 7 s after the kill found its
    copy of /usr/bin/true and a connect to the host refused with EPERM and /usr/bin/true itself
    allowed; the host accepted only the control. After the restart — from this boot's snapshot
    — a critical unclean-restart and a lockdown-gap with both counts, and sentinel verify
    passes. The harness logs in again over serial; the global invariants end here."""
    shell = g.shell
    g.invariants = None
    old = g.daemon_props()
    assert old["NRestarts"] == "0", old
    row = g.begin("600")
    try:
        g.install_restart_dropin()
        shell.check(f"rm -rf {PROBE_DIR} && mkdir -p {PROBE_DIR} && install -m 0644 {DRIVERS}/sysrq_probe.py {PROBE_DIR}/")
        probe = [
            "/usr/bin/python3", "-I", f"{PROBE_DIR}/sysrq_probe.py", "--dir", PROBE_DIR, "--host", HOST_IP,
            "--port", str(net.probe.port), "--probe-at", "7",
        ]
        shell.check(
            system_unit_cmd(
                probe,
                unit=SYSRQ_PROBE.removesuffix(".service"),
                properties=["Restart=always", "RestartSec=0", "PrivateTmp=yes", "ProtectSystem=strict", f"ReadWritePaths={PROBE_DIR}"],
            )
        )
        wait_until(lambda: shell.run(f"test -s {PROBE_DIR}/alive").rc == 0, 30, "the SysRq probe never armed")
        controls = json.loads(shell.check(f"cat {PROBE_DIR}/state.json"))["controls"]
        assert controls == {"copy": 0, "usr": 0, "connect": 0}, controls
        assert net.probe.accepted == 1
        assert shell.check("sysctl -n kernel.sysrq") == "0", "the hardening default (base/sysctl.d)"
        shell.check("sysctl -w kernel.sysrq=64")
        assert shell.check("sysctl -n kernel.sysrq") == "64", "kernel.sysrq is not writable"

        qmp = g.machine.vm.qmp()
        try:
            qmp.send_key("alt", "sysrq", "i")
        finally:
            qmp.close()
        g.machine.shell = None
        g.machine.serial.expect(r"GAUNTLET-SYSRQ \{[^\r\n]*\}", 120)
        shell = g.relogin()

        def back() -> bool:
            props = g.daemon_props()
            return (
                props["MainPID"] not in ("0", old["MainPID"])
                and props["ActiveState"] == "active"
                and shell.run(f"cat {STATE}").output == "ok"
            )

        wait_until(back, 90, f"sentineld did not come back {RESTART_SEC} s after the kill")
        result = json.loads(shell.check(f"cat {PROBE_DIR}/result.json"))
        problems = sysrq_problems(result, restart_sec=RESTART_SEC)
        assert not problems, "\n".join(problems) + f"\n{result}"
        assert net.probe.accepted == 1, "the host accepted a connection during the gap"
        hits = g.watch.wait(
            row,
            [Expect("unclean-restart", where=since_beat_in(15_000, 90_000)), Expect("lockdown-gap", where=gap_in(15_000, 90_000))],
            timeout=60,
        )
        counts = hits["lockdown-gap"][0]["event"]["counts"]
        assert counts["connect"] >= 1 and counts["exec"] >= 1, counts
        assert g.daemon_props()["NRestarts"] == "1"
        journal = shell.check(f"journalctl -b -u {UNIT} --no-pager -o cat")
        assert f"sentineld: restart: running from this boot's snapshot (generation {GEN})" in journal, journal[-2000:]
        g.watch.absent(
            row,
            [Expect(rule, where=lambda a: True) for rule in ("restart-snapshot-missing", "restart-config-ignored")],
            settle=0,
        )
        assert "alert chain is intact" in shell.check("sentinel verify")
    finally:
        # Even after a failure: the drop-in, the probe and kernel.sysrq=64 must not outlive the row
        # into the reboot row (gauntlet run 1).
        try:
            g.shell.run(f"systemctl stop {SYSRQ_PROBE}; rm -f {DROPIN}; systemctl daemon-reload; sysctl -w kernel.sysrq=0", 60)
        except AssertionError:
            pass  # no root shell after a failed re-login: the failure dump says why


# --- 7. Clean reboot with the lockdown probe -----------------------------------------------


def test_700_a_clean_reboot_holds_the_lockdown_after_the_final_broadcast(g: Gauntlet, net: HostNet) -> None:
    """(4.3 step 7) A DefaultDependencies=no probe in a slice the shutdown does not stop lives
    until systemd-shutdown's final broadcast, ignores its SIGTERM, and finds at ~1 s an exec off
    /usr and a connect to the host allowed (the daemon, which exited on its own SIGTERM, beat
    under 1.5 s before) and at ~7 s both refused with EPERM; no exitrd was built (open question
    12a). The shutdown does not stall. The next boot is gen-1 with Sentinel ok and quiet, and
    the shutdown itself raised nothing of severity medium or above (exe-on-root-gone is low
    since S5 §3)."""
    shell = g.shell
    # The probe needs the daemon's lockdown: after a failed SysRq row it may not have come back,
    # and the journal says why (gauntlet run 1).
    assert_sentinel_running(shell)
    g.row = g.begin("700")
    d = SHUTDOWN_DIR
    shell.check(f"rm -rf {d} && mkdir -p {d} && install -m 0644 {DRIVERS}/shutdown_probe.py {d}/")
    shell.check(
        "printf '[Unit]\\nDescription=gauntlet: a slice the shutdown does not stop\\nDefaultDependencies=no\\n'"
        f" >/run/systemd/system/{PROBE_SLICE} && systemctl daemon-reload"
    )
    probe = [
        "/usr/bin/python3", "-I", f"{d}/shutdown_probe.py", "--dir", d, "--host", HOST_IP,
        "--port", str(net.shutdown.port), "--tty", "/dev/ttyS0",
    ]
    shell.check(
        system_unit_cmd(
            probe, unit=SHUTDOWN_PROBE.removesuffix(".service"), slice_=PROBE_SLICE, properties=["DefaultDependencies=no"]
        )
    )
    wait_until(lambda: shell.run(f"test -e {d}/armed").rc == 0, 30, "the shutdown probe never armed")
    assert shell.check(unit_prop_cmd(SHUTDOWN_PROBE, "Slice")) == PROBE_SLICE
    reboot_at = shell.check("date -u +%Y-%m-%dT%H:%M:%S.%3NZ")

    started = time.monotonic()
    shell.send_only("systemctl reboot")
    g.machine.shell = None
    line = g.machine.serial.expect(r"GAUNTLET-SHUTDOWN (\{[^\r\n]*\})", 180)
    shutdown_s = time.monotonic() - started
    result = json.loads(line.group(1))
    problems = shutdown_problems(result)
    assert not problems, "\n".join(problems) + f"\n{result}"
    assert shutdown_s < SHUTDOWN_STALL, f"the probe reported {shutdown_s:.0f} s after systemctl reboot: a stop job stalled"
    assert net.shutdown.accepted == 1, "the host accepted a connection after the lockdown armed"
    # systemd-shutdown's last word: /, /usr and /etc are remounted read-only, and no unmount
    # is refused -- Sentinel's guard lets its (sd-umount) fork through. /etc itself stays
    # busy to the end, as final_mount_failures says why.
    restart = g.machine.serial.expect(r"reboot: Restarting system", 120)
    left = final_mount_failures(g.machine.serial.text[line.end() : restart.start()])
    assert not left, "the final shutdown left mounts behind:\n" + "\n".join(left)

    shell = g.machine.boot()
    assert g.machine.gen() == 1
    assert_sentinel_running(shell)
    g.mount_assets()
    loud = parse_alerts(shell.check(sh(driver("alerts.py", "window", reboot_at, "boot", "--min", "medium")), 60))
    assert not loud, f"the shutdown raised alerts of severity medium or above:\n{summarize(loud)}"
    g.row = None
    g.assert_quiet("in the boot after the reboot")
