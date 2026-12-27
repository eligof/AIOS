"""Unit tests of the e2e harness (spec §9): no VM, no root. A thread plays the guest's serial
console on a unix socket. Part of `make check` (make e2e-unit)."""

from __future__ import annotations

import ast
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable

import pytest

from .serial import (
    Serial,
    SerialClosed,
    SerialTimeout,
    Shell,
    choose_boot_entry,
    login_root_shell,
    parse_result,
    strip_ansi,
    unlock_luks,
    wrap_command,
)
from .vm import (
    E2E_INSTALL,
    FW_CFG_NAME,
    REPO,
    Qmp,
    QmpError,
    Vm,
    VmConfig,
    find_iso,
    gauntlet_config,
    missing_requirements,
    qemu_argv,
    render_install_conf,
    swtpm_argv,
)

SENTINEL_LINE = re.compile(
    r"printf '__AIOS_E2E_BEGIN_%s__\\n' (\d+); \{ (.*) ; \} 2>&1; "
    r"printf '__AIOS_E2E_END_%s_%s__\\n' \1 \"\$\?\"$"
)


class FakeConsole:
    """The guest side of the serial socket. Sends `banner` (a list of byte chunks, with
    `gap` seconds between them), then answers each line the harness sends (terminated by
    CR) with on_line(line), and records everything it received."""

    def __init__(
        self,
        path: Path,
        banner: list[bytes] = (),
        on_line: Callable[[str], bytes] | None = None,
        gap: float = 0.0,
        close_after_banner: bool = False,
    ):
        self.path = path
        self.banner = list(banner)
        self.on_line = on_line or (lambda line: b"")
        self.gap = gap
        self.close_after_banner = close_after_banner
        self.received = b""
        self.lines: list[str] = []
        self._server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._server.bind(str(path))
        self._server.listen(1)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        conn, _ = self._server.accept()
        with conn:
            for i, chunk in enumerate(self.banner):
                if i:
                    time.sleep(self.gap)
                conn.sendall(chunk)
            if self.close_after_banner:
                return
            buffer = b""
            conn.settimeout(5)
            while True:
                try:
                    data = conn.recv(4096)
                except (TimeoutError, OSError):
                    return
                if not data:
                    return
                self.received += data
                buffer += data
                while b"\r" in buffer:
                    line, buffer = buffer.split(b"\r", 1)
                    text = line.decode()
                    self.lines.append(text)
                    reply = self.on_line(text)
                    if reply:
                        conn.sendall(reply)

    def join(self) -> None:
        self._thread.join(timeout=10)
        self._server.close()


def shell_replies(results: dict[str, tuple[int, str]]) -> Callable[[str], bytes]:
    """on_line for a fake root shell: answers sentinel lines from `results` (command ->
    (status, output)); other lines get no answer."""

    def reply(line: str) -> bytes:
        match = SENTINEL_LINE.match(line)
        if not match:
            return b""
        n, cmd = match.group(1), match.group(2)
        rc, out = results.get(cmd, (127, f"bash: {cmd}: command not found\n"))
        return f"__AIOS_E2E_BEGIN_{n}__\r\n{out}__AIOS_E2E_END_{n}_{rc}__\r\n".encode()

    return reply


@pytest.fixture
def sock_path(tmp_path: Path) -> Path:
    return tmp_path / "serial.sock"


def connect(path: Path, **kw) -> Serial:
    return Serial.connect(path, timeout=5, **kw)


def option(argv: list[str], flag: str) -> list[str]:
    """Every value that follows `flag` in argv."""
    return [argv[i + 1] for i, a in enumerate(argv) if a == flag]


# --- vm.py -----------------------------------------------------------------------------


def test_qemu_argv_has_kvm_secure_boot_tpm_disk_cdrom_fw_cfg_and_serial(tmp_path: Path) -> None:
    cfg = VmConfig(workdir=tmp_path, iso=Path("/out/aios-2026.11.03-x86_64.iso"))

    argv = qemu_argv(cfg, install=True)

    assert argv[0] == "qemu-system-x86_64"
    assert "-enable-kvm" in argv and "-nographic" in argv
    assert option(argv, "-cpu") == ["host"]
    assert option(argv, "-m") == ["4G"]
    assert option(argv, "-machine") == ["q35,smm=on"]
    assert "driver=cfi.pflash01,property=secure,value=on" in option(argv, "-global")
    assert option(argv, "-drive")[:2] == [
        "if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd",
        f"if=pflash,format=raw,unit=1,file={tmp_path}/OVMF_VARS.4m.fd",
    ]
    assert f"socket,id=chrtpm,path={tmp_path}/tpm/swtpm.sock" in option(argv, "-chardev")
    assert option(argv, "-tpmdev") == ["emulator,id=tpm0,chardev=chrtpm"]
    devices = option(argv, "-device")
    assert "tpm-tis,tpmdev=tpm0" in devices
    assert "virtio-blk-pci,drive=disk0,bootindex=0" in devices
    assert "ide-cd,drive=cd0,bootindex=1" in devices
    assert f"if=none,id=disk0,format=qcow2,file={tmp_path}/disk.qcow2" in option(argv, "-drive")
    assert option(argv, "-fw_cfg") == [f"name={FW_CFG_NAME},file={tmp_path}/install.conf"]
    assert FW_CFG_NAME == "opt/aios/install.conf"
    assert f"socket,id=serial0,path={tmp_path}/serial.sock,server=on,wait=on" in option(argv, "-chardev")
    assert option(argv, "-serial") == ["chardev:serial0"]
    assert option(argv, "-monitor") == ["none"]


def test_qemu_argv_refuses_commas_and_an_install_boot_without_the_iso(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="may not contain ','"):
        qemu_argv(VmConfig(workdir=tmp_path / "a,b", iso=None), install=False)
    with pytest.raises(ValueError, match="needs the ISO"):
        qemu_argv(VmConfig(workdir=tmp_path, iso=None), install=True)


def test_the_boots_after_the_install_have_no_iso_or_install_config_and_the_same_state(tmp_path: Path) -> None:
    # The ISO's aios-install-auto.service installs whenever the fw_cfg config is there, so a
    # later boot with it would wipe the disk and install again.
    cfg = VmConfig(workdir=tmp_path, iso=Path("/out/aios.iso"))

    install, later = qemu_argv(cfg, install=True), qemu_argv(cfg, install=False)

    assert "-no-reboot" in install  # the installer's reboot ends QEMU; the harness restarts it
    assert "-no-reboot" not in later  # reboots of the installed system stay guest reboots
    assert "-fw_cfg" not in later
    assert not any("cdrom" in a or "cd0" in a for a in later)
    for argv in (install, later):
        assert option(argv, "-cpu") == ["host"]
        assert f"if=pflash,format=raw,unit=1,file={tmp_path}/OVMF_VARS.4m.fd" in option(argv, "-drive")
        assert f"if=none,id=disk0,format=qcow2,file={tmp_path}/disk.qcow2" in option(argv, "-drive")
        assert f"socket,id=chrtpm,path={tmp_path}/tpm/swtpm.sock" in option(argv, "-chardev")
        assert "virtio-blk-pci,drive=disk0,bootindex=0" in option(argv, "-device")
    # The install boot only adds: -no-reboot, the CD-ROM (-drive + -device) and -fw_cfg.
    assert len(install) - len(later) == 1 + 4 + 2


def test_the_gauntlets_vm_has_a_keyboard_and_a_qmp_socket_on_every_boot(tmp_path: Path) -> None:
    # S5 §4.1: the input rows open the keyboard's /dev/input/event*; the SysRq row sends its
    # keys through QMP. The base suite's VM has neither.
    cfg = gauntlet_config(VmConfig(workdir=tmp_path, iso=Path("/out/aios.iso")))

    assert (cfg.workdir, cfg.iso, cfg.gauntlet) == (tmp_path / "gauntlet", Path("/out/aios.iso"), True)
    install, later = qemu_argv(cfg, install=True), qemu_argv(cfg, install=False)
    for argv in (install, later):
        assert option(argv, "-device").count("virtio-keyboard-pci") == 1
        assert option(argv, "-device").count("qemu-xhci,id=xhci") == 1
        assert option(argv, "-qmp") == [f"unix:{tmp_path}/gauntlet/qmp.sock,server=on,wait=off"]
        assert option(argv, "-monitor") == ["none"]
    assert len(install) - len(later) == 1 + 4 + 2
    base = qemu_argv(VmConfig(workdir=tmp_path, iso=None), install=False)
    assert "virtio-keyboard-pci" not in option(base, "-device") and "-qmp" not in base


def test_the_gauntlet_assets_are_a_read_only_cdrom_on_a_boot_from_the_disk(tmp_path: Path) -> None:
    cfg = VmConfig(workdir=tmp_path, iso=None)
    assets = tmp_path / "assets.iso"

    plain, with_assets = qemu_argv(cfg, install=False), qemu_argv(cfg, install=False, assets=assets)

    assert f"if=none,id=assets,media=cdrom,readonly=on,format=raw,file={assets}" in option(with_assets, "-drive")
    # No bootindex: the firmware keeps booting the disk.
    assert "ide-cd,drive=assets" in option(with_assets, "-device")
    assert len(with_assets) - len(plain) == 4
    assert not any("id=assets" in a or "drive=assets" in a for a in plain)


def test_the_install_boot_takes_no_assets_and_an_asset_path_no_comma(tmp_path: Path) -> None:
    cfg = VmConfig(workdir=tmp_path, iso=Path("/out/aios.iso"))

    with pytest.raises(ValueError, match="no gauntlet assets"):
        qemu_argv(cfg, install=True, assets=tmp_path / "assets.iso")
    with pytest.raises(ValueError, match="may not contain ','"):
        qemu_argv(cfg, install=False, assets=tmp_path / "a,b.iso")


def test_a_vms_assets_go_to_its_boots_from_the_disk_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, text in (("qemu", f"#!{sys.executable}\n{FAKE_QEMU}"), ("swtpm", f"#!{sys.executable}\n{FAKE_SWTPM}")):
        (bin_dir / name).write_text(text)
        (bin_dir / name).chmod(0o755)
    (bin_dir / "qemu-img").write_text('#!/bin/sh\n: > "$5"\n')
    (bin_dir / "qemu-img").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    (tmp_path / "VARS.fd").write_bytes(b"vars")
    cfg = gauntlet_config(
        VmConfig(
            workdir=tmp_path / "vm",
            iso=tmp_path / "aios.iso",
            ovmf_code=tmp_path / "CODE.fd",
            ovmf_vars=tmp_path / "VARS.fd",
            qemu=str(bin_dir / "qemu"),
            swtpm=str(bin_dir / "swtpm"),
        )
    )
    assets = tmp_path / "assets.iso"
    vm = Vm(cfg, assets=assets)
    vm.prepare(E2E_INSTALL)

    with vm:
        vm.start(install=True)
        vm.serial.expect(r"rebooting into AIOS", 5)
        vm.wait_until_off(10)
        vm.start(install=False)
        vm.serial.expect(r"Please enter passphrase", 5)

    started = [json.loads(line) for line in (cfg.workdir / "qemu-starts.jsonl").read_text().splitlines()]
    assert started == [qemu_argv(cfg, install=True), qemu_argv(cfg, install=False, assets=assets)]


# Stand-ins for swtpm and QEMU: they make their sockets the way the real ones do, record each
# start, and the QEMU one prints the console of an install boot (which ends with the reboot,
# as -no-reboot makes it) or of a boot from the disk.
FAKE_SWTPM = """
import socket, sys
args = sys.argv[1:]
path = args[args.index("--ctrl") + 1].split("path=", 1)[1]
state = args[args.index("--tpmstate") + 1].split("dir=", 1)[1]
with open(f"{state}/starts", "a") as f:
    f.write("swtpm\\n")
server = socket.socket(socket.AF_UNIX)
server.bind(path)
server.listen(1)
conn, _ = server.accept()
conn.recv(1)  # --terminate: exit once QEMU disconnects
"""
FAKE_QEMU = """
import json, os, socket, sys
argv = sys.argv
chardevs = [argv[i + 1] for i, a in enumerate(argv) if a == "-chardev"]
def path(name):
    spec = next(c for c in chardevs if f"id={name}," in c)
    return dict(kv.split("=", 1) for kv in spec.split(",")[1:])["path"]
with open(os.path.join(os.path.dirname(path("serial0")), "qemu-starts.jsonl"), "a") as f:
    f.write(json.dumps(argv) + "\\n")
tpm = socket.socket(socket.AF_UNIX)
tpm.connect(path("chrtpm"))
server = socket.socket(socket.AF_UNIX)
server.bind(path("serial0"))
server.listen(1)
conn, _ = server.accept()
if "-no-reboot" in argv:
    conn.sendall(b"aios-install: rebooting into AIOS\\r\\nreboot: Restarting system\\r\\n")
else:
    conn.sendall(b"Please enter passphrase for disk aios: ")
    conn.recv(1)
"""


def test_the_vm_installs_from_the_iso_then_powers_on_from_the_disk_with_its_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()

    def script(name: str, text: str) -> str:
        path = bin_dir / name
        path.write_text(text)
        path.chmod(0o755)
        return str(path)

    script("qemu-img", '#!/bin/sh\n: > "$5"\n')  # qemu-img create -q -f qcow2 FILE SIZE
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    (tmp_path / "VARS.fd").write_bytes(b"empty variable store")
    cfg = VmConfig(
        workdir=tmp_path / "vm",
        iso=tmp_path / "aios.iso",
        ovmf_code=tmp_path / "CODE.fd",
        ovmf_vars=tmp_path / "VARS.fd",
        qemu=script("qemu", f"#!{sys.executable}\n{FAKE_QEMU}"),
        swtpm=script("swtpm", f"#!{sys.executable}\n{FAKE_SWTPM}"),
    )
    vm = Vm(cfg)
    vm.prepare(E2E_INSTALL)
    cfg.vars.write_bytes(b"keys the installer enrolled")  # the firmware's writes
    machine = Machine(vm)

    with vm:
        vm.start(install=True)
        install_console = machine.serial
        expect_install(machine.serial, r"aios-install: rebooting into AIOS", 5)
        machine.restart_from_disk()
        machine.serial.expect(r"Please enter passphrase", 5)
        assert machine.serial is not install_console

    assert vm.qemu.poll() is not None and vm.swtpm.poll() is not None
    starts = [json.loads(line) for line in (cfg.workdir / "qemu-starts.jsonl").read_text().splitlines()]
    assert starts == [qemu_argv(cfg, install=True), qemu_argv(cfg, install=False)]
    assert cfg.vars.read_bytes() == b"keys the installer enrolled"
    assert (cfg.tpm_dir / "starts").read_text() == "swtpm\nswtpm\n"
    transcript = cfg.transcript.read_text()
    assert transcript.index("rebooting into AIOS") < transcript.index("Please enter passphrase")


def test_swtpm_is_a_tpm2_socket_that_exits_with_qemu(tmp_path: Path) -> None:
    argv = swtpm_argv(VmConfig(workdir=tmp_path, iso=None))

    assert argv[:3] == ["swtpm", "socket", "--tpm2"]
    assert option(argv, "--tpmstate") == [f"dir={tmp_path}/tpm"]
    assert option(argv, "--ctrl") == [f"type=unixio,path={tmp_path}/tpm/swtpm.sock"]
    assert "--terminate" in argv


def test_the_install_config_is_rendered_in_order_and_checked() -> None:
    text = render_install_conf(E2E_INSTALL)

    assert text.splitlines()[0] == "DISK=/dev/vda"
    assert "EXTRA_CMDLINE=console=ttyS0,115200\n" in text
    assert "WIPE=yes\n" in text
    with pytest.raises(ValueError, match="unknown install keys"):
        render_install_conf({"ROOT_PASSWORD": "x"})
    with pytest.raises(ValueError, match="line break"):
        render_install_conf({"HOSTNAME": "a\nWIPE=yes"})


def test_the_e2e_config_passes_the_installers_own_parser(tmp_path: Path) -> None:
    conf = tmp_path / "install.conf"
    conf.write_text(render_install_conf(E2E_INSTALL))
    (tmp_path / "zoneinfo").mkdir()
    (tmp_path / "zoneinfo" / "UTC").write_text("")
    lib = REPO / "installer" / "lib"
    script = 'for f in common config; do . "$1/$f.sh"; done; parse_config "$2" && validate_config 1'

    proc = subprocess.run(
        ["bash", "-c", script, "_", str(lib), str(conf)],
        env={**os.environ, "AIOS_ZONEINFO": str(tmp_path / "zoneinfo"), "AIOS_PASSWD_FILE": "/dev/null"},
        capture_output=True,
        text=True,
    )

    assert proc.returncode == 0, proc.stderr


def test_missing_requirements_name_each_missing_piece(tmp_path: Path) -> None:
    code, vars_ = tmp_path / "CODE.fd", tmp_path / "VARS.fd"
    iso = tmp_path / "aios.iso"
    kvm = tmp_path / "kvm"
    for f in (code, vars_, iso, kvm):
        f.write_text("")
    cfg = VmConfig(workdir=tmp_path, iso=iso, ovmf_code=code, ovmf_vars=vars_, kvm=kvm)

    assert missing_requirements(cfg, which=lambda tool: f"/usr/bin/{tool}") == []
    missing = missing_requirements(
        VmConfig(workdir=tmp_path, iso=None, ovmf_code=tmp_path / "none.fd", ovmf_vars=vars_, kvm=tmp_path / "nokvm"),
        which=lambda tool: None if tool == "swtpm" else f"/usr/bin/{tool}",
    )
    assert missing == [
        "swtpm is not installed (pacman -S swtpm)",
        f"{tmp_path}/none.fd is missing (pacman -S edk2-ovmf)",
        f"{tmp_path}/nokvm is not readable and writable",
        "no out/aios-*.iso: build it first (make iso)",
    ]


def test_a_workdir_too_long_for_unix_sockets_is_reported(tmp_path: Path) -> None:
    deep = tmp_path / ("d" * 100)
    cfg = VmConfig(workdir=deep, iso=None)

    assert missing_requirements(cfg, which=lambda tool: tool)[-1] == (
        f"{deep} is too long for unix socket paths: set AIOS_E2E_DIR to a shorter one"
    )


class FakeQmp:
    """QEMU's side of a QMP socket: the greeting, then answer(request) -> the lines to send,
    for each request line. Records every request."""

    def __init__(self, path: Path, answer: Callable[[dict], list[dict]]):
        self.requests: list[dict] = []
        self._answer = answer
        self._server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._server.bind(str(path))
        self._server.listen(1)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        conn, _ = self._server.accept()
        with conn:
            conn.sendall(b'{"QMP": {"version": {"qemu": {"major": 10}}, "capabilities": []}}\r\n')
            buffer = b""
            while True:
                data = conn.recv(4096)
                if not data:
                    return
                buffer += data
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    request = json.loads(line)
                    self.requests.append(request)
                    conn.sendall(b"".join(json.dumps(r).encode() + b"\r\n" for r in self._answer(request)))

    def join(self) -> None:
        self._thread.join(timeout=10)
        self._server.close()


def test_qmp_negotiates_and_presses_keys_through_interleaved_events(tmp_path: Path) -> None:
    def answer(request: dict) -> list[dict]:
        if request["execute"] == "send-key":
            return [{"event": "RTC_CHANGE", "data": {"offset": 0}}, {"return": {}}]
        return [{"return": {}}]

    fake = FakeQmp(tmp_path / "qmp.sock", answer)
    qmp = Qmp.connect(tmp_path / "qmp.sock", timeout=5)
    qmp.send_key("alt", "sysrq", "i")
    qmp.close()
    fake.join()

    assert fake.requests == [
        {"execute": "qmp_capabilities"},
        {
            "execute": "send-key",
            "arguments": {
                "keys": [{"type": "qcode", "data": k} for k in ("alt", "sysrq", "i")],
                "hold-time": 200,
            },
        },
    ]


def test_a_qmp_error_names_the_command_and_qemus_description(tmp_path: Path) -> None:
    def answer(request: dict) -> list[dict]:
        if request["execute"] == "send-key":
            return [{"error": {"class": "GenericError", "desc": "Parameter 'keys.0' does not accept value 'sysrqq'"}}]
        return [{"return": {}}]

    fake = FakeQmp(tmp_path / "qmp.sock", answer)
    qmp = Qmp.connect(tmp_path / "qmp.sock", timeout=5)
    with pytest.raises(QmpError, match=r"^send-key: Parameter 'keys.0' does not accept value 'sysrqq'$"):
        qmp.send_key("sysrqq")
    qmp.close()
    fake.join()


def test_find_iso_takes_the_newest(tmp_path: Path) -> None:
    assert find_iso(tmp_path) is None
    old, new = tmp_path / "aios-2026.10.01-x86_64.iso", tmp_path / "aios-2026.11.03-x86_64.iso"
    old.write_text("")
    new.write_text("")
    os.utime(old, (1, 1))
    (tmp_path / "other.iso").write_text("")

    assert find_iso(tmp_path) == new


# --- serial.py -------------------------------------------------------------------------


def test_strip_ansi_keeps_only_the_text() -> None:
    raw = "\x1b]0;title\x07\x1b[1;36mtester@aios-e2e\x1b[0m \x1b(B\x1b7~\x1b8 %\r\n\x1b[?25lok\x1bc\tx"

    assert strip_ansi(raw) == "tester@aios-e2e ~ %\nok\tx"


def test_escapes_and_utf8_split_across_reads_are_reassembled(sock_path: Path) -> None:
    console = FakeConsole(sock_path, [b"Please enter \x1b[1", b";31mpass\xf0\x9f", b"\x94\x90phrase\x1b", b"[0m for disk aios:"])
    serial = connect(sock_path)

    serial.expect(r"for disk aios:", 5)

    assert serial.text == "Please enter pass\U0001f510phrase for disk aios:"
    serial.close()
    console.join()


def test_an_osc_split_inside_its_string_terminator_is_stripped_whole(sock_path: Path) -> None:
    """runuser's pam_systemd prints an OSC 3008 context sequence ended by ST (ESC \\); a read
    that ends between those two bytes must not leave the sequence's text behind."""
    console = FakeConsole(
        sock_path,
        [b"\x1b]3008;start=ab;user=root;type=session\x1b", b"\\started\r\n"],
        gap=0.05,
    )
    serial = connect(sock_path)

    serial.expect(r"started", 5)

    assert serial.text == "started\n"
    serial.close()
    console.join()


def test_expect_matches_across_chunks_and_moves_past_each_match(sock_path: Path) -> None:
    console = FakeConsole(sock_path, [b"aios-e2e lo", b"gin: \n", b"aios-e2e login: \n"], gap=0.05)
    serial = connect(sock_path)

    first = serial.expect(r"login: ", 5)
    second = serial.expect(r"login: ", 5)

    assert first.start() < second.start()
    with pytest.raises(SerialTimeout):
        serial.expect(r"login: ", 0.3)
    serial.close()
    console.join()


def test_a_timeout_is_prompt_and_shows_the_last_output(sock_path: Path) -> None:
    console = FakeConsole(sock_path, [b"Booting AIOS\r\nsomething else\r\n"])
    serial = connect(sock_path)

    started = time.monotonic()
    with pytest.raises(SerialTimeout) as err:
        serial.expect(r"login: ", 0.5)

    assert time.monotonic() - started < 3
    assert "something else" in str(err.value)
    serial.close()
    console.join()


def test_a_closed_console_raises_serial_closed(sock_path: Path) -> None:
    console = FakeConsole(sock_path, [b"Power down.\r\n"], close_after_banner=True)
    serial = connect(sock_path)

    with pytest.raises(SerialClosed, match="Power down"):
        serial.expect(r"login: ", 5)
    console.join()


def test_the_last_output_before_the_console_closes_can_still_be_matched(sock_path: Path) -> None:
    console = FakeConsole(sock_path, [b"aios-install: rebooting into AIOS\r\n"], close_after_banner=True)
    serial = connect(sock_path)
    console.join()  # the output and the close are both waiting when the harness reads

    serial.expect(r"rebooting into AIOS", 5)
    with pytest.raises(SerialClosed, match="rebooting into AIOS"):
        serial.expect(r"login: ", 5)
    serial.close()


def test_a_reset_connection_raises_serial_closed() -> None:
    guest, peer = socket.socketpair()
    serial = Serial(guest)
    serial.send("typed but never read\r")
    # Closing with unread input makes the kernel report ECONNRESET to the harness.
    peer.close()

    with pytest.raises(SerialClosed, match="closed"):
        serial.expect(r"login: ", 5)
    serial.close()


def test_sending_to_a_closed_console_raises_serial_closed() -> None:
    guest, peer = socket.socketpair()
    serial = Serial(guest)
    peer.close()

    with pytest.raises(SerialClosed, match="closed"):
        serial.send("root\r")
    serial.close()


def test_a_large_send_completes_while_the_console_is_busy_printing(sock_path: Path) -> None:
    # The console prints 1 MB before it reads anything: the harness must read while it
    # writes, or both sides wait for the other to drain its socket.
    console = FakeConsole(sock_path, [b"y" * 1_000_000 + b"\r\nEND\r\n"])
    serial = connect(sock_path)
    payload = "x" * 1_000_000

    serial.sendline(payload)
    serial.expect(r"END", 5)
    serial.close()
    console.join()

    assert console.received == payload.encode() + b"\r"
    assert serial.text.startswith("y" * 1000)


class CountingPattern:
    """A pattern that counts how often expect searches with it."""

    def __init__(self, pattern: str):
        self._rx = re.compile(pattern)
        self.pattern = pattern
        self.searches = 0

    def search(self, text: str, pos: int = 0) -> re.Match[str] | None:
        self.searches += 1
        return self._rx.search(text, pos)


def test_expect_searches_again_only_when_new_output_arrived(sock_path: Path) -> None:
    console = FakeConsole(sock_path, [b"Booting\r\n", b"aios-e2e login: "], gap=1.2)
    serial = connect(sock_path)
    pattern = CountingPattern(r"login: ")

    serial.expect(pattern, 5)  # type: ignore[arg-type]

    # Once before any output, at most once per chunk: not every 0.5 s of silence.
    assert pattern.searches <= 3
    serial.close()
    console.join()


def test_many_small_reads_cost_linear_time_and_keep_the_text_in_order() -> None:
    # A 115200-baud console arrives in small reads; an hour of install output is MBs.
    # Copying the whole text on each read (str +=) took 8 s here; a chunk list takes 0.1 s.
    guest, peer = socket.socketpair()
    serial = Serial(guest)
    lines = [f"line {i:05} {'x' * 87}\r\n".encode() for i in range(30000)]

    started = time.monotonic()
    for line in lines:
        serial._feed(line)
    text = serial.text

    assert time.monotonic() - started < 2
    assert text == b"".join(lines).decode().replace("\r", "")
    assert serial.tail(5) == "xxxx\n"
    serial.close()
    peer.close()


def test_read_until_closed_returns_once_qemu_closes_the_console(sock_path: Path) -> None:
    console = FakeConsole(sock_path, [b"reboot: Restarting system\r\n"], close_after_banner=True)
    serial = connect(sock_path)

    serial.read_until_closed(5)

    assert serial.text.endswith("Restarting system\n")
    serial.close()
    console.join()


def test_read_until_closed_times_out_while_the_console_stays_open(sock_path: Path) -> None:
    console = FakeConsole(sock_path, [b"still running\r\n"])
    serial = connect(sock_path)

    with pytest.raises(SerialTimeout, match="still running"):
        serial.read_until_closed(0.5)
    serial.close()
    console.join()


def test_the_transcript_keeps_the_raw_bytes(sock_path: Path, tmp_path: Path) -> None:
    raw = b"\x1b[2J\x1b[HAIOS\r\n"
    console = FakeConsole(sock_path, [raw])
    serial = connect(sock_path, transcript=tmp_path / "serial.log")

    serial.expect(r"AIOS", 5)
    serial.close()
    console.join()

    assert (tmp_path / "serial.log").read_bytes() == raw


def test_wrap_and_parse_the_sentinel_protocol() -> None:
    line = wrap_command("cat /etc/hostname", 7)
    assert line == (
        "printf '__AIOS_E2E_BEGIN_%s__\\n' 7; { cat /etc/hostname ; } 2>&1; "
        "printf '__AIOS_E2E_END_%s_%s__\\n' 7 \"$?\""
    )
    echoed = line + "\n"
    assert parse_result(echoed, 7) is None
    assert parse_result(echoed + "__AIOS_E2E_BEGIN_7__\naios-e2e\n__AIOS_E2E_END_7_0__\n", 7) == (0, "aios-e2e")
    assert parse_result("__AIOS_E2E_BEGIN_8__\n__AIOS_E2E_END_8_1__\n", 8) == (1, "")
    assert parse_result("__AIOS_E2E_BEGIN_9__\nhalf", 9) is None
    with pytest.raises(ValueError):
        wrap_command("echo a\necho b", 1)


def test_shell_runs_numbered_commands_and_returns_status_and_output(sock_path: Path) -> None:
    console = FakeConsole(
        sock_path,
        on_line=shell_replies({
            "cat /etc/hostname": (0, "aios-e2e\r\n"),
            "touch /usr/x": (1, "touch: cannot touch '/usr/x': Read-only file system\r\n"),
        }),
    )
    shell = Shell(connect(sock_path))

    assert shell.check("cat /etc/hostname") == "aios-e2e"
    result = shell.run("touch /usr/x")
    assert (result.rc, result.output) == (1, "touch: cannot touch '/usr/x': Read-only file system")
    with pytest.raises(AssertionError, match="exited 127"):
        shell.check("tree")
    assert [SENTINEL_LINE.match(l).group(1) for l in console.lines] == ["1", "2", "3"]
    shell.serial.close()
    console.join()


def test_shell_answers_a_commands_prompts_in_order(sock_path: Path) -> None:
    """aios tpm enroll asks on the terminal: the signing passphrase, then cryptenroll's
    passphrase and PIN. Each answer goes out only after its prompt shows."""
    steps = iter([
        b"Signing passphrase: ",
        b"\r\nPlease enter TPM2 PIN: ",
        b"\r\nenrolled\r\n__AIOS_E2E_END_1_0__\r\n",
    ])

    def reply(line: str) -> bytes:
        match = SENTINEL_LINE.match(line)
        if match:
            return b"__AIOS_E2E_BEGIN_1__\r\n" + next(steps)
        return next(steps)

    console = FakeConsole(sock_path, on_line=reply)
    shell = Shell(connect(sock_path))

    result = shell.run_answering(
        "aios tpm enroll", [(r"Signing passphrase: ", "sign-pass"), (r"TPM2 PIN: ", "4242")], 5
    )

    assert result.rc == 0
    assert result.output.endswith("enrolled")
    assert console.lines[1:] == ["sign-pass", "4242"]
    shell.serial.close()
    console.join()


def test_boot_menu_luks_and_login_are_answered_in_order(sock_path: Path) -> None:
    # dmesg -n 1: kernel messages on the console would land inside command output.
    setup = "stty -echo; dmesg -n 1; PS1=; PS2=; export SYSTEMD_PAGER= SYSTEMD_COLORS=0 PAGER=cat"
    # Each answer the harness types gets the next prompt as the reply.
    script = iter([
        b"\x1b[0m\xf0\x9f\x94\x90 Please enter passphrase or recovery key for disk aios: ",  # "2" + Enter
        b"\r\naios-e2e login: ",  # after the passphrase
        b"Password: ",  # after the user name
        b"\x1b[36mtester@aios-e2e\x1b[39m ~ % ",  # after the password: zsh
        b"",  # after exec bash
        b"==== AUTHENTICATING FOR org.freedesktop.systemd1.manage-units ====\r\nPassword: ",
        b"==== AUTHENTICATION COMPLETE ====\r\n",  # after the password for run0
    ])
    replies = shell_replies({setup: (0, "")})

    def on_line(line: str) -> bytes:
        return replies(line) if SENTINEL_LINE.match(line) else next(script)

    console = FakeConsole(sock_path, [b"  AIOS install medium (x86_64, UEFI, serial console)\r\n"], on_line=on_line)
    serial = connect(sock_path)

    choose_boot_entry(serial, "AIOS install medium (x86_64, UEFI, serial console)", "2", 5)
    unlock_luks(serial, "e2e-luks-passphrase", 5)
    shell = login_root_shell(serial, "tester", "e2e-user-pass", "aios-e2e", 5)

    assert console.lines[:7] == [
        "2",
        "e2e-luks-passphrase",
        "tester",
        "e2e-user-pass",
        "exec bash --norc --noprofile --noediting",
        "run0 bash --norc --noprofile --noediting",
        "e2e-user-pass",
    ]
    assert shell.count == 1
    serial.close()
    console.join()


# --- test_e2e.py: its helpers, the boot menu position and the manifest edits -------------

from .serial import SerialFailure  # noqa: E402
from .test_e2e import (  # noqa: E402
    ADD_FAIL_HEALTH,
    ADD_TREE,
    BOOT_PIN_PROMPT,
    ISO_SERIAL_KEY,
    GEN3_BAD_UKI,
    GEN5_BAD_UKI,
    REMOVE_FAIL_HEALTH,
    TAMPERED_BOOT,
    ISO_SERIAL_TITLE,
    MANIFEST,
    Machine,
    bad_gens,
    cmdline_usrhash,
    expect_install,
    has_option,
    install_from_iso,
    is_network_failure,
    leaked_aios_mounts,
    should_delete_vm,
    verity_digest,
)

GEN1_BUILT = r"gen-0001 built in /mnt/aios-top"


def test_a_mount_option_is_matched_as_a_whole_element_of_findmnts_options() -> None:
    assert has_option("ro,nosuid,nodev,relatime\n", "ro")
    assert has_option("rw,relatime,ro", "ro")
    assert not has_option("rw,relatime,errors=remount-ro", "ro")
    assert not has_option("rw,nosuid,nodev,relatime", "ro")
    # Two lines (stacked mounts) are not one bind.
    assert not has_option("ro,relatime\nrw,relatime", "ro")


def test_leaked_aios_mounts_are_found_among_all_mount_targets() -> None:
    # `findmnt -Rn /run/aios` prints nothing when /run/aios itself is no mount point, so the
    # check lists every target and filters here.
    assert leaked_aios_mounts("/\n/run\n/run/aios/top\n/efi\n") == ["/run/aios/top"]
    assert leaked_aios_mounts("/run/aios\n/run/aios/ro.12\n") == ["/run/aios", "/run/aios/ro.12"]
    assert leaked_aios_mounts("/\n/run\n/run/aios.lock\n/run/aiosx/top\n/efi\n") == []
    assert leaked_aios_mounts("") == []


def test_the_vm_disk_is_deleted_only_when_every_test_passed_and_without_keep_vm() -> None:
    assert should_delete_vm(keep_vm=False, passed=7, total=7)
    assert not should_delete_vm(keep_vm=True, passed=7, total=7)
    # A failed run keeps the disk and the TPM state to inspect what went wrong.
    assert not should_delete_vm(keep_vm=False, passed=3, total=7)
    # So does a run that stopped early (Ctrl-C) or selected a few tests (-k): nothing failed,
    # but not every test passed.
    assert not should_delete_vm(keep_vm=False, passed=2, total=7)
    assert not should_delete_vm(keep_vm=False, passed=0, total=7)
    assert not should_delete_vm(keep_vm=False, passed=0, total=0)


def test_the_install_wait_fails_at_once_on_an_error_line_and_quotes_all_of_it(sock_path: Path) -> None:
    console = FakeConsole(
        sock_path,
        [
            b"aios-install: step 1/13: preflight\r\n",
            b"aios-install: error: /dev/vda is 10 GiB",  # the rest of the line comes later
            b"; AIOS needs at least 20 GiB\r\n",
        ],
        gap=0.2,
    )
    serial = connect(sock_path)

    started = time.monotonic()
    with pytest.raises(SerialFailure) as err:
        expect_install(serial, GEN1_BUILT, 60)

    assert time.monotonic() - started < 5
    assert str(err.value).startswith(
        "aios-install: error: /dev/vda is 10 GiB; AIOS needs at least 20 GiB (while waiting for"
    )
    serial.close()
    console.join()


def test_the_install_wait_fails_on_the_exit_traps_line_for_a_failed_command(sock_path: Path) -> None:
    # A command that fails under set -e gets no "error:" line, only the trap's (cleanup.sh).
    console = FakeConsole(
        sock_path, [b"aios-install: step 5/13: bootstrap\r\naios-install: step 5 (bootstrap) failed (exit 1)\r\n"]
    )
    serial = connect(sock_path)

    with pytest.raises(SerialFailure, match=r"^aios-install: step 5 \(bootstrap\) failed \(exit 1\) "):
        expect_install(serial, GEN1_BUILT, 5)
    serial.close()
    console.join()


def test_the_install_wait_returns_on_progress_and_the_next_wait_sees_a_later_error(sock_path: Path) -> None:
    console = FakeConsole(
        sock_path,
        [b"aios-install: step 5/13: bootstrap\r\ngen-0001 built in /mnt/aios-top\r\naios-install: error: sbctl failed\r\n"],
    )
    serial = connect(sock_path)

    assert expect_install(serial, GEN1_BUILT, 5).group(0) == "gen-0001 built in /mnt/aios-top"
    with pytest.raises(SerialFailure, match="^aios-install: error: sbctl failed "):
        expect_install(serial, r"aios-install: installation complete", 5)
    serial.close()
    console.join()


def test_only_a_failure_at_a_step_that_downloads_is_retried() -> None:
    tail = " (while waiting for 'gen-0001 built'); last output:\n..."
    for line in (
        "aios-install: error: no network: https://geo.mirror.pkgbuild.com is unreachable (Wi-Fi: iwctl)",
        "aios-install: error: no CachyOS mirror answered (tried the first 3 https Servers in /etc/x)",
        "aios-install: error: the package mirrors are unreachable",
        "aios-install: step 9 (bootstrap) failed (exit 1)",
    ):
        assert is_network_failure(line + tail), line
    for line in (
        "aios-install: step 3 (partition) failed (exit 1)",
        "aios-install: error: /dev/vda is 10 GiB; AIOS needs at least 20 GiB",
        "aios-install: step 10 (bootloader) failed (exit 1)",
    ):
        assert not is_network_failure(line + tail), line


# QEMU for the install: the ISO's boot menu, then a first install that fails at the mirror
# check and a second that completes; a boot from the disk shows the LUKS prompt.
FAKE_QEMU_FLAKY = """
import json, os, socket, sys
argv = sys.argv
chardevs = [argv[i + 1] for i, a in enumerate(argv) if a == "-chardev"]
def path(name):
    spec = next(c for c in chardevs if f"id={name}," in c)
    return dict(kv.split("=", 1) for kv in spec.split(",")[1:])["path"]
workdir = os.path.dirname(path("serial0"))
with open(os.path.join(workdir, "qemu-starts.jsonl"), "a") as f:
    f.write(json.dumps(argv) + "\\n")
tpm = socket.socket(socket.AF_UNIX)
tpm.connect(path("chrtpm"))
server = socket.socket(socket.AF_UNIX)
server.bind(path("serial0"))
server.listen(1)
conn, _ = server.accept()
if "-no-reboot" not in argv:
    conn.sendall(b"Please enter passphrase for disk aios: ")
    conn.recv(1)
    sys.exit(0)
counter = os.path.join(workdir, "installs")
n = int(open(counter).read()) + 1 if os.path.exists(counter) else 1
open(counter, "w").write(str(n))
conn.sendall(b"AIOS install medium (x86_64, UEFI, serial console)\\r\\n")
while b"\\r" not in conn.recv(64):
    pass
conn.sendall(b"aios-install: step 1/13: preflight\\r\\n")
if n == 1:
    conn.sendall(b"aios-install: error: no network: https://geo.mirror.pkgbuild.com is unreachable (Wi-Fi: iwctl)\\r\\n")
    conn.recv(1)  # until the harness powers it off
    sys.exit(0)
conn.sendall(
    b"gen-0001 built in /mnt/aios-top\\r\\naios-install: installation complete\\r\\n"
    b"aios-install: rebooting into AIOS\\r\\n"
)
"""


def test_an_install_that_failed_at_the_mirror_check_starts_over_on_a_fresh_disk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, text in (("qemu", FAKE_QEMU_FLAKY), ("swtpm", FAKE_SWTPM)):
        (bin_dir / name).write_text(f"#!{sys.executable}\n{text}")
        (bin_dir / name).chmod(0o755)
    (bin_dir / "qemu-img").write_text('#!/bin/sh\n: > "$5"\n')
    (bin_dir / "qemu-img").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    (tmp_path / "VARS.fd").write_bytes(b"vars")
    cfg = VmConfig(
        workdir=tmp_path / "vm",
        iso=tmp_path / "aios.iso",
        ovmf_code=tmp_path / "CODE.fd",
        ovmf_vars=tmp_path / "VARS.fd",
        qemu=str(bin_dir / "qemu"),
        swtpm=str(bin_dir / "swtpm"),
    )
    vm = Vm(cfg)
    vm.prepare(E2E_INSTALL)
    machine = Machine(vm)

    with vm:
        vm.start(install=True)
        install_from_iso(machine)
        machine.serial.expect(r"Please enter passphrase", 5)

    starts = [json.loads(line) for line in (cfg.workdir / "qemu-starts.jsonl").read_text().splitlines()]
    assert starts == [qemu_argv(cfg, install=True)] * 2 + [qemu_argv(cfg, install=False)]
    assert "no network" in (cfg.workdir / "serial-attempt1.log").read_text()
    assert "installation complete" in cfg.transcript.read_text()


def test_the_serial_entry_is_the_second_in_the_iso_boot_menu() -> None:
    entries = REPO / "iso" / "efiboot" / "loader" / "entries"
    keys = {}
    for entry in entries.glob("*.conf"):
        text = entry.read_text()
        keys[re.search(r"^sort-key\s+(\S+)", text, re.M).group(1)] = re.search(
            r"^title\s+(.*)$", text, re.M
        ).group(1)
    titles = [keys[k] for k in sorted(keys)]

    assert titles[int(ISO_SERIAL_KEY) - 1].replace("%ARCH%", "x86_64") == ISO_SERIAL_TITLE


def test_the_manifest_edits_apply_once_to_the_installed_manifest(tmp_path: Path) -> None:
    template = (REPO / "manifest" / "manifest.toml").read_text()
    manifest = tmp_path / "manifest.toml"
    manifest.write_text(
        template.replace("@HOSTNAME@", "aios-e2e")
        .replace("@USERNAME@", "tester")
        .replace("@TIMEZONE@", "UTC")
        .replace("@EXTRA_CMDLINE@", '"console=ttyS0,115200"')
    )

    for edit, expected in (
        (ADD_TREE, '"tree",'),
        (ADD_FAIL_HEALTH, '"aios.test.fail_health=1"]'),
    ):
        cmd = edit.replace(MANIFEST, str(manifest))
        subprocess.run(["sh", "-c", cmd], check=True)
        assert manifest.read_text().count(expected) == 1, cmd

    # test_13 takes the flag off again: extra_cmdline is back to the console alone.
    subprocess.run(["sh", "-c", REMOVE_FAIL_HEALTH.replace(MANIFEST, str(manifest))], check=True)
    assert "fail_health" not in manifest.read_text()
    assert 'extra_cmdline = ["console=ttyS0,115200"]' in manifest.read_text()


def test_bad_gens_reads_the_bad_line_of_aios_status() -> None:
    status = "booted:  gen-0002\ndefault: gen-0002\nbad:     gen-0003, gen-0005\ndrift:   none\n"
    assert bad_gens(status) == [3, 5]
    assert bad_gens("booted:  gen-0002\nbad:     none\n") == []


def test_the_fallback_check_names_gen3s_exhausted_uki() -> None:
    # UkiName::file_name: aios-gen-NNNN-<flavor>+LEFT-DONE.efi; three tries, none left.
    assert GEN3_BAD_UKI == "aios-gen-0003-cachyos+0-3.efi"


def raw_apply_lines(source: str) -> list[int]:
    """Lines where a string starts an `aios apply` with nothing on its stdin: such an apply
    waits at "Signing passphrase: " until the e2e timeout (spec 2026-12-18 §3.2)."""
    return [
        node.lineno
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and re.match(r"aios apply\b", node.value)
    ]


def test_every_e2e_apply_carries_the_signing_passphrase() -> None:
    for name in ("test_e2e.py", "test_sentinel.py"):
        source = (Path(__file__).parent / name).read_text()
        assert raw_apply_lines(source) == [], f"{name}: use apply(), it pipes the passphrase"


def test_the_raw_apply_check_finds_a_bare_apply() -> None:
    assert raw_apply_lines('shell.check("aios apply --yes")\n') == [1]
    assert raw_apply_lines("shell.check(apply())\n") == []


HASH = "0123456789abcdef" * 4


def test_the_usrhash_is_read_from_the_cmdline() -> None:
    assert cmdline_usrhash(f"root=/dev/mapper/aios aios.usrhash={HASH} quiet\n") == HASH
    assert cmdline_usrhash(f"aios.usrhash={HASH} aios.usrhash={HASH}") == HASH
    for bad in ("quiet", f"usrhash={HASH}", f"aios.usrhash={HASH} aios.usrhash=f{HASH[1:]}"):
        with pytest.raises(AssertionError):
            cmdline_usrhash(bad)


def test_the_root_digest_is_field_12_of_a_verity_table() -> None:
    table = f"0 4194304 verity 1 7:0 7:1 4096 4096 524288 1 sha256 {HASH} {'ab' * 32}\n"
    assert verity_digest(table) == HASH
    with pytest.raises(AssertionError):
        verity_digest("0 4194304 linear 7:0 0")
    with pytest.raises(AssertionError):
        verity_digest(f"0 4194304 verity 1 7:0 7:1 4096 4096 524288 1 sha256 {HASH}")


def test_a_tampered_boot_is_verity_refusing_the_block_then_the_initrd_stopping() -> None:
    # The console of e2e test_13's first tampered boot (Part C run 1).
    console = (
        "[    6.221859] aios-root.sh[262]: aios: preparing generation 0005\r\n"
        "[    6.294281] aios-root.sh[288]: Verity device detected corruption after activation.\r\n"
        "[    6.301353] aios-root.sh[297]: mount: /run/aios/usr: can't read superblock on /dev/mapper/aios-usr.\r\n"
        "[    6.303034] aios-root.sh[262]: aios: generation 0005 does not verify \u2014 pick another boot entry\r\n"
    )
    assert TAMPERED_BOOT.search(console)
    kernel = (
        "[    4.2] device-mapper: verity: 7:0: data block 0 is corrupted\r\n"
        "[    4.3] aios-root.sh[312]: aios: generation 0005 does not verify \u2014 pick another boot entry\r\n"
    )
    assert TAMPERED_BOOT.search(kernel)
    # Without verity's refusal (say, a superblock erofs itself rejects) it is not the test's boot.
    assert not TAMPERED_BOOT.search(console.replace("Verity device detected corruption", "x"))
    assert not TAMPERED_BOOT.search(console.replace("0005", "0004"))


def test_the_fallback_check_names_gen5s_exhausted_uki() -> None:
    assert GEN5_BAD_UKI == "aios-gen-0005-cachyos+0-3.efi"


def test_the_boot_pin_prompt_matches_what_the_initrd_prints() -> None:
    # The boot of e2e run 5 (systemd 262): the token plugin's wording, which a bare
    # "TPM2 PIN" never matched, so the boot waited at a prompt nobody answered.
    assert re.search(BOOT_PIN_PROMPT, "\x1b[0;1;39mPlease enter LUKS2 token PIN: (press TAB for no echo) ")
    assert re.search(BOOT_PIN_PROMPT, "Please enter TPM2 PIN: ")
    assert not re.search(BOOT_PIN_PROMPT, "Please enter passphrase or recovery key for disk aios: ")
