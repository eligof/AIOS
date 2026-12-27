"""QEMU + swtpm for the AIOS end-to-end test (spec §9).

The VM boots OVMF's Secure Boot firmware with a fresh copy of the variable store (Setup
Mode), a swtpm TPM 2.0 and a 20 GiB virtio disk (/dev/vda in the guest). The serial console
is a unix socket the harness connects to. Nothing here needs root.

The first power-on is the install: it adds the ISO as a CD-ROM, the install config as the
fw_cfg file opt/aios/install.conf, and -no-reboot, so QEMU exits when the installer reboots.
The harness then powers on again from the disk alone, with the same variable store, TPM
state and CPU model; later reboots are ordinary guest reboots. Booting the ISO again would
install again: its aios-install-auto.service runs whenever the fw_cfg config is there.
"""

from __future__ import annotations

import dataclasses
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .serial import Serial

REPO = Path(__file__).resolve().parents[2]
OVMF_DIR = Path("/usr/share/edk2/x64")
FW_CFG_NAME = "opt/aios/install.conf"
# Longest unix socket path (sockaddr_un.sun_path is 108 bytes with the NUL).
UNIX_PATH_MAX = 107
# The installer's config keys, in its order (installer/lib/config.sh).
INSTALL_KEYS = (
    "DISK",
    "HOSTNAME",
    "USERNAME",
    "USER_PASSWORD",
    "LUKS_PASSPHRASE",
    "SIGNING_PASSPHRASE",
    "TIMEZONE",
    "WIPE",
    "EXTRA_CMDLINE",
)
# The unattended install the e2e test runs.
E2E_INSTALL = {
    "DISK": "/dev/vda",
    "HOSTNAME": "aios-e2e",
    "USERNAME": "tester",
    "USER_PASSWORD": "e2e-user-pass",
    "LUKS_PASSPHRASE": "e2e-luks-passphrase",
    "SIGNING_PASSPHRASE": "e2e-signing-passphrase",
    "TIMEZONE": "UTC",
    "WIPE": "yes",
    "EXTRA_CMDLINE": "console=ttyS0,115200",
}


@dataclass(frozen=True)
class VmConfig:
    """Where the VM's files live and how big it is."""

    workdir: Path
    iso: Path | None
    ovmf_code: Path = OVMF_DIR / "OVMF_CODE.secboot.4m.fd"
    ovmf_vars: Path = OVMF_DIR / "OVMF_VARS.4m.fd"
    memory: str = "4G"
    cpus: int = 4
    # One compressed /usr image per generation (verified boot spec 2026-12-18 §4.4).
    disk_size: str = "40G"
    qemu: str = "qemu-system-x86_64"
    swtpm: str = "swtpm"
    kvm: Path = Path("/dev/kvm")
    # The Sentinel gauntlet's VM (S5 §4.1): a virtio keyboard and a QMP socket on every boot.
    gauntlet: bool = False

    @property
    def disk(self) -> Path:
        return self.workdir / "disk.qcow2"

    @property
    def vars(self) -> Path:
        return self.workdir / "OVMF_VARS.4m.fd"

    @property
    def serial_socket(self) -> Path:
        return self.workdir / "serial.sock"

    @property
    def tpm_dir(self) -> Path:
        return self.workdir / "tpm"

    @property
    def tpm_socket(self) -> Path:
        return self.tpm_dir / "swtpm.sock"

    @property
    def qmp_socket(self) -> Path:
        return self.workdir / "qmp.sock"

    @property
    def install_conf(self) -> Path:
        return self.workdir / "install.conf"

    @property
    def transcript(self) -> Path:
        return self.workdir / "serial.log"


def _opt(path: Path) -> str:
    """A path for a QEMU -opt value: a comma would start the next option."""
    text = str(path)
    if "," in text:
        raise ValueError(f"QEMU option paths may not contain ',': {text}")
    return text


def qemu_argv(cfg: VmConfig, *, install: bool, assets: Path | None = None) -> list[str]:
    """The QEMU command line (spec §9): for the install boot from the ISO, or for a boot of
    the installed disk, optionally with the gauntlet's assets image as a read-only CD-ROM
    (S5 §4.1). The gauntlet's VM also has a virtio keyboard and a QMP socket."""
    if install and cfg.iso is None:
        raise ValueError("the install boot needs the ISO")
    if install and assets is not None:
        raise ValueError("the install boot takes no gauntlet assets")
    argv = [
        cfg.qemu,
        "-name", "aios-e2e",
        "-enable-kvm",
        "-machine", "q35,smm=on",
        "-cpu", "host",
        "-smp", str(cfg.cpus),
        "-m", cfg.memory,
        # OVMF's Secure Boot build needs SMM and a secure flash for its variable store.
        "-global", "driver=cfi.pflash01,property=secure,value=on",
        "-global", "ICH9-LPC.disable_s3=1",
        "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={_opt(cfg.ovmf_code)}",
        "-drive", f"if=pflash,format=raw,unit=1,file={_opt(cfg.vars)}",
        "-chardev", f"socket,id=chrtpm,path={_opt(cfg.tpm_socket)}",
        "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
        "-device", "tpm-tis,tpmdev=tpm0",
        "-drive", f"if=none,id=disk0,format=qcow2,file={_opt(cfg.disk)}",
        "-device", "virtio-blk-pci,drive=disk0,bootindex=0",
    ]
    if install:
        assert cfg.iso is not None
        argv += [
            "-drive", f"if=none,id=cd0,media=cdrom,readonly=on,format=raw,file={_opt(cfg.iso)}",
            "-device", "ide-cd,drive=cd0,bootindex=1",
            "-fw_cfg", f"name={FW_CFG_NAME},file={_opt(cfg.install_conf)}",
            # The installer's reboot ends QEMU, so the next power-on is without the ISO.
            "-no-reboot",
        ]
    if assets is not None:
        argv += [
            "-drive", f"if=none,id=assets,media=cdrom,readonly=on,format=raw,file={_opt(assets)}",
            # No bootindex: the firmware keeps booting the disk.
            "-device", "ide-cd,drive=assets",
        ]
    argv += [
        # No option ROM: OVMF would refuse the unsigned iPXE ROM once keys are enrolled.
        "-netdev", "user,id=net0",
        "-device", "virtio-net-pci,netdev=net0,romfile=",
        "-device", "virtio-rng-pci",
        # wait=on: QEMU starts the guest only once the harness is connected.
        "-chardev", f"socket,id=serial0,path={_opt(cfg.serial_socket)},server=on,wait=on",
        "-serial", "chardev:serial0",
        "-nographic",
        "-monitor", "none",
        "-parallel", "none",
    ]
    if cfg.gauntlet:
        argv += [
            # The input rows open its /dev/input/event* (core spec §14 assumed one); the SysRq
            # row presses alt+SysRq+i on it through QMP.
            "-device", "virtio-keyboard-pci",
            # Where the repair row plugs in a USB keyboard.
            "-device", "qemu-xhci,id=xhci",
            "-qmp", f"unix:{_opt(cfg.qmp_socket)},server=on,wait=off",
        ]
    return argv


def swtpm_argv(cfg: VmConfig) -> list[str]:
    """swtpm as a TPM 2.0 socket device; it exits when QEMU disconnects."""
    return [
        cfg.swtpm, "socket", "--tpm2",
        "--tpmstate", f"dir={cfg.tpm_dir}",
        "--ctrl", f"type=unixio,path={cfg.tpm_socket}",
        "--terminate",
        "--log", f"file={cfg.workdir / 'swtpm.log'},level=1",
    ]


def render_install_conf(values: dict[str, str]) -> str:
    """KEY=value lines for the installer's whitelist parser."""
    unknown = set(values) - set(INSTALL_KEYS)
    if unknown:
        raise ValueError(f"unknown install keys: {sorted(unknown)}")
    lines = []
    for key in INSTALL_KEYS:
        if key not in values:
            continue
        value = values[key]
        if any(c in value for c in "\n\r\0"):
            raise ValueError(f"{key} holds a line break or NUL")
        lines.append(f"{key}={value}\n")
    return "".join(lines)


def find_iso(out_dir: Path) -> Path | None:
    """The newest out/aios-*.iso, or None."""
    isos = sorted(out_dir.glob("aios-*.iso"), key=lambda p: p.stat().st_mtime)
    return isos[-1] if isos else None


def missing_requirements(
    cfg: VmConfig, which: Callable[[str], str | None] = shutil.which
) -> list[str]:
    """Why the e2e test cannot run here (empty when it can)."""
    missing = []
    for tool, package in ((cfg.qemu, "qemu-system-x86"), ("qemu-img", "qemu-img"), (cfg.swtpm, "swtpm")):
        if which(tool) is None:
            missing.append(f"{tool} is not installed (pacman -S {package})")
    for firmware in (cfg.ovmf_code, cfg.ovmf_vars):
        if not firmware.is_file():
            missing.append(f"{firmware} is missing (pacman -S edk2-ovmf)")
    if not os.access(cfg.kvm, os.R_OK | os.W_OK):
        missing.append(f"{cfg.kvm} is not readable and writable")
    if cfg.iso is None or not cfg.iso.is_file():
        missing.append("no out/aios-*.iso: build it first (make iso)")
    if max(len(os.fsencode(p)) for p in (cfg.serial_socket, cfg.tpm_socket, cfg.qmp_socket)) > UNIX_PATH_MAX:
        missing.append(f"{cfg.workdir} is too long for unix socket paths: set AIOS_E2E_DIR to a shorter one")
    return missing


def default_config() -> VmConfig:
    """The e2e VM: build/e2e/ (or $AIOS_E2E_DIR) and the newest out/aios-*.iso (or
    $AIOS_E2E_ISO)."""
    workdir = Path(os.environ.get("AIOS_E2E_DIR", REPO / "build" / "e2e"))
    iso_env = os.environ.get("AIOS_E2E_ISO")
    iso = Path(iso_env) if iso_env else find_iso(REPO / "out")
    return VmConfig(workdir=workdir, iso=iso)


def gauntlet_config(base: VmConfig) -> VmConfig:
    """The Sentinel gauntlet's VM (S5 §4.1): the base suite's ISO and firmware, its own
    directory (build/e2e/gauntlet/), a virtio keyboard and a QMP socket."""
    return dataclasses.replace(base, workdir=base.workdir / "gauntlet", gauntlet=True)


def _wait_for(path: Path, timeout: float, what: str) -> None:
    deadline = time.monotonic() + timeout
    while not path.exists():
        if time.monotonic() > deadline:
            raise TimeoutError(f"{what} did not create {path} within {timeout:.0f}s")
        time.sleep(0.1)


class QmpError(RuntimeError):
    """QEMU answered a QMP command with an error, or the socket went away."""


class Qmp:
    """QEMU's machine protocol on the gauntlet VM's unix socket (S5 §4.1): one JSON object
    per line each way. The SysRq row presses alt+SysRq+i through it; send-key reaches the
    guest's active keyboard, the virtio one once its driver is up."""

    def __init__(self, sock: socket.socket, timeout: float):
        self._sock = sock
        self._sock.settimeout(timeout)
        self._buffer = b""
        greeting = self._read()
        if "QMP" not in greeting:
            raise QmpError(f"no QMP greeting: {greeting}")
        self.execute("qmp_capabilities")

    @classmethod
    def connect(cls, path: Path, timeout: float = 10.0) -> Qmp:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            sock.connect(str(path))
            return cls(sock, timeout)
        except BaseException:
            sock.close()
            raise

    def _read(self) -> dict:
        while b"\n" not in self._buffer:
            chunk = self._sock.recv(65536)
            if not chunk:
                raise QmpError("QEMU closed the QMP socket")
            self._buffer += chunk
        line, self._buffer = self._buffer.split(b"\n", 1)
        return json.loads(line)

    def execute(self, command: str, arguments: dict | None = None) -> object:
        """Run one command; its `return`, or QmpError with QEMU's description."""
        message: dict = {"execute": command}
        if arguments is not None:
            message["arguments"] = arguments
        self._sock.sendall(json.dumps(message).encode() + b"\n")
        while True:
            reply = self._read()
            if "event" in reply:
                continue  # asynchronous events interleave with replies
            if "error" in reply:
                raise QmpError(f"{command}: {reply['error'].get('desc', reply['error'])}")
            if "return" in reply:
                return reply["return"]

    def send_key(self, *keys: str, hold_ms: int = 200) -> None:
        """Press `keys` (QEMU qcodes: alt, sysrq, i) together and release them after
        hold_ms."""
        self.execute(
            "send-key",
            {"keys": [{"type": "qcode", "data": k} for k in keys], "hold-time": hold_ms},
        )

    def close(self) -> None:
        self._sock.close()


class Vm:
    """A fresh VM: prepare() creates the disk, the variable store, the TPM state directory and
    the config, once. start() powers on: it runs swtpm and QEMU and connects to the serial
    console; wait_until_off() waits for both to exit, ready for the next start()."""

    def __init__(self, cfg: VmConfig, assets: Path | None = None):
        self.cfg = cfg
        # The gauntlet's assets image, attached to every boot from the disk (S5 §4.1).
        self.assets = assets
        self.qemu: subprocess.Popen | None = None
        self.swtpm: subprocess.Popen | None = None
        self.serial: Serial | None = None

    def prepare(self, install: dict[str, str]) -> None:
        cfg = self.cfg
        cfg.workdir.mkdir(parents=True, exist_ok=True)
        for old in (cfg.disk, cfg.vars, cfg.serial_socket, cfg.install_conf, cfg.transcript):
            old.unlink(missing_ok=True)
        shutil.rmtree(cfg.tpm_dir, ignore_errors=True)
        cfg.tpm_dir.mkdir()
        subprocess.run(
            ["qemu-img", "create", "-q", "-f", "qcow2", str(cfg.disk), cfg.disk_size], check=True
        )
        shutil.copyfile(cfg.ovmf_vars, cfg.vars)
        cfg.install_conf.write_text(render_install_conf(install))

    def start(self, *, install: bool) -> Serial:
        """Power on, for the install boot from the ISO or a boot of the disk. The serial
        transcript continues across power-ons."""
        cfg = self.cfg
        for proc in (self.qemu, self.swtpm):
            if proc is not None and proc.poll() is None:
                raise RuntimeError("the VM is still running")
        # The previous power-on's sockets: _wait_for would take a stale one for the new one.
        for sock in (cfg.tpm_socket, cfg.serial_socket, cfg.qmp_socket):
            sock.unlink(missing_ok=True)
        with open(cfg.workdir / "swtpm.out", "ab") as out:
            self.swtpm = subprocess.Popen(swtpm_argv(cfg), stdin=subprocess.DEVNULL, stdout=out, stderr=out)
        _wait_for(cfg.tpm_socket, 10, "swtpm")
        with open(cfg.workdir / "qemu.out", "ab") as out:
            self.qemu = subprocess.Popen(
                qemu_argv(cfg, install=install, assets=None if install else self.assets),
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=out,
            )
        self.serial = Serial.connect(cfg.serial_socket, transcript=cfg.transcript, timeout=30)
        return self.serial

    def wait_until_off(self, timeout: float) -> None:
        """Wait for QEMU to exit (-no-reboot turns the install boot's reboot into an exit),
        reading the console meanwhile so the guest can finish shutting down; then for swtpm,
        which exits with QEMU (--terminate)."""
        assert self.serial is not None and self.qemu is not None and self.swtpm is not None
        self.serial.read_until_closed(timeout)
        self.serial.close()
        self.qemu.wait(timeout=60)
        try:
            self.swtpm.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.swtpm.terminate()
            self.swtpm.wait(timeout=30)

    def qmp(self) -> Qmp:
        """A QMP connection to the running gauntlet VM (VmConfig.gauntlet)."""
        if not self.cfg.gauntlet:
            raise ValueError("only the gauntlet's VM has a QMP socket")
        return Qmp.connect(self.cfg.qmp_socket)

    def stop(self) -> None:
        if self.serial is not None:
            self.serial.close()
        for proc in (self.qemu, self.swtpm):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

    def __enter__(self) -> Vm:
        return self

    def __exit__(self, *exc) -> None:
        self.stop()


if __name__ == "__main__":
    # `make e2e` runs this first, so a missing tool fails loudly instead of skipping.
    problems = missing_requirements(default_config())
    for problem in problems:
        print(f"make e2e: {problem}", file=sys.stderr)
    sys.exit(1 if problems else 0)
