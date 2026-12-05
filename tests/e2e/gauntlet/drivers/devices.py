"""Guest driver: what the device and module rows need to find.

    devices.py keyboard       the QEMU virtio keyboard's event node (/dev/input/eventN)
    devices.py spare-module   a module that is not loaded and lives under /usr's
                              /usr/lib/modules (the silent /usr module load, S5 §3.5)

Prints the answer, or nothing and exit 1.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Callable

KEYBOARD = "QEMU Virtio Keyboard"
# Harmless network modules no boot loads; the first one not loaded yet is used.
SPARE_MODULES = ("nlmon", "vcan", "dummy", "ifb")


def keyboard(sys_root: Path = Path("/sys")) -> str | None:
    for event in sorted((sys_root / "class" / "input").glob("event*")):
        name = event / "device" / "name"
        if name.is_file() and name.read_text().strip() == KEYBOARD:
            return f"/dev/input/{event.name}"
    return None


def _modinfo(name: str) -> str | None:
    out = subprocess.run(["modinfo", "-n", name], capture_output=True, text=True)
    return out.stdout.strip() if out.returncode == 0 else None


def spare_module(
    candidates: tuple[str, ...] = SPARE_MODULES,
    sys_root: Path = Path("/sys"),
    modinfo: Callable[[str], str | None] = _modinfo,
) -> str | None:
    for module in candidates:
        if (sys_root / "module" / module).exists():
            continue
        path = modinfo(module)
        if path and path.startswith(("/usr/lib/modules/", "/lib/modules/")):  # /lib is /usr/lib
            return module
    return None


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) == 2 else ""
    answer = {"keyboard": keyboard, "spare-module": spare_module}.get(what, lambda: None)()
    if answer is None:
        sys.exit(1)
    print(answer)
