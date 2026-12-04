"""The gauntlet's static helpers (S5 §4.1): C programs in gauntlet/src, compiled on the host
— the installed system has no compiler — and linked statically, so the guest's glibc need
not match the host's."""

from __future__ import annotations

import subprocess
from pathlib import Path

GAUNTLET_DIR = Path(__file__).resolve().parent / "gauntlet"
SRC_DIR = GAUNTLET_DIR / "src"
DRIVERS_DIR = GAUNTLET_DIR / "drivers"
CFLAGS = ("-static", "-O2", "-std=gnu11", "-Wall", "-Wextra", "-Werror")
PT_INTERP = 3


def helper_names() -> list[str]:
    """Every helper: one per gauntlet/src/<name>.c."""
    return sorted(p.stem for p in SRC_DIR.glob("*.c"))


def compile_helper(name: str, out_dir: Path, cc: str = "cc") -> Path:
    out = out_dir / name
    subprocess.run([cc, *CFLAGS, "-I", str(SRC_DIR), "-o", str(out), str(SRC_DIR / f"{name}.c")], check=True)
    return out


def is_static_elf(path: Path) -> bool:
    """A 64-bit little-endian ELF executable with program headers and no PT_INTERP: it needs
    no dynamic loader."""
    data = path.read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return False
    phoff = int.from_bytes(data[32:40], "little")
    phentsize = int.from_bytes(data[54:56], "little")
    phnum = int.from_bytes(data[56:58], "little")
    for i in range(phnum):
        entry = phoff + i * phentsize
        if int.from_bytes(data[entry : entry + 4], "little") == PT_INTERP:
            return False
    return phnum > 0
