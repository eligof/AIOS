"""The gauntlet's CD-ROM image (S5 §4.1): the static helpers of gauntlet/src, compiled on the
host — the installed system has no compiler — and linked statically, so the guest's glibc
need not match the host's; the guest drivers of gauntlet/drivers; and SHA256SUMS, checked in
the guest after the mount. A read-only ISO 9660 image (xorriso, Rock Ridge -r), labelled
AIOS_GAUNTLET, attached to the gauntlet's VM and mounted at /run/gauntlet:

    bin/<helper>     static ELF executables
    drivers/<file>   guest drivers, run through /usr/bin/python3 -I or /usr/bin/bash
    SHA256SUMS

`cd tests && python -m e2e.assets --check-tools` names what the host lacks to build it.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable

GAUNTLET_DIR = Path(__file__).resolve().parent / "gauntlet"
SRC_DIR = GAUNTLET_DIR / "src"
DRIVERS_DIR = GAUNTLET_DIR / "drivers"
VOLUME = "AIOS_GAUNTLET"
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


def sha256sums(root: Path) -> str:
    """sha256sum's format for every file under `root`, relative and sorted."""
    files = sorted(
        (p for p in root.rglob("*") if p.is_file() and p.name != "SHA256SUMS"),
        key=lambda p: p.relative_to(root).as_posix(),
    )
    return "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(root).as_posix()}\n" for p in files)


def stage(staging: Path, cc: str = "cc") -> Path:
    """Fill `staging` with bin/<helper> (compiled, checked static), drivers/<file> and
    SHA256SUMS."""
    shutil.rmtree(staging, ignore_errors=True)
    (staging / "bin").mkdir(parents=True)
    for name in helper_names():
        exe = compile_helper(name, staging / "bin", cc)
        if not is_static_elf(exe):
            raise RuntimeError(f"{exe} is not statically linked")
    (staging / "drivers").mkdir()
    for driver in sorted(DRIVERS_DIR.iterdir()):
        if driver.is_file() and driver.suffix in (".py", ".sh"):
            shutil.copyfile(driver, staging / "drivers" / driver.name)
    (staging / "SHA256SUMS").write_text(sha256sums(staging))
    return staging


def build_iso(staging: Path, iso: Path, xorriso: str = "xorriso") -> Path:
    """A read-only ISO 9660 image of `staging`, labelled VOLUME. Rock Ridge with -r: every file
    readable and every executable executable by everyone, owned by root."""
    iso.unlink(missing_ok=True)
    proc = subprocess.run(
        [xorriso, "-as", "mkisofs", "-quiet", "-r", "-V", VOLUME, "-o", str(iso), str(staging)],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"xorriso exited {proc.returncode}:\n{proc.stderr}")
    return iso


def build_assets(workdir: Path, cc: str = "cc", xorriso: str = "xorriso") -> Path:
    """Compile, stage and pack the gauntlet's image: workdir/assets.iso."""
    workdir.mkdir(parents=True, exist_ok=True)
    return build_iso(stage(workdir / "staging", cc), workdir / "assets.iso", xorriso)


def static_link_works(cc: str = "cc") -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        src, exe = Path(tmp) / "main.c", Path(tmp) / "main"
        src.write_text("int main(void) { return 0; }\n")
        built = subprocess.run([cc, "-static", "-o", str(exe), str(src)], capture_output=True)
        return built.returncode == 0 and is_static_elf(exe)


def tool_problems(which: Callable[[str], str | None] = shutil.which, cc: str = "cc") -> list[str]:
    """What the host lacks to build the image (empty when nothing)."""
    problems = []
    if which("xorriso") is None:
        problems.append("xorriso is not installed (pacman -S libisoburn)")
    if which(cc) is None:
        problems.append(f"{cc} is not installed (pacman -S gcc)")
    elif not static_link_works(cc):
        problems.append(f"{cc} cannot link a static binary: glibc's libc.a is missing")
    return problems


if __name__ == "__main__":
    # `make e2e` and `make e2e-gauntlet` check the tools first, so a missing one fails loudly
    # instead of skipping the gauntlet.
    parser = argparse.ArgumentParser(description="what the gauntlet's image still needs on this host")
    parser.add_argument("--check-tools", action="store_true", required=True)
    parser.parse_args()
    problems = tool_problems()
    for problem in problems:
        print(f"make e2e: {problem}", file=sys.stderr)
    sys.exit(1 if problems else 0)
