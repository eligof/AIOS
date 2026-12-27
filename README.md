# AIOS

[![CI](https://github.com/eligof/AIOS/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/eligof/AIOS/actions/workflows/ci.yml)
[![Kernels](https://github.com/eligof/AIOS/actions/workflows/kernels.yml/badge.svg?branch=main)](https://github.com/eligof/AIOS/actions/workflows/kernels.yml)
[![Install](https://github.com/eligof/AIOS/actions/workflows/install.yml/badge.svg?branch=main)](https://github.com/eligof/AIOS/actions/workflows/install.yml)

A personal, security-focused Linux distribution based on Arch and CachyOS. The system is
built from one manifest, starts clean at every boot, and watches itself for intruders.

It is made for its author's own laptop. The installer erases a whole disk: try it in a VM
first (see [Building and testing the ISO](#building-and-testing-the-iso)).

## What it does

- **One manifest.** Packages, services, users and settings are declared in a git repo.
  `aios apply` builds a new generation from it, and `aios rollback` goes back to an older one.
- **Starts clean.** `/etc` and the root are fresh at every boot. Only what the manifest lists
  as persistent, `/home` and the logs stay.
- **Verified boot.** Secure Boot with your own keys, a signed kernel image for each
  generation, and a `/usr` that is checked against it as it is read (dm-verity). The disk is
  encrypted and can be unlocked by the TPM.
- **Sentinel.** A daemon that watches the system from inside the kernel (eBPF) and can refuse,
  freeze or kill what looks like an intrusion.
- **Private by default.** DNS goes over TLS to Quad9 or Cloudflare whatever a network says, the
  MAC address differs between networks, and incoming connections are dropped.

## Status

| Part | State |
|---|---|
| Base system: installer, manifest, generations, verified boot | works, tested every night |
| Sentinel: detection, blocking, alerts in plain words | works, tested every night |
| Cockpit: the desktop | not built yet |
| Agent runtime: the AI part the name promises | started: `aios ask` answers questions about the computer, `aios fix` repairs it with your yes |
| Ops engine: isolated security-testing sandboxes | not built yet |

The plan as a whole is in the [vision](docs/superpowers/specs/2026-11-03-aios-vision.md). Each
part has a design in [`docs/superpowers/specs/`](docs/superpowers/specs/).

## Sentinel

Sentinel looks for programs that run from memory or from `/tmp`, shells controlled over the
network, regular calls to a server, data hidden in DNS lookups, access to camera, microphone and
keyboard, and attempts to stop Sentinel itself. The rules are in the manifest
([`default.toml`](manifest/sentinel/rules/default.toml)). Nothing it records leaves the machine.

| Command | What it does |
|---|---|
| `sentinel status` | Whether it runs, and with which rules |
| `sentinel alerts` | Recent alerts, one line each; repeats are counted |
| `sentinel explain` | The newest alert in plain words: what happened, whether it is harmless, what to do. `sentinel explain ID` for another one |
| `sentinel watch` | Alerts as they come |
| `sentinel quarantine list` | Programs it has frozen |
| `run0 sentinel quarantine release ID` | Let a frozen program run on (`kill ID` ends it) |
| `sentinel verify` | Check that nobody has changed the alert log |

## Asking the computer

`aios ask` lists what can be looked up: storage, activity, security, logins, connections and
more. `aios ask storage` shows one of them. It needs no root, changes nothing and sends nothing,
and says "could not check" where it could not.

`aios ask why is it so slow` works too, once you turn on the local AI model. It only picks what
to look at; the answer is what the computer really shows. It has no internet access and never
sees the results ([design](docs/superpowers/specs/2026-12-26-aios-ask-design.md)). To turn it on:

1. Set `model = true` under `[ask]` in the manifest (add the section if it is missing).
2. `run0 aios ask --get-model` downloads the model once (2.7 GB). It takes about 4.4 GB of memory
   while in use and stops after 5 idle minutes.
3. `run0 aios apply`, then restart.

## Repairing it

`aios fix` lists the repairs that are possible right now, for example `aios fix restart cups` when
the printing service failed, `aios fix network`, or `aios fix usb 13` for a blocked USB device. The
password prompt says exactly what will happen, and it asks every time.

With the local AI model turned on, `aios fix the printer is dead` works too: it picks one of the
repairs that are possible, shows it, and does nothing until you say yes.

A small guard program does the repair. It knows only these three kinds, and none of them touches
Sentinel, the firewall, your files or your settings. `run0 aios fix --log` shows what was done and
whether somebody changed the log afterwards
([design](docs/superpowers/specs/2026-12-27-aios-fix-design.md)).

On a system installed before this, add `"aios-guard.socket"` to `enable` under `[services]` in the
manifest, then `run0 aios apply` and restart.

## Development

```bash
make check      # Rust, shellcheck, bats, systemd-analyze verify, e2e harness unit tests; no root
make tools      # fetch pinned shellcheck, bats (build/tools/) and pytest (build/venv/) if missing
make repo       # build aios-base, aios-cli and aios-sentinel into build/repo/ (local pacman repo); no root needed
make iso-check  # check the archiso profile in iso/ without building it; no root needed
```

## Building and testing the ISO

Build on a CachyOS host (or any Arch host whose pacman keyring trusts the CachyOS key).
Only `make iso` uses root, and it asks `sudo` for the commands that need it.

### Prerequisites

```bash
sudo pacman -S --needed base-devel git rustup clang llvm libbpf \
  archiso arch-install-scripts erofs-utils sbctl systemd-ukify \
  qemu-base edk2-ovmf swtpm libisoburn python-pytest
```

- archiso 91 or 92 (or newer) is expected; `make iso SUDO=` needs 89 or newer.
- The third line is for `make e2e`, which also needs read-write access to `/dev/kvm`.
- `python-pytest` is optional: `make tools` builds a pinned pytest in `build/venv/` instead.

### Steps

1. `make tools` fetches the pinned shellcheck and bats into `build/tools/` and builds the
   pytest venv if needed. Run it once; it needs the network.
2. `make check` runs everything that needs no root and no VM: Rust fmt, clippy and tests,
   shellcheck, the bats suites, `systemd-analyze verify`, and the e2e harness unit tests.
3. `make repo` builds `aios-base`, `aios-cli` and `aios-sentinel` into `build/repo/` (the local
   pacman repo the ISO and the installed system use), signed with a key it makes on
   first use. makepkg runs on copies of the PKGBUILDs in `build/pkgbuild/`, so the tracked
   files are never rewritten.
4. `make iso` first runs `make repo` (every time, so the ISO never ships packages older
   than the checkout), then builds `out/aios-YYYY.MM.DD-x86_64.iso`. Run it as yourself, not as
   `sudo make iso`: it writes `iso-build/` without root, then runs
   `sudo mkarchiso -v -w build/iso-work -o out iso-build/`. For an unprivileged archiso build
   (needs `/etc/subuid` and `/etc/subgid` ranges for your user) use `make iso SUDO=`.
5. `make e2e` installs the newest `out/aios-*.iso` into a QEMU VM (KVM, OVMF Secure Boot in
   Setup Mode, swtpm) unattended and tests it over the serial console: updates, rollback, a
   tampered image, TPM unlock. Then it installs a second system and attacks Sentinel on it
   (`make e2e-gauntlet` does only that). It needs no root, about 6 GB of free memory and 20 to
   30 minutes, and each installation downloads its packages. The VM disks are sparse files in
   `build/e2e/`. For the first run use `make e2e E2E_ARGS=--keep-vm`, so the disk survives a
   pass too and you can boot it by hand. Without `--keep-vm`, the disk and TPM state are
   deleted only when every e2e test passed; a failed, partial or Ctrl-C'd run keeps them.
6. `make clean-iso` removes `iso-build/` and `build/iso-work/`.

### What GitHub runs

| Workflow | What | When |
|---|---|---|
| [`CI`](.github/workflows/ci.yml) | `make check` and an audit of the dependencies | every pull request, and pushes to `main` |
| [`Kernels`](.github/workflows/kernels.yml) | Sentinel's VM scenarios (`make sentinel-vmtest`) on the newest CachyOS kernel, the LTS one and the next release candidate | every night, and for changes to Sentinel |
| [`Install`](.github/workflows/install.yml) | `make iso` and `make e2e` | every night, and for changes to the installed system |

The nightly runs are there because the packages change without a commit here. A failed `Install`
run keeps the VM's consoles as an artifact.

### Logs

Everything the VM printed on its serial console is in `build/e2e/serial.log`. The installer prints its
steps and errors on the console.

### If a step fails

- `make tools` or `make check`: read the first failing tool's output; a missing tool is
  named (install it, or run `make tools`).
- `make iso` stops at "different device" or "Device or resource busy" from `rm`: an
  interrupted build left mounts under `build/iso-work`. Run `findmnt -R build/iso-work`,
  then `umount -R` each one, and run make again. "Permission denied" means the directory
  was built in the other mode: clear it with the same mode that built it (sudo, or
  `SUDO=` for unprivileged).
- `make e2e` fails or times out: read `build/e2e/serial.log` from the bottom. The VM disk
  and TPM state stay in `build/e2e/` so you can inspect them. Delete `build/e2e/` to start
  from scratch.
- The installer says the package mirrors are unreachable: check the network of the live
  system (Wi-Fi: `iwctl`) and run `aios-install` again. A failed install unmounts and closes
  LUKS; the installer says whether the disk was changed.

### Installing on real hardware

`aios-install` erases a whole disk. Be careful:

- Back up everything on the machine first.
- Try the ISO in a VM (`make e2e`, or boot it in QEMU by hand) before the real machine.
- Write the LUKS recovery key down when the installer prints it. It is shown once and
  stored nowhere else.
- Boot the stick with Secure Boot in Setup Mode. If the installer could not enroll the keys,
  boot AIOS and run `run0 aios secureboot enroll`. Once Secure Boot is on, bind the disk to
  the TPM with `run0 aios tpm enroll`.
- NVIDIA: the default `lockdown = "integrity"` rejects unsigned kernel modules. Check
  whether your NVIDIA modules are signed (spec section 5.4) before relying on it; otherwise
  the machine needs `lockdown = "none"` in its manifest, and `aios plan` warns about that.

## Daily use

The manifest lives in `/persist/aios/config/` (a git repo). Change it, then:

| Command | What it does |
|---|---|
| `aios plan` | Show what `apply` would change compared with the booted generation |
| `run0 aios apply` | Build the next generation from the manifest (`--yes` skips the question) |
| `run0 aios apply --upgrade` | Build a new generation even without manifest changes: a full `pacman -Syu` |
| `run0 aios rollback N` | Boot generation N at the next reboot (`--force` for one marked bad) |
| `run0 aios gc` | Delete old generations (`--keep N`, default 5) |
| `aios status` | Booted, default and bad generations, and runtime changes to `/etc` |
| `run0 aios secureboot enroll` | Enroll this machine's Secure Boot keys |
| `run0 aios tpm enroll` | Let the TPM unlock the disk |
| `run0 aios passwd USER` | Set a user's password; used from the next `apply` |
| `run0 aios-portal` | Log in to a network with a login page (hotel, train): its own DNS servers answer for ten minutes, or until `run0 aios-portal off` |

Reboot to boot a new generation. A generation that fails to boot three times is marked bad
and the system falls back to the previous one.

## Layout

- `aios-cli/`: Rust workspace for the `aios` command
- `sentinel/`: Rust workspace for Sentinel: the daemon, its kernel programs, the `sentinel`
  command, and the VM scenarios in `sentinel/tests/vm/`
- `initrd/`: `aios-root.sh`, its initrd units and the `aios` mkinitcpio hook
- `base/`: the `aios-base` payload (hardening, health check, network and swap defaults)
- `manifest/`: the default manifest repo the installer copies
- `packaging/`: PKGBUILDs for `aios-base`, `aios-cli` and `aios-sentinel`
- `installer/`: `aios-install` and its `lib/` (copied into the ISO), `gen-keys.sh`
- `iso/`: the archiso profile (UEFI, systemd-boot) and `build-profile.sh`
- `tests/bats/`: shell tests with fake `btrfs`, `mount`, `umount`, `findmnt` and installer tools
- `tests/e2e/`: the QEMU end-to-end harness (pytest)

## Packages

- `aios-cli`: the `aios` binary, installed to `/usr/bin/aios`
- `aios-base`: hardening config, initrd hook and units, boot health check, and the default
  manifest under `/usr/share/aios/defaults/manifest/`
- `aios-sentinel`: `sentineld`, its service and the `sentinel` command

`make repo` builds them into `build/repo/`, with the database `aios-local.db.tar.gz`.

## License

AIOS is licensed under the GNU General Public License v3.0 or later. See `LICENSE`.
