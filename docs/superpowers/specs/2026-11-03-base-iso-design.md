# AIOS Sub-project 1 — Base ISO Design

Date: 2026-11-03
Status: Sections 1–2 approved section by section during brainstorming. Sections 3–11 were written by Claude under the user's `/goal` delegation ("finish this project") using the recommended defaults.
Parent: `2026-11-03-aios-vision.md`

## 1. Goal

A bootable Arch-based ISO that installs AIOS onto a disk, giving a hardened host with NixOS-style guarantees:

1. **Generations:** the system (`/usr` + `/etc`) exists only as numbered, read-only btrfs snapshots.
2. **Impermanence:** every boot starts from an empty root. Only declared state survives.
3. **One way to change the system:** edit `manifest.toml`, review `aios plan`, run `aios apply`. That builds a new generation without touching the running system.
4. **Rollback:** any older generation is bootable. A generation that fails its health check falls back automatically.
5. **Hardened by default:** Secure Boot with own keys, signed UKIs, LUKS2 + TPM2, kernel hardening, deny-inbound firewall, USBGuard.

**Success criteria (v0.1):**

- `make check` (Rust + shell unit tests, unit verification) passes without root.
- `make iso` builds the ISO. It needs root and is run by the developer.
- `make e2e` installs unattended into a QEMU VM (OVMF Secure Boot firmware + swtpm), boots gen-1 over the serial console, and asserts:
  - (a) Files written at runtime to `/etc/aios-e2e`, `/var/tmp/aios-e2e` and `/root/aios-e2e` are gone after reboot. Writing to `/usr` fails with EROFS.
  - (b) Files in `/persist` and `/home/<user>` survive reboot.
  - (c) `aios plan` reports "no changes" on a fresh install.
  - (d) After adding a package (`tree`) to the manifest, `aios apply --yes` + reboot boots gen-2, where `tree` exists.
  - (e) `aios rollback 1` + reboot boots gen-1, where `tree` does not exist.
  - (f) A gen-3 built with the test-only cmdline flag `aios.test.fail_health=1` fails its health check. After 3 boots the machine is back on the previous good gen.
  - (g) `~/.ssh/authorized_keys` starts out as a read-only bind. The test user then replaces it with a symlink to `/etc/nftables.conf` and reboots. Afterwards `findmnt /etc/nftables.conf` shows no bind and nftables loads. The bind's mount unit has failed, because systemd refuses the path (`not canonical` in the journal), and `~/.ssh/authorized_keys2` is still a read-only bind. This guards the §4.4 symlink-redirect limit.

**Out of scope:** Sentinel, Cockpit, agent runtime, ops engine (sub-projects 2–5). Graphical installer. Offline install. Desktop environment beyond a TTY (see §8).

## 2. Disk layout

```
GPT
├─ p1  ESP, FAT32, 2 GiB, mounted at /efi (noauto, x-systemd.automount, umask=0077)
│      /EFI/systemd/systemd-bootx64.efi        (signed)
│      /EFI/BOOT/BOOTX64.EFI                   (signed copy)
│      /EFI/Linux/aios-gen-0007-cachyos+3.efi  (signed UKI, boot counter)
│      /EFI/Linux/aios-gen-0007-lts+3.efi
│      /loader/loader.conf
└─ p2  LUKS2 ("aios") → btrfs, label "aios", mount option compress=zstd
       @gens/NNNN       one per generation (read-only): usr.erofs, usr.verity, generation.toml
       @gens/.NNNN.tmp  the image an apply is building
       @root-live       this boot's root (a copy of the image's root skeleton, made at boot)
       @etc-live        this boot's /etc (a copy of the image's /etc, made at boot)
       @usr-cand, @etc-cand, @root-cand   transient, exist only during apply/bootstrap
       @persist         declared persistent state
       @home            persistent home
       @log             /var/log (journal, pacman.log)
```

- **Generations are verified images** (verified boot spec 2026-12-18 §4, code scanning alert
  #59). `usr.erofs` is an EROFS image (zstd) of the generation's `/usr`, `usr.verity` its
  dm-verity hash tree. Nothing in `@gens` is trusted as stored: the root hash is only on the
  signed UKI cmdline (`aios.usrhash=`). The image holds everything a boot needs: `/usr` with
  the pacman database, the generation's `/etc` at `/usr/lib/aios/generation/etc` (mode 0700:
  it holds `shadow`) and the root skeleton at `/usr/lib/aios/skeleton` (from `aios-base`).
  `generation.toml` next to the image is a copy of the generation's metadata for `aios gen
  list`, display only.
- **Root skeleton** (`installer/lib/skeleton.sh`'s `skeleton_entries`, the one list; `aios-base`
  builds it into `/usr/lib/aios/skeleton`):
  - Top-level dirs: `usr etc persist home efi proc sys dev run tmp var var/log var/lib var/cache var/tmp root`.
  - Arch merged-usr symlinks: `bin → usr/bin`, `sbin → usr/bin`, `lib → usr/lib`, `lib64 → usr/lib`.
  - `var/lib/pacman → ../../usr/lib/pacman`.
- **pacman DB lives inside /usr:** the `var/lib/pacman` symlink in every assembled root, plus `DBPath = /usr/lib/pacman/` in `pacman.conf`. Packages and their DB are therefore always in the same image, and tools that hardcode `/var/lib/pacman` keep working. `CacheDir` is `/var/cache/pacman/pkg/` (persisted). `LogFile` is `/var/log/pacman.log`.
- **Generation number:** a zero-padded 4-digit integer, so lexical sort equals numeric sort. Next N = max(existing `@gens/NNNN`, complete or not) + 1. Gen-1 is created by the installer.
- **Generation metadata** lives at `/etc/aios/generation.toml` in each generation's `/etc`:

```toml
id = 7
parent = 6                          # 0 for gen-1
created = "2026-11-03T21:14:05Z"    # RFC 3339, UTC
manifest_commit = "3f9c2a1"         # git commit of the manifest repo at apply time
kernels = ["linux-cachyos 7.3.0-4", "linux-cachyos-lts 6.18.55-2"]
package_set_sha256 = "…"            # sha256 of sorted `pacman -Qq` output
```

## 3. Boot flow

1. UEFI Secure Boot verifies signed systemd-boot, which verifies the signed UKI.
2. **Entry selection:**
   - systemd-boot auto-discovers the UKIs in `/EFI/Linux`.
   - `loader.conf` has `default aios-gen-*-cachyos*`. systemd-boot sorts matching entries so the highest version comes first, which means the newest gen boots by default.
   - Boot counting comes from the `+3` filename suffix. Entries whose counter has reached 0 are sorted last as "bad".
   - `aios rollback N` overrides the default via the `LoaderEntryDefault` EFI variable (`bootctl set-default`). `aios apply` clears that override (`bootctl set-default ""`) so the newest gen wins again.
   - **Fallback after a rollback:** after `aios rollback N` and then an apply, a new generation that fails falls back to the newest blessed generation, not to N. The apply cleared the override, so systemd-boot takes the entries newest first and skips the bad one, whatever N was. Example: gen-2 is blessed, `aios rollback 1`, then gen-3 is applied (built from the booted gen-1) and fails: the machine comes back on gen-2, not gen-1. To return to N, run `aios rollback N` again.
   - The fallback behavior is validated by e2e (f), which runs right after that example's rollback.
3. The UKI cmdline (baked in and signed) is:
   `rd.luks.name=<LUKS-UUID>=aios root=/dev/mapper/aios rootflags=subvol=@root-live,compress=zstd rw mount.usr=/dev/mapper/aios-usr mount.usrfstype=erofs mount.usrflags=ro,x-systemd.device-timeout=0 aios.gen=NNNN <hardening cmdline §5.3> <manifest kernel.extra_cmdline> aios.usrhash=<root hash>`
   - `aios.usrhash=` is apply's addition at UKI build time: the rendered `/etc/kernel/cmdline` can't carry it, as it sits inside the hashed image. AIOS's own key rather than systemd's `usrhash=`, which systemd-veritysetup-generator would act on.
   - `x-systemd.device-timeout=0`: systemd-cryptsetup-generator gives only `/dev/mapper/aios` an endless device timeout. Without it, `sysusr-usr.mount` would give up on `/dev/mapper/aios-usr` 90 s into the boot while the passphrase or TPM2 PIN is still being typed.
4. The initrd is mkinitcpio, systemd-based: `HOOKS=(base systemd autodetect microcode modconf kms keyboard sd-vconsole block sd-encrypt filesystems aios)`.
5. `systemd-cryptsetup@aios` unlocks LUKS: TPM2 + PIN, or passphrase, or recovery key.
6. `aios-root.service` runs in the initrd (`After=cryptsetup.target`, `Before=sysroot.mount sysusr-usr.mount`, `DefaultDependencies=no`; the hook links it into both mounts' `.requires/`) and executes `/usr/lib/aios/initrd/aios-root.sh`:
   - Parses `aios.gen=` from `/proc/cmdline`. If it's absent, or any `aios.gen=` value isn't a 4-digit generation (empty and `0000` included, even next to a valid one), it fails with "aios: no generation on cmdline". Conflicting values fail too.
   - Parses `aios.usrhash=` under the same rules: 64 lowercase hex digits, all values agreeing, else "aios: no aios.usrhash on cmdline" or "conflicting aios.usrhash= values on cmdline".
   - Mounts the btrfs top level (`subvolid=5,compress=zstd`) at `/run/aios/top`. `compress=zstd` is required: this rw mount's options reach btrfs's internal reconfigure, which keeps the compress flag but takes the type from this mount. Without it the filesystem shows an empty `compress=`, and systemd-shutdown's read-only remount of `/` and `/etc` fails with EINVAL.
   - Checks the image: `@gens`, `@gens/NNNN`, `usr.erofs` and `usr.verity` must not be symlinks (even dangling ones), and the two files must be regular files. Otherwise "aios: generation N missing — pick another boot entry", after a line naming the problem.
   - Opens verity: `veritysetup open @gens/NNNN/usr.erofs aios-usr @gens/NNNN/usr.verity <hash>` (cryptsetup attaches read-only loop devices). A wrong hash fails here; a block that doesn't match its hash reads as EIO later. Then mounts `/dev/mapper/aios-usr` (erofs, ro) at `/run/aios/usr`. Either failing stops the boot with "aios: generation N does not verify — pick another boot entry".
   - If the image has no `/usr/lib/aios/generation/etc` or `/usr/lib/aios/skeleton`, it fails with "aios: generation N has no /usr/<dir> — pick another boot entry". All of these checks come before anything is deleted.
   - Deletes `@root-live` and `@etc-live` if present, plus stale `@usr-cand`, `@etc-cand` and `@root-cand` left by a power loss mid-apply.
     - A symlink there, even a dangling one, is left alone ("aios: <name> is a symlink, not a subvolume"): btrfs resolves the path, so deleting through the link would delete its target.
     - Nothing asks `btrfs subvolume show`: it looks up the path of every subvolume on the disk and fails for all of them once a user has one in a home whose path is longer than about 4 KB. Whatever `delete` refuses, a plain directory too, is set aside as below. `aios apply` and `aios gc` go by the inode number (256) for the same reason.
     - Deletion is `btrfs subvolume delete --recursive`, which also removes nested subvolumes (systemd creates `/var/lib/machines` and `/var/lib/portables` as subvolumes). Subvolume names are never parsed.
     - A delete that fails does not stop the boot. Any user can make it fail, for every generation, by leaving a read-only subvolume with another one inside it, or a path longer than `PATH_MAX`, in `/var/tmp`. The script renames the old root to the first free `@stale-N` and goes on. (It tries the delete first: on a full disk btrfs still deletes when it no longer renames.) If any `@stale-N` exists it creates `/run/aios/stale-roots`, which starts `aios-clean-roots.service` once the system is up: it makes every nested subvolume writable, deletes the old root, and what btrfs still refuses it removes file by file. Tried in a VM with read-only, received, too deep and oddly named subvolumes.
   - Creates `@etc-live` and `@root-live` as new subvolumes and fills them from the verified image with coreutils `cp -a -T` (installed in the initrd as `/usr/lib/aios/initrd/cp`, so busybox's applet, which drops xattrs, can't stand in): `/run/aios/usr/lib/aios/generation/etc` and `/run/aios/usr/lib/aios/skeleton`.
   - Makes `/var/tmp` a nested subvolume (best effort, S5 §3.4).
   - **Nothing on the disk stops the boot once the image is verified.** Any user can fill the disk or leave something there, and that would stop every boot entry alike. If `@root-live` or `@etc-live` cannot be made and filled (no space, a leftover that can be neither deleted nor renamed, something else at the name), this boot runs from memory: the script mounts tmpfs at `/sysroot`, `/sysroot/etc` and `/sysroot/var/tmp` and fills them from the same verified image. systemd takes the mounts it finds there for `sysroot.mount` and `sysroot-etc.mount`. `/run/aios/root-in-memory` tells the health check, which then accepts an `/etc` that is the tmpfs `aios-etc`, and `/run/motd.d/50-aios-memory` tells whoever logs in on a console to delete files and restart. Only a failure in memory too stops the boot.
   - Unmounts `/run/aios/usr` (lazily if that fails), then the top level, always with `umount -l`: the loop devices keep files in `@gens` open. `/run` survives switch-root, so nothing may stay mounted there.

   If the unit fails, `sysroot.mount` and `initrd-root-fs.target` fail, and `emergency.target` starts. The initrd's root account is locked, so no emergency shell opens and the boot stops there. Recovery is choosing another boot entry or booting the ISO (with Secure Boot disabled once the own keys are enrolled, §11 item 15).
7. `sysroot.mount` mounts `@root-live`. The systemd fstab-generator mounts `/dev/mapper/aios-usr` (erofs, ro) at `/sysusr/usr` and `/sysroot/usr` from `mount.usr=`.
8. `sysroot-etc.mount` (initrd unit, `After=sysroot.mount`) mounts `@etc-live` at `/sysroot/etc`. The mount is Required: the hook links it into `initrd-fs.target.requires/`, so a failed mount fails `initrd-fs.target` and the boot stops (as in step 6) rather than continuing with the root skeleton's empty `/etc`.
9. switch-root. Real systemd mounts the rest from `/etc/fstab`, which `aios apply` generates:
   - `/persist`, `/home`, `/var/log` as subvolumes, `nosuid,nodev`: a setuid-root program or a device node left there once would give root back after every reboot. The binds below have both options too. A container's own root file system is a mount of its own, so setuid programs in containers still work.
   - `/efi` with `noauto,x-systemd.automount,umask=0077`.
   - A bind mount `/persist<path> → <path>` for every declared persistent directory (`bind,nosuid,nodev,x-systemd.requires-mounts-for=/persist`).
   - Read-only bind mounts for managed home paths (§4.4).
10. Declared persistent **files** become symlinks via `tmpfiles.d` (`L+ <path> - - - - /persist<path>`). Bind-mounting files is fragile. `tmpfiles.d/zz-aios-pkgdirs.conf` recreates the directories and symlinks that packages own outside `/usr` and `/etc` (§4.3 step 5).
11. `aios-health.service` (`Type=oneshot`, `RequiredBy=boot-complete.target`, `Before=boot-complete.target`) runs `/usr/lib/aios/aios-health.sh`, which checks:
    - `/usr` is erofs, read-only, from `/dev/mapper/aios-usr`, and that device is a dm-verity target whose root digest (`dmsetup table aios-usr`, field 12) is the cmdline's `aios.usrhash=` (parsed under the initrd's rules).
    - `/etc` is mounted from `@etc-live`, or is the tmpfs the initrd made in a boot from memory (step 6).
    - Both are read with `findmnt -fno <column> -M`, which matches the exact mount point and takes its first mount, so a mount stacked on top can't break the match.
    - `/persist`, `/home` and `/var/log` are mounted.
    - The `/etc/aios/generation.toml` id equals `aios.gen`.
    - `aios.test.fail_health=1` is absent from the cmdline. This test-only flag forces failure.

    On success `systemd-bless-boot.service` removes the counter. On failure the entry stays counted, and after 3 tries systemd-boot boots the next entry.

**Effect:** any runtime write outside `/persist`, `/home` and `/var/log` disappears at reboot. That covers `/etc/systemd`, `/etc/ld.so.preload`, cron, `/root`, `/var/tmp` and `/var/lib/*` (except declared paths). `/usr` is read-only, and what a boot runs (its `/usr`, `/etc` and root skeleton) comes from the verified image: root writing to `@gens` on disk changes nothing a later boot runs, short of a UKI signed with the locked keys (verified boot spec 2026-12-18 §3, §4).

The same goes for what packages install outside `/usr`, `/etc` and the persistent trees: the root is a fresh copy of the skeleton, not the candidate root pacman wrote into. Directories and symlinks there (`/opt`, `/mnt`, `/srv/http`, `/var/empty`, `/var/spool/mail`, `/var/mail`, ...) come back at every boot through `zz-aios-pkgdirs.conf`. A package's regular file there can't, so `aios apply` prints a note about each one when it installs it.

## 4. Manifest and the `aios` CLI

### 4.1 Manifest location and format

- The manifest repo lives at `/persist/aios/config/`, a git repo.
- `manifest.toml` is the single entry point. File contents referenced by the manifest live under `files/` and `home/`.
- Secrets never live in the repo. They go in `/persist/aios/secrets/` (root, 0700). Example: `passwd/<user>` holds one yescrypt hash line.

```toml
[system]
hostname = "nightcity"
timezone = "Asia/Jerusalem"
locale   = "en_US.UTF-8"
keymap   = "us"

[kernel]
default   = "linux-cachyos"
fallback  = "linux-cachyos-lts"     # optional
lockdown  = "integrity"             # "integrity" | "none"  (§5.4)
extra_cmdline = []                  # appended after the AIOS hardening cmdline

[packages]
# Explicit package set. AIOS always adds its core set (§4.6).
install = ["base", "linux-firmware", "intel-ucode", "networkmanager", "flatpak", "zsh", "git", "neovim"]

[services]
enable  = ["NetworkManager", "systemd-resolved", "nftables", "usbguard", "fwupd-refresh.timer", "apparmor"]
disable = []
mask    = []

[files]
# Only paths under /etc are allowed. mode defaults to "0644", owner/group to "root".
# A `symlink` value instead of `source` creates a symlink.
"/etc/nftables.conf" = { source = "files/nftables.conf", mode = "0600" }
"/etc/pacman.d/hooks/90-mkinitcpio-install.hook" = { symlink = "/dev/null" }
"/etc/pacman.d/hooks/zz-sbctl.hook"              = { symlink = "/dev/null" }

[persist]
directories = [
  "/var/lib/NetworkManager", "/etc/NetworkManager/system-connections",
  "/var/lib/bluetooth", "/var/lib/flatpak", "/var/lib/systemd",
  "/var/lib/sbctl", "/var/lib/fwupd", "/var/lib/usbguard",
  "/var/lib/containers", "/var/cache/pacman/pkg",
]
files = []

[users.eli]
uid    = 1000
groups = ["wheel", "video", "audio"]   # no `input` (code scanning alert #90): logind gives the session its devices
shell  = "/usr/bin/zsh"

[users.eli.home]
# Read-only bind mounts into /home/eli. Sources are relative to the manifest repo.
# A trailing "/" marks a directory. This is the default set (§4.4).
".zshrc"                         = "home/eli/zshrc"
".zshenv"                        = "home/eli/zshenv"
".zprofile"                      = "home/eli/zprofile"
".zlogin"                        = "home/eli/zlogin"
".zlogout"                       = "home/eli/zlogout"
".profile"                       = "home/eli/profile"
".bashrc"                        = "home/eli/bashrc"
".bash_profile"                  = "home/eli/bash_profile"
".bash_logout"                   = "home/eli/bash_logout"
".ssh/authorized_keys"           = "home/eli/authorized_keys"
".ssh/authorized_keys2"          = "home/eli/authorized_keys2"
".ssh/rc"                        = "home/eli/ssh-rc"
".config/autostart/"             = "home/eli/autostart/"
".config/systemd/user/"          = "home/eli/systemd-user/"
".config/systemd/user.control/"  = "home/eli/systemd-user-control/"
".local/share/systemd/user/"     = "home/eli/local-share-systemd-user/"
".config/systemd/user-generators/"       = "home/eli/systemd-user-generators/"
".local/share/systemd/user-generators/"  = "home/eli/local-share-systemd-user-generators/"
".config/environment.d/"         = "home/eli/environment.d/"
".config/systemd/user.conf"      = "home/eli/systemd-user.conf"
".config/systemd/user.conf.d/"   = "home/eli/systemd-user.conf.d/"
".local/bin/"                    = "home/eli/bin/"
".local/share/dbus-1/services/"  = "home/eli/local-share-dbus-services/"
```

**Validation:** `aios plan` and `aios apply` refuse to run, citing `manifest.toml:line:col`, if any of these hold:
- Unknown keys anywhere.
- `[files]` paths outside `/etc`, or an entry with both or neither of `source`/`symlink`.
- `mode` that isn't 3–4 octal digits.
- Persist paths that aren't absolute, contain `..`, overlap each other, or sit under `/usr`, `/persist` or `/home`.
- Persist paths equal to, under or above an `/etc` path that decides logins, privileges, code run as root or what is trusted (code scanning alert #111): `/etc/pam.d`, `/etc/security`, `/etc/sudoers(.d)`, `/etc/sudo.conf`, `/etc/doas.conf`, `/etc/polkit-1`, `/etc/ssh`, `/etc/login.defs`, `/etc/securetty`, `/etc/shells`, `/etc/nsswitch.conf`, `/etc/sddm.conf(.d)`; `/etc/systemd`, `/etc/environment(.d)`, `/etc/profile(.d)`, `/etc/bash.bashrc`, `/etc/bash.bash_logout`, `/etc/zsh`, `/etc/xdg`, `/etc/X11`, `/etc/dbus-1`, `/etc/udev`, `/etc/binfmt.d`, `/etc/sysusers.d`, `/etc/tmpfiles.d`, `/etc/modprobe.d`, `/etc/modules-load.d`, `/etc/sysctl.conf`, `/etc/sysctl.d`, the cron files, `/etc/NetworkManager/dispatcher.d`, `/etc/ld.so.*`; `/etc/crypttab`, mkinitcpio's configuration, `/etc/pacman.conf`, `/etc/pacman.d`, `/etc/ca-certificates`, `/etc/ssl`, `/etc/pki`; `/etc/apparmor(.d)`, `/etc/nftables.conf`, `/etc/usbguard`. A persist path is bound from `/persist`, which runtime root can write, over the verified generation at every boot, so it would let root change any of these for good without the manifest or the signed image. (`/etc/NetworkManager/system-connections` stays allowed; `/etc/NetworkManager` itself does not, since it holds `dispatcher.d`.)
- Persist paths that equal `/etc`; equal, contain or sit under a file aios generates, `/etc/aios` or a `[files]` path; or equal or sit under `/efi`, `/proc`, `/sys`, `/dev`, `/run`, `/tmp` or `/var/log`.
- Persist paths or home-managed paths containing whitespace, a control character, `%`, `\`, `"` or `'`.
- A home-managed path that's absolute or has an empty, `.` or `..` component, or two of a user's paths that differ only by the trailing `/`.
- A missing source file, or a directory/file kind mismatch.
- No `[files]` `/etc/pacman.conf` with a source, or one (or a file it includes) that accepts an unsigned package, includes a file it may not, sets `XferCommand`, or sets `GPGDir`, `HookDir`, `RootDir` or `DBPath` to another path than AIOS uses (2026-12-18 spec §2.4).
- No `[files]` `/etc/mkinitcpio.conf` with a source (a symlink is refused too), or one that holds anything but settings (code scanning alert #92). mkinitcpio sources the file as shell in the build (§4.3 step 8), while the signing keys are unlocked, and runtime root can edit the manifest, so a command there would run as root in a later apply, after the attacker left. Each line must be blank, a `#` comment, or one assignment to `MODULES`, `BINARIES`, `FILES`, `HOOKS`, `COMPRESSION`, `COMPRESSION_OPTIONS` or `MODULES_DECOMPRESS`: `NAME=(word ...)` (closed on its line) or `NAME=word`, `NAME="words"`, `NAME='words'`, followed by nothing but blanks and a comment. A word holds only ASCII letters, digits and `_-./:+,=@` (between quotes also blanks): no `$`, backtick, `\`, `;`, `&`, `|`, `<`, `>`, parentheses, nested quotes, `*?[`, `~`, `{`, `!` or `#`. `COMPRESSION` and `MODULES_DECOMPRESS` take one value, not a list. mkinitcpio runs `COMPRESSION` as a command, so it must be empty or one of `cat gzip bzip2 lzma xz lzop lz4 zstd`; it sources each hook it finds by name, so every `HOOKS` word must be a hook name (`[A-Za-z0-9_-]`, not starting with `-`), never a path; and it passes `COMPRESSION_OPTIONS` to the compressor, where an output flag or a file name would write or read any file in the candidate as root after the image is hashed, so each word must be a level (`-N`), a thread count (`-TN`, `--threads=N`), `--long[=N]`, `--fast[=N]`, `--best`, `--ultra`, `--check=crc32|crc64|sha256|none`, `-q`, `-l` or `-e`. What the three remaining lists name goes into the initramfs, which runs before the root is unlocked, with the TPM able to unseal it (code scanning alert #107), so only the packages' files in the verified `/usr` may: every `FILES` word is a path under `/usr/` (no `.`, `..` or empty component), every `BINARIES` word a command name (no `/`) or such a path, and every `MODULES` word a module name (`[A-Za-z0-9_-]`), never a path `modinfo` would take as the module's file. Each problem names its line in the file.
- A `[files]` file under `/etc/modprobe.d` with an `install` or `remove` command (a continued line counts as one), a symlink there, or `/etc/modprobe.d` itself as an entry (code scanning alert #107). The `modconf` hook copies the directory into the initramfs, and kmod runs those commands' shell lines as root when it loads or unloads the module; `options`, `blacklist`, `alias` and `softdep` are data. Each problem names its line in the file.
- A `[files]` entry at or below a path whose content a program the build runs executes or loads as code, or a `[files]` symlink at a directory above one, which decides where it leads (code scanning alert #92): apply runs no code the manifest supplies. A symlink to `/dev/null` reads as an empty file, which is how a package's file is masked (the default manifest masks three pacman hooks so), and is allowed anywhere. The paths, compared component by component: `/etc/mkinitcpio.conf.d` (mkinitcpio appends its `*.conf` to `mkinitcpio.conf` and sources the result), `/etc/mkinitcpio.d` (presets, sourced by mkinitcpio and its pacman hook), `/etc/initcpio` (hook scripts sourced ahead of mkinitcpio's own, and post hooks it runs), `/etc/vconsole.conf` and `/etc/locale.conf` (sourced by mkinitcpio's `keymap`, `consolefont` and `sd-vconsole` hooks; aios renders both from `[system]`), `/etc/ld.so.preload`, `/etc/ld.so.cache`, `/etc/ld.so.conf` and `/etc/ld.so.conf.d` (which libraries the dynamic loader maps into every program the build runs; glibc's pacman hook runs `ldconfig`), `/etc/pacman.d/hooks` (pacman runs each hook's `Exec` as root), `/etc/pacman.d/gnupg` (gpg's `gpg.conf` can name programs it runs; apply's keyring step deletes the directory, but bootstrap's package step comes first), `/etc/kernel` (aios writes the UKI's cmdline there, and a symlink in its place would decide where it is written and read; kernel-install's plugins and `uki.conf` live there too), `/etc/tmpfiles.d` (systemd's pacman hook runs `systemd-tmpfiles --create` in the chroot, which writes, copies and links files anywhere, over the programs the build runs next too), `/etc/systemd/ukify.conf` (ukify reads it with the PCR key bound; it can add an initrd, a stub or a signing key to the UKI apply signs), `/etc/ssl/openssl.cnf` (OpenSSL loads the providers and engines it names into pacman, ukify and systemd-measure), `/etc/pkcs11` (p11-kit modules, loaded by the `trust extract` of the ca-certificates pacman hook) and `/etc/dkms` (dkms sources its `framework.conf` when its pacman hook builds modules). Everything else in `/etc` is ordinary configuration, which the plan lists before apply asks.
- A duplicate UID, or a UID outside 1000–59999.
- A user with no `secrets/passwd/<user>`.
- `kernel.default` not in the known kernel set (`linux-cachyos`, `linux-cachyos-lts`, `linux`, `linux-lts`).
- `timezone` not present under `/usr/share/zoneinfo`.
- A shell that isn't absolute or contains `:`, whitespace or a control character.
- `locale` outside `[A-Za-z0-9_.@-]+`, or `keymap` outside `[A-Za-z0-9_.-]+`.
- An `extra_cmdline` entry that isn't a single word (empty, whitespace, control character or `"`), or that isn't on the list of allowed kernel parameters in aios-manifest's `extra_cmdline.rs` (code scanning alert #114): console, display, power and platform settings by full name, and `<module>.<parameter>` for named hardware drivers. Everything else is refused, because systemd, PID 1's arguments and environment (`--`, unknown words) and `sysctl.*` all read the command line too. The installer keeps the same lists; `tests/cmdline-corpus.txt` checks both.

### 4.2 Commands

| Command | Behavior |
|---|---|
| `aios plan` | Validate the manifest. Compare it with the booted generation and print a diff: packages added/removed (against `pacman -Qqe`), files changed (sha256 of the manifest source vs the booted generation's `/etc`, read from its verified image at `/usr/lib/aios/generation/etc`; nothing is mounted), services, users, persist entries, home-managed entries, cmdline. Prints "no changes" and exits 0 when clean. Like `generation.toml`, `tmpfiles.d/zz-aios-pkgdirs.conf` is never compared: its content follows the installed packages, which only an apply's candidate holds (§4.3 step 5). The package changes plan does show are what changes it |
| `aios apply [--yes] [--upgrade]` | Show the plan and ask for confirmation unless `--yes`. Build gen N+1 (§4.3). This is also a full system upgrade (`-Syu`), because Arch doesn't support partial upgrades. Never modifies the running system except the ESP and the manifest repo commit. Prints "reboot to activate gen-N+1". When the plan shows no changes, it exits 0 without building. With `--upgrade` it builds anyway, printing `upgrading: no manifest changes` first: a full `pacman -Syu` with the same manifest. Before building it asks for the signing passphrase (from the terminal with echo off, or the next line of stdin when that is no terminal) and unlocks the keystore into a tmpfs in its private mount namespace (`2026-12-18-verified-boot-chain-design.md` §3); a wrong passphrase stops it before anything is mounted |
| `aios status` | Show booted gen, default gen and gens that failed to boot. Show runtime drift, which a reboot will discard: entries of `/etc` (directories and `/etc` itself included) that were added, removed or changed compared with the booted generation's `/etc` in its verified image (`/usr/lib/aios/generation/etc`, read with nothing mounted), with what changed: type, mode, owner (uid:gid), a symlink's target, a device node's number, a file's size or, at equal sizes, its bytes (xattrs, ACLs and hard links are not compared). A file is read through one descriptor opened with `O_NOFOLLOW \| O_NONBLOCK` and checked with `fstat` to be a regular file; FIFOs, sockets and devices are never opened. Files over 16 MiB are compared by size only (equal sizes get a note). An entry that can't be compared gets a note, and then no drift reads `none found in what could be compared`, not `none`. Control characters in printed paths are escaped |
| `aios gen list` | List generations (complete `@gens/NNNN`): id, created, manifest commit, kernels, boot state (booted / default / bad). The metadata comes from `@gens/NNNN/generation.toml`, for display only: read only when it is a regular file of at most 64 KiB, opened without following a symlink; anything else shows as `?` |
| `aios rollback <N> [--force]` | `bootctl set-default aios-gen-NNNN-cachyos.efi` (with the counter suffix stripped from the match). Next reboot boots N, until the next `aios apply` clears the override: if that new generation then fails its health check, the fallback is the newest blessed generation, not N (§3 step 2). Refuses when N's main UKI is marked bad (no boot tries left) unless `--force`, and when N isn't a complete generation: `@gens/NNNN` missing, a symlink (or `@gens` one), not a subvolume itself (no subvolume root inode), or without `usr.erofs` and `usr.verity` as regular files ("gen-NNNN is not installed: <problem>"), checked with the top level mounted read-only. No generation is touched. Verity checks the image itself at boot (§3 step 6) |
| `aios gc [--keep K]` | Delete old generations, default K = 5. Never deletes the booted gen, the default/rollback target or gen-1. Refuses (`cannot determine the booted generation; refusing to garbage-collect`) when the cmdline names no booted gen, and fails when `LoaderEntryDefault` exists but can't be read or decoded (a missing or empty one, or one naming no aios UKI, means no aios override). Removes `@gens/NNNN` and the gen's UKIs: the UKIs first, then an fsync of `EFI/Linux`, then the generation (`btrfs subvolume delete --recursive`), then `btrfs filesystem sync`. Also removes every unbootable gen except the booted one, whatever the policy keeps: an incomplete `@gens/NNNN` (one `check_gen` rejects), a complete one without a main UKI on the ESP, and UKIs whose generation isn't complete; a UKI of one never counts as the newest good gen. A symlink or non-subvolume at a generation's name (or a symlinked `@gens`) makes gc fail rather than follow it. Last, it deletes every in-flight image `@gens/.NNNN.tmp` (its exclusive lock means no apply is running); the gc that apply runs for ESP space (§4.3 step 10) never touches them |
| `aios passwd <user>` | Prompt twice for a password. Write a yescrypt hash (via `mkpasswd -m yescrypt` or the `crypt` API) to `secrets/passwd/<user>`. Takes effect from the next `aios apply` |
| `aios secureboot enroll` | If `sbctl status` reports Secure Boot already enabled, print "Secure Boot is already enabled" and exit 0. If it reports Setup Mode, ask for the signing passphrase, unlock the keystore, bind its sbctl keys over `/var/lib/sbctl` and run `sbctl enroll-keys --microsoft`. Otherwise print how to enter Setup Mode in firmware. Exits non-zero if not enrolled |
| `aios tpm enroll` | Requires Secure Boot enabled and out of Setup Mode (`sbctl status`), and a canonical LUKS UUID in `rd.luks.name=`. Then asks for the signing passphrase and unlocks the keystore, and runs `systemd-cryptenroll --tpm2-device=auto --tpm2-with-pin=yes --tpm2-pcrs=7 --tpm2-public-key=<the keystore's PCR public key> --tpm2-public-key-pcrs=11 --wipe-slot=tpm2 /dev/disk/by-uuid/<LUKS-UUID>` on the terminal, where it prompts for the passphrase and the PIN. Before that it refuses a PCR public key that is not RSA 3072 or more (exponent 65537) or EC P-384, such as an older install's RSA 2048 key (the message says to reinstall), and a TPM that cannot load the key, which `TPM2_TestParms` on `/dev/tpmrm0` tells (code scanning alert #88; verified boot spec 2026-12-18 §3.4). The TPM then unseals only for a UKI that Secure Boot accepts and that carries our PCR 11 signature, which covers the initrd phase only. A re-run replaces the TPM2 slot (systemd enrolls the new slot first and never wipes it). Passphrase and recovery slots are kept |
| `aios keys seal --from <dir> --store <file>` / `aios keys passwd` | `seal` (installer only): seal `<dir>` (holding `sbctl/` and `pcr/`) into a new keystore, the signing passphrase on stdin. `passwd`: change the signing passphrase (`cryptsetup luksChangeKey`) |
| `aios bootstrap --target <top> --esp <esp> --manifest <path> --luks-uuid <uuid> --keys <dir>` | Installer-only. `<dir>` holds the unlocked keys (`sbctl/`, `pcr/`). Builds gen-1 inside an already created btrfs top level mounted at `<top>`. Same steps as apply, except that step 2 creates three empty candidates, step 4 uses `pacstrap` and is followed by the keyring step, and step 11 leaves the boot default alone. Loads the manifest file `<path>` (any file name); its directory is the manifest repo. A bare file name without a directory is refused |

`aios` sets its umask to `022` at startup, so nothing it creates (the candidate tree, directories under `/persist`, `/etc` files) inherits a looser umask from its caller. All mutating commands require root (run via `run0`). They take an exclusive `flock` on `/run/aios.lock`, and each step logs to stderr and the journal (`SYSLOG_IDENTIFIER=aios`). Every command that mounts the top level (`apply`, `bootstrap`, `gc`, `rollback`, and the read-only `plan`, `status` and `gen list`) first moves into a private mount namespace (`unshare(CLONE_NEWNS)`, then `/` made a recursive slave): what it mounts never appears in the host's namespace and goes away with the process, even if it is killed, while host mounts such as the `/efi` automount still propagate in. If that fails, the command aborts. The read-only commands take a shared lock, so several can run at once. Each mounts the top level read-only at its own `/run/aios/ro.<pid>` and removes the directory again, even if it fails. If the directory can't be removed once unmounted (`EBUSY`, say), that is a warning (`aios: warning: cannot remove …`), and the command's outcome stands. A SIGKILL can leave the empty directory behind, but never the mount.

### 4.3 Apply algorithm

Each step aborts on failure (or panic). Abort unmounts and deletes the candidate subvolumes and candidate root, and the in-flight image `@gens/.NNNN.tmp` (or, after finalize renamed it, the uncommitted `@gens/NNNN`), releases the lock and exits non-zero naming the step. The booted generation is never modified. Nothing is deleted before step 2 starts, so a bootstrap that refuses its target (it already holds generations) leaves that target alone. If the candidate tree won't unmount, its subvolumes are kept and the next boot deletes them.

1. Acquire the lock and enter the private mount namespace (§4.2). Load the manifest: check ownership (the manifest repo, every file and directory in its work tree (symlinks aside: validation refuses a source that resolves outside the repo), its `.git` and `.git/config` (where present) and the secrets directory must be owned by root and not group- or world-writable, so no other user can swap a source between validation and the build, which reads it again (code scanning alert #98); none of them may be a symlink, and `.git` may not be a `gitdir:` file; `.git/config` may set only what `git init` writes, and git finds nothing else to run under `.git` or in the work tree, see `commit-manifest`), then validate it. Between the ownership check and the load, apply and bootstrap fix the repo as one **manifest tree**: with an index of their own (`GIT_INDEX_FILE`, filled from `HEAD`), `git add -A`, `git write-tree`, and `git checkout-index --all` into a tmpfs at `/run/aios/manifest`, which only the private mount namespace has. The load, the validation, the plan shown and every source the build reads come from that checkout, and `commit-manifest` commits that same tree, so an edit made while apply waits for its answer or builds is neither built nor committed: it stays in the work tree for the next apply. The repo's index and refs don't change until `commit-manifest`. What git doesn't record (ignored files, empty directories) isn't there, so a source that `.gitignore` names fails validation. `aios plan` reads the work tree. `aios apply` then shows the plan and asks (§4.2). The build itself starts with these steps, in this order:
   - `mount-top`: mount the btrfs top level (`subvolid=5`) at `/run/aios/top` (bootstrap's target is mounted already) and pick N+1 (the highest `@gens/NNNN` name + 1, complete or not; a missing or symlinked `@gens` is an error). A bootstrap target that already holds generations is refused here, before anything runs on it. Then `mount --make-rprivate /run/aios/top`, so the candidate binds made from it don't join its peer group.
   - `validate`: the ownership check again, right before git runs as root, and the machine facts (LUKS and ESP UUIDs, the hardening cmdline) must render.
   - `commit-manifest`: commit the manifest tree (below) unless `HEAD` held it already: `git commit-tree -m "aios: manifest for gen-<N+1>" -p <HEAD> <tree>`, `git update-ref HEAD <commit> <HEAD>` and `git read-tree <commit>`. `HEAD` here is the commit it named when the tree was recorded; if it has moved since, the step fails rather than bury the newer commit. If the index can't be written (an editor holds `index.lock`), `HEAD` goes back and the step fails too: the old index would undo the commit at the user's next `git commit`. Record the commit (`git rev-parse --short`) as `manifest_commit`. git runs as root, so every git call gets the environment `GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1 GIT_CEILING_DIRECTORIES=<the repo's parent>` and the options `--attr-source=<the empty tree> -c core.attributesFile=/dev/null -c core.hooksPath=/dev/null -c core.fsmonitor=false -c commit.gpgsign=false` (`--attr-source` needs git ≥ 2.42; the empty tree is that of a SHA-1 repo, which `git init` makes). git then reads no system or global config, and never uses a repo above the manifest repo (without its `.git`, git fails). It reads no attributes from the work tree's `.gitattributes` or from a system or global attributes file. The only config left is the repo's `.git/config` and these options. Root ownership says nothing about that config: runtime root owns it as well, and could leave a `filter.<x>.clean` there (selected by `.git/info/attributes`) for the next apply's `git add` to run once the signing keys are unlocked (code scanning alert #93). So the ownership check also reads `.git/config`, without running git, and refuses any key but the four `git init` writes (`core.repositoryformatversion`, `core.filemode`, `core.bare`, `core.logallrefupdates`), each set to a plain word of letters and digits, naming the key it refuses; it accepts only a plain subset of git's config syntax (printable ASCII, whole-line comments, a header alone on its line, `key = word`), so git can't read a key from the file that the check did not see. It also refuses a `.git/config.worktree` or `.git/commondir` (more config, or config, objects and refs elsewhere), a non-empty `.git/info/attributes` (so git reads no attributes at all), and a `.git` of any kind anywhere in the work tree below the repo: git runs `git status` inside a nested repository (a gitlink) to see whether it is dirty, with that repository's own config and attributes. No filter, diff or merge driver, include, alias, hook, fsmonitor or signing program runs.
2. If something is still mounted at `/run/aios/cand` (`mountpoint -q`, left by a run that crashed outside a private namespace), `umount -R` it. Delete stale `@*-cand`: a symlink, or anything that isn't a directory with the subvolume root inode (256) and passes `btrfs subvolume show`, is an error. Apply also deletes every stale in-flight image `@gens/.NNNN.tmp` (a symlinked one is refused). Then each candidate is a new empty subvolume (`btrfs subvolume create`). Apply fills them from the **booted, verified** `/usr` (verified boot spec 2026-12-18 §4.2) with `cp -a -T`, after checking all three sources exist: `/usr` → `@usr-cand`, `/usr/lib/aios/generation/etc` → `@etc-cand` (not the live `/etc`, which runtime root can write), `/usr/lib/aios/skeleton` → `@root-cand`. Bootstrap leaves all three empty: with an empty database, pacman refuses to install `filesystem` and `pacman` over the skeleton's `bin`, `sbin`, `lib`, `lib64` and `var/lib/pacman` symlinks (`exists in filesystem`). Apply's database already owns those paths, so its upgrades over the skeleton are fine (pacman may turn the root's `var/lib/pacman` link into a directory; harmless, as `@root-cand` is discarded and every boot starts from the skeleton's link). A create whose destination exists (even as a dangling symlink) is refused.
3. Assemble the candidate root at `/run/aios/cand` = `@root-cand`, with these mounted into it:
   - `@usr-cand` at `usr`
   - `@etc-cand` at `etc`
   - binds of `/var/cache/pacman/pkg` and `/var/log`
   - a bind of `/persist/aios/repo` at `persist/aios/repo`, so the `[aios-local]` server `file:///persist/aios/repo` resolves in the chroot (§4.6)
4. Packages (operands always follow `--`, here and for `systemctl` and `chown`; `pacstrap` can't take one, so it relies on the manifest's ban on a leading `-`):
   - First the keyring step (apply only; bootstrap runs it after pacstrap, below): `arch-chroot /run/aios/cand rm -rf -- /etc/pacman.d/gnupg`, `pacman-key --init --gpgdir /etc/pacman.d/gnupg`, then `pacman-key --populate --gpgdir /etc/pacman.d/gnupg` with no names, which trusts every keyring the candidate's packages ship (Arch, CachyOS and aios-local's). A generation's keyring holds pacman's local master secret key, which runtime root can read from `/etc`; a package signed with it would verify in any candidate that inherited that keyring. So every build verifies with a keyring no runtime root has seen (2026-12-18 spec §2.5, code scanning alert #58). `--gpgdir` here and on pacman below names that keyring whatever `pacman.conf` says (code scanning alert #79).
   - `arch-chroot /run/aios/cand pacman -Syu --needed --noconfirm --gpgdir /etc/pacman.d/gnupg -- <install set>`
   - `pacman -Rns --noconfirm -- <removed set>` (if any)
   - `pacman -D --asexplicit -- <install set>`
   - Remove orphans: `pacman -Qdtq`, piped to `pacman -Rns --noconfirm --` if non-empty.
   - Bootstrap instead runs `pacstrap -C /run/aios/aios-pacstrap.conf /run/aios/cand --dbpath=/run/aios/cand/usr/lib/pacman/ --gpgdir=/etc/pacman.d/gnupg <install set>` on the host. pacstrap itself passes pacman `-b <root>/var/lib/pacman/` (unless `-P`), which beats the config's `DBPath`; the `--dbpath` after the root reaches pacman after that and wins. pacman never looks for the keyring below the root, so `--gpgdir` names the live system's. pacman takes `DBPath` and `HookDir` from that config as they are, not below the new root, so the config is the manifest's `pacman.conf` rewritten: `DBPath = /run/aios/cand/usr/lib/pacman/` and `HookDir = /run/aios/cand/etc/pacman.d/hooks/` right after `[options]` (added at the top if missing), replacing the manifest's own; no `LogFile`, which then defaults to the new root's `/var/log/pacman.log` (the `@log` bind); and `file:///persist/` servers pointed at the candidate's bind of the local repo. `/run/aios/cand/usr/lib/pacman` is created first. The config stays in `/run/aios` (tmpfs) for inspection.
   - While pacstrap runs, the candidate's `/etc/pacman.d/hooks/90-mkinitcpio-install.hook`, `60-mkinitcpio-remove.hook` and `zz-sbctl.hook` are symlinks to `/dev/null`, so it builds no throwaway initramfs and sbctl's hook (`sbctl sign-all`, with no keys in the candidate) can't fail. Afterwards, those the manifest's `[files]` doesn't declare are removed again.
   - Bootstrap then runs the keyring step: `arch-chroot /run/aios/cand rm -rf -- /etc/pacman.d/gnupg`, `pacman-key --init --gpgdir /etc/pacman.d/gnupg`, then `pacman-key --populate --gpgdir /etc/pacman.d/gnupg`. pacstrap verified with the live system's keyring (§6.2 step 9) and copied it into the candidate's `/etc/pacman.d/gnupg`; the step replaces that copy with a keyring of the new system's own, with a fresh local master key, trusting the Arch, CachyOS and aios-local keys from the keyring packages it just installed.
   - In the chroot, the same three hooks are masked through `[files]` symlinks to `/dev/null` (the default manifest declares all three), so pacman never writes `/boot` or the ESP and never runs `sbctl sign-all`, which finds no keys there (the UKIs are signed on the host, step 9).
5. Render config into `@etc-cand`:
   - `[files]` entries, with mode, owner and symlinks. An entry with an owner is written without its setuid/setgid bits, chowned (`chown -h` in the chroot), and only then given its full mode, through a descriptor that never follows a symlink: chown clears those bits, and the file is never setuid root in between.
   - `hostname`, `locale.conf` (plus `locale-gen` in the chroot), `vconsole.conf`, the `localtime` symlink.
   - `fstab` (§3 step 9).
   - `tmpfiles.d/aios-persist.conf` and `tmpfiles.d/aios-home.conf`. The latter creates each user's home (`0700`) and the directories between it and each managed home path (`0700` under `~/.ssh`, else `0755`), owned by the user. Paths are tmpfiles-escaped.
   - Home-managed sources copied to `/etc/aios/home/<user>/…`, the bind sources.
   - `kernel/cmdline`, with the hardening tokens (§5.3) of the candidate's own `/usr/lib/aios/cmdline-hardening`, read after the packages step; a missing file fails the step. A new `aios-base` thus takes effect in the generation that installs it. `aios plan` compares with the running system's, which is the one the booted generation was rendered with.
   - `aios/generation.toml`.
   - `tmpfiles.d/zz-aios-pkgdirs.conf`, from the installed packages. Every boot starts from the root skeleton (the candidate's `/usr/lib/aios/skeleton`, which the next boot copies; a missing one is an error), so what packages put outside `/usr` and `/etc` would be gone. It covers each path `pacman -Qlq` lists in the chroot that:
     - lies outside `/usr`, `/etc`, `/boot`, `/persist`, `/home` and `/var/log` (the generation, and trees that persist or are only read during the build; `/var/log` is the `@log` bind while packages install) and outside the API and tmpfs mounts `/proc`, `/sys`, `/dev`, `/run`, `/tmp` and `/efi`, which start out empty on any system;
     - the skeleton doesn't provide: it isn't in the skeleton, nor below one of its symlinks (`/bin`, `/lib`, `var/lib/pacman`, ...);
     - isn't a declared persistent file.

     Each is looked up in the candidate one component at a time, never following a symlink. A directory gets `d <path> <mode> <uid> <gid> -`, with its mode and numeric owner in the candidate, and a symlink `L <path> - - - - <target>`. A regular file can't be recreated, and neither can a symlink to `-` (which tmpfiles reads as no argument): each becomes a notice, `package file <path> lives outside /usr and /etc and is lost at every boot`, and the apply still succeeds. So does a name that isn't UTF-8 (`... has a name that isn't UTF-8 and is lost at every boot`). `aios` prints each as `aios: note: <notice>` before its summary. Notices are not warnings (§7): they come from before the commit point and don't change the final `reboot to activate gen-N` line, which a glibc upgrade (it ships `/var/db/Makefile`) would otherwise always turn into the "check the warnings" form. Paths are tmpfiles-escaped. Apply's candidate root is a fresh copy of the skeleton and holds only what this transaction installed, so a path the candidate lacks keeps the booted generation's line (read from `/usr/lib/aios/generation/etc`), as long as a package still owns it. A path below a symlink in the candidate lives wherever that points, and gets no line. A package's file is therefore reported when that package is installed or upgraded. The file is listed in `managed-files` but never part of plan's comparison (§4.2). Its name sorts after nearly every package's `tmpfiles.d` file, so where both name a path the package's line wins and aios only fills the gaps; systemd-tmpfiles then logs no duplicate-line noise at boot.
6. Users: merge declared users into the candidate's `passwd`/`group`/`shadow`/`gshadow`.
   - Entries with uid < 1000 or ≥ 60000 (system and `nobody`) are kept as packages created them.
   - Declared users are created or updated with uid, primary group (same name, gid = uid), supplementary groups and shell. Their shadow hash comes from `secrets/passwd/<user>`.
   - Undeclared entries in 1000–59999 are removed.
   - The root shadow hash is set to `!*` (locked).
7. Services: `systemctl --root=/run/aios/cand enable|disable|mask -- <units>` per the manifest, plus AIOS core units (`aios-health.service`, `aios-home.service` (§4.4), `systemd-bless-boot.service` via `boot-complete.target`).
7a. `image` (verified boot spec 2026-12-18 §4.2, code scanning alert #59): the generation's verified image, in `@gens/.<N+1>.tmp`:
   - `btrfs subvolume create @gens/.<N+1>.tmp`.
   - Replace the candidate's `/usr/lib/aios/generation` with a new directory (mode 0700: the copy holds `shadow`) and `cp -a -T <cand>/etc <cand>/usr/lib/aios/generation/etc`. The image now holds the generation's `/etc`; the rendered `@etc-cand` is never used again.
   - Copy `<cand>/etc/aios/generation.toml` next to the image, for `aios gen list`.
   - `mkfs.erofs -zzstd @gens/.<N+1>.tmp/usr.erofs <cand>/usr`.
   - `veritysetup format @gens/.<N+1>.tmp/usr.erofs @gens/.<N+1>.tmp/usr.verity`. Its one `Root hash:` line, exactly 64 lowercase hex digits (anything else fails the step), is the generation's root hash.
   - No per-file fsync: finalize's `btrfs filesystem sync` after the rename flushes the files before any UKI gets its bootable name.
8. UKIs, for each kernel (default → flavor `cachyos`, fallback → flavor `lts`), in the chroot. First an initramfs for every kernel, then a UKI for every kernel:
   - `mkinitcpio -k <ver> -g /var/tmp/aios/initramfs-<flavor>.img`. The `microcode` hook (§3 step 4) puts the CPU microcode in the image's early cpio, from the `intel-ucode`/`amd-ucode` firmware in `/usr/lib/firmware` (after `autodetect`, only the build machine's CPU's), so there is no separate microcode initrd. mkinitcpio sources its configuration and hooks as shell, so it runs before the PCR key is bound and never finds it in the candidate (code scanning alert #92). That is defense in depth: root code in the chroot could still escape it and reach the unlocked keystore, so the fix is that validation lets the manifest put no code there (§4.1). mkinitcpio runs under `unshare --mount --propagation private`, with an `/etc` that holds only copies of `mkinitcpio.conf`, `modprobe.d`, `vconsole.conf`, `passwd`, `group`, `nsswitch.conf`, `ld.so.cache` and `os-release` (code scanning alerts #107, #112; the script is `MKINITCPIO_SCRIPT` in `uki.rs`). mkinitcpio's hooks would take more from the real one: unit drop-ins (`systemd/system`), `fstab.initramfs`, `crypttab`, `udev/hwdb.bin`; a `[files]` entry among them would act in the initramfs, before the root is unlocked. A missing file fails the build, rather than, say, giving the passphrase prompt the US keymap. `[files]` may not write `/etc/udev/hwdb.d` either: systemd's pacman hook compiles it into `/usr`, from where mkinitcpio copies it.
   - Then the unlocked keys' `pcr/` is bound read-only at `/var/tmp/aios/keys`, and for each kernel: `ukify build --linux=/usr/lib/modules/<ver>/vmlinuz --initrd=/var/tmp/aios/initramfs-<flavor>.img --cmdline=@/var/tmp/aios/cmdline --os-release=@/usr/lib/os-release --pcr-private-key=/var/tmp/aios/keys/tpm2-pcr-private-key.pem --pcr-public-key=/var/tmp/aios/keys/tpm2-pcr-public-key.pem --phases=enter-initrd --output=/var/tmp/aios/aios-gen-<N+1>-<flavor>.efi`. The key is unbound right after the last one (also on failure), so it is bound only while ukify runs and never reaches a disk. Each UKI then carries a PCR 11 signature valid only in the `enter-initrd` phase.
   - The cmdline file `/var/tmp/aios/cmdline` is the rendered `/etc/kernel/cmdline` (trailing whitespace trimmed) plus ` aios.usrhash=<root hash>`: it carries `aios.gen=<N+1>`, the verity `mount.usr=` options and the hash, which the rendered file can't carry, as it sits inside the hashed image.
9. Sign each UKI on the host with `sbctl sign <cand>/var/tmp/aios/<uki>`, with the unlocked keys' `sbctl/` bound over `/var/lib/sbctl` for the duration (the keys live only in the keystore, §5.1). Each signature is then checked with `sbctl --disable-landlock verify --json <file>`, whose answer must be one file with `is_signed` 1 (0: unsigned, or signed with another key; `null`: no EFI binary). The exit status alone says nothing: it is 0 for an unsigned file too. Without `--disable-landlock` sbctl can read only the ESP and answers `null` for the candidate's files. A failure aborts the apply before anything reaches the ESP.
   - **systemd-boot** (apply only; the installer puts it on the ESP after bootstrap, §6.2 step 10): for `EFI/BOOT/BOOTX64.EFI` and `EFI/systemd/systemd-bootx64.efi`, compare the version in the binary (`#### LoaderInfo: systemd-boot <version> ####`) with the candidate's `/usr/lib/systemd/boot/efi/systemd-bootx64.efi`. A copy with another version, or without a valid signature by our key, is to be replaced: the candidate's is copied to `/var/tmp/aios`, signed and checked like the UKIs. A file that isn't systemd-boot (another system's fallback loader) is left alone. For the second path, which the firmware's boot entry names, that is a notice, and a missing file is put back. PCR 7 measures the key that verified the loader, not the loader, so TPM enrollments stay valid.
10. ESP space: if free space < 1.2 × the total size of the UKIs and new systemd-boot copies, run gc (`--keep 5`). If it's still short, abort. In bootstrap nothing has booted from the target yet, so this gc has no booted gen to spare and runs without one.
11. Finalize, in this order:
    - Remove any `aios-gen-<N+1>-*.efi` already on the ESP, whatever its counter (left by a gen whose image is gone), then copy the UKIs to `/efi/EFI/Linux/aios-gen-<N+1>-<flavor>+3.efi.tmp` (fsynced; systemd-boot ignores `.tmp`).
    - Copy the signed systemd-boot, if step 9 made one, next to each copy it replaces, as `<name>.tmp` (fsynced).
    - Unmount the candidate tree.
    - `btrfs property set -ts @gens/.<N+1>.tmp ro true`, then rename it to `@gens/<N+1>`.
    - `btrfs filesystem sync /run/aios/top`: the rename and the image files are on disk.
    - Rename each new systemd-boot into place and fsync its directory, `BOOTX64.EFI` first, so that one of the two is always whole. A newer systemd-boot boots the older generations too, so a failure after this needs no undo.
    - Rename the main UKI from `.tmp`. **This is the commit point**: from here on gen-N+1 boots, so every later failure is a warning (§7), not a failed step.
    - Rename the fallback UKI from `.tmp`, then fsync `/efi/EFI/Linux`.
    - `bootctl set-default ""` (apply only, and only if the fsync worked).
    - Delete `@usr-cand`, `@etc-cand` and `@root-cand` (failures are warnings).
12. Unmount the top level and release the lock.

**Crash safety:** before step 11 nothing visible has changed. In step 11 the generation's rename and image are synced to disk before any UKI gets its bootable name, so a UKI never exists without its image, even after a power loss; a failure between the rename and the commit deletes `@gens/<N+1>` again; and the ESP directory is synced before the boot default moves, so it only moves to an entry that is on disk. A generation without a main UKI is harmless; `aios gc` removes it. Stale candidates are removed at the next boot (§3 step 6) or the next apply, a stale `@gens/.NNNN.tmp` by the next apply or `aios gc`.

### 4.4 Managed home paths

- Each `[users.<u>.home]` entry is bound read-only from `/etc/aios/home/<u>/<path>` onto `/home/<u>/<path>` at every boot by `aios home bind`, run as `aios-home.service` (a core unit, §4.3 step 7: `Type=oneshot`, `RemainAfterExit=yes`, `Before=systemd-user-sessions.service`, so before any login or lingering user manager; after `sysinit.target`, so after `/home` is mounted and `tmpfiles.d` made the home). It reads the targets from `/etc/aios/sentinel/home-binds` (§11.3 of the Sentinel spec: one absolute target per line, a directory with a trailing `/`). There are no home lines in `fstab` (code scanning alert #56; until then systemd mounted each target from `fstab`, refused a target or parent replaced by a symlink, and `nofail` hid the failure).
- For each target, in order, every step on a file descriptor, never on a path that could be swapped under it: open `/home/<u>` below `/home` with `openat2(RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)`; the home's owner owns whatever is created below it. Then, for each directory between the home and the target: create it if missing; if something else is there (a symlink, a file, a FIFO), rename it aside as `<name>.aios-displaced-<n>` (`renameat2(RENAME_NOREPLACE)`, kept as evidence and reported; once all 99 numbered names are taken, a name with 128 random bits instead, so a user who pre-creates every numbered name can't keep a planted path in place: code scanning alert #80) and create the directory; set its owner; give a directory it made the mode `0700` under `~/.ssh`, else `0755`, and leave one the user already has at its own mode, only narrowed to that, never opened up (code scanning alert #86: a private `~/.config` stays private); and pin it (below) unless it is a mount point already. Then the target itself: create it if missing (an empty file, or a directory), displace it if it has the wrong type, and bind the source onto it: `open_tree(OPEN_TREE_CLONE)` of the source, `mount_setattr(MOUNT_ATTR_RDONLY | NOSUID | NODEV)` on the detached copy, so it is read-only before it is visible, then `move_mount` onto the target's descriptor. A target that is already a read-only mount of its own source is left alone, so a second run changes nothing. `apply` never touches `/home`; only `bootstrap` creates `@home/<u>`, 0700, owned by the user. `tmpfiles.d` (`aios-home.conf`) still makes the home itself (`d /home/<u> 0700 <u> <u> -`).
- A directory between the home and a target that can't be made the user's is in the way like a symlink (code scanning alert #95): before anything is made, renamed or owned, the immutable and append-only flags of the home, of each such directory and of anything displaced are cleared (and reported); a directory whose owner or mode still can't be set -- a read-only btrfs subvolume (`EROFS`), a flag that won't clear (`EPERM`) -- is renamed aside, with whatever was planted in it, and made again.
- Every displaced object and every failure goes to the journal; the unit fails if any target is left unbound, and `aios status` lists each target that is not a read-only bind of its source. A failure never blocks the boot: the health check (§3 step 11) does not count it, since a rollback can't repair a home and would hand the user a way to force one. It blocks that user's logins instead (code scanning alert #95): planted in a path the run could not bind, a user unit or an autostart entry would otherwise run at the next login. `aios home bind` writes `/run/aios/home-access.conf`, one `pam_access` rule (`-:<user>:ALL`) per user with a target left unbound, and the aios-cli package links it as `/etc/security/access.d/aios-home.conf`, which the `pam_access` of `system-login` reads: every console, SSH and display-manager login and every `user@.service` (a lingering user's manager included) goes through it, and root's own `su` and `runuser` do not, so root can still repair the home. `tmpfiles.d` makes the file at boot refusing every user but root (`-:ALL EXCEPT root:ALL`), and a run that can't read its targets or write the file leaves it so: a run that never finishes unblocks nobody. A run that binds everything (`aios home bind`, as root) lets the user in again. On a single-user system, that user is locked out until then (decided 2026-12-19).
- **Default set** (the §4.1 example), each closing one vector:
  - Shell startup and logout: `.zshenv`, `.zprofile`, `.zshrc`, `.zlogin`, `.zlogout` (zsh), and `.profile`, `.bash_profile`, `.bashrc`, `.bash_logout` (sh and bash). The defaults are minimal; `.bash_profile` sources `.profile` and `.bashrc`. zsh also runs a compiled `<file>.zwc` in place of each of its five files when the `.zwc` is no older, with no option to turn that off (code scanning alert #53), so `.zshenv.zwc`, `.zprofile.zwc`, `.zshrc.zwc`, `.zlogin.zwc` and `.zlogout.zwc` are bound too, to one empty file (`zwc-empty`), which zsh silently skips as not compiled.
  - SSH: `.ssh/authorized_keys`, `.ssh/authorized_keys2` (both empty) and `.ssh/rc` (comment only; sshd runs it at every login).
  - XDG autostart: `.config/autostart/`.
  - systemd user units: `.config/systemd/user/`, `.config/systemd/user.control/` and `.local/share/systemd/user/`, the per-user unit directories in `~` on the user manager's search path.
  - systemd user generators: `.config/systemd/user-generators/` and `.local/share/systemd/user-generators/`, empty (code scanning alert #89). systemd 262 runs user generators only from system directories; pinned so that a manager that also searched these could not run an executable planted there at every login.
  - User session environment: `.config/environment.d/`.
  - The user manager's configuration: `.config/systemd/user.conf` (comment only) and `.config/systemd/user.conf.d/` (empty) (code scanning alert #108). Its `DefaultEnvironment=` and `ManagerEnvironment=` reach every user service, so an `LD_PRELOAD` set there would load a library from the home at every login.
  - PATH shims: `.local/bin/`.
  - D-Bus activation: `.local/share/dbus-1/services/`. The session bus reads service files there and starts one whenever a client calls its name, so a file planted there would survive a reboot and run on demand.
- **Effect:** a user-level RAT can't add autostart entries, user units, shell startup hooks, `~/.local/bin` shims or SSH keys. To change these, edit the manifest.
- **Parents of nested targets are pinned** (code scanning alert #4): every user-owned directory between the home and a target, such as `.ssh`, `.config` and `.config/systemd`, is bound onto itself (`open_tree` of the directory, `move_mount` onto it), then made `private`: `/home` is shared, so a pin would stay in its peer group and every bind under it would be copied, hidden, onto `/home` as well, doubling at each nested pin. A mount point can't be renamed or removed, and the home itself sits in root's `/home`, so the user can't rename a parent away while the system runs, which would move the bind with it, and recreate it unprotected (`mv ~/.ssh ~/.x && mkdir ~/.ssh`). Manifest validation forbids a target inside another, so no parent is inside a bind; direct children of the home, like `.zshrc`, have no parent to pin. e2e test (g) checks that the user can move none of `.ssh`, `.config`, `.config/systemd`, `.local/share`.
- **A path swapped while unpinned** (code scanning alert #56): mounts end at shutdown, and a target or parent can still be replaced between boots (from another OS, or by a user before the first boot of a newly managed path). `aios home bind` never follows the replacement: the symlink, file or FIFO is displaced and reported, the path recreated, and the bind made. e2e test (g) unmounts `~/.ssh`, plants a symlink at `~/.ssh/authorized_keys` and checks after the reboot that it was displaced, the bind is in place and nothing was mounted where the symlink pointed.
- **Known limit, other autostart vectors:** these also exist, such as compositor configs, `.desktop` overrides, editor plugins, and `~/.config/systemd/user.conf`, whose `DefaultEnvironment=` reaches every user unit. They're added to the manifest defaults when the Cockpit picks the compositor (follow-up #5). Sentinel watches the rest of `/home`.

### 4.5 Code structure (Rust workspace `aios-cli/`)

| Crate | Purpose | Tested by |
|---|---|---|
| `aios-manifest` | Types, TOML parse (serde + `toml` spans), validation (every rule in §4.1) | Fixture manifests: one valid, one per invalid rule |
| `aios-gen` | Generation id/subvolume/UKI naming, counter parsing (`+3`, `+1-2`), metadata TOML, listing, next id, GC selection | Pure unit tests |
| `aios-render` | Pure renderers: fstab, tmpfiles, cmdline, passwd/group/shadow/gshadow merge, loader.conf | Expected output inline in each crate's `tests/` |
| `aios-plan` | `SystemProbe` trait (booted gen, installed explicit packages, `/etc` file hashes, enabled units), observed state, `Plan` diff, human-readable rendering | Unit tests with a fake probe |
| `aios-exec` | `CommandRunner` trait (real: `std::process::Command`; fake: records argv, returns scripted results) and the step sequences for apply, bootstrap, rollback, gc, secureboot, tpm | Golden argv-sequence tests, plus a failure injected at each step asserting the cleanup sequence |
| `aios` (bin) | clap CLI, flock, logging, config of paths. The paths are fixed in release builds | CLI tests using the fake runner (`test-hooks` builds) |

All system interaction goes through `CommandRunner` and `SystemProbe`, so no unit test needs root.

**Test overrides exist only in test builds.** The environment overrides the CLI tests use (`AIOS_TOP`, `AIOS_ESP`, `AIOS_CONFIG`, `AIOS_SECRETS` and the other `Layout` paths, `AIOS_ZONEINFO`, `AIOS_HARDENING_CMDLINE_FILE`, `AIOS_FAKE_RUNNER`, `AIOS_TEST_PASSWORD`) are read through a single function, which consults the environment only in builds with the `test-hooks` cargo feature. The feature is off by default, so a shipped `aios` reads no `AIOS_*` variable and can't be pointed at a fake runner or another manifest repo. The CLI tests require the feature, and `make check` runs them with `--all-features`. It then builds the release binary (`cargo build --release --locked -p aios`) and fails if it is empty or holds any `AIOS_` string at all, which would mean an override leaked in: `grep -q AIOS_` must exit 1 (no match), so a read error fails too. `make release-check` runs that check on a binary already built.

`RealRunner` gives each child a clean environment (`PATH=/usr/bin`, `LC_ALL=C`, `TERM` passed through) and `/dev/null` as stdin, and captures stdout and stderr. A command marked interactive (`systemd-cryptenroll` for `aios tpm enroll`) inherits all three streams instead, so it can prompt. `CommandRunner::tpm_transmit` writes one TPM command to the TPM device and reads its response, which `aios tpm enroll` needs and no installed tool provides.

### 4.6 AIOS packages

**`aios-cli`**
- Ships `/usr/bin/aios`.
- Depends on `btrfs-progs arch-install-scripts mkinitcpio systemd-ukify sbctl git whois erofs-utils cryptsetup` (`whois` provides `mkpasswd`; `erofs-utils` and `cryptsetup` build each generation's verified image).

**`aios-base`** (configs live in `/usr` so they're package-owned and immutable):
- `/usr/lib/sysctl.d/90-aios-hardening.conf` (§5.2)
- `/usr/lib/aios/cmdline-hardening` (§5.3)
- `/usr/lib/initcpio/install/aios`. It adds `aios-root.service`, `sysroot-etc.mount`, `/usr/lib/aios/initrd/aios-root.sh`, `btrfs`, `veritysetup`, coreutils `cp` (as `/usr/lib/aios/initrd/cp`) and the `dm-verity`, `loop` and `erofs` modules to the initrd, and enables both units in the initrd (`aios-root.service` for `sysroot.mount` and `sysusr-usr.mount`).
- `/usr/lib/aios/skeleton`: the root skeleton (§2), built from `installer/lib/skeleton.sh`'s `skeleton_entries`. It is in every generation's image, and every boot copies it to `@root-live`.
- Depends on `btrfs-progs systemd mkinitcpio cryptsetup device-mapper` (`veritysetup` in the initrd, `dmsetup` for the health check).
- `/usr/lib/systemd/system/aios-health.service` and `/usr/lib/aios/aios-health.sh`
- `/usr/share/pacman/keyrings/aios.gpg` and `aios-trusted`: the aios-local signing key as a pacman keyring (see Packaging). The PKGBUILD refuses to build without them.
- `/usr/lib/NetworkManager/conf.d/90-aios-privacy.conf`: `wifi.cloned-mac-address=stable`, `ethernet.cloned-mac-address=stable`, `wifi.scan-rand-mac-address=yes`, `ipv6.ip6-privacy=2`.
- `/usr/lib/NetworkManager/conf.d/90-aios-dns.conf`: `[main] dns=none`, `systemd-resolved=false`. NetworkManager hands systemd-resolved no DNS server and no search domain, so no network chooses who answers the lookups (code scanning alert #116, §5.5).
- `/usr/lib/systemd/resolved.conf.d/90-aios-dot.conf`: `DNS=9.9.9.9#dns.quad9.net 149.112.112.112#dns.quad9.net 1.1.1.1#cloudflare-dns.com`, `DNSOverTLS=yes`, `DNSSEC=allow-downgrade`, `LLMNR=no`, `MulticastDNS=no`. Neighbours are not asked: they would hear the machine's name and its lookups, and `nftables.conf` (§5.5) drops their answers.
- `/usr/bin/aios-portal`: lets a network's own DNS servers answer for ten minutes, to log in to one with a login page (§5.5).
- `/usr/lib/systemd/zram-generator.conf`: `zram-size = min(ram / 2, 8192)`, `compression-algorithm = zstd`.
- `/usr/lib/systemd/system/usbguard.service.d/90-aios-rules.conf`: `ReadWritePaths=-/var/lib/usbguard`. The packaged unit makes `/` read-only, so without it saving a rule to the persisted rule file fails (§5.5).
- `/usr/share/aios/defaults/manifest/`: the default manifest repo (`manifest.toml`, `files/`, `home/`). The installer copies it.
- The default manifest's `[files]` includes:
  - `/etc/pacman.conf` (`DBPath = /usr/lib/pacman/`, CachyOS repos).
  - `/etc/mkinitcpio.conf`.
  - Mask symlinks for `90-mkinitcpio-install.hook`, `60-mkinitcpio-remove.hook` and `zz-sbctl.hook` (the name sbctl installs its hook under).
  - `/etc/nftables.conf`.
  - `/etc/usbguard/usbguard-daemon.conf`.
- AIOS core package set (18 packages), always added: `base aios-cli aios-base aios-sentinel btrfs-progs cryptsetup dosfstools erofs-utils tpm2-tss sbctl systemd-ukify mkinitcpio nftables usbguard apparmor zram-generator fwupd polkit` + the manifest kernels. `dosfstools` provides `fsck.vfat`: the ESP's fstab line has fsck pass 2.

**Packaging:**
- PKGBUILDs live in `packaging/aios-cli/` and `packaging/aios-base/`.
- `make repo` builds them with `makepkg` (no root) and creates `build/repo/aios-local.db.tar.gz` via `repo-add`. It signs every package (`makepkg --sign`) and the database (`repo-add --sign --verify`) with the repo key: an ECDSA P-384 key (code scanning alert #72) that `packaging/repo-key.sh` (`make repo-key`) makes once in its own GnuPG home, `AIOS_REPO_GNUPGHOME` (default `~/.local/share/aios/repo-gnupg`, outside `build/` so a clean build never rotates it). The key never reaches an installed system; its public half goes into `build/keyring/` for aios-base, and `make keys` pins its fingerprint (`AIOS_REPO_KEY`) for the installer.
- The ISO uses this repo. The installer copies it to `/persist/aios/repo`, and the installed `pacman.conf` points `[aios-local]` at `file:///persist/aios/repo`. In the candidate chroot that's a bind of the same path. `[aios-local]` is the last repo in `pacman.conf`, so it never shadows a package from the repos above.
- The installed `[aios-local]` is `SigLevel = Required DatabaseRequired`: runtime root can write `/persist/aios/repo`, but cannot sign. Validation refuses a manifest whose `pacman.conf` accepts an unsigned or `TrustAll` package from any repo, or an unsigned database from a `file://` repo, since root can edit the manifest too (2026-12-18 spec §2.4).
- The ISO build reads its own `build/repo` with `SigLevel = Never` (`iso/pacman.conf.in`): the build host's keyring does not know the repo key, and even `Optional` checks a signature that exists.

## 5. Hardening

### 5.1 Boot chain and disk
- **Secure Boot with own keys:**
  - `sbctl create-keys` runs at install, in a tmpfs. The keys, with a PCR policy key pair, are then sealed into the **keystore** `/persist/aios/keys/signing.luks`: a LUKS2 file (argon2id) unlocked by the **signing passphrase**, a passphrase of its own (`2026-12-18-verified-boot-chain-design.md` §3). They are never on a disk in the clear; `apply`, `secureboot enroll` and `tpm enroll` unlock them into a tmpfs in their private mount namespace while they run.
  - If firmware is in Setup Mode, the installer enrolls with `--microsoft`. Microsoft keys stay because GPU option ROMs need them.
  - Otherwise the summary points to `aios secureboot enroll`.
- systemd-boot, the fallback `BOOTX64.EFI` and every UKI are signed.
- **LUKS2** uses argon2id. At install: a passphrase plus a generated recovery key (`systemd-cryptenroll --recovery-key`, printed once).
- **TPM2 + PIN** comes after Secure Boot enrollment: `aios tpm enroll`, binding PCR 7 and the PCR 11 policy signed by the keystore's PCR key (initrd phase only).

### 5.2 sysctl (`90-aios-hardening.conf`)
```
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
kernel.yama.ptrace_scope = 1
kernel.kexec_load_disabled = 1
kernel.perf_event_paranoid = 3
kernel.sysrq = 0
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
fs.suid_dumpable = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.tcp_syncookies = 1
```
Unprivileged user namespaces stay enabled, because Flatpak, bubblewrap and rootless podman need them. This is a documented trade-off.

### 5.3 Kernel cmdline (`cmdline-hardening`)
`init_on_alloc=1 init_on_free=1 slab_nomerge page_alloc.shuffle=1 randomize_kstack_offset=on vsyscall=none debugfs=off systemd.import_credentials=no systemd.gpt_auto=no noresume nohibernate lsm=landlock,lockdown,yama,integrity,apparmor,bpf quiet`

`systemd.import_credentials=no`: systemd-stub hands every `loader/credentials/*.cred` on the ESP to the signed boot, and systemd always accepts one encrypted with the machine's own key. Root can make one at runtime, and `tmpfiles.extra` or `systemd.extra-unit.*` would then run as root at every later boot, although the UKI and the image are intact. AIOS uses no such credentials, so none is taken, from the firmware or the cmdline either. `extra_cmdline` cannot turn this back on (it is not on the allowed list).

`systemd.gpt_auto=no`, `noresume`, `nohibernate`: systemd-gpt-auto-generator mounts any partition of the "Linux /srv" type on the root disk and uses any of the swap type, and the initrd resumes a hibernation image it finds. Root could leave either for the next boot, the first with setuid programs in it. AIOS mounts only what its fstab and its cmdline name, and has neither disk swap nor hibernation (§5.5).

The renderer adds `lockdown=integrity` when `kernel.lockdown = "integrity"`, and nothing when it's `"none"`.

### 5.4 Lockdown and out-of-tree modules (NVIDIA)

**The problem:** `lockdown=integrity` rejects unsigned kernel modules. The kernel trusts only its build-time signing key (plus MOK via shim). Our sbctl db key is *not* trusted for modules.

**v0.1 policy:**
- **Default `kernel.lockdown = "integrity"`.** Used in the VM and on machines without out-of-tree modules.
- **Laptop with NVIDIA (RTX 2050):** first check whether CachyOS's prebuilt `linux-cachyos-nvidia-open` modules carry the kernel build signature (`modinfo -F signer nvidia`).
  - If they do, lockdown works with NVIDIA.
  - If not, set `lockdown = "none"` for that machine and track signed NVIDIA modules as follow-up #1. Options: own-key kernel build, or shim + MOK.
- `aios plan` prints a warning whenever `lockdown = "none"`.

### 5.5 Other host hardening
- **Root and privilege:**
  - The root account is locked.
  - `sudo` is not installed. Admin is `run0` via polkit, with wheel as admin per Arch's default polkit rules.
- **Network:** `nftables.conf` (default `/etc/nftables.conf` from the manifest):
  - `input` policy `drop`, accepting loopback, `ct state established,related`, ICMP/ICMPv6 essentials (echo-reply, unreachable, time-exceeded, NDP, MLD listener query per RFC 4890) and DHCPv6 client.
  - `forward` policy `drop`.
  - `output` policy `accept`. The app firewall comes with Sentinel.
  - **Trade-off, containers and VMs:** `forward` policy `drop` blocks the NAT that rootful podman and libvirt set up. The ruleset starts with `flush ruleset`, so restarting `nftables.service` also wipes the tables netavark and libvirt added at runtime. Rootless podman (slirp4netns/pasta) is unaffected. Users who need rootful NAT add forward rules in their `files/nftables.conf`.
- **Network trade-offs** (follow-up #6):
  - Strict reverse-path filtering (`rp_filter = 1`, §5.2) drops asymmetrically routed packets, which can break multi-homed hosts and some VPN setups.
  - No network chooses the DNS servers (§4.6, code scanning alert #116). systemd-resolved asks the servers NetworkManager gives it next to its own, and only those for a name under a search domain the network sends; one with a certificate for its own address passes strict DNS over TLS. So a hostile network could read and answer the lookups. NetworkManager can't leave out just what the network names, so the servers of its VPNs, and those typed into a connection, are ignored too. To have a server of your own asked for the names under a domain of its own:
    - If it speaks DNS over TLS: a file in the manifest's `[files]`, such as `/etc/systemd/dns-delegate.d/corp.dns-delegate`, with `[Delegate]`, `DNS=ADDRESS#NAME` and `Domains=corp.example`.
    - If not, while the VPN is up, on its own link: `run0 resolvectl dns LINK ADDRESS`, `run0 resolvectl domain LINK '~corp.example'`, `run0 resolvectl dnsovertls LINK no`. The settings go away with the link.
    - A file of your own at `/etc/NetworkManager/conf.d/90-aios-dns.conf` replaces the shipped one and gives every network its say back. It must be a regular file, if only a comment: with a symlink to `/dev/null` NetworkManager does not start.
  - A network with a login page (captive portal) lets nothing out before the login, DNS over TLS included, so not even its page is found. `run0 aios-portal` lets the network's own DNS servers answer, unencrypted, for ten minutes or until `run0 aios-portal off`. It has to end by itself: settings on a link stay there, on the next network too. The servers see and answer every lookup of the machine meanwhile.
  - The DoT resolvers are IPv4 only, so IPv6-only networks have no DNS.
- **USBGuard:**
  - `usbguard-daemon.conf`: `RuleFile=/var/lib/usbguard/rules.conf` (persisted), `AuditFilePath=/var/log/usbguard/usbguard-audit.log` (the unit's sandbox lets the daemon write only `/var/log/usbguard/` in `/var/log`), `ImplicitPolicyTarget=block`, `PresentDevicePolicy=apply-policy`, `InsertedDevicePolicy=apply-policy`, `IPCAllowedUsers=root`, `IPCAllowedGroups=` (empty).
  - Only root may use the daemon's IPC. Every policy change therefore goes through `run0` and its polkit prompt, and a process running as a wheel user can't allow a device on its own.
  - The installer writes `usbguard generate-policy` output, which allows devices present at install.
  - The installer then appends `block with-interface one-of { 03:*:* }` followed by `allow`, so new HID devices are blocked and other new devices are allowed.
  - Approve a device with `run0 usbguard allow-device -p <id>`. `-p` saves the rule to `/var/lib/usbguard/rules.conf`, which the aios-base drop-in makes writable for the daemon (§4.6).
- **AppArmor** is enabled via `lsm=` and `apparmor.service`, with packaged profiles enforced.
- **Swap:** zram only. No disk swap, no hibernation.
- **Firmware:** `fwupd-refresh.timer`.

## 6. ISO and installer

### 6.1 archiso profile (`iso/`)
- Copied from `/usr/share/archiso/configs/releng/` and modified.
- `profiledef.sh`: `iso_name="aios"`, `iso_label="AIOS_<YYYYMM>"`, `bootmodes=('uefi.systemd-boot')` (archiso 86 merged the ESP and El Torito modes into one). UEFI only.
- `pacman.conf`: `core`, `extra`, the CachyOS repos, and `[aios-local]` → `file://<repo>/build/repo`. `make iso-build` generates it from `iso/pacman.conf.in` with the absolute path. `[cachyos]` only provides the keyring and the mirrorlists. `CacheDir` is a private `build/iso-pkgcache/`. mkarchiso's `pacstrap -c` would otherwise use the host cache, and a CachyOS host's cache holds CachyOS builds under the same file names as Arch's. Those fail the signature check of Arch's `[core]`/`[extra]`.
- `packages.x86_64`: the releng list plus `arch-install-scripts sbctl btrfs-progs cryptsetup gptfdisk tpm2-tools git usbguard whois aios-cli aios-base cachyos-keyring cachyos-mirrorlist cachyos-v3-mirrorlist`. Bootstrap needs the CachyOS keyring and mirrorlists on the live system.
- `airootfs/usr/local/bin/aios-install` and `airootfs/usr/local/lib/aios-install/*.sh`.
- `efiboot/loader/entries/`: `01-aios-linux.conf` (default), `03-aios-serial.conf` (the same plus `console=ttyS0,115200`; the second menu entry) and `04-aios-memtest86+x64.conf`. releng's speech entry is dropped.
- `airootfs/etc/systemd/system/aios-install-auto.service` runs `aios-install --auto`:
  - `ConditionVirtualization=vm`, so it never starts on real hardware.
  - `After=… pacman-init.service`, so the keyring check (§6.2 step 1) sees the populated keyring.
  - stdout and stderr go to `journal+console`, with `LogRateLimitIntervalSec=0` so journald drops no installer line.
- `airootfs/etc/systemd/system/serial-getty@ttyS0.service.d/autologin.conf`: root autologin on the live ISO only.
- The build repo is copied into the ISO at `airootfs/opt/aios-repo/`, so the installer can seed `/persist/aios/repo` without network.
- `iso/build-profile.sh` assembles `iso-build/` without root:
  - It writes its `.aios-iso-build` marker right after creating the directory, and only ever replaces a directory that has the marker. A run that failed half way can be repeated.
  - It accepts the keys file only as `make keys` writes it: comment lines plus exactly one `AIOS_CACHYOS_KEYS="<fingerprints>"` line, since the installer sources it as root.
- `make iso` writes `iso-build/` without root (the profile, `pacman.conf`, the installer, `/opt/aios-repo`, `keys.sh`), clears `build/iso-work`, then runs `sudo mkarchiso -v -w build/iso-work -o out iso-build/`. The developer runs it.
  - `make iso SUDO=` builds unprivileged (archiso ≥ 89). mkarchiso then leaves files owned by the user's subordinate IDs, so the work directory is cleared with `unshare --map-auto --map-root-user rm -rf --one-file-system`. This needs `/etc/subuid` and `/etc/subgid` ranges for the user.
  - If clearing fails, make prints a hint and stops. If rm reported "different device" or "Device or resource busy", an interrupted build left mounts under `build/iso-work`: unmount them (`findmnt -R build/iso-work`; `umount -R …`). If it reported "Permission denied", clear the directory with the same mode that built it (`sudo`, or `SUDO=` for an unprivileged build). `make clean-iso` clears the work directory the same way.

### 6.2 `aios-install` (bash, `set -euo pipefail`, shellcheck-clean, helpers in `lib/` unit-tested with bats)

**Modes:**
- **Interactive:** prompts for disk, hostname, username, user password, LUKS passphrase, signing passphrase and timezone.
- **Unattended:** `--config <file>`, or automatically when `/sys/firmware/qemu_fw_cfg/by_name/opt/aios/install.conf/raw` exists. `--auto` (the ISO's `aios-install-auto.service`) installs from that fw_cfg file, and exits 0 when there is none.
  - `KEY=value` lines: `DISK HOSTNAME USERNAME USER_PASSWORD LUKS_PASSPHRASE SIGNING_PASSPHRASE TIMEZONE WIPE EXTRA_CMDLINE`. `SIGNING_PASSPHRASE` needs at least 8 characters and must differ from `LUKS_PASSPHRASE`.
  - Values are parsed by a whitelist parser, never `source`d. `EXTRA_CMDLINE` words may only hold letters, digits and `. _ , : = / + -`. There's no `@`, so no word can carry a manifest placeholder.
  - A `--config` file that group or others can read gets a warning. The summary says to delete the file.
- **`--dry-run`:** prints the commands that would change the system and runs only the read-only queries. Queries about what those commands would have created are skipped: the new partitions aren't checked, and the LUKS UUID is the placeholder `00000000-0000-0000-0000-000000000000`. So a dry run also works on a real machine.
- **Secrets:**
  - They reach programs only on stdin, never in argv, the log or the dry-run output.
  - The installer refuses to run under xtrace (`bash -x`, `SHELLOPTS=xtrace`).
  - It unsets the user password once it is hashed (step 1), and the LUKS passphrase after step 4.

**Steps:**
1. Preflight. Everything that can fail without touching the disk fails here:
   - `/sys/firmware/efi` exists and `/dev/mapper/aios` doesn't. `/mnt/aios-top`, `/efi` and `/var/lib/sbctl` aren't mount points yet.
   - `DISK` is a whole, writable block device of at least 16 GiB with no mounted filesystem.
   - `DISK` isn't the live medium. The `/run/archiso/bootmnt` source's device stack is walked down with `lsblk -nrso NAME,TYPE`, so a medium on a partition or a device-mapper target (Ventoy) still protects the disk below it.
   - Nothing holds `DISK`: `lsblk` lists no child other than partitions, and `/sys/class/block/<dev>/holders` is empty for the disk and every partition. Otherwise it stops with `<disk> is in use by <holder> (LVM/MD/dm); deactivate it first`.
   - The disk's `diskseq` (`/sys/class/block/<dev>/diskseq`), model, serial and size are recorded.
   - Network: `curl -fsI` (HTTP errors fail too) to `https://geo.mirror.pkgbuild.com`, and to `cachyos.db` on the first `https` `Server` of `/etc/pacman.d/cachyos-mirrorlist`.
   - x86-64-v3 detection (`/lib/ld-linux-x86-64.so.2 --help` lists "x86-64-v3 (supported, searched)"). If v3 isn't supported, the v3 CachyOS repos are dropped from the generated `pacman.conf`.
   - The live keyring trusts exactly the pinned CachyOS keys and exactly the pinned aios-local key, `repo@aios.invalid` (step 9). The live ISO's aios-base ships that key as a pacman keyring, so `pacman-init.service` trusts it.
   - The filled-in manifest (and, without v3, the stripped `pacman.conf`), the yescrypt hash of `USER_PASSWORD` (`mkpasswd`) and the `usbguard generate-policy` output are made now and kept in memory. Steps 6 and 12 write them.
2. Confirm the wipe:
   - It shows the recorded model, serial, size and diskseq, and `lsblk -o NAME,SIZE,FSTYPE,LABEL,MODEL <disk>`.
   - Interactive mode requires typing the disk path; unattended mode requires `WIPE=yes`.
3. Partition:
   - Re-read the diskseq. If another disk now has the name, stop with `disk changed since validation`, before anything is written.
   - `wipefs -a`, `sgdisk --zap-all`, then `-n1:0:+2G -t1:EF00 -n2:0:0 -t2:8309`.
   - `udevadm settle`, then `blockdev --rereadpt`. While udev still has a new partition open the re-read fails with EBUSY, so it is tried up to five times; after that the failure is fatal.
   - `udevadm settle` again. Then exactly partitions 1 and 2 must exist.
   - `wipefs -a` on both new partitions, so an old signature inside them (a LUKS header, a btrfs superblock) can't confuse blkid.
   - `mkfs.fat -F32 -n EFI`.
4. Encrypt:
   - `cryptsetup luksFormat --type luks2 --pbkdf argon2id` (passphrase from stdin), then `cryptsetup open … aios`.
   - `systemd-cryptenroll --recovery-key`, with the key printed and saved nowhere.
   - On a terminal (but not with `--auto`), wait for Enter: `Press Enter after writing down the recovery key`.
5. `mkfs.btrfs -L aios /dev/mapper/aios`. Mount the top level and create `@gens`, `@persist`, `@home` and `@log` (verified boot spec 2026-12-18 §4.4: the root skeleton ships in the generation images, from `aios-base`). Preflight also wants `mkfs.erofs` and `veritysetup`, which bootstrap runs on the live system.
6. Copy `/usr/share/aios/defaults/manifest` to `@persist/aios/config`, substituting hostname, username, timezone and `EXTRA_CMDLINE`. Then `git init`, commit "aios: initial manifest". Write the yescrypt hash from step 1 to `@persist/aios/secrets/passwd/<user>` (0600). Copy `/opt/aios-repo` to `@persist/aios/repo`.
7. Mount the ESP at `/efi` on the live system, where the installed system mounts it too.
8. Secure Boot keys, in a tmpfs (tracked) at `/run/aios-install/keys`:
   - Bind its `sbctl/` to the live system's `/var/lib/sbctl` (tracked), then `sbctl create-keys`.
   - The PCR policy key pair: `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072` into `pcr/tpm2-pcr-private-key.pem`, `openssl pkey -pubout` into `pcr/tpm2-pcr-public-key.pem`. On a machine whose TPM cannot load RSA 3072, `-algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve` instead; on one that can load neither, RSA 3072 all the same, and the disk is not bound to that TPM. Never RSA 2048 (code scanning alerts #84 and #88; verified boot spec 2026-12-18 §3.5).
   - Then `aios bootstrap` (step 9) can sign.
9. `aios bootstrap --target /mnt/aios-top --esp /efi --manifest /mnt/aios-top/@persist/aios/config/manifest.toml --luks-uuid <uuid> --keys /run/aios-install/keys`.
   - It takes `--luks-uuid` (from `cryptsetup luksUUID`). Its pacstrap verifies with, and copies, the live keyring. So step 1 checks that this keyring trusts exactly the CachyOS keys and the aios-local key pinned in `installer/lib/keys.sh`, which `make keys` (part of `make iso`) generates from the build host's keyring and `build/keyring/aios-trusted`.
10. `bootctl install --esp-path=/efi`. Write `loader.conf` (`default aios-gen-*-cachyos*`, `timeout 3`, `editor no`). Sign `systemd-bootx64.efi` and `BOOTX64.EFI` with `sbctl sign -s`. With the ESP at `/efi`, the paths sbctl saves in its database (`/efi/EFI/...`, sealed into the keystore in step 12) are the ones the installed system re-signs.
11. If `sbctl status` reports Setup Mode, run `sbctl enroll-keys --microsoft`. If that fails, the install still completes, and the summary points to `aios secureboot enroll`.
12. Seal the keys: `aios keys seal --from /run/aios-install/keys --store /mnt/aios-top/@persist/aios/keys/signing.luks`, the signing passphrase on stdin; then forget the passphrase. The tmpfs mounts go with the cleanup in step 14.
13. Write the USBGuard rules from step 1 to `@persist/var/lib/usbguard/rules.conf` (§5.5).
14. Finish:
   - Unmount everything and `cryptsetup close aios`.
   - Print the summary: the recovery key reminder, `aios secureboot enroll` (if not enrolled), `aios tpm enroll`, keeping the signing passphrase, and for `--config`, deleting the config file.
   - Exit 0. Only `--auto` reboots. Otherwise the summary says to remove the install medium and reboot.

**Failure cleanup** (the EXIT trap, §7):
- Each mount, and the LUKS open, is tracked before its command runs.
- The trap runs without errexit and ignores further INT, TERM and SIGPIPE. A closed, read-only or broken-pipe stderr doesn't stop it.
- It unmounts the tracked mounts newest first with `umount -R` (lazily if busy), each only if `mountpoint -q` says it's mounted. The step 1 mount point check makes sure the trap never unmounts something this run didn't mount.
- Then, if `/dev/mapper/aios` exists, it unmounts everything else mounted from it, deepest first (`findmnt -rno TARGET -S /dev/mapper/aios`), and closes it.
- It names the failed step, and says whether the disk was changed yet (it is from step 3 on). A failure after step 14 has unmounted everything (the reboot, say) leaves AIOS installed, and the trap says so.

## 7. Error handling summary

| Failure | Behavior |
|---|---|
| Invalid manifest | `plan`/`apply` refuse with `manifest.toml:line:col: <reason>`. Nothing changes |
| Any apply step fails | Candidates and the candidate root are deleted, the lock is released, and the command exits non-zero with `aios: step <name> failed: <detail>`. The booted gen is untouched. A panic cleans up the same way. If the candidate tree won't unmount, its subvolumes are kept for the next boot to delete |
| A failure after the commit point (§4.3 step 11: fallback UKI rename, ESP fsync, `bootctl set-default ""`, deleting `@root-cand`, unmounting the top level) | gen-N+1 is installed, so the command prints `aios: warning: <detail>` for each and exits 0. A failed fsync also skips `bootctl`, leaving the boot default as it was |
| `aios bootstrap` on a target that already holds generations | Refused in step `mount-top`, before anything is run on or deleted from the target |
| Power loss mid-apply | Stale `@*-cand` subvolumes are removed by `aios-root.service` at next boot and by the next apply |
| ESP full | Auto-gc respecting protected gens. If still short, abort before finalizing |
| Signing a UKI or systemd-boot fails, or the check finds no valid signature | Abort before finalizing. Nothing is copied to the ESP (§4.3 step 9) |
| Gen fails health check | Not blessed. After 3 tries systemd-boot boots the next entry. `aios status` lists it as bad |
| Generation subvolume missing at boot | `aios-root.service` fails with a clear message and the boot stops. The initrd's root account is locked, so no emergency shell opens. Recovery: choose another boot entry (the menu still lists other gens) or boot the ISO, with Secure Boot disabled once the own keys are enrolled (§11 item 15) |
| A missing or non-regular image file, a symlink at `@gens`, the generation or its files, an image without `/usr/lib/aios/generation/etc` or `/usr/lib/aios/skeleton`, or a live/candidate name that isn't a subvolume, at boot | `aios-root.service` fails before deleting anything, with the same recovery |
| An image that does not verify (a wrong root hash, or a block that doesn't match its hash; code scanning alert #59) | `veritysetup open` or the erofs mount fails: "aios: generation N does not verify — pick another boot entry", before anything is deleted. A counted generation falls back after 3 boots like a failed health check |
| `@etc-live` fails to mount in the initrd | `sysroot-etc.mount` is required by `initrd-fs.target`, so the boot stops, with the same recovery |
| Concurrent `aios` commands | The second exits 1: "another aios operation is running" |
| Runtime edits to `/etc` | Allowed, but discarded at reboot. `aios status` lists them |
| Installer step fails | Stop with the step name. The trap unmounts what the run mounted and anything else on `/dev/mapper/aios`, then closes LUKS (§6.2). Before step 3 nothing on the disk has changed. From step 3 on, the disk is left in an undefined state and the user re-runs the installer |

## 8. Session for v0.1

The Base ISO includes no desktop. The Cockpit sub-project picks the compositor. The default manifest boots to a TTY login (plus serial console via `EXTRA_CMDLINE` in e2e). Daily-driving starts after Sentinel + Cockpit.

## 9. Testing

| Layer | Tooling | What |
|---|---|---|
| Rust unit/golden | `cargo test --workspace` | Manifest validation (each rule), gen naming/counter/GC, renderers (golden files), planner diff, argv sequences for apply/bootstrap/rollback/gc/secureboot/tpm with the fake runner, cleanup on a failure injected at every step |
| Shell | `shellcheck`, `bats` | `aios-root.sh` with a fake `btrfs`/`mount`/`umount`/`veritysetup` on PATH and a recording `cp` (`AIOS_CP`), all with failure injection, a fake `/proc/cmdline` and a directory standing in for the mounted image (env overrides): normal boot, missing gen or `@gens`, a missing or non-regular image file, no, invalid or conflicting `aios.gen`/`aios.usrhash` (systemd's `usrhash=` is no stand-in), an image that fails verity or the erofs mount, an image without its `/etc` or skeleton, stale candidates, nested subvolumes (including one named like a top-level subvolume), a non-subvolume or a symlink (also dangling) at a live or candidate name, a symlink (also dangling) at `@gens`, the generation or either image file, and copy/unmount failures. The fake `btrfs` resolves symlinks the way btrfs-progs does, so a missing check would delete the link's target. `tests/bats/pacstrap-layout.bats` runs real pacman in an unprivileged user namespace, with `filesystem` and `pacman` from the local package cache (it skips without them, or without user namespaces): an empty database conflicts with a skeleton-shaped root, an empty root with `DBPath` in its `/usr` takes both, and a database that owns them takes them over the skeleton again (apply). `aios-health.sh` with fake `findmnt` (SOURCE, FSTYPE, OPTIONS; including stacked mounts), `dmsetup` and cmdline. `base-pkgbuild.bats` runs `aios-base`'s `package()` and checks the skeleton it ships against `skeleton_entries`. The installer's tests are listed below the table |
| Units | `systemd-analyze verify` | `aios-root.service`, `sysroot-etc.mount`, `aios-health.service`, the ISO's `aios-install-auto.service` |
| Packaging | `makepkg` in `make repo`, `namcap` if available | PKGBUILDs build |
| E2E | `make e2e`: pytest harness in `tests/e2e/`, QEMU (`-enable-kvm -cpu host -m 4G`), OVMF `OVMF_CODE.secboot.4m.fd` + a copy of the vars, `swtpm` socket TPM 2.0, a 20 GiB qcow2 | Boots the ISO once, with the fw_cfg install config and `-no-reboot`, so QEMU exits when the installer reboots. Then it powers on from the disk alone, without the CD-ROM, fw_cfg or `-no-reboot` (the ISO's `--auto` would install again), and keeps the vars copy, the swtpm state, the disk and `-cpu host`. Later reboots are guest reboots. It drives the serial console via a unix socket: install → reboot → LUKS passphrase → log in as the test user → assertions (a)–(g) from §1. An install wait fails at once on `aios-install: error: …` or the trap's `step N (name) failed`, quoting the line. A failed run keeps the disk and TPM state in `build/e2e/`, and `--keep-vm` keeps them after a pass too. Also the private mount namespace (§4.2), which only a real root run exercises: after the apply in (d), no mount at or under `/run/aios` appears in the host namespace (`findmnt -rno TARGET`, filtered for `^/run/aios(/|$)`; `findmnt -Rn /run/aios` prints nothing when `/run/aios` itself isn't a mount point, so it can't fail). After (f), a second apply without a reboot in between (`aios apply --yes --upgrade`) succeeds, and no mount is left at or under `/run/aios` before or after it (same check). Each apply copies its UKIs to the ESP through the `/efi` automount, so its success shows that host mounts still propagate into the namespace. An apply killed with SIGKILL mid-build isn't exercised. Needs `out/aios-*.iso` |

The installer's bats tests use fake `lsblk`, `findmnt`, `mountpoint` and `curl`, and a fake sysfs:
- **`lib/` helpers:**
  - the config parser (rejects unknown keys, shell metacharacters and `@` in `EXTRA_CMDLINE`);
  - disk validation (holders, the live medium's device stack, diskseq, exactly two new partitions);
  - the network probes and v3 detection parsing;
  - the partition table re-read, retried while busy;
  - the cleanup: newest first, then the mapping's other mounts deepest first, with a closed, read-only or broken-pipe stderr, and through a second interrupt.
- **`aios-install` itself, in dry-run mode:**
  - golden command lists (virtio and NVMe disks, a path with spaces) and the exact read-only queries;
  - a failure injected at a step;
  - a disk that changes before the wipe;
  - the reboot rule, and the Enter prompt on a terminal (under `script`);
  - the passwords unset once used.
- **The ISO and the Makefile:** `make iso-check` checks the profile without building it. `tests/bats/makefile.bats` runs the `make iso` cleanup and the venv rule with fake tools.

`make check` = `cargo test --all-features` + `cargo clippy -D warnings` (with and without features) + the release-binary check for test hooks (§4.5) + shellcheck + bats + `systemd-analyze verify` + the e2e harness's unit tests (`make e2e-unit`). It needs no root and no VM. Without a system pytest, `make tools` installs a hash-pinned one into `build/venv/`. The venv is keyed on the Python minor version (`build/venv.python`), so a Python upgrade rebuilds it.

## 10. Repository layout

```
AIOS/
├─ Makefile                 check (rust-check shell-check bats-check unit-check e2e-unit) | release-check | tools | repo | keys | iso-build | iso | iso-check | clean-iso | e2e
├─ aios-cli/                Rust workspace (§4.5)
├─ initrd/                  aios-root.sh, aios-root.service, sysroot-etc.mount, install/aios hook
├─ base/                    aios-base payload (sysctl, cmdline, NM, resolved, zram, health)
├─ manifest/                default manifest repo (manifest.toml, files/, home/)
├─ packaging/               PKGBUILDs: aios-cli, aios-base
├─ iso/                     archiso profile
├─ installer/               aios-install + lib/
├─ tests/                   bats/ (with fakes/), e2e/; the Rust tests live in each crate's tests/
└─ docs/superpowers/        specs/, plans/
```

## 11. Open follow-ups (tracked, not blocking v0.1)

1. Signed NVIDIA modules under lockdown (§5.4).
2. Done (code scanning alert #58): `make repo` signs the `aios-local` packages and database with a build-host key that aios-base ships as a pacman keyring; the installed system requires those signatures, validation refuses a `pacman.conf` that turns them off, and every build verifies with a fresh keyring (§4.3 step 4, §4.6; `2026-12-18-verified-boot-chain-design.md` §2).
3. "Block USB while locked" (Cockpit).
4. Offline install from the ISO's local repo.
5. Managed home paths for the compositor chosen by the Cockpit, plus `~/.config/systemd/user.conf` (§4.4).
6. Network trade-offs (§5.5): a manifest switch for loose `rp_filter` on multi-homed/VPN hosts, IPv6 DoT resolvers, and opt-in forward rules for rootful container/VM NAT. A captive portal's login: `aios-portal`; letting only the browser that logs in use the network's DNS servers would keep the machine's other lookups from them.
7. Done (code scanning alert #56): `aios home bind` (§4.4) replaced the fstab home binds. It runs once per boot, before `systemd-user-sessions.service`: no user code runs before it, and once it has run the user can neither unmount a bind nor rename a pinned parent, so the per-login re-check this item first planned has nothing left to catch.
8. Done: apply and bootstrap load, validate, plan, build and commit one manifest tree, checked out from git into a private tmpfs (§4.3 step 1).
9. Done: each signature is checked with `sbctl --disable-landlock verify --json` (§4.3 step 9).
10. Done (code scanning alerts #57, #67 and #59): runtime root could persist through the signing keys (they lived in `/persist`, so root could sign a UKI of its own that PCR 7 still accepted) and through the generation subvolumes it could write. The keys are in a passphrase-locked keystore and every UKI carries a signed PCR 11 policy (`--tpm2-public-key-pcrs=11`), and every generation boots its `/usr`, `/etc` and root skeleton from a dm-verity EROFS image whose root hash is on the signed UKI cmdline (§2, §3; `2026-12-18-verified-boot-chain-design.md` §3, §4).
11. Done: apply replaces an outdated or badly signed systemd-boot on the ESP with the candidate's, signed (§4.3 steps 9 and 11).
12. Done: the hardening cmdline comes from the candidate's `/usr` (§4.3 step 5).
13. Package paths outside `/usr` and `/etc` need `zz-aios-pkgdirs.conf` (§4.3 step 5), which can't bring back a package's regular files. Each generation now carries its own root skeleton in its verified image (from `aios-base`, so changing it no longer needs a reinstall); a skeleton built with each generation from what its packages put outside `/usr` and `/etc` would carry those files too.
14. AppArmor profiles are minimal: only the profiles the packages ship are enforced (§5.5). AIOS adds none for its own units or for common network-facing and user-facing programs.
15. The unsigned ISO can't boot with Secure Boot enforced once the own keys are enrolled: archiso's systemd-boot is signed by neither those keys nor Microsoft's. Recovery from the ISO means disabling Secure Boot in the firmware first and enabling it again afterwards. While it is off, PCR 7 differs, so the TPM won't unlock LUKS: use the passphrase or the recovery key. Fix: sign the ISO's boot chain with the own key (or boot it through shim).
16. Post-quantum package signatures: the aios-local repo key is ECDSA P-384 (code scanning alert #72), which the NSA's PP-26-4956 advisory still accepts, but which Shor's algorithm would break. Move it to an RFC 9980 ML-DSA composite once pacman's GnuPG can verify one (GnuPG plans it for 2027).
