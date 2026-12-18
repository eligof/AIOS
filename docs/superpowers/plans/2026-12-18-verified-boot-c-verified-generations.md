# Verified Boot Part C — Verified Generations Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close code scanning alert #59: every boot runs `/usr` from a dm-verity EROFS image whose
root hash is in the signed UKI cmdline, and `/etc` and the root are rebuilt from that image, so
nothing runtime root writes on disk changes what a later boot runs.

**Architecture:** Spec `docs/superpowers/specs/2026-12-18-verified-boot-chain-design.md` §4, with
the decisions below. A generation is the btrfs subvolume `@gens/NNNN` holding `usr.erofs`,
`usr.verity` and an informational `generation.toml`. apply builds the image in a new `image` step
and puts `aios.usrhash=<hash>` on the UKI cmdline. The initrd opens verity, copies the image's
`/usr/lib/aios/generation/etc` and `/usr/lib/aios/skeleton` into fresh `@etc-live`/`@root-live`.

**Tech Stack:** Rust (aios-exec, aios-gen, aios-render, aios-manifest, aios), POSIX sh (initrd,
health), bash (installer, PKGBUILD), bats, pytest e2e (QEMU).

---

## Decisions (where spec §4 is silent or does not match the code)

1. **`@gens/NNNN` is a subvolume**, not a plain directory: `btrfs::create`, `delete_recursive`,
   `is_subvolume_root` and `FakeRunner::emulate_subvolumes` all apply unchanged. `@gens` itself
   is a subvolume the installer creates (step 5).
2. **Complete generation** = `@gens/NNNN` (4 digits, not `0000`) that is a subvolume root, not a
   symlink, holding `usr.erofs` and `usr.verity` as regular files (not symlinks).
   `aios_gen::parse_gen_dir(name) -> Option<GenId>`; `aios_gen::parse_image_tmp(name)` for
   `.NNNN.tmp`. `usr_subvol`/`etc_subvol`/`parse_subvol`/`SubvolKind`/`list_complete` go.
   `GenId::gens_dir()` = `"@gens/NNNN"`.
3. **N+1** = highest `@gens/NNNN` name + 1 (complete or not; `.tmp` ignored).
4. **gc and the in-flight image:** `gc_mounted` (also apply's `esp-space`) never touches
   `.NNNN.tmp`. The `aios gc` command (exclusive lock, so no apply runs) deletes them after
   `gc_mounted`; apply's `prepare-candidate` deletes stale ones. UKIs of a gen without a complete
   `@gens/NNNN` are still deleted (except booted), as today.
5. **gen list metadata:** the `image` step copies `<cand>/etc/aios/generation.toml` to
   `@gens/.NNNN.tmp/generation.toml`; `aios gen list` reads it (display only, never trusted).
6. **No top-level mount** for `plan` and `status` drift: both read
   `<layout.usr>/lib/aios/generation/etc` (the booted, verified image). New `Layout.usr`
   (`AIOS_USR`, default `/usr`; `under(root)` = `root/usr`).
7. **pkgdirs:** the skeleton is `<cand>/usr/lib/aios/skeleton` (the one the next boot uses; in
   bootstrap aios-base is installed by then); the previous pkgdirs come from
   `<layout.usr>/lib/aios/generation/etc/<PKGDIRS_CONF>`. A missing skeleton is an error.
8. **fsync:** no per-file fsync; finalize's `btrfs filesystem sync` after the `.tmp` rename
   flushes data and metadata (BTRFS_IOC_SYNC) before the UKI commit.
9. **`/usr/lib/aios/generation`** is created mode 0700 (the copied `/etc` holds `shadow`).
10. **veritysetup:** plain `veritysetup open DATA aios-usr HASH ROOTHASH` (there is no
    `--panic-on-corruption=no`; the spec text is wrong). Both a failed `open` and a failed erofs
    mount die with `generation N does not verify — pick another boot entry`.
11. **Initrd `cp`:** coreutils `cp` installed at `/usr/lib/aios/initrd/cp` (`add_binary
    /usr/bin/cp /usr/lib/aios/initrd/cp`), so busybox's `cp` applet can't shadow it;
    `AIOS_CP` overrides it in bats. `AIOS_VERITYSETUP` likewise.
12. **Reserved cmdline keys** add `mount.usrfstype`, `aios.usrhash`, `usrhash`, `roothash`.
13. **Core packages** add `erofs-utils` (18). aios-cli depends add `erofs-utils cryptsetup`;
    the ISO gets `erofs-utils` (bootstrap runs `mkfs.erofs` there); installer TOOLS add
    `mkfs.erofs veritysetup`.
14. **e2e #59 test:** a counted (not yet blessed) generation whose `usr.erofs` superblock magic
    byte (offset 1024) is zeroed stops in the initrd on each of 3 boots (power-cycled); the 4th
    boots the previous good generation and the corrupted one is bad. A rollback to a corrupted
    *blessed* generation has no counter, so it stops at the initrd every boot — not testable
    without the boot menu. The e2e disk grows to 40G (one compressed `/usr` per generation).
15. **Skeleton:** `installer/lib/skeleton.sh` keeps `skeleton_entries`; `blank_skeleton` becomes
    `make_skeleton DIR` using plain `install`/`ln` (its only caller becomes the PKGBUILD).

## Tasks

### Task 1: aios-gen — generations in `@gens`
Files: `aios-gen/src/id.rs`, `lib.rs`, `meta.rs` doc; tests in `id.rs`.
- `GenId::gens_dir()`, `GenId::image_tmp()` (`@gens/.NNNN.tmp` → name `.NNNN.tmp`).
- `parse_gen_dir(&str) -> Option<GenId>`, `parse_image_tmp(&str) -> Option<GenId>`.
- Remove `usr_subvol`, `etc_subvol`, `parse_subvol`, `SubvolKind`, `list_complete`.
- Tests: valid/invalid names (`0000`, `007`, `00070`, `abcd`, `.0007.tmp`, `0007.tmp`).

### Task 2: Layout `usr`
`aios-exec/src/layout.rs`, `tests/layout.rs`: field `usr` (`AIOS_USR`, `/usr`), `under()`,
`gens()` = `top/@gens`, `gen_dir(gen)`, `image_tmp(gen)`. Helper
`generation_etc(usr) = usr/lib/aios/generation/etc`, `skeleton(usr)`.

### Task 3: complete-generation listing
`aios-exec/src/gens_fs.rs` (new): `list_gens(runner, layout) -> Result<Vec<GenId>>` (complete,
ascending), `list_gen_names(layout)` (every `NNNN` name), `list_image_tmps(layout)`,
`check_gen(runner, layout, gen) -> Result<(), String>` (the rollback check:
"@gens/NNNN is missing | is a symlink, not a subvolume | is not a subvolume | has no usr.erofs |
usr.erofs is not a regular file"). Unit tests over a temp dir with `emulate_subvolumes`-style
markers (FakeRunner's `is_subvolume_root`).

### Task 4: apply — mount_top, prepare-candidate, pkgdirs
- `mount_top`: ids from `list_gen_names`; `@gens` missing → `"{top}/@gens is missing"`.
- `prepare_candidate`: delete stale `.NNNN.tmp` (apply); apply mode: create 3 subvolumes then
  `cp -a -T {usr} {top}/@usr-cand`, `cp -a -T {usr}/lib/aios/generation/etc {top}/@etc-cand`,
  `cp -a -T {usr}/lib/aios/skeleton {top}/@root-cand`; missing sources → `"{path} is missing"`.
  Bootstrap: 3 empty subvolumes. No `@blank`.
- pkgdirs per decision 7.
- Goldens: `apply_golden.rs` APPLY/BOOTSTRAP, `apply_prepare.rs`, `common/mod.rs` fixture
  (`@gens/0006`, `@gens/0007` with files; `{usr}` placeholder holding generation/etc and
  skeleton; no `@blank`).

### Task 5: apply — `image` step
`steps.rs` `Step::Image` ("image"), `apply/image.rs`, `Run.usrhash: Option<String>`,
`Run.image_tmp: bool`, cleanup deletes `@gens/.NNNN.tmp` when set.
1. `btrfs subvolume create {top}/@gens/.NNNN.tmp`
2. remove `{cand}/usr/lib/aios/generation` (in-process), mkdir 0700, then
   `cp -a -T {cand}/etc {cand}/usr/lib/aios/generation/etc`
3. copy `{cand}/etc/aios/generation.toml` → `{tmp}/generation.toml` (in-process)
4. `mkfs.erofs -zzstd {tmp}/usr.erofs {cand}/usr`
5. `veritysetup format {tmp}/usr.erofs {tmp}/usr.verity` → `parse_root_hash(stdout)`:
   exactly one `Root hash:` line, 64 lowercase hex; else error.
Tests: hash parser (good, uppercase, short, two lines, none); golden lines; failure deletes tmp.

### Task 6: uki cmdline + render
- `aios-render/src/cmdline.rs`: `mount.usr=/dev/mapper/aios-usr`, `mount.usrfstype=erofs`,
  `mount.usrflags=ro`; `rootflags=subvol=@root-live,compress=zstd` stays. Tests updated.
- `uki.rs`: write `{build_dir}/cmdline` = trimmed `{cand}/etc/kernel/cmdline` +
  ` aios.usrhash=<hash>\n`; ukify `--cmdline=@/var/tmp/aios/cmdline`. Test the file content.
- `validate.rs` reserved keys (decision 12) + test.

### Task 7: finalize, gc, gens, rollback, plan, status
- finalize: UKI tmp copies, `umount -R cand`, rename `.NNNN.tmp` → `NNNN`, `btrfs filesystem
  sync`, main UKI rename; after_commit deletes all three candidates (warnings).
- gc per decision 4 (+ `aios gc` deletes `.tmp`); `gen_rows` reads `@gens/NNNN/generation.toml`;
  rollback uses `check_gen`; plan/status per decision 6 (no `with_top`).
- Tests: `tests/boot.rs`, `tests/inspect.rs`, `aios/tests/cli.rs` fixture (`@gens`).

### Task 8: core packages
`CORE_PACKAGES` + `erofs-utils` (count 18), aios-cli PKGBUILD depends, `iso/packages.x86_64`,
`tests/bats/iso-profile.bats`, installer TOOLS.

### Task 9: initrd
`initrd/aios-root.sh` per spec §4.3 + decisions 10/11 (top always `umount -l`),
`aios-root.service` `Before=sysusr-usr.mount`, `install/aios` (`add_module dm-verity loop erofs`,
`add_binary veritysetup`, `add_binary /usr/bin/cp /usr/lib/aios/initrd/cp`, help text). bats:
`aios-root.bats` rewrite (happy path, usrhash missing/malformed/conflicting, symlinked
`@gens`/gen/image, missing gen, missing file, veritysetup fails, mount fails, stale deletes,
/var/tmp), `install-hook.bats`, new fakes `veritysetup`, `cp` (record + real copy) in
`Makefile` `BASH_SCRIPTS`.

### Task 10: health
`base/aios-health.sh`: `aios.usrhash` parse (same rules), `/usr` fstype erofs, source
`/dev/mapper/aios-usr`, ro; `dmsetup table aios-usr` field 12 (digest) = hash; `AIOS_DMSETUP`.
Fakes `findmnt` (SOURCE/FSTYPE) and `dmsetup`. bats updated.

### Task 11: installer + aios-base skeleton
Step 5 creates `@gens` (no `@blank`); `make_skeleton`; PKGBUILD builds
`/usr/lib/aios/skeleton` from `skeleton_entries`, depends add `cryptsetup erofs-utils`.
bats: installer-dryrun golden, installer-target, pacstrap-layout, a PKGBUILD skeleton test.

### Task 12: e2e
`vm.py` disk 40G; `assert_verified_usr(machine)` (erofs on `/dev/mapper/aios-usr`, ro,
`dmsetup table` digest = cmdline `aios.usrhash`) in test_02/06/07; test_02 drops `/usr` from the
compress check; new `test_13_a_tampered_image_does_not_boot` (decision 14; boots after test_12
answer the TPM2 PIN). Timeouts as measured.

### Task 13: docs
Base ISO spec §2, §3, §4.2, §4.3, §4.6, §6.2, §7, §9, §11 item 10 done; verified-boot spec §4
"as built" with the decisions above.

## Verification
`make check`; `make iso SUDO=`; `make e2e` (test_e2e 13/13, test_sentinel).
