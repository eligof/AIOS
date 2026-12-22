# AIOS — Verified Boot Chain Design

Closes code scanning alerts #57, #58, #59 and #67 (base ISO follow-ups #2 and #10,
`2026-11-03-base-iso-design.md` §11). Decisions taken 2026-12-18: passphrase-locked
signing keys, dm-verity `/usr` images, the local repo signed at build, and a separate PR
for each of the three parts below.

## 1. Threat model

The attacker has root on the running system for a while — through a local exploit, say —
and wants either to survive a reboot or to get the disk key. This is a root that does not
watch the user run `aios apply`.

Today every anchor that the next boot or the next apply trusts can be written by that
root:

| Anchor | Where | Alert |
|---|---|---|
| Secure Boot `db` key | `/persist/var/lib/sbctl` (plain files) | #57, #67 |
| TPM policy | PCR 7 only: any UKI signed with that key unseals | #57, #67 |
| Local repo | `/persist/aios/repo`, `SigLevel = Optional TrustAll` | #58 |
| pacman keyring | `/etc/pacman.d/gnupg`, master secret key included | #58 |
| Generations | `@usr-gen-N`, `@etc-gen-N`: the read-only flag is a btrfs property | #59 |
| Root skeleton | `@blank`: same | #59 |

**Goal:** after this design, nothing that root can write at runtime changes what a later
boot runs or what a later apply installs without being detected. The only exception is
an apply that root watches.

**Out of scope:**
- **Root present during an apply,** a `tpm enroll` or a `secureboot enroll`. It can
  capture the signing passphrase or read the unlocked keys from the apply's memory.
  Accepted: the user decided this.
- **Denial of service.** Root can delete images, the keystore or the ESP, and can wipe
  the disk.
- **Physical attacks** beyond what Secure Boot and the TPM already cover.
- **The unsigned ISO** (§11 item 15).
- **Upgrading systems installed before this change.** No AIOS release exists, so they
  are reinstalled. Keeping the old boot path in the new initrd would keep an unverified
  boot path alive, which is exactly what #59 is about.

## 2. Part A — signed `aios-local` repo (#58)

### 2.1 The build key

- **Where:** `make repo-key` creates the repo signing key on the build host. It is an
  ECDSA P-384 GPG key (signing with SHA-384) with uid `AIOS local repository
  <repo@aios.invalid>` and no passphrase,
  kept in its own GnuPG home: `AIOS_REPO_GNUPGHOME`, default
  `~/.local/share/aios/repo-gnupg`, mode 0700.
- **Reuse:** if the home holds exactly one secret key, `make repo-key` reuses it. If it
  holds more than one, or its key is not ECDSA P-384, that is an error: the key is never
  rotated behind the developer's back.
- **Algorithm** (code scanning alert #72): NSA advisory PP-26-4956 (December 2026) flags
  EdDSA and the elliptic curves other than P-384 and P-521, so the key is P-384, not
  ed25519. Like every classical signature it would fall to a quantum computer running
  Shor's algorithm. pacman verifies through GnuPG, which has no post-quantum OpenPGP
  signature yet (RFC 9980's ML-DSA composites; GnuPG plans them for 2027). The move to
  ML-DSA is a follow-up for when pacman's GnuPG can verify it.
- **Why not under `build/`:** installed systems trust its fingerprint, so a clean build
  must not rotate it.
- **Never on an installed system:** only the public key ships.

### 2.2 Signing at build

`make repo` (which depends on `repo-key`):
1. Exports the public key to `build/keyring/aios.gpg`, and `build/keyring/aios-trusted`
   (`<fpr>:4:`), the pacman keyring format.
2. Builds every package with `makepkg --sign --key <fpr>`, with `GNUPGHOME` set to the
   build home.
3. Runs `repo-add --sign --key <fpr> --verify`, so `aios-local.db` gets a detached
   signature.

`aios-base` installs `aios.gpg` and `aios-trusted` from `$AIOS_KEYRING_DIR`, which
`make repo` passes, into `/usr/share/pacman/keyrings/`. A build without that directory
fails, so no `aios-base` ever ships without the key.

### 2.3 Pinning and the installer

- `make keys` (`installer/gen-keys.sh`) also pins the repo key: `AIOS_REPO_KEY=<fpr>` in
  `installer/lib/keys.sh`, read from `build/keyring/aios-trusted`.
- `iso-build` already runs `keys` and `repo`. It now runs `repo` first.
- The live ISO installs `aios-base`, so `pacman-init.service` (`pacman-key --populate`,
  all keyrings) trusts the repo key.
- The installer preflight checks that the live keyring trusts exactly the pinned key for
  `repo@aios.invalid`, using the same check as the CachyOS keys.

### 2.4 pacman configuration and its enforcement

- The default manifest's `[aios-local]` becomes `SigLevel = Required DatabaseRequired`
  (trust level `TrustedOnly`, pacman's default).
- `aios validate` (and with it `plan`, `apply` and `bootstrap`) refuses a manifest whose
  `/etc/pacman.conf` lets a repo with a `file://` server (or any other server that is not
  http, https or ftp, see below) through without a trusted signature. Both the package
  and the database level must be `Required`, and `TrustAll`
  is refused. pacman's own merge rules decide the levels: the per-repo `SigLevel` beats
  `[options]` for each of package and database separately, and an unset level takes
  pacman's default.
- **Why the check:** root can edit the manifest, and `commit-manifest` commits a dirty
  tree. Without the check, root would turn the check off and swap the packages in one
  step. The `aios` binary runs from a verified `/usr` (Part C), so the check holds.
- **What the check reads** (code scanning alerts #73, #78, #79):
  - `[files]` must declare `/etc/pacman.conf`, as a file with a source, not a symlink.
  - Each `Include` is read as pacman reads it: its lines count as if they stood at the
    `Include` line, so a `SigLevel` there counts for the including section. A `[files]`
    file with a source is read from that source, and may not include another file. A path
    `[files]` doesn't declare is a package's file, allowed only under `/etc/pacman.d/` (the
    mirrorlists). Refused: a `[files]` symlink at the path or at a directory above it, a
    glob (`*`, `?`, `[`, `\`), a relative path or `..`.
  - `GPGDir`, `HookDir`, `RootDir` and `DBPath` may only be `/etc/pacman.d/gnupg/`,
    `/etc/pacman.d/hooks/`, `/` and `/usr/lib/pacman/`; `XferCommand` is refused. The
    keyring step and pacman also get `--gpgdir /etc/pacman.d/gnupg` explicitly (§2.5).
  - Lines are split as pacman splits them: a NUL or a line over 4000 bytes (pacman reads
    4095 at a time) is refused, only C's spaces are trimmed, and a `file:` URL is matched
    in any case.
  - A `Server` is classified as pacman uses it, after its variables are expanded (code
    scanning alert #91). pacman replaces `$arch` with the first word of the first
    `Architecture` (split at spaces only, `auto` being the machine's, a later `[options]`
    counting too), then `$repo` with the section name. So in a section named `file`,
    `Server = $repo:///persist/aios/repo` is a `file://` server, and so is
    `Server = $arch:///persist/aios/repo` with `Architecture = file x86_64`. Only an
    `http://`, `https://` or `ftp://` URL, the scheme in any case, counts as remote. Every
    other server counts as local and needs `DatabaseRequired`: a `file:` URL, and anything
    that is still none of those after expansion, such as another variable (pacman leaves
    `${repo}` and `$REPO` as they are), a space in the scheme, or no scheme at all. The
    same holds for a server in an included `[files]` fragment, whose `$repo` is the section
    that includes it.
- The ISO build's `iso/pacman.conf.in` reads its own `build/repo` with `SigLevel = Never`.
  The build host built and signed the repo itself, and its keyring does not know the repo
  key; even `Optional` checks a signature that is there. The threat is the installed
  system.

### 2.5 A fresh keyring for every build

- **Why:** a generation's `/etc/pacman.d/gnupg` holds pacman's local master *secret*
  key, and root can read it at runtime. Packages signed with it would verify in any
  candidate that inherits that keyring.
- **Apply:** a new `keyring` step runs right after `assemble`, before `packages`. In the
  candidate:
  1. `rm -rf /etc/pacman.d/gnupg`
  2. `pacman-key --init --gpgdir /etc/pacman.d/gnupg`
  3. `pacman-key --populate --gpgdir /etc/pacman.d/gnupg`: all keyrings the candidate's
     `/usr` ships, which are those
     of the reviewed package set.
- **Bootstrap:** keeps its step after `pacstrap`, which now runs the same commands.
  - Its `--populate` names no keyring either, so the repo key is included.
  - pacstrap still verifies with the live keyring.
- **Result:** the keyring that verifies packages is always one no runtime root has seen.

### 2.6 Tests

- **Unit:**
  - The SigLevel evaluator: pacman's defaults, a per-repo override, the
    Package/Database prefixes, `TrustAll`, a repo with no `SigLevel`, an http, https or
    ftp repo's database left alone, and the server expansions of alert #91 (`$repo` in a
    section `file`, also from a fragment; `$arch`; an upper-case scheme; a server that is
    still not a network URL).
  - `validate` refuses `Optional TrustAll` for `[aios-local]`.
  - `validate` refuses each attack of alerts #73, #78 and #79 as reported: a fragment with
    `SigLevel = Never` and a `file://` server, `/etc/pacman.conf` as a symlink into the
    local repo or missing, and `GPGDir` in the local repo; and the includes, options and
    lines §2.4 lists.
  - The golden apply runs gain the keyring step.
- **bats:**
  - `gen-keys.sh` pins the repo key, and rejects a missing or malformed `aios-trusted`.
  - The installer key check covers the repo key (trusted / missing / extra key).
  - The `aios-base` PKGBUILD fails without `AIOS_KEYRING_DIR`.
- **e2e:**
  - The install itself verifies every `aios-local` package.
  - A new test signs a replacement `aios-local.db` with the live keyring's master key, as
    root would. `aios apply` must fail at `packages` with a signature error, and the
    booted generation must stay as it was.
  - The test then puts the original database back.

## 3. Part B — locked signing keys and a signed PCR 11 policy (#57, #67)

### 3.1 The keystore

- **What:** `/persist/aios/keys/signing.luks` is a LUKS2 file (argon2id), unlocked with
  the **signing passphrase**. That is a passphrase of its own; the installer refuses one
  equal to the LUKS passphrase.
- **Payload:** a tar stream written straight to the mapped device, with no filesystem:
  - `sbctl/`: what `/var/lib/sbctl` holds (keys, GUID, `files.json`).
  - `pcr/tpm2-pcr-private-key.pem` and `pcr/tpm2-pcr-public-key.pem`: an RSA 3072 pair
    (code scanning alert #84: CNSA 1.0's minimum), or EC P-384 on a machine whose TPM
    cannot load a 3072-bit RSA key, which it must at every unlock. Never RSA 2048, all
    TPM 2.0 requires (code scanning alert #88).
- **Plaintext never touches a disk.** The installer creates the keys on the live
  system's tmpfs. Every unlock extracts into a fresh tmpfs at `/run/aios/keys` (mode
  0700), mounted inside the command's private mount namespace. That tmpfs is unmounted
  when the command ends, on error or panic too.
- **Short-lived device:** the mapped device is open only while tar runs:
  `cryptsetup open` → tar → `cryptsetup close`.
- **One module:** `aios-exec/src/keys.rs` does create, unlock and passphrase change
  with `cryptsetup` and `tar`, run through the `CommandRunner` like everything else.

### 3.2 The passphrase

- **Who asks:** `aios apply`, `aios secureboot enroll` and `aios tpm enroll`.
  `aios keys passwd` changes it with `cryptsetup luksChangeKey`.
- **How it is read:** from the terminal with echo off. When stdin is not a terminal, the
  first line of stdin is used instead, for automation and e2e.
- **When:** apply asks after the plan is confirmed and unlocks before `mount-top`, so a
  wrong passphrase fails before any work. `aios plan` needs no passphrase.
- **Handling:** the passphrase reaches cryptsetup only on stdin (`--key-file=-`). It is
  zeroed after use.

### 3.3 Using the keys

- **`sign` step and `secureboot enroll`:** the unlocked `sbctl/` is bind-mounted over
  `/var/lib/sbctl` inside the private mount namespace, so `sbctl sign` and
  `sbctl enroll-keys` work unchanged.
- **No persisted sbctl directory:** `/var/lib/sbctl` leaves the default manifest's
  `[persist]` list.
- **`uki` step:** the unlocked `pcr/` is bind-mounted read-only at
  `<cand>/var/tmp/aios/keys`, a tmpfs mount over the candidate's on-disk directory. It is
  bound only after mkinitcpio has built every initramfs, and unbound right after the last
  `ukify build` (also on failure), so it is bound only while ukify runs: mkinitcpio
  sources its configuration and hooks as shell (code scanning alert #92). Root code in the
  chroot could still escape it to the unlocked keystore, so this is defense in depth; the
  fix is that manifest validation lets no manifest file become code a build runs
  (`2026-11-03-base-iso-design.md` §4.1). `ukify build` gets:
  `--pcr-private-key=/var/tmp/aios/keys/tpm2-pcr-private-key.pem --pcr-public-key=/var/tmp/aios/keys/tpm2-pcr-public-key.pem --phases=enter-initrd`.
  The UKI then carries a `.pcrsig` that is valid only while PCR 11 is in the
  `enter-initrd` phase. That is before switch-root, so a running system can never
  satisfy it.
- **Bootstrap** takes `--keys <dir>`: the installer's plaintext tmpfs directory, which
  needs no passphrase.

### 3.4 TPM enrollment

- `aios tpm enroll` unlocks the keystore for the public key and runs:
  `systemd-cryptenroll --tpm2-device=auto --tpm2-with-pin=yes --tpm2-pcrs=7 --tpm2-public-key=<pub> --tpm2-public-key-pcrs=11 --wipe-slot=tpm2 <dev>`
- **Effect:** the TPM unseals only for a UKI that is both Secure Boot-valid (PCR 7) and
  carries our PCR signature (PCR 11). On top of that, only in the initrd.
- **Downgrade:** older UKIs signed with the same `db` key but without a PCR signature
  can no longer unseal.
- The public key is read from the keystore, not from a root-writable copy.
- **The key and the TPM are checked first** (code scanning alert #88). The TPM loads the
  public key at every unlock, and a key it cannot load would leave the disk unlocking with
  its passphrase only, with no word of why.
  - **The key:** `aios-exec/src/tpm.rs` reads the PEM `SubjectPublicKeyInfo` (base64 and
    DER, no tool). Accepted: RSA of at least 3072 bits with exponent 65537, or EC on
    P-384 (`1.3.132.0.34`). Anything else is refused before the TPM is asked: another
    curve, another exponent, RSA-PSS, Ed25519, or a file that is no PEM public key. A
    system installed before can have an RSA 2048 key (any install before alert #84, and
    one whose TPM could not load RSA 3072 before alert #88): it is refused as too weak,
    and since aios has no key rotation, the message says to reinstall. A TPM2 slot
    enrolled before with that key stays.
  - **The TPM:** `TPM2_TestParms` goes to `/dev/tpmrm0` (`Layout::tpm`, `AIOS_TPM` in
    test builds) through `CommandRunner::tpm_transmit`: one write of the command, one
    read of the response. The installed system has tpm2-tss but no tpm2-tools. The
    command, big-endian: tag `0x8001`, size (u32), code `0x0000018A`, then
    `TPMT_PUBLIC_PARMS` with no symmetric algorithm and no scheme (`0x0010` each), as
    systemd describes the key when it loads it. RSA: `0x0001`, `0x0010`, `0x0010`, the
    modulus size in bits (u16), exponent `0` (65537). EC: `0x0023`, `0x0010`, `0x0010`,
    curve `0x0004` (P-384), kdf `0x0010`. Response code 0 means it can load such a key;
    any other refuses enrollment, and so does a TPM that cannot be opened or answers
    with something that is not a response. The fake runner records the exchange as
    `tpm DEVICE <hex>` and answers with the response in hex.

### 3.5 Installer

- **New input:** `SIGNING_PASSPHRASE`, an interactive prompt and a config key. It must
  differ from `LUKS_PASSPHRASE`, and is unset after sealing.
- **Step 8 (`secureboot-keys`):**
  - Mount a fresh tmpfs (tracked) at `/run/aios-install/keys`, bind its `sbctl/` at
    `/var/lib/sbctl`, then `sbctl create-keys`.
  - The PCR policy key pair into its `pcr/`: `openssl genpkey`, then
    `openssl pkey -pubout`. TPM 2.0 requires RSA 2048 only, which is below CNSA 1.0, so
    the type depends on what the machine's TPM can load (`pcr_key_type`, code scanning
    alerts #84 and #88; `tpm2_testparms` asks):

    | `/dev/tpmrm0` | `tpm2_testparms rsa3072` | `tpm2_testparms ecc384` | Key | `aios tpm enroll` |
    |---|---|---|---|---|
    | missing | not asked | not asked | RSA 3072 | binds, if the TPM found later can load it |
    | present | succeeds | not asked | RSA 3072 | binds |
    | present | fails | succeeds | EC P-384, logged | binds |
    | present | fails | fails | RSA 3072, logged | refuses: no TPM binding |

    RSA 3072 is `-algorithm RSA -pkeyopt rsa_keygen_bits:3072`; EC P-384 is
    `-algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve`.
    With no TPM binding, every UKI still carries a PCR signature, `aios tpm enroll`
    refuses the TPM (§3.4), the disk unlocks with its passphrase only, and the summary
    says so instead of suggesting `aios tpm enroll`. A system installed with an RSA 2048
    key keeps it, and `aios tpm enroll` refuses it.
- **Step 9:** `aios bootstrap ... --keys <dir>`.
- **Steps 10 and 11:** unchanged. They use the tmpfs `/var/lib/sbctl`.
- **New step 12 (`seal-keys`):** `aios keys seal --from /run/aios-install/keys --store $TOP/@persist/aios/keys/signing.luks`, passphrase on stdin (the tmpfs holds `sbctl/`,
  bound at `/var/lib/sbctl`, and `pcr/`). The installer's cleanup unmounts both tmpfs
  mounts.
- **`@persist/var/lib/sbctl`** is no longer created.

### 3.6 Tests

- **Unit (fake runner):**
  - The create, unlock and close command sequences.
  - Passphrase reading: tty and non-tty.
  - Bootstrap with `--keys`.
  - The golden UKI commands carry the PCR flags.
  - The cryptenroll arguments.
  - The PCR key checks (code scanning alert #88): each kind of key refused or accepted,
    the `TPM2_TestParms` bytes for RSA 3072 and EC P-384, a TPM that cannot load the
    key, and one that does not answer.
- **bats:**
  - The installer's new step order in `--dry-run`.
  - The passphrase checks (missing, equal to the LUKS one).
  - `pcr_key_type` for each row of the step 8 table, and the EC P-384 command in
    `--dry-run`.
- **e2e:**
  - After install, no `db.key` exists anywhere on the system, and `/var/lib/sbctl` is
    empty.
  - `aios apply` with a wrong signing passphrase fails before `mount-top`.
  - The UKIs on the ESP carry a `.pcrsig` section.
  - `aios tpm enroll`, then a reboot: the disk unlocks with the TPM PIN typed at the
    prompt (the VM has swtpm), and `systemd-cryptenroll` lists the TPM2 slot with PCR 7
    and a PCR 11 public key.

## 4. Part C — verified generations (#59)

### 4.1 Storage

A generation is a directory in the new `@gens` subvolume:

```
@gens/0007/usr.erofs     EROFS image of the generation's /usr (zstd)
@gens/0007/usr.verity    dm-verity hash tree of usr.erofs
```

- **Never trusted:** nothing in `@gens` is trusted as stored. The root hash lives only in
  the signed UKI cmdline.
- **Gone:**
  - `@usr-gen-N`, `@etc-gen-N` and `@blank`.
  - The `@usr-cand`, `@etc-cand` and `@root-cand` subvolumes stay, but only as scratch
    space for the build.

The image holds everything a boot needs from the generation:
- `/usr` itself, with the pacman database in `/usr/lib/pacman`.
- `/usr/lib/aios/generation/etc`: the generation's `/etc`, copied in by apply.
- `/usr/lib/aios/skeleton`: the root skeleton, shipped by `aios-base`.
  - The PKGBUILD builds it with `installer/lib/skeleton.sh`'s `skeleton_entries`, the
    one list of what the skeleton holds.

### 4.2 Building a generation

**prepare-candidate.** In apply mode it no longer snapshots generation subvolumes. Each
candidate is a new empty subvolume, filled from the **booted, verified** `/usr` by
`cp -a`:
- `@usr-cand`: a copy of `/usr`.
- `@etc-cand`: a copy of `/usr/lib/aios/generation/etc`. Not the live `/etc`, which is
  root-writable.
- `@root-cand`: a copy of `/usr/lib/aios/skeleton`.

Bootstrap creates them empty, as now.

**New `image` step, after `services` and before `uki`:**
1. Replace `<cand>/usr/lib/aios/generation/etc` with a copy (`cp -a`) of `<cand>/etc`.
2. `mkfs.erofs -zzstd <tmp>/usr.erofs <cand>/usr`, where `<tmp>` is `@gens/.NNNN.tmp`.
3. `veritysetup format <tmp>/usr.erofs <tmp>/usr.verity`. Its `Root hash:` line is the
   generation's root hash.
4. fsync both files.

**`uki`:**
- The cmdline file written to the build directory is `/etc/kernel/cmdline` plus
  ` aios.usrhash=<hash>`. The rendered `/etc/kernel/cmdline` cannot carry the hash: it
  sits inside the hashed image.
- `ukify build` takes `--cmdline=@` from that file.

**Cmdline changes:**
- `mount.usr=/dev/mapper/aios-usr mount.usrfstype=erofs mount.usrflags=ro` replaces the
  subvolume options.
- `aios.usrhash=` is used instead of systemd's own `usrhash=`, which
  systemd-veritysetup-generator would act on.

**`finalize`:**
1. Rename `@gens/.NNNN.tmp` to `@gens/NNNN`.
2. `btrfs filesystem sync`.
3. Then the UKI renames, as before (the commit point stays the main UKI rename).
4. Delete all three candidates.

**Cleanup and order:**
- A stale `.NNNN.tmp` is deleted by the next apply's `prepare-candidate` and by `gc`.
- Generation N+1 = the highest `@gens/NNNN` + 1.

**Tools:** `erofs-utils` joins the AIOS core packages (`mkfs.erofs` runs on the host,
from the verified `/usr`). `cryptsetup` is already there.

### 4.3 Boot

`aios-root.sh`, in the signed initrd:
1. **Read the cmdline.**
   - Parse `aios.gen=` as now.
   - Parse `aios.usrhash=`: required, 64 lowercase hex digits, and all values must
     agree.
2. **Mount the top level** as now.
3. **Check the files.**
   - `@gens`, `@gens/NNNN`, `usr.erofs` and `usr.verity` must not be symlinks.
   - The two files must be regular files.
   - Otherwise it stops with `generation N missing — pick another boot entry`.
4. **Open verity:**
   `veritysetup open <usr.erofs> aios-usr <usr.verity> <hash>`.
   The plain `open` returns EIO on a corrupted block (veritysetup has no
   `--panic-on-corruption=no`; leaving out the corruption options is that behavior). cryptsetup attaches read-only
   loop devices for the files. A mismatching superblock or hash fails here.
5. **Mount** `/dev/mapper/aios-usr` (erofs, ro) at `/run/aios/usr`.
6. **Delete stale subvolumes:** `@root-live`, `@etc-live` and the candidates, as now.
7. **Rebuild `/etc` and the root.**
   - Create `@etc-live` and `@root-live` as new subvolumes.
   - `cp -a` `/run/aios/usr/lib/aios/generation/etc/.` and
     `/run/aios/usr/lib/aios/skeleton/.` into them, with coreutils `cp` so xattrs are
     kept.
   - `make_var_tmp` as now.
8. **Unmount** `/run/aios/usr`, then the top level. The loop devices keep the image
   files open, so the top level always takes the lazy path (`umount -l`), and nothing
   stays reachable under `/run`.
9. `sysroot.mount` and `sysroot-etc.mount` are unchanged.
   - `mount.usr=` mounts `/dev/mapper/aios-usr` (erofs, ro) at `/sysusr/usr` and
     `/sysroot/usr`.
   - `aios-root.service` gains `Before=sysusr-usr.mount`.

The mkinitcpio hook adds the modules `dm-verity`, `loop` and `erofs`, plus the binaries
`veritysetup` and coreutils `cp`.

### 4.4 Running system

- **Health** (`aios-health.sh`) checks:
  - `/usr` is erofs from `/dev/mapper/aios-usr`, read-only.
  - The root hash in `dmsetup table aios-usr` equals `aios.usrhash`.
  - `/etc` is still `@etc-live`.
  - The `generation.toml` id still matches.
- **Drift** (`aios status`) compares the live `/etc` with
  `/usr/lib/aios/generation/etc`, with no top-level mount.
- **`gens`, `gc`, `rollback`, `plan`'s probe:** a generation is an `@gens/NNNN`
  directory holding both files.
  - `gc` deletes those directories, plus any `.NNNN.tmp`.
  - Its "half a pair" rule now means a generation directory without a UKI on the ESP.
- **Installer:** step 5 creates `@gens` instead of `@blank`. The skeleton functions stay,
  for the PKGBUILD.
- **Space:** each generation stores a full compressed `/usr`, since btrfs cannot share
  extents with an EROFS image. Accepted. gc's `--keep 5` bounds it, and the e2e disk is
  sized for it.

### 4.5 Tests

- **Unit / golden:**
  - The new `prepare-candidate` copies.
  - The `image` step commands.
  - The hash parsed from `veritysetup format`, and garbage refused.
  - The cmdline with `aios.usrhash`.
  - `finalize`'s renames.
  - `gens`, `gc` and rollback over `@gens`.
  - Drift against the factory `/etc`.
- **bats:**
  - `aios-root.sh` with fake `veritysetup`, `btrfs`, `mount` and `cp`:
    - the happy path;
    - a missing, malformed or conflicting `aios.usrhash`;
    - a symlinked image;
    - a missing generation;
    - `veritysetup` failing.
  - `aios-health.sh` with the new checks.
  - The install hook's module and binary list.
- **e2e:**
  - Every boot runs from a verified image: `/usr` is erofs on `aios-usr`, and the root
    hash equals the cmdline's.
  - A new test does what #59 describes. It changes one byte of a new, still counted
    generation's `usr.erofs` on disk (the first byte of the EROFS superblock). Each of
    three boots must show dm-verity refusing the block and the initrd stopping; the next
    boot comes up on the previous generation, and the tampered one is marked bad. (A
    rollback to a tampered *blessed* generation has no boot counter left to fall back
    with: that boot stops in the initrd every time, and the boot menu is the way out.)

### 4.6 As built

Where the implementation settled what §4.1–§4.5 left open or got wrong
(`docs/superpowers/plans/2026-12-18-verified-boot-c-verified-generations.md`):

- A generation is the btrfs **subvolume** `@gens/NNNN` (read-only once finalized), so the
  existing subvolume checks and deletes apply. It is complete when it is a subvolume
  root, not a symlink, holding `usr.erofs` and `usr.verity` as regular files. A symlinked
  `@gens` is refused everywhere.
- The image step also copies `generation.toml` next to the image, for `aios gen list`
  (display only), and creates `/usr/lib/aios/generation` with mode 0700 (the copied `/etc`
  holds `shadow`). No per-file fsync: finalize's `btrfs filesystem sync` after renaming the
  image flushes it. A failure between that rename and the main UKI rename (the commit
  point) deletes `@gens/NNNN` again.
- `mount.usrflags=ro,x-systemd.device-timeout=0`: systemd-cryptsetup-generator gives only
  `/dev/mapper/aios` an endless device timeout, so `sysusr-usr.mount` would otherwise give
  up on `/dev/mapper/aios-usr` 90 s into the boot while the passphrase or PIN is typed.
- The hook also links `aios-root.service` into `sysusr-usr.mount.requires/`. Coreutils
  `cp` is installed as `/usr/lib/aios/initrd/cp`, where busybox's applet can't shadow it.
  A failed erofs mount stops the boot like a failed `veritysetup open`; so does an image
  without `/usr/lib/aios/generation/etc` or `/usr/lib/aios/skeleton`.
- gc's "half a pair" means a complete generation without a **main** UKI. An in-flight
  `.NNNN.tmp` is deleted only by `aios gc` and by the next apply's prepare-candidate, never
  by the gc apply runs for ESP space.
- `extra_cmdline` may not set `mount.usrfstype`, `aios.usrhash`, `usrhash`, `roothash`,
  `systemd.verity` or `rd.systemd.verity`: only listed parameters are allowed (base ISO
  design, code scanning alert #114).
- `erofs-utils` is a core package; `aios-base` depends on `cryptsetup` and
  `device-mapper`, `aios-cli` on `erofs-utils` and `cryptsetup`; the installer's preflight
  wants `mkfs.erofs` and `veritysetup`.

## 5. Order and PRs

1. **Part A** (this spec + #58): branch `fix/signed-local-repo`.
2. **Part B** (#57, #67): it is the reason the verity root hash in the cmdline can be
   trusted. Root could otherwise re-sign a UKI with a hash of its own.
3. **Part C** (#59).

Before each PR starts and before it merges, every open code scanning alert is triaged,
and new ones are fixed first.

## 6. Spec updates

`2026-11-03-base-iso-design.md` follows each part:

| Section | Changes in |
|---|---|
| §2 disk layout | C |
| §3 boot flow | C |
| §4.3 apply algorithm | A, B, C |
| §4.6 packages | A |
| §5.1 boot chain | B |
| §6.2 installer | A, B, C |

§11 items 2 and 10 are marked done when their part merges.
