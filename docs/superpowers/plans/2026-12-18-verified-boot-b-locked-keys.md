# Verified Boot Part B — Locked Signing Keys and a Signed PCR 11 Policy Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close code scanning alerts #57 and #67.
- The Secure Boot keys and a new PCR signing key live only in a passphrase-locked LUKS2 keystore.
- Every UKI carries a signed PCR 11 policy valid only in the `enter-initrd` phase.
- `aios tpm enroll` binds the disk to PCR 7 plus that policy.
- Runtime root can then neither sign a bootable UKI nor make the TPM unseal outside the initrd.

**Architecture:**
- A new `aios-exec/src/keystore.rs` seals a key directory (`sbctl/`, `pcr/`) as a tar stream into a LUKS2 file, through `cryptsetup` and `tar`, and unlocks it into a tmpfs in the command's private mount namespace.
- The `aios` binary reads the signing passphrase (tty without echo, else a stdin line).
- Apply gets the unlocked directory. It bind-mounts `sbctl/` over `/var/lib/sbctl` for `sbctl sign`, and `pcr/` read-only into the candidate for `ukify --pcr-private-key`.
- The installer makes the keys in tmpfs, bootstraps with `--keys`, and seals them at the end.

**Tech Stack:** Rust (aios-exec, aios), bash installer, bats, pytest e2e. Tools on the installed system: cryptsetup, tar, sbctl, ukify/systemd-measure, systemd-cryptenroll.

Spec: `docs/superpowers/specs/2026-12-18-verified-boot-chain-design.md` §3.

Verification commands (from the repo root):
- `PATH=$PWD/build/hosttools/bin:$HOME/.cargo/bin:$PATH make check`
- `PATH=$PWD/build/hosttools/bin:$PWD/build/hosttools/root/usr/bin:$HOME/.cargo/bin:$PATH make iso SUDO=`, then `make e2e`
  (hosttools/bin first: its swtpm is the wrapper that finds its libraries)

---

## File structure

| File | Change |
|---|---|
| `aios-cli/crates/aios-exec/src/layout.rs` | new fields `keystore` (`AIOS_KEYSTORE`, `/persist/aios/keys/signing.luks`), `keys` (`AIOS_KEYS`, `/run/aios/keys`), `sbctl` (`AIOS_SBCTL`, `/var/lib/sbctl`) |
| `aios-cli/crates/aios-exec/src/keystore.rs` | **new**: `Passphrase`, `seal`, `unlock` → `Unlocked` (Drop unmounts), `change_passphrase`, `MAPPER`, `check_key_dir` |
| `aios-cli/crates/aios-exec/src/lib.rs` | `pub mod keystore;` |
| `aios-cli/crates/aios-exec/src/apply/mod.rs` | `ApplyCtx.keys: &Path`; Run tracks the key mounts for cleanup |
| `aios-cli/crates/aios-exec/src/apply/uki.rs` | `uki`: bind `keys/pcr` read-only at `<cand>/var/tmp/aios/keys`, ukify PCR flags, unmount; `sign`: bind `keys/sbctl` at `layout.sbctl`, sign, unmount |
| `aios-cli/crates/aios-exec/src/ops/keys.rs` | `secureboot_enroll` and `tpm_enroll` take the unlocked dir; cryptenroll gets `--tpm2-public-key` + `--tpm2-public-key-pcrs=11` |
| `aios-cli/crates/aios/src/cli.rs` | `Keys { Seal { from, store }, Passwd }`; `Bootstrap --keys`; private mounts for secureboot/tpm/keys |
| `aios-cli/crates/aios/src/passphrase.rs` | **new**: read the signing passphrase (tty, echo off; else one stdin line) |
| `aios-cli/crates/aios/src/commands.rs` | apply/secureboot/tpm unlock; bootstrap passes `--keys`; keys seal/passwd |
| `manifest/manifest.toml` | drop `/var/lib/sbctl` from `[persist]` |
| `installer/lib/config.sh`, `installer/aios-install`, `installer/lib/common.sh` | `SIGNING_PASSPHRASE`; tmpfs keys; `--keys`; new `seal-keys` step (14 steps) |
| tests | aios-exec unit/golden/security, aios CLI tests, bats (config, dryrun, keys), e2e |
| specs | base ISO §4.3 steps 8–9, §5.1, §6.2, §11 item 10 (keys part); verified-boot §3 as built |

---

### Task 1: Layout paths

**Files:** `aios-cli/crates/aios-exec/src/layout.rs` (fields, `from_vars`, `under`)

- [ ] **Step 1: Failing test.** In the layout test (or a new one in `layout.rs`):
  - `Layout::from_vars(|_| None)` has `keystore == "/persist/aios/keys/signing.luks"`, `keys == "/run/aios/keys"` and `sbctl == "/var/lib/sbctl"`.
  - `Layout::under(root)` puts them at `root/keystore`, `root/keys` and `root/sbctl`.
  - `AIOS_KEYSTORE`, `AIOS_KEYS` and `AIOS_SBCTL` override them.
- [ ] **Step 2:** Run `cargo test -p aios-exec layout` and check it fails.
- [ ] **Step 3:** Add the three fields with doc comments in the existing style, plus their `from_vars` and `under` lines. Check that the `test-hooks` env list (if one exists in the aios crate) accepts the new `AIOS_*` names (`grep -rn AIOS_SENTINEL_SOCKET aios-cli/crates/aios/src`).
- [ ] **Step 4:** Run the workspace tests: they pass.
- [ ] **Step 5: Commit:** `feat(aios-exec): layout paths for the signing keystore`.

### Task 2: The keystore module

**Files:** create `aios-cli/crates/aios-exec/src/keystore.rs`; `lib.rs` gets `pub mod keystore;`.

Commands it runs, through the `CommandRunner` (`Cmd`; the passphrase only ever goes in `.stdin(...)`, which `Debug` redacts):
- **seal(runner, store, pass, from):**
  1. `mkdir -p <store parent>` (mode 0700), done in Rust.
  2. Create `store` with `O_EXCL`, mode 0600, `set_len(32 MiB)`, in Rust.
  3. `cryptsetup luksFormat --type luks2 --pbkdf argon2id --batch-mode --key-file=- <store>`, stdin pass.
  4. `cryptsetup open --key-file=- <store> aios-keys`, stdin pass.
  5. `tar --create --file=/dev/mapper/aios-keys --directory=<from> -- sbctl pcr`.
  6. `cryptsetup close aios-keys`.
  - On any failure after step 2: close if step 4 ran, delete `store`, and return the first error.
- **unlock(runner, layout, pass) -> Unlocked:**
  1. `check: cryptsetup status aios-keys`. Exit 0 means a stale mapping is open: `cryptsetup close aios-keys` first.
  2. `mkdir -p layout.keys`, then `mount -t tmpfs -o mode=0700,size=16m,nosuid,nodev,noexec tmpfs <keys>`.
  3. `cryptsetup open --readonly --key-file=- <keystore> aios-keys`, stdin pass. If it fails: unmount the tmpfs and return `wrong signing passphrase, or the keystore <path> cannot be opened: <stderr>`.
  4. `tar --extract --file=/dev/mapper/aios-keys --directory=<keys> --no-same-owner --no-overwrite-dir -- sbctl pcr`.
  5. `cryptsetup close aios-keys`, always, even when tar failed.
  6. `check_key_dir(<keys>)`: these must be regular files: `sbctl/keys/db/db.key`, `sbctl/keys/db/db.pem`, `pcr/tpm2-pcr-private-key.pem`, `pcr/tpm2-pcr-public-key.pem`. Otherwise unmount and error `the keystore holds no <rel>`.
  - `Unlocked { runner, dir }` exposes `dir()`, `sbctl()`, `pcr()`, `pcr_private()` and `pcr_public()`. Drop runs `umount <keys>`; an error only logs to stderr, because the tmpfs vanishes with the namespace anyway.
- **change_passphrase(runner, store):** `cryptsetup luksChangeKey --pbkdf argon2id <store>`, `.interactive()`. cryptsetup asks for the old and new passphrase itself.
- **Passphrase:** a newtype over `Vec<u8>`.
  - `Passphrase::new(Vec<u8>)` rejects empty input.
  - `as_bytes()`.
  - `Drop` overwrites the buffer with zeros via `std::ptr::write_volatile`.
  - `Debug` prints `Passphrase(<redacted>)`.

- [ ] **Step 1: Failing tests** in `keystore.rs` (`#[cfg(test)]`, with `FakeRunner` and a tempdir `Layout::under`):
  - `seal_formats_opens_writes_and_closes_with_the_passphrase_on_stdin_only`: the exact argv sequence. Each cryptsetup call's `stdin == Some(b"pass\n")`. No argv contains `pass`. The store file is mode 0600 and 32 MiB.
  - `a_failed_seal_closes_the_mapping_and_removes_the_store`: `fail_on(["tar"])`. `cryptsetup close aios-keys` still ran, the store is gone, and the error names tar.
  - `seal_refuses_an_existing_store`: the store is pre-created. Error, and the file is untouched.
  - `unlock_mounts_a_private_tmpfs_opens_read_only_extracts_and_closes`: with the key files pre-written under `layout.keys` (the fake tar extracts nothing), the argv sequence is as above, and `Unlocked::pcr_private()` points into `keys`. Dropping it runs `umount <keys>`.
  - `a_wrong_passphrase_unmounts_and_says_so`: `fail_on(["cryptsetup","open"])`. The error starts `wrong signing passphrase`, `umount <keys>` ran, and no tar ran.
  - `a_failed_extract_still_closes_and_unmounts`.
  - `a_stale_mapping_is_closed_first`: respond `cryptsetup status aios-keys` with exit 0 → `cryptsetup close aios-keys` comes before `mount`.
  - `a_keystore_missing_a_key_is_refused`: no `pcr/tpm2-pcr-private-key.pem` gives an error naming it, and an unmount.
  - `change_passphrase_is_interactive`.
  - `passphrase_zeroes_and_redacts`: `format!("{p:?}")` has no secret, and `Passphrase::new(vec![])` errs.
- [ ] **Step 2:** Run `cargo test -p aios-exec keystore` and check it fails (does not compile).
- [ ] **Step 3:** Implement as specified above. Keep each function below ~40 lines, with helpers `open(runner, store, pass, read_only)` and `close(runner)`. Each public item gets a doc comment naming spec §3.1 and alerts #57/#67.
- [ ] **Step 4:** `cargo test -p aios-exec`, clippy, fmt.
- [ ] **Step 5: Commit:** `feat(aios-exec): passphrase-locked LUKS2 keystore for the signing keys (code scanning alerts #57, #67)`.

### Task 3: Apply signs with the unlocked keys

**Files:** `apply/mod.rs` (`ApplyCtx.keys: &'a Path`; `Run` fields `pcr_bound: bool`, `sbctl_bound: bool`; the cleanup unmounts them), `apply/uki.rs`, `tests/common/mod.rs` (the fixture gives `keys`), `tests/apply_golden.rs`, `tests/apply_build.rs`.

- [ ] **Step 1: Failing tests.**
  - The golden apply and bootstrap. Around each ukify loop:
    ```
    mkdir -p (Rust, no command)
    mount --bind {keys}/pcr {cand}/var/tmp/aios/keys
    mount -o remount,bind,ro {cand}/var/tmp/aios/keys
    arch-chroot {cand} mkinitcpio ...
    arch-chroot {cand} ukify build ... --pcr-private-key=/var/tmp/aios/keys/tpm2-pcr-private-key.pem --pcr-public-key=/var/tmp/aios/keys/tpm2-pcr-public-key.pem --phases=enter-initrd --output=...
    umount {cand}/var/tmp/aios/keys
    ```
  - Around the sign step:
    ```
    mount --bind {keys}/sbctl {sbctl}
    sbctl sign ...   (each UKI)
    umount {sbctl}
    ```
  - `apply_build.rs`: `a_failed_signature_unmounts_the_keys` (`fail_on sbctl sign` → `umount {sbctl}` in the cleanup), and `a_failed_ukify_unmounts_the_pcr_key`.
- [ ] **Step 2:** Run them and check they fail.
- [ ] **Step 3: Implement.**
  - `uki()`: create `<cand>/var/tmp/aios/keys` (`fs::create_dir_all`), `btrfs::bind(keys/pcr, that)`, then `run_ok(Cmd::new("mount").args(["-o","remount,bind,ro"]).arg_path(..))`, set `pcr_bound`, the loop as now plus the three ukify flags, then `btrfs::umount`, clearing `pcr_bound`.
  - `sign()`: `fs::create_dir_all(layout.sbctl)`, bind, set `sbctl_bound`, sign each, umount, clear.
  - `cleanup()`: if `pcr_bound`, umount it before the candidate tree. If `sbctl_bound`, umount it.
  - Update the doc comments: spec 2026-12-18 §3.3; the PCR signature is valid only in `enter-initrd`.
- [ ] **Step 4:** Run the workspace tests, clippy and fmt.
- [ ] **Step 5: Commit:** `feat(aios-exec): sign UKIs and their PCR 11 policy with the unlocked keystore (code scanning alerts #57, #67)`.

### Task 4: Enrollment with the keystore

**Files:** `ops/keys.rs`, `tests/security.rs`

- [ ] **Step 1: Failing tests** (security.rs).
  - `tpm_enroll(runner, layout, &unlocked_dir)` runs:
    `systemd-cryptenroll --tpm2-device=auto --tpm2-with-pin=yes --tpm2-pcrs=7 --tpm2-public-key=<keys>/pcr/tpm2-pcr-public-key.pem --tpm2-public-key-pcrs=11 --wipe-slot=tpm2 /dev/disk/by-uuid/<uuid>`
  - `secureboot_enroll(runner, layout, keys)` in Setup Mode runs `mount --bind <keys>/sbctl <sbctl>`, then `sbctl enroll-keys --microsoft`, then `umount <sbctl>`. The umount runs also when the enroll fails.
  - Rename the existing PCR 7 test to say PCR 7 + the PCR 11 policy.
- [ ] **Step 2:** Run them and check they fail.
- [ ] **Step 3:** Implement. Both functions take `keys: &Path` (the unlocked dir). The docs say why the public key comes from the keystore and not from a root-writable copy.
- [ ] **Step 4:** Run the tests.
- [ ] **Step 5: Commit:** `feat(aios-exec): bind TPM unlock to PCR 7 and the signed PCR 11 policy (code scanning alerts #57, #67)`.

### Task 5: The CLI

**Files:** `crates/aios/src/passphrase.rs` (new), `cli.rs`, `commands.rs`, `crates/aios/tests/cli.rs`

- [ ] **Step 1: Failing tests** (cli.rs, `Machine` helpers: pre-write `keys/sbctl/keys/db/db.key`, `db.pem`, `keys/pcr/tpm2-pcr-{private,public}-key.pem`, and `keystore` as an empty file):
  - **Unlock order:** `apply --yes` with stdin `"pass\n"` reaches `cryptsetup open --readonly --key-file=- {keystore} aios-keys` before the top-level mount, and its stdin is the passphrase.
  - **Wrong passphrase:** `apply --yes` with the fake failing `cryptsetup open` exits 1. Stderr says `wrong signing passphrase`, and the top level was never mounted.
  - **Empty stdin:** `apply --yes` with empty stdin exits 1 with `aios: no signing passphrase`.
  - **No changes, no passphrase:** `apply` without changes still asks nothing and runs no cryptsetup.
  - **Interactive apply:** `apply` with stdin `"y\npass\n"`: the confirmation reads line 1, the passphrase line 2.
  - **Bootstrap:** `bootstrap ... --keys <dir>` runs no cryptsetup. The UKI step binds `<dir>/pcr`.
  - **`keys seal --from D --store S`** with stdin `"pass\n"` runs the seal sequence.
  - **`keys passwd`** runs `cryptsetup luksChangeKey`.
  - **Enrollment:** `secureboot enroll` and `tpm enroll` unlock first.
  - The help list gains `keys`. The not-private-mounts test list no longer holds secureboot/tpm, and gains `["keys","seal",...]`.
  - Existing apply tests pass the passphrase on stdin (`"pass\n"`, or `"y\npass\n"`).
- [ ] **Step 2:** Run them and check they fail.
- [ ] **Step 3: Implement.**
  - **`passphrase.rs`:** `read(prompt) -> Result<Passphrase, Failure>`.
    - Stdin a tty (`rustix::termios::isatty(stdin)`): print the prompt to stderr, `tcgetattr`, clear `ECHO`, read one line from stdin, restore the termios (also on error), print a newline.
    - Otherwise: read one line from stdin.
    - Strip the trailing `\n`. Empty → `Failure::op("aios: no signing passphrase")`.
    - stdin reads go through the same locked `BufReader` the `confirm()` uses: change `confirm()` to read via a shared `fn stdin_line() -> io::Result<String>` so lines are not lost to buffering.
  - **commands:**
    - `apply_cmd`: after the confirmation (and after the no-changes return), `let pass = passphrase::read("Signing passphrase: ")?; let keys = keystore::unlock(cx.runner(), &cx.layout, &pass)?; drop(pass);`, then `ApplyCtx { keys: keys.dir(), .. }`.
    - `bootstrap`: `--keys` required → `keys: &keys_dir`.
    - secureboot/tpm: unlock, then the op.
    - `Keys::Seal`: read the passphrase, then `keystore::seal`.
    - `Keys::Passwd`: `keystore::change_passphrase`.
  - **cli.rs:**
    ```rust
    /// The signing keystore (Secure Boot and PCR keys, locked by the signing passphrase)
    Keys { #[command(subcommand)] command: KeysCommand },
    enum KeysCommand {
        /// Installer only: seal DIR (sbctl/ and pcr/) into a new keystore; passphrase on stdin
        Seal { #[arg(long)] from: PathBuf, #[arg(long)] store: PathBuf },
        /// Change the signing passphrase
        Passwd,
    }
    ```
    `Bootstrap` gains `#[arg(long)] keys: PathBuf`. `needs_private_mounts` adds `Secureboot`, `Tpm` and `Keys { .. }`.
- [ ] **Step 4:** `cargo test --workspace`, clippy, fmt.
- [ ] **Step 5: Commit:** `feat(aios): ask for the signing passphrase and unlock the keystore for apply and enrollment`.

### Task 6: The default manifest no longer persists sbctl

**Files:** `manifest/manifest.toml`, `aios-cli/crates/aios-manifest/tests/default_manifest.rs`

- [ ] **Step 1: Failing test** `default_manifest_persists_no_signing_keys`: `/var/lib/sbctl` is not in `persist.directories`.
- [ ] **Step 2:** Run it and check it fails.
- [ ] **Step 3:** Remove it from the list. Add a comment: the keys live in the keystore (`/persist/aios/keys/signing.luks`, spec 2026-12-18 §3). Check the `zz-sbctl.hook` mask comment still holds.
- [ ] **Step 4:** Run the tests.
- [ ] **Step 5: Commit:** `feat(manifest): stop persisting /var/lib/sbctl`.

### Task 7: The installer

**Files:** `installer/lib/config.sh`, `installer/aios-install`, `installer/lib/common.sh` (`/13` → `/14`), `tests/bats/installer-config.bats`, `tests/bats/installer-dryrun.bats`, `tests/e2e/assets.py` or wherever the e2e install config is built (`grep -rn LUKS_PASSPHRASE tests/e2e`).

- [ ] **Step 1: Failing bats.**
  - Config: `SIGNING_PASSPHRASE` is accepted. Missing → `error: SIGNING_PASSPHRASE is missing`. Fewer than 8 characters → refused. Equal to `LUKS_PASSPHRASE` → `error: SIGNING_PASSPHRASE must differ from LUKS_PASSPHRASE`.
  - Dry run, step 8 commands:
    ```
    mkdir -p /run/aios-install/keys
    mount -t tmpfs -o mode=0700,size=16m tmpfs /run/aios-install/keys
    install -d -m 0700 /run/aios-install/keys/sbctl /run/aios-install/keys/pcr
    mkdir -p /var/lib/sbctl
    mount --bind /run/aios-install/keys/sbctl /var/lib/sbctl
    sbctl create-keys
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out /run/aios-install/keys/pcr/tpm2-pcr-private-key.pem
    openssl pkey -in /run/aios-install/keys/pcr/tpm2-pcr-private-key.pem -pubout -out /run/aios-install/keys/pcr/tpm2-pcr-public-key.pem
    ```
    No `@persist/var/lib/sbctl`.
  - Step 9 has `--keys /run/aios-install/keys`.
  - New step 12 `seal-keys`: `aios keys seal --from /run/aios-install/keys --store <TOP>/@persist/aios/keys/signing.luks` (passphrase on stdin). The log never shows the passphrase. usbguard becomes 13, finish 14. The cleanup unmounts `/var/lib/sbctl` and `/run/aios-install/keys`.
  - "the passwords are forgotten" probe: `SIGNING_PASSPHRASE` is unset from step 12's end on.
  - The summary names the signing passphrase: "keep it: aios apply, secureboot enroll and tpm enroll ask for it".
  - Fix every test that counts 13 steps.
- [ ] **Step 2:** Run them and check they fail.
- [ ] **Step 3: Implement.**
  - `AIOS_CONFIG_KEYS` gains `SIGNING_PASSPHRASE`. The required list and `valid_secret ... 8` gain it, plus the inequality check.
  - The prompt: `ask_secret SIGNING_PASSPHRASE "Signing passphrase for the Secure Boot keys (at least 8 characters, not the disk passphrase)"`.
  - Step 8 as above, with the tmpfs and the bind through `mount_tracked`.
  - Step 9 passes `--keys`.
  - Step 12:
    ```bash
    run_cmd install -d -m 0700 "$TOP/@persist/aios/keys"
    run_stdin "${CFG[SIGNING_PASSPHRASE]}" aios keys seal --from "$KEYS" --store "$TOP/@persist/aios/keys/signing.luks"
    unset 'CFG[SIGNING_PASSPHRASE]'
    ```
  - Update the tool list if it checks for `openssl`.
  - The e2e install config gets `SIGNING_PASSPHRASE=e2e-signing-passphrase`.
- [ ] **Step 4:** Run the bats suites, then `make check`.
- [ ] **Step 5: Commit:** `feat(installer): make the signing keys in tmpfs and seal them with a signing passphrase (code scanning alert #67)`.

### Task 8: e2e

**Files:** `tests/e2e/test_e2e.py`, `tests/e2e/serial.py` (PIN prompt helper), harness unit tests.

- [ ] **Step 1:**
  - Every `aios apply` call in the e2e suites (`test_e2e.py`, `test_sentinel.py`, the gauntlet) pipes the signing passphrase: a `SIGNING = E2E_INSTALL["SIGNING_PASSPHRASE"]` constant and `f"printf '%s\\n' {shlex.quote(SIGNING)} | aios apply --yes"`.
  - Add `test_11_signing_keys_are_locked_and_ukis_carry_a_pcr_signature`:
    - `find / /persist -xdev -name db.key` prints nothing.
    - `/var/lib/sbctl` is empty or missing.
    - `/persist/aios/keys/signing.luks` is LUKS2 (`cryptsetup isLuks`).
    - `ukify inspect` of each `/efi/EFI/Linux/aios-gen-*.efi` lists `.pcrsig` and `.pcrpkey`.
    - `printf 'wrong\n' | aios apply --yes --upgrade` exits non-zero with `wrong signing passphrase`, and no top-level mount (`findmnt /run/aios/top` fails).
  - Add `test_12_tpm_unlocks_only_with_the_signed_policy`, last:
    - `printf '%s\n' SIGNING | PASSWORD=LUKS NEWPIN=4242 aios tpm enroll`.
    - `systemd-cryptenroll /dev/disk/by-uuid/...` lists `tpm2`.
    - The token JSON (`cryptsetup luksDump --dump-json-metadata`) has `tpm2-pcrs: [7]` and `tpm2_pubkey_pcrs: [11]`.
    - Reboot. The harness waits for `Please enter TPM2 PIN` and sends 4242. Boot reaches login without the passphrase prompt.
  - `serial.py`: `unlock_tpm_pin(serial, pin, timeout)`, with a harness unit test.
- [ ] **Step 2:** `make e2e-unit`. Then the ISO and `make e2e`: test_e2e 12/12, test_sentinel 24/24. If the host reaps the run for memory, report it and don't restart without being asked.
- [ ] **Step 3: Commit:** `test(e2e): the signing keys stay locked, UKIs carry a PCR 11 signature, the TPM unlocks with it`.

### Task 9: Specs

- [ ] **Base ISO spec:**
  - §5.1: the keys live in the keystore; TPM2 + PIN binds PCR 7 + the signed PCR 11 policy.
  - §4.3 step 8: the ukify PCR flags.
  - §4.3 step 9: sign with the keystore's sbctl dir.
  - §4.2: the passphrase prompt.
  - §6.2: steps 8, 9, the new 12 `seal-keys`, and the `SIGNING_PASSPHRASE` input.
  - §11 item 10: the keys and PCR 11 parts done; dm-verity remains (Part C).
- [ ] **Verified-boot spec §3:** match what was built (`aios keys seal --from DIR`, the mapper name `aios-keys`, the `/run/aios-install/keys` installer path).
- [ ] **Commit:** `docs(spec): locked signing keys and the PCR 11 policy`.
