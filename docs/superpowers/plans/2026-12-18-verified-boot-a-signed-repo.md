# Verified Boot Part A — Signed aios-local Repo Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close code scanning alert #58. After this plan:
- every `aios-local` package and the repo database are signed at build;
- installed systems require those signatures, and `aios` refuses a manifest that turns them off;
- each build verifies packages with a pacman keyring that no runtime root has seen.

**Architecture:**
- A build-host GPG key (`packaging/repo-key.sh`) signs at `make repo`.
- `aios-base` ships its public half as a pacman keyring (`/usr/share/pacman/keyrings/aios.gpg`), and the installer pins its fingerprint.
- A new `aios-manifest` module evaluates `SigLevel` with pacman's merge rules, and validation refuses unsigned repos.
- The apply `keyring` step recreates the candidate's keyring (`rm -rf`, `--init`, `--populate`) before `packages`.

**Tech Stack:** Rust (aios-manifest, aios-exec), bash (Makefile, installer, packaging), bats, pytest e2e.

Spec: `docs/superpowers/specs/2026-12-18-verified-boot-chain-design.md` §2.

Verification commands (run from the repo root):
- `PATH=$PWD/build/hosttools/bin:$HOME/.cargo/bin:$PATH make check`
- `PATH=$PWD/build/hosttools/bin:$PWD/build/hosttools/root/usr/bin:$HOME/.cargo/bin:$PATH make iso SUDO=` then `make e2e` (hosttools/bin first: its swtpm is the wrapper that finds its libraries)

---

## File structure

| File | Change |
|---|---|
| `aios-cli/crates/aios-manifest/src/siglevel.rs` | **new**: pacman.conf `SigLevel` evaluation, `unsigned_repos(text) -> Vec<String>` |
| `aios-cli/crates/aios-manifest/src/lib.rs` | `pub mod siglevel;` |
| `aios-cli/crates/aios-manifest/src/validate.rs` | `files()`: check the `/etc/pacman.conf` source |
| `aios-cli/crates/aios-exec/src/apply/mod.rs` | `keyring` before `packages` in apply mode |
| `aios-cli/crates/aios-exec/src/apply/packages.rs` | `keyring()`: rm + init + populate (all keyrings) |
| `aios-cli/crates/aios-exec/tests/common/mod.rs` | fixture pacman.conf: `Required DatabaseRequired` |
| `aios-cli/crates/aios-exec/tests/apply_golden.rs`, `apply_build.rs` | expected keyring commands |
| `packaging/repo-key.sh` | **new**: create or reuse the build key, export the pacman keyring files |
| `packaging/aios-base/PKGBUILD` | install `aios.gpg` and `aios-trusted`; refuse to build without them |
| `Makefile` | `repo-key` target; `repo` signs; `keys` pins the repo key; `iso-build: repo keys` |
| `installer/gen-keys.sh` | second argument: the `aios-trusted` file; writes `AIOS_REPO_KEY` |
| `installer/lib/keyring.sh` | `check_pinned_keys`; `check_repo_key` |
| `installer/aios-install` | preflight calls `check_repo_key` |
| `manifest/files/pacman.conf` | `[aios-local] SigLevel = Required DatabaseRequired` |
| `tests/bats/installer-keys.bats`, `tests/bats/makefile.bats`, `tests/bats/aios-base-pkgbuild.bats` (**new**) | bats |
| `tests/e2e/test_e2e.py` | `test_10`: a database re-signed with the runtime master key is refused |
| `docs/superpowers/specs/2026-11-03-base-iso-design.md` | §4.3 step 4, §4.6, §6.2 steps 1 and 9, §11 item 2 |

---

### Task 1: SigLevel evaluation (`aios-manifest/src/siglevel.rs`)

pacman's rules (pacman `conf.c`, `process_siglevel` and `merge_siglevel`):
- **Tokens:** `Never`, `Optional`, `Required` (the check level) and `TrustedOnly`, `TrustAll` (the trust level).
- **Prefixes:** each token may carry a `Package` or `Database` prefix. Without one, it sets both.
- **Several values:** tokens are read left to right across every `SigLevel` line of a section, and a later one wins.
- **Merging:** a repo's value wins over `[options]` for each of the four fields (package check, package trust, database check, database trust) separately. A field neither sets takes pacman's default: `Required` packages, `Optional` database, `TrustedOnly` both.
- **Unknown token:** pacman refuses it.

**Files:**
- Create: `aios-cli/crates/aios-manifest/src/siglevel.rs`
- Modify: `aios-cli/crates/aios-manifest/src/lib.rs` (add `pub mod siglevel;`)

- [ ] **Step 1: Write the failing tests** at the bottom of the new `siglevel.rs`:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    fn conf(body: &str) -> String {
        format!("[options]\nArchitecture = x86_64\n{body}")
    }

    #[test]
    fn pacmans_defaults_require_signed_packages_only() {
        // [core] has no SigLevel: Required packages, Optional database -- fine for a
        // remote repo, not for a file:// one.
        assert!(unsigned_repos(&conf("[core]\nInclude = /etc/pacman.d/mirrorlist\n")).is_empty());
        let local = conf("[aios-local]\nServer = file:///persist/aios/repo\n");
        assert_eq!(
            unsigned_repos(&local),
            vec!["[aios-local]: a file:// repo needs DatabaseRequired".to_string()]
        );
    }

    #[test]
    fn the_shipped_setting_passes_and_the_old_one_is_refused() {
        let ok = conf("[aios-local]\nSigLevel = Required DatabaseRequired\nServer = file:///persist/aios/repo\n");
        assert!(unsigned_repos(&ok).is_empty());
        let old = conf("[aios-local]\nSigLevel = Optional TrustAll\nServer = file:///persist/aios/repo\n");
        assert_eq!(
            unsigned_repos(&old),
            vec![
                "[aios-local]: packages must be Required, not Optional".to_string(),
                "[aios-local]: packages must not be TrustAll".to_string(),
                "[aios-local]: a file:// repo needs DatabaseRequired".to_string(),
                "[aios-local]: the database must not be TrustAll".to_string(),
            ]
        );
    }

    #[test]
    fn options_set_the_base_and_a_repo_overrides_each_field_alone() {
        // [options] turns package checks off; the repo sets only the database.
        let text = "[options]\nSigLevel = Never\n[x]\nSigLevel = DatabaseRequired\nServer = file:///r\n";
        assert_eq!(
            unsigned_repos(text),
            vec!["[x]: packages must be Required, not Never".to_string()]
        );
        // The repo's PackageRequired beats [options]' Never for packages only.
        let text = "[options]\nSigLevel = Never\n[x]\nSigLevel = PackageRequired DatabaseRequired\nServer = file:///r\n";
        assert!(unsigned_repos(text).is_empty());
    }

    #[test]
    fn a_later_token_wins_and_several_lines_add_up() {
        let text = conf("[x]\nSigLevel = Optional\nSigLevel = Required DatabaseRequired\nServer = file:///r\n");
        assert!(unsigned_repos(&text).is_empty());
        let text = conf("[x]\nSigLevel = Required PackageTrustAll\nServer = https://example.org/$repo\n");
        assert_eq!(
            unsigned_repos(&text),
            vec!["[x]: packages must not be TrustAll".to_string()]
        );
    }

    #[test]
    fn unknown_tokens_and_comments() {
        let text = conf("[x] # local\nSigLevel = Required Sometimes # note\nServer = file:///r\n");
        assert_eq!(
            unsigned_repos(&text),
            vec![
                "[x]: unknown SigLevel value \"Sometimes\"".to_string(),
                "[x]: a file:// repo needs DatabaseRequired".to_string(),
            ]
        );
    }
}
```

- [ ] **Step 2: Run and see them fail to compile:** `cd aios-cli && cargo test -p aios-manifest siglevel`.
  Expected: `cannot find function unsigned_repos`.

- [ ] **Step 3: Implement** (above the tests):

```rust
//! `SigLevel` in a pacman.conf, as pacman reads it (pacman.conf(5); pacman `conf.c`,
//! `process_siglevel` and `merge_siglevel`). Spec 2026-12-18 §2.4: every repo must require a
//! trusted package signature, and a repo served from `file://` -- a local directory that
//! runtime root can write -- a trusted database signature too.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Check {
    Never,
    Optional,
    Required,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trust {
    TrustedOnly,
    TrustAll,
}

/// The four fields one `SigLevel` value can set; `None` = not set here.
#[derive(Debug, Clone, Copy, Default)]
struct Level {
    pkg_check: Option<Check>,
    pkg_trust: Option<Trust>,
    db_check: Option<Check>,
    db_trust: Option<Trust>,
}

impl Level {
    /// Apply one token. `Err` gives back a token pacman would refuse.
    fn apply(&mut self, token: &str) -> Result<(), String> {
        let (pkg, db, word) = if let Some(w) = token.strip_prefix("Package") {
            (true, false, w)
        } else if let Some(w) = token.strip_prefix("Database") {
            (false, true, w)
        } else {
            (true, true, token)
        };
        let check = match word {
            "Never" => Some(Check::Never),
            "Optional" => Some(Check::Optional),
            "Required" => Some(Check::Required),
            _ => None,
        };
        let trust = match word {
            "TrustedOnly" => Some(Trust::TrustedOnly),
            "TrustAll" => Some(Trust::TrustAll),
            _ => None,
        };
        if check.is_none() && trust.is_none() {
            return Err(token.to_string());
        }
        if pkg {
            self.pkg_check = check.or(self.pkg_check);
            self.pkg_trust = trust.or(self.pkg_trust);
        }
        if db {
            self.db_check = check.or(self.db_check);
            self.db_trust = trust.or(self.db_trust);
        }
        Ok(())
    }

    /// `self` over `base`, field by field.
    fn over(self, base: Level) -> Level {
        Level {
            pkg_check: self.pkg_check.or(base.pkg_check),
            pkg_trust: self.pkg_trust.or(base.pkg_trust),
            db_check: self.db_check.or(base.db_check),
            db_trust: self.db_trust.or(base.db_trust),
        }
    }
}

/// pacman's built-in default: `Required DatabaseOptional TrustedOnly`.
const DEFAULT: Level = Level {
    pkg_check: Some(Check::Required),
    pkg_trust: Some(Trust::TrustedOnly),
    db_check: Some(Check::Optional),
    db_trust: Some(Trust::TrustedOnly),
};

struct Section {
    name: String,
    level: Level,
    local: bool,
    bad_tokens: Vec<String>,
}

/// Every way a repo in `text` (a pacman.conf) accepts an unsigned or untrusted package or,
/// for a `file://` repo, database: one message each, in file order. Empty = all signed.
/// `Include`d files are not read: pacman takes only `Server` lines from them, never a
/// `SigLevel`.
pub fn unsigned_repos(text: &str) -> Vec<String> {
    let mut options = Level::default();
    let mut options_bad = Vec::new();
    let mut repos: Vec<Section> = Vec::new();
    let mut in_options = false;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            in_options = name == "options";
            if !in_options {
                repos.push(Section {
                    name: name.to_string(),
                    level: Level::default(),
                    local: false,
                    bad_tokens: Vec::new(),
                });
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        match (key, in_options, repos.last_mut()) {
            ("SigLevel", true, _) => {
                for t in value.split_whitespace() {
                    if let Err(t) = options.apply(t) {
                        options_bad.push(t);
                    }
                }
            }
            ("SigLevel", false, Some(repo)) => {
                for t in value.split_whitespace() {
                    if let Err(t) = repo.level.apply(t) {
                        repo.bad_tokens.push(t);
                    }
                }
            }
            ("Server", false, Some(repo)) => repo.local |= value.starts_with("file://"),
            _ => {}
        }
    }
    let base = options.over(DEFAULT);
    let mut out: Vec<String> = options_bad
        .iter()
        .map(|t| format!("[options]: unknown SigLevel value {t:?}"))
        .collect();
    for repo in &repos {
        let name = &repo.name;
        out.extend(
            repo.bad_tokens
                .iter()
                .map(|t| format!("[{name}]: unknown SigLevel value {t:?}")),
        );
        let l = repo.level.over(base);
        if let Some(c) = l.pkg_check.filter(|c| *c != Check::Required) {
            out.push(format!("[{name}]: packages must be Required, not {c:?}"));
        }
        if l.pkg_trust == Some(Trust::TrustAll) {
            out.push(format!("[{name}]: packages must not be TrustAll"));
        }
        if repo.local {
            if l.db_check != Some(Check::Required) {
                out.push(format!("[{name}]: a file:// repo needs DatabaseRequired"));
            }
            if l.db_trust == Some(Trust::TrustAll) {
                out.push(format!("[{name}]: the database must not be TrustAll"));
            }
        }
    }
    out
}
```

- [ ] **Step 4: Run** `cargo test -p aios-manifest siglevel`. Expected: 5 passed.

- [ ] **Step 5: Commit**: `feat(aios-manifest): evaluate pacman SigLevel as pacman merges it`.

### Task 2: Validation refuses an unsigned repo

**Files:**
- Modify: `aios-cli/crates/aios-manifest/src/validate.rs`, `fn files`, the `(Some(src), None)` arm.
- Test: the tests module of `validate.rs`. Read its helpers first and build the test from them.

- [ ] **Step 1: Failing test.**
  - Add a test `an_unsigned_local_repo_in_pacman_conf_is_refused`. It writes `files/pacman.conf` with `[aios-local]\nSigLevel = Optional TrustAll\nServer = file:///persist/aios/repo\n` into the test repo dir.
  - The manifest maps `"/etc/pacman.conf" = { source = "files/pacman.conf" }`.
  - The test asserts an error message contains `file "/etc/pacman.conf": [aios-local]: packages must be Required, not Optional`.
  - The same manifest with `Required DatabaseRequired` gives no error that mentions `pacman.conf`.

- [ ] **Step 2: Run it and check it fails:** `cargo test -p aios-manifest unsigned_local_repo`.

- [ ] **Step 3: Implement**, as a further `else if` after the `escapes_repo` branch:

```rust
} else if path == "/etc/pacman.conf" {
    // Spec 2026-12-18 §2.4: root can edit the manifest, so the setting that makes
    // the local repo's signatures count is not left to it.
    match std::fs::read_to_string(env.repo_root.join(src)) {
        Ok(text) => {
            for problem in crate::siglevel::unsigned_repos(&text) {
                self.err(pos, format!("file {path:?}: {problem}"));
            }
        }
        Err(e) => self.err(pos, format!("file {path:?}: cannot read {src:?}: {e}")),
    }
}
```

- [ ] **Step 4: Run the workspace tests.** Change the fixture in `aios-cli/crates/aios-exec/tests/common/mod.rs` (the `[aios-local]` block, about lines 63–67) to `SigLevel = Required DatabaseRequired`. Then run `cargo test --workspace`.

- [ ] **Step 5: Commit**: `feat(aios-manifest): refuse a pacman.conf that accepts unsigned packages (code scanning alert #58)`.

### Task 3: A fresh keyring for every build

**Files:**
- Modify: `aios-cli/crates/aios-exec/src/apply/packages.rs:109-112`, `aios-cli/crates/aios-exec/src/apply/mod.rs` (`steps()`)
- Tests: `aios-cli/crates/aios-exec/tests/apply_golden.rs`, `apply_build.rs`

- [ ] **Step 1: Failing tests.**
  - In `apply_golden.rs`, the bootstrap keyring lines (71–72) become:
    ```
    arch-chroot {cand} rm -rf -- /etc/pacman.d/gnupg
    arch-chroot {cand} pacman-key --init
    arch-chroot {cand} pacman-key --populate
    ```
  - The apply-mode golden gets the same three lines right after the assemble block and before the first `pacman -Syu` line.
  - In `apply_build.rs` (around line 542), `--populate archlinux cachyos` becomes `--populate`, and the `rm` line is added wherever the keyring commands are listed.

- [ ] **Step 2: Run them and check they fail:** `cargo test -p aios-exec --test apply_golden --test apply_build`.

- [ ] **Step 3: Implement.**

```rust
    /// Spec 2026-12-18 §2.5: a new pacman keyring for every build. A generation's keyring
    /// holds pacman's local master secret key, which runtime root can read from `/etc`;
    /// packages signed with it would verify against any keyring that inherits it. So the
    /// candidate's keyring is deleted and made again, trusting every keyring the packages in
    /// the candidate's `/usr` ship (no names, as the ISO's pacman-init does).
    pub(super) fn keyring(&mut self) -> Result<(), ExecError> {
        self.chroot(&["rm", "-rf", "--", "/etc/pacman.d/gnupg"], &[])?;
        self.chroot(&["pacman-key", "--init"], &[])?;
        self.chroot(&["pacman-key", "--populate"], &[])?;
        Ok(())
    }
```

`steps()`:

```rust
        self.step(Step::Assemble, Run::assemble)?;
        // Apply's pacman verifies with the candidate's keyring, so it is made first;
        // bootstrap's pacstrap verifies with the live one and copies it in.
        if self.ctx.mode != Mode::Bootstrap {
            self.step(Step::Keyring, Run::keyring)?;
        }
        self.step(Step::Packages, Run::packages)?;
        if self.ctx.mode == Mode::Bootstrap {
            self.step(Step::Keyring, Run::keyring)?;
        }
```

- [ ] **Step 4: Run the aios-exec tests.** Fix any other expectation that lists the apply sequence (search the tests for `pacman -Syu` and `pacman-key`). Then run `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo fmt --check`.

- [ ] **Step 5: Commit**: `feat(aios-exec): rebuild the candidate's pacman keyring at every build (code scanning alert #58)`.

### Task 4: The build key and signed packages

**Files:**
- Create: `packaging/repo-key.sh`, `tests/bats/aios-base-pkgbuild.bats`
- Modify: `Makefile`, `packaging/aios-base/PKGBUILD`, `tests/bats/makefile.bats`

- [ ] **Step 1: Failing bats.**
  - `makefile.bats`, new test "make repo signs every package and the database with the repo key":
    - Fakes: `$W/packaging/repo-key.sh` writes `$1/aios-trusted` (`FPR:4:`) and `$1/aios.gpg`. `makepkg` logs `GNUPGHOME`, `AIOS_KEYRING_DIR` and `$*`. `repo-add` logs `GNUPGHOME` and `$*`.
    - Asserts: each makepkg call has `--sign --key FPR`, `AIOS_KEYRING_DIR=$W/build/keyring` and `GNUPGHOME=$AIOS_REPO_GNUPGHOME` (exported by the test); repo-add got `--sign --key FPR --verify`.
  - The existing "copies" test gets the same fake script.
  - New `aios-base-pkgbuild.bats`:
    - Source the PKGBUILD in a subshell with `AIOS_SRC_ROOT=$ROOT` and stub `error() { echo "$*"; }`.
    - `prepare` without `AIOS_KEYRING_DIR` fails, and its output names `AIOS_KEYRING_DIR`.
    - With a dir holding `aios.gpg` and `aios-trusted`, `package` (with `pkgdir` a temp dir) installs both into `usr/share/pacman/keyrings/` with mode 644.
  - Add the new suite to the Makefile's bats list.

- [ ] **Step 2: Run them and check they fail:** `build/tools/bin/bats tests/bats/makefile.bats tests/bats/aios-base-pkgbuild.bats`.

- [ ] **Step 3: Implement.**

`packaging/repo-key.sh` (mode 755):

```bash
#!/usr/bin/env bash
# repo-key.sh OUT: make sure the aios-local signing key exists, and write its public half
# into OUT as a pacman keyring: OUT/aios.gpg and OUT/aios-trusted (spec 2026-12-18 §2.1).
# Prints the fingerprint. The key lives in its own GnuPG home, AIOS_REPO_GNUPGHOME (default
# ~/.local/share/aios/repo-gnupg), outside build/: installed systems trust its fingerprint,
# so a clean build must not rotate it. It has no passphrase: the build host is trusted, and
# the key never reaches an installed system.
set -euo pipefail

out=${1:?usage: repo-key.sh OUT}
home=${AIOS_REPO_GNUPGHOME:-$HOME/.local/share/aios/repo-gnupg}
uid='AIOS local repository <repo@aios.invalid>'
install -d -m 0700 "$home"
export GNUPGHOME=$home

# secret_fprs: the fingerprints of the secret primary keys in the home, one per line.
secret_fprs() {
    gpg --batch --with-colons --list-secret-keys 2>/dev/null | awk -F: '
        $1 == "sec" { want = 1; next }
        $1 == "fpr" && want { print $10; want = 0 }
        $1 == "ssb" { want = 0 }'
}

mapfile -t fprs < <(secret_fprs)
if ((${#fprs[@]} == 0)); then
    gpg --batch --passphrase '' --quick-generate-key "$uid" ed25519 sign never
    mapfile -t fprs < <(secret_fprs)
fi
if ((${#fprs[@]} != 1)); then
    echo "repo-key.sh: $home holds ${#fprs[@]} secret keys; expected exactly one" >&2
    exit 1
fi
fpr=${fprs[0]}
if [[ ! $fpr =~ ^[0-9A-F]{40}$ ]]; then
    echo "repo-key.sh: unexpected fingerprint ${fpr@Q}" >&2
    exit 1
fi
install -d -m 0755 "$out"
gpg --batch --export -- "$fpr" >"$out/aios.gpg.tmp"
if [[ ! -s $out/aios.gpg.tmp ]]; then
    echo "repo-key.sh: gpg exported nothing for $fpr" >&2
    exit 1
fi
mv "$out/aios.gpg.tmp" "$out/aios.gpg"
printf '%s:4:\n' "$fpr" >"$out/aios-trusted"
echo "$fpr"
```

Makefile:
- Replace the `repo:` rule.
- Add `repo-key`.
- Change `keys` and `iso-build`.
- Add `repo-key` to `.PHONY`.
- Add `packaging/repo-key.sh` to the shellcheck file list.

```make
# The aios-local signing key (spec 2026-12-18 §2.1): created once, kept outside build/.
AIOS_REPO_GNUPGHOME ?= $(HOME)/.local/share/aios/repo-gnupg
export AIOS_REPO_GNUPGHOME

repo-key:
	packaging/repo-key.sh build/keyring >/dev/null

repo: repo-key
	rm -rf build/repo build/makepkg build/pkgbuild
	mkdir -p build/repo build/makepkg
	fpr=$$(cut -d: -f1 build/keyring/aios-trusted) && \
	for p in $(PACKAGES); do \
		mkdir -p build/pkgbuild/$$p && cp packaging/$$p/PKGBUILD build/pkgbuild/$$p/ && \
		(cd build/pkgbuild/$$p && AIOS_SRC_ROOT=$(CURDIR) PKGDEST=$(CURDIR)/build/repo \
			BUILDDIR=$(CURDIR)/build/makepkg AIOS_KEYRING_DIR=$(CURDIR)/build/keyring \
			GNUPGHOME=$(AIOS_REPO_GNUPGHOME) makepkg -f -d --noconfirm --sign --key $$fpr) || exit 1; \
	done && \
	GNUPGHOME=$(AIOS_REPO_GNUPGHOME) repo-add --sign --key $$fpr --verify \
		build/repo/aios-local.db.tar.gz build/repo/*.pkg.tar.zst
	if command -v namcap >/dev/null; then namcap build/repo/*.pkg.tar.zst; fi

keys: repo-key
	installer/gen-keys.sh installer/lib/keys.sh build/keyring/aios-trusted

iso-build: repo keys
```

aios-base PKGBUILD:
- `prepare()` adds:
  ```bash
  [[ -f ${AIOS_KEYRING_DIR:-}/aios.gpg && -f ${AIOS_KEYRING_DIR:-}/aios-trusted ]] || {
    error "AIOS_KEYRING_DIR must hold aios.gpg and aios-trusted: build with make repo"; return 1; }
  ```
- `package()` adds:
  ```bash
  # The aios-local signing key as a pacman keyring (spec 2026-12-18 §2.2): pacman-key
  # --populate trusts it on the live ISO and in every build.
  install -Dm644 "$AIOS_KEYRING_DIR/aios.gpg" "$pkgdir/usr/share/pacman/keyrings/aios.gpg"
  install -Dm644 "$AIOS_KEYRING_DIR/aios-trusted" "$pkgdir/usr/share/pacman/keyrings/aios-trusted"
  ```

- [ ] **Step 4: Run the bats suites, then `make check`.** Then run the real `make repo` once and check:
  - `ls build/repo/*.sig` shows one per package plus `aios-local.db.tar.gz.sig`;
  - `bsdtar -tf build/repo/aios-base-*.pkg.tar.zst | grep keyrings` lists both files;
  - `GNUPGHOME=~/.local/share/aios/repo-gnupg gpg --verify build/repo/aios-local.db.tar.gz.sig` reports a good signature.

- [ ] **Step 5: Commit**: `feat(packaging): sign aios-local packages and database at build (code scanning alert #58)`.

### Task 5: Pinning and the installer check

**Files:**
- Modify: `installer/gen-keys.sh`, `installer/lib/keyring.sh`, `installer/aios-install` (the `check_cachyos_keys` line, about line 200)
- Test: `tests/bats/installer-keys.bats`

- [ ] **Step 1: Failing bats.**
  - `gen-keys.sh OUT TRUSTED`, with TRUSTED holding `FPR:4:`, writes `AIOS_REPO_KEY="FPR"`, and the message reads `gen-keys.sh: pinned <cachyos> and repo key FPR in OUT`.
  - A TRUSTED with two lines, a malformed fingerprint, or no such file → exit 1, no `OUT`, no `OUT.tmp`.
  - `check_repo_key FPR` passes when the fake gpg lists exactly FPR as fully trusted. Missing or extra keys fail, and the message names both sets and `aios-local`.
  - The existing gen-keys and CachyOS tests change for the second argument and the new message.
  - The `key` helper takes the uid as an optional third argument.

- [ ] **Step 2: Run them and check they fail.**

- [ ] **Step 3: Implement.**
  - **gen-keys.sh:**
    - After the CachyOS fingerprints, read the trusted file:
      ```bash
      repo_trusted=${2:?usage: gen-keys.sh OUT REPO_TRUSTED}
      lines=()
      [[ -r $repo_trusted ]] && mapfile -t lines <"$repo_trusted"
      if ((${#lines[@]} != 1)) || [[ ! ${lines[0]} =~ ^[0-9A-F]{40}:4:$ ]]; then
          echo "gen-keys.sh: $repo_trusted must hold exactly one <fingerprint>:4: line (make repo-key)" >&2
          exit 1
      fi
      repo_fpr=${lines[0]%%:*}
      ```
    - The generated file adds `echo "AIOS_REPO_KEY=\"$repo_fpr\""`.
    - The final message becomes `gen-keys.sh: pinned ${fprs[*]} and repo key $repo_fpr in $out`.
  - **keyring.sh:** replace `check_cachyos_keys` with:
    ```bash
    AIOS_REPO_UID=repo@aios.invalid

    # check_pinned_keys WHAT UID PINNED: PINNED (space-separated fingerprints) must be exactly the
    # set of keys for UID that the live keyring trusts.
    check_pinned_keys() {
        local what=$1 uid=$2 pinned live
        pinned=$(tr ' ' '\n' <<<"$3" | sed '/^$/d' | sort -u)
        if [[ -z $pinned ]]; then
            log "error: no pinned $what key (keys.sh is empty)"
            return 1
        fi
        live=$(trusted_key_fprs "$uid" | sort -u)
        if [[ $live != "$pinned" ]]; then
            log "error: the live pacman keyring trusts the $what keys [$(paste -sd' ' <<<"$live")]," \
                "but this ISO pinned [$(paste -sd' ' <<<"$pinned")]. Wait for pacman-init.service," \
                "or rebuild the ISO."
            return 1
        fi
    }

    # check_cachyos_keys PINNED: the CachyOS repository keys.
    check_cachyos_keys() { check_pinned_keys CachyOS "$AIOS_CACHYOS_UID" "$1"; }

    # check_repo_key PINNED: the aios-local signing key (spec 2026-12-18 §2.3); pacstrap
    # verifies the aios-local packages with the live keyring.
    check_repo_key() { check_pinned_keys aios-local "$AIOS_REPO_UID" "$1"; }
    ```
  - **aios-install,** after the CachyOS line:
    `check_repo_key "${AIOS_REPO_KEY:-}" || die "untrusted package keyring"`.
  - Update the header comment of keyring.sh to name both keys.

- [ ] **Step 4: Run the bats suites, then `make check`.** The dry-run installer bats may source `keys.sh`: check they still pass.

- [ ] **Step 5: Commit**: `feat(installer): pin the aios-local signing key and check the live keyring trusts it`.

### Task 6: The default manifest requires signatures

**Files:** `manifest/files/pacman.conf` (the `[aios-local]` block and its comment). Possibly a test that validates the shipped manifest.

- [ ] **Step 1: Failing check.**
  - Find whether a Rust test validates the shipped `manifest/`: `grep -rn '"../../manifest\|manifest/manifest.toml' aios-cli/crates`.
  - If none does, add one to `aios-manifest`, named `the_shipped_manifest_requires_signed_repos`.
    - It reads `CARGO_MANIFEST_DIR/../../../manifest/files/pacman.conf`.
    - It asserts `siglevel::unsigned_repos` returns empty.
  - Run it: it fails with the four `[aios-local]` messages.

- [ ] **Step 2: Fix the conf.** The block becomes:

```
# The local AIOS repo, last so it never shadows a distro package. make repo signs its
# packages and database with the build key that aios-base ships as a pacman keyring, and
# aios refuses a pacman.conf that accepts an unsigned file:// repo (code scanning alert #58).
[aios-local]
SigLevel = Required DatabaseRequired
Server = file:///persist/aios/repo
```

- [ ] **Step 3:** `cargo test --workspace`, then `make check`.

- [ ] **Step 4: Commit**: `feat(manifest): require signatures from aios-local (code scanning alert #58)`.

### Task 7: e2e — a database signed with the runtime master key is refused

**Files:** `tests/e2e/test_e2e.py` (append after `test_09`)

- [ ] **Step 1: Write the test:**

```python
def test_10_a_repo_signed_with_the_runtime_keyring_is_refused(machine: Machine) -> None:
    """(i) Code scanning alert #58: root re-signs aios-local's database with pacman's master key
    from the live /etc, which runtime root can read. Each build makes a fresh keyring that
    does not know that key, so the apply fails at packages and no generation appears."""
    shell = machine.shell
    repo = "/persist/aios/repo"
    before = shell.check("aios gens")
    shell.check(f"cp -a {repo}/aios-local.db.tar.gz.sig /root/db.sig.orig")
    shell.check(
        "gpg --homedir /etc/pacman.d/gnupg --batch --yes --detach-sign "
        f"--output {repo}/aios-local.db.tar.gz.sig {repo}/aios-local.db.tar.gz"
    )
    result = shell.run("aios apply --yes --upgrade", APPLY_TIMEOUT)
    shell.check(f"cp -a /root/db.sig.orig {repo}/aios-local.db.tar.gz.sig")
    assert result.rc != 0, result.output
    assert "step packages failed" in result.output, result.output
    assert shell.check("aios gens") == before
```

- [ ] **Step 2:** `make e2e-unit` (harness lint and type checks), then build the ISO and run the full e2e:
  - `PATH=$PWD/build/hosttools/bin:$PWD/build/hosttools/root/usr/bin:$HOME/.cargo/bin:$PATH make iso SUDO=`, then `make e2e`.
  - Expected: test_e2e 10 passed, test_sentinel 24 passed.

- [ ] **Step 3: Commit**: `test(e2e): a repo re-signed with the runtime keyring's master key is refused`.

### Task 8: Spec updates

**Files:** `docs/superpowers/specs/2026-11-03-base-iso-design.md`

- [ ] **§4.3 step 4:**
  - The keyring step now runs at every build: in apply, before the packages (`rm -rf /etc/pacman.d/gnupg`, `pacman-key --init`, `pacman-key --populate`); in bootstrap, after pacstrap, with the same three commands.
  - Add why: the master secret key is readable at runtime.
- [ ] **§4.6:**
  - `aios-base` lists `/usr/share/pacman/keyrings/aios.gpg` and `aios-trusted`.
  - The Packaging bullets about the unsigned repo become: `make repo` signs packages and db with the build key (`packaging/repo-key.sh`, `AIOS_REPO_GNUPGHOME`); `[aios-local]` is `SigLevel = Required DatabaseRequired`; validation refuses a pacman.conf that accepts an unsigned package from any repo or an unsigned database from a `file://` repo.
- [ ] **§6.2 step 1 and step 9:** the live keyring must also trust exactly the pinned repo key (`AIOS_REPO_KEY`).
- [ ] **§11 item 2:** "Done (code scanning alert #58): ..." with one sentence and a pointer to the 2026-12-18 spec.
- [ ] **Commit**: `docs(spec): signed aios-local repo (base ISO follow-up #2)`.
