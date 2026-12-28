export PATH := $(HOME)/.cargo/bin:$(PATH)
CARGO ?= cargo
SUDO ?= sudo
PYTHON ?= python3

# Shell test tools: the system copies when installed, otherwise pinned copies that
# `make tools` fetches into build/tools/ (no root needed).
SHELLCHECK_VERSION := v0.10.0
SHELLCHECK_SHA256 := 6c881ab0698e4e6ea235245f22832860544f17ba386442fe7e9d629f8cbedf87
BATS_VERSION := v1.11.1
BATS_COMMIT := b640ec3cf2c7c9cfc9e6351479261186f76eeec8
SHELLCHECK ?= $(shell command -v shellcheck || echo build/tools/shellcheck)
BATS ?= $(shell command -v bats || echo build/tools/bats-core/bin/bats)
# pytest: the system module when installed, otherwise a venv that `make tools` creates in
# build/venv/ from the hash-pinned tests/e2e/requirements.txt.
PYTEST ?= $(shell $(PYTHON) -c 'import pytest' 2>/dev/null && echo '$(PYTHON) -m pytest' || echo build/venv/bin/pytest)

# What the shell and unit checks cover. installer/lib/keys.sh is generated (make keys).
INSTALLER_LIBS := installer/lib/common.sh installer/lib/config.sh installer/lib/disk.sh \
	installer/lib/network.sh installer/lib/cpu.sh installer/lib/manifest.sh \
	installer/lib/skeleton.sh installer/lib/secrets.sh installer/lib/usbguard.sh \
	installer/lib/boot.sh installer/lib/keyring.sh installer/lib/cleanup.sh
# Scripts that source the installer libraries; shellcheck follows the sources (-x).
INSTALLER_SCRIPTS := installer/aios-install installer/gen-keys.sh
SH_SCRIPTS := initrd/aios-root.sh base/aios-health.sh base/aios-portal.sh \
	base/aios-clean-roots.sh
BASH_SCRIPTS := initrd/install/aios tests/bats/fakes/btrfs tests/bats/fakes/record \
	tests/bats/fakes/cp tests/bats/fakes/dmsetup tests/bats/fakes/findmnt \
	tests/bats/fakes/installer iso/profiledef.sh iso/build-profile.sh \
	tests/e2e/gauntlet/drivers/as_pid.sh tests/e2e/gauntlet/drivers/revshell_bash.sh \
	tests/e2e/gauntlet/drivers/revshell_py.sh packaging/repo-key.sh $(INSTALLER_LIBS)
BATS_FILES := tests/bats/aios-root.bats tests/bats/install-hook.bats tests/bats/aios-health.bats \
	tests/bats/installer-config.bats tests/bats/installer-disk.bats \
	tests/bats/installer-target.bats tests/bats/installer-keys.bats \
	tests/bats/installer-dryrun.bats tests/bats/iso-profile.bats tests/bats/makefile.bats \
	tests/bats/pacstrap-layout.bats tests/bats/sentinel-pkgbuild.bats tests/bats/repo-signing.bats \
	tests/bats/base-pkgbuild.bats tests/bats/aios-portal.bats tests/bats/aios-clean-roots.bats
UNITS := initrd/aios-root.service initrd/sysroot-etc.mount base/aios-health.service \
	base/aios-clean-roots.service \
	packaging/aios-cli/aios-home.service packaging/aios-cli/aios-model.socket \
	packaging/aios-cli/aios-model.service packaging/aios-cli/aios-model-server.service \
	packaging/aios-cli/aios-guard.socket packaging/aios-cli/aios-guard@.service \
	packaging/aios-sentinel/aios-sentinel.service packaging/aios-sentinel/aios_sentinel.slice \
	iso/airootfs/etc/systemd/system/aios-install-auto.service

# The ISO (spec §6.1): iso/ is the profile, iso-build/ the generated copy mkarchiso builds.
ISO_BUILD := iso-build
ISO_WORK := build/iso-work
ISO_OUT := out
# Clear the work directory: with sudo, or with SUDO= in a user namespace, as unprivileged
# mkarchiso leaves files owned by the user's subordinate ids (/etc/subuid) that only a
# namespace mapping them can delete. rm fails with EBUSY on mounts an interrupted build left.
ISO_RM_WORK = $(if $(SUDO),$(SUDO),unshare --map-auto --map-root-user) rm -rf --one-file-system \
	$(ISO_WORK) || { \
	echo "If rm reported 'different device' or 'Device or resource busy', unmount leftovers under $(ISO_WORK) (findmnt -R $(ISO_WORK); umount -R ...)."; \
	echo "If it reported 'Permission denied', clear it with the same mode that built it (sudo, or SUDO= for unprivileged)."; \
	exit 1; } >&2

.PHONY: check rust-check sentinel-check release-check shell-check bats-check unit-check e2e-unit tools repo repo-key \
	keys iso-build iso iso-check clean-iso e2e e2e-gauntlet sentinel-vmtest FORCE

check: rust-check sentinel-check shell-check bats-check unit-check e2e-unit

# The CLI tests need the `test-hooks` feature (AIOS_* overrides, AIOS_FAKE_RUNNER), hence
# --all-features. The shipped configuration (no features) is linted too, and its release
# binary must not contain the test hooks.
rust-check:
	cd aios-cli && $(CARGO) fmt --all -- --check
	cd aios-cli && $(CARGO) clippy --workspace --all-targets --all-features -- -D warnings
	cd aios-cli && $(CARGO) clippy --workspace -- -D warnings
	cd aios-cli && $(CARGO) test --workspace --all-features
	cd aios-cli && $(CARGO) build --release --locked -p aios -p aios-fix
	$(check-release-bin)

# Sentinel's own workspace (sentinel/) pins a nightly toolchain via rust-toolchain.toml.
# S1 covers the three pure crates; S2 extends this to build the eBPF object too. sentineld
# is also built statically linked, as packaging/aios-sentinel ships it and the VM harness
# runs it (S5 §1.1); --target keeps +crt-static off build scripts and proc macros.
sentinel-check: build/tools/.sentinel-ebpf-fetch
	cd sentinel && $(CARGO) fmt --all -- --check
	cd sentinel && $(CARGO) clippy --workspace --all-targets -- -D warnings
	cd sentinel && $(CARGO) test --workspace
	cd sentinel && PATH="$$HOME/.cargo/bin:$$PATH" $(CARGO) build -p ebpf-loadtest -p sentineld -p sentinel
	cd sentinel && PATH="$$HOME/.cargo/bin:$$PATH" RUSTFLAGS="-C target-feature=+crt-static" \
		$(CARGO) build --target x86_64-unknown-linux-gnu -p sentineld
	cd sentinel && bin=$${CARGO_TARGET_DIR:-target}/x86_64-unknown-linux-gnu/debug/sentineld && \
		file -b "$$bin" | grep -Eq 'static(-pie|ally)? linked' || { \
		echo "sentinel: $$bin is not statically linked: $$(file -b "$$bin")" >&2; exit 1; }

# The shipped binary reads no AIOS_* variable at all, so any AIOS_ string in it means an
# override leaked into the release build. Only grep's "no match" (status 1) passes: a read
# error (2) proves nothing. `make release-check` checks a binary already built.
# cargo runs in aios-cli/, so a relative CARGO_TARGET_DIR is relative to it.
CARGO_OUT = $(if $(CARGO_TARGET_DIR),$(if $(filter /%,$(CARGO_TARGET_DIR)),$(CARGO_TARGET_DIR),aios-cli/$(CARGO_TARGET_DIR)),aios-cli/target)
RELEASE_BIN ?= $(CARGO_OUT)/release/aios
define check-release-bin
	test -s $(RELEASE_BIN)
	grep -q AIOS_ $(RELEASE_BIN); rc=$$?; [ $$rc -eq 1 ] || { \
		echo "$(RELEASE_BIN): grep -q AIOS_ exited $$rc (0: an AIOS_ string is in it)" >&2; \
		exit 1; }
endef

release-check:
	$(check-release-bin)

shell-check: tools
	$(SHELLCHECK) -s sh $(SH_SCRIPTS)
	$(SHELLCHECK) -s bash $(BASH_SCRIPTS) $(BATS_FILES)
	$(SHELLCHECK) -s bash -x -P SCRIPTDIR $(INSTALLER_SCRIPTS)

bats-check: tools
	$(BATS) $(BATS_FILES)

# Verify copies of the units with ExecStart= pointed at /usr/bin/true, so the host does
# not need /usr/lib/aios/. systemd-analyze verify exits 0 on warnings such as unknown
# keys, so any output at all fails the target.
unit-check:
	rm -rf build/unit-check
	mkdir -p build/unit-check
	cp $(UNITS) build/unit-check/
	sed -i 's|^ExecStart=.*|ExecStart=/usr/bin/true|' build/unit-check/*.service
	out=$$(systemd-analyze verify $(addprefix build/unit-check/,$(notdir $(UNITS))) 2>&1) || true; \
	ours=$$(printf '%s\n' "$$out" | grep -F 'build/unit-check/' || true); \
	if [ -n "$$ours" ]; then printf '%s\n' "$$ours"; exit 1; fi

# The e2e harness's own tests: no VM, no root (spec §9, S5 §4). pytester runs the conftest
# tests in test_gauntlet_unit.py.
e2e-unit: tools
	$(PYTEST) -p no:cacheprovider -p pytester -q tests/e2e/test_harness_unit.py tests/e2e/test_gauntlet_unit.py

# bpf-linker links the eBPF object; clang compiles the C CO-RE shim. cargo install lands in
# ~/.cargo/bin (on PATH above) and is a quick no-op when this version is already installed.
BPF_LINKER_VERSION ?= 0.9.13

# The pinned nightly (with rust-src, which -Z build-std needs for the bpfel target) is
# what sentinel/rust-toolchain.toml names; rustup installs it into ~/.rustup, no root. The
# stamp is keyed on that file, so bumping the channel installs the new one.
tools: $(SHELLCHECK) $(BATS) $(filter build/venv/bin/pytest,$(PYTEST)) build/tools/.bpf-linker-$(BPF_LINKER_VERSION) build/tools/.sentinel-toolchain \
	build/tools/.sentinel-ebpf-fetch

build/tools/.sentinel-toolchain: sentinel/rust-toolchain.toml
	cd sentinel && rustup toolchain install --profile minimal
	mkdir -p build/tools && touch $@

# The eBPF crate's own lock, fetched where its .cargo/config.toml (bpfel
# target, build-std) is read: the inner build sentineld's and ebpf-loadtest's
# build scripts run is offline (S5 §3.6). Keyed on the lock.
build/tools/.sentinel-ebpf-fetch: sentinel/crates/sentinel-ebpf/Cargo.lock build/tools/.sentinel-toolchain
	cd sentinel/crates/sentinel-ebpf && $(CARGO) fetch --locked
	mkdir -p build/tools && touch $@

build/tools/.bpf-linker-$(BPF_LINKER_VERSION):
	command -v clang >/dev/null || { echo "clang required for the C CO-RE shim" >&2; exit 1; }
	echo '#include <bpf/bpf_helpers.h>' | clang -target bpfel -E -x c - >/dev/null 2>&1 \
		|| { echo "libbpf headers (bpf/bpf_helpers.h) required for the C CO-RE shim: install libbpf (Arch) / libbpf-dev (Debian)" >&2; exit 1; }
	$(CARGO) install bpf-linker --version $(BPF_LINKER_VERSION) --locked
	mkdir -p build/tools && touch $@

build/tools/shellcheck:
	mkdir -p build/tools
	curl -fsSL -o build/tools/shellcheck.tar.xz \
		https://github.com/koalaman/shellcheck/releases/download/$(SHELLCHECK_VERSION)/shellcheck-$(SHELLCHECK_VERSION).linux.x86_64.tar.xz
	echo "$(SHELLCHECK_SHA256)  build/tools/shellcheck.tar.xz" | sha256sum -c -
	tar -xJf build/tools/shellcheck.tar.xz -C build/tools --strip-components=1 \
		shellcheck-$(SHELLCHECK_VERSION)/shellcheck
	rm build/tools/shellcheck.tar.xz

build/tools/bats-core/bin/bats:
	mkdir -p build/tools
	git clone --depth 1 --branch $(BATS_VERSION) https://github.com/bats-core/bats-core build/tools/bats-core
	test "$$(git -C build/tools/bats-core rev-parse HEAD)" = $(BATS_COMMIT)

# The venv is keyed on the Python minor version: build/venv.python holds it and changes only
# when the version does, so a Python upgrade rebuilds the venv from scratch.
build/venv.python: FORCE
	+@mkdir -p $(@D)
	+@v=$$($(PYTHON) -c 'import sys;print(sys.version_info[:2])') && \
		{ [ "$$v" = "$$(cat $@ 2>/dev/null)" ] || echo "$$v" >$@; }

build/venv/bin/pytest: build/venv.python tests/e2e/requirements.txt
	rm -rf build/venv
	$(PYTHON) -m venv build/venv
	build/venv/bin/pip install -q --require-hashes --only-binary=:all: -r tests/e2e/requirements.txt
	touch $@

FORCE:

# Local pacman repo with aios-base, aios-cli and aios-sentinel (spec §4.6). No root: makepkg -d skips
# the dependency check, so the build host needs cargo but not the runtime depends.
# makepkg rewrites pkgver= in the PKGBUILD it runs on (they have pkgver()), so it runs on
# copies in build/pkgbuild/; AIOS_SRC_ROOT points the copies back at this checkout.
PACKAGES := aios-base aios-cli aios-sentinel

# The aios-local signing key (spec 2026-12-18 §2.1, code scanning alert #58): made once by
# packaging/repo-key.sh, kept outside build/ so installed systems keep trusting it. make repo
# signs every package and the database with it; aios-base ships its public half as a
# pacman keyring (build/keyring/), and make keys pins its fingerprint for the installer.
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

# The CachyOS signing keys this host's pacman keyring trusts, and the aios-local key, pinned
# for the installer.
keys: repo-key
	installer/gen-keys.sh installer/lib/keys.sh build/keyring/aios-trusted

# The profile mkarchiso builds: iso/ plus pacman.conf, the installer and build/repo. repo is
# rebuilt every time, so the ISO never ships packages older than the checkout.
iso-build: repo keys
	iso/build-profile.sh $(ISO_BUILD) build/repo installer/lib/keys.sh

# Needs root: run `make iso` yourself (not `sudo make iso`); it asks sudo for the two root
# commands. archiso >= 89 can also build unprivileged: `make iso SUDO=`.
iso: iso-build
	$(ISO_RM_WORK)
	$(SUDO) mkarchiso -v -w $(ISO_WORK) -o $(ISO_OUT) $(ISO_BUILD)/

# Static profile checks, no build and no root.
iso-check: tools
	$(BATS) tests/bats/iso-profile.bats

clean-iso:
	rm -rf $(ISO_BUILD)
	if [ -e $(ISO_WORK) ]; then $(ISO_RM_WORK); fi

# Install the newest out/aios-*.iso into a VM and run spec §1 (a)-(g), then install it again
# into the Sentinel gauntlet's VM and run the gauntlet (S5 §4). No root; each suite installs
# its own system (the package mirrors must answer). A failed run keeps the VM disks in
# build/e2e/ and build/e2e/gauntlet/, and a failed gauntlet row its dump in
# build/e2e/gauntlet/dumps/; E2E_ARGS=--keep-vm keeps the disks after a pass too.
E2E_ARGS ?=
e2e: tools
	cd tests && $(PYTHON) -m e2e.vm
	cd tests && $(PYTHON) -m e2e.assets --check-tools
	$(PYTEST) -p no:cacheprovider -v -rs tests/e2e/test_e2e.py $(E2E_ARGS)
	$(PYTEST) -p no:cacheprovider -v -rs tests/e2e/test_sentinel.py $(E2E_ARGS)

# Only the gauntlet, on a fresh install of the newest ISO.
e2e-gauntlet: tools
	cd tests && $(PYTHON) -m e2e.vm
	cd tests && $(PYTHON) -m e2e.assets --check-tools
	$(PYTEST) -p no:cacheprovider -v -rs tests/e2e/test_sentinel.py $(E2E_ARGS)

# Every Sentinel eBPF VM scenario under virtme-ng (needs KVM, a few minutes). Not part of
# `make check`; GitHub runs it every night on the kernels AIOS installs
# (.github/workflows/kernels.yml). See sentinel/tests/vm/README.md.
sentinel-vmtest: build/tools/.sentinel-ebpf-fetch
	cd sentinel && PATH="$$HOME/.cargo/bin:$$PATH:$$PWD/../build/hosttools/root/usr/bin" \
		$(CARGO) run -p xtask -- vmtest all $(VMTEST_ARGS)
