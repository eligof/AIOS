#!/usr/bin/env bats
# packaging/aios-base: the root skeleton it ships in /usr/lib/aios/skeleton, built from
# installer/lib/skeleton.sh's one list, what the initrd hook and the health check need
# (verified boot spec 2026-12-18 §4.1, §4.3, §4.4), and whom the system asks for names.
# shellcheck disable=SC1090

setup() {
    ROOT=$(readlink -f "$BATS_TEST_DIRNAME/../..")
    PKGBUILD=$ROOT/packaging/aios-base/PKGBUILD
    KEYRING=$BATS_TEST_TMPDIR/keyring
    mkdir -p "$KEYRING"
    : >"$KEYRING/aios.gpg"
    : >"$KEYRING/aios-trusted"
}

# run_package: source the PKGBUILD as makepkg would and run its package() into
# $BATS_TEST_TMPDIR/pkg.
run_package() {
    run bash -c 'set -e
        error() { echo "ERROR: $*" >&2; }
        AIOS_SRC_ROOT=$1
        AIOS_KEYRING_DIR=$2
        pkgdir=$3
        source "$4"
        package' _ "$ROOT" "$KEYRING" "$BATS_TEST_TMPDIR/pkg" "$PKGBUILD"
}

@test "package ships the root skeleton in /usr/lib/aios/skeleton" {
    run_package

    [ "$status" -eq 0 ]
    skel=$BATS_TEST_TMPDIR/pkg/usr/lib/aios/skeleton
    [ "$(stat -c %a "$skel")" = 755 ]
    [ "$(stat -c %a "$skel/root")" = 750 ]
    [ "$(stat -c %a "$skel/var/tmp")" = 1777 ]
    [ "$(readlink "$skel/var/lib/pacman")" = ../../usr/lib/pacman ]
    [ "$(find "$skel" -mindepth 1 | wc -l)" -eq 21 ]
    # One list: every entry of skeleton_entries is there, and nothing else.
    source "$ROOT/installer/lib/skeleton.sh"
    [ "$(skeleton_entries | awk '{ print $3 }' | sort)" = \
        "$(cd "$skel" && find . -mindepth 1 | sed 's|^\./||' | sort)" ]
}

@test "aios-base depends on veritysetup's and dmsetup's packages" {
    run bash -c 'source "$1"; printf "%s\n" "${depends[@]}"' _ "$PKGBUILD"

    [ "$status" -eq 0 ]
    printf '%s\n' "$output" | grep -qx cryptsetup
    printf '%s\n' "$output" | grep -qx device-mapper
}

# setting FILE SECTION KEY: the value KEY has in [SECTION] of a shipped file, its last one.
setting() {
    awk -v want="[$2]" -v key="$3" '
        /^\[/ { on = ($0 == want) }
        on && index($0, key "=") == 1 { value = substr($0, length(key) + 2) }
        END { print value }' "$BATS_TEST_TMPDIR/pkg/usr/lib/$1"
}

@test "no network and no neighbour answers a lookup (code scanning alert #116)" {
    run_package

    [ "$status" -eq 0 ]
    # Both: with dns=none alone NetworkManager still hands systemd-resolved every
    # connection's servers and search domains.
    nm=NetworkManager/conf.d/90-aios-dns.conf
    [ "$(setting "$nm" main dns)" = none ]
    [ "$(setting "$nm" main systemd-resolved)" = false ]
    dot=systemd/resolved.conf.d/90-aios-dot.conf
    [ "$(setting "$dot" Resolve DNSOverTLS)" = yes ]
    [ "$(setting "$dot" Resolve LLMNR)" = no ]
    [ "$(setting "$dot" Resolve MulticastDNS)" = no ]
    [ "$(stat -c %a "$BATS_TEST_TMPDIR/pkg/usr/bin/aios-portal")" = 755 ]
}

@test "the unit that deletes old roots is there and started at every boot" {
    run_package

    [ "$status" -eq 0 ]
    lib=$BATS_TEST_TMPDIR/pkg/usr/lib
    [ "$(stat -c %a "$lib/aios/aios-clean-roots.sh")" = 755 ]
    grep -qx "ExecStart=/usr/lib/aios/aios-clean-roots.sh" \
        "$lib/systemd/system/aios-clean-roots.service"
    link=$lib/systemd/system/multi-user.target.wants/aios-clean-roots.service
    [ "$(readlink "$link")" = ../aios-clean-roots.service ]
    [ -f "$link" ]
}

# systemd-stub hands every ESP/loader/credentials/*.cred to the initrd, and PID 1 takes what
# is encrypted with the machine's own key, which root can do at runtime: tmpfiles.extra or
# systemd.extra-unit.* would run as root at every later boot, whatever the signed UKI holds.
@test "the boot takes no credentials from the ESP, the firmware or the cmdline" {
    run_package

    [ "$status" -eq 0 ]
    tr ' ' '\n' <"$BATS_TEST_TMPDIR/pkg/usr/lib/aios/cmdline-hardening" >"$BATS_TEST_TMPDIR/tokens"
    [ "$(grep '^systemd.import_credentials' "$BATS_TEST_TMPDIR/tokens")" = systemd.import_credentials=no ]
}

# Root could add a partition of the "Linux /srv" or the swap type, and
# systemd-gpt-auto-generator would mount or use it at every later boot, setuid programs and
# all; or leave a hibernation image, which the initrd would resume in place of the new boot.
@test "the boot uses no partition and no hibernation image it was not built for" {
    run_package

    [ "$status" -eq 0 ]
    tr ' ' '\n' <"$BATS_TEST_TMPDIR/pkg/usr/lib/aios/cmdline-hardening" >"$BATS_TEST_TMPDIR/tokens"
    [ "$(grep '^systemd.gpt_auto' "$BATS_TEST_TMPDIR/tokens")" = systemd.gpt_auto=no ]
    grep -qx noresume "$BATS_TEST_TMPDIR/tokens"
    grep -qx nohibernate "$BATS_TEST_TMPDIR/tokens"
}
