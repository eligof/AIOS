#!/usr/bin/env bats
# packaging/aios-base: the root skeleton it ships in /usr/lib/aios/skeleton, built from
# installer/lib/skeleton.sh's one list, and what the initrd hook and the health check need
# (verified boot spec 2026-12-18 §4.1, §4.3, §4.4).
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
