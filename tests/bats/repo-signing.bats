#!/usr/bin/env bats
# The aios-local signing key (spec 2026-12-18 §2.1, §2.2; code scanning alerts #58, #72):
# packaging/repo-key.sh makes or reuses the build key, ECDSA P-384, and exports it as a
# pacman keyring,
# and the aios-base PKGBUILD ships that keyring and refuses to build without it.
# The PKGBUILD is sourced at run time and uses error() and $startdir from in_pkgbuild.
# shellcheck disable=SC1090,SC1091,SC2030,SC2031,SC2034,SC2317,SC2329

setup() {
    ROOT=$(readlink -f "$BATS_TEST_DIRNAME/../..")
    export AIOS_REPO_GNUPGHOME=$BATS_TEST_TMPDIR/gnupg
    OUT=$BATS_TEST_TMPDIR/keyring
}

teardown() {
    if [[ -d $AIOS_REPO_GNUPGHOME ]]; then
        GNUPGHOME=$AIOS_REPO_GNUPGHOME gpgconf --kill gpg-agent 2>/dev/null || true
    fi
}

@test "repo-key.sh makes one key, reuses it, and exports it as a pacman keyring" {
    run "$ROOT/packaging/repo-key.sh" "$OUT"
    [ "$status" -eq 0 ] || { echo "$output"; return 1; }
    fpr=${lines[-1]}
    [[ $fpr =~ ^[0-9A-F]{40}$ ]]
    [ "$(cat "$OUT/aios-trusted")" = "$fpr:4:" ]
    [ "$(stat -c %a "$AIOS_REPO_GNUPGHOME")" = 700 ]
    gpg --batch --with-colons --show-keys "$OUT/aios.gpg" | grep -q '^uid:.*AIOS local repository <repo@aios.invalid>'
    gpg --batch --with-colons --show-keys "$OUT/aios.gpg" | grep -q "^fpr:::::::::$fpr:"
    # ECDSA (algorithm 19) on NIST P-384, not EdDSA (code scanning alert #72).
    [ "$(gpg --batch --with-colons --show-keys "$OUT/aios.gpg" | awk -F: '$1 == "pub" { print $4 ":" $17 }')" = 19:nistp384 ]
    [ "$(gpg --batch --with-colons --show-keys "$OUT/aios.gpg" | grep -c '^sub:')" -eq 0 ]

    run "$ROOT/packaging/repo-key.sh" "$OUT"
    [ "$status" -eq 0 ] || { echo "$output"; return 1; }
    [ "$output" = "$fpr" ]
}

@test "repo-key.sh refuses a key of another algorithm rather than rotating it silently" {
    install -d -m 0700 "$AIOS_REPO_GNUPGHOME"
    GNUPGHOME=$AIOS_REPO_GNUPGHOME gpg --batch --pinentry-mode loopback --passphrase '' \
        --quick-generate-key 'AIOS local repository <repo@aios.invalid>' ed25519 sign never 2>/dev/null

    run "$ROOT/packaging/repo-key.sh" "$OUT"
    [ "$status" -eq 1 ]
    [[ $output == *"is not ECDSA P-384"* ]]
    [[ $output == *"code scanning alert #72"* ]]
    [ ! -e "$OUT/aios-trusted" ]
    [ ! -e "$OUT/aios.gpg" ]
}

@test "repo signatures are ECDSA P-384 over SHA-384" {
    run "$ROOT/packaging/repo-key.sh" "$OUT"
    [ "$status" -eq 0 ] || { echo "$output"; return 1; }
    fpr=${lines[-1]}
    echo data >"$BATS_TEST_TMPDIR/pkg"
    GNUPGHOME=$AIOS_REPO_GNUPGHOME gpg --batch --detach-sign --local-user "$fpr" \
        "$BATS_TEST_TMPDIR/pkg"
    # SIG line of the packet dump: pubkey algorithm 19 (ECDSA), digest algorithm 9 (SHA384).
    run gpg --batch --list-packets "$BATS_TEST_TMPDIR/pkg.sig"
    [[ $output == *"algo 19"* ]]
    [[ $output == *"digest algo 9"* ]]
}

@test "repo-key.sh refuses a home with more than one secret key" {
    run "$ROOT/packaging/repo-key.sh" "$OUT"
    [ "$status" -eq 0 ] || { echo "$output"; return 1; }
    GNUPGHOME=$AIOS_REPO_GNUPGHOME gpg --batch --pinentry-mode loopback --passphrase '' \
        --quick-generate-key 'other <other@aios.invalid>' ed25519 sign never 2>/dev/null
    rm -rf "$OUT"

    run "$ROOT/packaging/repo-key.sh" "$OUT"
    [ "$status" -eq 1 ]
    [[ $output == *"holds 2 secret keys; expected exactly one"* ]]
    [ ! -e "$OUT/aios-trusted" ]
}

# in_pkgbuild FUNCTION: source the aios-base PKGBUILD in a subshell, with makepkg's
# error(), and run FUNCTION.
in_pkgbuild() {
    (
        error() { echo "ERROR: $*"; }
        startdir=$ROOT/packaging/aios-base
        export AIOS_SRC_ROOT=$ROOT
        source "$ROOT/packaging/aios-base/PKGBUILD"
        "$1"
    )
}

@test "aios-base refuses to build without the repo keyring" {
    unset AIOS_KEYRING_DIR
    run in_pkgbuild prepare
    [ "$status" -ne 0 ]
    [[ $output == *AIOS_KEYRING_DIR* ]]

    export AIOS_KEYRING_DIR=$BATS_TEST_TMPDIR/empty
    mkdir -p "$AIOS_KEYRING_DIR"
    run in_pkgbuild prepare
    [ "$status" -ne 0 ]
}

@test "aios-base ships the repo key as a pacman keyring" {
    export AIOS_KEYRING_DIR=$BATS_TEST_TMPDIR/keys
    mkdir -p "$AIOS_KEYRING_DIR"
    echo pub >"$AIOS_KEYRING_DIR/aios.gpg"
    echo '0123456789ABCDEF0123456789ABCDEF01234567:4:' >"$AIOS_KEYRING_DIR/aios-trusted"
    export pkgdir=$BATS_TEST_TMPDIR/pkg

    run in_pkgbuild prepare
    [ "$status" -eq 0 ] || { echo "$output"; return 1; }
    run in_pkgbuild package
    [ "$status" -eq 0 ] || { echo "$output"; return 1; }
    for f in aios.gpg aios-trusted; do
        cmp "$AIOS_KEYRING_DIR/$f" "$pkgdir/usr/share/pacman/keyrings/$f"
        [ "$(stat -c %a "$pkgdir/usr/share/pacman/keyrings/$f")" = 644 ]
    done
}
