# shellcheck shell=bash
# keyring.sh: the CachyOS and aios-local repository signing keys (spec §6.2 step 9, Phase 3
# contract 7; spec 2026-12-18 §2.3). `aios bootstrap` runs pacstrap on the live system, which
# verifies packages with (and copies) the live pacman keyring. So before anything is erased,
# the installer checks that the live keyring trusts exactly the keys pinned in keys.sh at ISO
# build time.
#
# Environment overrides (tests only):
#   AIOS_PACMAN_GNUPG  the pacman keyring (default /etc/pacman.d/gnupg)

AIOS_CACHYOS_UID=admin@cachyos.org
AIOS_REPO_UID=repo@aios.invalid

# trusted_key_fprs UID: fingerprints of the primary keys for UID that the pacman keyring
# trusts fully (validity f or u), one per line. Revoked, expired and untrusted keys and all
# subkeys are left out.
trusted_key_fprs() {
    {
        gpg --homedir "${AIOS_PACMAN_GNUPG:-/etc/pacman.d/gnupg}" --batch --no-permission-warning \
            --with-colons --list-keys -- "$1" 2>/dev/null || true
    } | awk -F: '
        $1 == "pub" { want = ($2 == "f" || $2 == "u"); next }
        $1 == "fpr" && want { print $10; want = 0; next }
        $1 == "sub" { want = 0 }
    '
}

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
check_cachyos_keys() {
    check_pinned_keys CachyOS "$AIOS_CACHYOS_UID" "$1"
}

# check_repo_key PINNED: the aios-local signing key (spec 2026-12-18 §2.3, code scanning
# alert #58). pacstrap verifies the aios-local packages with the live keyring, which trusts
# the key because the live ISO's aios-base ships it as a pacman keyring.
check_repo_key() {
    check_pinned_keys aios-local "$AIOS_REPO_UID" "$1"
}
