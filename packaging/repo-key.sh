#!/usr/bin/env bash
# repo-key.sh OUT: make sure the aios-local signing key exists, and write its public half
# into OUT as a pacman keyring: OUT/aios.gpg and OUT/aios-trusted (spec 2026-12-18 §2.1,
# code scanning alert #58). Prints the fingerprint. Run by `make repo-key`.
#
# The key lives in its own GnuPG home, AIOS_REPO_GNUPGHOME (default
# ~/.local/share/aios/repo-gnupg), outside build/: installed systems trust its fingerprint,
# so a clean build must not rotate it. It has no passphrase: the build host is trusted, and
# the key never reaches an installed system (aios-base ships only the public half).
#
# The key is ECDSA on NIST P-384 (code scanning alert #72): NSA advisory PP-26-4956 flags
# EdDSA and the curves other than P-384 and P-521, and pacman verifies through GnuPG, which
# has no post-quantum OpenPGP signature algorithm yet (spec 2026-12-18 §2.1). A home whose
# key is anything else is refused, not rotated: installed systems trust its fingerprint.
set -euo pipefail

out=${1:?usage: repo-key.sh OUT}
home=${AIOS_REPO_GNUPGHOME:-$HOME/.local/share/aios/repo-gnupg}
uid='AIOS local repository <repo@aios.invalid>'
install -d -m 0700 "$home"
export GNUPGHOME=$home

ALGO=nistp384

# secret_fprs: the fingerprints of the secret primary keys in the home, one per line.
secret_fprs() {
    gpg --batch --with-colons --list-secret-keys 2>/dev/null | awk -F: '
        $1 == "sec" { want = 1; next }
        $1 == "fpr" && want { print $10; want = 0 }
        $1 == "ssb" { want = 0 }'
}

mapfile -t fprs < <(secret_fprs)
if ((${#fprs[@]} == 0)); then
    gpg --batch --pinentry-mode loopback --passphrase '' \
        --quick-generate-key "$uid" "$ALGO" sign never 2>/dev/null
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
# The primary key's public-key algorithm (19: ECDSA) and curve, from its sec line.
algo=$(gpg --batch --with-colons --list-secret-keys -- "$fpr" 2>/dev/null |
    awk -F: '$1 == "sec" { print $4 ":" $17; exit }')
if [[ $algo != "19:$ALGO" ]]; then
    echo "repo-key.sh: the key $fpr in $home is not ECDSA P-384 (${algo@Q}; code scanning" \
        "alert #72). Installed systems trust its fingerprint, so it is not replaced here:" \
        "move $home aside to make a new key, then rebuild the ISO and reinstall." >&2
    exit 1
fi

install -d -m 0755 "$out"
gpg --batch --export -- "$fpr" >"$out/aios.gpg.tmp"
if [[ ! -s $out/aios.gpg.tmp ]]; then
    rm -f "$out/aios.gpg.tmp"
    echo "repo-key.sh: gpg exported nothing for $fpr" >&2
    exit 1
fi
mv "$out/aios.gpg.tmp" "$out/aios.gpg"
printf '%s:4:\n' "$fpr" >"$out/aios-trusted"
echo "$fpr"
