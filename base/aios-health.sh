#!/bin/sh
# aios-health.sh: boot health check for the booted generation (spec §3 step 11; verified
# boot spec 2026-12-18 §4.4).
# Run by aios-health.service, which boot-complete.target requires. Exit 0 lets
# systemd-bless-boot mark the boot entry good. Exit 1 leaves the boot counter running,
# so after 3 failed boots systemd-boot falls back to the previous entry.
#
# Environment overrides (tests only):
#   AIOS_CMDLINE_FILE  kernel cmdline         (default /proc/cmdline)
#   AIOS_GEN_FILE      generation metadata    (default /etc/aios/generation.toml)
#   AIOS_FINDMNT       findmnt executable     (default findmnt)
#   AIOS_DMSETUP       dmsetup executable     (default dmsetup)
#   AIOS_SENTINEL_CONF  sentinel config     (default /etc/aios/sentinel/sentinel.toml)
#   AIOS_SENTINEL_STATE sentinel state file (default /run/aios-sentinel/state)
#   AIOS_SYSTEMCTL      systemctl           (default systemctl)
#   AIOS_MEMORY_MARK    the root is in memory (default /run/aios/root-in-memory)
set -eu

CMDLINE_FILE="${AIOS_CMDLINE_FILE:-/proc/cmdline}"
GEN_FILE="${AIOS_GEN_FILE:-/etc/aios/generation.toml}"
FINDMNT="${AIOS_FINDMNT:-findmnt}"
DMSETUP="${AIOS_DMSETUP:-dmsetup}"
SENTINEL_CONF="${AIOS_SENTINEL_CONF:-/etc/aios/sentinel/sentinel.toml}"
SENTINEL_STATE="${AIOS_SENTINEL_STATE:-/run/aios-sentinel/state}"
SYSTEMCTL="${AIOS_SYSTEMCTL:-systemctl}"
MEMORY_MARK="${AIOS_MEMORY_MARK:-/run/aios/root-in-memory}"

fail() {
    printf 'aios-health: %s\n' "$*" >&2
    exit 1
}

# has_opt OPTIONS WANT: true if the comma-separated mount OPTIONS contain WANT exactly.
has_opt() {
    case ",$1," in
        *",$2,"*) return 0 ;;
        *) return 1 ;;
    esac
}

# is_gen VALUE: true if VALUE is a generation as aios.gen= carries it (4 digits, not 0000).
is_gen() {
    case "$1" in
        0000) return 1 ;;
        [0-9][0-9][0-9][0-9]) return 0 ;;
        *) return 1 ;;
    esac
}

# is_usrhash VALUE: true if VALUE is a root hash as aios.usrhash= carries it (64 lowercase
# hex digits; the class is spelled out, as in initrd/aios-root.sh).
is_usrhash() {
    [ "${#1}" -eq 64 ] || return 1
    case "$1" in
        *[!0123456789abcdef]*) return 1 ;;
    esac
    return 0
}

# strip_zeros DIGITS: "0007" -> "7", "0000" -> "0".
strip_zeros() {
    n=$1
    while [ "${n#0}" != "$n" ] && [ -n "${n#0}" ]; do
        n=${n#0}
    done
    printf '%s\n' "$n"
}

[ -r "$CMDLINE_FILE" ] || fail "cannot read $CMDLINE_FILE"
cmdline=$(cat "$CMDLINE_FILE")
gen=""
usrhash=""
forced=no
set -f
for arg in $cmdline; do
    case "$arg" in
        aios.gen=*)
            # Like gen_from_cmdline in aios-gen: one invalid value means no generation.
            value="${arg#aios.gen=}"
            is_gen "$value" || fail "no generation on cmdline"
            if [ -n "$gen" ] && [ "$gen" != "$value" ]; then
                fail "conflicting aios.gen= values on cmdline"
            fi
            gen="$value"
            ;;
        aios.usrhash=*)
            # The initrd opened /usr against this hash under the same rules.
            value="${arg#aios.usrhash=}"
            is_usrhash "$value" || fail "no aios.usrhash on cmdline"
            if [ -n "$usrhash" ] && [ "$usrhash" != "$value" ]; then
                fail "conflicting aios.usrhash= values on cmdline"
            fi
            usrhash="$value"
            ;;
        aios.test.fail_health=1) forced=yes ;;
    esac
done
set +f

[ "$forced" = no ] || fail "forced failure (aios.test.fail_health=1 on the cmdline)"

[ -n "$gen" ] || fail "no generation on cmdline"
[ -n "$usrhash" ] || fail "no aios.usrhash on cmdline"

# -M matches the mount point exactly; -f takes the first mount there, so a mount stacked
# on top cannot turn the options into several lines that never match.
# /usr is the generation's verified image: erofs, read-only, from the dm-verity device the
# initrd opened, whose root hash is the one on the signed UKI cmdline.
usr_opts=$("$FINDMNT" -fno OPTIONS -M /usr) || fail "/usr is not mounted"
has_opt "$usr_opts" ro || fail "/usr is not mounted read-only ($usr_opts)"
usr_type=$("$FINDMNT" -fno FSTYPE -M /usr) || fail "/usr is not mounted"
[ "$usr_type" = erofs ] || fail "/usr is $usr_type, not erofs"
usr_source=$("$FINDMNT" -fno SOURCE -M /usr) || fail "/usr is not mounted"
[ "$usr_source" = /dev/mapper/aios-usr ] ||
    fail "/usr is mounted from $usr_source, not /dev/mapper/aios-usr"
table=$("$DMSETUP" table aios-usr 2>/dev/null) || fail "no device-mapper table for aios-usr"
# "START LENGTH verity VERSION DATA HASH DATA_BS HASH_BS BLOCKS HASH_START ALG DIGEST SALT ..."
set -f
# shellcheck disable=SC2086 # split the table into its fields
set -- $table
set +f
if [ "$#" -lt 13 ] || [ "$3" != verity ]; then
    fail "aios-usr is not a dm-verity device ($table)"
fi
[ "${12}" = "$usrhash" ] ||
    fail "aios-usr has root hash ${12}, but the cmdline says aios.usrhash=$usrhash"

etc_opts=$("$FINDMNT" -fno OPTIONS -M /etc) || fail "/etc is not mounted"
if [ -e "$MEMORY_MARK" ] && [ "$("$FINDMNT" -fno SOURCE -M /etc)" = aios-etc ] &&
    [ "$("$FINDMNT" -fno FSTYPE -M /etc)" = tmpfs ]; then
    # The initrd copied it from the same verified image. The generation is not at fault, so
    # its boot entry must not count as a failed one.
    printf 'aios-health: this boot runs from memory: the root could not be written to the disk (is it full?)\n' >&2
else
    has_opt "$etc_opts" "subvol=/@etc-live" || fail "/etc is not subvolume @etc-live ($etc_opts)"
fi

for mountpoint in /persist /home /var/log; do
    "$FINDMNT" -n "$mountpoint" >/dev/null || fail "$mountpoint is not mounted"
done

[ -r "$GEN_FILE" ] || fail "cannot read $GEN_FILE"
id=$(sed -n 's/^id[[:space:]]*=[[:space:]]*\([0-9][0-9]*\)[[:space:]]*$/\1/p' "$GEN_FILE" | head -n 1)
[ -n "$id" ] || fail "no id in $GEN_FILE"
[ "$(strip_zeros "$id")" = "$(strip_zeros "$gen")" ] ||
    fail "$GEN_FILE has id $id but the cmdline says aios.gen=$gen"

# Sentinel (spec §11.5), after every check above so a Sentinel problem never masks a
# subvolume or generation mismatch. Only when this generation enabled it: one that never
# rendered the file, or set enable = false, has nothing to check. "degraded" fails on
# purpose: the LSM programs did not attach, so the generation enforces nothing (§12), and
# §11.5 counts that as a failed health check so the three-boot fallback returns to the
# previous generation.
if [ -f "$SENTINEL_CONF" ] && grep -qE '^[[:space:]]*enable[[:space:]]*=[[:space:]]*true' "$SENTINEL_CONF"; then
    "$SYSTEMCTL" is-active --quiet aios-sentinel.service ||
        fail "aios-sentinel.service is not active"
    [ -r "$SENTINEL_STATE" ] || fail "$SENTINEL_STATE is missing"
    state=$(cat "$SENTINEL_STATE")
    [ "$state" = ok ] || fail "sentineld reports $state"
fi

printf 'aios-health: generation %s is healthy\n' "$gen"
