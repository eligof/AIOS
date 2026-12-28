#!/usr/bin/env bats
# base/aios-health.sh against fake findmnt and dmsetup (spec §3 step 11, §9; verified boot
# spec 2026-12-18 §4.4).

BTRFS_OPTS="relatime,compress=zstd:3,ssd,discard=async,space_cache=v2"
HASH=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
OTHER=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
USR_DEV=/dev/mapper/aios-usr

setup() {
    SCRIPT="$BATS_TEST_DIRNAME/../../base/aios-health.sh"
    export AIOS_FINDMNT="$BATS_TEST_DIRNAME/fakes/findmnt"
    export AIOS_DMSETUP="$BATS_TEST_DIRNAME/fakes/dmsetup"
    export FAKE_MOUNTS="$BATS_TEST_TMPDIR/mounts"
    export FAKE_DM="$BATS_TEST_TMPDIR/dm"
    export AIOS_CMDLINE_FILE="$BATS_TEST_TMPDIR/cmdline"
    export AIOS_GEN_FILE="$BATS_TEST_TMPDIR/generation.toml"
    # No Sentinel config unless a test writes one: the host's own must never leak in.
    export AIOS_SENTINEL_CONF="$BATS_TEST_TMPDIR/sentinel.toml"
    export AIOS_SENTINEL_STATE="$BATS_TEST_TMPDIR/sentinel-state"
    export AIOS_SYSTEMCTL="$BATS_TEST_TMPDIR/systemctl"
    export AIOS_MEMORY_MARK="$BATS_TEST_TMPDIR/root-in-memory"

    mkdir -p "$FAKE_MOUNTS/var" "$FAKE_DM"
    mnt /usr ro,relatime "$USR_DEV" erofs
    verity_table "$HASH"
    mnt /etc "rw,$BTRFS_OPTS,subvolid=263,subvol=/@etc-live"
    mnt /persist "rw,$BTRFS_OPTS,subvolid=257,subvol=/@persist"
    mnt /home "rw,$BTRFS_OPTS,subvolid=258,subvol=/@home"
    mnt /var/log "rw,$BTRFS_OPTS,subvolid=259,subvol=/@log"
    cmdline "root=/dev/mapper/aios mount.usr=$USR_DEV mount.usrfstype=erofs aios.gen=0007 aios.usrhash=$HASH quiet"
    gen_file 7
}

# mnt MOUNTPOINT OPTIONS [SOURCE [FSTYPE]]: make the fake findmnt report MOUNTPOINT as
# mounted (SOURCE /dev/mapper/aios and FSTYPE btrfs unless given).
mnt() {
    printf '%s\n' "${*:2}" >"$FAKE_MOUNTS$1"
}

# verity_table HASH: aios-usr is a dm-verity device with root hash HASH, as dmsetup table
# prints it (the digest is field 12).
verity_table() {
    printf '0 4194304 verity 1 7:0 7:1 4096 4096 524288 1 sha256 %s %s\n' "$1" \
        aaaabbbbccccddddaaaabbbbccccddddaaaabbbbccccddddaaaabbbbccccdddd >"$FAKE_DM/aios-usr"
}

unmnt() {
    rm -f "$FAKE_MOUNTS$1"
}

# stack MOUNTPOINT OPTIONS: mount something else on top of MOUNTPOINT.
stack() {
    printf '%s\n' "$2" >>"$FAKE_MOUNTS$1"
}

cmdline() {
    printf '%s\n' "$*" >"$AIOS_CMDLINE_FILE"
}

gen_file() {
    cat >"$AIOS_GEN_FILE" <<TOML
id = $1
parent = 6
created = "2026-11-03T21:14:05Z"
manifest_commit = "3f9c2a1"
kernels = ["linux-cachyos 7.3.0-4"]
package_set_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
TOML
}

# sentinel ENABLE STATE ACTIVE_EXIT: write the config, the daemon's state file (STATE "-" =
# none) and a fake systemctl that records its arguments and exits ACTIVE_EXIT.
sentinel() {
    printf 'enable = %s\n' "$1" >"$AIOS_SENTINEL_CONF"
    if [ "$2" != - ]; then printf '%s' "$2" >"$AIOS_SENTINEL_STATE"; fi
    printf '#!/bin/sh\necho "$*" >"%s/systemctl.args"\nexit %s\n' "$BATS_TEST_TMPDIR" "$3" \
        >"$AIOS_SYSTEMCTL"
    chmod +x "$AIOS_SYSTEMCTL"
}

@test "healthy generation passes" {
    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [ "$output" = "aios-health: generation 0007 is healthy" ]
}

@test "/usr mounted read-write fails" {
    mnt /usr rw,relatime "$USR_DEV" erofs

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [[ "$output" == "aios-health: /usr is not mounted read-only"* ]]
}

@test "/usr from a btrfs subvolume (no verified image) fails" {
    mnt /usr "ro,$BTRFS_OPTS,subvolid=261,subvol=/@usr-gen-0007"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [ "$output" = "aios-health: /usr is btrfs, not erofs" ]
}

@test "/usr as erofs from another device than aios-usr fails" {
    mnt /usr ro,relatime /dev/loop3 erofs

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [ "$output" = "aios-health: /usr is mounted from /dev/loop3, not $USR_DEV" ]
}

@test "aios-usr with another root hash than the cmdline's fails" {
    verity_table "$OTHER"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [ "$output" = "aios-health: aios-usr has root hash $OTHER, but the cmdline says aios.usrhash=$HASH" ]
}

@test "aios-usr that is not a dm-verity device fails" {
    printf '0 4194304 linear 7:0 0\n' >"$FAKE_DM/aios-usr"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [[ "$output" == "aios-health: aios-usr is not a dm-verity device"* ]]
}

@test "no aios-usr device fails" {
    rm "$FAKE_DM/aios-usr"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [ "$output" = "aios-health: no device-mapper table for aios-usr" ]
}

@test "no aios.usrhash on the cmdline fails" {
    for line in "aios.gen=0007" "aios.gen=0007 usrhash=$HASH" "aios.gen=0007 aios.usrhash=${HASH%?}" \
        "aios.gen=0007 aios.usrhash=$HASH aios.usrhash=nope"; do
        cmdline "$line"

        run "$SCRIPT"

        [ "$status" -eq 1 ]
        [ "$output" = "aios-health: no aios.usrhash on cmdline" ]
    done
}

@test "conflicting aios.usrhash values fail" {
    cmdline "aios.gen=0007 aios.usrhash=$HASH aios.usrhash=$OTHER"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [ "$output" = "aios-health: conflicting aios.usrhash= values on cmdline" ]
}

@test "/etc not from @etc-live fails" {
    mnt /etc "rw,$BTRFS_OPTS,subvolid=262,subvol=/@etc-cand"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [[ "$output" == "aios-health: /etc is not subvolume @etc-live"* ]]
}

@test "missing /persist fails" {
    unmnt /persist

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [ "$output" = "aios-health: /persist is not mounted" ]
}

@test "missing /var/log fails" {
    unmnt /var/log

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [ "$output" = "aios-health: /var/log is not mounted" ]
}

@test "generation.toml id mismatch fails" {
    gen_file 6

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [ "$output" = "aios-health: $AIOS_GEN_FILE has id 6 but the cmdline says aios.gen=0007" ]
}

@test "aios.test.fail_health=1 forces failure" {
    cmdline "root=/dev/mapper/aios aios.gen=0007 aios.usrhash=$HASH aios.test.fail_health=1"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [ "$output" = "aios-health: forced failure (aios.test.fail_health=1 on the cmdline)" ]
}

@test "no aios.gen on the cmdline fails" {
    cmdline "root=/dev/mapper/aios aios.usrhash=$HASH quiet"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [ "$output" = "aios-health: no generation on cmdline" ]
}

@test "conflicting aios.gen values fail" {
    cmdline "aios.gen=0007 aios.gen=0008 aios.usrhash=$HASH"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [ "$output" = "aios-health: conflicting aios.gen= values on cmdline" ]
}

@test "an empty aios.gen= fails even next to a valid one" {
    cmdline "aios.gen= aios.gen=0007 aios.usrhash=$HASH"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [ "$output" = "aios-health: no generation on cmdline" ]
}

@test "a mount stacked on /usr does not hide the generation's /usr" {
    stack /usr "rw,nosuid,nodev,size=1024k,mode=755,inode64"

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [ "$output" = "aios-health: generation 0007 is healthy" ]
}

@test "a mount stacked on /etc does not hide @etc-live" {
    stack /etc "rw,nosuid,nodev,size=1024k,mode=755,inode64"

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [ "$output" = "aios-health: generation 0007 is healthy" ]
}

@test "aios.gen=0100 matches id = 100" {
    cmdline "root=/dev/mapper/aios aios.gen=0100 aios.usrhash=$HASH quiet"
    gen_file 100

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [ "$output" = "aios-health: generation 0100 is healthy" ]
}

@test "/usr not mounted fails" {
    unmnt /usr

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [ "$output" = "aios-health: /usr is not mounted" ]
}

@test "missing /home fails" {
    unmnt /home

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [ "$output" = "aios-health: /home is not mounted" ]
}

@test "generation.toml without an id line fails" {
    gen_file 7
    sed -i '/^id = /d' "$AIOS_GEN_FILE"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [ "$output" = "aios-health: no id in $AIOS_GEN_FILE" ]
}

@test "sentinel: an enabled daemon that is active and ok passes" {
    sentinel true ok 0

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [ "$output" = "aios-health: generation 0007 is healthy" ]
}

@test "sentinel: the check asks systemctl whether aios-sentinel.service is active" {
    sentinel true ok 0

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [ "$(cat "$BATS_TEST_TMPDIR/systemctl.args")" = "is-active --quiet aios-sentinel.service" ]
}

@test "sentinel: a degraded daemon fails the check" {
    sentinel true degraded 0

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [ "$output" = "aios-health: sentineld reports degraded" ]
}

@test "sentinel: an inactive unit fails even when the state file says ok" {
    sentinel true ok 3

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [ "$output" = "aios-health: aios-sentinel.service is not active" ]
}

@test "sentinel: a missing state file fails when Sentinel is enabled" {
    sentinel true - 0

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [ "$output" = "aios-health: $AIOS_SENTINEL_STATE is missing" ]
}

@test "sentinel: disabled needs neither an active unit nor a state file" {
    sentinel false - 3

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [ ! -e "$BATS_TEST_TMPDIR/systemctl.args" ]
}

@test "sentinel: no config file at all passes (a generation built before Sentinel)" {
    run "$SCRIPT"

    [ "$status" -eq 0 ]
}

@test "sentinel: a mount problem is reported before a Sentinel one" {
    sentinel true degraded 3
    unmnt /home

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [ "$output" = "aios-health: /home is not mounted" ]
}

@test "a root the initrd built in memory is healthy, one it did not is not" {
    mnt /etc rw,relatime,mode=755 aios-etc tmpfs

    run "$SCRIPT"
    [ "$status" -ne 0 ]
    [[ "$output" == *"/etc is not subvolume @etc-live"* ]]

    : >"$AIOS_MEMORY_MARK"
    run "$SCRIPT"
    [ "$status" -eq 0 ]
    [[ "$output" == *"runs from memory"* ]]

    # The mark allows that one mount, no other.
    mnt /etc rw,relatime /dev/sda1 ext4
    run "$SCRIPT"
    [ "$status" -ne 0 ]
}
