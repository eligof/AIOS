#!/usr/bin/env bats
# base/aios-clean-roots.sh: deletes the old roots aios-root.sh had to set aside. btrfs and
# mount are fakes; the subvolumes are directories. What real btrfs refuses and allows was
# tried in a VM (base spec 2026-11-03 §3 step 6).

setup() {
    SCRIPT="$BATS_TEST_DIRNAME/../../base/aios-clean-roots.sh"
    FAKES="$BATS_TEST_DIRNAME/fakes"
    BIN="$BATS_TEST_TMPDIR/bin"
    mkdir -p "$BIN"
    ln -s "$FAKES/btrfs" "$BIN/btrfs"
    ln -s "$FAKES/record" "$BIN/mount"
    ln -s "$FAKES/record" "$BIN/umount"
    PATH="$BIN:$PATH"

    export AIOS_TOP="$BATS_TEST_TMPDIR/top"
    export AIOS_DEVICE=/dev/mapper/fake-aios
    export CALLS="$BATS_TEST_TMPDIR/calls"
    export FAILS="$BATS_TEST_TMPDIR/fails"
    : >"$CALLS"
    mkdir -p "$AIOS_TOP"
    for name in @home @persist @root-live @gens; do
        subvol "$name"
        touch "$AIOS_TOP/$name/keep"
    done
}

subvol() {
    mkdir -p "$AIOS_TOP/$1"
    : >"$AIOS_TOP/$1/.subvol"
}

called() {
    grep -qxF -- "$1" "$CALLS" || { echo "not called: $1" >&2; cat "$CALLS" >&2; return 1; }
}

others_are_untouched() {
    for name in @home @persist @root-live @gens; do
        [ -e "$AIOS_TOP/$name/keep" ] || return 1
    done
}

@test "every old root is deleted, and nothing else" {
    subvol @stale-1
    subvol @stale-1/var/tmp/a/b
    subvol @stale-12

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [ ! -e "$AIOS_TOP/@stale-1" ]
    [ ! -e "$AIOS_TOP/@stale-12" ]
    others_are_untouched
    called "mount -t btrfs -o subvolid=5,compress=zstd /dev/mapper/fake-aios $AIOS_TOP"
    [ "$(tail -n 1 "$CALLS")" = "umount $AIOS_TOP" ]
}

@test "what btrfs cannot delete in one go is removed file by file" {
    subvol @stale-1
    subvol @stale-1/var/tmp/deep
    fail_line="btrfs subvolume delete --recursive $AIOS_TOP/@stale-1"
    printf '%s\n' "$fail_line" >"$FAILS"

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    called "$fail_line"
    [ ! -e "$AIOS_TOP/@stale-1" ]
    others_are_untouched
}

@test "a symlink among the old roots is removed itself, not what it names" {
    ln -s "$AIOS_TOP/@home" "$AIOS_TOP/@stale-1"
    ln -s /nonexistent "$AIOS_TOP/@stale-2"

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [ ! -L "$AIOS_TOP/@stale-1" ]
    [ ! -L "$AIOS_TOP/@stale-2" ]
    others_are_untouched
    [ "$(grep -c ' delete ' "$CALLS")" -eq 0 ]
}

@test "no old root: nothing is deleted" {
    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [ "$(grep -c ' delete ' "$CALLS")" -eq 0 ]
    others_are_untouched
}

@test "a failed mount deletes nothing and unmounts nothing" {
    subvol @stale-1
    printf 'mount -t btrfs -o subvolid=5,compress=zstd /dev/mapper/fake-aios %s\n' \
        "$AIOS_TOP" >"$FAILS"

    run "$SCRIPT"

    [ "$status" -ne 0 ]
    [ -d "$AIOS_TOP/@stale-1" ]
    [ "$(wc -l <"$CALLS")" -eq 1 ]
}

@test "one that stays fails the unit, and the others still go" {
    subvol @stale-1
    subvol @stale-2
    mkdir "$AIOS_TOP/@stale-1/kept"
    touch "$AIOS_TOP/@stale-1/kept/file"
    chmod 500 "$AIOS_TOP/@stale-1/kept"
    printf 'btrfs subvolume delete --recursive %s\n' "$AIOS_TOP/@stale-1" >"$FAILS"

    run "$SCRIPT"
    chmod 700 "$AIOS_TOP/@stale-1/kept"

    [ "$status" -eq 1 ]
    [[ "$output" == *"aios: @stale-1 is still there"* ]]
    [ ! -e "$AIOS_TOP/@stale-2" ]
    [ "$(tail -n 1 "$CALLS")" = "umount $AIOS_TOP" ]
}
