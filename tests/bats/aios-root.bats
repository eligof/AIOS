#!/usr/bin/env bats
# initrd/aios-root.sh against fake btrfs/mount/umount/veritysetup/cp (spec §3 step 6, §9;
# verified boot spec 2026-12-18 §4.3). mount is a recorder, so the "mounted" image is the
# directory $AIOS_USR_MNT the tests fill beforehand.

HASH=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
OTHER=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210

setup() {
    SCRIPT="$BATS_TEST_DIRNAME/../../initrd/aios-root.sh"
    FAKES="$BATS_TEST_DIRNAME/fakes"
    BIN="$BATS_TEST_TMPDIR/bin"
    mkdir -p "$BIN"
    ln -s "$FAKES/btrfs" "$BIN/btrfs"
    ln -s "$FAKES/record" "$BIN/mount"
    ln -s "$FAKES/record" "$BIN/umount"
    ln -s "$FAKES/record" "$BIN/veritysetup"
    PATH="$BIN:$PATH"

    export AIOS_TOP="$BATS_TEST_TMPDIR/top"
    export AIOS_USR_MNT="$BATS_TEST_TMPDIR/usr"
    export AIOS_CMDLINE_FILE="$BATS_TEST_TMPDIR/cmdline"
    export AIOS_DEVICE=/dev/mapper/fake-aios
    export AIOS_CP="$FAKES/cp"
    export CALLS="$BATS_TEST_TMPDIR/calls"
    export FAILS="$BATS_TEST_TMPDIR/fails"
    export AIOS_STALE_MARK="$BATS_TEST_TMPDIR/run/stale-roots"
    export AIOS_MEMORY_MARK="$BATS_TEST_TMPDIR/run/root-in-memory"
    export AIOS_SYSROOT="$BATS_TEST_TMPDIR/sysroot"
    export AIOS_MOTD_DIR="$BATS_TEST_TMPDIR/run/motd.d"
    mkdir "$AIOS_SYSROOT"
    mkdir "$BATS_TEST_TMPDIR/run"
    : >"$CALLS"

    mkdir -p "$AIOS_TOP"
    subvol @gens
    generation 0007

    # What the verified image of gen 7 holds, as mounted at $AIOS_USR_MNT.
    GEN_ETC="$AIOS_USR_MNT/lib/aios/generation/etc"
    SKELETON="$AIOS_USR_MNT/lib/aios/skeleton"
    mkdir -p "$GEN_ETC/aios" "$SKELETON/etc" "$SKELETON/usr" "$SKELETON/persist" \
        "$SKELETON/var/tmp"
    echo "id = 7" >"$GEN_ETC/aios/generation.toml"
    chmod 1777 "$SKELETON/var/tmp"

    cmdline "root=/dev/mapper/aios rootflags=subvol=@root-live aios.gen=0007 aios.usrhash=$HASH quiet"
}

# subvol NAME: create a fake subvolume at $AIOS_TOP/NAME.
subvol() {
    mkdir -p "$AIOS_TOP/$1"
    : >"$AIOS_TOP/$1/.subvol"
}

# generation NNNN: a complete @gens/NNNN with its image and hash tree.
generation() {
    subvol "@gens/$1"
    echo "erofs $1" >"$AIOS_TOP/@gens/$1/usr.erofs"
    echo "verity $1" >"$AIOS_TOP/@gens/$1/usr.verity"
}

cmdline() {
    printf '%s\n' "$*" >"$AIOS_CMDLINE_FILE"
}

# fail_call LINE: the fake whose call matches LINE verbatim exits 1 instead of acting.
fail_call() {
    printf '%s\n' "$1" >>"$FAILS"
}

# called LINE: LINE appears verbatim in $CALLS.
called() {
    grep -qxF -- "$1" "$CALLS" || { echo "not called: $1" >&2; cat "$CALLS" >&2; return 1; }
}

# call_index LINE: 1-based position of LINE in $CALLS.
call_index() {
    grep -nxF -- "$1" "$CALLS" | cut -d: -f1
}

# count WORD: calls whose second field is WORD (" delete ", " create ", ...).
count() {
    grep -c -- " $1 " "$CALLS" || true
}

verity_open() {
    printf 'veritysetup open %s aios-usr %s %s' "$AIOS_TOP/@gens/$1/usr.erofs" \
        "$AIOS_TOP/@gens/$1/usr.verity" "${2:-$HASH}"
}

mount_usr() {
    printf 'mount -t erofs -o ro /dev/mapper/aios-usr %s' "$AIOS_USR_MNT"
}

# from_memory: the root and /etc were built in memory, from the verified image, and mounted
# where the initrd's mount units would have put the ones on the disk.
from_memory() {
    called "mount -t tmpfs -o mode=0755 aios-root $AIOS_SYSROOT"
    called "cp -a -T $SKELETON $AIOS_SYSROOT"
    called "mount -t tmpfs -o mode=0755 aios-etc $AIOS_SYSROOT/etc"
    called "cp -a -T $GEN_ETC $AIOS_SYSROOT/etc"
    called "mount -t tmpfs -o mode=1777 aios-var-tmp $AIOS_SYSROOT/var/tmp"
    [ -d "$AIOS_SYSROOT/persist" ]
    [ -f "$AIOS_SYSROOT/etc/aios/generation.toml" ]
    [ -e "$AIOS_MEMORY_MARK" ]
    grep -q "Delete files, then restart" "$AIOS_MOTD_DIR/50-aios-memory"
    [ "$(tail -n 1 "$CALLS")" = "umount -l $AIOS_TOP" ]
    [[ "$output" == *"aios: generation 0007 ready, in memory"* ]]
}

# stops_before_work: nothing was deleted, created or copied, and the top level was
# unmounted last.
stops_before_work() {
    [ "$(count delete)" -eq 0 ]
    [ "$(count create)" -eq 0 ]
    [ "$(grep -c '^cp ' "$CALLS")" -eq 0 ]
    [ "$(tail -n 1 "$CALLS")" = "umount -l $AIOS_TOP" ]
}

@test "normal boot opens the verified image and rebuilds @root-live and @etc-live from it" {
    subvol @root-live
    touch "$AIOS_TOP/@root-live/runtime-junk"
    subvol @etc-live
    touch "$AIOS_TOP/@etc-live/runtime-edit"

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    called "mount -t btrfs -o subvolid=5,compress=zstd /dev/mapper/fake-aios $AIOS_TOP"
    called "$(verity_open 0007)"
    called "$(mount_usr)"
    called "btrfs subvolume delete --recursive $AIOS_TOP/@root-live"
    called "btrfs subvolume delete --recursive $AIOS_TOP/@etc-live"
    called "btrfs subvolume create $AIOS_TOP/@etc-live"
    called "cp -a -T $GEN_ETC $AIOS_TOP/@etc-live"
    called "btrfs subvolume create $AIOS_TOP/@root-live"
    called "cp -a -T $SKELETON $AIOS_TOP/@root-live"
    [ "$(call_index "$(verity_open 0007)")" -lt "$(call_index "$(mount_usr)")" ]
    [ "$(call_index "$(mount_usr)")" -lt \
        "$(call_index "btrfs subvolume delete --recursive $AIOS_TOP/@root-live")" ]
    [ "$(call_index "btrfs subvolume create $AIOS_TOP/@etc-live")" -lt \
        "$(call_index "cp -a -T $GEN_ETC $AIOS_TOP/@etc-live")" ]
    [ "$(tail -n 2 "$CALLS")" = "umount $AIOS_USR_MNT
umount -l $AIOS_TOP" ]
    [ -d "$AIOS_TOP/@root-live/etc" ]
    [ -f "$AIOS_TOP/@root-live/.subvol" ]
    [ ! -e "$AIOS_TOP/@root-live/runtime-junk" ]
    [ -f "$AIOS_TOP/@etc-live/aios/generation.toml" ]
    [ -f "$AIOS_TOP/@etc-live/.subvol" ]
    [ ! -e "$AIOS_TOP/@etc-live/runtime-edit" ]
    [ "$(cat "$AIOS_TOP/@gens/0007/usr.erofs")" = "erofs 0007" ]
    [ -f "$AIOS_TOP/@gens/.subvol" ]
    [[ "$output" == *"aios: generation 0007 ready"* ]]
    [ "$(grep -c tmpfs "$CALLS")" -eq 0 ]
    [ ! -e "$AIOS_MEMORY_MARK" ]
}

@test "first boot without live subvolumes deletes nothing" {
    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [ "$(count delete)" -eq 0 ]
    [ -f "$AIOS_TOP/@root-live/.subvol" ]
    [ -f "$AIOS_TOP/@etc-live/.subvol" ]
}

@test "stale candidates from an interrupted apply are deleted" {
    subvol @usr-cand
    subvol @etc-cand
    subvol @root-cand

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    called "btrfs subvolume delete --recursive $AIOS_TOP/@usr-cand"
    called "btrfs subvolume delete --recursive $AIOS_TOP/@etc-cand"
    called "btrfs subvolume delete --recursive $AIOS_TOP/@root-cand"
    [ ! -e "$AIOS_TOP/@usr-cand" ]
    [ ! -e "$AIOS_TOP/@etc-cand" ]
    [ ! -e "$AIOS_TOP/@root-cand" ]
}

@test "nested subvolumes go with @root-live in one recursive delete" {
    subvol @root-live
    subvol @root-live/var/lib/machines
    subvol @root-live/var/lib/machines/inner
    subvol @root-live/var/lib/portables

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [ "$(count delete)" -eq 1 ]
    called "btrfs subvolume delete --recursive $AIOS_TOP/@root-live"
    [ ! -e "$AIOS_TOP/@root-live/var/lib" ]
    [ -f "$AIOS_TOP/@root-live/.subvol" ]
}

@test "a nested subvolume named like a top-level one cannot redirect the delete" {
    subvol @home
    touch "$AIOS_TOP/@home/user-file"
    subvol @persist
    touch "$AIOS_TOP/@persist/state"
    subvol @root-live
    subvol "@root-live/var/tmp/x @home"
    subvol "@root-live/var/tmp/y @persist"

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [ "$(count delete)" -eq 1 ]
    called "btrfs subvolume delete --recursive $AIOS_TOP/@root-live"
    [ -f "$AIOS_TOP/@home/.subvol" ]
    [ -f "$AIOS_TOP/@home/user-file" ]
    [ -f "$AIOS_TOP/@persist/.subvol" ]
    [ -f "$AIOS_TOP/@persist/state" ]
    [ -f "$AIOS_TOP/@root-live/.subvol" ]
    [ -d "$AIOS_TOP/@root-live/etc" ]
    [ ! -e "$AIOS_TOP/@root-live/var/tmp/x @home" ]
}

# A user may make subvolumes in /var/tmp, and a read-only one with another in it, or a path
# past PATH_MAX, makes the recursive delete fail.
@test "an old root that cannot be deleted is set aside, and the boot goes on" {
    subvol @root-live
    subvol @root-live/var/tmp/locked/inner
    fail_call "btrfs subvolume delete --recursive $AIOS_TOP/@root-live"

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [ -d "$AIOS_TOP/@stale-1/var/tmp/locked/inner" ]
    [ -f "$AIOS_TOP/@root-live/.subvol" ]
    [ -d "$AIOS_TOP/@root-live/etc" ]
    [ ! -e "$AIOS_TOP/@root-live/var/tmp/locked" ]
    [ -e "$AIOS_STALE_MARK" ]
    [[ "$output" == *"aios: cannot delete @root-live, setting it aside as @stale-1"* ]]
    [[ "$output" == *"aios: generation 0007 ready"* ]]
}

@test "an old root is set aside under a name nothing has, not even a dangling symlink" {
    subvol @root-live
    touch "$AIOS_TOP/@root-live/newest"
    subvol @stale-1
    touch "$AIOS_TOP/@stale-1/older"
    ln -s /nonexistent "$AIOS_TOP/@stale-2"
    fail_call "btrfs subvolume delete --recursive $AIOS_TOP/@root-live"

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [ -e "$AIOS_TOP/@stale-1/older" ]
    [ ! -e "$AIOS_TOP/@stale-1/@root-live" ]
    [ -L "$AIOS_TOP/@stale-2" ]
    [ -e "$AIOS_TOP/@stale-3/newest" ]
}

@test "an old root still there from an earlier boot is marked for deletion again" {
    subvol @stale-4

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [ -d "$AIOS_TOP/@stale-4" ]
    [ -e "$AIOS_STALE_MARK" ]
}

@test "nothing set aside leaves no mark, and a mark that cannot be made stops nothing" {
    subvol @root-live

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [ ! -e "$AIOS_STALE_MARK" ]

    subvol @stale-1
    rmdir "$BATS_TEST_TMPDIR/run"

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [[ "$output" == *"aios: generation 0007 ready"* ]]
}

# Past the check of the generation nothing on the disk stops the boot: whatever is wrong there,
# any user might have caused it, and every boot entry would stop at it.
@test "a plain directory at @root-live is set aside like an old root" {
    mkdir -p "$AIOS_TOP/@root-live/var"
    touch "$AIOS_TOP/@root-live/var/data"

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [ -f "$AIOS_TOP/@stale-1/var/data" ]
    [ -f "$AIOS_TOP/@root-live/.subvol" ]
    [ -e "$AIOS_STALE_MARK" ]
    [ ! -e "$AIOS_MEMORY_MARK" ]
}

# A subvolume with too long a path in a home makes `btrfs subvolume show` fail for every
# subvolume there is: nothing may depend on it.
@test "the boot asks btrfs about no subvolume" {
    subvol @root-live
    subvol @etc-live
    subvol @usr-cand

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [ "$(count show)" -eq 0 ]
}

@test "a symlink at a live name is not followed, and the boot goes on from memory" {
    subvol @home
    touch "$AIOS_TOP/@home/user-file"
    ln -s @home "$AIOS_TOP/@root-live"

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [[ "$output" == *"aios: @root-live is a symlink, not a subvolume"* ]]
    from_memory
    [ -f "$AIOS_TOP/@home/.subvol" ]
    [ -f "$AIOS_TOP/@home/user-file" ]
    [ ! -e "$AIOS_TOP/@home/etc" ]
    [ -L "$AIOS_TOP/@root-live" ]
}

@test "a dangling symlink at a candidate name is left alone and changes nothing else" {
    ln -s /nonexistent "$AIOS_TOP/@etc-cand"

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [[ "$output" == *"aios: @etc-cand is a symlink, not a subvolume"* ]]
    [ -L "$AIOS_TOP/@etc-cand" ]
    [ -f "$AIOS_TOP/@root-live/.subvol" ]
    [ ! -e "$AIOS_MEMORY_MARK" ]
}

@test "an old root that can be neither deleted nor renamed leaves the boot to memory" {
    subvol @root-live
    fail_call "btrfs subvolume delete --recursive $AIOS_TOP/@root-live"
    cat >"$BIN/mv" <<'MV'
#!/bin/sh
echo "mv: No space left on device" >&2
exit 1
MV
    chmod +x "$BIN/mv"

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    from_memory
}

# A full disk: any user can fill it, and so can a download.
@test "a root that does not fit on the disk is built in memory" {
    for step in "btrfs subvolume create $AIOS_TOP/@etc-live" \
        "cp -a -T $GEN_ETC $AIOS_TOP/@etc-live" \
        "btrfs subvolume create $AIOS_TOP/@root-live" \
        "cp -a -T $SKELETON $AIOS_TOP/@root-live"; do
        rm -rf "$AIOS_SYSROOT" "$AIOS_MEMORY_MARK" "$AIOS_TOP/@root-live" "$AIOS_TOP/@etc-live"
        mkdir "$AIOS_SYSROOT"
        : >"$CALLS"
        printf '%s\n' "$step" >"$FAILS"

        run "$SCRIPT"

        [ "$status" -eq 0 ]
        called "$step"
        from_memory
        # What was begun on the disk only takes up room there.
        [ ! -e "$AIOS_TOP/@etc-live" ]
        [ ! -e "$AIOS_TOP/@root-live" ]
    done
}

@test "a root that cannot be built in memory either stops the boot" {
    printf '%s\n' "cp -a -T $GEN_ETC $AIOS_TOP/@etc-live" \
        "cp -a -T $GEN_ETC $AIOS_SYSROOT/etc" >"$FAILS"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [ "$(tail -n 2 "$CALLS")" = "umount $AIOS_USR_MNT
umount -l $AIOS_TOP" ]
    [ ! -e "$AIOS_MEMORY_MARK" ]
}

# Anything but the real files of @gens/NNNN would point the loop devices elsewhere, so a
# symlink anywhere on the way stops the boot before verity is even tried.
@test "a symlink at @gens, the generation or either file fails before verity" {
    for target in @gens @gens/0007 @gens/0007/usr.erofs @gens/0007/usr.verity; do
        rm -rf "$AIOS_TOP/@gens" "$AIOS_TOP/@elsewhere"
        subvol @gens
        generation 0006
        generation 0007
        mv "$AIOS_TOP/$target" "$AIOS_TOP/@elsewhere"
        ln -s "$AIOS_TOP/@elsewhere" "$AIOS_TOP/$target"
        subvol @root-live
        : >"$CALLS"

        run "$SCRIPT"

        [ "$status" -eq 1 ]
        [[ "$output" == *"aios: $target is a symlink"* ]]
        [[ "$output" == *"aios: generation 0007 missing — pick another boot entry"* ]]
        [ "$(grep -c '^veritysetup ' "$CALLS")" -eq 0 ]
        stops_before_work
        [ -f "$AIOS_TOP/@root-live/.subvol" ]
    done
}

@test "a dangling symlink at an image file fails as a symlink, not as missing" {
    rm "$AIOS_TOP/@gens/0007/usr.verity"
    ln -s /nonexistent "$AIOS_TOP/@gens/0007/usr.verity"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [[ "$output" == *"aios: @gens/0007/usr.verity is a symlink"* ]]
    [ "$(grep -c '^veritysetup ' "$CALLS")" -eq 0 ]
}

@test "an image file that is not a regular file counts as missing" {
    rm "$AIOS_TOP/@gens/0007/usr.erofs"
    mkdir "$AIOS_TOP/@gens/0007/usr.erofs"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [[ "$output" == *"aios: @gens/0007/usr.erofs is not a regular file"* ]]
    [[ "$output" == *"aios: generation 0007 missing — pick another boot entry"* ]]
    [ "$(grep -c '^veritysetup ' "$CALLS")" -eq 0 ]
    stops_before_work
}

@test "missing generation fails with a clear message and still unmounts" {
    subvol @root-live
    cmdline "root=/dev/mapper/aios aios.gen=0008 aios.usrhash=$HASH"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [[ "$output" == *"aios: generation 0008 missing — pick another boot entry"* ]]
    [ "$(grep -c '^veritysetup ' "$CALLS")" -eq 0 ]
    stops_before_work
    [ -f "$AIOS_TOP/@root-live/.subvol" ]
}

@test "a generation without its hash tree counts as missing" {
    rm "$AIOS_TOP/@gens/0007/usr.verity"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [[ "$output" == *"aios: generation 0007 missing — pick another boot entry"* ]]
    [ "$(grep -c '^veritysetup ' "$CALLS")" -eq 0 ]
}

@test "a missing @gens counts as a missing generation" {
    rm -r "$AIOS_TOP/@gens"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [[ "$output" == *"aios: generation 0007 missing — pick another boot entry"* ]]
    stops_before_work
}

@test "an image that does not verify stops the boot before anything is deleted" {
    subvol @root-live
    subvol @etc-live
    fail_call "$(verity_open 0007)"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [[ "$output" == *"aios: generation 0007 does not verify — pick another boot entry"* ]]
    [ "$(grep -c '^mount -t erofs' "$CALLS")" -eq 0 ]
    [ "$(grep -c "^umount $AIOS_USR_MNT" "$CALLS")" -eq 0 ]
    stops_before_work
    [ -f "$AIOS_TOP/@root-live/.subvol" ]
    [ -f "$AIOS_TOP/@etc-live/.subvol" ]
}

@test "an image that verity opens but erofs cannot mount stops the boot too" {
    subvol @root-live
    fail_call "$(mount_usr)"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [[ "$output" == *"aios: generation 0007 does not verify — pick another boot entry"* ]]
    [ "$(grep -c "^umount $AIOS_USR_MNT" "$CALLS")" -eq 0 ]
    stops_before_work
    [ -f "$AIOS_TOP/@root-live/.subvol" ]
}

@test "an image without the skeleton or the generation's /etc stops before deleting" {
    for dir in lib/aios/skeleton lib/aios/generation/etc; do
        rm -rf "$AIOS_USR_MNT"
        mkdir -p "$AIOS_USR_MNT/lib/aios/skeleton" "$AIOS_USR_MNT/lib/aios/generation/etc"
        rm -r "${AIOS_USR_MNT:?}/$dir"
        subvol @root-live
        : >"$CALLS"

        run "$SCRIPT"

        [ "$status" -eq 1 ]
        [[ "$output" == *"aios: generation 0007 has no /usr/$dir — pick another boot entry"* ]]
        stops_before_work
        [ "$(tail -n 2 "$CALLS")" = "umount $AIOS_USR_MNT
umount -l $AIOS_TOP" ]
        [ -f "$AIOS_TOP/@root-live/.subvol" ]
    done
}

@test "a failed top-level mount touches nothing and unmounts nothing" {
    subvol @root-live
    fail_call "mount -t btrfs -o subvolid=5,compress=zstd /dev/mapper/fake-aios $AIOS_TOP"

    run "$SCRIPT"

    [ "$status" -ne 0 ]
    [ "$(grep -c '^umount ' "$CALLS")" -eq 0 ]
    [ "$(grep -c '^btrfs ' "$CALLS")" -eq 0 ]
    [ "$(grep -c '^veritysetup ' "$CALLS")" -eq 0 ]
    [ -f "$AIOS_TOP/@root-live/.subvol" ]
}

@test "a failed unmount of the image is retried lazily" {
    fail_call "umount $AIOS_USR_MNT"

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [[ "$output" == *"aios: warning: could not unmount $AIOS_USR_MNT, retrying with umount -l"* ]]
    [ "$(tail -n 3 "$CALLS")" = "umount $AIOS_USR_MNT
umount -l $AIOS_USR_MNT
umount -l $AIOS_TOP" ]
}

@test "a failed lazy unmount of the top level is a warning and keeps the status" {
    fail_call "umount -l $AIOS_TOP"

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [[ "$output" == *"aios: warning: umount -l $AIOS_TOP failed"* ]]

    cmdline "aios.gen=0008 aios.usrhash=$HASH"
    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [[ "$output" == *"aios: generation 0008 missing — pick another boot entry"* ]]
}

@test "no aios.gen on the cmdline fails before mounting" {
    cmdline "root=/dev/mapper/aios aios.usrhash=$HASH quiet"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [[ "$output" == *"aios: no generation on cmdline"* ]]
    [ ! -s "$CALLS" ]
}

@test "a malformed aios.gen fails before mounting" {
    for gen in 42 0000 00007 '' 00a7; do
        cmdline "aios.gen=$gen aios.usrhash=$HASH"

        run "$SCRIPT"

        [ "$status" -eq 1 ]
        [[ "$output" == *"aios: no generation on cmdline"* ]]
        [ ! -s "$CALLS" ]
    done
}

@test "conflicting aios.gen values fail before mounting" {
    cmdline "aios.gen=0007 quiet aios.gen=0008 aios.usrhash=$HASH"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [[ "$output" == *"aios: conflicting aios.gen= values on cmdline"* ]]
    [ ! -s "$CALLS" ]
}

@test "an empty aios.gen= fails even next to a valid one" {
    cmdline "aios.gen= aios.gen=0007 aios.usrhash=$HASH"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [[ "$output" == *"aios: no generation on cmdline"* ]]
    [ ! -s "$CALLS" ]
}

@test "no aios.usrhash on the cmdline fails before mounting, systemd's usrhash= is no stand-in" {
    for line in "aios.gen=0007" "aios.gen=0007 usrhash=$HASH" "aios.gen=0007 roothash=$HASH"; do
        cmdline "$line"

        run "$SCRIPT"

        [ "$status" -eq 1 ]
        [[ "$output" == *"aios: no aios.usrhash on cmdline"* ]]
        [ ! -s "$CALLS" ]
    done
}

@test "a malformed aios.usrhash fails before mounting" {
    upper=$(printf '%s' "$HASH" | tr a-f A-F)
    for hash in "" "${HASH%?}" "${HASH}0" "$upper" "${HASH%?}g" "${HASH%?}-"; do
        cmdline "aios.gen=0007 aios.usrhash=$hash"

        run "$SCRIPT"

        [ "$status" -eq 1 ]
        [[ "$output" == *"aios: no aios.usrhash on cmdline"* ]]
        [ ! -s "$CALLS" ]
    done
}

@test "conflicting aios.usrhash values fail before mounting" {
    cmdline "aios.gen=0007 aios.usrhash=$HASH aios.usrhash=$OTHER"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [[ "$output" == *"aios: conflicting aios.usrhash= values on cmdline"* ]]
    [ ! -s "$CALLS" ]
}

@test "a malformed aios.usrhash fails even next to a valid one" {
    cmdline "aios.gen=0007 aios.usrhash=$HASH aios.usrhash=nope"

    run "$SCRIPT"

    [ "$status" -eq 1 ]
    [[ "$output" == *"aios: no aios.usrhash on cmdline"* ]]
    [ ! -s "$CALLS" ]
}

@test "a repeated, agreeing aios.usrhash is the one verity gets" {
    cmdline "aios.gen=0007 aios.usrhash=$OTHER quiet aios.usrhash=$OTHER"

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    called "$(verity_open 0007 "$OTHER")"
}

@test "the fresh root gets /var/tmp as a nested subvolume, mode 1777" {
    run "$SCRIPT"

    [ "$status" -eq 0 ]
    called "btrfs subvolume create $AIOS_TOP/@root-live/var/tmp"
    [ "$(call_index "cp -a -T $SKELETON $AIOS_TOP/@root-live")" -lt \
        "$(call_index "btrfs subvolume create $AIOS_TOP/@root-live/var/tmp")" ]
    [ -f "$AIOS_TOP/@root-live/var/tmp/.subvol" ]
    [ "$(stat -c %a "$AIOS_TOP/@root-live/var/tmp")" = 1777 ]
    [[ "$output" == *"aios: /var/tmp is a subvolume of its own"* ]]
    [ ! -e "$SKELETON/var/tmp/.subvol" ]
}

@test "a failed /var/tmp subvolume leaves a plain 1777 directory and the boot goes on" {
    fail_call "btrfs subvolume create $AIOS_TOP/@root-live/var/tmp"

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [[ "$output" == *"aios: warning: cannot make $AIOS_TOP/@root-live/var/tmp a subvolume"* ]]
    [ -d "$AIOS_TOP/@root-live/var/tmp" ]
    [ ! -e "$AIOS_TOP/@root-live/var/tmp/.subvol" ]
    [ "$(stat -c %a "$AIOS_TOP/@root-live/var/tmp")" = 1777 ]
    [[ "$output" == *"aios: generation 0007 ready"* ]]
}

@test "a /var/tmp with content in the skeleton is left alone" {
    touch "$SKELETON/var/tmp/keep"

    run "$SCRIPT"

    [ "$status" -eq 0 ]
    [ -f "$AIOS_TOP/@root-live/var/tmp/keep" ]
    [ "$(grep -c "create $AIOS_TOP/@root-live/var/tmp" "$CALLS")" -eq 0 ]
    [[ "$output" == *"aios: warning: $AIOS_TOP/@root-live/var/tmp is not an empty directory"* ]]
}

@test "fake btrfs: a plain delete refuses nested subvolumes, --recursive takes them" {
    subvol @root-live
    subvol @root-live/var/lib/machines
    mkdir "$AIOS_TOP/plain"

    run btrfs subvolume delete "$AIOS_TOP/@root-live"
    [ "$status" -eq 1 ]
    [ -f "$AIOS_TOP/@root-live/var/lib/machines/.subvol" ]

    run btrfs subvolume delete --recursive "$AIOS_TOP/plain"
    [ "$status" -eq 1 ]
    [ -d "$AIOS_TOP/plain" ]

    run btrfs subvolume show "$AIOS_TOP/plain"
    [ "$status" -eq 1 ]

    run btrfs subvolume delete --recursive "$AIOS_TOP/@root-live"
    [ "$status" -eq 0 ]
    [ ! -e "$AIOS_TOP/@root-live" ]
}

@test "fake btrfs: like btrfs-progs, show and delete resolve a symlink" {
    subvol @home
    ln -s @home "$AIOS_TOP/link"

    run btrfs subvolume show "$AIOS_TOP/link"
    [ "$status" -eq 0 ]

    run btrfs subvolume delete --recursive "$AIOS_TOP/link"
    [ "$status" -eq 0 ]
    [ ! -e "$AIOS_TOP/@home" ]
}

@test "fake btrfs: create makes a subvolume only where its parent exists" {
    run btrfs subvolume create "$AIOS_TOP/nope/x"
    [ "$status" -eq 1 ]
    run btrfs subvolume create "$AIOS_TOP/new"
    [ "$status" -eq 0 ]
    [ -f "$AIOS_TOP/new/.subvol" ]
    run btrfs subvolume create "$AIOS_TOP/new"
    [ "$status" -eq 1 ]
}

@test "fake cp: records the call, copies, and fails on request" {
    mkdir -p "$BATS_TEST_TMPDIR/src/a"
    touch "$BATS_TEST_TMPDIR/src/a/f"
    mkdir "$BATS_TEST_TMPDIR/dst"

    run "$AIOS_CP" -a -T "$BATS_TEST_TMPDIR/src" "$BATS_TEST_TMPDIR/dst"
    [ "$status" -eq 0 ]
    [ -f "$BATS_TEST_TMPDIR/dst/a/f" ]
    called "cp -a -T $BATS_TEST_TMPDIR/src $BATS_TEST_TMPDIR/dst"

    fail_call "cp -a -T $BATS_TEST_TMPDIR/src $BATS_TEST_TMPDIR/other"
    run "$AIOS_CP" -a -T "$BATS_TEST_TMPDIR/src" "$BATS_TEST_TMPDIR/other"
    [ "$status" -eq 1 ]
    [ ! -e "$BATS_TEST_TMPDIR/other" ]
}
