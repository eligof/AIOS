#!/bin/sh
# aios-root.sh: runs in the initrd via aios-root.service, before sysroot.mount and
# sysusr-usr.mount (spec §3 step 6; verified boot spec 2026-12-18 §4.3).
# Opens the dm-verity image of the generation named by aios.gen=N, checked against the root
# hash aios.usrhash= on the signed UKI cmdline, as /dev/mapper/aios-usr (mount.usr= mounts
# it as /usr). Then, after deleting stale live subvolumes and leftover apply candidates,
# rebuilds @etc-live and @root-live from that verified image: the generation's /etc
# (/usr/lib/aios/generation/etc) and the root skeleton (/usr/lib/aios/skeleton).
#
# A generation that does not verify stops the boot. Nothing else on the disk does: any user can
# fill it or leave something there, and that would stop every boot entry alike. If the root
# cannot be rebuilt on the disk, this boot gets one in memory.
# Needs sh, cat, mkdir, rmdir, mv and chmod (busybox from the base hook), mount and umount,
# btrfs, veritysetup, and coreutils cp at /usr/lib/aios/initrd/cp (busybox's cp applet
# would drop xattrs).
#
# Environment overrides (tests only):
#   AIOS_CMDLINE_FILE  kernel cmdline              (default /proc/cmdline)
#   AIOS_DEVICE        unlocked LUKS device        (default /dev/mapper/aios)
#   AIOS_TOP           btrfs top-level mount       (default /run/aios/top)
#   AIOS_USR_MNT       where the image is mounted  (default /run/aios/usr)
#   AIOS_CP            coreutils cp                (default /usr/lib/aios/initrd/cp)
#   AIOS_STALE_MARK    old roots were set aside    (default /run/aios/stale-roots)
#   AIOS_MEMORY_MARK   the root is in memory       (default /run/aios/root-in-memory)
#   AIOS_SYSROOT       where the root is mounted   (default /sysroot)
#   AIOS_MOTD_DIR      messages for console logins (default /run/motd.d)
set -eu

CMDLINE_FILE="${AIOS_CMDLINE_FILE:-/proc/cmdline}"
DEVICE="${AIOS_DEVICE:-/dev/mapper/aios}"
TOP="${AIOS_TOP:-/run/aios/top}"
USR_MNT="${AIOS_USR_MNT:-/run/aios/usr}"
CP="${AIOS_CP:-/usr/lib/aios/initrd/cp}"
STALE_MARK="${AIOS_STALE_MARK:-/run/aios/stale-roots}"
MEMORY_MARK="${AIOS_MEMORY_MARK:-/run/aios/root-in-memory}"
SYSROOT="${AIOS_SYSROOT:-/sysroot}"
MOTD_DIR="${AIOS_MOTD_DIR:-/run/motd.d}"
# The verity device: mount.usr= on the UKI cmdline names it.
USR_DEVICE=/dev/mapper/aios-usr

log() {
    printf 'aios: %s\n' "$*" >&2
}

die() {
    log "$*"
    exit 1
}

# is_gen VALUE: true if VALUE is a generation as aios.gen= carries it (4 digits, not 0000).
is_gen() {
    case "$1" in
        0000) return 1 ;;
        [0-9][0-9][0-9][0-9]) return 0 ;;
        *) return 1 ;;
    esac
}

# is_usrhash VALUE: true if VALUE is a root hash as aios.usrhash= carries it: 64 lowercase
# hex digits, as veritysetup format prints a sha256 root hash. The class is spelled out:
# a range like a-f can take in other letters in some locales.
is_usrhash() {
    [ "${#1}" -eq 64 ] || return 1
    case "$1" in
        *[!0123456789abcdef]*) return 1 ;;
    esac
    return 0
}

# cmdline_value KEY CHECK WHAT: print the value of KEY=VALUE on the cmdline, or fail. Like
# gen_from_cmdline in aios-gen, every KEY= value must pass CHECK and all of them must agree;
# the kernel would otherwise act on the last one, which extra_cmdline may have added.
cmdline_value() {
    [ -r "$CMDLINE_FILE" ] || die "cannot read $CMDLINE_FILE"
    cmdline=$(cat "$CMDLINE_FILE")
    found=""
    set -f
    for arg in $cmdline; do
        case "$arg" in
            "$1"=*)
                value="${arg#"$1"=}"
                "$2" "$value" || die "no $3 on cmdline"
                if [ -n "$found" ] && [ "$found" != "$value" ]; then
                    die "conflicting $1= values on cmdline"
                fi
                found="$value"
                ;;
        esac
    done
    set +f
    [ -n "$found" ] || die "no $3 on cmdline"
    printf '%s\n' "$found"
}

# delete_subvol NAME: get the subvolume $TOP/NAME out of the way, if present, with every
# subvolume nested inside it (systemd creates /var/lib/machines and /var/lib/portables as
# subvolumes inside @root-live). btrfs walks the nesting itself; subvolume names are never
# parsed, so a nested subvolume named "x @home" cannot make this delete @home. A symlink at
# NAME, even a dangling one, is an error and is left alone: btrfs resolves the path, so it would
# delete the target.
#
# Any user can make the delete fail, by leaving a read-only subvolume with another one inside,
# or a path longer than PATH_MAX, in /var/tmp. The old root is then renamed out of the way,
# whatever it is, and aios-clean-roots.service deletes it later. The delete is tried first
# because on a full disk btrfs still deletes when it no longer renames. Nothing asks `btrfs
# subvolume show` first: it looks up the path of every subvolume on the disk, and fails for all
# of them once a user has one in his home whose path is too long.
# The body is a subshell so its variables stay local.
delete_subvol() (
    target="$TOP/$1"
    if [ -L "$target" ]; then
        die "$1 is a symlink, not a subvolume"
    fi
    [ -e "$target" ] || exit 0
    log "deleting $1"
    if btrfs subvolume delete --recursive "$target" >/dev/null; then
        exit 0
    fi
    n=1
    while [ -e "$TOP/@stale-$n" ] || [ -L "$TOP/@stale-$n" ]; do
        n=$((n + 1))
    done
    log "cannot delete $1, setting it aside as @stale-$n"
    mv "$target" "$TOP/@stale-$n"
)

# check_image NAME: $TOP/NAME is there, as itself. A symlink (even a dangling one) at @gens,
# the generation or either file would hand veritysetup another file, so it counts as a
# missing generation just as an absent or non-regular file does. The body is a subshell so
# its variables stay local.
check_image() (
    path="$TOP/$1"
    if [ -L "$path" ]; then
        log "$1 is a symlink"
        exit 1
    fi
    case "$1" in
        */usr.erofs | */usr.verity)
            if [ -e "$path" ] && [ ! -f "$path" ]; then
                log "$1 is not a regular file"
                exit 1
            fi
            [ -f "$path" ]
            ;;
        *) [ -d "$path" ] ;;
    esac
)

# On every exit once the top level is mounted. The image comes off first, with a lazy retry
# so nothing stays reachable under /run, which survives switch-root. The top level always
# goes lazily: the loop devices under aios-usr keep files in @gens open, so a plain unmount
# would fail with EBUSY.
usr_mounted=""
unmount_all() {
    if [ -n "$usr_mounted" ] && ! umount "$USR_MNT"; then
        log "warning: could not unmount $USR_MNT, retrying with umount -l"
        umount -l "$USR_MNT" || log "warning: umount -l $USR_MNT failed too"
    fi
    umount -l "$TOP" || log "warning: umount -l $TOP failed"
}

gen=$(cmdline_value aios.gen is_gen generation)
usrhash=$(cmdline_value aios.usrhash is_usrhash aios.usrhash)
log "preparing generation $gen"

mkdir -p "$TOP"
# compress=zstd as every other mount of this filesystem has it: the root and /etc mounts
# pass their options back on systemd-shutdown's read-only remount, and btrfs's internal
# reconfigure would otherwise leave the whole filesystem with "compress=" and no type
# (fs/btrfs/super.c, btrfs_reconfigure), which that remount refuses.
mount -t btrfs -o subvolid=5,compress=zstd "$DEVICE" "$TOP"
trap unmount_all EXIT

for name in @gens "@gens/$gen" "@gens/$gen/usr.erofs" "@gens/$gen/usr.verity"; do
    check_image "$name" || die "generation $gen missing — pick another boot entry"
done

# The plain open: a block that does not match its hash reads as EIO. A wrong superblock or
# root hash fails right here; cryptsetup attaches read-only loop devices for the files.
veritysetup open "$TOP/@gens/$gen/usr.erofs" aios-usr "$TOP/@gens/$gen/usr.verity" \
    "$usrhash" || die "generation $gen does not verify — pick another boot entry"
mkdir -p "$USR_MNT"
mount -t erofs -o ro "$USR_DEVICE" "$USR_MNT" ||
    die "generation $gen does not verify — pick another boot entry"
usr_mounted=yes

# Checked before anything is deleted: without them there is no /etc or root to rebuild.
for dir in lib/aios/generation/etc lib/aios/skeleton; do
    [ -d "$USR_MNT/$dir" ] || die "generation $gen has no /usr/$dir — pick another boot entry"
done

# Leftovers of an interrupted apply: only the next apply needs their names.
for stale in @usr-cand @etc-cand @root-cand; do
    delete_subvol "$stale" || log "warning: $stale stays"
done

# S5 §3.4: /var/tmp as a subvolume nested in the fresh root -- a filesystem
# identity of its own for Sentinel's exe_on, disk backed (no RAM cap for
# podman or buildah staging), deleted with @root-live at the next boot by
# the recursive delete above. Best effort: a failure leaves the plain
# directory the skeleton gave, mode 1777, and never stops the boot. No unit
# needs it (no RequiresMountsFor=): it is a directory either way, never a mount.
make_var_tmp() (
    vt="$TOP/@root-live/var/tmp"
    if ! rmdir "$vt" 2>/dev/null && [ -e "$vt" ]; then
        log "warning: $vt is not an empty directory; /var/tmp stays on the root subvolume"
        exit 0
    fi
    if btrfs subvolume create "$vt" >/dev/null; then
        chmod 1777 "$vt" || log "warning: chmod 1777 $vt failed"
        log "/var/tmp is a subvolume of its own"
    else
        log "warning: cannot make $vt a subvolume; /var/tmp stays on the root subvolume"
        # Puts back the directory rmdir took (its parent, var, is there).
        mkdir -m 1777 "$vt" || log "warning: cannot recreate $vt"
    fi
)

# root_on_disk: @etc-live and @root-live as fresh subvolumes, filled from the verified image;
# the initrd's mount units mount them. cp -a keeps owners, modes, times and xattrs (file
# capabilities, SELinux labels). Called as a condition, where set -e does not work, so every
# step says what its failure means.
root_on_disk() {
    delete_subvol @root-live || return 1
    delete_subvol @etc-live || return 1
    log "copy the generation's /etc -> @etc-live"
    btrfs subvolume create "$TOP/@etc-live" >/dev/null || return 1
    "$CP" -a -T "$USR_MNT/lib/aios/generation/etc" "$TOP/@etc-live" || return 1
    log "copy the root skeleton -> @root-live"
    btrfs subvolume create "$TOP/@root-live" >/dev/null || return 1
    "$CP" -a -T "$USR_MNT/lib/aios/skeleton" "$TOP/@root-live" || return 1
    make_var_tmp || log "warning: /var/tmp setup failed; the boot goes on"
}

# root_in_memory: the same two, on tmpfs. They are mounted right here, where sysroot.mount and
# sysroot-etc.mount would mount the subvolumes: systemd takes a mount it finds at its place for
# the unit's own. /var/tmp is a file system of its own, as on the disk. The mark is for
# aios-health.sh, the message for whoever logs in on a console.
root_in_memory() {
    # What was begun only takes up room.
    delete_subvol @root-live || true
    delete_subvol @etc-live || true
    mount -t tmpfs -o mode=0755 aios-root "$SYSROOT"
    "$CP" -a -T "$USR_MNT/lib/aios/skeleton" "$SYSROOT"
    mount -t tmpfs -o mode=0755 aios-etc "$SYSROOT/etc"
    "$CP" -a -T "$USR_MNT/lib/aios/generation/etc" "$SYSROOT/etc"
    mount -t tmpfs -o mode=1777 aios-var-tmp "$SYSROOT/var/tmp" ||
        log "warning: /var/tmp stays on the root in memory"
    : >"$MEMORY_MARK"
    (
        mkdir -p "$MOTD_DIR" &&
            printf '%s\n' "AIOS could not write to the disk at boot. Most likely it is full." \
                "This session runs from memory. Delete files, then restart." \
                >"$MOTD_DIR/50-aios-memory"
    ) || log "warning: no message for the console logins"
}

where=""
if ! root_on_disk; then
    log "cannot rebuild the root on the disk (is it full?): this boot runs from memory"
    root_in_memory
    where=", in memory"
fi

# Old roots set aside in this boot or an earlier one: /run outlives switch-root, and the mark
# there starts aios-clean-roots.service. Without it they only take up room.
for old in "$TOP"/@stale-*; do
    if [ -e "$old" ]; then
        # In a subshell: a failed redirection of `:` would end the script.
        (: >"$STALE_MARK") || log "warning: cannot mark the old roots for deletion"
        break
    fi
done
log "generation $gen ready$where"
