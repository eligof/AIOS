#!/bin/sh
# aios-clean-roots.sh: run by aios-clean-roots.service once the system is up. Deletes the old
# roots that aios-root.sh could not delete in the initrd and set aside as @stale-N.
#
# Any user may make btrfs subvolumes in /var/tmp. Two kinds stop `btrfs subvolume delete
# --recursive`: a read-only one with another inside it, and one whose path is longer than
# PATH_MAX. So everything is made writable first, and what btrfs still refuses goes file by
# file: rm walks by directory, not by whole path, and removes empty subvolumes as it does
# directories.
#
# The names inside are the user's, so none is ever read here: find hands each subvolume to
# btrfs as ./NAME in its parent directory. No user can reach the tree any more.
#
# Environment overrides (tests only):
#   AIOS_DEVICE  unlocked LUKS device   (default /dev/mapper/aios)
#   AIOS_TOP     btrfs top-level mount  (default /run/aios/old-roots)
set -u

DEVICE="${AIOS_DEVICE:-/dev/mapper/aios}"
TOP="${AIOS_TOP:-/run/aios/old-roots}"

log() {
    printf 'aios: %s\n' "$*" >&2
}

# delete_tree PATH: PATH and every subvolume in it.
delete_tree() {
    # The root directory of every btrfs subvolume has inode 256. -f: a user can also mark a
    # subvolume as received, and btrfs then asks before it makes that writable.
    find "$1" -type d -inum 256 -execdir btrfs property set -f -ts {} ro false \;
    btrfs subvolume delete --recursive "$1" >/dev/null || rm -rf -- "$1"
}

mkdir -p "$TOP" || exit 1
mount -t btrfs -o subvolid=5,compress=zstd "$DEVICE" "$TOP" || exit 1
trap 'umount "$TOP"' EXIT

status=0
for old in "$TOP"/@stale-*; do
    if [ -L "$old" ]; then
        # btrfs would follow it.
        rm -f -- "$old"
    elif [ -e "$old" ]; then
        log "deleting ${old##*/}"
        delete_tree "$old"
    fi
    if [ -e "$old" ] || [ -L "$old" ]; then
        log "${old##*/} is still there"
        status=1
    fi
done
exit "$status"
