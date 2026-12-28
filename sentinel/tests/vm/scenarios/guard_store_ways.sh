#!/bin/sh
# Runs inside the VM as root. S5 §1.4: the ways to Sentinel's files that no path leads
# through. As on AIOS, the store is on a btrfs subvolume of its own, mounted over a directory
# of the root file system.
#   - An overlay whose upper layer is the directory above the store, or /etc: what is done
#     there, overlayfs does to the real files, which no path hook sees. Refused all the same:
#     unlink, rename, link, make, and a loader file of PID 1.
#   - The directory under a mount point: a private mount namespace can take the mount off its
#     own copy, and rename the directory -- the mount in every other namespace moves with it --
#     or remove it, which detaches the mount everywhere. Refused.
#   - A lazy unmount of the file system the store is on is not refused (the shutdown unmounts
#     it as well), but the daemon says that its path no longer leads to its store.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf
modprobe loop 2>/dev/null || true
modprobe overlay 2>/dev/null || true
D=/tmp/gsw
R=$D/root
mkdir -p $D/top $D/low $D/m $R
truncate -s 512M $D/b.img
mkfs.btrfs -q $D/b.img
LOOP=$(losetup -f --show $D/b.img)
mount "$LOOP" $D/top
btrfs subvolume create $D/top/@root >/dev/null
btrfs subvolume create $D/top/@log >/dev/null
umount $D/top
mount -o subvol=@root "$LOOP" $R
mount --make-shared $R
mkdir -p $R/var/log $R/etc
mount -o subvol=@log "$LOOP" $R/var/log
mount --make-shared $R/var/log
A=$R/var/log/aios/sentinel
mkdir -p $A $R/var/log/work $R/ework
CLI="./target/debug/sentinel --socket $D/sock"
./target/debug/sentineld --config /nonexistent/sentinel.toml --rules ../manifest/sentinel/rules \
    --alerts $A --socket $D/sock --state $D/state --etc-dir $R/etc >$D/out 2>$D/err &
DAEMON=$!
wait_ready $D/err

# eperm WHAT COMMAND...: the command fails, and with EPERM.
eperm() {
    desc=$1
    shift
    rc=0
    timeout 10 "$@" >/dev/null 2>$D/cmd.err || rc=$?
    if [ "$rc" -eq 0 ] || ! grep -qi "not permitted" $D/cmd.err; then
        echo "ASSERT FAIL: $desc was not refused with EPERM (rc=$rc): $(cat $D/cmd.err)"
        exit 1
    fi
    echo "refused: $desc"
}

# An alert to lose.
sh -c "kill -9 $DAEMON" 2>/dev/null || true
sleep 1
[ -s $A/alerts.jsonl ] || { echo "ASSERT FAIL: no alert to begin with"; exit 1; }

mount -t overlay o -o lowerdir=$D/low,upperdir=$R/var/log/aios,workdir=$R/var/log/work $D/m
[ -s $D/m/sentinel/alerts.jsonl ] || { echo "ASSERT FAIL: the overlay does not show the store"; exit 1; }
eperm "unlink the log through an overlay" rm $D/m/sentinel/alerts.jsonl
eperm "rename the log through an overlay" \
    python3 -c "import os; os.rename('$D/m/sentinel/alerts.jsonl', '$D/m/sentinel/x')"
eperm "a new name for the log through an overlay" ln $D/m/sentinel/alerts.jsonl $D/m/hard
eperm "a new file in the store through an overlay" sh -c ": >$D/m/sentinel/new"
eperm "a new directory in the store through an overlay" mkdir $D/m/sentinel/dir
eperm "a symlink in the store through an overlay" ln -s /tmp $D/m/sentinel/sym
[ -s $A/alerts.jsonl ] || { echo "ASSERT FAIL: the log is gone"; exit 1; }
if ! { echo beside >$D/m/beside && mv $D/m/beside $D/m/beside2 && rm $D/m/beside2; }; then
    echo "ASSERT FAIL: files beside the store cannot be used through the overlay"
    exit 1
fi
umount $D/m
mount -t overlay o -o lowerdir=$D/low,upperdir=$R/etc,workdir=$R/ework $D/m
eperm "make ld.so.preload through an overlay on /etc" sh -c ": >$D/m/ld.so.preload"
echo /tmp/x.so >$D/m/other
eperm "rename a file to ld.so.preload through an overlay on /etc" \
    python3 -c "import os; os.rename('$D/m/other', '$D/m/ld.so.preload')"
[ ! -e $R/etc/ld.so.preload ] || { echo "ASSERT FAIL: ld.so.preload exists"; exit 1; }
umount $D/m
echo "allowed: other files through the same overlays"

private() { unshare -m --propagation slave sh -c "$1"; }
eperm "rename the directory under the store's mount" \
    unshare -m --propagation slave sh -c "umount -l $R/var/log && mv $R/var/log $R/var/elsewhere"
eperm "remove the directory under the store's mount" \
    unshare -m --propagation slave sh -c "umount -l $R/var/log && rmdir $R/var/log"
[ -s $A/alerts.jsonl ] || { echo "ASSERT FAIL: the path no longer leads to the log"; exit 1; }
mkdir $R/mp
mount -t tmpfs none $R/mp
private "umount $R/mp && rmdir $R/mp" ||
    { echo "ASSERT FAIL: another directory under a mount cannot be removed"; exit 1; }
echo "allowed: removing another directory under a mount"

# In the daemon's own namespace, lazily: nothing refuses it, the daemon tells.
moved() { $CLI alerts --json 2>/dev/null | grep -c "no longer leads to the alert store" || true; }
told() {
    i=0
    until [ "$(moved)" -ge "$1" ]; do
        i=$((i + 1))
        if [ $i -ge 60 ]; then
            echo "ASSERT FAIL: unmount $1 of the store's file system was not told"
            tail -3 $D/err
            exit 1
        fi
        sleep 0.2
    done
}
[ "$(moved)" -eq 0 ] || { echo "ASSERT FAIL: told before anything moved"; exit 1; }
umount -l $R/var/log
told 1
sleep 6
[ "$(moved)" -eq 1 ] || { echo "ASSERT FAIL: told $(moved) times"; exit 1; }
mount -o subvol=@log "$LOOP" $R/var/log
sleep 6
umount -l $R/var/log
told 2
echo "told: the store's path leads elsewhere, once each time"

test -d "/proc/$DAEMON" || { echo "ASSERT FAIL: the daemon died"; cat $D/err; exit 1; }
[ "$(cat $D/state)" = "ok" ] || { echo "ASSERT FAIL: state is $(cat $D/state)"; exit 1; }
echo "guard_store_ways: PASS"
