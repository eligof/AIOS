#!/bin/sh
# Runs inside the VM as root. S5 §3.5, with the default pack: module-load
# fires for a module loaded from memory (init_module) or from a file outside
# /usr's filesystem, and not for one loaded from /usr -- so a boot's udev
# loads raise nothing. /usr is a btrfs stand-in (--usr-dir, subvolume
# "gen"); the same module file in subvolume "other" of the same btrfs is
# outside it. The old rule (any = true) alerted on all three.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/msrc
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts $D/img $D/usr $D/other
cp ../manifest/sentinel/rules/default.toml $D/rules/
CC=$(command -v cc || command -v clang)
"$CC" -O2 -o $D/init_module_mem tests/vm/payloads/init_module_mem.c
# Before the daemon starts: loop's own load is not what is measured.
modprobe loop 2>/dev/null || true
timeout 10 rmmod dummy 2>/dev/null || true
truncate -s 256M $D/img/b.img
mkfs.btrfs -q $D/img/b.img
LOOP=$(losetup -f --show $D/img/b.img)
mount "$LOOP" $D/usr
btrfs subvolume create $D/usr/gen >/dev/null
btrfs subvolume create $D/usr/other >/dev/null
umount $D/usr
mount -o subvol=gen "$LOOP" $D/usr
mount -o subvol=other "$LOOP" $D/other
KO=$(modinfo -n dummy)
case "$KO" in
*.ko.zst) zstdcat "$KO" >$D/usr/dummy.ko ;;
*.ko.xz) xzcat "$KO" >$D/usr/dummy.ko ;;
*.ko.gz) zcat "$KO" >$D/usr/dummy.ko ;;
*) cp "$KO" $D/usr/dummy.ko ;;
esac
cp $D/usr/dummy.ko $D/other/dummy.ko

./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state --usr-dir $D/usr >$D/out 2>$D/err &
wait_ready $D/err

count() {
    timeout 20 $CLI alerts --json >$D/a.json 2>&1 || {
        echo "ASSERT FAIL: alerts failed"; cat $D/a.json; exit 1; }
    grep -c '"rule": "module-load"' $D/a.json || true
}
wait_count() { # wait_count N DESC: module-load reaches N (the drain), and no more
    i=0
    until [ "$(count)" -ge "$1" ]; do
        i=$((i + 1))
        [ "$i" -le 50 ] || { echo "ASSERT FAIL: $2: module-load count $(count), want $1"; cat $D/a.json; exit 1; }
        sleep 0.2
    done
    [ "$(count)" -eq "$1" ] || { echo "ASSERT FAIL: $2: module-load count $(count), want $1"; exit 1; }
}
has_source() { # has_source SOURCE: "yes" when a module-load alert says so
    python3 - "$1" $D/a.json <<'PY'
import json, sys
src, path = sys.argv[1:3]
print("yes" if any(a["rule"] == "module-load" and a["event"].get("source") == src
                   for a in json.load(open(path))) else "no")
PY
}

# 1. From the stand-in /usr: silent. A memory load after it is the marker
#    that the first was drained.
timeout 20 insmod $D/usr/dummy.ko || { echo "ASSERT FAIL: insmod from /usr failed"; exit 1; }
timeout 10 rmmod dummy
$D/init_module_mem
wait_count 1 "a /usr module, then a memory load"
[ "$(has_source memory)" = yes ] || { echo "ASSERT FAIL: no module-load with source memory"; cat $D/a.json; exit 1; }
echo "insmod from the /usr stand-in: no module-load; init_module from memory: module-load (source memory)"

# 2. The same file in another subvolume of the same btrfs: outside /usr.
timeout 20 insmod $D/other/dummy.ko || echo "insmod failed (the hook runs on the attempt)"
timeout 10 rmmod dummy 2>/dev/null || true
wait_count 2 "a module in another subvolume"
[ "$(has_source file)" = yes ] || { echo "ASSERT FAIL: no module-load with source file"; cat $D/a.json; exit 1; }
echo "insmod from another subvolume: module-load (source file)"
expect_criticals $D/a.json
echo "module_sources: PASS"
