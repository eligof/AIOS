#!/bin/sh
# Runs inside the VM as root. S5 §1.2: Sentinel's BPF objects are out of
# root's reach while the self-guard is on. With / rshared, as systemd
# mounts it, refused, each with a critical self-guard alert: an fd to one
# of its maps, programs or links by id, BPF_OBJ_GET of any pin, a kprobe
# load; unmounting the pins' bpffs (plain and lazy) or lazily unmounting
# /sys under it -- from the daemon's mount namespace, or from a peer one
# (`unshare -m --propagation unchanged`), even after making the copy
# private; moving the bpffs (mount(MS_MOVE) and move_mount(2)); making it
# private with mount(2). Allowed: a map that is not Sentinel's, reopened by
# id; a socket filter; unmounting the bpffs' copy in a private mount
# namespace (systemd's PrivateNetwork= does that in every such service;
# the copy keeps no pin alive) and an unrelated bpffs. What no LSM hook
# sees is answered by the daemon's mount watch, with a critical
# bpffs-tamper alert: a mount over the pin directory is unmounted, and a
# propagation change through mount_setattr(2) is guarded as it is. A
# recursive bind of /sys under a tmpfs, whose lazy unmount would carry the
# bpffs away through the copies' peer groups, is refused (guard_bpf_dead
# shows it, and peer-group churn, refused with no daemon running). The old
# code refused only the kprobe load.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1),
# and makes / recursively shared before any service starts.
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf
mount --make-rshared /

D=/tmp/bf
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts $D/other $D/park $D/park2
cat >$D/rules/min.toml <<'TOML'
[[rule]]
id       = "module-load"
desc     = "a kernel module was loaded"
on       = "module"
severity = "medium"
action   = "alert"
match    = { any = true }
TOML
CC=$(command -v cc || command -v clang)
"$CC" -o $D/bpf_ops tests/vm/payloads/bpf_ops.c

./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock --state $D/state >$D/out 2>$D/err &
DAEMON=$!
i=0
until grep -qF "sentineld: ready" $D/err 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: never became ready"; cat $D/err; exit 1; }
    sleep 0.2
done

line=$(grep -F "guarding BPF objects" $D/err) || { echo "ASSERT FAIL: no guarded-object list"; cat $D/err; exit 1; }
echo "$line"
MAP=$(echo "$line" | sed -n 's/.* maps \([0-9]*\).*/\1/p')
PROG=$(echo "$line" | sed -n 's/.* programs \([0-9]*\).*/\1/p')
LINK=$(echo "$line" | sed -n 's/.* links \([0-9]*\).*/\1/p')
if [ -z "$MAP" ] || [ -z "$PROG" ] || [ -z "$LINK" ]; then
    echo "ASSERT FAIL: could not read the ids"
    exit 1
fi

expect() { # want desc cmd...
    want=$1
    desc=$2
    shift 2
    out=$(timeout 10 "$@" 2>&1) || true
    [ "$out" = "$want" ] || { echo "ASSERT FAIL: $desc: got '$out', want '$want'"; exit 1; }
    echo "$desc: $out"
}
expect errno=1 "map $MAP by id" $D/bpf_ops map-id "$MAP"
expect errno=1 "program $PROG by id" $D/bpf_ops prog-id "$PROG"
expect errno=1 "link $LINK by id" $D/bpf_ops link-id "$LINK"
expect errno=1 "BPF_OBJ_GET of the CONFIG pin" $D/bpf_ops obj-get /sys/fs/bpf/aios-sentinel/maps/CONFIG
expect errno=1 "BPF_OBJ_GET of a link pin" $D/bpf_ops obj-get /sys/fs/bpf/aios-sentinel/links/exec
expect ok "a map that is not Sentinel's, reopened by id" $D/bpf_ops own-map
expect ok "a socket-filter load" $D/bpf_ops prog socket_filter
expect errno=1 "a kprobe load" $D/bpf_ops prog kprobe

refused() { # desc cmd...
    desc=$1
    shift
    rc=0
    "$@" 2>>$D/umount.err || rc=$?
    [ "$rc" -ne 0 ] || { echo "ASSERT FAIL: root could $desc"; exit 1; }
    echo "refused: $desc"
}
refused "unmount bpffs" umount /sys/fs/bpf
refused "lazily unmount bpffs" umount -l /sys/fs/bpf
refused "lazily unmount /sys, and bpffs under it" umount -l /sys
# A peer of a guarded mount in another mount namespace: its unmount
# propagates to the daemon's, which no hook would see.
peer() { timeout 10 unshare -m --propagation unchanged "$@"; }
refused "lazily unmount a peer of bpffs" peer umount -l /sys/fs/bpf
refused "lazily unmount a peer of /sys" peer umount -l /sys
refused "make a peer of bpffs private, then unmount it" \
    peer sh -c 'mount --make-private /sys/fs/bpf && umount -l /sys/fs/bpf'
cat $D/umount.err
mount -t tmpfs none $D/park
mkdir $D/park/dst
expect errno=1 "move bpffs with mount(MS_MOVE)" python3 tests/vm/payloads/mount_ops.py move-old /sys/fs/bpf $D/park/dst
expect errno=1 "move bpffs with move_mount(2)" python3 tests/vm/payloads/mount_ops.py move-new /sys/fs/bpf $D/park/dst
expect errno=1 "make bpffs private with mount(2)" python3 tests/vm/payloads/mount_ops.py private-old /sys/fs/bpf
grep -q " /sys/fs/bpf " /proc/mounts || { echo "ASSERT FAIL: bpffs is gone"; exit 1; }
[ -e /sys/fs/bpf/aios-sentinel/maps/CONFIG ] || { echo "ASSERT FAIL: a pin is gone"; exit 1; }

# Not Sentinel's to keep: the bpffs' copy in a private mount namespace (the
# superblock, and every pin, lives on through this namespace's mount) and an
# unrelated bpffs.
timeout 10 unshare -m sh -c 'umount /sys/fs/bpf && ! grep -q " /sys/fs/bpf " /proc/mounts' || {
    echo "ASSERT FAIL: the bpffs copy in a private mount namespace could not be unmounted"; exit 1; }
echo "allowed: unmount the bpffs copy in a private mount namespace"
mount -t bpf none $D/other
umount $D/other || { echo "ASSERT FAIL: an unrelated bpffs could not be unmounted"; exit 1; }
echo "allowed: unmount an unrelated bpffs"
[ -e /sys/fs/bpf/aios-sentinel/maps/CONFIG ] || { echo "ASSERT FAIL: a pin is gone"; exit 1; }

# /sys bound (mount(2), recursively) under a tmpfs: the copies are peers of
# /sys and of the bpffs, and a lazy unmount of the tmpfs would propagate to
# the daemon's bpffs through them. The copy of the bpffs sits on the bpffs's
# mountpoint under a shared parent: refused, by the pinned programs alone.
mount -t tmpfs none $D/park2
mkdir $D/park2/sys
expect ok "bind /sys under a tmpfs" python3 tests/vm/payloads/mount_ops.py rbind-old /sys $D/park2/sys
refused "lazily unmount a tmpfs holding a bound copy of /sys" umount -l $D/park2

# What no LSM hook refuses, the daemon's mount watch answers.
tampers() { grep -c "sentineld: mount watch: " $D/err || true; }
watch_for() { # desc: wait for one more tamper report than $before
    i=0
    until [ "$(tampers)" -gt "$before" ]; do
        i=$((i + 1))
        [ "$i" -le 100 ] || { echo "ASSERT FAIL: the mount watch missed: $1"; cat $D/err; exit 1; }
        sleep 0.1
    done
    grep "sentineld: mount watch: " $D/err | tail -1
}
# (1) A mount over the pin directory (no mount root of the guard's: a
# mount there is no business of the bpffs guard) hides the pins: the watch
# unmounts it.
before=$(tampers)
mount -t tmpfs none /sys/fs/bpf/aios-sentinel
watch_for "a mount over the pin directory"
assert_contains $D/err "they are unmounted"
[ -e /sys/fs/bpf/aios-sentinel/maps/CONFIG ] || { echo "ASSERT FAIL: the pins are still hidden"; exit 1; }
expect errno=1 "BPF_OBJ_GET of an uncovered pin" $D/bpf_ops obj-get /sys/fs/bpf/aios-sentinel/maps/CONFIG
# (2) mount_setattr(2) changes /sys's propagation with no LSM hook: the
# watch guards the mounts as they are now.
before=$(tampers)
expect ok "make /sys private with mount_setattr(2)" python3 tests/vm/payloads/mount_ops.py private-setattr /sys
watch_for "a propagation change through mount_setattr"
assert_contains $D/err "they are guarded as they are now"

test -d "/proc/$DAEMON" || { echo "ASSERT FAIL: the daemon died"; cat $D/err; exit 1; }
[ "$(cat $D/state)" = "ok" ] || { echo "ASSERT FAIL: state is $(cat $D/state)"; exit 1; }
sleep 1
$CLI alerts --json >$D/alerts.json 2>&1 || { echo "ASSERT FAIL: alerts failed"; cat $D/alerts.json; exit 1; }
n=$(grep -c '"rule": "self-guard"' $D/alerts.json || true)
echo "self-guard alerts: $n"
[ "$n" -ge 17 ] || { echo "ASSERT FAIL: want 17 self-guard alerts (3 ids, 3 pins, 1 load, 10 mount changes), got $n"; exit 1; }
python3 - $D/alerts.json <<'PY'
import json, sys
seen = {}
for a in json.load(open(sys.argv[1])):
    if a.get("rule") != "self-guard":
        continue
    if a.get("severity") != "critical" or a.get("outcome") != "denied":
        continue
    g = (a.get("event") or {}).get("guard")
    seen[g] = seen.get(g, 0) + 1
print("critical self-guard refusals by guard:", seen)
want = {"bpf-fd": 6, "bpf-load": 1, "umount": 10}
short = {g: n for g, n in want.items() if seen.get(g, 0) < n}
if short:
    print("ASSERT FAIL: too few refusals for", short)
    sys.exit(1)
PY
n=$(grep -c '"rule": "bpffs-tamper"' $D/alerts.json || true)
echo "bpffs-tamper alerts: $n"
[ "$n" -ge 2 ] || { echo "ASSERT FAIL: want 2 bpffs-tamper alerts (the cover, the propagation change), got $n"; exit 1; }
# The daemon stays up: the self-guard refuses our signals; VM teardown reaps it.
echo "guard_bpf_fd: PASS"
