#!/bin/sh
# Runs inside the VM as root. S5 §1.2: Sentinel's BPF objects are out of
# root's reach while the self-guard is on. Refused, each with a critical
# self-guard alert: an fd to one of its maps, programs or links by id,
# BPF_OBJ_GET of any pin, a kprobe load, unmounting the pins' bpffs (plain
# and lazy) and lazily unmounting the mount it hangs under (/sys), which
# would take the bpffs with it. Allowed: a map that is not Sentinel's,
# reopened by id; a socket filter; unmounting the bpffs' copy in another
# mount namespace (systemd's PrivateNetwork= does that for every such
# service; the copy keeps no pin alive) and an unrelated bpffs.
# The old code refused only the kprobe load.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/bf
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts $D/other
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
cat $D/umount.err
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

test -d "/proc/$DAEMON" || { echo "ASSERT FAIL: the daemon died"; cat $D/err; exit 1; }
[ "$(cat $D/state)" = "ok" ] || { echo "ASSERT FAIL: state is $(cat $D/state)"; exit 1; }
sleep 1
$CLI alerts --json >$D/alerts.json 2>&1 || { echo "ASSERT FAIL: alerts failed"; cat $D/alerts.json; exit 1; }
n=$(grep -c '"rule": "self-guard"' $D/alerts.json || true)
echo "self-guard alerts: $n"
[ "$n" -ge 9 ] || { echo "ASSERT FAIL: want 9 self-guard alerts (3 ids, 2 pins, 1 load, 3 unmounts), got $n"; exit 1; }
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
want = {"bpf-fd": 5, "bpf-load": 1, "umount": 3}
short = {g: n for g, n in want.items() if seen.get(g, 0) < n}
if short:
    print("ASSERT FAIL: too few refusals for", short)
    sys.exit(1)
PY
# The daemon stays up: the self-guard refuses our signals; VM teardown reaps it.
echo "guard_bpf_fd: PASS"
