#!/bin/sh
# Runs inside the VM as root. S5 §1.4: a new mount namespace copies every
# mount under new mount ids, but the inodes, and their identities, are the
# same: writes from inside it are refused, also through a bind mount made
# there. A mount over the guarded directory inside a private namespace
# cannot reach the daemon and raises no alert, through the new mount API or
# mount(2); one in a namespace whose copy of the mount is a peer of the
# daemon's would propagate into the daemon's namespace, and is refused there
# as it would be in the daemon's own. Keyed by mount id, the old code
# refused nothing in a new namespace.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

# On a fresh tmpfs: the VM's /tmp is overlayfs (S5 §1 spike row f).
D=/tmp/gn
mkdir -p $D
mount -t tmpfs tmpfs $D
CLI="./target/debug/sentinel --socket $D/sock"
MOUNT_OPS=$SENTINEL/tests/vm/payloads/mount_ops.py
mkdir -p $D/rules $D/alerts $D/nsview
cat >$D/rules/min.toml <<'TOML'
[[rule]]
id       = "module-load"
desc     = "a kernel module was loaded"
on       = "module"
severity = "medium"
action   = "alert"
match    = { any = true }
TOML
: >$D/alerts/alerts.jsonl

./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock --state $D/state >$D/stdout 2>$D/err &
DAEMON=$!
wait_ready $D/err

eperm() {
    desc=$1
    shift
    rc=0
    timeout 5 "$@" >/dev/null 2>$D/cmd.err || rc=$?
    if [ "$rc" -eq 0 ] || ! grep -qi "not permitted" $D/cmd.err; then
        echo "ASSERT FAIL: $desc was not refused with EPERM (rc=$rc): $(cat $D/cmd.err)"
        exit 1
    fi
    echo "denied: $desc"
}
allowed() {
    desc=$1
    shift
    rc=0
    timeout 5 "$@" >/dev/null 2>$D/cmd.err || rc=$?
    [ "$rc" -eq 0 ] || { echo "ASSERT FAIL: $desc was refused (rc=$rc): $(cat $D/cmd.err)"; exit 1; }
    echo "allowed: $desc"
}
mounts_reported() {
    grep -c '"guard":"mount"' $D/alerts/alerts.jsonl || true
}

eperm "append in a new mount namespace" unshare -m sh -c "echo x >> $D/alerts/alerts.jsonl"
eperm "create in a new mount namespace" unshare -m sh -c ": > $D/alerts/new"
eperm "unlink in a new mount namespace" unshare -m rm -f $D/alerts/alerts.jsonl
eperm "through a bind mount made in a new namespace" unshare -m sh -c \
    "mount --bind $D/alerts $D/nsview && echo x >> $D/nsview/alerts.jsonl"

# A mount in a private namespace cannot reach the daemon: no alert.
allowed "a mount over the guarded directory in a private namespace" \
    unshare -m sh -c "mount -t tmpfs tmpfs $D/alerts"
allowed "a mount(2) over the guarded directory in a private namespace" \
    unshare -m python3 "$MOUNT_OPS" tmpfs-old $D/alerts
sleep 1
[ "$(mounts_reported)" -eq 0 ] || { echo "ASSERT FAIL: a private-namespace mount was reported"; exit 1; }
echo "not reported: the mounts in a private namespace"

# A peer's mount would propagate into the daemon's namespace: refused.
mount --make-shared $D
rc=0
timeout 5 unshare -m --propagation unchanged sh -c "mount -t tmpfs none $D/alerts" \
    >$D/cmd.err 2>&1 || rc=$?
if [ "$rc" -eq 0 ] || ! grep -qiE "not permitted|permission denied" $D/cmd.err; then
    echo "ASSERT FAIL: a mount on the guarded directory in a peer namespace (rc=$rc): $(cat $D/cmd.err)"
    exit 1
fi
! grep -qF " $D/alerts " /proc/self/mounts || { echo "ASSERT FAIL: the peer's mount propagated"; exit 1; }
sleep 1
[ "$(mounts_reported)" -eq 1 ] || { echo "ASSERT FAIL: the peer's mount was not reported"; exit 1; }
echo "denied: a mount on the guarded directory in a peer namespace"

test -d "/proc/$DAEMON" || { echo "ASSERT FAIL: the daemon died"; cat $D/err; exit 1; }
! grep -qx x $D/alerts/alerts.jsonl || { echo "ASSERT FAIL: a tamper line landed"; exit 1; }
[ ! -e $D/alerts/new ] || { echo "ASSERT FAIL: a file was created"; exit 1; }
$CLI verify >$D/verify 2>&1 || { echo "ASSERT FAIL: verify failed"; cat $D/verify; exit 1; }
assert_contains $D/verify "alert chain is intact"
$CLI alerts --json >$D/alerts.json 2>&1 || { echo "ASSERT FAIL: alerts failed"; cat $D/alerts.json; exit 1; }
assert_contains $D/alerts.json '"guard": "file"'
python3 - $D/alerts.json <<'PY'
import json, sys
seen, critical = {}, 0
for a in json.load(open(sys.argv[1])):
    if a.get("severity") == "critical":
        critical += 1
    if a.get("rule") == "self-guard":
        k = ((a.get("event") or {}).get("guard"), a.get("outcome"))
        seen[k] = seen.get(k, 0) + 1
print("self-guard alerts:", seen, "critical:", critical)
want = {("file", "denied"): 4, ("mount", "denied"): 1}
if seen != want or critical != 5:
    print("ASSERT FAIL: want", want, "and 5 critical")
    sys.exit(1)
PY
# The daemon stays up: the self-guard refuses our signals; VM teardown reaps it.
echo "guard_mountns: PASS"
