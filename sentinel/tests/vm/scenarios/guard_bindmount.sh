#!/bin/sh
# Runs inside the VM as root. S5 §1.4: a bind mount of a guarded directory
# reaches the same inodes, so writes through it are refused. A mount on the
# guarded directory -- through the new mount API (move_mount) and through
# mount(2) -- or a bind on a file in it is refused: a restart resolving the
# store's path would find the overmount. A mount over one of its ancestors
# raises a critical alert and is not refused; it redirects nothing, because
# the daemon writes through the directory fd it holds. A mount beside them
# raises none. Keyed by mount id, the old code refused nothing through the
# bind mount, and neither refused nor reported a mount.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

# On a fresh tmpfs: the VM's /tmp is overlayfs (S5 §1 spike row f).
D=/tmp/gb
mkdir -p $D
mount -t tmpfs tmpfs $D
A=$D/var/alerts
CLI="./target/debug/sentinel --socket $D/sock"
MOUNT_OPS=tests/vm/payloads/mount_ops.py
mkdir -p $D/rules $A $D/view $D/other
cat >$D/rules/min.toml <<'TOML'
[[rule]]
id       = "module-load"
desc     = "a kernel module was loaded"
on       = "module"
severity = "medium"
action   = "alert"
match    = { any = true }
TOML
: >$A/alerts.jsonl

./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules --alerts $A \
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
# A mount refused with EPERM, and not in place.
mount_refused() { # desc target cmd...
    desc=$1
    target=$2
    shift 2
    rc=0
    timeout 5 "$@" >$D/cmd.err 2>&1 || rc=$?
    if [ "$rc" -eq 0 ] || ! grep -qiE "not permitted|permission denied|errno=1" $D/cmd.err; then
        echo "ASSERT FAIL: $desc was not refused with EPERM (rc=$rc): $(cat $D/cmd.err)"
        exit 1
    fi
    if grep -qF " $target " /proc/self/mounts; then
        echo "ASSERT FAIL: $desc was mounted anyway"; exit 1
    fi
    echo "denied: $desc"
}
# The number of mount alerts the daemon wrote, read through the bind of the
# directory it holds.
mounts_stored() {
    grep -c '"guard":"mount"' $D/view/alerts.jsonl || true
}

allowed "a bind mount of the guarded directory" mount --bind $A $D/view
eperm "append through a bind mount" sh -c "echo x >> $D/view/alerts.jsonl"
eperm "create through a bind mount" sh -c ": > $D/view/new"
eperm "unlink through a bind mount" rm -f $D/view/alerts.jsonl
eperm "rename through a bind mount" mv $D/view/alerts.jsonl $D/view/moved

# A mount on the guarded directory, or on a file in it, is refused.
: >$D/other/x
mount_refused "a tmpfs on the guarded directory (move_mount)" $A mount -t tmpfs none $A
mount_refused "a tmpfs on the guarded directory (mount(2))" $A python3 "$MOUNT_OPS" tmpfs-old $A
mount_refused "a bind on a file in the guarded directory" $A/alerts.jsonl \
    mount --bind $D/other/x $A/alerts.jsonl
# A mount over an ancestor is reported and redirects nothing: the daemon
# keeps writing to the directory fd it holds (visible via the bind) -- the
# report itself lands there while the ancestor is covered.
allowed "a tmpfs over an ancestor of the guarded directory" mount -t tmpfs none $D/var
[ -z "$(ls -A $D/var)" ] || { echo "ASSERT FAIL: the overmount is not empty"; exit 1; }
sleep 1
[ "$(mounts_stored)" -eq 4 ] || {
    echo "ASSERT FAIL: want 4 mount alerts in the held directory"; cat $D/view/alerts.jsonl; exit 1; }
echo "reported: a tmpfs over an ancestor, stored in the held directory while it is covered"
umount $D/var
allowed "a tmpfs beside them (not reported)" mount -t tmpfs none $D/other
umount $D/other
sleep 1
[ "$(mounts_stored)" -eq 4 ] || {
    echo "ASSERT FAIL: a mount beside them was reported"; cat $D/view/alerts.jsonl; exit 1; }

test -d "/proc/$DAEMON" || { echo "ASSERT FAIL: the daemon died"; cat $D/err; exit 1; }
$CLI verify >$D/verify 2>&1 || { echo "ASSERT FAIL: verify failed"; cat $D/verify; exit 1; }
assert_contains $D/verify "alert chain is intact"
$CLI alerts --json >$D/alerts.json 2>&1 || { echo "ASSERT FAIL: alerts failed"; cat $D/alerts.json; exit 1; }
assert_contains $D/alerts.json '"guard": "mount"'
python3 - $D/alerts.json <<'PY'
import json, sys
seen, critical, moved = {}, 0, 0
for a in json.load(open(sys.argv[1])):
    if a.get("severity") == "critical":
        critical += 1
    moved += a.get("rule") == "store-moved"
    if a.get("rule") == "self-guard":
        k = ((a.get("event") or {}).get("guard"), a.get("outcome"))
        seen[k] = seen.get(k, 0) + 1
print("self-guard alerts:", seen, "critical:", critical)
want = {("file", "denied"): 4, ("mount", "denied"): 3, ("mount", "alerted"): 1}
# And store-moved, as the tmpfs over the ancestor covers the store's path.
if seen != want or critical != 9 or moved != 1:
    print("ASSERT FAIL: want", want, "one store-moved and 9 critical")
    sys.exit(1)
PY
umount $D/view
# The daemon stays up: the self-guard refuses our signals; VM teardown reaps it.
echo "guard_bindmount: PASS"
