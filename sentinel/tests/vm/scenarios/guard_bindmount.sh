#!/bin/sh
# Runs inside the VM as root. S5 §1.4: a bind mount of a guarded directory
# reaches the same inodes, so writes through it are refused. A mount over
# the guarded directory -- through the new mount API (move_mount) and through
# mount(2) -- or over one of its ancestors raises a critical alert and is not
# refused; it redirects nothing, because the daemon writes through the
# directory fd it holds. A mount beside them raises none. Keyed by mount id,
# the old code refused nothing through the bind mount and reported no mount.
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
i=0
until grep -qF "sentineld: ready" $D/err 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: never became ready"; cat $D/err; exit 1; }
    sleep 0.2
done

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

# A mount over the guarded directory is reported, and redirects nothing: the
# daemon keeps writing to the directory fd it holds (visible via the bind).
allowed "a tmpfs over the guarded directory (move_mount)" mount -t tmpfs tmpfs $A
[ -z "$(ls -A $A)" ] || { echo "ASSERT FAIL: the overmount is not empty"; exit 1; }
sleep 1
[ "$(mounts_stored)" -eq 1 ] || {
    echo "ASSERT FAIL: the mount alert is not in the held directory"; cat $D/view/alerts.jsonl; exit 1; }
echo "reported: a tmpfs over the guarded directory (move_mount), stored in the held directory"
umount $A
out=$(python3 "$MOUNT_OPS" tmpfs-old $A) ||{ echo "ASSERT FAIL: mount(2) over the guarded directory: $out"; exit 1; }
echo "allowed: a tmpfs over the guarded directory (mount(2))"
umount $A
allowed "a tmpfs over an ancestor of the guarded directory" mount -t tmpfs tmpfs $D/var
umount $D/var
allowed "a tmpfs beside them (not reported)" mount -t tmpfs tmpfs $D/other
umount $D/other
sleep 1
[ "$(mounts_stored)" -eq 3 ] || {
    echo "ASSERT FAIL: want 3 mount alerts stored"; cat $D/view/alerts.jsonl; exit 1; }
echo "reported: the mount(2) over the guarded directory and the mount over its ancestor"

test -d "/proc/$DAEMON" || { echo "ASSERT FAIL: the daemon died"; cat $D/err; exit 1; }
$CLI verify >$D/verify 2>&1 || { echo "ASSERT FAIL: verify failed"; cat $D/verify; exit 1; }
assert_contains $D/verify "alert chain is intact"
$CLI alerts --json >$D/alerts.json 2>&1 || { echo "ASSERT FAIL: alerts failed"; cat $D/alerts.json; exit 1; }
assert_contains $D/alerts.json '"guard": "mount"'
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
want = {("file", "denied"): 4, ("mount", "alerted"): 3}
if seen != want or critical != 7:
    print("ASSERT FAIL: want", want, "and 7 critical")
    sys.exit(1)
PY
umount $D/view
# The daemon stays up: the self-guard refuses our signals; VM teardown reaps it.
echo "guard_bindmount: PASS"
