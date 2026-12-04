#!/bin/sh
# Runs inside the VM as root. S5 §3.1: an exe_on path must be the root of a
# filesystem identity -- a mount of a superblock's root, or a btrfs
# subvolume. Any other directory would widen to its whole filesystem
# (/tmp/emr/plain would cover all of the VM's /tmp), so the daemon leaves it
# out of the kernel tables and raises one critical exe-on-not-root naming
# the path and its rule: a binary in that directory and one elsewhere on
# its filesystem both run. A tmpfs mounted at a path is a root: its binary
# is refused. The old daemon only logged "not a mount point".
# The mount table changes after the start: a tmpfs mounted at
# /tmp/emr/plain makes it a filesystem root, and the daemon re-resolves and
# swaps the rule in with no LoadGeneration; unmounted, the path is no root
# again and the binary underneath runs. A root that goes away after the load
# -- tmp.mount stops before the daemon at every shutdown -- is a medium
# exe-on-root-gone, not a second critical (review F5).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/emr
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts $D/plain $D/mnt
mount -t tmpfs -o size=8m tmpfs $D/mnt
cat >$D/rules/emr.toml <<'TOML'
[[rule]]
id       = "deny-plain"
desc     = "a directory that is no filesystem root"
on       = "exec"
severity = "low"
action   = "deny"
match    = { exe_on = ["/tmp/emr/plain"] }

[[rule]]
id       = "deny-mnt"
desc     = "a tmpfs mounted at its path"
on       = "exec"
severity = "low"
action   = "deny"
match    = { exe_on = ["/tmp/emr/mnt"] }
TOML
./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state >$D/out 2>$D/err &
wait_ready $D/err
cp /bin/true $D/plain/t
cp /bin/true $D/t
cp /bin/true $D/mnt/t

runs() { # runs DESC PATH
    rc=0
    "$2" 2>$D/e.out || rc=$?
    [ "$rc" -eq 0 ] || { echo "ASSERT FAIL: $1 was refused (rc $rc): $(cat $D/e.out)"; exit 1; }
    echo "$1: runs"
}
refused() { # refused DESC PATH
    rc=0
    "$2" 2>$D/e.out || rc=$?
    { [ "$rc" -ne 0 ] && grep -q 'not permitted' $D/e.out; } || {
        echo "ASSERT FAIL: $1 ran (rc $rc)"; exit 1; }
    echo "$1: refused"
}
runs "a binary in /tmp/emr/plain" $D/plain/t
runs "a binary elsewhere on /tmp" $D/t
refused "a binary on the tmpfs at /tmp/emr/mnt" $D/mnt/t

# The same rules again: no second alert for a path already reported.
timeout 20 $CLI load-generation gen-2 $D/rules >$D/lg.out 2>&1 || {
    echo "ASSERT FAIL: load-generation failed"; cat $D/lg.out; exit 1; }
runs "after a reload, a binary in /tmp/emr/plain" $D/plain/t

mount -t tmpfs -o size=8m tmpfs $D/plain
cp /bin/true $D/plain/t2
i=0
until ! $D/plain/t2 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 100 ] || { echo "ASSERT FAIL: the rule did not follow the new mount within 20 s"; exit 1; }
    sleep 0.2
done
echo "a tmpfs mounted on /tmp/emr/plain: its binary is refused, with no reload"
umount $D/plain
i=0
until $D/plain/t 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 100 ] || { echo "ASSERT FAIL: the rule did not let go of the unmounted path within 20 s"; exit 1; }
    sleep 0.2
done
echo "unmounted again: the binary underneath runs"

timeout 20 $CLI alerts --json >$D/alerts.json
python3 - $D/alerts.json <<'PY' || { echo "ASSERT FAIL: the alert does not name the path and its rule"; cat $D/alerts.json; exit 1; }
import json, sys
hits = [a for a in json.load(open(sys.argv[1])) if a["rule"] == "exe-on-not-root"]
sys.exit(0 if hits and hits[0]["event"].get("exe_on") == "/tmp/emr/plain"
         and hits[0]["event"].get("rules") == ["deny-plain"] else 1)
PY
echo "exe-on-not-root names /tmp/emr/plain and deny-plain"
python3 - $D/alerts.json <<'PY' || { echo "ASSERT FAIL: no medium exe-on-root-gone for the unmounted path"; cat $D/alerts.json; exit 1; }
import json, sys
hits = [a for a in json.load(open(sys.argv[1])) if a["rule"] == "exe-on-root-gone"]
sys.exit(0 if len(hits) == 1 and hits[0]["severity"] == "medium"
         and hits[0]["event"].get("exe_on") == "/tmp/emr/plain"
         and hits[0]["event"].get("rules") == ["deny-plain"] else 1)
PY
echo "unmounted: one medium exe-on-root-gone names /tmp/emr/plain and deny-plain"
expect_criticals $D/alerts.json "exe-on-not-root 1"
echo "exe_on_mount_root: PASS"
