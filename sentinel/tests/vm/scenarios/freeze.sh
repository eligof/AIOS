#!/bin/sh
# A freeze rule really freezes: the cgroup exists, is frozen, is quarantined,
# and `release` puts the process back (spec 6).
#
# The rule is keyed on `exe`, which also makes this the regression test for
# the exec path coming from the kernel: user rules run on the exec-commit
# record (S5 §3.2), whose path is bprm->filename, resolved in the process's
# context. Resolving it from the table matched every exec against the
# forking shell.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

mkdir -p /tmp/fz/rules /tmp/fz/alerts
cat > /tmp/fz/rules/freeze.toml <<'RULES'
[[rule]]
id       = "freeze-marker"
desc     = "Freeze anything exec'ing the marker binary"
on       = "exec"
severity = "high"
action   = "freeze"
match    = { exe = ["/tmp/marker"] }
RULES

cp /bin/sleep /tmp/marker

./target/debug/sentineld \
    --config /nonexistent/sentinel.toml \
    --rules /tmp/fz/rules \
    --alerts /tmp/fz/alerts \
    --socket /tmp/fz/sock \
    --state /tmp/fz/state \
    >/tmp/fz/out 2>/tmp/fz/err &
DAEMON=$!
wait_ready /tmp/fz/err
grep -qF "sentineld: ready" /tmp/fz/err || { echo "ASSERT FAIL: not ready"; cat /tmp/fz/err; exit 1; }

# The victim is a user's, in a cgroup of its own (code scanning alert #113).
ORIGIN=/sys/fs/cgroup/fz-origin
mkdir "$ORIGIN"
sh -c "echo \$\$ >$ORIGIN/cgroup.procs && exec setpriv --reuid=65534 --regid=65534 --clear-groups /tmp/marker 60" &
VICTIM=$!
sleep 3

./target/debug/sentinel --socket /tmp/fz/sock quarantine list >/tmp/fz/q 2>&1
cat /tmp/fz/q
grep -qF "root pid" /tmp/fz/q || {
    echo "ASSERT FAIL: nothing quarantined"
    cat /tmp/fz/err
    # Whether the rule matched at all, and what exe the exec resolved to.
    ./target/debug/sentinel --socket /tmp/fz/sock alerts --json || true
    exit 1
}
QID=$(awk '{print $1; exit}' /tmp/fz/q)
echo "quarantine $QID"

# The alert must name the program that was executed, not the shell that
# forked it.
./target/debug/sentinel --socket /tmp/fz/sock show "$QID" >/tmp/fz/show 2>&1
assert_contains /tmp/fz/show '"exe": "/tmp/marker"'

CG="/sys/fs/cgroup/aios-sentinel.slice/q-$QID"
[ -d "$CG" ] || { echo "ASSERT FAIL: $CG missing"; exit 1; }
grep -q 1 "$CG/cgroup.freeze" || { echo "ASSERT FAIL: cgroup not frozen"; exit 1; }
grep -qw "$VICTIM" "$CG/cgroup.procs" || { echo "ASSERT FAIL: victim not in the cgroup"; cat "$CG/cgroup.procs"; exit 1; }

# Its own user cannot end it while it is quarantined, which would free its pid.
if setpriv --reuid=65534 --regid=65534 --clear-groups sh -c "kill -9 $VICTIM" 2>/tmp/fz/kill; then
    echo "ASSERT FAIL: uid 65534 signalled its quarantined process"; exit 1
fi
grep -qw "$VICTIM" "$CG/cgroup.procs" || { echo "ASSERT FAIL: the victim died"; exit 1; }

# With its origin gone, a release changes nothing: still frozen, still held.
rmdir "$ORIGIN"
if ./target/debug/sentinel --socket /tmp/fz/sock quarantine release "$QID" >/tmp/fz/rel0 2>&1; then
    echo "ASSERT FAIL: released into a cgroup that is gone"; exit 1
fi
assert_contains /tmp/fz/rel0 "is gone"
grep -q 1 "$CG/cgroup.freeze" || { echo "ASSERT FAIL: a failed release thawed it"; exit 1; }
grep -qw "$VICTIM" "$CG/cgroup.procs" || { echo "ASSERT FAIL: a failed release moved it"; exit 1; }
mkdir "$ORIGIN"

./target/debug/sentinel --socket /tmp/fz/sock quarantine release "$QID" >/tmp/fz/rel 2>&1 || {
    echo "ASSERT FAIL: release failed"; cat /tmp/fz/rel; exit 1; }
assert_contains /tmp/fz/rel "released"
[ -d "$CG" ] && { echo "ASSERT FAIL: cgroup survived the release"; exit 1; }

grep -qw "$VICTIM" "$ORIGIN/cgroup.procs" || { echo "ASSERT FAIL: not back in its origin"; exit 1; }
grep -q "frozen 0" "$ORIGIN/cgroup.events" || { echo "ASSERT FAIL: still frozen"; exit 1; }
# Released, it takes its user's signals again.
setpriv --reuid=65534 --regid=65534 --clear-groups sh -c "kill -9 $VICTIM" || {
    echo "ASSERT FAIL: a released process cannot be signalled"; exit 1; }
kill -TERM "$DAEMON" 2>/dev/null || true
echo "freeze: PASS"
