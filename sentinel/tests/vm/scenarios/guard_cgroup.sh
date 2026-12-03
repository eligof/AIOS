#!/bin/sh
# Runs inside the VM as root. S5 §1.5: the daemon's cgroup, laid out as
# production has it (packaging/aios-sentinel: the daemon alone in
# aios-sentinel.service under aios-sentinel-daemon.slice). Root is refused
# every write in the daemon's cgroup -- cgroup.kill (which signals from inside
# the kernel and never reaches task_kill), cgroup.freeze, memory.max,
# pids.max, cgroup.procs (joining it), cgroup.subtree_control, cgroup.type --
# by path or by handle; a child cgroup under it; spawning into it with
# clone3(CLONE_INTO_CGROUP), which opens no cgroup.procs; cgroup.kill and
# cgroup.freeze of the slice above it; moving the daemon, or one of its
# threads, out to another cgroup (whose cgroup.procs is not the daemon's:
# the kernel names the daemon's task to the write); and changing the
# daemon's scheduling -- nice value, policy, CPU affinity, I/O priority
# (plan amendment 12). The slice's other files, a sibling cgroup and other
# processes' moves are untouched. A move to a cgroup v1 hierarchy reaches no
# hook that could refuse it: it is a critical alert (S5 §1.8). On the old
# code the first cgroup.kill took the daemon down.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

# The daemon runs from a fresh tmpfs (the static build, as packaged): on the
# VM's overlayfs the kernel's identity of a file is not the one statx reports
# (S5 §1 spike row f).
D=/tmp/gcg
mkdir -p $D
mount -t tmpfs tmpfs $D
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts $D/bin $D/v1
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
"$CC" -o $D/handle_open tests/vm/payloads/handle_open.c
"$CC" -o $D/clone_into tests/vm/payloads/clone_into.c
BIN=$D/bin/sentineld
strip --strip-debug -o $BIN ./target/x86_64-unknown-linux-gnu/debug/sentineld

# Production's layout, with the controllers a unit's limits use, a sibling
# under the slice and a cgroup elsewhere.
CG=/sys/fs/cgroup
SLICE=$CG/aios-sentinel-daemon.slice
SVC=$SLICE/aios-sentinel.service
for c in cpu memory pids io; do echo "+$c" >$CG/cgroup.subtree_control; done
mkdir -p $SVC $SLICE/sibling.scope $CG/elsewhere.slice
for c in memory pids; do echo "+$c" >$SLICE/cgroup.subtree_control; done
for f in cgroup.kill cgroup.freeze memory.max pids.max; do
    [ -e $SVC/$f ] || { echo "ASSERT FAIL: $SVC/$f is missing"; exit 1; }
done

sh -c "echo \$\$ >$SVC/cgroup.procs && exec $BIN --config /nonexistent/sentinel.toml \
    --rules $D/rules --alerts $D/alerts --socket $D/sock --state $D/state" >$D/stdout 2>$D/err &
DAEMON=$!
i=0
until grep -qF "sentineld: ready" $D/err 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: never became ready"; cat $D/err; exit 1; }
    sleep 0.2
done
cat $D/err
REL=/aios-sentinel-daemon.slice/aios-sentinel.service
grep -qx "0::$REL" /proc/$DAEMON/cgroup || {
    echo "ASSERT FAIL: the daemon is not in $REL"; cat /proc/$DAEMON/cgroup; exit 1; }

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
# A payload that prints "ok" or "errno=N": want that output.
payload() {
    want=$1
    desc=$2
    shift 2
    out=$(timeout 5 "$@" 2>&1) || true
    [ "$out" = "$want" ] || { echo "ASSERT FAIL: $desc: got '$out', want '$want'"; exit 1; }
    case $want in
        ok) echo "allowed: $desc" ;;
        *) echo "denied: $desc" ;;
    esac
}

# (a) Every write in the daemon's cgroup, by path or by handle, and spawning
#     into it.
eperm "cgroup.kill of the daemon's cgroup" sh -c "echo 1 > $SVC/cgroup.kill"
eperm "cgroup.freeze of the daemon's cgroup" sh -c "echo 1 > $SVC/cgroup.freeze"
eperm "memory.max of the daemon's cgroup" sh -c "echo 10M > $SVC/memory.max"
eperm "pids.max of the daemon's cgroup" sh -c "echo 1 > $SVC/pids.max"
eperm "joining the daemon's cgroup (cgroup.procs)" sh -c "echo \$\$ > $SVC/cgroup.procs"
eperm "cgroup.subtree_control of the daemon's cgroup" sh -c "echo +pids > $SVC/cgroup.subtree_control"
eperm "cgroup.type of the daemon's cgroup" sh -c "echo threaded > $SVC/cgroup.type"
payload errno=1 "open_by_handle_at of the daemon's memory.max for writing" \
    $D/handle_open $SVC/memory.max $CG
payload errno=1 "clone3(CLONE_INTO_CGROUP) into the daemon's cgroup" $D/clone_into $SVC
allowed "reading the daemon's cgroup" cat $SVC/cgroup.procs $SVC/memory.max $SVC/cgroup.events

# (b) The slice above it: only cgroup.kill and cgroup.freeze.
eperm "cgroup.kill of the daemon's slice" sh -c "echo 1 > $SLICE/cgroup.kill"
eperm "cgroup.freeze of the daemon's slice" sh -c "echo 1 > $SLICE/cgroup.freeze"
payload errno=1 "open_by_handle_at of the slice's cgroup.kill for writing" \
    $D/handle_open $SLICE/cgroup.kill $CG
allowed "another file of the slice" sh -c "echo +io > $SLICE/cgroup.subtree_control"
allowed "freezing a sibling" sh -c "echo 1 > $SLICE/sibling.scope/cgroup.freeze"
allowed "thawing the sibling" sh -c "echo 0 > $SLICE/sibling.scope/cgroup.freeze"

# (c) Moving the daemon out: the destination's cgroup.procs is nobody's, so
#     the write itself is judged, by the task the kernel resolves it to. A
#     thread moves only within its threaded domain, which would be a
#     threaded cgroup under the daemon's; no child cgroup is made there
#     (clone3(CLONE_INTO_CGROUP) into one would charge the daemon's limits).
eperm "moving the daemon to another cgroup" sh -c "echo $DAEMON > $CG/elsewhere.slice/cgroup.procs"
eperm "moving the daemon to the root cgroup" sh -c "echo $DAEMON > $CG/cgroup.procs"
TID=
for t in "/proc/$DAEMON/task"/*; do
    t=${t##*/}
    [ "$t" = "$DAEMON" ] || { TID=$t; break; }
done
[ -n "$TID" ] || { echo "ASSERT FAIL: the daemon has no second thread"; exit 1; }
eperm "moving a daemon thread to another cgroup" sh -c "echo $TID > $CG/elsewhere.slice/cgroup.threads"
eperm "a child cgroup under the daemon's" mkdir $SVC/t
[ ! -e $SVC/t ] || { echo "ASSERT FAIL: $SVC/t was made"; exit 1; }
sleep 600 &
OTHER=$!
allowed "moving another process to the sibling" sh -c "echo $OTHER > $SLICE/sibling.scope/cgroup.procs"
allowed "moving it elsewhere" sh -c "echo $OTHER > $CG/elsewhere.slice/cgroup.procs"
payload ok "clone3(CLONE_INTO_CGROUP) into another cgroup" $D/clone_into $CG/elsewhere.slice

# (d) The daemon's scheduling (plan amendment 12).
eperm "renice of the daemon" renice -n 10 -p $DAEMON
eperm "SCHED_IDLE for the daemon" chrt -i -p 0 $DAEMON
eperm "pinning the daemon to one CPU" taskset -p 1 $DAEMON
eperm "the idle I/O class for the daemon" ionice -c 3 -p $DAEMON
allowed "renice of another process" renice -n 10 -p $OTHER
allowed "SCHED_IDLE for another process" chrt -i -p 0 $OTHER
kill $OTHER

grep -E "^sentineld: cgroup guard: $REL \([1-9][0-9]* files\) and 2 parents$" $D/err || {
    echo "ASSERT FAIL: no cgroup guard line"; exit 1; }
test -d "/proc/$DAEMON" || { echo "ASSERT FAIL: the daemon died"; cat $D/err; exit 1; }
grep -qx "0::$REL" /proc/$DAEMON/cgroup || {
    echo "ASSERT FAIL: the daemon moved"; cat /proc/$DAEMON/cgroup; exit 1; }
grep -qx "frozen 0" $SVC/cgroup.events || { echo "ASSERT FAIL: the daemon's cgroup is frozen"; exit 1; }
grep -qx "frozen 0" $SLICE/cgroup.events || { echo "ASSERT FAIL: the slice is frozen"; exit 1; }
[ "$(cat $SVC/memory.max)" = max ] || { echo "ASSERT FAIL: memory.max is $(cat $SVC/memory.max)"; exit 1; }
[ "$(cat $SVC/pids.max)" = max ] || { echo "ASSERT FAIL: pids.max is $(cat $SVC/pids.max)"; exit 1; }
[ "$(awk '{print $19}' /proc/$DAEMON/stat)" = 0 ] || { echo "ASSERT FAIL: the daemon was reniced"; exit 1; }
[ "$(cat $D/state)" = "ok" ] || { echo "ASSERT FAIL: state is $(cat $D/state)"; exit 1; }

# (e) A cgroup v1 hierarchy: its writes pass no LSM hook, so the move is not
#     refused -- but it is a critical alert. (A v1 freezer would stop the
#     daemon; the heartbeat lockdown answers that, S5 §1.8.)
mount -t cgroup -o freezer none $D/v1
mkdir $D/v1/x
allowed "moving the daemon to a cgroup v1 freezer hierarchy (reported)" \
    sh -c "echo $DAEMON > $D/v1/x/cgroup.procs"

sleep 1
$CLI alerts --json >$D/alerts.json 2>&1 || { echo "ASSERT FAIL: alerts failed"; cat $D/alerts.json; exit 1; }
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
want = {("cgroup", "denied"): 16, ("sched", "denied"): 4, ("cgroup-v1", "alerted"): 1}
if seen != want or critical != 21:
    print("ASSERT FAIL: want", want, "and 21 critical")
    sys.exit(1)
PY
test -d "/proc/$DAEMON" || { echo "ASSERT FAIL: the daemon died"; cat $D/err; exit 1; }
# The daemon stays up: the self-guard refuses our signals; VM teardown reaps it.
echo "guard_cgroup: PASS"
