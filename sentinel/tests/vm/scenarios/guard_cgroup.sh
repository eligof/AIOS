#!/bin/sh
# Runs inside the VM as root. S5 §1.5: the daemon's cgroup, with production's
# names (packaging/aios-sentinel: the daemon alone in aios-sentinel.service
# under aios_sentinel.slice, which has no dash, so systemd puts no implicit
# parent slice above it); here the slice sits in vm.slice, standing in for
# the root slice's place so the rule for higher parents runs too (the root
# cgroup has no cgroup.kill or cgroup.freeze). Root is refused every write
# in the daemon's cgroup -- cgroup.kill (which signals from inside the kernel
# and never reaches task_kill), cgroup.freeze, memory.max, pids.max,
# cgroup.procs (joining it), cgroup.subtree_control, cgroup.type -- by path
# or by handle; a child cgroup under it; spawning into it with
# clone3(CLONE_INTO_CGROUP), which opens no cgroup.procs. The slice, the
# daemon's own, is guarded whole: its limits (memory.max, cpu.max, pids.max,
# io.max) are the daemon's. Above it only cgroup.kill and cgroup.freeze are
# refused. Moving the daemon, or one of its threads, out to another cgroup is
# refused -- the destination's cgroup.procs is nobody's: the kernel names the
# daemon's task to the write -- to PID 1 too (driven through ptrace, as
# AttachProcessesToUnit would drive it); an unprivileged writer's move, which
# DAC refuses first, leaves nothing behind that refuses its next mkdir. So is
# changing its scheduling -- nice value, policy, CPU affinity, I/O priority
# (plan amendment 12), autogroup nice, timer slack. No cgroup v1 hierarchy
# can be mounted, by mount(2) or fsconfig(2), in any mount namespace; cgroup2
# mounts can. A move to a v1 hierarchy mounted before the guard was up
# reaches no hook that could refuse it: it is a critical alert (S5 §1.8). The
# parent's other files, a sibling of the slice and other processes' moves
# are untouched. PID 1's cgroup.kill/cgroup.freeze rule (only as
# systemd-shutdown) is unit-tested: virtme's init does not write cgroups. On
# the old code the first cgroup.kill took the daemon down.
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
mkdir -p $D/rules $D/alerts $D/bin $D/v1 $D/v1b $D/cg2a $D/cg2b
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
"$CC" -o $D/pid1_inject tests/vm/payloads/pid1_inject.c
BIN=$D/bin/sentineld
strip --strip-debug -o $BIN ./target/x86_64-unknown-linux-gnu/debug/sentineld

# Production's names, with the controllers a unit's limits use, a parent
# above the slice with a sibling in it, and a cgroup elsewhere.
CG=/sys/fs/cgroup
VM=$CG/vm.slice
SLICE=$VM/aios_sentinel.slice
SVC=$SLICE/aios-sentinel.service
for c in cpu memory pids io; do echo "+$c" >$CG/cgroup.subtree_control; done
mkdir -p $SVC $VM/sibling.scope $CG/elsewhere.slice $CG/user.slice
# A cgroup delegated to an unprivileged user, and a directory it can write.
chown -R 65534:65534 $CG/user.slice
mkdir -p $D/pub
chmod 777 $D/pub
for c in cpu memory pids io; do echo "+$c" >$VM/cgroup.subtree_control; done
for c in memory pids; do echo "+$c" >$SLICE/cgroup.subtree_control; done
for f in $SVC/cgroup.kill $SVC/cgroup.freeze $SVC/memory.max $SVC/pids.max $SLICE/memory.max \
    $SLICE/cpu.max $SLICE/pids.max $SLICE/io.max $VM/cgroup.kill $VM/memory.max; do
    [ -e "$f" ] || { echo "ASSERT FAIL: $f is missing"; exit 1; }
done
# A cgroup v1 freezer mounted before Sentinel starts (none is, on AIOS): once
# the guard is up no other can be.
mount -t cgroup -o freezer none $D/v1
# PID 1 seized before the guard is up: an attach is judged only when made.
$D/pid1_inject $D/go $D/inject.out &
INJECT=$!
i=0
until grep -qx "seized pid 1" $D/inject.out 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: PID 1 not seized"; cat $D/inject.out; exit 1; }
    sleep 0.1
done

sh -c "echo \$\$ >$SVC/cgroup.procs && exec $BIN --config /nonexistent/sentinel.toml \
    --rules $D/rules --alerts $D/alerts --socket $D/sock --state $D/state" >$D/stdout 2>$D/err &
DAEMON=$!
wait_ready $D/err
cat $D/err
REL=/vm.slice/aios_sentinel.slice/aios-sentinel.service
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

# (a) Every write in the daemon's cgroup, by path or by handle, a child
#     cgroup under it, and spawning into it.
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
eperm "a child cgroup under the daemon's" mkdir $SVC/t
[ ! -e $SVC/t ] || { echo "ASSERT FAIL: $SVC/t was made"; exit 1; }
allowed "reading the daemon's cgroup" cat $SVC/cgroup.procs $SVC/memory.max $SVC/cgroup.events

# (b) The daemon's own slice, guarded whole.
eperm "cgroup.kill of the daemon's slice" sh -c "echo 1 > $SLICE/cgroup.kill"
eperm "cgroup.freeze of the daemon's slice" sh -c "echo 1 > $SLICE/cgroup.freeze"
eperm "memory.max of the daemon's slice" sh -c "echo 10M > $SLICE/memory.max"
eperm "cpu.max of the daemon's slice" sh -c "echo '1000 100000' > $SLICE/cpu.max"
eperm "pids.max of the daemon's slice" sh -c "echo 1 > $SLICE/pids.max"
eperm "io.max of the daemon's slice" sh -c "echo '1:3 rbps=1' > $SLICE/io.max"
eperm "cgroup.subtree_control of the daemon's slice" sh -c "echo -pids > $SLICE/cgroup.subtree_control"
payload errno=1 "open_by_handle_at of the slice's cgroup.kill for writing" \
    $D/handle_open $SLICE/cgroup.kill $CG
eperm "another cgroup in the daemon's slice" mkdir $SLICE/other.scope
payload errno=1 "clone3(CLONE_INTO_CGROUP) into the daemon's slice" $D/clone_into $SLICE

# (c) A parent above the slice: only cgroup.kill and cgroup.freeze.
eperm "cgroup.kill of the slice's parent" sh -c "echo 1 > $VM/cgroup.kill"
eperm "cgroup.freeze of the slice's parent" sh -c "echo 1 > $VM/cgroup.freeze"
payload errno=1 "open_by_handle_at of the parent's cgroup.kill for writing" \
    $D/handle_open $VM/cgroup.kill $CG
allowed "a limit of the slice's parent" sh -c "echo max > $VM/memory.max"
allowed "another file of the slice's parent" sh -c "echo +pids > $VM/cgroup.subtree_control"
allowed "freezing a sibling of the slice" sh -c "echo 1 > $VM/sibling.scope/cgroup.freeze"
allowed "thawing the sibling" sh -c "echo 0 > $VM/sibling.scope/cgroup.freeze"

# (d) Moving the daemon out: the destination's cgroup.procs is nobody's, so
#     the write itself is judged, by the task the kernel resolves it to. A
#     thread moves only within its threaded domain, which would be a
#     threaded cgroup under the daemon's, and no child cgroup is made there.
eperm "moving the daemon to another cgroup" sh -c "echo $DAEMON > $CG/elsewhere.slice/cgroup.procs"
eperm "moving the daemon to the root cgroup" sh -c "echo $DAEMON > $CG/cgroup.procs"
TID=
for t in "/proc/$DAEMON/task"/*; do
    t=${t##*/}
    [ "$t" = "$DAEMON" ] || { TID=$t; break; }
done
[ -n "$TID" ] || { echo "ASSERT FAIL: the daemon has no second thread"; exit 1; }
eperm "moving a daemon thread to another cgroup" sh -c "echo $TID > $CG/elsewhere.slice/cgroup.threads"
# PID 1 as the deputy: systemd's cg_attach for AttachProcessesToUnit.
printf '%s\n%s\n' $CG/elsewhere.slice/cgroup.procs "$DAEMON" >$D/go.new
mv $D/go.new $D/go
wait $INJECT || true
cat $D/inject.out
grep -qxF "pid1 write(\"$DAEMON\") = -1 (EPERM)" $D/inject.out || {
    echo "ASSERT FAIL: PID 1's move of the daemon was not refused with EPERM"; exit 1; }
echo "denied: PID 1 moving the daemon to another cgroup"
# An unprivileged writer: DAC refuses the move before the guard sees it, and
# the same thread's next mkdir is its own business (no false refusal).
out=$(setpriv --reuid=65534 --regid=65534 --clear-groups python3 -c "
import os
fd = os.open('$CG/user.slice/cgroup.procs', os.O_WRONLY)
try:
    os.write(fd, b'$DAEMON\n')
    print('moved')
except OSError as e:
    print('write errno=%d' % e.errno)
os.mkdir('$D/pub/after')
print('mkdir ok')
" 2>&1) || true
[ "$out" = "$(printf 'write errno=13\nmkdir ok')" ] || {
    echo "ASSERT FAIL: an unprivileged move and mkdir: $out"; exit 1; }
echo "allowed: an unprivileged writer's mkdir after its move of the daemon (EACCES)"
# In a session of its own, so its autogroup is not the daemon's (here the
# daemon shares this shell's session; systemd gives a service its own).
setsid sleep 600 &
OTHER=$!
allowed "moving another process to the sibling" sh -c "echo $OTHER > $VM/sibling.scope/cgroup.procs"
allowed "moving it elsewhere" sh -c "echo $OTHER > $CG/elsewhere.slice/cgroup.procs"
payload ok "clone3(CLONE_INTO_CGROUP) into another cgroup" $D/clone_into $CG/elsewhere.slice

# (e) The daemon's scheduling (plan amendment 12).
eperm "renice of the daemon" renice -n 10 -p $DAEMON
eperm "SCHED_IDLE for the daemon" chrt -i -p 0 $DAEMON
eperm "pinning the daemon to one CPU" taskset -p 1 $DAEMON
eperm "the idle I/O class for the daemon" ionice -c 3 -p $DAEMON
allowed "renice of another process" renice -n 10 -p $OTHER
allowed "SCHED_IDLE for another process" chrt -i -p 0 $OTHER
[ -e /proc/$DAEMON/autogroup ] || { echo "ASSERT FAIL: no autogroup (CONFIG_SCHED_AUTOGROUP)"; exit 1; }
eperm "the daemon's autogroup nice" sh -c "echo 19 > /proc/$DAEMON/autogroup"
eperm "the daemon's timer slack" sh -c "echo 100000000 > /proc/$DAEMON/timerslack_ns"
allowed "another process's autogroup nice" sh -c "echo 19 > /proc/$OTHER/autogroup"
kill $OTHER

# (f) No cgroup v1 hierarchy is mounted while the guard is up -- a new one
#     or the one mounted before it, by either mount API, in any namespace
#     (a private one still sees the daemon's pid) -- and cgroup2 still is.
M=tests/vm/payloads/mount_ops.py
payload errno=1 "mount(2) of a cgroup v1 freezer" python3 $M fs-old cgroup freezer $D/v1b
payload errno=1 "fsconfig(2) of a cgroup v1 freezer" python3 $M fs-new cgroup freezer $D/v1b
payload errno=1 "mount(2) of a cgroup v1 net_cls in a new mount namespace" \
    unshare -m --propagation private python3 $M fs-old cgroup net_cls $D/v1b
payload ok "mount(2) of cgroup2" python3 $M fs-old cgroup2 "" $D/cg2a
payload ok "fsconfig(2) of cgroup2" python3 $M fs-new cgroup2 - $D/cg2b
umount $D/cg2a $D/cg2b

grep -E "^sentineld: cgroup guard: $REL \([1-9][0-9]* files\) and 3 parents, $SLICE guarded whole$" $D/err || {
    echo "ASSERT FAIL: no cgroup guard line"; exit 1; }
test -d "/proc/$DAEMON" || { echo "ASSERT FAIL: the daemon died"; cat $D/err; exit 1; }
grep -qx "0::$REL" /proc/$DAEMON/cgroup || {
    echo "ASSERT FAIL: the daemon moved"; cat /proc/$DAEMON/cgroup; exit 1; }
for c in $SVC $SLICE $VM; do
    grep -qx "frozen 0" "$c/cgroup.events" || { echo "ASSERT FAIL: $c is frozen"; exit 1; }
done
for f in $SVC/memory.max $SVC/pids.max $SLICE/memory.max $SLICE/pids.max; do
    [ "$(cat "$f")" = max ] || { echo "ASSERT FAIL: $f is $(cat "$f")"; exit 1; }
done
[ "$(cut -d' ' -f1 $SLICE/cpu.max)" = max ] || { echo "ASSERT FAIL: the slice's cpu.max changed"; exit 1; }
[ "$(awk '{print $19}' /proc/$DAEMON/stat)" = 0 ] || { echo "ASSERT FAIL: the daemon was reniced"; exit 1; }
grep -q " nice 0$" /proc/$DAEMON/autogroup || { echo "ASSERT FAIL: $(cat /proc/$DAEMON/autogroup)"; exit 1; }
[ "$(cat $D/state)" = "ok" ] || { echo "ASSERT FAIL: state is $(cat $D/state)"; exit 1; }

# (g) The v1 freezer mounted before the guard was up: its writes pass no LSM
#     hook, so the move is not refused -- but it is a critical alert. (A
#     frozen v1 cgroup would stop the daemon; the heartbeat lockdown answers
#     that, S5 §1.8.)
mkdir $D/v1/x
allowed "moving the daemon to a cgroup v1 freezer mounted before the guard (reported)" \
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
want = {
    ("cgroup", "denied"): 27,
    ("sched", "denied"): 6,
    ("cgroup-v1-mount", "denied"): 3,
    ("cgroup-v1", "alerted"): 1,
}
if seen != want or critical != 37:
    print("ASSERT FAIL: want", want, "and 37 critical")
    sys.exit(1)
PY
test -d "/proc/$DAEMON" || { echo "ASSERT FAIL: the daemon died"; cat $D/err; exit 1; }
# The daemon stays up: the self-guard refuses our signals; VM teardown reaps it.
echo "guard_cgroup: PASS"
