#!/bin/sh
# Runs inside the VM as root. S5 §4 gauntlet, P1: after the daemon dies,
# systemd must be able to start it again. Its marks stay in the pinned maps
# with the guard on, and systemd 262 starts a unit by posix-spawning
# systemd-executor from PID 1, which then writes its own pid to the unit's
# cgroup.procs (cg_attach): the guard refused that write, and every restart
# failed with status 219/CGROUP until a reboot. Now a direct child of PID 1
# running systemd-executor (by FileId; here a stand-in named with
# --executor-exe, made PID 1's child by orphaning it) may attach itself to
# the daemon's unit's own cgroup.procs -- while no daemon beats. Everything
# else stays refused: the same attach while the daemon lives, from a process
# that is not PID 1's child, from another executable, to another file of
# the cgroup, cgroup.kill, or another cgroup of the slice. VM layout as
# guard_cgroup's (the slice in vm.slice).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

# The daemon and the stand-ins run from a fresh tmpfs: on the VM's overlayfs
# the kernel's identity of a file is not the one statx reports (S5 §1 spike
# row f).
D=/tmp/gcr
mkdir -p $D
mount -t tmpfs tmpfs $D
mkdir -p $D/rules $D/alerts $D/bin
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
"$CC" -o $D/bin/executor tests/vm/payloads/spawn_attach.c
cp $D/bin/executor $D/bin/impostor
BIN=$D/bin/sentineld
strip --strip-debug -o $BIN ./target/x86_64-unknown-linux-gnu/debug/sentineld

CG=/sys/fs/cgroup
VM=$CG/vm.slice
SLICE=$VM/aios_sentinel.slice
SVC=$SLICE/aios-sentinel.service
OTHER=$SLICE/other.service
for c in memory pids; do echo "+$c" >$CG/cgroup.subtree_control; done
mkdir -p $SVC $OTHER
for c in memory pids; do echo "+$c" >$VM/cgroup.subtree_control; done
for c in memory pids; do echo "+$c" >$SLICE/cgroup.subtree_control; done

sh -c "echo \$\$ >$SVC/cgroup.procs && exec $BIN --config /nonexistent/sentinel.toml \
    --rules $D/rules --alerts $D/alerts --socket $D/sock --state $D/state \
    --executor-exe $D/bin/executor --test-crash-on $D/crash" >$D/stdout 2>$D/err &
DAEMON=$!
wait_ready $D/err
grep -qx "0::/vm.slice/aios_sentinel.slice/aios-sentinel.service" /proc/$DAEMON/cgroup || {
    echo "ASSERT FAIL: the daemon is not in its unit's cgroup"; cat /proc/$DAEMON/cgroup; exit 1; }

# attach WANT DESC BIN FILE [orphan]: what BIN printed for FILE, as PID 1's
# child when "orphan" (the subshell exits, so PID 1 adopts it).
n=0
attach() {
    want=$1
    desc=$2
    shift 2
    n=$((n + 1))
    out=$D/attach.$n
    if [ "${3:-}" = orphan ]; then
        # Not under timeout, which PID 1 would adopt instead: the payload
        # bounds its own wait.
        ("$@" >$out 2>&1 &)
    else
        timeout 10 "$@" >$out 2>&1 || true
    fi
    i=0
    until [ -s $out ]; do
        i=$((i + 1))
        [ "$i" -le 100 ] || { echo "ASSERT FAIL: $desc: no answer"; exit 1; }
        sleep 0.1
    done
    got=$(cat $out)
    [ "$got" = "$want" ] || { echo "ASSERT FAIL: $desc: got '$got', want '$want'"; exit 1; }
    echo "$desc: $got"
}

attach "errno=1" "while the daemon beats: the executor's attach to its unit" \
    $D/bin/executor $SVC/cgroup.procs orphan

# A crash, with the guard on: the pins, the marks and CONFIG stay.
touch $D/crash
wait "$DAEMON" 2>/dev/null || true
[ -e /sys/fs/bpf/aios-sentinel/maps/CONFIG ] || { echo "ASSERT FAIL: the pins went with the daemon"; exit 1; }
# The heartbeat goes stale: no daemon beats 750 ms after the last beat.
sleep 1
echo "the daemon crashed; its marks and the guard stay"

attach "ok" "after the crash: the executor attaches itself to the unit's cgroup" \
    $D/bin/executor $SVC/cgroup.procs orphan
attach "errno=1" "after the crash: the same, not PID 1's child" \
    $D/bin/executor $SVC/cgroup.procs
attach "errno=1" "after the crash: another executable, PID 1's child" \
    $D/bin/impostor $SVC/cgroup.procs orphan
attach "errno=1" "after the crash: the executor, to the unit's memory.max" \
    $D/bin/executor $SVC/memory.max orphan
attach "errno=1" "after the crash: the executor, to the unit's cgroup.kill" \
    $D/bin/executor $SVC/cgroup.kill orphan
attach "errno=1" "after the crash: the executor, to another cgroup of the slice" \
    $D/bin/executor $OTHER/cgroup.procs orphan
echo "guard_cgroup_restart: PASS"
