#!/bin/sh
# Runs inside the VM as root. In any other control group a quarantined process
# would run again. Its user may not move it there, but PID 1 moves a user's
# own processes for them: systemd's AttachProcessesToUnit asks nothing about
# where they are. So nobody but the daemon moves one:
#   1. its user, root and PID 1 each try to; it stays, frozen, and what
#      Sentinel refused is told in critical alerts
#   2. root and PID 1 do move a process that is not quarantined
#   3. and the first one, once it is released
# The self-guard is off: this protects the quarantine, not the daemon.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/qm
SOCK=$D/sock
CG=/sys/fs/cgroup
mkdir -p $D/rules $D/alerts $CG/qm-origin $CG/qm-out
cat >$D/rules/qm.toml <<'TOML'
[[rule]]
id       = "freeze-marker"
desc     = "freeze the marker"
on       = "exec"
severity = "high"
action   = "freeze"
match    = { exe = ["/tmp/qm/marker"] }
TOML
printf 'lockdown_after = "30s"\n' >$D/sentinel.toml
cp /usr/bin/sleep $D/marker
gcc -O2 -o $D/pid1_inject tests/vm/payloads/pid1_inject.c

fail() { echo "ASSERT FAIL: $1"; [ -z "${2:-}" ] || cat "$2"; exit 1; }
cli() { timeout 20 ./target/debug/sentinel --socket $SOCK "$@"; }
user() { setpriv --reuid=65534 --regid=65534 --clear-groups "$@"; }

./target/debug/sentineld --no-selfguard --config $D/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $SOCK --state $D/state >$D/out 2>$D/err &
wait_ready $D/err

sh -c "echo \$\$ >$CG/qm-origin/cgroup.procs &&
    exec setpriv --reuid=65534 --regid=65534 --clear-groups $D/marker 600" &
VICTIM=$!
i=0
until QID=$(sed -n 's|^0::/aios-sentinel.slice/q-||p' /proc/$VICTIM/cgroup) && [ -n "$QID" ]; do
    i=$((i + 1))
    [ "$i" -le 50 ] || fail "the marker is not frozen" $D/err
    sleep 0.1
done
Q=/aios-sentinel.slice/q-$QID

# pid1_moves PID: PID 1 writes PID into qm-out, as systemd's cg_attach does;
# prints what came of it.
pid1_moves() {
    rm -f $D/go $D/inject.out
    printf '%s\n%s\n' $CG/qm-out/cgroup.procs "$1" >$D/go.new
    timeout 30 $D/pid1_inject $D/go $D/inject.out >$D/inject.log 2>&1 &
    injector=$!
    sleep 1
    mv $D/go.new $D/go
    wait $injector || true
    grep -F 'write(' $D/inject.out || fail "PID 1 wrote nothing" $D/inject.log
}
# stays WHO: the victim is where it was, frozen.
stays() {
    [ "$(cat /proc/$VICTIM/cgroup)" = "0::$Q" ] ||
        fail "$1 moved it to $(cat /proc/$VICTIM/cgroup)" $D/err
    grep -qx "frozen 1" "$CG$Q/cgroup.events" || fail "$1: it is not frozen"
    echo "refused: $1"
}

# --- 1. Out of the quarantine ---------------------------------------------------
chown 65534:65534 $CG/qm-out $CG/qm-out/cgroup.procs
! user sh -c "echo $VICTIM >$CG/qm-out/cgroup.procs" 2>$D/user || fail "its user moved it"
stays "its user"
! sh -c "echo $VICTIM >$CG/qm-out/cgroup.procs" 2>$D/root || fail "root moved it"
assert_contains $D/root "Operation not permitted"
stays "root"
pid1_moves "$VICTIM" >$D/pid1
grep -qF 'EPERM' $D/pid1 || fail "PID 1 was not refused" $D/pid1
stays "PID 1"

# --- 2. Another process ---------------------------------------------------------
user sleep 600 &
OTHER=$!
sleep 0.2
sh -c "echo $OTHER >$CG/qm-origin/cgroup.procs" || fail "root cannot move another process"
pid1_moves "$OTHER"
[ "$(cat /proc/$OTHER/cgroup)" = "0::/qm-out" ] || fail "PID 1 cannot move another process"

# --- 3. Released ----------------------------------------------------------------
cli quarantine release "$QID"
[ "$(cat /proc/$VICTIM/cgroup)" = "0::/qm-origin" ] || fail "not back in its origin"
sh -c "echo $VICTIM >$CG/qm-out/cgroup.procs" || fail "a released process cannot be moved"

cli alerts --json >$D/a.json
expect_criticals $D/a.json "self-guard 2" "unguarded-start 1"
# What came before an alert is in there too, further in.
[ "$(grep -c '^      "guard": "quarantine"' $D/a.json)" = 2 ] || fail "not the right alerts" $D/a.json
kill $OTHER
cli verify
echo "quarantine_move: PASS"
