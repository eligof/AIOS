#!/bin/sh
# Runs inside the VM as root. In any other control group a quarantined process
# would run again. Nobody but the daemon moves one there: not its user, not
# root, and not PID 1, which moves a user's own processes for them (systemd's
# AttachProcessesToUnit asks nothing about where they are). Two programs:
#   marker    an ordinary one
#   headless  one that ended its main thread and goes on in another
#             (payloads/headless.c); its number names the main thread, which
#             the kernel leaves behind, in a group of its user's
# Each is frozen, and
#   1. its user, root and PID 1 each try to move it; it stays, and what
#      Sentinel refused is told in critical alerts
#   2. released, it is back in its group, runs, and can be moved
#   3. frozen again, it can be killed
# A process that is not quarantined is moved by all three.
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
mkdir -p $D/rules $D/alerts
cat >$D/rules/qm.toml <<'TOML'
[[rule]]
id       = "freeze-victim"
desc     = "freeze the victims"
on       = "exec"
severity = "high"
action   = "freeze"
match    = { exe = ["/tmp/qm/marker", "/tmp/qm/headless"] }
TOML
printf 'storm_brake = 1000\nlockdown_after = "30s"\n' >$D/sentinel.toml
gcc -O2 -pthread -o $D/headless tests/vm/payloads/headless.c
gcc -O2 -o $D/pid1_inject tests/vm/payloads/pid1_inject.c
cp /usr/bin/sleep $D/marker

fail() { echo "ASSERT FAIL: $1"; [ -z "${2:-}" ] || cat "$2"; exit 1; }
cli() { timeout 20 ./target/debug/sentinel --socket $SOCK "$@"; }
user() { setpriv --reuid=65534 --regid=65534 --clear-groups "$@"; }

./target/debug/sentineld --no-selfguard --config $D/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $SOCK --state $D/state >$D/out 2>$D/err &
DAEMON=$!
wait_ready $D/err

# The user may move processes between these two.
CG=/sys/fs/cgroup
mkdir -p $CG/qm/in $CG/qm/out
chown 65534:65534 $CG/qm/cgroup.procs $CG/qm/in $CG/qm/in/* $CG/qm/out $CG/qm/out/*

# where PID: the control group of what runs of it, one line for all threads.
where() {
    for t in /proc/"$1"/task/*; do
        grep -q "^State:.Z" "$t/status" 2>/dev/null || cat "$t/cgroup"
    done 2>/dev/null | sort -u
}
count() { od -An -tu8 -N8 $D/n | tr -d ' '; }
# runs: whether the headless one counts on.
runs() { n=$(count); sleep 0.2; [ "$(count)" -gt "$n" ]; }

# freeze NAME ARG: the victim NAME is frozen, VICTIM is its pid, Q the path of its
# quarantine and QID that one's id. The daemon is late: a headless one has ended
# its main thread by then.
freeze() {
    head -c 8 /dev/zero >$D/n
    chmod 666 $D/n
    kill -STOP $DAEMON
    sh -c "echo \$\$ >$CG/qm/in/cgroup.procs &&
        exec setpriv --reuid=65534 --regid=65534 --clear-groups $D/$1 $2" &
    VICTIM=$!
    sleep 0.3
    kill -CONT $DAEMON
    i=0
    until QID=$(where $VICTIM | sed -n 's|^0::/aios-sentinel.slice/q-||p') && [ -n "$QID" ]; do
        i=$((i + 1))
        [ "$i" -le 50 ] || fail "$1 is not frozen" $D/err
        sleep 0.1
    done
    Q=/aios-sentinel.slice/q-$QID
}
# pid1_moves PID: PID 1 writes PID into the group out, as systemd's cg_attach
# does; prints what came of it.
pid1_moves() {
    rm -f $D/go $D/inject.out
    printf '%s\n%s\n' $CG/qm/out/cgroup.procs "$1" >$D/go.new
    timeout 30 $D/pid1_inject $D/go $D/inject.out >$D/inject.log 2>&1 &
    injector=$!
    sleep 1
    mv $D/go.new $D/go
    wait $injector || true
    grep -F 'write(' $D/inject.out || fail "PID 1 wrote nothing" $D/inject.log
}
# stays WHO: the victim is where it was, frozen, after WHO tried to move it.
stays() {
    [ "$(where $VICTIM)" = "0::$Q" ] || fail "$NAME: $1 moved it to $(where $VICTIM)" $D/err
    grep -qx "frozen 1" "$CG$Q/cgroup.events" || fail "$NAME: $1: it is not frozen"
    [ "$NAME" = marker ] || ! runs || fail "$NAME: $1: it runs"
    echo "refused: $NAME, $1"
}

for NAME in marker headless; do
    [ $NAME = marker ] && arg=600 || arg=$D/n
    freeze $NAME "$arg"
    [ $NAME = marker ] || grep -q "^State:.Z" "/proc/$VICTIM/status" || fail "it has a main thread"

    # --- 1. Out of the quarantine -----------------------------------------------
    ! user sh -c "echo $VICTIM >$CG/qm/out/cgroup.procs" 2>$D/user || fail "$NAME: its user moved it"
    stays "its user"
    ! sh -c "echo $VICTIM >$CG/qm/out/cgroup.procs" 2>$D/root || fail "$NAME: root moved it"
    assert_contains $D/root "Operation not permitted"
    stays "root"
    pid1_moves "$VICTIM" >$D/pid1
    grep -qF 'EPERM' $D/pid1 || fail "$NAME: PID 1 was not refused" $D/pid1
    stays "PID 1"
    if user kill -9 "$VICTIM" 2>/dev/null; then fail "$NAME: its user killed it"; fi

    # --- 2. Released ------------------------------------------------------------
    cli quarantine release "$QID"
    [ "$(where $VICTIM)" = "0::/qm/in" ] || fail "$NAME: released into $(where $VICTIM)"
    [ $NAME = marker ] || runs || fail "$NAME: it does not run"
    user sh -c "echo $VICTIM >$CG/qm/out/cgroup.procs" || fail "$NAME: its user cannot move it"
    [ "$(where $VICTIM)" = "0::/qm/out" ] || fail "$NAME: moved to $(where $VICTIM)"
    kill -9 "$VICTIM"
    wait $VICTIM 2>/dev/null || true

    # --- 3. Killed --------------------------------------------------------------
    freeze $NAME "$arg"
    cli quarantine kill "$QID"
    i=0
    until [ -z "$(where $VICTIM)" ]; do
        i=$((i + 1))
        [ "$i" -le 50 ] || fail "$NAME: it lives on in $(where $VICTIM)"
        sleep 0.1
    done
    echo "released and killed: $NAME"
done

# --- Another process ------------------------------------------------------------
user sleep 600 &
OTHER=$!
sleep 0.2
sh -c "echo $OTHER >$CG/qm/in/cgroup.procs" || fail "root cannot move another process"
pid1_moves "$OTHER"
[ "$(where $OTHER)" = "0::/qm/out" ] || fail "PID 1 cannot move another process"
user sh -c "echo $OTHER >$CG/qm/in/cgroup.procs" || fail "its user cannot move another process"

cli alerts --json >$D/a.json
# Root and PID 1 for each, and the user for the headless one: the kernel itself
# refuses them only the other.
expect_criticals $D/a.json "self-guard 5" "unguarded-start 1"
# What came before an alert is in there too, further in.
[ "$(grep -c '^      "guard": "quarantine"' $D/a.json)" = 5 ] || fail "not the right alerts" $D/a.json
kill $OTHER
cli verify
echo "quarantine_move: PASS"
