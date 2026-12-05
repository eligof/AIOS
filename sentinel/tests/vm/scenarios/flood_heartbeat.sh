#!/bin/sh
# Runs inside the VM as root. S5 §2.6: a flood delays nothing that matters.
# The heartbeat writes through its own handle and takes no daemon lock, and
# the drain hands the lock over between bounded batches: under an unpaced
# flood the lockdown never arms (lockdown_after 2 s, the minimum) and every
# LoadGeneration returns within a second. The heartbeat beats only while the
# drain makes progress: a wedged drain (a debug-only trigger: it stops
# iterating, holding no lock) lets the lockdown arm. The old heartbeat
# thread took the daemon lock the drain held per event, and beat whatever
# the drain did. The wedge waits until the drain has caught up with the
# flood's backlog (a marker exec's alert): a ring left full would let the
# exec the lockdown should refuse through (§1.8 item B, before Task 1).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/fh
mkdir -p $D/rules $D/alerts
# The CLI is read again once the lockdown is up, when only /usr may exec.
cp ./target/debug/sentinel /usr/bin/sentinel-fh || {
    echo "ASSERT FAIL: cannot install the CLI on the /usr mount"; exit 1; }
CLI="/usr/bin/sentinel-fh --socket $D/sock"
cat >$D/rules/min.toml <<'TOML'
[[rule]]
id       = "module-load"
desc     = "a kernel module was loaded"
on       = "module"
severity = "medium"
action   = "alert"
match    = { any = true }

[[rule]]
id       = "fh-marker"
desc     = "the scenario's marker ran: the drain has caught up"
on       = "exec"
severity = "low"
action   = "alert"
match    = { exe = ["/tmp/fh/marker"] }
TOML
printf 'lockdown_after = "2s"\n' >$D/sentinel.toml
CC=$(command -v cc || command -v clang)
"$CC" -O2 -o $D/exec_loop tests/vm/payloads/exec_loop.c
"$CC" -O2 -o $D/connect_loop tests/vm/payloads/connect_loop.c
cp /bin/true $D/t
cp /bin/true $D/marker

./target/debug/sentineld --config $D/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock --state $D/state --test-wedge-drain-on $D/wedge >$D/out 2>$D/err &
wait_ready $D/err

# The flood: unpaced exec and connect loops (no rule matches them, so the
# store stays small; the drain still resolves every event).
LOOPS=""
for n in 1 2; do
    $D/exec_loop /usr/bin/true $D/stop >"$D/exec$n.out" &
    LOOPS="$LOOPS $!"
    $D/connect_loop 10.0.2.98 9 $D/stop >"$D/conn$n.out" &
    LOOPS="$LOOPS $!"
done
worst=0
i=0
while [ "$i" -lt 20 ]; do
    i=$((i + 1))
    # An exec off /usr: only a lockdown refuses it.
    $D/t || { echo "ASSERT FAIL: the lockdown armed during the flood (tick $i)"; touch $D/stop; exit 1; }
    t0=$(date +%s%N)
    timeout 20 $CLI load-generation "gen-$i" $D/rules >$D/load.out 2>&1 || {
        echo "ASSERT FAIL: LoadGeneration $i failed"; cat $D/load.out; touch $D/stop; exit 1; }
    ms=$(( ($(date +%s%N) - t0) / 1000000 ))
    [ "$ms" -gt "$worst" ] && worst=$ms
    [ "$ms" -lt 1000 ] || { echo "ASSERT FAIL: LoadGeneration $i took $ms ms under the flood"; touch $D/stop; exit 1; }
    sleep 0.5 # the flood's pace of checks, not a readiness wait
done
touch $D/stop
# shellcheck disable=SC2086
wait $LOOPS # the loops only: the daemon is this shell's child too
for f in $D/exec1.out $D/exec2.out; do
    grep -Eq '^ran=[1-9][0-9]* refused=0 other=0$' "$f" || { echo "ASSERT FAIL: $f: $(cat "$f")"; exit 1; }
done
for f in $D/conn1.out $D/conn2.out; do
    grep -Eq '^eperm=0 other=[1-9][0-9]*$' "$f" || { echo "ASSERT FAIL: $f: $(cat "$f")"; exit 1; }
done
echo "flood: $(cat $D/exec1.out) / $(cat $D/conn1.out); 20 LoadGenerations, the slowest $worst ms"
echo "the lockdown never armed under the flood"
timeout 20 $CLI status >$D/status1 2>&1
grep -E "^lockdown +false$" $D/status1 || { echo "ASSERT FAIL: status: $(cat $D/status1)"; exit 1; }

# The drain catches up: the ring is FIFO, so the marker's alert comes after
# the backlog. Run again every 5 s, in case its record found the ring full.
i=0
until timeout 20 $CLI alerts --json 2>/dev/null | grep -qF '"rule": "fh-marker"'; do
    [ $((i % 25)) -ne 0 ] || $D/marker
    i=$((i + 1))
    [ "$i" -le 450 ] || { echo "ASSERT FAIL: the drain never caught up with the flood in 90 s"; exit 1; }
    sleep 0.2
done
echo "the drain caught up with the flood's backlog"

# A wedged drain: no progress, no beat, a lockdown after lockdown_after.
touch $D/wedge
i=0
until grep -qF "sentineld: test wedge: the drain stops" $D/err; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: the drain never saw the wedge trigger"; exit 1; }
    sleep 0.1
done
i=0
while $D/t 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: a wedged drain did not let the lockdown arm in 10 s"; exit 1; }
    sleep 0.2
done
echo "a wedged drain: the heartbeat stopped and the lockdown armed"
# The daemon still serves: varlink and the status tick hold no drain.
i=0
until timeout 20 $CLI status 2>/dev/null | grep -Eq "^lockdown +true$"; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: status never showed the lockdown"; exit 1; }
    sleep 0.2
done
echo "status: lockdown true"
timeout 20 $CLI alerts --json >$D/alerts.json
expect_criticals $D/alerts.json
echo "flood_heartbeat: PASS"
