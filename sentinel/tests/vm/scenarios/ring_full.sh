#!/bin/sh
# Runs inside the VM as root. S5 §2.5: a full ring costs only the record.
# Every hook that can deny decides before it reserves ring space, so with
# the ring full every kernel-rule deny and the lockdown still refuse,
# nothing else is refused, and the records that found no room are counted.
# The ring is filled with no daemon running: nothing consumes it, so one
# flood fills it for good. The old hooks reserved first and let whatever
# found no room through (core §8; an unpaced flood let 5.6 M connects by).
#   A. no daemon, no lockdown yet (lockdown_after 30 s): exec from /dev/shm
#      and connect to 10.0.2.99:9 are refused every time, an allowed exec
#      and an allowed connect never are;
#   B. the lockdown: exec off /usr and every non-loopback connect refused;
#   C. a restart drains the ring and reports the drops.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/rf
CLI=./target/debug/sentinel
mkdir -p $D/rules $D/alerts
# Low severity: no console broadcast for what does get recorded.
cat >$D/rules/deny.toml <<'TOML'
[[rule]]
id       = "deny-shm"
desc     = "no exec from /dev/shm"
on       = "exec"
severity = "low"
action   = "deny"
match    = { exe_on = ["/dev/shm"] }

[[rule]]
id       = "deny-net"
desc     = "no connect to the test address"
on       = "connect"
severity = "low"
action   = "deny"
match    = { dest = ["10.0.2.99/32"], port = [9] }
TOML
# Phase A must end well inside this; phase B waits for it.
printf 'lockdown_after = "30s"\n' >$D/sentinel.toml
CC=$(command -v cc || command -v clang)
"$CC" -O2 -o $D/exec_loop tests/vm/payloads/exec_loop.c
"$CC" -O2 -o $D/connect_loop tests/vm/payloads/connect_loop.c
"$CC" -O2 -o $D/connect_probe tests/vm/payloads/connect_probe.c
cp /bin/true /dev/shm/t
cp /bin/true $D/t
# During the lockdown only the /usr mount may exec: the loops and the
# restarted daemon live there.
cp $D/exec_loop /usr/bin/rf-exec-loop
cp $D/connect_loop /usr/bin/rf-connect-loop
cp ./target/debug/sentineld /usr/bin/sentineld-rf || {
    echo "ASSERT FAIL: cannot install the daemon on the /usr mount"; exit 1; }
EL=/usr/bin/rf-exec-loop
CL=/usr/bin/rf-connect-loop

start() { # start N: --no-selfguard, so the scenario may SIGKILL it
    /usr/bin/sentineld-rf --no-selfguard --config $D/sentinel.toml --rules $D/rules \
        --alerts $D/alerts --socket $D/sock --state $D/state >"$D/out$1" 2>"$D/err$1" &
    DAEMON=$!
    wait_ready "$D/err$1"
}
# The kernel's DROPS total, read off the pin: no daemon runs, the guard is off.
drops() {
    bpftool -j map dump pinned /sys/fs/bpf/aios-sentinel/maps/DROPS | python3 -c '
import json, sys
total = 0
for e in json.load(sys.stdin):
    for v in e.get("values", []):
        x = v["value"]
        if isinstance(x, list):
            x = int.from_bytes(bytes(int(b, 16) for b in x), "little")
        total += int(x)
print(total)'
}
want() { # want FILE REGEX DESC
    grep -Eq "$2" "$1" || { echo "ASSERT FAIL: $3: $(cat "$1")"; exit 1; }
    echo "$3: $(cat "$1")"
}
# rule_count FILE RULE: how many alerts in FILE (alerts --json) RULE raised.
rule_count() {
    python3 -c '
import json, sys
print(sum(a["rule"] == sys.argv[2] for a in json.load(open(sys.argv[1]))))' "$1" "$2"
}

start 1
# With room in the ring both rules deny, and the allowed address is allowed.
rc=0; /dev/shm/t || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: exec from /dev/shm ran with the daemon up"; exit 1; }
rc=0; $D/connect_probe 10.0.2.99 9 || rc=$?
[ "$rc" -eq 1 ] || { echo "ASSERT FAIL: the denied connect was not refused (errno $rc)"; exit 1; }
rc=0; $D/connect_probe 10.0.2.98 9 || rc=$?
[ "$rc" -ne 1 ] || { echo "ASSERT FAIL: the allowed connect was refused"; exit 1; }
echo "daemon up: /dev/shm exec refused, 10.0.2.99:9 refused, 10.0.2.98:9 allowed (errno $rc)"
# The store outlives the daemon and a restart lists it whole: these two
# denials are its only rule alerts, stored before the kill so that none is
# left in the ring for the restart to drain.
i=0
until timeout 20 $CLI --socket $D/sock alerts --json >$D/up.json 2>/dev/null &&
    [ "$(rule_count $D/up.json deny-shm)" -eq 1 ] && [ "$(rule_count $D/up.json deny-net)" -eq 1 ]; do
    i=$((i + 1))
    [ "$i" -le 100 ] || { echo "ASSERT FAIL: the two denials never reached the store"; cat $D/up.json; exit 1; }
    sleep 0.2
done

kill -9 "$DAEMON"
wait "$DAEMON" || true

# Fill the ring: an allowed connect loop until DROPS moves.
$CL 10.0.2.98 9 $D/stop-a >$D/fill.out &
FILL=$!
i=0
until [ "$(drops)" -gt 0 ]; do
    i=$((i + 1))
    [ "$i" -le 150 ] || { echo "ASSERT FAIL: the ring never filled"; exit 1; }
    sleep 0.2
done
echo "the ring is full: DROPS $(drops)"

# A. The rules, with the ring full and no lockdown yet. The fill loop goes
#    on: it is the allowed connect.
$EL /dev/shm/t $D/stop-a >$D/a-exec.out &
A1=$!
$CL 10.0.2.99 9 $D/stop-a >$D/a-conn.out &
A2=$!
$EL /usr/bin/true $D/stop-a >$D/a-ok.out &
A3=$!
sleep 3 # the flood's length, not a readiness wait
touch $D/stop-a
wait "$A1" "$A2" "$A3" "$FILL"
want $D/a-exec.out '^ran=0 refused=[1-9][0-9]* other=0$' "ring full: exec from /dev/shm"
want $D/a-conn.out '^eperm=[1-9][0-9]* other=0$' "ring full: connect to 10.0.2.99:9"
want $D/a-ok.out '^ran=[1-9][0-9]* refused=0 other=0$' "ring full: exec of /usr/bin/true"
want $D/fill.out '^eperm=0 other=[1-9][0-9]*$' \
    "ring full: connect to 10.0.2.98:9 (an eperm here is a lockdown that armed too soon)"

# B. The lockdown, with the ring still full.
before=$(drops)
i=0
while $D/t 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 300 ] || { echo "ASSERT FAIL: no lockdown 60 s after the daemon died"; exit 1; }
    sleep 0.2
done
echo "lockdown: an exec off /usr is refused"
$EL $D/t $D/stop-b >$D/b-exec.out &
B1=$!
$CL 10.0.2.98 9 $D/stop-b >$D/b-conn.out &
B2=$!
sleep 2 # the flood's length
touch $D/stop-b
wait "$B1" "$B2"
want $D/b-exec.out '^ran=0 refused=[1-9][0-9]* other=0$' "lockdown, ring full: exec off /usr"
want $D/b-conn.out '^eperm=[1-9][0-9]* other=0$' "lockdown, ring full: connect to 10.0.2.98:9"
after=$(drops)
[ "$after" -gt "$before" ] || { echo "ASSERT FAIL: DROPS did not move in phase B ($before -> $after)"; exit 1; }
echo "DROPS $before -> $after: the refusals found no room and were counted"

# C. A restart drains the ring, reports the drops and the gap.
start 2
i=0
until timeout 20 $CLI --socket $D/sock status 2>/dev/null | grep -Eq '^ring drops +[1-9]'; do
    i=$((i + 1))
    [ "$i" -le 100 ] || {
        echo "ASSERT FAIL: the restart reports no ring drops"
        timeout 20 $CLI --socket $D/sock status || true
        cat $D/err2
        exit 1
    }
    sleep 0.2
done
timeout 20 $CLI --socket $D/sock status | grep "ring drops"
i=0
until timeout 20 $CLI --socket $D/sock alerts --json >$D/alerts.json 2>/dev/null &&
    grep -qF '"rule": "sensor-overflow"' $D/alerts.json; do
    i=$((i + 1))
    [ "$i" -le 100 ] || { echo "ASSERT FAIL: the restart raised no sensor-overflow"; exit 1; }
    sleep 0.2
done
echo "sensor-overflow: $(rule_count $D/alerts.json sensor-overflow)"
# Nothing the rules denied while the ring was full was recorded: the only
# rule alerts are the two the first daemon stored with room in the ring.
for r in deny-shm deny-net; do
    n=$(rule_count $D/alerts.json $r)
    [ "$n" -eq 1 ] || { echo "ASSERT FAIL: $n $r alerts, not the 1 stored before the flood"; exit 1; }
done
n=$(rule_count $D/alerts.json previous-generation)
[ "$n" -eq 0 ] || { echo "ASSERT FAIL: $n previous-generation alerts"; exit 1; }
echo "rule alerts: deny-shm 1, deny-net 1, previous-generation 0"
expect_criticals $D/alerts.json "lockdown-gap 1" "unclean-restart 1" "unguarded-start 2"
echo "ring_full: PASS"
