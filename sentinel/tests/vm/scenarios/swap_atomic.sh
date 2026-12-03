#!/bin/sh
# Runs inside the VM as root. S5 §1.6: a rule swap is atomic. While
# LoadGeneration alternates between two rule sets that both deny exec from
# /dev/shm and connects to 10.0.2.99:9 -- at different slots and table
# positions -- exec and connect loops never get through: no event is
# evaluated against an empty or half-written set. The old swap set
# RULE_COUNT to 0 while it wrote, and let some through. Every swap writes the
# set the hooks do not read and flips ACTIVE_SET, so the swaps alternate
# between the kernel's two sets, and each waits out the hooks still on the
# old one. The maps the swap added (ACTIVE_SET and the RCU barrier) are
# pinned and guarded like every other.
#
# The loops are paced so the daemon drains every event: a hook that finds
# the ring full evaluates no rule (rule deny is fail-open, spec §8), and
# unpaced loops overflow it within a second -- which says nothing about the
# swap. The ring must report no drop.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/sa
CLI=./target/debug/sentinel
SWAPS=100
# Microseconds between attempts: about 100 execs (three events each: fork,
# exec, exit) and 500 connects a second, well inside what the daemon drains.
EXEC_GAP=10000
CONNECT_GAP=2000
mkdir -p $D/ra $D/rb $D/rules $D/alerts
# Low severity: thousands of denials, none broadcast to the console.
cat >$D/ra/b.toml <<'TOML'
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
# Set B: the same denials behind earlier-sorting rules, which move every
# rule position, the exe_on mount slot and the CIDR and port slots.
cp $D/ra/b.toml $D/rb/b.toml
cat >$D/rb/a.toml <<'TOML'
[[rule]]
id       = "shift-mount"
desc     = "takes exe_on slot 0"
on       = "exec"
severity = "low"
action   = "alert"
match    = { exe_on = ["/tmp"] }

[[rule]]
id       = "shift-net"
desc     = "takes the first CIDR and port slots"
on       = "connect"
severity = "low"
action   = "alert"
match    = { dest = ["192.0.2.0/24"], port = [1, 2, 3] }
TOML
cp $D/ra/b.toml $D/rules/
CC=$(command -v cc || command -v clang)
"$CC" -o $D/exec_loop tests/vm/payloads/exec_loop.c
"$CC" -o $D/connect_loop tests/vm/payloads/connect_loop.c
"$CC" -o $D/connect_probe tests/vm/payloads/connect_probe.c
"$CC" -o $D/bpf_ops tests/vm/payloads/bpf_ops.c
cp /bin/true /dev/shm/t

./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock --state $D/state >$D/out 2>$D/err &
i=0
until grep -qF "sentineld: ready" $D/err 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: never became ready"; cat $D/err; exit 1; }
    sleep 0.2
done

# Both sets deny, each checked once before the storm (connect_probe exits
# with the connect's errno: 1 is EPERM).
for dir in $D/rb $D/ra; do
    timeout 20 $CLI --socket $D/sock load-generation gen-check "$dir" >$D/check.out 2>&1 || {
        echo "ASSERT FAIL: load $dir"; cat $D/check.out; exit 1; }
    rc=0; /dev/shm/t || rc=$?
    [ "$rc" -ne 0 ] || { echo "ASSERT FAIL: $dir does not deny /dev/shm"; exit 1; }
    echo "$dir denies exec from /dev/shm (exit $rc)"
    rc=0; $D/connect_probe 10.0.2.99 9 || rc=$?
    [ "$rc" -eq 1 ] || { echo "ASSERT FAIL: $dir does not deny the connect (errno $rc)"; exit 1; }
    echo "$dir denies the connect (errno $rc)"
done

: >$D/swaps
(
    i=0
    start=$(date +%s%N)
    while [ "$i" -lt $SWAPS ]; do
        i=$((i + 1))
        if [ $((i % 2)) -eq 0 ]; then dir=$D/ra; else dir=$D/rb; fi
        timeout 20 $CLI --socket $D/sock load-generation "gen-$i" "$dir" >/dev/null 2>&1 && echo ok >>$D/swaps
    done
    echo "$(( ($(date +%s%N) - start) / 1000000 ))" >$D/swap_ms
    touch $D/stop
) &
SWAPPER=$!
timeout 300 $D/exec_loop /dev/shm/t $D/stop $EXEC_GAP >$D/exec.out &
EXEC=$!
timeout 300 $D/connect_loop 10.0.2.99 9 $D/stop $CONNECT_GAP >$D/connect.out &
CONN=$!
wait "$SWAPPER"
wait "$EXEC" || { echo "ASSERT FAIL: exec_loop did not finish"; exit 1; }
wait "$CONN" || { echo "ASSERT FAIL: connect_loop did not finish"; exit 1; }
cat $D/exec.out $D/connect.out
swaps=$(wc -l <$D/swaps)
echo "swaps: $swaps in $(cat $D/swap_ms) ms"

# Every event found room in the ring, so every attempt was evaluated against
# a rule set: what follows is about the swap, not a full ring. Status is
# refreshed every 500 ms.
sleep 1.5
timeout 20 $CLI --socket $D/sock status >$D/status 2>&1 || { echo "ASSERT FAIL: status failed"; cat $D/status; exit 1; }
grep "ring drops" $D/status
grep -Eq "^ring drops +0$" $D/status || { echo "ASSERT FAIL: the ring overflowed; rules were skipped, not swapped"; exit 1; }

# The property: nothing got through while the rules were being swapped.
grep -q "^ran=0 " $D/exec.out || { echo "ASSERT FAIL: an exec from /dev/shm ran during a swap"; exit 1; }
grep -q " other=0$" $D/connect.out || { echo "ASSERT FAIL: a connect got through during a swap"; exit 1; }
# ... and both loops really ran across the swaps, every attempt refused.
grep -Eq "^ran=0 refused=[1-9][0-9]* other=0$" $D/exec.out || {
    echo "ASSERT FAIL: the exec loop was not refused every time"; exit 1; }
grep -Eq "^eperm=[1-9][0-9]* other=0$" $D/connect.out || {
    echo "ASSERT FAIL: the connect loop was not refused every time"; exit 1; }
[ "$swaps" -eq $SWAPS ] || { echo "ASSERT FAIL: only $swaps of $SWAPS swaps succeeded"; cat $D/err; exit 1; }
assert_contains $D/status "generation     gen-$SWAPS"

# Every swap wrote the set the hooks were not reading and flipped to it: the
# start's own load lands in set 1, the two checks in 0 and 1, then the storm
# alternates -- 1 + SWAPS/2 flips to set 0, 2 + SWAPS/2 to set 1.
grep "kernel rules: set" $D/err >$D/flips || true
tail -3 $D/flips
n0=$(grep -c "kernel rules: set 0 active" $D/flips || true)
n1=$(grep -c "kernel rules: set 1 active" $D/flips || true)
echo "flips: set 0 $n0, set 1 $n1"
[ "$n0" -eq $((1 + SWAPS / 2)) ] || { echo "ASSERT FAIL: $n0 flips to set 0, not $((1 + SWAPS / 2))"; exit 1; }
[ "$n1" -eq $((2 + SWAPS / 2)) ] || { echo "ASSERT FAIL: $n1 flips to set 1, not $((2 + SWAPS / 2))"; exit 1; }
# And each waited for the hooks on the old set.
if grep -F "waiting for hooks on the old set failed" $D/err; then
    echo "ASSERT FAIL: a swap could not wait out the old set's readers"; exit 1
fi

# The maps the swap added are Sentinel's like every other (S5 §1.2): pinned,
# and refused to everyone but the daemon, by pin and by id. They are the
# last three of the guarded maps, listed in MAP_NAMES order.
line=$(grep -F -m1 "guarding BPF objects" $D/err) || { echo "ASSERT FAIL: no guarded-object list"; exit 1; }
ids=$(echo "$line" | sed -n 's/.* maps \([0-9,]*\) programs .*/\1/p' | tr , '\n' | tail -3)
[ "$(echo "$ids" | grep -c .)" -eq 3 ] || { echo "ASSERT FAIL: could not read the map ids: $line"; exit 1; }
for name in ACTIVE_SET RCU_BARRIER RCU_INNER; do
    pin=/sys/fs/bpf/aios-sentinel/maps/$name
    [ -e "$pin" ] || { echo "ASSERT FAIL: $name is not pinned"; exit 1; }
    out=$(timeout 10 $D/bpf_ops obj-get "$pin" 2>&1) || true
    [ "$out" = "errno=1" ] || { echo "ASSERT FAIL: BPF_OBJ_GET of the $name pin: got '$out'"; exit 1; }
    echo "BPF_OBJ_GET of the $name pin: $out"
done
for id in $ids; do
    out=$(timeout 10 $D/bpf_ops map-id "$id" 2>&1) || true
    [ "$out" = "errno=1" ] || { echo "ASSERT FAIL: map $id by id: got '$out'"; exit 1; }
    echo "map $id by id: $out"
done
echo "swap_atomic: PASS"
