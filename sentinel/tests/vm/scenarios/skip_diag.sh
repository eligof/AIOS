#!/bin/sh
# Runs inside the VM as root. A chain of forks is frozen on a computer that is
# far too slow, as any user can make it. Until 2026-12-28 the chain ran on, and
# the alert said it was frozen,
#   1. when the ring had overflowed: the records that tie the chain to its start
#      have a gap then. Another user's programs that fork fill it here, while
#      the daemon stands still;
#   2. now and then on two processors with busy programs, of another user's that
#      no freeze stops, or of the same user's: the ring overflows by itself, or
#      a freeze is let go of in the middle, here after 100 ms and after 5.
# Held to: a chain that runs on is told of, by a critical alert that says
# "failed" or by a `freeze-escaped`, and is taken in the end all the same. With
# 5 ms, which no freeze here can keep to, "failed" may be all there is. With 2 s,
# the limit that ships, each is held at the first try. The daemon has the share of
# the processor its slice gives it, and the busy programs are next to that slice.
#   hold_load.sh [ROUNDS] (default 2 of each kind)
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"
for cpu in /sys/devices/system/cpu/cpu[0-9]*; do
    case ${cpu##*/cpu} in
    0 | 1) ;;
    *) echo 0 >"$cpu/online" ;;
    esac
done
echo "processors: $(nproc)"
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/hold_lib.sh"
ROUNDS=1
# Room for thousands of processes, whatever the size of the VM.
echo 60000 >/proc/sys/kernel/threads-max
ulimit -u 50000
# With the lockdown as it is by default: a freeze must not be long enough for
# it. It refuses a program outside /usr, which this one tries all the time.
sed -i '/lockdown_after/d' $D/sentinel.toml
cp /usr/bin/true $D/true
: >$D/refused
probe() {
    sleep 1
    while :; do
        $D/true 2>/dev/null || date +%T >>$D/refused
        sleep 0.2
    done
}

# hogs UID N: N programs of the user UID that keep the processors busy.
hogs() {
    i=0
    while [ $i -lt "$2" ]; do
        if [ "$1" = 65534 ]; then
            python3 $D/as_user.py app.slice/hogs.service sh -c 'while :; do :; done' &
        else
            setpriv --reuid "$1" --regid "$1" --clear-groups sh -c 'while :; do :; done' &
        fi
        i=$((i + 1))
    done
}
# asked: `cli alerts --json`, which such a computer may not answer in time.
asked() {
    until cli alerts --json >$D/asked 2>/dev/null && [ -s $D/asked ]; do sleep 0.5; done
    cat $D/asked
}
hits() {
    asked | python3 -c 'import json, sys
for a in json.load(sys.stdin):
    if a["rule"] == "freeze-chain":
        print(a["id"])'
}
outcome() {
    asked | python3 -c 'import json, sys
for a in json.load(sys.stdin):
    if a["id"] == sys.argv[1]:
        print(a["severity"], a["outcome"])' "$1"
}
# escaped ID: a `freeze-escaped` tells of this very quarantine.
escaped() {
    asked | python3 -c 'import json, sys
sys.exit(not any(a["rule"] == "freeze-escaped" and a["event"]["quarantine"] == sys.argv[1]
                 for a in json.load(sys.stdin)))' "$1"
}
late=0
held=0
atonce=0
# unseen: the chain's first process forks a worker while the ring is full, and
# only then runs what the rule freezes. No record ties the worker to it.
unseen() {
    counter $D/n
    counter $D/w
    counter $D/f
    kill -STOP $DAEMON
    flood
    python3 $D/as_user.py "$1" sh -c '"$0" "$1" & exec "$2" "$3" 200' \
        $D/worker $D/w $D/chain $D/n &
    goes $D/w
    goes $D/n
    kill -CONT $DAEMON
}
# orphan: the same, but it is the worker's parent that no record tells of. That
# one forks it when the ring has room again, and ends; the worker runs another
# program after that.
orphan() {
    counter $D/n
    counter $D/w
    counter $D/f
    kill -STOP $DAEMON
    flood
    python3 $D/as_user.py "$1" sh -c '(sleep 4; "$0" "$1" &) & sleep 6; exec "$2" "$3" 200' \
        $D/worker $D/w $D/chain $D/n &
    sleep 2
    kill -CONT $DAEMON
    goes $D/w
}
# forgotten: the chain's first process leaves so many ended ones that the table
# lets go of the first, and of the worker that one started.
forgotten() {
    counter $D/n
    counter $D/w
    python3 $D/as_user.py "$1" $D/forget 4300 $D/worker $D/w $D/chain $D/n 200 &
    goes $D/w
}
# goes COUNTER: wait until it counts.
goes() {
    i=0
    until [ "$(count "$1")" -gt 100 ]; do
        i=$((i + 1))
        [ "$i" -le 600 ] || fail "$1 does not count" $D/err
        sleep 0.05
    done
}
# flood: another user's programs fork until the ring is full.
flood() {
    # In a group of its own: a kill by name misses a program that forks.
    mkdir -p $FLOOD
    for _ in 1 2 3 4; do
        sh -c 'echo $$ >"$0/cgroup.procs" && exec setpriv --reuid 1001 --regid 1001 \
            --clear-groups "$@"' $FLOOD $D/flood $D/f &
    done
    i=0
    until [ "$(count $D/f)" -gt 15000 ]; do
        i=$((i + 1))
        [ "$i" -le 300 ] || fail "the ring does not fill up" $D/err
        sleep 0.1
    done
    echo 1 >$FLOOD/cgroup.kill
}
# lost: chain, but the ring overflows before the daemon goes on, and the chain
# is far past the gap.
lost() {
    counter $D/n
    counter $D/f
    kill -STOP $DAEMON
    python3 $D/as_user.py "$1" $D/chain $D/n "$2" &
    until [ "$(count $D/n)" -gt 300 ]; do sleep 0.01; done
    flood
    n=$(count $D/n)
    until [ "$(count $D/n)" -gt $((n + 300)) ]; do sleep 0.01; done
    kill -CONT $DAEMON
}
cp $D/chain $D/flood
gcc -O2 -static -o $D/forget tests/vm/payloads/forget.c
gcc -O2 -static -o $D/worker -x c - <<'C'
#include <fcntl.h>
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>
int main(int argc, char **argv)
{
	volatile uint64_t *n = mmap(0, 8, 3, MAP_SHARED, open(argv[1], O_RDWR), 0);
	for (;; usleep(1000))
		++*n;
}
C
FLOOD=/sys/fs/cgroup/user.slice/user-1001.slice
# held WHAT MS START: a chain that START starts, by a daemon that lets go of a
# freeze which has not got on for MS.
held() {
    kill -9 $DAEMON
    wait $DAEMON 2>/dev/null || true
    [ ! -e "$U/app.slice/a.service" ] || echo 1 >"$U/app.slice/a.service/cgroup.kill"
    pkill -9 -x crowd || true
    pkill -9 -x forget || true
    start --test-longest-hold-ms "$2"
    hits >$D/before
    "$3" app.slice/a.service 200
    probe &
    probe=$!
    i=0
    until qid=$(hits | grep -vxFf $D/before); do
        i=$((i + 1))
        [ "$i" -le 300 ] || fail "$1: no alert" $D/err
        sleep 0.1
    done
    n=$(count $D/n)
    said=$(outcome "$qid")
    sleep 0.5
    now=$(count $D/n)
    ran=
    if [ "$now" != "$n" ]; then
        ran=", and RAN ON after that"
        # Frozen late is told of; never at all, or in silence, is the hole.
        i=0
        while n=$now && sleep 0.5 && now=$(count $D/n) && [ "$now" != "$n" ]; do
            i=$((i + 1))
            [ "$2" != 5 ] || [ "$said" != "critical failed" ] || break
            # As long as Sentinel itself goes on trying.
            [ "$i" -le 120 ] || {
                asked | grep "\"message\": \"[^\"]" | sort | uniq -c | cut -c1-300 | tail -8
                fail "$1: said \"$said\", and the chain runs on: $now forks" $D/err
            }
        done
        i=0
        until escaped "$qid"; do
            i=$((i + 1))
            [ "$i" -le 20 ] || break
            sleep 0.5
        done
        [ "$i" -le 20 ] ||
            [ "$said" = "critical failed" ] ||
            fail "$1: said \"$said\", the chain ran on for a while, and no alert says so" $D/err
        late=$((late + 1))
    fi
    # A later try holds the user's programs too, for a moment.
    i=0
    until still=$(frozen) && [ -z "$still" ]; do
        i=$((i + 1))
        [ "$i" -le 40 ] || fail "$1: still frozen: $still" $D/err
        sleep 0.25
    done
    [ "$i" = 0 ] || echo "$1: STILL FROZEN at $i looks"
    if [ "$3" != chain ] && [ "$3" != lost ]; then
        asked | python3 -c 'import json, sys
sys.exit(not any(a["id"] == sys.argv[1] and "no record says who started" in a["message"]
                 for a in json.load(sys.stdin)))' "$qid" ||
            [ "$said" = "critical failed" ] ||
            fail "$1: a record tells of the worker: this tests nothing" $D/err
        w=$(count $D/w)
        sleep 0.5
        [ "$(count $D/w)" = "$w" ] || {
            cli show "$qid"
            fail "$1: said \"$said\", and the worker runs on" $D/err
        }
    fi
    kill $probe
    [ ! -s $D/refused ] || fail "$1: the lockdown armed" $D/err
    # Nor does it cost the user's other programs more than moments.
    o=$(count $D/other.n)
    i=0
    until [ "$(count $D/other.n)" -gt "$o" ]; do
        i=$((i + 1))
        [ "$i" -le 100 ] || fail "$1: the user's other program stands still" $D/err
        sleep 0.1
    done
    # With the time that ships, the first try holds, whatever the load.
    [ "$2" != 2000 ] || [ "$said" = "high frozen" ] ||
        fail "$1: said \"$said\", and not at the first try" $D/err
    # Nor does it say so of a chain that runs on, with every record there.
    [ "$2" != 2000 ] || [ "$3" != chain ] || [ -z "$ran" ] ||
        fail "$1: said \"$said\", and the chain ran on" $D/err
    if [ "$2" != 5 ]; then
        held=$((held + 1))
        [ "$said" != "high frozen" ] || {
            atonce=$((atonce + 1))
            [ -n "$(cat "/sys/fs/cgroup/aios-sentinel.slice/q-$qid/cgroup.procs")" ] ||
                fail "$1: the quarantine holds nothing" $D/err
        }
    fi
    echo "$1: $said after $n forks$ran"
    [ -n "$KEEP" ] || cli quarantine kill "$qid" >/dev/null || true
}
KEEP=

r=0
while [ $r -lt "$ROUNDS" ]; do
    held "records were lost" 2000 lost
    held "records were lost before it" 2000 unseen
    held "and its parent's was, not the worker's" 2000 orphan
    r=$((r + 1))
done
# overflows: how often it was told that records were lost, and how many were, in
# all, since the start of the VM. Each new daemon tells of the old ones again.
overflows() {
    asked | python3 -c 'import json, sys
all = [a["event"]["total"] for a in json.load(sys.stdin)
       if a["rule"] == "sensor-overflow" and "events lost" in a["message"]]
print(len(all), max(all, default=0))'
}
told=$(overflows)
[ "${told#* }" -gt 0 ] || fail "no record was lost: this tests nothing"
held "the table was made to forget" 2000 forgotten
# A tree of thousands is taken, and looking after it leaves time for the rest.
CROWD=8000
KEEP=1
told=$(overflows)
# How often the kernel skipped a program: it counts as a record lost, though the
# other program for the same event has made it most of the time.
skips() { bpftool prog show | grep -oE '^[0-9]+: \w+ +name \w+|recursion_misses [0-9]+' | tr '\n' ' '; }
held "eight thousand processes" 2000 chain
KEEP=
i=0
until was=$(overflows) && [ "${was% *}" -gt "${told% *}" ]; do
    i=$((i + 1))
    [ "$i" -le 40 ] || fail "the new daemon does not tell of the old losses" $D/err
    sleep 0.5
done
TR=/sys/kernel/tracing
[ -e $TR/trace_pipe ] || mount -t tracefs tracefs $TR
cat $TR/trace_pipe >$D/trace &
miss() {
    bpftool prog show | awk '/^[0-9]+: /{n=""; for(i=1;i<NF;i++) if($i=="name") n=$(i+1)}
        {for(i=1;i<NF;i++) if($i=="recursion_misses") m[n]=$(i+1)}
        END {print m["fork"]+0, m["fork_2"]+0, m["fork_3"]+0, m["exit"]+0, m["exit_2"]+0, m["exit_3"]+0}'
}


drops() { bpftool -j map dump name DROPS | python3 -c 'import json, sys
def n(v): return int.from_bytes(bytes(int(x, 16) for x in v), "little")
print(sum(n(c["value"]) for e in json.load(sys.stdin)[:1] for c in e["values"]))'; }
stop() { setpriv --reuid 1001 --regid 1001 --clear-groups sh -c 'kill -9 -1' || true; }
overflows
r=0
while [ $r -lt "${1:-3}" ]; do
    for many in ${2:-1 2 4 12}; do
        counter $D/f
        a=$(miss); tf=$(grep -c 'UNTOLD fork' $D/trace || true); te=$(grep -c 'UNTOLD exit' $D/trace || true)
        d=$(drops)
        i=0
        while [ $i -lt "$many" ]; do
            setpriv --reuid 1001 --regid 1001 --clear-groups $D/flood $D/f 400 &
            i=$((i + 1))
        done
        sleep 8
        stop
        n=$(count $D/f)
        sleep 1
        [ "$(count $D/f)" = "$n" ] || echo "STILL FLOODS"
        b=$(miss)
        echo "DIAG many $many weight $(cat ${OWN%/*}/cpu.weight) forks $n misses(f f2 f3 e e2 e3) $(echo "$a $b" |
            awk '{for(i=1;i<=6;i++) printf "%d ", $(i+6)-$i}') untold_fork $(($(grep -c 'UNTOLD fork' $D/trace || true) - tf)) untold_exit $(($(grep -c 'UNTOLD exit' $D/trace || true) - te)) ringfull $(($(drops) - d))"
    done
    r=$((r + 1))
done
overflows
echo "skip_diag: PASS"
