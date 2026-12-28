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
# 5 ms, which no freeze here can keep to, "failed" may be all there is.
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
ROUNDS=${1:-2}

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
# lost: chain, but the ring overflows before the daemon goes on, and the chain
# is far past the gap.
lost() {
    counter $D/n
    counter $D/f
    kill -STOP $DAEMON
    python3 $D/as_user.py "$1" $D/chain $D/n "$2" &
    until [ "$(count $D/n)" -gt 300 ]; do sleep 0.01; done
    # In a group of its own: a kill by name misses a program that forks.
    mkdir -p $FLOOD
    for _ in 1 2 3 4; do
        sh -c 'echo $$ >"$0/cgroup.procs" && exec setpriv --reuid 1001 --regid 1001 \
            --clear-groups "$@"' $FLOOD $D/flood $D/f &
    done
    until [ "$(count $D/f)" -gt 15000 ]; do sleep 0.1; done
    echo 1 >$FLOOD/cgroup.kill
    n=$(count $D/n)
    until [ "$(count $D/n)" -gt $((n + 300)) ]; do sleep 0.01; done
    kill -CONT $DAEMON
}
cp $D/chain $D/flood
FLOOD=/sys/fs/cgroup/user.slice/user-1001.slice
# held WHAT MS START: a chain that START starts, by a daemon that lets go of a
# freeze which has not got on for MS.
held() {
    kill -9 $DAEMON
    wait $DAEMON 2>/dev/null || true
    [ ! -e "$U/app.slice/a.service" ] || echo 1 >"$U/app.slice/a.service/cgroup.kill"
    pkill -9 -x crowd || true
    start --test-longest-hold-ms "$2"
    hits >$D/before
    "$3" app.slice/a.service 200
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
    if [ "$now" != "$n" ]; then
        # Frozen late is told of; never at all, or in silence, is the hole.
        i=0
        while n=$now && sleep 0.5 && now=$(count $D/n) && [ "$now" != "$n" ]; do
            i=$((i + 1))
            [ "$2" != 5 ] || [ "$said" != "critical failed" ] || break
            [ "$i" -le 30 ] || {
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
    [ -z "$(frozen)" ] || fail "$1: still frozen: $(frozen)"
    echo "$1: $said after $n forks"
    cli quarantine kill "$qid" >/dev/null || true
}

r=0
while [ $r -lt "$ROUNDS" ]; do
    held "records were lost" 2000 lost
    r=$((r + 1))
done
asked | grep -q '"sensor-overflow"' || fail "no record was lost: this tests nothing"
CROWD=2000
hogs 1001 12
r=0
while [ $r -lt "$ROUNDS" ]; do
    held "another user's programs keep it busy" 2000 chain
    held "and a freeze may hang for 100 ms only" 100 chain
    held "for 5 ms" 5 chain
    r=$((r + 1))
done
pkill -u 1001 || true
hogs 65534 24
r=0
while [ $r -lt "$ROUNDS" ]; do
    held "the same user's programs keep it busy" 2000 chain
    r=$((r + 1))
done
cli verify
echo "ran on for a while, and told of: $late of $((ROUNDS * 5))"
echo "hold_load: PASS"
