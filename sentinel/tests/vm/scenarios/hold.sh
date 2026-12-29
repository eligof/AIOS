#!/bin/sh
# Runs inside the VM as root. A program that forks and exits without end is
# taken by a freeze only if it stands still for that moment (code scanning
# alert #81). A user may do as they like with the control groups below their
# own, and PID 1 moves a user's processes for them, so what is frozen there
# does not stand still: the daemon holds all of the user's instead, which only
# root can let go of. A chain is frozen
#   1. in a group of its own, with a pause between two forks and without;
#   2. in one called init.scope, as a service manager's is;
#   3. in one called x\r, and in one no path is short enough for;
#   4. while another program of the user's thaws its group in a loop;
#   5. while another moves it from one group to the next in a loop;
#   6. while PID 1 (here any program of root's) moves it from a login session to
#      what the user's service manager runs, and back, in a loop.
# The daemon is late each time: it is stopped until the chain has gone on for
# hundreds of forks. After each, everything else of the user's runs on. So it
# does
#   7. after a daemon was killed at thirteen moments of a freeze, once the next runs.
# And a chain is frozen
#   8. with thousands of processes of its own around it, up to eight, at the
#      first try. That takes longer than a freeze may hang before a thread of the
#      daemon's lets go for it, here.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/hold_lib.sh"

caught "a chain with a pause" app.slice/a.service 200
caught "a chain without one" app.slice/a.service
caught "in a group called init.scope" app.slice/b.service/init.scope 200
caught "in the manager's own" init.scope 200
caught 'in a group called x\r' "app.slice/x$(printf '\r')" 200
caught "in a group nested too deep" deep 200
caught "in a login session" session 200

G=$U/app.slice/thawed.service
python3 $D/as_user.py app.slice/thawed.service true
python3 $D/as_user.py app.slice/helper.service python3 $D/thaw.py "$G" >$D/helper &
until [ -s $D/helper ]; do sleep 0.1; done
for round in 1 2 3 4 5; do
    caught "thawed in a loop, round $round" app.slice/thawed.service 200
done
pkill -f $D/thaw.py

python3 $D/as_user.py app.slice/to.service true
python3 $D/as_user.py app.slice/helper.service \
    python3 $D/move.py "$G" "$U/app.slice/to.service" >$D/helper2 &
until [ -s $D/helper2 ]; do sleep 0.1; done
for round in 1 2 3 4 5; do
    caught "moved in a loop, round $round" app.slice/thawed.service 200
done
pkill -f $D/move.py

python3 $D/move.py $SLICE/session-1.scope "$U/app.slice/to.service" >$D/helper3 &
until [ -s $D/helper3 ]; do sleep 0.1; done
for round in 1 2 3 4 5; do
    caught "moved between sessions in a loop, round $round" session 200
done
pkill -f $D/move.py

stood=$(od -An -tu8 -j8 -N8 $D/other.n | tr -d ' ')
echo "the user's other program stood still for $stood ms at most"
[ "$stood" -lt 1000 ] || fail "that is too long"

# A program of the user's that writes to a file system which takes no writes is
# in a sleep that nothing wakes it from, a freeze neither: the daemon waits for
# it as long as it waits for anything, 100 ms. It takes a chain all the same,
# and there is time to kill it in the middle.
modprobe loop
truncate -s 200M $D/img
mkfs.btrfs -q $D/img
mkdir $D/mnt
mount -o loop $D/img $D/mnt
chmod 777 $D/mnt
fsfreeze -f $D/mnt
python3 $D/as_user.py app.slice/stuck.service sh -c "echo x >$D/mnt/x" &
caught "next to a program that cannot be frozen" app.slice/a.service 200

# killed MS: the daemon is killed so many ms after it hears of a chain, and the
# next one lets go of whatever it held. With "seen" for MS, as soon as it holds
# the user's programs, or after 3 s.
held=0
killed() {
    chain app.slice/a.service 200
    if [ "$1" = seen ]; then
        i=0
        on=0
        until [ "$on" = 1 ] || [ "$i" -gt 3000 ]; do
            i=$((i + 1))
            read -r on </sys/fs/cgroup/user.slice/user-65534.slice/cgroup.freeze
            sleep 0.001
        done
    else
        sleep "0.$1"
    fi
    kill -9 $DAEMON
    wait $DAEMON 2>/dev/null || true
    [ -z "$(frozen)" ] || held=$((held + 1))
    start
    # It may hold them once more itself: the start of the chain can still be
    # in the ring.
    i=0
    until [ -z "$(frozen)" ]; do
        i=$((i + 1))
        [ "$i" -le 30 ] || fail "killed after ($1) ms: still frozen: $(frozen)" $D/err
        sleep 0.1
    done
    # One that forks just then outlives a single kill.
    i=0
    while pkill -9 -x chain; do
        i=$((i + 1))
        [ "$i" -le 500 ] || fail "killed after ($1) ms: the chain does not end"
        sleep 0.01
    done
    # Thousands of forks happened without a daemon. It gets through them before
    # the next round, or that ends before it hears of its chain.
    sleep 1
}
for ms in 005 010 020 030 040 050 060 070 080 100 seen seen seen; do killed $ms; done
fsfreeze -u $D/mnt
o=$(count $D/other.n)
sleep 0.2
[ "$(count $D/other.n)" -gt "$o" ] || fail "the user's other program stands still"
echo "killed 13 times, $held of them while it held the user's programs"
[ "$held" -gt 0 ] || fail "it was never killed in the middle"

kill -9 $DAEMON
wait $DAEMON 2>/dev/null || true
start --test-longest-hold-ms 100
echo 60000 >/proc/sys/kernel/threads-max
ulimit -u 50000
for CROWD in 2000 4000 8000; do
    caught "with $CROWD processes" app.slice/a.service 200
    # At the first try, all of it.
    said=$(cli show "$qid" | sed -n 's/^ *"outcome": "\(.*\)",*$/\1/p')
    [ "$said" = frozen ] || fail "with $CROWD processes: said \"$said\"" $D/err
    pkill -9 -x crowd || true
    sleep 2
done
! grep "let go of" $D/err || fail "the daemon let go of it in the middle"

cli verify
echo "hold: PASS"
