#!/bin/sh
# Runs inside the VM as root. A user's programs fork as fast as they can, twelve
# at once on two processors, and next to no fork or exit is kept from both of the
# programs that record it. Until 2026-12-29 each record woke the daemon, which put
# the program that made it aside on Linux 7.4; the kernel skipped it for every
# other task meanwhile, and up to 3 forks of 100 may have been lost.
#   unseen_forks.sh [ROUNDS] (default 3)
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
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/hold_lib.sh"
cp $D/chain $D/flood
# skipped PROGRAM: how often the kernel skipped it.
skipped() {
    bpftool prog show | awk -v want="$1" '
        /^[0-9]+: / { for (i = 1; i < NF; i++) if ($i == "name") name = $(i + 1) }
        name == want { seen = 1; for (i = 1; i < NF; i++) if ($i == "recursion_misses") n = $(i + 1) }
        END { if (!seen) exit 1; print n + 0 }'
}
r=0
while [ $r -lt "${1:-3}" ]; do
    counter $D/f
    forks=$(skipped fork_2) || fail "fork_2 is not there" $D/err
    exits=$(skipped exit_2) || fail "exit_2 is not there" $D/err
    i=0
    while [ $i -lt 12 ]; do
        setpriv --reuid 1001 --regid 1001 --clear-groups $D/flood $D/f 400 &
        i=$((i + 1))
    done
    sleep 8
    # All of the user's at once: a kill by name misses a program that forks.
    setpriv --reuid 1001 --regid 1001 --clear-groups sh -c 'kill -9 -1' || true
    n=$(count $D/f)
    [ "$n" -gt 10000 ] || fail "only $n forks: this tests nothing" $D/err
    forks=$(($(skipped fork_2) - forks))
    exits=$(($(skipped exit_2) - exits))
    echo "round $r: of $n forks, $forks may be lost, and $exits exits"
    [ $((forks * 200)) -lt "$n" ] || fail "forks go unseen: $forks of $n" $D/err
    [ $((exits * 200)) -lt "$n" ] || fail "exits go unseen: $exits of $n" $D/err
    r=$((r + 1))
done
# The same for execs: twelve programs that become themselves again and again.
cat >$D/again <<'SH'
#!/bin/sh
echo >>"$1"
exec "$0" "$1"
SH
chmod 755 $D/again
: >$D/execs
chmod 666 $D/execs
execs=$(skipped process_exec_2) || fail "process_exec_2 is not there" $D/err
i=0
while [ $i -lt 12 ]; do
    setpriv --reuid 1001 --regid 1001 --clear-groups $D/again $D/execs &
    i=$((i + 1))
done
sleep 8
setpriv --reuid 1001 --regid 1001 --clear-groups sh -c 'kill -9 -1' || true
n=$(wc -l <$D/execs)
[ "$n" -gt 2000 ] || fail "only $n execs: this tests nothing" $D/err
execs=$(($(skipped process_exec_2) - execs))
echo "of $n execs, $execs may be lost"
[ $((execs * 200)) -lt "$n" ] || fail "execs go unseen: $execs of $n" $D/err
# The record of a fork wakes nobody, so another program has to: with a fork and
# an exit every 10 ms and nothing else, the daemon wakes for each such pair, and
# not only when its own time is up, four times a second.
sleep 3
switches() { cat /proc/$DAEMON/task/*/status | awk '/^voluntary_ctxt/ { n += $2 } END { print n }'; }
counter $D/f
idle=$(switches)
sleep 3
idle=$(($(switches) - idle))
setpriv --reuid 1001 --regid 1001 --clear-groups $D/flood $D/f 10000 &
goes=0
until [ "$(count $D/f)" -gt 10 ]; do
    goes=$((goes + 1))
    [ "$goes" -le 100 ] || fail "nothing forks" $D/err
    sleep 0.1
done
n=$(count $D/f)
woken=$(switches)
sleep 3
woken=$(($(switches) - woken))
n=$(($(count $D/f) - n))
setpriv --reuid 1001 --regid 1001 --clear-groups sh -c 'kill -9 -1' || true
echo "woken $woken times for $n forks and as many exits, and $idle times for none"
[ $(((woken - idle) * 2)) -gt "$n" ] || fail "no fork wakes the daemon: $woken times for $n" $D/err
echo "unseen_forks: PASS"
