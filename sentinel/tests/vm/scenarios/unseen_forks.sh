#!/bin/sh
# Runs inside the VM as root. A user's programs fork as fast as they can, twelve
# at once on two processors, and next to no fork or exit is kept from both of the
# programs that record it. Until 2026-12-29 each record woke the daemon, which put
# the program that made it aside on Linux 7.4; the kernel skipped it for every
# other task meanwhile, and a user could hide forks at will, 3 of 100.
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
echo "unseen_forks: PASS"
