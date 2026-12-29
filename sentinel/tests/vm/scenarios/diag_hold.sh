#!/bin/sh
# Who escapes the first freeze, by the kernel's own trace, not by Sentinel's word:
# every fork, exit, freeze, thaw and move is recorded while the round of hold.sh
# with a crowd runs. Not a test: it judges nothing.
#   diag_hold.sh [ROUNDS] [CROWD]
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"
. "$SENTINEL/tests/vm/hold_lib.sh"
ROUNDS=${1:-5}
CROWD=${2:-2000}
echo 100000 >/proc/sys/kernel/pid_max
echo 60000 >/proc/sys/kernel/threads-max
ulimit -u 50000
kill -9 $DAEMON
wait $DAEMON 2>/dev/null || true
start --test-longest-hold-ms 100
T=/sys/kernel/tracing
[ -d $T/events ] || mount -t tracefs tracefs $T
echo mono >$T/trace_clock
echo 16384 >$T/buffer_size_kb
for e in sched/sched_process_fork sched/sched_process_exit cgroup/cgroup_freeze \
    cgroup/cgroup_unfreeze cgroup/cgroup_notify_frozen cgroup/cgroup_attach_task; do
    echo 1 >$T/events/$e/enable
done
echo "DIAG kernel $(uname -r) processors $(nproc) crowd $CROWD"
r=0
while [ $r -lt "$ROUNDS" ]; do
    r=$((r + 1))
    hits >$D/before
    echo >$T/trace
    chain app.slice/a.service 200
    i=0
    until qid=$(hits | grep -vxFf $D/before) || [ $i -gt 200 ]; do i=$((i + 1)); sleep 0.1; done
    n=$(count $D/n)
    sleep 0.5
    m=$(count $D/n)
    cat $T/trace >$D/trace
    said=$(cli show "$qid" | python3 -c 'import json,sys; print(json.load(sys.stdin)["outcome"])')
    echo "ROUND $r said=$said forks $n then $m let-go-by-watcher=$(grep -c 'let go of' $D/err || true)"
    python3 "$HERE/diag_hold.py" $D/trace
    cli quarantine kill "$qid" >/dev/null 2>&1 || true
    pkill -9 -x crowd || true
    pkill -9 -x chain || true
    sleep 3
done
echo "DIAG done"
