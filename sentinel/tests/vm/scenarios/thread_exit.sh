#!/bin/sh
# Runs inside the VM as root. Code scanning alert #63: the fork and exit
# tracepoints fire per thread. A thread's creation is no fork and the end of
# any thread but the last is no exit: one process that starts and joins a
# thread, then ends its main thread while another runs on, is one fork in
# (from the shell) and one exit -- never a fork of itself, never an exit
# while a thread still runs, which would retire a live process from the
# daemon's table.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"
CC=$(command -v cc || command -v clang)
"$CC" -O2 -pthread -o /tmp/thread_exit tests/vm/payloads/thread_exit.c
./target/debug/ebpf-loadtest load >/tmp/ev.jsonl 2>/tmp/ev.err &
LOADER=$!
wait_attached /tmp/ev.err
/tmp/thread_exit >/tmp/te.pid
P=$(cat /tmp/te.pid)
sleep 1
kill -INT "$LOADER" 2>/dev/null || true
wait "$LOADER" || { echo "loader failed"; cat /tmp/ev.err; exit 1; }
grep "\"pid\":$P," /tmp/ev.jsonl || true
# EventKind::Fork = 1, Exit = 2
grep '"kind":1,' /tmp/ev.jsonl | grep -q "\"child_pid\":$P," || {
    echo "ASSERT FAIL: no fork of $P"; exit 1; }
SELF=$(grep '"kind":1,' /tmp/ev.jsonl | grep "\"pid\":$P," | grep -c "\"child_pid\":$P," || true)
[ "$SELF" -eq 0 ] || { echo "ASSERT FAIL: $SELF thread(s) of $P reported as forks of itself"; exit 1; }
EXITS=$(grep '"kind":2,' /tmp/ev.jsonl | grep -c "\"pid\":$P," || true)
[ "$EXITS" -eq 1 ] || { echo "ASSERT FAIL: $EXITS exits of $P, want 1"; exit 1; }
echo "thread_exit: PASS (pid $P: one fork in, one exit)"
