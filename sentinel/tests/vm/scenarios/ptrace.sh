#!/bin/sh
# Runs inside the VM as root. PTRACE_ATTACH of an unrelated pid vs. our own child.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"
CC=$(command -v cc || command -v clang)
"$CC" -o /tmp/ptrace_probe tests/vm/payloads/ptrace_probe.c
./target/debug/ebpf-loadtest load >/tmp/ev.jsonl 2>/tmp/ev.err &
LOADER=$!
wait_attached /tmp/ev.err
sleep 30 &
VICTIM=$!
timeout 10 /tmp/ptrace_probe pid "$VICTIM" || true
sleep 1
grep '"kind":8' /tmp/ev.jsonl >/tmp/ev_pid.jsonl || true
timeout 10 /tmp/ptrace_probe child || true
sleep 1
# procfs reads are PTRACE_MODE_READ checks, not ptrace: they must emit nothing.
before=$(grep -c '"kind":8' /tmp/ev.jsonl || true)
cat /proc/1/environ >/dev/null
ls -l /proc/1/fd >/dev/null
ls -l /proc/1/exe >/dev/null
sleep 1
after=$(grep -c '"kind":8' /tmp/ev.jsonl || true)
kill "$VICTIM" 2>/dev/null || true
kill -INT "$LOADER" 2>/dev/null || true
wait "$LOADER" || { echo "loader failed"; cat /tmp/ev.err; exit 1; }
cat /tmp/ev.jsonl
grep '"kind":8' /tmp/ev.jsonl >/tmp/ev_ptrace.jsonl || true
if grep '"kind":8' /tmp/ev.jsonl | grep -q '"target_pid":1,'; then
    echo "procfs read of pid 1 produced a ptrace event" >&2
    exit 1
fi
[ "$before" = "$after" ] || { echo "ptrace events grew on procfs reads ($before -> $after)" >&2; exit 1; }
assert_contains /tmp/ev_pid.jsonl '"p_non_descendant":true'
assert_contains /tmp/ev_ptrace.jsonl '"p_any":true,"p_other_uid":false,"p_non_descendant":false'
