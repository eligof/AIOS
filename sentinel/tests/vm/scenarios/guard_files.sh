#!/bin/sh
# Runs inside the VM as root. With --selfguard, a non-daemon write/rm of a guarded file gets EPERM.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"
mkdir -p /tmp/up/g /tmp/other
: > /tmp/up/g/alerts.jsonl
./target/debug/ebpf-loadtest load --enforce --selfguard --guard-dir /tmp/up/g >/tmp/ev.jsonl 2>/tmp/ev.err &
# Do NOT kill/wait the loader: selfguard denies our signals; VM teardown reaps it.
wait_attached /tmp/ev.err
rc=0
timeout 5 sh -c 'echo x > /tmp/up/g/alerts.jsonl' || rc=$?
echo "write rc=$rc"
[ "$rc" -ne 0 ] || { echo "write unexpectedly succeeded"; exit 1; }
rc=0
timeout 5 rm /tmp/up/g/alerts.jsonl || rc=$?
echo "rm rc=$rc"
[ "$rc" -ne 0 ] || { echo "rm unexpectedly succeeded"; exit 1; }
test -f /tmp/up/g/alerts.jsonl || { echo "guarded file vanished"; exit 1; }

# A directory above the guarded one: renamed away, or swapped with another, it would take the
# store with it, and the next start would find whatever root put in its place.
rc=0
mv /tmp/up /tmp/moved 2>/tmp/mv.err || rc=$?
[ "$rc" -ne 0 ] && [ -f /tmp/up/g/alerts.jsonl ] || { echo "ASSERT FAIL: the directory above was renamed"; exit 1; }
out=$(python3 - <<'PY'
import ctypes, os
libc = ctypes.CDLL(None, use_errno=True)
r = libc.renameat2(-100, b"/tmp/other", -100, b"/tmp/up", 2)  # RENAME_EXCHANGE
print("ok" if r == 0 else "errno=%d" % ctypes.get_errno())
PY
)
[ "$out" = "errno=1" ] || { echo "ASSERT FAIL: exchange with the directory above: $out"; exit 1; }
echo "refused: renaming or exchanging the directory above"
mkdir /tmp/up/beside && mv /tmp/up/beside /tmp/up/renamed && mv /tmp/other /tmp/other2 ||
    { echo "ASSERT FAIL: other directories cannot be renamed"; exit 1; }
echo "allowed: renaming directories beside it"
sleep 1
grep '"kind":5' /tmp/ev.jsonl | grep '"kverdict":1' >/tmp/ev_g.jsonl || true
cat /tmp/ev_g.jsonl
assert_contains /tmp/ev_g.jsonl '"kverdict":1'
echo "guard_files OK: write, rm and a rename above denied, file intact"
