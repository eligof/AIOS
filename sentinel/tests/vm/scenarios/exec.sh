#!/bin/sh
# Runs inside the VM as root. The host filesystem is shared at identical
# absolute paths, so derive the sentinel dir from this script's location.
# A memfd exec matches exec-memfd, so its check record is reported; every exec
# that happens has its exec-commit record (S5 §3.2, its own ring), with argv
# read in the kernel and the environment read clamped to its end: a short
# environment is read whole.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"
CC=$(command -v cc || command -v clang)
"$CC" -o /tmp/memfd_run tests/vm/payloads/memfd_run.c
./target/debug/ebpf-loadtest load >/tmp/ev.jsonl 2>/tmp/ev.err &
LOADER=$!
wait_attached /tmp/ev.err
/tmp/memfd_run || true
/bin/true exec-commit-marker
env -i LD_PRELOAD=/nonexistent/x.so /bin/true exec-commit-short 2>/dev/null
sleep 1 # the loader's ring polls
kill -INT "$LOADER" 2>/dev/null || true
wait "$LOADER" || { echo "loader failed"; cat /tmp/ev.err; exit 1; }
cat /tmp/ev.jsonl
grep -F '"kind":0,' /tmp/ev.jsonl | grep -qF '"flags_memfd":true' \
    || { echo "ASSERT FAIL: no check record for the memfd exec"; exit 1; }
grep -F '"kind":13,' /tmp/ev.jsonl | grep -F '"argv":"/bin/true exec-commit-marker"' \
    | grep -F '"exe":"/bin/true"' | grep -qF '"flags_memfd":false' \
    || { echo "ASSERT FAIL: no exec-commit record for /bin/true with its argv"; exit 1; }
SHORT=$(grep -F '"kind":13,' /tmp/ev.jsonl | grep -F '"exe":"/bin/true"' | grep -F 'exec-commit-short' | head -n1)
echo "$SHORT" | grep -qF '"env_ld_preload":true' \
    || { echo "ASSERT FAIL: the short environment's LD_PRELOAD was not read"; exit 1; }
# Read whole: the window holds every byte of the environment.
echo "$SHORT" | python3 -c '
import json, sys
c = json.loads(sys.stdin.read())
if not (0 < c["env_len"] == c["env_total"]):
    print("ASSERT FAIL: env_len %d, env_total %d" % (c["env_len"], c["env_total"]))
    sys.exit(1)
print("short environment: env_len %d == env_total %d" % (c["env_len"], c["env_total"]))'
echo "exec: PASS"
