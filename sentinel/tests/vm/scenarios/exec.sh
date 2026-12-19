#!/bin/sh
# Runs inside the VM as root. The host filesystem is shared at identical
# absolute paths, so derive the sentinel dir from this script's location.
# A memfd exec matches exec-memfd, so its check record is reported; every exec
# that happens has its exec-commit record (S5 §3.2, its own ring), with argv
# read in the kernel and the environment walked whole for its LD_* entries
# (code scanning alert #85): a short one's single entry is the whole window,
# a padded one's preload past 4 KiB is still kept, and more LD_* entries than
# the window takes are marked env_incomplete.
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
PAD=$(head -c 5000 /dev/zero | tr '\0' A)
env -i "PAD=$PAD" LD_PRELOAD=/nonexistent/x.so /bin/true exec-commit-padded 2>/dev/null
env -i LD_A=1 LD_B=1 LD_C=1 LD_D=1 LD_E=1 LD_F=1 LD_G=1 LD_H=1 \
    LD_PRELOAD=/nonexistent/x.so /bin/true exec-commit-many 2>/dev/null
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
# Its one entry is the whole environment, and the whole window.
echo "$SHORT" | python3 -c '
import json, sys
c = json.loads(sys.stdin.read())
if not (0 < c["env_len"] == c["env_total"]) or c["env_incomplete"]:
    print("ASSERT FAIL: env_len %d, env_total %d, env_incomplete %s"
          % (c["env_len"], c["env_total"], c["env_incomplete"]))
    sys.exit(1)
print("short environment: env_len %d == env_total %d" % (c["env_len"], c["env_total"]))'
# 5000 bytes of padding first: the window holds the LD_PRELOAD alone.
commit() { grep -F '"kind":13,' /tmp/ev.jsonl | grep -F '"exe":"/bin/true"' | grep -F "$1" | head -n1; }
commit exec-commit-padded | python3 -c '
import json, sys
c = json.loads(sys.stdin.read())
want = len(b"LD_PRELOAD=/nonexistent/x.so\0")
if not (c["env_ld_preload"] and c["env_len"] == want and c["env_total"] > 5000
        and not c["env_incomplete"]):
    print("ASSERT FAIL: padded environment: %s" % c)
    sys.exit(1)
print("padded environment: LD_PRELOAD kept past %d bytes" % c["env_total"])'
# Nine LD_* entries, one more than the window keeps: the ninth is the preload.
commit exec-commit-many | python3 -c '
import json, sys
c = json.loads(sys.stdin.read())
if not c["env_incomplete"] or c["env_ld_preload"]:
    print("ASSERT FAIL: nine LD_ entries: %s" % c)
    sys.exit(1)
print("nine LD_ entries: env_incomplete")'
echo "exec: PASS"
