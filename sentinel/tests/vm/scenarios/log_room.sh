#!/bin/sh
# Runs inside the VM as root. Spec 2026-12-24 log room: a user's program raises
# critical alerts (`exec-memfd`), each time with another command line, so that
# none repeats another. They use up the room of their kind and no more; one `alert-flood`
# tells of it; what came before, and another kind of alert amid it, is there.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/lr
SOCK=$D/sock
mkdir -p $D/alerts $D/user
chown 1000:1000 $D/user
CC=$(command -v cc || command -v clang)
# Not in /tmp, where its own start would raise an alert.
mkdir -p /opt/lr
"$CC" -O2 -o /opt/lr/new_names tests/vm/payloads/new_names.c

./target/debug/sentineld --config /nonexistent/sentinel.toml \
    --rules "$SENTINEL/../manifest/sentinel/rules" \
    --alerts $D/alerts --socket $SOCK --state $D/state >$D/out 2>$D/err &
wait_ready $D/err

fail() { echo "ASSERT FAIL: $1"; [ -z "${2:-}" ] || cat "$2"; exit 1; }
cli() { timeout 30 ./target/debug/sentinel --socket $SOCK "$@"; }
user() { setpriv --reuid=1000 --regid=1000 --clear-groups --reset-env "$@"; }
# told RULE EXE: wait until the log has an alert of RULE about EXE.
told() {
    _t_i=0
    until cat $D/alerts/*.jsonl | python3 -c '
import json, sys
rule, exe = sys.argv[1:3]
alerts = map(json.loads, sys.stdin)
sys.exit(not any(a["rule"] == rule and a.get("process", {}).get("exe") == exe for a in alerts))
' "$1" "$2"; do
        _t_i=$((_t_i + 1))
        [ "$_t_i" -le 300 ] || fail "no $1 about $2" $D/err
        sleep 0.2
    done
}

cp /usr/bin/true /dev/shm/before
user /dev/shm/before 2>/dev/null || true
told exec-shm /dev/shm/before

user /opt/lr/new_names $D/stop >$D/ran 2>/dev/null &
LOOP=$!
i=0
until grep -qs '"rule":"alert-flood"' $D/alerts/*.jsonl; do
    i=$((i + 1))
    [ "$i" -le 240 ] || fail "no alert-flood after two minutes" $D/err
    sleep 0.5
done
SIZE=$(cat $D/alerts/*.jsonl | wc -c)
sleep 10
cp /usr/bin/true /dev/shm/amid
user /dev/shm/amid 2>/dev/null || true
told exec-shm /dev/shm/amid
touch $D/stop
wait $LOOP
sleep 1
GREW=$((($(cat $D/alerts/*.jsonl | wc -c) - SIZE) / 1024))
echo "$(cat $D/ran) starts; $((SIZE / 1024)) KiB of log when the room was used up, $GREW KiB more after that"
[ "$SIZE" -le $((5 * 1024 * 1024)) ] || fail "the log had $SIZE bytes"
[ "$GREW" -le 200 ] || fail "the log grew $GREW KiB after its room was used up"
told exec-shm /dev/shm/before

cat $D/alerts/*.jsonl | python3 -c '
import json, sys
floods = [a for a in map(json.loads, sys.stdin) if a["rule"] == "alert-flood"]
assert len(floods) == 1, floods
f = floods[0]
assert f["severity"] == "high" and f["event"]["rule"] == "exec-memfd" and not f["event"]["root"], f
assert f["process"]["uid"] == 1000, f
print(f["id"])
' >$D/id || fail "not one right alert-flood"
cli explain "$(cat $D/id)" >$D/x
cat $D/x
tr -s ' \n' '  ' <$D/x >$D/flat
assert_contains $D/flat "have used up their room in the log"
cli verify
echo "log_room: PASS"
