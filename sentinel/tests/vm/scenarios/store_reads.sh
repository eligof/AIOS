#!/bin/sh
# Runs inside the VM as root. S5 §2.6 (review): a read method holds the
# daemon lock only to copy what it needs. Status reads no store at all;
# ListAlerts, GetAlert and VerifyChain take the store's files as they are
# (open, with their lengths) and read and verify them after the lock is
# released. So against a 32 MiB store the drain -- and with it the
# heartbeat -- goes on, and the lockdown (lockdown_after 2 s) never arms.
# The old read methods read and verified the whole store under the lock:
# three Status calls against a 16 MiB store armed it, and an unprivileged
# user can grow the store.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/sr
mkdir -p $D/rules
# A valid chain of realistic records (~800 B each): 32 MiB in one rotated
# file and one record in the live file, which is all `open` reads.
N=$(python3 -I - $D/alerts 32 <<'PY'
import hashlib
import json
import os
import sys

d, mb = sys.argv[1], int(sys.argv[2])
os.makedirs(d, mode=0o700, exist_ok=True)


def canon(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def rec(i, prev):
    a = {
        "id": "a-%012d" % i,
        "ts": "2026-12-04T10:%02d:%02d.%03dZ" % (i // 60000 % 60, i // 1000 % 60, i % 1000),
        "rule": "deny-net",
        "severity": "high",
        "action": "deny",
        "mode": "enforce",
        "outcome": "denied",
        "process": {"pid": 1000 + i % 30000, "exe": "/usr/bin/curl",
                    "argv": "curl http://10.0.2.99:9/ -o /dev/null --retry 0",
                    "uid": 1000, "unit": "user@1000.service"},
        "ancestors": [{"pid": 900, "exe": "/usr/bin/bash", "uid": 1000},
                      {"pid": 1, "exe": "/usr/lib/systemd/systemd", "uid": 0}],
        "event": {"on": "connect", "family": 2, "addr": "10.0.2.99", "port": 9},
        "context": [{"kind": "dns", "name": "example.invalid"}],
        "prev_hash": prev,
    }
    a["hash"] = hashlib.sha256(canon(a).encode()).hexdigest()
    return a


prev, i = "0" * 64, 0
with open(os.path.join(d, "alerts.1.jsonl"), "w") as out:
    size = 0
    while size < mb << 20:
        a = rec(i, prev)
        i, prev = i + 1, a["hash"]
        line = json.dumps(a, separators=(",", ":")) + "\n"
        out.write(line)
        size += len(line)
with open(os.path.join(d, "alerts.jsonl"), "w") as out:
    out.write(json.dumps(rec(i, prev), separators=(",", ":")) + "\n")
print(i + 1)
PY
)
cat >$D/rules/min.toml <<'TOML'
[[rule]]
id       = "module-load"
desc     = "a kernel module was loaded"
on       = "module"
severity = "medium"
action   = "alert"
match    = { any = true }
TOML
printf 'lockdown_after = "2s"\n' >$D/sentinel.toml
# On /usr, so a lockdown would fail the asserts, not the CLI.
cp ./target/debug/sentinel /usr/bin/sentinel-sr || {
    echo "ASSERT FAIL: cannot install the CLI on the /usr mount"; exit 1; }
CLI="/usr/bin/sentinel-sr --socket $D/sock"
cp /bin/true $D/t

./target/debug/sentineld --config $D/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock --state $D/state >$D/out 2>$D/err &
wait_ready $D/err

# An exec off /usr every 0.1 s: only a lockdown refuses it, and its events
# keep the drain taking the daemon lock.
(
    ran=0
    refused=0
    while [ ! -e $D/stop ]; do
        if $D/t 2>/dev/null; then ran=$((ran + 1)); else refused=$((refused + 1)); fi
        sleep 0.1
    done
    echo "ran=$ran refused=$refused" >$D/probe.out
) &
PROBE=$!

took() { # label start-ns
    echo "$1 took $(( ($(date +%s%N) - $2) / 1000000 )) ms"
}
worst=0
for n in 1 2 3 4 5; do
    t0=$(date +%s%N)
    timeout 60 $CLI status >$D/status$n 2>&1 || {
        echo "ASSERT FAIL: status $n failed"; cat $D/status$n; touch $D/stop; exit 1; }
    ms=$(( ($(date +%s%N) - t0) / 1000000 ))
    [ "$ms" -gt "$worst" ] && worst=$ms
done
echo "5 Status calls against a $N-record store, the slowest $worst ms"
t0=$(date +%s%N)
timeout 120 $CLI alerts --json --limit 100 >$D/alerts.json 2>&1 || {
    echo "ASSERT FAIL: ListAlerts failed"; head -c 2000 $D/alerts.json; touch $D/stop; exit 1; }
took ListAlerts "$t0"
t0=$(date +%s%N)
timeout 120 $CLI show a-000000000000 >$D/show 2>&1 || {
    echo "ASSERT FAIL: GetAlert failed"; cat $D/show; touch $D/stop; exit 1; }
took GetAlert "$t0"
assert_contains $D/show "a-000000000000"
t0=$(date +%s%N)
timeout 120 $CLI verify >$D/verify 2>&1 || {
    echo "ASSERT FAIL: VerifyChain failed"; cat $D/verify; touch $D/stop; exit 1; }
took VerifyChain "$t0"
records=$(sed -n 's/^alert chain is intact (\([0-9]*\) record(s))$/\1/p' $D/verify)
[ "${records:-0}" -ge "$N" ] || {
    echo "ASSERT FAIL: verify: $(cat $D/verify), want at least $N records"; touch $D/stop; exit 1; }
echo "alert chain is intact: $records records"

touch $D/stop
wait $PROBE
grep -Eq '^ran=[1-9][0-9]* refused=0$' $D/probe.out || {
    echo "ASSERT FAIL: the lockdown armed while the store was read: $(cat $D/probe.out)"; exit 1; }
echo "the lockdown never armed: $(cat $D/probe.out)"
[ "$worst" -lt 1000 ] || { echo "ASSERT FAIL: a Status call took $worst ms: it read the store"; exit 1; }
timeout 20 $CLI status >$D/status_end 2>&1
grep -E "^lockdown +false$" $D/status_end || { echo "ASSERT FAIL: status: $(cat $D/status_end)"; exit 1; }
expect_criticals $D/alerts.json
echo "store_reads: PASS"
