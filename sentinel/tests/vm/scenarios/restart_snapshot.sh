#!/bin/sh
# Runs inside the VM as root. S5 §2.4 (A): a restart re-runs from the
# snapshot the boot's first start wrote, never from its own command line and
# /etc. Here a "drop-in" restarts the crashed daemon with --no-selfguard
# --no-enforce, an empty rule directory, another config (enable = false,
# lockdown_after 30 s, a bpf loader added) and other alert, socket and state
# paths. The restart keeps the guard (root's SIGKILL is refused), the
# enforcing rules (exec from /dev/shm still refused), lockdown_after 10 s
# and the first start's paths, stays up despite enable = false, and raises
# one critical restart-config-ignored naming every field. The old restart
# wrote CONFIG whole from its own flags: the drop-in turned the guard off.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/rs
cli() { timeout 20 ./target/debug/sentinel --socket $D/sock "$@"; }
mkdir -p $D/rules $D/empty $D/alerts $D/fs
mount -t tmpfs none $D/fs
cat >$D/rules/deny.toml <<'TOML'
[[rule]]
id       = "deny-shm"
desc     = "no exec from /dev/shm"
on       = "exec"
severity = "low"
action   = "deny"
match    = { exe_on = ["/dev/shm"] }
TOML
printf 'lockdown_after = "10s"\n' >$D/sentinel.toml
printf 'enable = false\nlockdown_after = "30s"\nbpf_loaders = ["/bin/sh"]\n' >$D/loose.toml
cp /bin/true /dev/shm/t
cp /bin/true $D/t
# The trusted daemon, static as packaged, on a fresh tmpfs (spike row f): a
# restart is trusted only from an exec of the recorded file.
BIN=$D/fs/sentineld
strip --strip-debug -o $BIN ./target/x86_64-unknown-linux-gnu/debug/sentineld

dead() { # dead PID: gone, or a zombie
    s=$(awk '{print $3}' "/proc/$1/stat" 2>/dev/null) || return 0
    [ -z "$s" ] || [ "$s" = Z ]
}

$BIN --config $D/sentinel.toml --rules $D/rules --alerts $D/alerts --socket $D/sock \
    --state $D/state --test-crash-on $D/crash1 >$D/out1 2>$D/err1 &
D1=$!
wait_ready $D/err1
rc=0
/dev/shm/t || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: exec from /dev/shm ran"; exit 1; }
[ -f /run/aios-sentinel/live/snapshot.json ] || {
    echo "ASSERT FAIL: the first start wrote no snapshot"; exit 1; }
echo "first start: exec from /dev/shm refused, snapshot written"

touch $D/crash1
wait "$D1" || true

# The drop-in's restart.
$BIN --no-selfguard --no-enforce --config $D/loose.toml --rules $D/empty --alerts $D/alerts2 \
    --socket $D/sock2 --state $D/state2 --test-crash-on $D/crash2 >$D/out2 2>$D/err2 &
D2=$!
wait_ready $D/err2
cat $D/err2
assert_contains $D/err2 "reusing the pinned kernel side"
assert_contains $D/err2 "restart: running from this boot's snapshot"
assert_contains $D/err2 "restart: ignoring --no-selfguard, --no-enforce, --config, --rules, --alerts, --socket, --state, sentinel.toml, rule files"
[ -S $D/sock ] || { echo "ASSERT FAIL: the restart does not serve the first start's socket"; exit 1; }
if [ -e $D/sock2 ] || [ -e $D/state2 ] || [ -e $D/alerts2 ]; then
    echo "ASSERT FAIL: the restart used a path of its own"; exit 1
fi
[ "$(cat $D/state)" = ok ] || { echo "ASSERT FAIL: state: $(cat $D/state)"; exit 1; }
echo "the restart serves the first start's socket, state and store"

# The guard stayed on.
if kill -9 "$D2" 2>/dev/null; then
    echo "ASSERT FAIL: --no-selfguard took effect: root killed the restart"; exit 1
fi
dead "$D2" && { echo "ASSERT FAIL: the restart is gone"; exit 1; }
echo "the guard stayed on: root's SIGKILL refused"
# The rules and enforce stayed.
rc=0
/dev/shm/t || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: --no-enforce or the empty rules took effect"; exit 1; }
echo "the rules and enforce stayed: exec from /dev/shm refused"

i=0
until cli alerts --json 2>/dev/null | grep -qF '"guard": "signal"'; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: the refused SIGKILL was not alerted"; exit 1; }
    sleep 0.2
done
cli alerts --json >$D/alerts.json
python3 - $D/alerts.json <<'PY'
import json
import sys

want = ["--no-selfguard", "--no-enforce", "--config", "--rules", "--alerts", "--socket",
        "--state", "sentinel.toml", "rule files"]
got = [a for a in json.load(open(sys.argv[1])) if a["rule"] == "restart-config-ignored"]
if len(got) != 1 or got[0]["event"].get("ignored") != want:
    print("ASSERT FAIL: restart-config-ignored:", [a["event"] for a in got])
    sys.exit(1)
print("restart-config-ignored names:", ", ".join(want))
PY
expect_criticals $D/alerts.json "restart-config-ignored 1" "self-guard 1" "unclean-restart 1"

# lockdown_after stayed 10 s, not the drop-in's 30 s.
t0=$(date +%s%N)
touch $D/crash2
wait "$D2" || true
i=0
while $D/t 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 150 ] || { echo "ASSERT FAIL: no lockdown 30 s after the crash"; exit 1; }
    sleep 0.2
done
ms=$(( ($(date +%s%N) - t0) / 1000000 ))
if [ "$ms" -lt 8000 ] || [ "$ms" -ge 20000 ]; then
    echo "ASSERT FAIL: lockdown after $ms ms, want ~10 s"; exit 1
fi
echo "the lockdown armed $ms ms after the restart crashed"
echo "restart_snapshot: PASS"
