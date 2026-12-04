#!/bin/sh
# Runs inside the VM as root. S5 §2.3: quarantines survive a restart. A
# process from a service is frozen and gets a record with a deadline; the
# daemon is SIGKILLed; a frozen q-* cgroup nobody recorded is added; the
# next daemon adopts both -- the first from its record, the orphan with a
# fresh deadline and a critical quarantine-orphan alert -- and kills each at
# its deadline (quarantine-expired). The old daemon kept quarantines in
# memory only: the next one knew nothing of them, and a frozen service
# stalled whatever waited on it.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/qa
cli() { timeout 20 ./target/debug/sentinel --socket $D/sock "$@"; }
SLICE=/sys/fs/cgroup/aios-sentinel.slice
mkdir -p $D/rules $D/alerts
cat >$D/rules/freeze.toml <<'TOML'
[[rule]]
id       = "freeze-marker"
desc     = "Freeze anything exec'ing the marker binary"
on       = "exec"
severity = "high"
action   = "freeze"
match    = { exe = ["/tmp/qa/marker"] }
TOML
cp /bin/sleep $D/marker
# The restart lands well inside lockdown_after; the deadlines are short.
printf 'lockdown_after = "30s"\nservice_freeze_timeout = "15s"\n' >$D/sentinel.toml

start() { # start N: --no-selfguard, so the scenario may SIGKILL it
    ./target/debug/sentineld --no-selfguard --config $D/sentinel.toml --rules $D/rules \
        --alerts $D/alerts --socket $D/sock --state $D/state >"$D/out$1" 2>"$D/err$1" &
    DAEMON=$!
    wait_ready "$D/err$1"
}
dead() { # dead PID: gone, or a zombie
    s=$(awk '{print $3}' "/proc/$1/stat" 2>/dev/null) || return 0
    [ -z "$s" ] || [ "$s" = Z ]
}

start 1
# A process from a service. The VM has no systemd: make the .service cgroup.
mkdir -p /sys/fs/cgroup/qa-victim.service
# shellcheck disable=SC2016 # the inner sh expands its own $$
sh -c 'echo $$ >/sys/fs/cgroup/qa-victim.service/cgroup.procs; exec /tmp/qa/marker 300' &
VICTIM=$!
i=0
until cli quarantine list 2>/dev/null | grep -qF "root pid"; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: nothing quarantined"; cat $D/err1; exit 1; }
    sleep 0.2
done
QID=$(cli quarantine list | awk '{print $1; exit}')
echo "quarantine $QID"
REC=/run/aios-sentinel/quarantine/$QID.json
[ -f "$REC" ] || { echo "ASSERT FAIL: no record $REC"; ls -la /run/aios-sentinel/quarantine; exit 1; }
cat "$REC"; echo
grep -q '"deadlineNs":[0-9]' "$REC" || { echo "ASSERT FAIL: a service's quarantine has no deadline"; exit 1; }
grep -qF 'qa-victim.service' "$REC" || { echo "ASSERT FAIL: the record lacks the origin cgroup"; exit 1; }

# A frozen q-* cgroup nobody recorded.
mkdir $SLICE/q-orphan
# shellcheck disable=SC2016 # the inner sh expands its own $$
sh -c 'echo $$ >'"$SLICE"'/q-orphan/cgroup.procs; exec sleep 300' &
ORPHAN=$!
i=0
until grep -qx "$ORPHAN" $SLICE/q-orphan/cgroup.procs; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: the orphan never joined its cgroup"; exit 1; }
    sleep 0.1
done
echo 1 >$SLICE/q-orphan/cgroup.freeze

# The first daemon dies without a word.
kill -9 "$DAEMON"
wait "$DAEMON" || true

start 2
cat $D/err2
assert_contains $D/err2 "adopted quarantine $QID"
assert_contains $D/err2 "adopted quarantine orphan"
cli quarantine list >$D/list2 2>&1
cat $D/list2
assert_contains $D/list2 "$QID"
assert_contains $D/list2 "orphan"
grep -qx 1 "$SLICE/q-$QID/cgroup.freeze" || { echo "ASSERT FAIL: the adopted quarantine is not frozen"; exit 1; }
dead "$VICTIM" && { echo "ASSERT FAIL: the victim died before its deadline"; exit 1; }

# A record-less quarantine knows no origin: Release refuses it, unchanged.
rc=0
cli quarantine release orphan >$D/rel 2>&1 || rc=$?
cat $D/rel
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: an orphan quarantine was released"; exit 1; }
assert_contains $D/rel "without a record"
grep -qx 1 "$SLICE/q-orphan/cgroup.freeze" || { echo "ASSERT FAIL: the refused release thawed the orphan"; exit 1; }

# The deadlines: the recorded one (15 s after the freeze), the orphan's
# (15 s after the restart).
i=0
until dead "$VICTIM" && dead "$ORPHAN"; do
    i=$((i + 1))
    [ "$i" -le 150 ] || { echo "ASSERT FAIL: a deadline did not kill its quarantine"; cat $D/err2; exit 1; }
    sleep 0.2
done
echo "both quarantines were killed at their deadlines"
cli alerts --json >$D/alerts.json 2>&1
n=$(grep -c '"rule": "quarantine-expired"' $D/alerts.json || true)
[ "$n" -eq 2 ] || { echo "ASSERT FAIL: $n quarantine-expired alerts, want 2"; exit 1; }
# The restart came back inside lockdown_after: no gap, but still news.
if grep -qF '"rule": "lockdown-gap"' $D/alerts.json; then
    echo "ASSERT FAIL: a quick restart reported a lockdown gap"; exit 1
fi
expect_criticals $D/alerts.json "quarantine-orphan 1" "unclean-restart 1" "unguarded-start 2"
echo "quarantine_adopt: PASS"
