#!/bin/sh
# Runs inside the VM as root.
# LoadGeneration, as aios apply sends it (the rule files themselves), swaps a
# valid rule set and alerts about it, and refuses an invalid one while the
# running rules stay loaded (spec 11.3).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/ap
CLI="./target/debug/sentinel --socket $D/sock"
# The Status snapshot is rebuilt by the heartbeat thread every 500 ms, so a
# swap shows in status within a tick: poll for it, bounded.
status_until() { # status_until FILE GENERATION
    j=0
    while :; do
        timeout 20 $CLI status >"$1" 2>&1 || { echo "ASSERT FAIL: status failed"; cat "$1"; exit 1; }
        grep -qF "generation     $2" "$1" && return 0
        j=$((j + 1))
        [ "$j" -le 20 ] || return 0
        sleep 0.2
    done
}

mkdir -p $D/rules $D/alerts
cat >$D/rules/r.toml <<'TOML'
[[rule]]
id       = "r"
desc     = "before the swap"
on       = "exec"
severity = "high"
action   = "freeze"
match    = { exe = ["/tmp/never-run"] }
TOML

./target/debug/sentineld \
    --config /nonexistent/sentinel.toml \
    --rules $D/rules \
    --alerts $D/alerts \
    --socket $D/sock \
    --state $D/state \
    >$D/out 2>$D/err &
DAEMON=$!

i=0
until grep -qF "sentineld: ready" $D/err 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: never became ready"; cat $D/err; exit 1; }
    sleep 0.2
done

timeout 20 $CLI status >$D/status0 2>&1 || { echo "ASSERT FAIL: status failed"; cat $D/status0; exit 1; }
cat $D/status0
assert_contains $D/status0 "rules          0 kernel, 1 user"

# A valid change: the action flips and a second rule arrives.
cat >$D/rules/r.toml <<'TOML'
[[rule]]
id       = "r"
desc     = "before the swap"
on       = "exec"
severity = "high"
action   = "kill"
match    = { exe = ["/tmp/never-run"] }

[[rule]]
id       = "r2"
desc     = "added by the swap"
on       = "exec"
severity = "high"
action   = "alert"
match    = { exe = ["/tmp/never-run-2"] }
TOML
timeout 20 $CLI load-generation gen-7 $D/rules >$D/out1 2>&1 || {
    echo "ASSERT FAIL: valid load-generation failed"; cat $D/out1; exit 1; }
cat $D/out1
assert_contains $D/out1 "r: action freeze → kill"

timeout 20 $CLI alerts --json >$D/alerts.json 2>&1 || {
    echo "ASSERT FAIL: alerts failed"; cat $D/alerts.json; exit 1; }
cat $D/alerts.json
assert_contains $D/alerts.json "config-changed"
assert_contains $D/alerts.json "gen-7"
assert_contains $D/alerts.json "critical"

status_until $D/status1 gen-7
cat $D/status1
assert_contains $D/status1 "generation     gen-7"
assert_contains $D/status1 "rules          0 kernel, 2 user"

# An invalid set is refused with the validator's message.
cat >$D/rules/r.toml <<'TOML'
[[rule]]
id       = "r"
desc     = "invalid"
on       = "exec"
severity = "high"
action   = "kill"
match    = { nope = true }
TOML
if timeout 20 $CLI load-generation gen-8 $D/rules >$D/out2 2>&1; then
    echo "ASSERT FAIL: invalid load-generation succeeded"; cat $D/out2; exit 1
fi
cat $D/out2
assert_contains $D/out2 "InvalidRules"
assert_contains $D/out2 "nope"

# The running rules stay loaded.
sleep 1
status_until $D/status2 gen-7
assert_contains $D/status2 "generation     gen-7"
assert_contains $D/status2 "rules          0 kernel, 2 user"

# The same valid set again diffs against the swapped one: nothing changed.
cat >$D/rules/r.toml <<'TOML'
[[rule]]
id       = "r"
desc     = "before the swap"
on       = "exec"
severity = "high"
action   = "kill"
match    = { exe = ["/tmp/never-run"] }

[[rule]]
id       = "r2"
desc     = "added by the swap"
on       = "exec"
severity = "high"
action   = "alert"
match    = { exe = ["/tmp/never-run-2"] }
TOML
timeout 20 $CLI load-generation gen-9 $D/rules >$D/out3 2>&1 || {
    echo "ASSERT FAIL: repeat load-generation failed"; cat $D/out3; exit 1; }
cat $D/out3
assert_contains $D/out3 "no rule changes"

# The config rides along: same rules, a changed storm_brake -> a config-changed
# alert naming the [sentinel] line and the manifest commit. Config changes
# apply after a reboot, so the line says so.
count_cc() {
    timeout 20 $CLI alerts --json >$D/alerts2.json 2>&1 || {
        echo "ASSERT FAIL: alerts failed"; cat $D/alerts2.json; exit 1; }
    grep -c '"rule": "config-changed"' $D/alerts2.json || true
}
printf 'storm_brake = 7\n' >$D/sentinel.toml
before=$(count_cc)
timeout 20 $CLI load-generation gen-10 $D/rules --config $D/sentinel.toml --commit cafe123 >$D/out4 2>&1 || {
    echo "ASSERT FAIL: config load-generation failed"; cat $D/out4; exit 1; }
cat $D/out4
assert_contains $D/out4 "[sentinel] storm_brake 5 → 7 (after reboot)"
after=$(count_cc)
[ "$after" -eq $((before + 1)) ] || { echo "ASSERT FAIL: config change raised no alert ($before -> $after)"; exit 1; }
assert_contains $D/alerts2.json "[sentinel] storm_brake"
assert_contains $D/alerts2.json "manifest commit cafe123"

# The identical load again: nothing changed, so no new alert (the generation
# is still recorded).
timeout 20 $CLI load-generation gen-11 $D/rules --config $D/sentinel.toml --commit cafe123 >$D/out5 2>&1 || {
    echo "ASSERT FAIL: repeat config load-generation failed"; cat $D/out5; exit 1; }
cat $D/out5
assert_contains $D/out5 "no rule changes"
again=$(count_cc)
[ "$again" -eq "$after" ] || { echo "ASSERT FAIL: an unchanged load raised an alert ($after -> $again)"; exit 1; }
status_until $D/status3 gen-11
assert_contains $D/status3 "generation     gen-11"

# An invalid config is refused whole.
printf 'storm_brake = 0\n' >$D/bad.toml
if timeout 20 $CLI load-generation gen-12 $D/rules --config $D/bad.toml >$D/out6 2>&1; then
    echo "ASSERT FAIL: invalid config accepted"; cat $D/out6; exit 1
fi
assert_contains $D/out6 "sentinel.toml"

kill -TERM "$DAEMON" 2>/dev/null || true
echo "apply_generation: PASS"
