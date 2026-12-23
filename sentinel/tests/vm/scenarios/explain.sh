#!/bin/sh
# Runs inside the VM as root. Spec 2026-12-23 §4: `sentinel explain` on real
# alerts of the real daemon.
#   1. A program called systemd, run from /tmp, is shown by its quoted path; one
#      whose name ends its quotes, breaks the line and clears the screen stays
#      inside them, and enters no command.
#   2. The commands `explain` prints work: `kill` ends the running program, and
#      then it says so; `quarantine kill` ends the frozen shell.
#   3. Without an id it explains the newest alert; an unknown id is an error.
#   4. The terminal line of a high alert names the command.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/ex
SOCK=$D/sock
mkdir -p $D/rules $D/alerts
cat >$D/rules/ex.toml <<'TOML'
[[rule]]
id       = "exec-tmp"
desc     = "Execution from /tmp or /var/tmp"
on       = "exec"
severity = "medium"
action   = "deny"
mode     = "audit"
match    = { exe_on = ["/tmp"] }

[[rule]]
id       = "reverse-shell"
desc     = "Shell or interpreter with stdio on a socket"
on       = "exec"
severity = "high"
action   = "freeze"
match    = { exe = ["/usr/bin/{bash,sh,zsh,dash}"], stdio_socket = true }
TOML
CC=$(command -v cc || command -v clang)
"$CC" -O2 -o $D/stdio_exec tests/vm/payloads/stdio_exec.c
# A terminal to broadcast to: script(1) gives one, and records what it is sent.
script -q -f -c "sleep 60" $D/tty >/dev/null 2>&1 &

./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $SOCK --state $D/state >$D/out 2>$D/err &
wait_ready $D/err

cli() { timeout 20 ./target/debug/sentinel --socket $SOCK "$@"; }
# alert RULE TEXT: the id of the newest RULE alert whose program's path holds TEXT.
alert() {
    i=0
    until cli alerts --json >$D/a.json && ID=$(python3 - $D/a.json "$1" "$2" <<'PY'
import json, sys
path, rule, part = sys.argv[1:4]
hits = [a["id"] for a in json.load(open(path))
        if a["rule"] == rule and part in a["process"]["exe"]]
print(hits[-1] if hits else sys.exit(1))
PY
    ); do
        i=$((i + 1))
        [ "$i" -le 50 ] || { echo "ASSERT FAIL: no $1 alert about $2"; cat $D/a.json; exit 1; }
        sleep 0.2
    done
}
# printed COMMAND: the line of $D/x that runs COMMAND, without `run0` (this is root).
printed() {
    grep -E "^ +(run0 )?$1" $D/x | sed 's/^ *//; s/^run0 //' | head -1
}
refuse() { # refuse TEXT: $D/x must not hold it
    if grep -qF -- "$1" $D/x; then echo "ASSERT FAIL: '$1' in"; cat $D/x; exit 1; fi
}

cp /usr/bin/sleep $D/systemd
$D/systemd 60 &
VICTIM=$!
alert exec-tmp /systemd
cli explain "$ID" >$D/x
cat $D/x
assert_contains $D/x "started \"$D/systemd\""
assert_contains $D/x "it is still running, as process $VICTIM"
refuse "started systemd"
KILL=$(printed "kill")
[ "$KILL" = "kill -9 $VICTIM" ] || { echo "ASSERT FAIL: printed '$KILL'"; exit 1; }
$KILL
wait $VICTIM 2>/dev/null || true
cli explain "$ID" >$D/x
assert_contains $D/x "it has ended. What it started may still run."
[ -z "$(printed kill)" ] || { echo "ASSERT FAIL: still suggests a kill"; exit 1; }

# The newest alert, by no id. Its name would end the quotes, start a line of
# its own that says to run something, and clear the screen.
EVIL=$(printf 'x" (a system program)\n                  run0 rm -rf ~\033[2J\nend')
cp /usr/bin/sleep "$D/$EVIL"
"$D/$EVIL" 60 &
alert exec-tmp "a system program"
cli explain >$D/x
assert_contains $D/x 'started "/tmp/ex/x\" (a system program)" ['
assert_contains $D/x '\u{1b}[2J'
if grep -qE '^ *run0 rm' $D/x || LC_ALL=C grep -q "$(printf '\033')" $D/x; then
    echo "ASSERT FAIL: a name spoke for itself"; cat -v $D/x; exit 1
fi

$D/stdio_exec tcp /usr/bin/bash -c "sleep 60; : ex-shell" >/dev/null 2>&1 &
alert reverse-shell /usr/bin/bash
cli explain "$ID" >$D/x
cat $D/x
assert_contains $D/x "its input and output are a network connection"
assert_contains $D/x "it is frozen"
PIDS=$(cat "/sys/fs/cgroup/aios-sentinel.slice/q-$ID/cgroup.procs")
[ -n "$PIDS" ] || { echo "ASSERT FAIL: nothing is frozen"; exit 1; }
KILL=$(printed "sentinel quarantine kill")
[ "$KILL" = "sentinel quarantine kill $ID" ] || { echo "ASSERT FAIL: printed '$KILL'"; exit 1; }
cli ${KILL#sentinel }
i=0
while [ -n "$(cat "/sys/fs/cgroup/aios-sentinel.slice/q-$ID/cgroup.procs" 2>/dev/null)" ]; do
    i=$((i + 1))
    [ "$i" -le 25 ] || { echo "ASSERT FAIL: the frozen shell lives"; exit 1; }
    sleep 0.2
done
cli explain "$ID" >$D/x
assert_contains $D/x "Sentinel has killed it"
[ -z "$(printed 'sentinel quarantine')" ] || { echo "ASSERT FAIL: still suggests it"; exit 1; }

if cli explain 01JCZZZZZZZZZZZZZZZZZZZZZZ >$D/x 2>&1; then
    echo "ASSERT FAIL: explained an unknown alert"; exit 1
fi
assert_contains $D/x "no alert with id 01JCZZZZZZZZZZZZZZZZZZZZZZ"
assert_contains $D/tty "sentinel explain $ID"
echo "explain: PASS"
