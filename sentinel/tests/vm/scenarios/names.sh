#!/bin/sh
# Runs inside the VM as root. Users name their programs, control groups and
# mount points, and nothing makes those names text. One byte that is no UTF-8
# (here \377) must hide nothing from Sentinel, whose files of the kernel's hold
# them:
#   1. A victim in a control group called x\377 is frozen, and released into
#      that very group. It used to count as gone, and ran on. So is one in a
#      group called x\r, which went by the name x.
#   2. A victim whose program is called marker\377 is frozen as well, its alert
#      says when it started, and `sentinel explain` finds it. A link called as
#      the program's name once looked, marker and U+FFFD, does not lend it the
#      name of the harmless program it leads to.
#   3. With a mount on /tmp/m\377 the rules on /dev/shm and /tmp stay. They
#      were taken out of the kernel: a start from /dev/shm went through.
#   4. The daemon starts again with that mount in place. It could not.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/nm
SOCK=$D/sock
ODD=$(printf '\377')
mkdir -p $D/rules $D/alerts
cat >$D/rules/nm.toml <<'TOML'
[[rule]]
id       = "freeze-marker"
desc     = "freeze anything that runs a marker"
on       = "exec"
severity = "high"
action   = "freeze"
match    = { exe = ["/tmp/nm/marker*"] }

[[rule]]
id       = "deny-shm"
desc     = "no exec from /dev/shm"
on       = "exec"
severity = "high"
action   = "deny"
match    = { exe_on = ["/dev/shm"] }

[[rule]]
id       = "deny-tmp"
desc     = "would refuse exec from /tmp"
on       = "exec"
severity = "low"
action   = "deny"
mode     = "audit"
match    = { exe_on = ["/tmp"] }
TOML
printf 'lockdown_after = "30s"\n' >$D/sentinel.toml
cp /usr/bin/sleep $D/marker
cp /usr/bin/sleep "$D/marker$ODD"
cp /usr/bin/true $D/plain
cp /usr/bin/true /dev/shm/t

fail() { echo "ASSERT FAIL: $1"; [ -z "${2:-}" ] || cat "$2"; exit 1; }
cli() { timeout 20 ./target/debug/sentinel --socket $SOCK "$@"; }
# The daemon is killed below, which the self-guard would refuse.
start() {
    ./target/debug/sentineld --no-selfguard --config $D/sentinel.toml --rules $D/rules \
        --alerts $D/alerts --socket $SOCK --state $D/state >$D/out 2>$D/err &
    DAEMON=$!
    wait_ready $D/err
}
# victim CGROUP PROGRAM: PROGRAM runs as a user in a control group of its own;
# VICTIM is its pid and QID its quarantine.
victim() {
    mkdir -p "/sys/fs/cgroup/$1"
    # shellcheck disable=SC2016
    sh -c 'echo $$ >"/sys/fs/cgroup/$1/cgroup.procs" &&
        exec setpriv --reuid=65534 --regid=65534 --clear-groups "$2" 60' x "$1" "$2" &
    VICTIM=$!
    i=0
    until QID=$(sed -n 's|^0::/aios-sentinel.slice/q-||p' /proc/$VICTIM/cgroup) && [ -n "$QID" ]; do
        i=$((i + 1))
        [ "$i" -le 50 ] || fail "$(printf '%s in %s' "$2" "$1" | cat -v) is not frozen" $D/err
        sleep 0.1
    done
}
# denied: a start from /dev/shm is refused.
denied() { ! /dev/shm/t 2>/dev/null; }

start

# --- 1. A control group ---------------------------------------------------------
for group in "x$ODD" "x$(printf '\r')"; do
    victim "$group" $D/marker
    echo "frozen out of $(printf %s "$group" | cat -v): $QID"
    cli quarantine release "$QID"
    [ "$(cat /proc/$VICTIM/cgroup)" = "0::/$group" ] ||
        fail "released into $(cat -v /proc/$VICTIM/cgroup)"
    kill -9 $VICTIM
    wait $VICTIM 2>/dev/null || true
done

# --- 2. A program ---------------------------------------------------------------
ln -s plain "$D/marker$(printf '\357\277\275')"
victim plain "$D/marker$ODD"
cli show "$QID" >$D/show
grep -q '"started_ns": [1-9]' $D/show || fail "its alert does not say when it started" $D/show
cli quarantine release "$QID"
cli explain "$QID" >$D/x
assert_contains $D/x "it is still running, as process $VICTIM"
kill -9 $VICTIM
wait $VICTIM 2>/dev/null || true

# --- 3. A mount -----------------------------------------------------------------
denied || fail "a start from /dev/shm goes through"
mkdir "/tmp/m$ODD"
mount -t tmpfs none "/tmp/m$ODD"
# The daemon looks at the mount table at each change, and every 5 s.
sleep 7
denied || fail "with the mount a start from /dev/shm goes through" $D/err
$D/plain
i=0
until cli alerts --json >$D/a.json && grep -q '"rule": "deny-tmp"' $D/a.json; do
    i=$((i + 1))
    [ "$i" -le 50 ] || fail "with the mount the rule on /tmp is gone" $D/err
    sleep 0.1
done
if grep -E "does not exist|cannot be looked at|re-resolve failed" $D/err; then
    fail "the mount kept the daemon from looking at its paths"
fi

# --- 4. A start with it ----------------------------------------------------------
kill -9 $DAEMON
wait $DAEMON 2>/dev/null || true
start
denied || fail "after the restart a start from /dev/shm goes through" $D/err
if grep -E "does not exist|cannot be looked at" $D/err; then
    fail "the restarted daemon could not look at its paths"
fi
cli alerts --json >$D/a.json
expect_criticals $D/a.json "unclean-restart 1" "unguarded-start 2"
cli verify
echo "names: PASS"
