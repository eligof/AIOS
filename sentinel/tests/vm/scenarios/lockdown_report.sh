#!/bin/sh
# After a daemon dies and a new one starts, the gap and the per-hook denial
# counts are reported as a critical alert (spec 8.3). The daemon exits on
# SIGTERM only when PID 1 runs systemd-shutdown (S5 §1.2): the first ignores
# one; the second, told PID 1's own executable is systemd-shutdown, exits.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

mkdir -p /tmp/lk/rules /tmp/lk/alerts
cp ../manifest/sentinel/rules/*.toml /tmp/lk/rules/

# During the gap, lockdown allows exec only from the read-only /usr mount, so
# the replacement daemon has to live there -- which it does in production
# (/usr/bin/sentineld). The build tree is on another mount, so copy both
# binaries over before the lockdown starts.
cp ./target/debug/sentineld /usr/bin/sentineld-test || {
    echo "ASSERT FAIL: cannot install the daemon on the /usr mount"; exit 1; }
cp ./target/debug/sentinel /usr/bin/sentinel-test || {
    echo "ASSERT FAIL: cannot install the CLI on the /usr mount"; exit 1; }
DAEMON_BIN=/usr/bin/sentineld-test
CLI=/usr/bin/sentinel-test

start() { # n [flags]
    n=$1
    shift
    # --no-selfguard: with the self-guard on, nothing may signal the daemon
    # (spec 8.2), so the gap this scenario is about could not be created.
    "$DAEMON_BIN" \
        --no-selfguard "$@" \
        --config /nonexistent/sentinel.toml \
        --rules /tmp/lk/rules \
        --alerts /tmp/lk/alerts \
        --socket "/tmp/lk/sock$n" \
        --state /tmp/lk/state \
        >"/tmp/lk/out$n" 2>"/tmp/lk/err$n" &
    echo $!
}

D1=$(start 1)
wait_ready /tmp/lk/err1
grep -qF "sentineld: ready" /tmp/lk/err1 || { echo "ASSERT FAIL: first daemon not ready"; cat /tmp/lk/err1; exit 1; }

# SIGTERM from anyone while PID 1 is not systemd-shutdown: ignored.
kill -TERM "$D1"
sleep 1
[ -d "/proc/$D1" ] || { echo "ASSERT FAIL: the first daemon exited on SIGTERM"; exit 1; }
assert_contains /tmp/lk/err1 "SIGTERM ignored: PID 1 is not systemd-shutdown"
echo "the first daemon ignored SIGTERM"

# SIGKILL: no clean-up, so the heartbeat goes stale and the kernel locks down.
kill -9 "$D1"
sleep 8

# During the gap, a non-/usr exec must be refused (spec 8.3).
cp /bin/true /tmp/gap_test
if /tmp/gap_test 2>/dev/null; then
    echo "ASSERT FAIL: a non-/usr exec ran during the lockdown"
    exit 1
fi
echo "lockdown refused the /tmp exec"

# PID 1's own executable through its magic link (a path to it may resolve
# through another mount in this VM): it stands in for systemd-shutdown.
D2=$(start 2 --shutdown-exe /proc/1/exe)
wait_ready /tmp/lk/err2
grep -qF "sentineld: ready" /tmp/lk/err2 || { echo "ASSERT FAIL: second daemon not ready"; cat /tmp/lk/err2; exit 1; }

"$CLI" --socket /tmp/lk/sock2 alerts --json >/tmp/lk/alerts.json 2>&1
cat /tmp/lk/alerts.json
assert_contains /tmp/lk/alerts.json "lockdown-gap"
assert_contains /tmp/lk/alerts.json "critical"
assert_contains /tmp/lk/alerts.json '"rule": "unclean-restart"'

# The chain spans both daemons.
"$CLI" --socket /tmp/lk/sock2 verify >/tmp/lk/verify 2>&1 || {
    echo "ASSERT FAIL: chain broken across the restart"; cat /tmp/lk/verify; exit 1; }
assert_contains /tmp/lk/verify "alert chain is intact"

# PID 1's executable stands in for systemd-shutdown here: SIGTERM ends D2.
kill -TERM "$D2"
i=0
while [ -d "/proc/$D2" ] && ! grep -q '^State:[[:space:]]*Z' "/proc/$D2/status" 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: the second daemon did not exit on SIGTERM"; cat /tmp/lk/err2; exit 1; }
    sleep 0.1
done
# (D2 is not this shell's child: its exit status is the line it logs
# right before exit(0).)
assert_contains /tmp/lk/err2 "SIGTERM from systemd-shutdown; exiting"
echo "the second daemon exited on SIGTERM"
echo "lockdown_report: PASS"
