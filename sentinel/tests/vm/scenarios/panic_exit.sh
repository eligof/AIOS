#!/bin/sh
# Runs inside the VM as root. S5 §2.6 (review): a panic in any thread ends
# the daemon. A thread that panicked used to die alone: the heartbeat beat
# on for a daemon whose DNS monitor, mount watch or upkeep had stopped,
# and a drain that met the poisoned lock left a lockdown no restart could
# clear, the process living on. Now the panic hook exits 70 at once, and
# the unit's Restart=always brings the daemon back onto its pins. The
# panic comes from a debug-only thread that holds no lock; the self-guard
# is on (an `_exit`, unlike `abort`, needs no signal it would refuse).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/pe
mkdir -p $D/rules $D/alerts
cat >$D/rules/min.toml <<'TOML'
[[rule]]
id       = "module-load"
desc     = "a kernel module was loaded"
on       = "module"
severity = "medium"
action   = "alert"
match    = { any = true }
TOML

./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state --test-panic-on $D/panic \
    >$D/out 2>$D/err &
DAEMON=$!
wait_ready $D/err

touch $D/panic
i=0
until grep -q '^State:[[:space:]]*Z' "/proc/$DAEMON/status" 2>/dev/null || [ ! -d "/proc/$DAEMON" ]; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: the daemon lives on after a thread panicked"; cat $D/err; exit 1; }
    sleep 0.1
done
rc=0
wait "$DAEMON" || rc=$?
[ "$rc" -eq 70 ] || { echo "ASSERT FAIL: the daemon exited $rc, not 70"; cat $D/err; exit 1; }
[ ! -d "/proc/$DAEMON" ] || { echo "ASSERT FAIL: the daemon is still running"; exit 1; }
assert_contains $D/err "test panic ($D/panic appeared)"
assert_contains $D/err "sentineld: a thread panicked; exiting for a restart"
echo "a panic in a thread holding no lock: the daemon exited 70 and is gone"
echo "panic_exit: PASS"
