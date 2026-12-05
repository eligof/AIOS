#!/bin/sh
# Runs inside the VM as root. A degraded start -- an LSM program the kernel
# refuses, stood in for by the debug-only --test-skip-attach -- keeps what
# did attach and says which: the programs before the refused one still
# enforce (an exec rule still denies), and the degraded alert names the
# attached and the missing. Its pins are whole for what it holds, so the
# mount watch leaves them alone however often the mount table changes. The
# old watch expected every LSM link, found the pin set short on every pass
# and pinned it all again -- a fresh bpffs on /sys/fs/bpf each time, more
# held fds, a critical bpffs-tamper alert -- until the daemon ran out of
# file descriptors.
#
# Then a restart (S5 §2 review F2). That first instance refused `open`,
# before the anchor (guard_umount): it leaves no live kernel side, and the
# next start replaces its pins. That one, with the guard on, refuses `bpf`,
# the last LSM program; it crashes, and its restart drives the live side it
# left -- degraded, the same alert, the guard holding. The old restart took
# a pin set short of one link for a first start and refused to load a
# second kernel side, every time: under Restart=always the unit failed and
# the lockdown armed for the rest of the boot.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/ds
CLI=./target/debug/sentinel
mkdir -p $D/rules $D/alerts $D/m $D/fs
mount -t tmpfs none $D/fs
# lockdown_after 30 s: each start below comes well within it of the crash
# before it (the lockdown would refuse an exec off /usr).
printf 'lockdown_after = "30s"\n' >$D/sentinel.toml
cat >$D/rules/deny.toml <<'TOML'
[[rule]]
id       = "deny-shm"
desc     = "no exec from /dev/shm"
on       = "exec"
severity = "low"
action   = "deny"
match    = { exe_on = ["/dev/shm"] }
TOML
cp /bin/true /dev/shm/t
# The bpffs mounts on /sys/fs/bpf, and the daemon's open fds.
bpffs() { awk '$5 == "/sys/fs/bpf"' /proc/self/mountinfo | wc -l; }
fds() { find /proc/"$DAEMON"/fd -mindepth 1 | wc -l; }

# `open` is the 7th of the 40 LSM programs: exec and connect come before it.
./target/debug/sentineld --no-selfguard --test-skip-attach open \
    --config $D/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock --state $D/state >$D/out 2>$D/err &
DAEMON=$!
wait_ready $D/err
assert_contains $D/err "sentineld: LSM open (file_open) did not attach: skipped (--test-skip-attach)"
assert_contains $D/err "sentineld: ready (degraded)"
mounts0=$(bpffs)
fds0=$(fds)
echo "ready, degraded: $mounts0 bpffs on /sys/fs/bpf, $fds0 fds"

# What attached still enforces.
rc=0; /dev/shm/t || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: exec from /dev/shm ran: the exec program attached"; exit 1; }
echo "exec from /dev/shm refused (exit $rc)"
# What it holds, it pinned: exec and connect, not open.
L=/sys/fs/bpf/aios-sentinel/links
if [ ! -e $L/exec ] || [ ! -e $L/connect ] || [ -e $L/open ]; then
    echo "ASSERT FAIL: the pinned links are not what attached: $(find $L -mindepth 1 -printf '%f ')"; exit 1
fi
echo "pinned links: $(find $L -mindepth 1 | wc -l), exec and connect among them, open not"

# The watch wakes on every change of the mount table and every 5 s: give it
# ten changes and three idle passes.
i=0
while [ "$i" -lt 10 ]; do
    mount -t tmpfs none $D/m
    umount $D/m
    i=$((i + 1))
    sleep 0.2
done
sleep 15 # three of the watch's idle passes, not a readiness wait

kill -0 "$DAEMON" 2>/dev/null || { echo "ASSERT FAIL: the daemon died"; tail -5 $D/err; exit 1; }
mounts1=$(bpffs)
fds1=$(fds)
echo "after the watch's passes: $mounts1 bpffs on /sys/fs/bpf, $fds1 fds"
[ "$mounts1" -eq "$mounts0" ] || { echo "ASSERT FAIL: the watch mounted bpffs again ($mounts0 -> $mounts1)"; exit 1; }
[ "$fds1" -le $((fds0 + 4)) ] || { echo "ASSERT FAIL: the daemon's fds grew ($fds0 -> $fds1)"; exit 1; }
if grep -F "mount watch" $D/err; then
    echo "ASSERT FAIL: the mount watch acted on a whole pin set"; exit 1
fi

timeout 20 $CLI --socket $D/sock alerts --json >$D/alerts.json
expect_criticals $D/alerts.json "degraded 1" "unguarded-start 1"
python3 -I - $D/alerts.json <<'PY'
import json, sys

a = [x for x in json.load(open(sys.argv[1])) if x["rule"] == "degraded"][0]
ev = a["event"]
print("degraded:", a["message"])
assert ev["missing"][0] == "open", ev
assert "exec" in ev["attached"] and "connect" in ev["attached"], ev
assert "open" not in ev["attached"] and "exec" not in ev["missing"], ev
assert "no deny" not in a["message"], a["message"]
PY

# (2) The first instance dies; a first start with the guard on replaces its
#     pins (no anchor: no live side) and refuses `bpf`. The trusted binary,
#     static, on a fresh tmpfs (spike row f), so its restart earns the mark.
kill -9 "$DAEMON"
wait "$DAEMON" || true
BIN=$D/fs/sentineld
strip --strip-debug -o $BIN ./target/x86_64-unknown-linux-gnu/debug/sentineld
start() { # start N [FLAGS]
    n=$1
    shift
    $BIN "$@" --test-crash-on "$D/crash$n" --config $D/sentinel.toml --rules $D/rules \
        --alerts $D/alerts --socket $D/sock --state $D/state >"$D/out$n" 2>"$D/err$n" &
    DAEMON=$!
    wait_ready "$D/err$n"
}
start 2 --test-skip-attach bpf
assert_contains $D/err2 "sentineld: LSM bpf (bpf) did not attach: skipped (--test-skip-attach)"
assert_contains $D/err2 "sentineld: ready (degraded)"
if grep -qF "reusing the pinned kernel side" $D/err2; then
    echo "ASSERT FAIL: a start after a degraded instance without its anchor reused the pins"; exit 1
fi
if [ ! -e $L/guard_umount ] || [ -e $L/bpf ]; then
    echo "ASSERT FAIL: the pinned links are not what attached: $(find $L -mindepth 1 -printf '%f ')"; exit 1
fi
echo "a guarded first start, degraded after its anchor: $(find $L -mindepth 1 | wc -l) links pinned, bpf not"

# (3) It crashes; the restart drives the live side it left, degraded.
touch $D/crash2
wait "$DAEMON" || true
start 3
cat $D/err3
assert_contains $D/err3 "reusing the pinned kernel side"
assert_contains $D/err3 "sentineld: restart: the pinned kernel side is degraded: bpf is not pinned"
assert_contains $D/err3 "sentineld: ready (degraded)"
[ "$(cat $D/state)" = degraded ] || { echo "ASSERT FAIL: state is $(cat $D/state)"; exit 1; }
if kill -9 "$DAEMON" 2>/dev/null; then
    echo "ASSERT FAIL: root killed the degraded restart: the guard is off"; exit 1
fi
[ -d "/proc/$DAEMON" ] || { echo "ASSERT FAIL: the degraded restart is gone"; exit 1; }
rc=0; /dev/shm/t || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: exec from /dev/shm ran after the restart"; exit 1; }
echo "the degraded restart is up: root's SIGKILL refused, exec from /dev/shm refused (exit $rc)"

i=0
until timeout 20 $CLI --socket $D/sock alerts --json 2>/dev/null | grep -qF '"guard": "signal"'; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: the refused SIGKILL was not alerted"; exit 1; }
    sleep 0.2
done
timeout 20 $CLI --socket $D/sock alerts --json >$D/alerts3.json
# degraded: one per start; unguarded-start: the first's --no-selfguard;
# unclean-restart and self-guard (the refused kill): the restart's.
expect_criticals $D/alerts3.json "degraded 3" "self-guard 1" "unclean-restart 1" "unguarded-start 1"
python3 -I - $D/alerts3.json <<'PY'
import json, sys

a = [x for x in json.load(open(sys.argv[1])) if x["rule"] == "degraded"][-1]
ev = a["event"]
print("the restart's degraded:", a["message"])
assert ev["missing"] == ["bpf"], ev
assert "guard_umount" in ev["attached"] and "exec" in ev["attached"], ev
PY
echo "degraded_start: PASS"
