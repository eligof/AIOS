#!/bin/sh
# Runs inside the VM as root. S5 §2.2: the final SIGTERM. With every guard
# on, only PID 1 running systemd-shutdown may signal the daemon (§1.2). Its
# SIGTERM makes the daemon cgroup.kill every quarantine (a frozen task
# ignores SIGTERM: systemd-shutdown would wait its timeout out on it),
# write `stopped` and _exit(0), joining nothing. Here PID 1 is
# virtme-ng-init, named systemd-shutdown by --shutdown-exe /proc/1/exe, and
# pid1_call makes it send the signal: it seized PID 1 before the guard came
# up (an attach is judged only when it is made). Root's own SIGTERM is
# refused by the kernel. The old daemon exited without killing the frozen
# quarantine or writing `stopped`.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/sf
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts $D/fs
mount -t tmpfs none $D/fs
cat >$D/rules/freeze.toml <<'TOML'
[[rule]]
id       = "freeze-marker"
desc     = "Freeze anything exec'ing the marker binary"
on       = "exec"
severity = "high"
action   = "freeze"
match    = { exe = ["/tmp/sf/marker"] }
TOML
cp /bin/sleep $D/marker
fs=$(stat -f -c %T /proc/1/exe)
[ "$fs" != overlayfs ] || {
    echo "ASSERT FAIL: PID 1's executable is on overlayfs: SHUTDOWN_EXE cannot match it"; exit 1; }
CC=$(command -v cc || command -v clang)
"$CC" -O2 -o $D/pid1_call tests/vm/payloads/pid1_call.c
# The trusted daemon, static as packaged, on a fresh tmpfs (spike row f).
BIN=$D/fs/sentineld
strip --strip-debug -o $BIN ./target/x86_64-unknown-linux-gnu/debug/sentineld

dead() { # dead PID: gone, or a zombie
    s=$(awk '{print $3}' "/proc/$1/stat" 2>/dev/null) || return 0
    [ -z "$s" ] || [ "$s" = Z ]
}
await() { # await PID DESC: until it has exited, 30 s at most
    i=0
    until dead "$1"; do
        i=$((i + 1))
        [ "$i" -le 150 ] || { echo "ASSERT FAIL: $2 still runs"; exit 1; }
        sleep 0.2
    done
}

# PID 1, seized before the guard is up.
$D/pid1_call wait pid1 $D/go $D/pid1.out &
CALLER=$!
i=0
until grep -qx "seized pid 1" $D/pid1.out 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: PID 1 not seized"; cat $D/pid1.out; exit 1; }
    sleep 0.1
done

$BIN --shutdown-exe /proc/1/exe --config /nonexistent/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state >$D/out 2>$D/err &
DAEMON=$!
wait_ready $D/err

# A quarantine, frozen.
$D/marker 300 &
VICTIM=$!
i=0
until timeout 20 $CLI quarantine list 2>/dev/null | grep -qF "root pid"; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: nothing quarantined"; cat $D/err; exit 1; }
    sleep 0.2
done
QID=$(timeout 20 $CLI quarantine list | awk '{print $1; exit}')
CG=/sys/fs/cgroup/aios-sentinel.slice/q-$QID
grep -qx 1 "$CG/cgroup.freeze" || { echo "ASSERT FAIL: $CG is not frozen"; exit 1; }
echo "quarantine $QID is frozen"

# Root's SIGTERM: refused by the kernel; the daemon runs on and says so.
if kill -TERM "$DAEMON" 2>/dev/null; then
    echo "ASSERT FAIL: root's SIGTERM reached the daemon"; exit 1
fi
i=0
until timeout 20 $CLI alerts --json 2>/dev/null | grep -qF '"guard": "signal"'; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: root's SIGTERM raised no self-guard alert"; exit 1; }
    sleep 0.2
done
dead "$DAEMON" && { echo "ASSERT FAIL: the daemon died of root's SIGTERM"; exit 1; }
echo "root's SIGTERM: refused and alerted"

# PID 1, as systemd-shutdown, sends the final one.
echo "kill $DAEMON 15" >$D/go.tmp
mv $D/go.tmp $D/go
await "$DAEMON" "the daemon"
rc=0
wait "$DAEMON" || rc=$?
[ "$rc" -eq 0 ] || { echo "ASSERT FAIL: the daemon exited $rc, want 0"; cat $D/err; exit 1; }
wait "$CALLER" || true
[ "$(tail -n 1 $D/pid1.out)" = "ret=0" ] || { echo "ASSERT FAIL: PID 1's kill: $(cat $D/pid1.out)"; exit 1; }
[ "$(cat $D/state)" = stopped ] || { echo "ASSERT FAIL: state is '$(cat $D/state)', want stopped"; exit 1; }
await "$VICTIM" "the quarantined process"
vrc=0
wait "$VICTIM" || vrc=$?
[ "$vrc" -eq 137 ] || { echo "ASSERT FAIL: the quarantined process ended with $vrc, want 137 (SIGKILL)"; exit 1; }
assert_contains $D/err "SIGTERM from systemd-shutdown; exiting"
echo "the final SIGTERM: exit 0, state stopped, the quarantine killed (137)"
expect_criticals $D/alerts/alerts.jsonl "self-guard 1"
echo "sigterm_final: PASS"
