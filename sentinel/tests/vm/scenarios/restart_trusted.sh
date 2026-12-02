#!/bin/sh
# Runs inside the VM as root. S5 §1.1: trust comes from an exec-time mark,
# not a tgid. With every guard on, the daemon dies the one way the guard
# leaves open to root (the kernel's OOM SIGKILL never passes task_kill), a
# new process takes over its pid, and a second daemon restarts on the pins.
#  (a) the process that reused the dead daemon's pid is NOT trusted: its
#      write to a guarded file is refused (keyed on a tgid it was exempt;
#      this is the check the old code fails);
#  (b) the restarted daemon is trusted from its first instruction: it reopens
#      the pins, is ready and ok, and is itself guarded; a second instance of
#      the same binary started with --no-selfguard is stopped by the
#      single-instance lock and changes nothing;
#  (c) the refusal in (a), made while no daemon ran, reaches the new daemon's
#      store as a critical self-guard alert.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/rt
CLI=./target/debug/sentinel
mkdir -p $D/rules $D/alerts $D/fs
cat >$D/rules/min.toml <<'TOML'
[[rule]]
id       = "module-load"
desc     = "a kernel module was loaded"
on       = "module"
severity = "medium"
action   = "alert"
match    = { any = true }
TOML
# The restart must not race the lockdown, which refuses exec of anything off
# /usr — and the build tree's sentineld is not on /usr.
printf 'lockdown_after = "30s"\n' >$D/sentinel.toml

# The trusted binary lives on a freshly mounted tmpfs: the VM's /tmp, the
# shared build tree and /usr are overlayfs, where the kernel's FileId of a
# regular file is not the one statx reports (S5 §1 spike row f), so an exec
# from there never earns the mark.
mount -t tmpfs none "$D/fs"
cp ./target/debug/sentineld "$D/fs/sentineld"
BIN=$D/fs/sentineld

ready() {
    i=0
    until grep -qF "sentineld: ready" "$D/err$1" 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -le 50 ] || { echo "ASSERT FAIL: daemon $1 never became ready"; cat "$D/err$1"; exit 1; }
        sleep 0.2
    done
}

$BIN --config $D/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock1 --state $D/state >$D/out1 2>$D/err1 &
D1=$!
ready 1
cat $D/err1
grep -qF "reusing the pinned kernel side" $D/err1 && { echo "ASSERT FAIL: the first daemon found pins"; exit 1; }
rc=0
kill -STOP "$D1" 2>/dev/null || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: root stopped the first daemon"; exit 1; }
echo "root's SIGSTOP to the first daemon was refused"

# Kill the first daemon the way the self-guard cannot see: the OOM killer's
# SIGKILL comes from the kernel (SEND_SIG_PRIV) and never reaches task_kill.
echo 1000 >"/proc/$D1/oom_score_adj"
echo f >/proc/sysrq-trigger
wait "$D1" 2>/dev/null || true
[ ! -d "/proc/$D1" ] || { echo "ASSERT FAIL: the OOM killer did not take the first daemon"; exit 1; }
echo "first daemon $D1 is gone"

# (a) ns_last_pid makes the next fork take the dead daemon's pid.
n=0
while :; do
    echo $((D1 - 1)) >/proc/sys/kernel/ns_last_pid
    rc=0
    sh -c 'echo $$ >'"$D"'/recycled.pid; echo tamper >>'"$D"'/alerts/alerts.jsonl' 2>"$D/recycled.err" || rc=$?
    [ "$(cat "$D/recycled.pid")" = "$D1" ] && break
    n=$((n + 1))
    [ "$n" -lt 20 ] || { echo "ASSERT FAIL: could not hand pid $D1 to a new process"; exit 1; }
done
echo "pid $D1 reused; its write exited $rc: $(cat "$D/recycled.err")"
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: a process that reused the dead daemon's pid wrote a guarded file"; exit 1; }
grep -qi "not permitted" "$D/recycled.err" || { echo "ASSERT FAIL: refused without EPERM"; exit 1; }
! grep -q tamper "$D/alerts/alerts.jsonl" 2>/dev/null || { echo "ASSERT FAIL: the tamper line landed"; exit 1; }
echo "(a) the recycled pid was refused the guarded write"

# (b) the restart, on the pins, with the guard on
$BIN --config $D/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock2 --state $D/state >$D/out2 2>$D/err2 &
D2=$!
ready 2
cat $D/err2
grep -qF "reusing the pinned kernel side" $D/err2 || { echo "ASSERT FAIL: the second daemon did not reuse the pins"; exit 1; }
[ "$(cat $D/state)" = "ok" ] || { echo "ASSERT FAIL: state is $(cat $D/state), want ok"; exit 1; }
rc=0
kill -STOP "$D2" 2>/dev/null || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: root stopped the restarted daemon"; exit 1; }
echo "(b) the restarted daemon reused the pins, is ok, and refused root's SIGSTOP"

# The mark comes from the exec itself (bprm_committed_creds), before the
# binary runs a line of its own: the restarted daemon above also re-marks
# itself through a pidfd, which would hide a broken exec mark. So hold a
# second instance at its very first read (its config is a FIFO), before any
# self-mark: it must already be guarded. A copy of the same bytes on the
# same tmpfs (another FileId), held the same way, must not be.
started() {
    i=0
    until [ "$(cat "/proc/$1/comm" 2>/dev/null)" = "$2" ]; do
        i=$((i + 1))
        [ "$i" -le 50 ] || { echo "ASSERT FAIL: $2 (pid $1) never started"; exit 1; }
        sleep 0.1
    done
}
mkfifo $D/cfg3 $D/cfgcopy
cp $BIN $D/fs/sentineld-copy
$D/fs/sentineld-copy --config $D/cfgcopy --rules $D/rules --alerts $D/alerts \
    --socket $D/sockc --state $D/statec >$D/outc 2>$D/errc &
DC=$!
# A second instance of the trusted binary, with the guard switched off on
# its command line, must not take over the running daemon's kernel side.
$BIN --no-selfguard --config $D/cfg3 --rules $D/rules \
    --alerts $D/alerts --socket $D/sock3 --state $D/state3 >$D/out3 2>$D/err3 &
D3=$!
started "$DC" sentineld-copy
started "$D3" sentineld
rc=0
kill -STOP "$D3" 2>/dev/null || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: root stopped a sentineld that had not marked itself yet"; exit 1; }
kill -KILL "$DC" 2>/dev/null || { echo "ASSERT FAIL: root could not kill a copy of sentineld"; exit 1; }
wait "$DC" 2>/dev/null || true
[ ! -d "/proc/$DC" ] || { echo "ASSERT FAIL: the copy of sentineld survived SIGKILL"; exit 1; }
echo "(b) the exec mark: the trusted binary is guarded before its first read, a copy is not"
# Release the second instance: it must stop at the single-instance lock.
cat $D/sentinel.toml >$D/cfg3
rc=0
wait "$D3" || rc=$?
cat $D/err3
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: a second sentineld ran"; exit 1; }
grep -qF "another sentineld already holds the kernel side" $D/err3 || {
    echo "ASSERT FAIL: the second instance was not stopped by the lock"; exit 1; }
grep -qF "sentineld: ready" $D/err3 && { echo "ASSERT FAIL: the second instance became ready"; exit 1; }
rc=0
kill -STOP "$D2" 2>/dev/null || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: the second instance switched the guard off"; exit 1; }
echo "(b) a second instance was stopped by the lock and the guard stayed on"

# (c) the refusal made in the gap is in the new daemon's store
sleep 1
$CLI --socket $D/sock2 alerts --json >$D/alerts.json 2>&1 || {
    echo "ASSERT FAIL: alerts failed"; cat $D/alerts.json; exit 1; }
cat $D/alerts.json
assert_contains $D/alerts.json '"rule": "self-guard"'
assert_contains $D/alerts.json '"severity": "critical"'
assert_contains $D/alerts.json '"guard": "file"'
assert_contains $D/alerts.json '"guard": "signal"'
echo "(c) the gap's refusal and the refused signals are critical self-guard alerts"
# D2 stays up: the self-guard refuses our signals; VM teardown reaps it.
echo "restart_trusted: PASS"
