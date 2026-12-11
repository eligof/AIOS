#!/bin/sh
# Runs inside the VM as root. S5 §1.2: the own mounts of /usr, /etc and
# /run are unmounted by systemd-shutdown alone, at the end of a shutdown --
# and systemd 262 makes every unmount of its final shutdown in a fork of
# PID 1, `(sd-umount)` (umount_with_timeout), never in PID 1 itself. A fork
# PID 1 makes as systemd-shutdown carries the exemption (MARK_SHUTDOWN)
# until it execs anything. With every guard on and the daemon told tmpfs
# stand-ins are /etc and /run: root's lazy unmount of the stand-in /etc is
# refused; PID 1 -- virtme-ng-init, named systemd-shutdown by
# --shutdown-exe /proc/1/exe, driven by pid1_call, which seized it before
# the guard came up (an attach is judged only when it is made) -- forks,
# and that child's lazy unmount of it is allowed; root's of the stand-in
# /run is refused after it, as before. Exactly 2 critical self-guard
# `umount` refusals, and nothing else critical.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/su
CLI="./target/debug/sentinel --socket $D/sock"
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
fs=$(stat -f -c %T /proc/1/exe)
[ "$fs" != overlayfs ] || {
    echo "ASSERT FAIL: PID 1's executable is on overlayfs: SHUTDOWN_EXE cannot match it"; exit 1; }
CC=$(command -v cc || command -v clang)
"$CC" -O2 -o $D/pid1_call tests/vm/payloads/pid1_call.c

# The stand-in /, with etc and run mounts of their own, as on AIOS.
mount -t tmpfs none $D/fs
ROOT=$D/fs
ETC=$ROOT/etc
RUN=$ROOT/run
mkdir -p $ETC $RUN $ROOT/usr/lib
mount -t tmpfs none $ETC
mount -t tmpfs none $RUN

# PID 1, seized before the guard is up.
$D/pid1_call wait pid1 $D/go $D/pid1.out &
CALLER=$!
i=0
until grep -qx "seized pid 1" $D/pid1.out 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: PID 1 not seized"; cat $D/pid1.out; exit 1; }
    sleep 0.1
done

./target/debug/sentineld --shutdown-exe /proc/1/exe --config /nonexistent/sentinel.toml \
    --rules $D/rules --alerts $D/alerts --socket $D/sock --state $D/state \
    --root-dir $ROOT --etc-dir $ETC --run-dir $RUN >$D/out 2>$D/err &
DAEMON=$!
wait_ready $D/err

# Root: refused, and etc stays mounted.
if umount -l $ETC 2>>$D/refused.err; then
    echo "ASSERT FAIL: root could lazily unmount etc"; exit 1
fi
mountpoint -q $ETC || { echo "ASSERT FAIL: etc is no longer mounted"; exit 1; }
echo "refused: root's lazy unmount of etc"

# PID 1's fork, as systemd-shutdown's (sd-umount): allowed.
echo "forkumount $ETC" >$D/go.tmp
mv $D/go.tmp $D/go
wait "$CALLER" || { echo "ASSERT FAIL: pid1_call failed: $(cat $D/pid1.out)"; exit 1; }
res=$(tail -n 1 $D/pid1.out)
[ "$res" = "ret=0" ] || { echo "ASSERT FAIL: PID 1's fork's unmount of etc: $res"; exit 1; }
if mountpoint -q $ETC; then
    echo "ASSERT FAIL: etc is still mounted after PID 1's fork unmounted it"; exit 1
fi
echo "allowed: the lazy unmount of etc by a fork of PID 1 as systemd-shutdown"

# The exemption was the fork's: root is refused run as before.
if umount -l $RUN 2>>$D/refused.err; then
    echo "ASSERT FAIL: root could lazily unmount run"; exit 1
fi
mountpoint -q $RUN || { echo "ASSERT FAIL: run is no longer mounted"; exit 1; }
echo "refused: root's lazy unmount of run, after"

test -d "/proc/$DAEMON" || { echo "ASSERT FAIL: the daemon died"; cat $D/err; exit 1; }
[ "$(cat $D/state)" = "ok" ] || { echo "ASSERT FAIL: state is $(cat $D/state)"; exit 1; }
i=0
until [ "$($CLI alerts --json 2>/dev/null | grep -cF '"guard": "umount"')" -ge 2 ]; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: want 2 umount refusals alerted"; $CLI alerts --json; exit 1; }
    sleep 0.2
done
$CLI alerts --json >$D/alerts.json 2>&1 || { echo "ASSERT FAIL: alerts failed"; cat $D/alerts.json; exit 1; }
python3 - $D/alerts.json <<'PY'
import json, sys
seen = {}
for a in json.load(open(sys.argv[1])):
    if a.get("severity") == "critical":
        key = (a.get("rule"), (a.get("event") or {}).get("guard"), a.get("outcome"))
        seen[key] = seen.get(key, 0) + 1
print("critical alerts:", seen)
want = {("self-guard", "umount", "denied"): 2}
if seen != want:
    print("ASSERT FAIL: want", want)
    sys.exit(1)
PY
# The daemon stays up: the self-guard refuses our signals; VM teardown reaps it.
echo "shutdown_umount: PASS"
