#!/bin/sh
# Runs inside the VM as root. S5 §1.2: the pins' mount watch. With the
# self-guard off -- a first start with --no-selfguard -- nothing refuses a
# mount over the pin directory or an unmount of the bpffs: the mount watch
# unmounts the one, and after the other pins every map and link again on a
# fresh bpffs from its held fds, each a critical bpffs-tamper alert. (Moved
# from guard_bpf_dead: since S5 §2.4 a restart keeps the first start's guard.)
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1),
# and makes / recursively shared before any service starts.
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf
mount --make-rshared /

D=/tmp/pw
cli() { timeout 20 ./target/debug/sentinel --socket $D/sock "$@"; }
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

./target/debug/sentineld --no-selfguard --config /nonexistent/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state >$D/out 2>$D/err &
DAEMON=$!
wait_ready $D/err

# A mount over the pin directory hides the pins until the mount watch
# unmounts it.
mount -t tmpfs none /sys/fs/bpf/aios-sentinel
i=0
until grep -qF "they are unmounted" $D/err; do
    i=$((i + 1))
    [ "$i" -le 100 ] || { echo "ASSERT FAIL: the mount watch left the pins covered"; cat $D/err; exit 1; }
    sleep 0.1
done
[ -e /sys/fs/bpf/aios-sentinel/maps/CONFIG ] || { echo "ASSERT FAIL: the pins are still hidden"; exit 1; }
echo "uncovered: a mount over the pin directory, by the mount watch"

# The bpffs unmounts: the mount watch pins again.
umount -l /sys/fs/bpf || { echo "ASSERT FAIL: with --no-selfguard the bpffs did not unmount"; exit 1; }
i=0
until grep -qF "is pinned again" $D/err; do
    i=$((i + 1))
    [ "$i" -le 100 ] || { echo "ASSERT FAIL: the mount watch did not pin again"; cat $D/err; exit 1; }
    sleep 0.1
done
grep -F "mount watch:" $D/err
[ -e /sys/fs/bpf/aios-sentinel/maps/CONFIG ] || { echo "ASSERT FAIL: no pins after the re-pin"; exit 1; }
[ -e /sys/fs/bpf/aios-sentinel/links/guard_umount ] || { echo "ASSERT FAIL: no link pins after the re-pin"; exit 1; }
echo "pinned again on a fresh bpffs"

i=0
until [ "$(cli alerts --json | grep -c '"rule": "bpffs-tamper"')" -ge 2 ]; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: want 2 bpffs-tamper alerts (the cover, the re-pin)"; exit 1; }
    sleep 0.2
done
cli alerts --json >$D/alerts.json
critical_counts $D/alerts.json >$D/crit
cat $D/crit
grep -qx "unguarded-start 1" $D/crit || { echo "ASSERT FAIL: no unguarded-start"; exit 1; }
n=$(sed -n 's/^bpffs-tamper //p' $D/crit)
[ "${n:-0}" -ge 2 ] || { echo "ASSERT FAIL: $n bpffs-tamper alerts, want at least 2"; exit 1; }
[ "$(wc -l <$D/crit)" -eq 2 ] || { echo "ASSERT FAIL: other critical alerts"; exit 1; }
[ "$(cat $D/state)" = "ok" ] || { echo "ASSERT FAIL: state is $(cat $D/state)"; exit 1; }
test -d "/proc/$DAEMON" || { echo "ASSERT FAIL: the daemon died"; cat $D/err; exit 1; }
echo "pinwatch: PASS"
