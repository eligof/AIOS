#!/bin/sh
# Runs inside the VM as root. S5 §2.4, amendment 4: a restart that finds no
# usable snapshot runs from its own settings, raises a critical
# restart-snapshot-missing, writes a fresh snapshot, and still never loosens
# the pinned CONFIG. The snapshot can only be lost with the guard off: the
# first start runs --no-selfguard, and root deletes it. The restart is told
# lockdown_after 30 s and --no-enforce; the kernel keeps 10 s and enforce.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/sm
cli() { timeout 20 ./target/debug/sentinel --socket $D/sock "$@"; }
mkdir -p $D/rules $D/alerts
cat >$D/rules/deny.toml <<'TOML'
[[rule]]
id       = "deny-shm"
desc     = "no exec from /dev/shm"
on       = "exec"
severity = "low"
action   = "deny"
match    = { exe_on = ["/dev/shm"] }
TOML
printf 'lockdown_after = "10s"\n' >$D/boot.toml
printf 'lockdown_after = "30s"\n' >$D/loose.toml
cp /bin/true /dev/shm/t
cp /bin/true $D/t
S=/run/aios-sentinel/live/snapshot.json

start() { # start N CONFIG [FLAGS]: --no-selfguard, as the first start was
    n=$1
    cfg=$2
    shift 2
    ./target/debug/sentineld --no-selfguard "$@" --config "$cfg" --rules $D/rules \
        --alerts $D/alerts --socket $D/sock --state $D/state --test-crash-on "$D/crash$n" \
        >"$D/out$n" 2>"$D/err$n" &
    DAEMON=$!
    wait_ready "$D/err$n"
}

start 1 $D/boot.toml
[ -f $S ] || { echo "ASSERT FAIL: the first start wrote no snapshot"; exit 1; }
rm $S || { echo "ASSERT FAIL: with the guard off root could not remove the snapshot"; exit 1; }
echo "first start: lockdown_after 10 s, enforcing; its snapshot removed"
touch $D/crash1
wait "$DAEMON" || true

start 2 $D/loose.toml --no-enforce
cat $D/err2
assert_contains $D/err2 "reusing the pinned kernel side"
assert_contains $D/err2 "sentineld: restart without a snapshot (no snapshot): running from its own settings"
assert_contains $D/err2 "sentineld: restart: CONFIG kept no looser than the pinned kernel side"
[ -f $S ] || { echo "ASSERT FAIL: the restart wrote no fresh snapshot"; exit 1; }
grep -qF '"lockdown_after": "30s"' $S || { echo "ASSERT FAIL: the fresh snapshot is not what the restart was told"; exit 1; }
echo "the restart ran from its own settings and kept them as the snapshot"
rc=0
/dev/shm/t || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: --no-enforce loosened the pinned CONFIG"; exit 1; }
echo "enforce kept: exec from /dev/shm refused (exit $rc)"

cli alerts --json >$D/alerts.json
expect_criticals $D/alerts.json "restart-snapshot-missing 1" "unclean-restart 1" "unguarded-start 2"

# lockdown_after stayed the pinned 10 s, not the restart's 30 s.
t0=$(date +%s%N)
touch $D/crash2
wait "$DAEMON" || true
i=0
while $D/t 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 150 ] || { echo "ASSERT FAIL: no lockdown 30 s after the crash"; exit 1; }
    sleep 0.2
done
ms=$(( ($(date +%s%N) - t0) / 1000000 ))
if [ "$ms" -lt 8000 ] || [ "$ms" -ge 15000 ]; then
    echo "ASSERT FAIL: lockdown after $ms ms, want ~10 s"; exit 1
fi
echo "the lockdown armed $ms ms after the restart crashed"
echo "snapshot_missing: PASS"
