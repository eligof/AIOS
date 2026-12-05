#!/bin/sh
# Runs inside the VM as root.
# A rule swap replaces the kernel tables exactly. Adding an exe_on rule in an
# earlier-sorting file shifts every mount slot; the old loader OR-ed the new
# bits into the exe_on table (MOUNTS then, FILESYSTEMS since S5 §3.1) without
# clearing the old ones, so /tmp kept the slot the exec-shm DENY rule now
# owns and every exec from /tmp was denied.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/sw
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts

# Slots: 0 = /dev/shm, 1 = /tmp.
cat >$D/rules/b.toml <<'TOML'
[[rule]]
id       = "exec-shm"
desc     = "no exec from /dev/shm"
on       = "exec"
severity = "high"
action   = "deny"
match    = { exe_on = ["/dev/shm"] }

[[rule]]
id       = "exec-tmp"
desc     = "exec from /tmp, alert only"
on       = "exec"
severity = "low"
action   = "alert"
match    = { exe_on = ["/tmp"] }
TOML

./target/debug/sentineld \
    --config /nonexistent/sentinel.toml \
    --rules $D/rules \
    --alerts $D/alerts \
    --socket $D/sock \
    --state $D/state \
    >$D/out 2>$D/err &
DAEMON=$!

i=0
until grep -qF "sentineld: ready" $D/err 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: never became ready"; cat $D/err; exit 1; }
    sleep 0.2
done

cp /bin/true /dev/shm/t
cp /bin/true $D/t
run() { RC=0; "$1" || RC=$?; echo "$1 exit=$RC"; }

run /dev/shm/t
[ "$RC" -ne 0 ] || { echo "ASSERT FAIL: before the swap /dev/shm/t was not denied"; exit 1; }
run $D/t
[ "$RC" -eq 0 ] || { echo "ASSERT FAIL: before the swap /tmp exec was denied"; exit 1; }

# a.toml sorts first and adds an exe_on rule on /tmp: slots become
# 0 = /tmp, 1 = /dev/shm.
cat >$D/rules/a.toml <<'TOML'
[[rule]]
id       = "exec-tmp-early"
desc     = "shifts every slot"
on       = "exec"
severity = "low"
action   = "alert"
match    = { exe_on = ["/tmp"] }
TOML
timeout 20 $CLI load-generation gen-2 $D/rules >$D/out1 2>&1 || {
    echo "ASSERT FAIL: load-generation failed"; cat $D/out1; exit 1; }
cat $D/out1

run $D/t
[ "$RC" -eq 0 ] || { echo "ASSERT FAIL: after the swap /tmp exec is denied (stale slot bit)"; exit 1; }
run /dev/shm/t
[ "$RC" -ne 0 ] || { echo "ASSERT FAIL: after the swap /dev/shm/t is no longer denied"; exit 1; }

kill -TERM "$DAEMON" 2>/dev/null || true
echo "rule_swap_mounts: PASS"
