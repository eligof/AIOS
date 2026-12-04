#!/bin/sh
# Runs inside the VM as root.
# An exe rule matches the executable's canonical path, not the spelling the
# caller used: on Arch /bin is a symlink to usr/bin and /usr/bin/sh to bash,
# so `/bin/sh -c ...` must still hit a rule written for /usr/bin/bash.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

mkdir -p /tmp/ep/rules /tmp/ep/alerts
cat > /tmp/ep/rules/ep.toml <<'RULES'
[[rule]]
id       = "ep-bash"
desc     = "Any bash exec, by canonical path"
on       = "exec"
severity = "low"
action   = "alert"
match    = { exe = ["/usr/bin/bash"] }
RULES

./target/debug/sentineld \
    --config /nonexistent/sentinel.toml \
    --rules /tmp/ep/rules \
    --alerts /tmp/ep/alerts \
    --socket /tmp/ep/sock \
    --state /tmp/ep/state \
    >/tmp/ep/out 2>/tmp/ep/err &
DAEMON=$!
wait_ready /tmp/ep/err
grep -qF "sentineld: ready" /tmp/ep/err || { echo "ASSERT FAIL: not ready"; cat /tmp/ep/err; exit 1; }

# Three spellings of the same program, one at a time: each must add an
# ep-bash alert. (Counting is deliberate: each spelling must match on its
# own. argv comes from the exec-commit record, read in the kernel.)
count() {
    ./target/debug/sentinel --socket /tmp/ep/sock alerts --json >/tmp/ep/alerts.json 2>&1 || {
        echo "ASSERT FAIL: alerts failed"; cat /tmp/ep/alerts.json; exit 1; }
    grep -c '"rule": "ep-bash"' /tmp/ep/alerts.json || true
}
for spelling in /bin/bash /bin/sh /usr/bin/../bin/bash /usr/bin/bash; do
    before=$(count)
    "$spelling" -c 'sleep 2' &
    sleep 1
    after=$(count)
    [ "$after" -gt "$before" ] || {
        echo "ASSERT FAIL: exec of $spelling raised no ep-bash alert ($before -> $after)"
        cat /tmp/ep/alerts.json
        exit 1
    }
    echo "$spelling: ep-bash alerts $before -> $after"
done

kill -TERM "$DAEMON" 2>/dev/null || true
echo "exe_path: PASS"
