#!/bin/sh
# Runs inside the VM as root. S5 §3.1: exe_on matches the executable's
# filesystem, not its mount. Every mount-namespace copy -- unshare -m,
# PrivateTmp, ProtectSystem, bwrap, and the unprivileged unshare -Urm --
# gives the same mounts new ids, and so does a bind mount; the old hook
# matched mount ids, so an exec from /dev/shm in any of them escaped
# exec-shm's deny.
# A fresh tmpfs mounted at /dev/shm inside unshare -Urm is another
# filesystem (a new s_dev): exe_on does not follow it (a documented limit,
# S5 §3.9), and its superblock belongs to the new user namespace, which
# sets exe_userns_fs.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/eon
CLI=./target/debug/sentinel
mkdir -p $D/rules $D/alerts $D/bind
cat >$D/rules/eon.toml <<'TOML'
[[rule]]
id       = "deny-shm"
desc     = "no exec from /dev/shm"
on       = "exec"
severity = "low"
action   = "deny"
match    = { exe_on = ["/dev/shm"] }

[[rule]]
id       = "userns-exec"
desc     = "an executable on a filesystem mounted in a user namespace"
on       = "exec"
severity = "low"
action   = "alert"
match    = { exe_userns_fs = true }
TOML
./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state >$D/out 2>$D/err &
wait_ready $D/err
cp /bin/true /dev/shm/eon-t

refused() { # refused DESC CMD...: CMD's exec of the /dev/shm binary is refused
    desc=$1
    shift
    rc=0
    "$@" >/dev/null 2>$D/e.out || rc=$?
    if [ "$rc" -eq 0 ] || ! grep -q 'not permitted' $D/e.out; then
        echo "ASSERT FAIL: $desc ran (rc $rc): $(cat $D/e.out)"
        exit 1
    fi
    echo "$desc: refused"
}
refused "exec from /dev/shm" /dev/shm/eon-t
refused "exec from /dev/shm in a private mount namespace (unshare -m)" \
    unshare -m --propagation private /dev/shm/eon-t
refused "exec from /dev/shm in a user and mount namespace (unshare -Urm)" \
    unshare -Urm /dev/shm/eon-t
mount --bind /dev/shm $D/bind
refused "exec through a bind mount of /dev/shm" $D/bind/eon-t
umount $D/bind
rc=0
unshare -m --propagation private /bin/true || rc=$?
[ "$rc" -eq 0 ] || { echo "ASSERT FAIL: /bin/true in a private mount namespace was refused"; exit 1; }
echo "exec of /bin/true in a private mount namespace: allowed"

rc=0
unshare -Urm sh -c 'mount -t tmpfs none /dev/shm && cp /bin/true /dev/shm/eon-u && /dev/shm/eon-u' \
    2>$D/e.out || rc=$?
[ "$rc" -eq 0 ] || { echo "ASSERT FAIL: the exec on a fresh userns tmpfs did not run (rc $rc): $(cat $D/e.out)"; exit 1; }
echo "exec from a fresh tmpfs at /dev/shm inside unshare -Urm: runs (not the same filesystem)"

sleep 1 # the drain
timeout 20 $CLI --socket $D/sock alerts --json >$D/alerts.json
n=$(grep -c '"rule": "deny-shm"' $D/alerts.json || true)
[ "$n" -eq 4 ] || { echo "ASSERT FAIL: $n deny-shm alerts, want 4"; cat $D/alerts.json; exit 1; }
echo "deny-shm alerts: $n"
u=$(grep -c '"rule": "userns-exec"' $D/alerts.json || true)
[ "$u" -eq 1 ] || { echo "ASSERT FAIL: $u userns-exec alerts, want 1"; cat $D/alerts.json; exit 1; }
grep -q '"userns_fs": true' $D/alerts.json || { echo "ASSERT FAIL: no userns_fs in the alert"; exit 1; }
echo "userns-exec alerts: $u"
expect_criticals $D/alerts.json
echo "exe_on_namespace: PASS"
