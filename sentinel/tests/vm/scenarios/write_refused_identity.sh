#!/bin/sh
# Runs inside the VM as root. S5 §3.3: a refused write on a home bind is
# matched by the identity of the refusing mount, so it raises
# persistence-write however it was made: through the bound path, through a
# symlink, from another mount namespace, as an unlink, rename or chmod
# (which never reach path_openat), and by a writer that has exited by the
# time the daemon reads it -- one alert per refused write. A refused write
# on a read-only mount that is no home bind raises nothing. The old daemon
# matched the path_openat record's path lexically: the symlink, the unlink,
# the rename and the chmod went unseen.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/wri
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts $D/src $D/home/u/.config/autostart $D/ro
# The bind sources live on a tmpfs, as /etc/aios/home lives on @etc-live.
mount -t tmpfs -o size=8m tmpfs $D/src
mkdir -p $D/src/autostart
echo keep >$D/src/autostart/keep.desktop
echo 'export A=1' >$D/src/bashrc
: >$D/home/u/.bashrc
mount --bind $D/src/autostart $D/home/u/.config/autostart
mount -o remount,bind,ro $D/home/u/.config/autostart
mount --bind $D/src/bashrc $D/home/u/.bashrc
mount -o remount,bind,ro $D/home/u/.bashrc
mount -t tmpfs -o ro,size=1m tmpfs $D/ro
printf '%s\n' "# Written by aios. Do not edit." "$D/home/u/.config/autostart/" "$D/home/u/.bashrc" \
    >$D/home-binds
cat >$D/rules/wri.toml <<'TOML'
[[rule]]
id       = "persistence-write"
desc     = "Write attempt on a manifest-managed home file"
on       = "write_refused"
severity = "medium"
action   = "alert"
match    = { managed_home = true }
TOML

./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state --home-binds $D/home-binds \
    >$D/out 2>$D/err &
wait_ready $D/err

count() {
    timeout 20 $CLI alerts --json >$D/a.json 2>&1 || {
        echo "ASSERT FAIL: alerts failed"; cat $D/a.json; exit 1; }
    grep -c '"rule": "persistence-write"' $D/a.json || true
}
# attempt DESC CMD...: CMD is refused with EROFS, and raises exactly one
# more persistence-write (waited for, then held: a second would be a double).
attempt() {
    desc=$1
    shift
    before=$(count)
    rc=0
    "$@" 2>$D/e.out || rc=$?
    { [ "$rc" -ne 0 ] && grep -q 'Read-only file system' $D/e.out; } || {
        echo "ASSERT FAIL: $desc was not refused with EROFS (rc $rc): $(cat $D/e.out)"; exit 1; }
    i=0
    until [ "$(count)" -gt "$before" ]; do
        i=$((i + 1))
        [ "$i" -le 50 ] || { echo "ASSERT FAIL: $desc: no persistence-write alert"; cat $D/a.json; exit 1; }
        sleep 0.2
    done
    sleep 0.5 # the drain: a double record would land within this
    after=$(count)
    [ "$after" -eq $((before + 1)) ] || {
        echo "ASSERT FAIL: $desc: $((after - before)) persistence-write alerts, want 1"; exit 1; }
    echo "$desc: refused, one persistence-write"
}

attempt "a write through the bound path" sh -c "echo y >>$D/home/u/.bashrc"
ln -s $D/home/u/.bashrc $D/link
attempt "a write through a symlink" sh -c "echo y >>$D/link"
attempt "a create in the bound directory" touch $D/home/u/.config/autostart/evil.desktop
attempt "a create from a private mount namespace" \
    unshare -m --propagation private touch $D/home/u/.config/autostart/evil2.desktop
attempt "an unlink" rm -f $D/home/u/.config/autostart/keep.desktop
attempt "a rename" mv $D/home/u/.config/autostart/keep.desktop $D/home/u/.config/autostart/moved.desktop
attempt "a mode change" chmod 600 $D/home/u/.bashrc
attempt "a writer that exits at once" sh -c "echo \$\$ >$D/w.pid; echo y >>$D/home/u/.bashrc"
python3 - "$(cat $D/w.pid)" $D/a.json <<'PY' || { echo "ASSERT FAIL: the alert does not name the exited writer"; exit 1; }
import json, sys
pid, path = int(sys.argv[1]), sys.argv[2]
hits = [a for a in json.load(open(path)) if a["rule"] == "persistence-write"]
sys.exit(0 if any((a.get("process") or {}).get("pid") == pid
                  and a["event"].get("bind") == "/tmp/wri/home/u/.bashrc" for a in hits) else 1)
PY
echo "the last alert names the exited writer and the bind"

n=$(count)
rc=0
touch $D/ro/x 2>/dev/null || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: a write on the read-only tmpfs succeeded"; exit 1; }
attempt_marker() { sh -c "echo y >>$D/home/u/.bashrc" 2>/dev/null || true; }
attempt_marker
i=0
until [ "$(count)" -gt "$n" ]; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: the marker raised nothing"; exit 1; }
    sleep 0.2
done
[ "$(count)" -eq $((n + 1)) ] || { echo "ASSERT FAIL: a read-only mount that is no home bind raised persistence-write"; exit 1; }
echo "a read-only mount that is no home bind: nothing"
assert_contains $D/err '2 of 2 home binds in place, watched by identity'
expect_criticals $D/a.json
echo "write_refused_identity: PASS"
