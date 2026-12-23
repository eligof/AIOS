#!/bin/sh
# Runs inside the VM as root. A program can keep others waiting for ever, by a
# lock and a FUSE mount of its user's whose server does not answer
# (payloads/stuck.c): whoever reads its command line, whoever reads the state
# of a process of it that starts a program, and whoever closes a connection of
# it. The daemon must not wait for it:
#   1. when it is late, and such a program has just started
#   2. when it freezes another program, and looks at all there are
#   3. when it starts itself, with such programs there
#   4. when it freezes one whose connection cannot be closed
#   5. when there are more of them than it asks at once: a program of the system
#      is known all the same, however it was started, and the daemon tells of them
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf
modprobe fuse 2>/dev/null || true

D=/tmp/st
SOCK=$D/sock
mkdir -p $D/rules $D/alerts $D/mnt1 $D/mnt2 $D/mnt3
chmod 755 $D
cat >$D/rules/st.toml <<'TOML'
[[rule]]
id       = "marker"
desc     = "tells of the marker"
on       = "exec"
severity = "high"
action   = "alert"
match    = { exe = ["/tmp/st/marker"] }

[[rule]]
id       = "freeze-victim"
desc     = "freeze the victim"
on       = "exec"
severity = "high"
action   = "freeze"
match    = { exe = ["/tmp/st/victim"] }

[[rule]]
id       = "hidden"
desc     = "tells of a program of the system"
on       = "exec"
severity = "high"
action   = "alert"
match    = { exe = ["/usr/bin/false"] }
TOML
printf 'lockdown_after = "30s"\n' >$D/sentinel.toml
gcc -O2 -pthread -o $D/stuck tests/vm/payloads/stuck.c
cp /usr/bin/true $D/marker
cp /usr/bin/sleep $D/victim

fail() { echo "ASSERT FAIL: $1"; [ -z "${2:-}" ] || cat "$2"; exit 1; }
cli() { timeout 20 ./target/debug/sentinel --socket $SOCK "$@"; }
start() {
    ./target/debug/sentineld --no-selfguard --config $D/sentinel.toml --rules $D/rules \
        --alerts $D/alerts --socket $SOCK --state $D/state >$D/out 2>$D/err &
    DAEMON=$!
    wait_ready $D/err 15
}
# up FILE: wait for a line in FILE.
up() {
    i=0
    until [ -s "$1" ]; do
        i=$((i + 1))
        [ "$i" -le 50 ] || fail "the program did not start"
        sleep 0.1
    done
}
# stuck DIR: such a program runs.
stuck() {
    $D/stuck "$1" >"$1.pid" &
    up "$1.pid"
    read -r pid child <"$1.pid"
    ! timeout 1 cat "/proc/$pid/cmdline" >/dev/null || fail "its command line can be read"
    ! timeout 1 cat "/proc/$child/stat" >/dev/null || fail "its state can be read"
    timeout 1 cat "/proc/$child/status" "/proc/$child/cgroup" >/dev/null ||
        fail "what the daemon reads instead cannot be read"
}
quarantines() { cli quarantine list | grep -c "root pid" || true; }
# frozen CMD...: CMD starts the victim, which is frozen in time.
frozen() {
    before=$(quarantines)
    "$@" &
    i=0
    until [ "$(quarantines)" -gt "$before" ]; do
        i=$((i + 1))
        [ "$i" -le 50 ] || hangs "the victim is not frozen"
        sleep 0.1
    done
}
hangs() {
    grep -H . "/proc/$DAEMON/task"/*/stack 2>/dev/null | grep -v "do_syscall\|entry_SYSCALL" | head -40
    fail "$1" $D/err
}
# tells RULE N WHAT: RULE has N alerts, in time: `kept-waiting` takes ten
# seconds and the next look.
tells() {
    i=0
    until [ "$(grep -c "\"rule\":\"$1\"" $D/alerts/alerts.jsonl 2>/dev/null)" = "$2" ]; do
        i=$((i + 1))
        [ "$i" -le 200 ] || hangs "$3"
        sleep 0.1
    done
}
# told N: the daemon tells of the marker, for the Nth time.
told() {
    $D/marker "$1"
    tells marker "$1" "the daemon hangs"
}

start
told 1
kill -STOP $DAEMON
stuck $D/mnt1
kill -CONT $DAEMON
told 2
echo "a program that has just started: PASS"

frozen setpriv --reuid=65534 --regid=65534 --clear-groups $D/victim 60
told 3
echo "a freeze of another one: PASS"

kill -9 $DAEMON
wait $DAEMON 2>/dev/null || true
stuck $D/mnt2
start
told 4
echo "a program that was there before: PASS"

ip link add st0 type dummy
ip addr add 10.77.0.1/24 dev st0
ip link set st0 up
python3 -c '
import socket
s = socket.create_server(("10.77.0.1", 7777))
print("on", flush=True)
c = s.accept()
s.accept()' >$D/listens &
up $D/listens
frozen $D/stuck $D/mnt3 10.77.0.1 7777 $D/victim 60
told 5
grep -F "connections stay open" $D/err || fail "its connection was closed: not stuck" $D/err
echo "a connection that cannot be closed: PASS"

# The kernel lets no process go before its last thread, and this wait does not
# end for a signal: the programs go first. (pkill would wait for them as well.)
mountpoint -q /sys/fs/fuse/connections || mount -t fusectl fusectl /sys/fs/fuse/connections
awk '$(NF - 2) == "fuse" && $(NF - 1) == "stuck" { split($3, dev, ":"); print dev[2] }' \
    /proc/self/mountinfo >$D/connections
[ -s $D/connections ] || fail "no file system of theirs"
while read -r c; do echo 1 >"/sys/fs/fuse/connections/$c/abort"; done <$D/connections
kill -9 $DAEMON
wait $DAEMON 2>/dev/null || true
for n in $(seq 17); do
    mkdir "$D/many$n"
    $D/stuck "$D/many$n" >"$D/many$n.pid" &
done
for n in $(seq 17); do up "$D/many$n.pid"; done
start
told 6
(cd /usr/bin && ./false) || true
tells hidden 1 "a program of the system hides behind them"
grep '"rule":"hidden"' $D/alerts/alerts.jsonl | grep -q '"exe_unresolved":false' ||
    fail "it was known by its spelling" $D/alerts/alerts.jsonl
tells kept-waiting 1 "the daemon does not tell of them"
echo "more of them than it asks at once: PASS"
cli verify
echo "stuck: PASS"
