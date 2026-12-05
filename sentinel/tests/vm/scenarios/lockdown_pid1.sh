#!/bin/sh
# Runs inside the VM as root. S5 §2.1: during a lockdown the exec and
# connect checks exempt PID 1 only while it runs systemd-shutdown -- the
# exitrd's shutdown and the NFS/iSCSI unmounts systemd-shutdown performs
# must work however long ago the daemon stopped -- and nobody else: not
# PID 1 as the manager, not another process running the systemd-shutdown
# file. The VM has no systemd: PID 1 is virtme-ng-init, and the debug-only
# --shutdown-exe names the file the kernel compares PID 1's executable with
# (SHUTDOWN_EXE). pid1_call makes PID 1 itself call execve on a file in no
# executable format (allowed: ENOEXEC; refused: EPERM; PID 1 lives either
# way) and connect a UDP socket off the loopback (refused: EPERM). The old
# lockdown exempted nobody.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/lp
mkdir -p $D/rules $D/alerts $D/fs
mount -t tmpfs none $D/fs
cat >$D/rules/min.toml <<'TOML'
[[rule]]
id       = "module-load"
desc     = "a kernel module was loaded"
on       = "module"
severity = "medium"
action   = "alert"
match    = { any = true }
TOML
printf 'lockdown_after = "2s"\n' >$D/sentinel.toml

# PID 1's identity must be the one statx reports (S5 §1 spike row f):
# virtme-ng execs it from the root filesystem before it mounts the VM's
# overlays, and /proc/1/exe leads to that very file.
fs=$(stat -f -c %T /proc/1/exe)
echo "PID 1 runs $(readlink /proc/1/exe) from $fs"
[ "$fs" != overlayfs ] || {
    echo "ASSERT FAIL: PID 1's executable is on overlayfs: SHUTDOWN_EXE cannot match it"; exit 1; }

CC=$(command -v cc || command -v clang)
"$CC" -O2 -o $D/fs/pid1-call tests/vm/payloads/pid1_call.c
# During a lockdown only the /usr mount may exec: the probe and the daemon.
cp $D/fs/pid1-call /usr/bin/pid1-call-lp
cp ./target/debug/sentineld /usr/bin/sentineld-lp || {
    echo "ASSERT FAIL: cannot install the daemon on the /usr mount"; exit 1; }
P=/usr/bin/pid1-call-lp
printf 'not an executable\n' >$D/noexec
chmod +x $D/noexec
cp /bin/true $D/t

expect() { # expect WANT DESC CMD...
    want=$1
    desc=$2
    shift 2
    out=$(timeout 30 "$@" 2>$D/call.err) || true
    [ "$out" = "$want" ] || { echo "ASSERT FAIL: $desc: got '$out', want '$want'"; cat $D/call.err; exit 1; }
    echo "$desc: $out"
}
start() { # start N [FLAGS]: --no-selfguard, so the scenario may SIGKILL it
    n=$1
    shift
    /usr/bin/sentineld-lp --no-selfguard "$@" --config $D/sentinel.toml --rules $D/rules \
        --alerts $D/alerts --socket $D/sock --state $D/state >"$D/out$n" 2>"$D/err$n" &
    DAEMON=$!
    wait_ready "$D/err$n"
}
crash() {
    kill -9 "$DAEMON"
    wait "$DAEMON" || true
}
wait_lockdown() {
    i=0
    while $D/t 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -le 100 ] || { echo "ASSERT FAIL: no lockdown 20 s after the daemon died"; exit 1; }
        sleep 0.2
    done
    echo "lockdown: an exec off /usr is refused"
}
go() { # go FILE WORDS...: hand a waiting pid1_call its call, whole
    f=$1
    shift
    echo "$*" >"$f.tmp"
    mv "$f.tmp" "$f"
}
waited() { # waited WANT DESC PID OUT
    wait "$3" || true
    got=$(tail -n 1 "$4")
    [ "$got" = "$1" ] || { echo "ASSERT FAIL: $2: got '$got', want '$1'"; cat "$4"; exit 1; }
    echo "$2: $got"
}

# No daemon, no lockdown: allowed, here and in PID 1. With no route the
# connect fails on its own (ENETUNREACH in this VM): what an exempt PID 1
# gets later.
expect errno=8 "a process, no lockdown: exec" $P self exec $D/noexec
expect errno=8 "PID 1, no lockdown: exec" $P pid1 exec $D/noexec
OPEN=$(timeout 30 $P pid1 connect 10.0.2.99 9 2>$D/call.err) || true
case $OPEN in
    errno=1 | "") echo "ASSERT FAIL: PID 1's connect with no lockdown: '$OPEN'"; cat $D/call.err; exit 1 ;;
esac
echo "PID 1, no lockdown: connect: $OPEN"
expect "$OPEN" "a process, no lockdown: connect" $P self connect 10.0.2.99 9

# 1. systemd-shutdown is another file (pid1-call on the tmpfs): PID 1 is
#    the manager. Two processes running that file wait to make their calls.
$D/fs/pid1-call wait self $D/go-exec $D/self-exec.out &
SE=$!
$D/fs/pid1-call wait self $D/go-conn $D/self-conn.out &
SC=$!
start 1 --shutdown-exe $D/fs/pid1-call
crash
wait_lockdown
expect errno=1 "PID 1 as the manager, lockdown: exec" $P pid1 exec $D/noexec
expect errno=1 "PID 1 as the manager, lockdown: connect" $P pid1 connect 10.0.2.99 9
go $D/go-exec exec $D/noexec
waited errno=1 "the systemd-shutdown file not as PID 1, lockdown: exec" "$SE" $D/self-exec.out
go $D/go-conn connect 10.0.2.99 9
waited errno=1 "the systemd-shutdown file not as PID 1, lockdown: connect" "$SC" $D/self-conn.out

# 2. A restart on the pins names PID 1's own executable systemd-shutdown.
start 2 --shutdown-exe /proc/1/exe
assert_contains $D/err2 "reusing the pinned kernel side"
crash
wait_lockdown
expect errno=8 "PID 1 as systemd-shutdown, lockdown: exec" $P pid1 exec $D/noexec
expect "$OPEN" "PID 1 as systemd-shutdown, lockdown: connect" $P pid1 connect 10.0.2.99 9
expect errno=1 "a process, lockdown: exec" $P self exec $D/noexec
expect errno=1 "a process, lockdown: connect" $P self connect 10.0.2.99 9
expect_criticals $D/alerts/alerts.jsonl "lockdown-gap 1" "unclean-restart 1" "unguarded-start 2"
echo "lockdown_pid1: PASS"
