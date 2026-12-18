#!/bin/sh
# Runs inside the VM as root. S5 §1.1: trust comes from an exec-time mark,
# not a tgid. With every guard on, root cannot kill the daemon -- not with a
# signal, nor by raising its oom_score_adj or oom_adj for the OOM killer
# (S5 §1.2) -- so it dies as a crash would (a debug-only crash trigger); a
# new process takes over its pid, and a second daemon restarts on the pins.
#  (a) the process that reused the dead daemon's pid is NOT trusted: its
#      write to a guarded file is refused (keyed on a tgid it was exempt;
#      this is the check the old code fails);
#  (b) the restarted daemon is trusted from its first instruction: it reopens
#      the pins, is ready and ok, and is itself guarded; a third instance of
#      the binary, held before its first read, is already guarded, and
#      started with --no-selfguard it is stopped by the single-instance lock;
#  (d) nothing else earns the mark or reaches the daemon around task_kill:
#      a copy of the binary, the same subvolume and inode on another btrfs,
#      a traced exec (whose tracer would drive it), an exec under seccomp,
#      an exec by an unprivileged user;
#      SIGKILL through F_SETOWN/F_SETSIG, a lowered RLIMIT_CPU, and a perf
#      event with sigtrap on each of its threads (S5 §1.2); and no
#      code runs in a clean, marked exec of the binary before its own: it is
#      linked statically, so LD_PRELOAD, /etc/ld.so.preload and a program
#      interpreter bind-mounted in a private mount namespace load nothing;
#  (e) nothing reaches the kernel side but through the guard (S5 §1.2): an
#      impostor (another sentineld build, at another inode) is refused the
#      pins; the trusted binary in a private mount namespace does not start;
#      nothing mounts on the pin directory (S5 §1.4: a guarded inode); shown a
#      fresh bpffs where the pins were -- through a tmpfs over /sys/fs, an
#      ancestor, which is reported, not refused -- it loads no second kernel
#      side, and shown a forged pin set there it does not drive it; a decoy
#      GUARDED_BPF, bound to an LSM program that is not Sentinel's, stops no
#      restart and is reported;
#  (c) the refusals, the one in (a) made while no daemon ran included, reach
#      the new daemon's store as critical self-guard alerts; the F_SETSIG
#      one names the daemon it was aimed at (plan amendment 13).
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
CC=$(command -v cc || command -v clang)
mkdir -p $D/rules $D/alerts $D/img $D/a $D/b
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
"$CC" -o $D/traced_exec tests/vm/payloads/traced_exec.c
"$CC" -o $D/seccomp_exec tests/vm/payloads/seccomp_exec.c
"$CC" -o $D/bpf_ops tests/vm/payloads/bpf_ops.c
# An LSM program that is not Sentinel's, loaded before it, as systemd's
# restrict_filesystems is at every boot: a decoy is bound to it below.
clang -O2 -g -target bpf -c tests/vm/payloads/other_lsm.bpf.c -o $D/other_lsm.o
bpftool prog load $D/other_lsm.o /sys/fs/bpf/other_lsm
OTHER=$(bpftool prog show pinned /sys/fs/bpf/other_lsm | sed -n 's/^\([0-9]*\): lsm.*/\1/p')
[ -n "$OTHER" ] || { echo "ASSERT FAIL: the other LSM program did not load"; exit 1; }

# The trusted binary lives on btrfs, as /usr/bin/sentineld does in
# production: the VM's /tmp, the shared build tree and /usr are overlayfs,
# where the kernel's FileId of a regular file is not the one statx reports
# (S5 §1 spike row f). Two btrfs filesystems, each with the binary as its
# first file: the same subvolume (5) and inode (257) on both, told apart
# only by the subvolume's device. The binary is the statically linked build
# (harness.sh), as packaged. Debug info is stripped (~25 MB instead of
# ~95 MB): the images live in RAM.
modprobe loop 2>/dev/null || true
mount -t tmpfs -o size=640m none $D/img
for fs in a b; do
    truncate -s 300M $D/img/$fs.img
    mkfs.btrfs -q $D/img/$fs.img
    mount -o loop $D/img/$fs.img $D/$fs
done
strip --strip-debug -o $D/img/sentineld ./target/x86_64-unknown-linux-gnu/debug/sentineld
cp $D/img/sentineld $D/a/sentineld
cp $D/img/sentineld $D/b/sentineld
cp --reflink=always $D/a/sentineld $D/a/sentineld-copy
BIN=$D/a/sentineld
[ "$(stat -c %i $D/a/sentineld)" = "$(stat -c %i $D/b/sentineld)" ] || {
    echo "ASSERT FAIL: the two btrfs copies do not share an inode number"; exit 1; }
[ "$(stat -c %d $D/a/sentineld)" != "$(stat -c %d $D/b/sentineld)" ] || {
    echo "ASSERT FAIL: the two btrfs copies share a device"; exit 1; }
echo "btrfs: $D/a/sentineld and $D/b/sentineld are both inode $(stat -c %i $BIN) of subvolume 5"

ready() {
    wait_ready "$D/err$1"
}
# Wait (bounded) for a child to exit without signalling it: a trusted process
# refuses signals. /proc/<pid>/status makes no ptrace check (stat would).
exited() {
    i=0
    while [ -d "/proc/$1" ] && ! grep -q '^State:[[:space:]]*Z' "/proc/$1/status" 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -le $(($2 * 10)) ] || return 1
        sleep 0.1
    done
}
# Wait for a background child to have exec'd: its comm becomes the image's.
started() {
    i=0
    until [ "$(cat "/proc/$1/comm" 2>/dev/null)" = "$2" ]; do
        i=$((i + 1))
        [ "$i" -le 50 ] || { echo "ASSERT FAIL: $2 (pid $1) never started"; exit 1; }
        sleep 0.1
    done
}
alive() {
    [ -d "/proc/$1" ] && ! grep -q '^State:[[:space:]]*Z' "/proc/$1/status"
}

$BIN --config $D/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock1 --state $D/state --test-crash-on $D/crash1 >$D/out1 2>$D/err1 &
D1=$!
ready 1
cat $D/err1
grep -qF "reusing the pinned kernel side" $D/err1 && { echo "ASSERT FAIL: the first daemon found pins"; exit 1; }
grep -qF "warning:" $D/err1 && { echo "ASSERT FAIL: a trust warning for a btrfs executable"; exit 1; }
rc=0
kill -STOP "$D1" 2>/dev/null || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: root stopped the first daemon"; exit 1; }
echo "root's SIGSTOP to the first daemon was refused"

# The OOM killer's SIGKILL comes from the kernel and never reaches
# task_kill: root may not raise the daemon's oom_score_adj (or the legacy
# oom_adj), through the process or one of its threads (S5 §1.2).
TID=""
for t in "/proc/$D1"/task/*; do
    [ "${t##*/}" = "$D1" ] || { TID=${t##*/}; break; }
done
[ -n "$TID" ] || { echo "ASSERT FAIL: the first daemon has no thread but its main one"; exit 1; }
for f in "/proc/$D1/oom_score_adj" "/proc/$D1/oom_adj" "/proc/$D1/task/$TID/oom_score_adj"; do
    rc=0
    (echo 1000 >"$f") 2>/dev/null || rc=$?
    [ "$rc" -ne 0 ] || { echo "ASSERT FAIL: root raised $f"; exit 1; }
done
[ "$(cat /proc/$D1/oom_score_adj)" = 0 ] || { echo "ASSERT FAIL: oom_score_adj is $(cat /proc/$D1/oom_score_adj)"; exit 1; }
echo "root could not raise the first daemon's oom_score_adj or oom_adj"
# Nothing root does kills it: it dies as a crash would.
touch $D/crash1
exited "$D1" 10 || { echo "ASSERT FAIL: the first daemon did not crash"; exit 1; }
wait "$D1" 2>/dev/null || true
[ ! -d "/proc/$D1" ] || { echo "ASSERT FAIL: the first daemon was not reaped"; exit 1; }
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

# (e) No daemon runs, and the kernel side stays live on its pins. Nothing
# mounts over the bpffs that holds them, with either mount API. The
# trusted binary, shown no pins -- a fresh bpffs mounted on the pin
# directory -- must not load a second kernel side; shown a forged pin set
# there, must not drive it. (With a daemon running, its mount watch would
# pin again on a fresh bpffs.)
rc=0
mount -t bpf none /sys/fs/bpf 2>/dev/null || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: root mounted a bpffs over the pins' bpffs"; exit 1; }
rc=0
python3 -c 'import ctypes, sys; l = ctypes.CDLL(None, use_errno=True)
sys.exit(0 if l.mount(b"none", b"/sys/fs/bpf", b"bpf", ctypes.c_ulong(0), None) == 0 else ctypes.get_errno())' || rc=$?
[ "$rc" -eq 1 ] || { echo "ASSERT FAIL: mount(2) of a bpffs over the pins' bpffs: rc $rc, want EPERM"; exit 1; }
echo "(e) nothing mounts over the pins' bpffs"
trusted_start() { # tag: start the trusted binary, which must stop at the kernel side
    rc=0
    timeout 30 $BIN --no-selfguard --config $D/sentinel.toml --rules $D/rules \
        --alerts "$D/alerts-$1" --socket "$D/sock-$1" --state "$D/state-$1" \
        >"$D/out-$1" 2>"$D/err-$1" || rc=$?
    cat "$D/err-$1"
    [ "$rc" -ne 0 ] || { echo "ASSERT FAIL: the $1 start of sentineld ran"; exit 1; }
    ! grep -qF "sentineld: ready" "$D/err-$1" || { echo "ASSERT FAIL: the $1 start became ready"; exit 1; }
}
P=/sys/fs/bpf/aios-sentinel
MAPS=$(ls $P/maps)
LINKS=$(ls $P/links)
rc=0
mount -t bpf none $P 2>/dev/null || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: root mounted a bpffs on the pin directory"; exit 1; }
! grep -qF " $P " /proc/self/mounts || { echo "ASSERT FAIL: a mount covers the pin directory"; exit 1; }
echo "(e) nothing mounts on the pin directory"
# A tmpfs over /sys/fs, an ancestor of the pins (reported, not refused),
# and a fresh bpffs in it: the pins' path now resolves there.
mount -t tmpfs none /sys/fs
mkdir /sys/fs/bpf
mount -t bpf none /sys/fs/bpf
trusted_start fresh
assert_contains $D/err-fresh "is already loaded"
umount /sys/fs/bpf
echo "(e) the trusted binary over a fresh bpffs did not load a second kernel side"
mount -t bpf none /sys/fs/bpf
mkdir -p $P/maps $P/links
# shellcheck disable=SC2046 # one path per pin
$D/bpf_ops pin-maps $(for m in $MAPS; do echo "$P/maps/$m"; done) \
    $(for l in $LINKS; do echo "$P/links/$l"; done) >/dev/null
trusted_start forged
assert_contains $D/err-forged "reusing the pinned kernel side"
assert_contains $D/err-forged "is not the live kernel side"
umount /sys/fs/bpf
umount /sys/fs
[ -e $P/maps/CONFIG ] || { echo "ASSERT FAIL: the pins are not back"; exit 1; }
echo "(e) the trusted binary over a forged pin set did not drive it"
# A decoy -- a map named and shaped like GUARDED_BPF, holding a key, bound
# (BPF_PROG_BIND_MAP) to an LSM program that is not Sentinel's -- must not
# stop the restart below; it is reported.
[ "$($D/bpf_ops decoy /sys/fs/bpf/decoy "$OTHER")" = ok ] || { echo "ASSERT FAIL: no decoy"; exit 1; }
echo "(e) a decoy GUARDED_BPF is bound to LSM program $OTHER"

# (b) the restart, on the pins, with the guard on
$BIN --config $D/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock1 --state $D/state >$D/out2 2>$D/err2 &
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
# binary runs a line of its own. Hold each process below at its very first
# read (its config is a FIFO), before any of its own code could mark it:
#  - the trusted binary, with --no-selfguard: already guarded;
#  - a reflink copy on the same btrfs (another inode): not trusted;
#  - the same subvolume and inode on the second btrfs: not trusted;
#  - the trusted binary exec'd under a seccomp filter: not trusted;
#  - the trusted binary exec'd by an unprivileged user, who could otherwise
#    park a process no one may signal (code scanning alert #66): not trusted.
mkfifo $D/cfg3 $D/cfgcopy $D/cfgb $D/cfgsc $D/cfgn
$BIN --no-selfguard --config $D/cfg3 --rules $D/rules \
    --alerts $D/alerts --socket $D/sock3 --state $D/state3 >$D/out3 2>$D/err3 &
D3=$!
$D/a/sentineld-copy --config $D/cfgcopy --rules $D/rules --alerts $D/alerts \
    --socket $D/sockc --state $D/statec >/dev/null 2>&1 &
DC=$!
$D/b/sentineld --config $D/cfgb --rules $D/rules --alerts $D/alerts \
    --socket $D/sockb --state $D/stateb >/dev/null 2>&1 &
DB=$!
$D/seccomp_exec $BIN --config $D/cfgsc --rules $D/rules --alerts $D/alerts \
    --socket $D/socks --state $D/states >/dev/null 2>$D/errsc &
DS=$!
setpriv --reuid=65534 --regid=65534 --clear-groups $BIN --config $D/cfgn --rules $D/rules \
    --alerts $D/alertsn --socket $D/sockn --state $D/staten >/dev/null 2>&1 &
DN=$!
started "$D3" sentineld
started "$DC" sentineld-copy
started "$DB" sentineld
started "$DS" sentineld
started "$DN" sentineld
rc=0
kill -STOP "$D3" 2>/dev/null || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: root stopped a sentineld that had not marked itself yet"; exit 1; }
echo "(b) the exec mark: the trusted binary is guarded before its first read"
for p in "copy:$DC" "other-btrfs:$DB" "seccomp:$DS" "unprivileged:$DN"; do
    what=${p%%:*}
    pid=${p#*:}
    kill -KILL "$pid" 2>/dev/null || { echo "ASSERT FAIL: root could not kill the $what exec of sentineld"; exit 1; }
    exited "$pid" 10 || { echo "ASSERT FAIL: the $what exec of sentineld survived SIGKILL"; exit 1; }
    wait "$pid" 2>/dev/null || true
    echo "(d) the $what exec of sentineld is not trusted: root killed it"
done
# Release the trusted instance: it must stop at the single-instance lock.
timeout 10 sh -c "cat $D/sentinel.toml >$D/cfg3" || { echo "ASSERT FAIL: could not release the third instance"; exit 1; }
exited "$D3" 20 || { echo "ASSERT FAIL: the third instance did not stop"; cat $D/err3; exit 1; }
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

# (d) A traced exec of the trusted binary: its tracer would drive a trusted
# process. Inject kill(daemon, SIGKILL) at the stop right after the exec.
timeout 20 $D/traced_exec $BIN "$D2" >$D/traced.out 2>&1 || true
cat $D/traced.out
assert_contains $D/traced.out "TRACED tracee"
assert_contains $D/traced.out "TRACED injected kill($D2, SIGKILL) = -1"
assert_contains $D/traced.out "TRACED kill(tracee, SIGKILL) = 0"
alive "$D2" || { echo "ASSERT FAIL: the daemon died of a traced exec of its own binary"; exit 1; }
echo "(d) a traced exec of sentineld is not trusted: its injected kill was refused, root killed it"

# (d) SIGKILL through F_SETOWN/F_SETSIG on a pipe: no task_kill on the way.
python3 - "$D2" >$D/sigio.out 2>&1 <<'PY' || true
import fcntl, os, signal, sys
pid = int(sys.argv[1])
r, w = os.pipe()
fcntl.fcntl(r, fcntl.F_SETOWN, pid)
fcntl.fcntl(r, fcntl.F_SETSIG, signal.SIGKILL)
fcntl.fcntl(r, fcntl.F_SETFL, fcntl.fcntl(r, fcntl.F_GETFL) | os.O_ASYNC)
os.write(w, b"x")
print("SIGIO: SIGKILL armed on a pipe owned by", pid, "and fired")
PY
cat $D/sigio.out
assert_contains $D/sigio.out "SIGIO: SIGKILL armed on a pipe owned by $D2 and fired"
sleep 0.5
alive "$D2" || { echo "ASSERT FAIL: the daemon died of a SIGKILL sent through F_SETSIG"; exit 1; }
echo "(d) a SIGKILL through F_SETOWN/F_SETSIG did not reach the daemon"

# (d) A perf event with sigtrap on each of the daemon's threads: the
# kernel's SIGTRAP (force_sig_perf) skips task_kill, and with CAP_PERFMON
# and CAP_KILL perf_event_open makes no ptrace check.
"$CC" -o $D/perf_sigtrap tests/vm/payloads/perf_sigtrap.c
timeout 20 $D/perf_sigtrap "$D2" >$D/perf.out 2>&1 || true
cat $D/perf.out
assert_contains $D/perf.out "opened 0"
alive "$D2" || { echo "ASSERT FAIL: the daemon died of a perf sigtrap event"; exit 1; }
echo "(d) no perf event could be aimed at the daemon's threads"

# (d) A lowered RLIMIT_CPU is a kernel SIGXCPU/SIGKILL that skips task_kill.
python3 - "$D2" >$D/rlimit.out 2>&1 <<'PY' || true
import resource, sys
pid = int(sys.argv[1])
try:
    resource.prlimit(pid, resource.RLIMIT_CPU, (1, 1))
    print("RLIMIT: set RLIMIT_CPU of", pid)
except OSError as e:
    print("RLIMIT: refused errno", e.errno)
PY
cat $D/rlimit.out
assert_contains $D/rlimit.out "RLIMIT: refused errno 1"
echo "(d) root could not change the daemon's RLIMIT_CPU"

# (d) The loader. A clean exec of the trusted binary is marked, and were it
# dynamically linked, code it never chose would run marked before its own:
# a library named in LD_PRELOAD or in /etc/ld.so.preload, or -- in a private
# mount namespace, no environment needed -- whatever is mounted over the
# program interpreter the dynamic build names. Each payload tries
# kill(D2, SIGKILL) and reports to $D/injected; an untrusted, dynamically
# linked /usr/bin/true shows first that it runs, and is refused.
if readelf -lW "$BIN" | grep -q "program interpreter"; then
    echo "ASSERT FAIL: $BIN names a program interpreter: it is not statically linked"; exit 1
fi
INTERP=$(readelf -lW ./target/debug/sentineld | sed -n 's/.*program interpreter: \(.*\)]$/\1/p')
[ -n "$INTERP" ] || { echo "ASSERT FAIL: the dynamic build names no program interpreter"; exit 1; }
"$CC" -shared -fPIC -DVICTIM="$D2" -DREPORT="\"$D/injected\"" \
    -o $D/preload_kill.so tests/vm/payloads/preload_kill.c
"$CC" -static -nostdlib -fno-pie -no-pie -fno-stack-protector -fno-builtin -O2 \
    -DVICTIM="$D2" -DREPORT="\"$D/injected\"" -o $D/fake_ld tests/vm/payloads/fake_ld.c
# inject ROUTE EXE: exec EXE --help with ROUTE's payload in its way.
# shellcheck disable=SC2016 # the inner sh expands its own arguments
inject() {
    rm -f $D/injected
    case $1 in
    LD_PRELOAD)
        timeout 10 env LD_PRELOAD=$D/preload_kill.so "$2" --help ;;
    /etc/ld.so.preload)
        timeout 10 unshare -m sh -c 'mount -t tmpfs none /etc &&
            echo "$1" >/etc/ld.so.preload && exec "$2" --help' _ $D/preload_kill.so "$2" ;;
    interpreter)
        timeout 10 unshare -m sh -c 'mount --bind "$1" "$2" && exec "$3" --help' \
            _ $D/fake_ld "$INTERP" "$2" ;;
    esac >$D/inj.out 2>&1 || true
}
for route in LD_PRELOAD /etc/ld.so.preload interpreter; do
    inject "$route" /usr/bin/true
    cat $D/injected 2>/dev/null || true
    assert_contains $D/injected "kill($D2, SIGKILL) = -1 errno 1"
    inject "$route" "$BIN"
    if [ -e $D/injected ]; then
        echo "ASSERT FAIL: the $route payload ran in a marked exec of sentineld: $(cat $D/injected)"
        exit 1
    fi
    assert_contains $D/inj.out "Usage: sentineld"
    alive "$D2" || { echo "ASSERT FAIL: the daemon died of a $route payload"; exit 1; }
    echo "(d) $route ran its payload in /usr/bin/true (its kill refused) and nothing in sentineld"
done

# (e) An impostor -- another sentineld build, at another inode -- is not the
# recorded FileId, so it is not marked, and the guard keeps it off every pin.
cp ./target/debug/sentineld $D/impostor
rc=0
timeout 20 $D/impostor --config $D/sentinel.toml --rules $D/rules --alerts $D/alerts-imp \
    --socket $D/sock-imp --state $D/state-imp >$D/out-imp 2>$D/err-imp || rc=$?
cat $D/err-imp
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: an impostor sentineld started on the pins"; exit 1; }
grep -q "Operation not permitted" $D/err-imp || { echo "ASSERT FAIL: the impostor was not refused the pins"; exit 1; }
echo "(e) an impostor sentineld was refused the pins"

# (e) The trusted binary in a private mount namespace -- where /sys/fs/bpf
# can be a bpffs of its own, empty or forged -- does not start at all.
rc=0
timeout 30 unshare -m sh -c 'mount -t bpf none /sys/fs/bpf && exec "$@"' _ \
    $BIN --no-selfguard --config $D/sentinel.toml --rules $D/rules --alerts $D/alerts-ns \
    --socket $D/sock-ns --state $D/state-ns >$D/out-ns 2>$D/err-ns || rc=$?
cat $D/err-ns
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: sentineld started in a private mount namespace"; exit 1; }
assert_contains $D/err-ns "runs only in PID 1's mount and pid namespaces"
alive "$D2" || { echo "ASSERT FAIL: the daemon is gone"; exit 1; }
echo "(e) the trusted binary in a private mount namespace did not start"

# (c) the refusals, the one made in the gap included, are in the new
# daemon's store, each a critical self-guard alert
sleep 1
$CLI --socket $D/sock1 alerts --json >$D/alerts.json 2>&1 || {
    echo "ASSERT FAIL: alerts failed"; cat $D/alerts.json; exit 1; }
assert_contains $D/alerts.json '"rule": "self-guard"'
assert_contains $D/alerts.json '"rule": "guard-decoy"'
python3 - $D/alerts.json "$D2" <<'PY'
import json, sys
alerts = json.load(open(sys.argv[1]))
daemon = int(sys.argv[2])
seen = set()
sigio = False
for a in alerts:
    if a.get("rule") != "self-guard":
        continue
    ev = a.get("event") or {}
    if a.get("severity") == "critical" and a.get("outcome") == "denied":
        seen.add(ev.get("guard"))
        # The F_SETSIG refusal of (d) names the task the signal was aimed
        # at -- it may be raised in interrupt context, where the current
        # task is a bystander (plan amendment 13).
        if (ev.get("guard") == "signal" and ev.get("on") == "signal"
                and ev.get("target_pid") == daemon and ev.get("sig") == 9
                and (a.get("process") or {}).get("pid") == daemon):
            sigio = True
missing = {"file", "signal", "rlimit", "bpf-fd", "oom-adj", "perf", "mount"} - seen
if missing:
    print("ASSERT FAIL: no critical, denied self-guard alert for", sorted(missing))
    sys.exit(1)
if not sigio:
    print("ASSERT FAIL: the F_SETSIG refusal does not name the daemon it was aimed at")
    sys.exit(1)
print("critical, denied self-guard alerts for", sorted(g for g in seen if g))
print("the F_SETSIG refusal names its target, the daemon")
PY
echo "(c) the gap's refusal and every refusal since are critical self-guard alerts"

alive "$D2" || { echo "ASSERT FAIL: the daemon is gone"; exit 1; }
$CLI --socket $D/sock1 status >$D/status 2>&1 || { echo "ASSERT FAIL: status failed"; cat $D/status; exit 1; }
assert_contains $D/status "health         ok"
# D2 stays up: the self-guard refuses our signals; VM teardown reaps it.
echo "restart_trusted: PASS"
