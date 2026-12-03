#!/bin/sh
# Runs inside the VM as root. S5 §1.2: with no daemon running -- crashed (a
# debug-only crash trigger: root has no way left to kill it) -- the pinned
# programs alone keep
# the bpffs that holds the pins mounted. With / rshared, as systemd mounts
# it, refused:
#  (a) a recursive bind of /sys (legacy mount(2)) under a tmpfs, then a lazy
#      unmount of the tmpfs -- the bound copies are peers of /sys and of the
#      bpffs, and the unmount would propagate to the originals;
#  (b) peer-group churn -- mount_setattr(2) (no LSM hook) makes the bpffs and
#      /sys private and shared again, so their peer groups are new ids --
#      then a lazy unmount of a peer's copy in a new mount namespace.
# The kernel side lives through both (a kprobe load is still refused, the
# pins are in place); binds and mounts on / come and go as before. A trusted
# restart (the static binary, on a fresh tmpfs, where its exec earns the
# trust mark) reuses the pins and stores the refusals made while no daemon
# ran as critical self-guard alerts. Started with --no-selfguard, nothing
# refuses a mount over the pin directory (with the guard on, the file guard
# does): the restart's mount watch unmounts it; nor an unmount of the bpffs:
# the watch pins every map and link again on a fresh bpffs. Each is a
# critical bpffs-tamper alert.
# The previous code (recorded peer groups, a watch only while the daemon
# runs) lost the kernel side to both routes.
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

D=/tmp/bd
CLI=./target/debug/sentinel
mkdir -p $D/rules $D/alerts $D/bin $D/p $D/c1 $D/c2 $D/b1 $D/b2 $D/n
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
# /usr -- and the daemon here is not on /usr.
printf 'lockdown_after = "30s"\n' >$D/sentinel.toml
CC=$(command -v cc || command -v clang)
"$CC" -o $D/bpf_ops tests/vm/payloads/bpf_ops.c
MNT=tests/vm/payloads/mount_ops.py

# The trusted binary on a fresh tmpfs: the VM's /tmp and the build tree are
# overlayfs, where no exec earns the trust mark (S5 §1 spike row f).
mount -t tmpfs -o size=256m none $D/bin
strip --strip-debug -o $D/bin/sentineld ./target/x86_64-unknown-linux-gnu/debug/sentineld
BIN=$D/bin/sentineld

start() { # n [flags]: start the daemon, wait for it to be ready
    n=$1
    shift
    $BIN "$@" --config $D/sentinel.toml --rules $D/rules --alerts $D/alerts \
        --socket "$D/sock$n" --state "$D/state$n" >"$D/out$n" 2>"$D/err$n" &
    PID=$!
    wait_ready "$D/err$n"
}
expect() { # want desc cmd...
    want=$1
    desc=$2
    shift 2
    out=$(timeout 10 "$@" 2>&1) || true
    [ "$out" = "$want" ] || { echo "ASSERT FAIL: $desc: got '$out', want '$want'"; exit 1; }
    echo "$desc: $out"
}
refused() { # desc cmd...
    desc=$1
    shift
    rc=0
    "$@" 2>>$D/umount.err || rc=$?
    [ "$rc" -ne 0 ] || { echo "ASSERT FAIL: root could $desc"; exit 1; }
    echo "refused: $desc"
}
peer() { timeout 10 unshare -m --propagation unchanged "$@"; }
alive_kernel_side() { # desc
    [ -e /sys/fs/bpf/aios-sentinel/maps/CONFIG ] || { echo "ASSERT FAIL: $1: the pins are gone"; exit 1; }
    expect errno=1 "$1: a kprobe load" $D/bpf_ops prog kprobe
}

start 1 --test-crash-on $D/crash1
D1=$PID
grep -F "guarding BPF objects" $D/err1
assert_contains $D/err1 "mountpoints "

# No daemon: it crashes.
touch $D/crash1
i=0
while [ -d "/proc/$D1" ] && ! grep -q '^State:[[:space:]]*Z' "/proc/$D1/status" 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 100 ] || { echo "ASSERT FAIL: the daemon did not crash"; exit 1; }
    sleep 0.1
done
wait "$D1" 2>/dev/null || true
echo "daemon $D1 is gone"
alive_kernel_side "no daemon"

# (a) a recursive bind of /sys under a tmpfs, then a lazy unmount of it
mount -t tmpfs none $D/p
mkdir $D/p/s
expect ok "bind /sys recursively under a tmpfs (mount(2))" python3 $MNT rbind-old /sys $D/p/s
refused "lazily unmount the tmpfs holding the bound copy of /sys" umount -l $D/p
alive_kernel_side "(a)"

# (b) peer-group churn, then a lazy unmount of a peer's copy
expect ok "make the bpffs private (mount_setattr)" python3 $MNT private-setattr /sys/fs/bpf
mount -t tmpfs none $D/c1
expect ok "share the bpffs again (mount_setattr)" python3 $MNT shared-setattr /sys/fs/bpf
expect ok "make /sys private (mount_setattr)" python3 $MNT private-setattr /sys
mount -t tmpfs none $D/c2
expect ok "share /sys again (mount_setattr)" python3 $MNT shared-setattr /sys
grep -E " /sys(/fs/bpf)? " /proc/self/mountinfo
refused "lazily unmount a peer's copy of the bpffs after the churn" peer umount -l /sys/fs/bpf
refused "lazily unmount a peer's copy of /sys after the churn" peer umount -l /sys
cat $D/umount.err
alive_kernel_side "(b)"

# Binds and mounts on / come and go as ever: the guard looks at the
# mountpoints the pins hang on, nothing else.
mount --bind $D/b1 $D/b2
umount $D/b2 || { echo "ASSERT FAIL: a bind on / could not be unmounted"; exit 1; }
mount -t tmpfs none $D/n
umount -l $D/n || { echo "ASSERT FAIL: a tmpfs on / could not be lazily unmounted"; exit 1; }
echo "allowed: a bind and a tmpfs on / come and go"

# A trusted restart reuses the pins and stores what was refused meanwhile.
# --no-selfguard: for the re-pin below.
start 2 --no-selfguard
cat $D/err2
assert_contains $D/err2 "reusing the pinned kernel side"
sleep 1
$CLI --socket $D/sock2 alerts --json >$D/alerts.json 2>&1 || {
    echo "ASSERT FAIL: alerts failed"; cat $D/alerts.json; exit 1; }
python3 - $D/alerts.json <<'PY'
import json, sys
seen = {}
for a in json.load(open(sys.argv[1])):
    if a.get("rule") == "self-guard" and a.get("severity") == "critical" \
            and a.get("outcome") == "denied":
        g = (a.get("event") or {}).get("guard")
        seen[g] = seen.get(g, 0) + 1
print("critical self-guard refusals while no daemon ran:", seen)
if seen.get("umount", 0) < 3 or seen.get("bpf-load", 0) < 3:
    print("ASSERT FAIL: want 3 umount and 3 bpf-load refusals")
    sys.exit(1)
PY

# With the guard off, a mount over the pin directory hides the pins until
# the mount watch unmounts it.
mount -t tmpfs none /sys/fs/bpf/aios-sentinel
i=0
until grep -qF "they are unmounted" $D/err2; do
    i=$((i + 1))
    [ "$i" -le 100 ] || { echo "ASSERT FAIL: the mount watch left the pins covered"; cat $D/err2; exit 1; }
    sleep 0.1
done
[ -e /sys/fs/bpf/aios-sentinel/maps/CONFIG ] || { echo "ASSERT FAIL: the pins are still hidden"; exit 1; }
echo "uncovered: a mount over the pin directory, by the mount watch"

# With the guard off, the bpffs unmounts: the mount watch pins again.
umount -l /sys/fs/bpf || { echo "ASSERT FAIL: with --no-selfguard the bpffs did not unmount"; exit 1; }
i=0
until grep -qF "is pinned again" $D/err2; do
    i=$((i + 1))
    [ "$i" -le 100 ] || { echo "ASSERT FAIL: the mount watch did not pin again"; cat $D/err2; exit 1; }
    sleep 0.1
done
grep -F "mount watch:" $D/err2
[ -e /sys/fs/bpf/aios-sentinel/maps/CONFIG ] || { echo "ASSERT FAIL: no pins after the re-pin"; exit 1; }
[ -e /sys/fs/bpf/aios-sentinel/links/guard_umount ] || { echo "ASSERT FAIL: no link pins after the re-pin"; exit 1; }
sleep 1
$CLI --socket $D/sock2 alerts --json >$D/alerts2.json 2>&1
n=$(grep -c '"rule": "bpffs-tamper"' $D/alerts2.json || true)
[ "$n" -ge 2 ] || { echo "ASSERT FAIL: want 2 bpffs-tamper alerts (the cover, the re-pin), got $n"; exit 1; }
[ "$(cat $D/state2)" = "ok" ] || { echo "ASSERT FAIL: state is $(cat $D/state2)"; exit 1; }
test -d "/proc/$PID" || { echo "ASSERT FAIL: the restarted daemon died"; cat $D/err2; exit 1; }
# D2 stays up; VM teardown reaps it.
echo "guard_bpf_dead: PASS"
