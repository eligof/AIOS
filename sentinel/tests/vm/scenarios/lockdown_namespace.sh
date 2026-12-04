#!/bin/sh
# Runs inside the VM as root. S5 §3.1: during a lockdown, exec is allowed
# only from /usr's filesystem, compared by identity, not by mount id. A
# PrivateTmp/ProtectSystem-style service runs in a copy of the mount
# namespace whose /usr mount has a new id: the old check refused every exec
# there once the lockdown armed.
#   A. the VM's /usr (overlayfs): /usr/bin/true runs in the daemon's
#      namespace and in a private copy; a copy of it under /tmp does not.
#   B. a stand-in /usr on a btrfs loop image (--usr-dir), so the btrfs
#      identity is what is compared: its binaries run, in a copy too; a
#      binary in another subvolume of the same btrfs, on a tmpfs, or in the
#      VM's real /usr does not.
# Each phase kills its --no-selfguard daemon to arm the lockdown and ends it
# by removing the pins, which detaches the dead daemon's programs -- after
# an RCU grace period and a work item, so the end is waited for (bounded).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/lns
PINS=/sys/fs/bpf/aios-sentinel
mkdir -p $D/rules $D/alerts $D/img $D/usr $D/other $D/tmpfs
cat >$D/rules/lns.toml <<'TOML'
[[rule]]
id       = "lns-listen"
desc     = "a rule, so the pack is not empty"
on       = "listen"
severity = "low"
action   = "alert"
match    = { listen_scope = "non-loopback" }
TOML
printf 'lockdown_after = "2s"\n' >$D/sentinel.toml

# outcome CMD...: "allowed", or "refused" when an exec failed with EPERM.
# Builtins only: during phase B nothing on the real /usr may run.
outcome() {
    if out=$("$@" 2>&1); then
        echo allowed
        return
    fi
    case "$out" in
    *"not permitted"*) echo refused ;;
    *) echo "other: $out" ;;
    esac
}
expect() { # expect WANT DESC CMD...
    want=$1
    desc=$2
    shift 2
    got=$(outcome "$@")
    [ "$got" = "$want" ] || { echo "ASSERT FAIL: $desc: $got, want $want"; exit 1; }
    echo "$desc: $got"
}
start() { # start BIN [ARGS...]: a --no-selfguard daemon, ready
    bin=$1
    shift
    "$bin" --no-selfguard --config $D/sentinel.toml --rules $D/rules --alerts $D/alerts \
        --socket $D/sock --state $D/state "$@" >$D/out 2>$D/err &
    DAEMON=$!
    wait_ready $D/err
}
arm() { # arm PROBE SLEEP: kill the daemon, wait until PROBE is refused
    kill -9 "$DAEMON"
    wait "$DAEMON" 2>/dev/null || true
    i=0
    while "$1" 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -le 300 ] || { echo "ASSERT FAIL: no lockdown 60 s after the daemon died"; exit 1; }
        "$2" 0.2
    done
}
lifted() { # lifted DESC PROBE SLEEP: the pins are gone; PROBE runs again
    i=0
    until "$2" 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -le 50 ] || { echo "ASSERT FAIL: $1: refused 10 s after the pins were removed"; exit 1; }
        "$3" 0.2
    done
    echo "$1: allowed"
}

# A. The VM's /usr.
cp ./target/debug/sentineld /usr/bin/sentineld-lns
cp /bin/true $D/t
start /usr/bin/sentineld-lns
arm $D/t sleep
echo "phase A: the lockdown is armed"
expect allowed "phase A: /usr/bin/true" /usr/bin/true
expect allowed "phase A: /usr/bin/true in a private mount namespace" \
    unshare -m --propagation private /usr/bin/true
expect refused "phase A: a copy of it under /tmp" $D/t
rm -rf $PINS
lifted "phase A: pins removed, no lockdown" $D/t sleep

# B. A stand-in /usr on btrfs: subvolume "gen" (the generation's /usr) and
#    subvolume "other" of the same filesystem, one loop device.
modprobe loop 2>/dev/null || true
truncate -s 256M $D/img/b.img
mkfs.btrfs -q $D/img/b.img
LOOP=$(losetup -f --show $D/img/b.img)
mount "$LOOP" $D/usr
btrfs subvolume create $D/usr/gen >/dev/null
btrfs subvolume create $D/usr/other >/dev/null
umount $D/usr
mount -o subvol=gen "$LOOP" $D/usr
mount -o subvol=other "$LOOP" $D/other
mount -t tmpfs -o size=8m tmpfs $D/tmpfs
mkdir -p $D/usr/bin
# By path: true is a shell builtin, so command -v names no file for it.
for b in true sleep unshare rm; do
    cp /usr/bin/$b $D/usr/bin/
done
cp ./target/debug/sentineld $D/usr/bin/sentineld-lns
cp /bin/true $D/other/true
cp /bin/true $D/tmpfs/true
start $D/usr/bin/sentineld-lns --usr-dir $D/usr
grep -q "outside $D/usr: nothing to cross-check" $D/err || {
    echo "ASSERT FAIL: no cross-check note"; cat $D/err; exit 1; }
arm $D/tmpfs/true $D/usr/bin/sleep
echo "phase B: the lockdown is armed"
expect allowed "phase B: the stand-in's true" $D/usr/bin/true
expect allowed "phase B: the stand-in's true in a private mount namespace" \
    $D/usr/bin/unshare -m --propagation private $D/usr/bin/true
expect refused "phase B: true in another subvolume of the same btrfs" $D/other/true
expect refused "phase B: true on a tmpfs" $D/tmpfs/true
expect refused "phase B: the VM's /usr/bin/true" /usr/bin/true
$D/usr/bin/rm -rf $PINS
lifted "phase B: pins removed, no lockdown" /usr/bin/true $D/usr/bin/sleep
expect_criticals $D/alerts/alerts.jsonl "unguarded-start 2"
echo "lockdown_namespace: PASS"
