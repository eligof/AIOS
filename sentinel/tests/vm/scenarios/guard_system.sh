#!/bin/sh
# Runs inside the VM as root. S5 §1.2: what PID 1 may do, code run inside
# it would inherit -- and the kernel has switches that kill processes
# outside task_kill. With every guard on, refused, each a critical
# self-guard alert:
#  - attach-mode access to PID 1 (here virtme's init): PTRACE_ATTACH and
#    pidfd_getfd;
#  - what PID 1 reads when it starts again, in the directories the daemon
#    was told are /etc and /run (stand-ins on a tmpfs: the VM's /etc is
#    read-only): creating, writing, renaming, hardlinking or symlinking
#    ld.so.preload or ld.so.cache in etc, writing an existing ld.so.cache
#    through a hardlink made before, moving etc, mounting over it or over
#    ld.so.cache; a drop-in setting ManagerEnvironment=LD_PRELOAD= in
#    etc/systemd/system.conf.d, writing system.conf or an existing drop-in,
#    renaming a file into system.conf.d, making run/systemd/system.conf.d
#    (as a directory or a symlink), moving either systemd directory or
#    system.conf.d, and mounting over run;
#  - what PID 1 runs when it starts again: a bind over systemd (or another
#    /usr file) or a tmpfs on /usr/lib or on /usr itself, through the new
#    mount API and mount(2); unmounting /usr when it is a mount of its own;
#    making run/nextroot (directory, symlink, file or rename) for a
#    soft-reboot;
#  - write-opens of /proc/sysrq-trigger, hard_offline_page and
#    soft_offline_page.
# A tmpfs on a fresh directory under /tmp mounts and unmounts as ever.
# Writing other files in those directories is allowed, and the daemon lives.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/sy
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts $D/fs
cat >$D/rules/min.toml <<'TOML'
[[rule]]
id       = "module-load"
desc     = "a kernel module was loaded"
on       = "module"
severity = "medium"
action   = "alert"
match    = { any = true }
TOML
CC=$(command -v cc || command -v clang)
"$CC" -o $D/ptrace_probe tests/vm/payloads/ptrace_probe.c
"$CC" -o $D/fd_probe tests/vm/payloads/fd_probe.c

# The stand-in /etc, with an ld.so.cache and a hardlink to it made before
# the daemon starts.
mount -t tmpfs none $D/fs
ETC=$D/fs/etc
RUN=$D/fs/run
mkdir -p $ETC/systemd/system.conf.d $RUN/systemd $D/fs/other
echo cache >$ETC/ld.so.cache
ln $ETC/ld.so.cache $D/fs/other/cache-link
echo conf >$ETC/other.conf
printf '[Manager]\n' >$ETC/systemd/system.conf
printf '[Manager]\nDefaultTimeoutStopSec=10s\n' >$ETC/systemd/system.conf.d/10-old.conf

./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock --state $D/state --etc-dir $ETC --run-dir $RUN >$D/out 2>$D/err &
DAEMON=$!
i=0
until grep -qF "sentineld: ready" $D/err 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: never became ready"; cat $D/err; exit 1; }
    sleep 0.2
done

refused() { # desc cmd...
    desc=$1
    shift
    rc=0
    "$@" 2>>$D/refused.err || rc=$?
    [ "$rc" -ne 0 ] || { echo "ASSERT FAIL: root could $desc"; exit 1; }
    echo "refused: $desc"
}
wopen() { # path: open it for writing; "ok" or "errno=N"
    python3 - "$1" <<'PY'
import os, sys
try:
    os.close(os.open(sys.argv[1], os.O_WRONLY))
    print("ok")
except OSError as e:
    print("errno=%d" % e.errno)
PY
}

# Attach-mode access to PID 1.
refused "PTRACE_ATTACH PID 1 ($(cat /proc/1/comm))" timeout 10 $D/ptrace_probe pid 1
out=$(timeout 10 $D/fd_probe getfd 1 0) || true
[ "$out" = "errno=1" ] || { echo "ASSERT FAIL: pidfd_getfd of PID 1's fd 0: $out"; exit 1; }
echo "refused: pidfd_getfd of PID 1's fd 0"

# PID 1's loader files.
refused "create ld.so.preload" sh -c "echo /tmp/x.so >$ETC/ld.so.preload"
refused "write ld.so.cache" sh -c "echo x >>$ETC/ld.so.cache"
refused "write ld.so.cache through a hardlink made before" sh -c "echo x >>$D/fs/other/cache-link"
echo /tmp/x.so >$D/fs/other/preload
refused "rename a file to ld.so.preload" mv $D/fs/other/preload $ETC/ld.so.preload
refused "hardlink a file as ld.so.preload" ln $D/fs/other/preload $ETC/ld.so.preload
refused "symlink ld.so.preload" ln -s $D/fs/other/preload $ETC/ld.so.preload
refused "move the directory away" mv $ETC $D/fs/etc.old
refused "mount over the directory" mount -t tmpfs none $ETC
refused "bind a file over ld.so.cache" mount --bind $D/fs/other/preload $ETC/ld.so.cache
# systemd's manager configuration: a drop-in can put LD_PRELOAD in PID 1's
# own environment, which its next re-execution carries.
printf '[Manager]\nManagerEnvironment=LD_PRELOAD=/tmp/x.so\n' >$D/fs/other/99-inject.conf
refused "create a ManagerEnvironment drop-in in etc/systemd/system.conf.d" \
    cp $D/fs/other/99-inject.conf $ETC/systemd/system.conf.d/99-inject.conf
refused "rename a drop-in into etc/systemd/system.conf.d" \
    mv $D/fs/other/99-inject.conf $ETC/systemd/system.conf.d/99-inject.conf
refused "write system.conf" sh -c "echo ManagerEnvironment=LD_PRELOAD=/tmp/x.so >>$ETC/systemd/system.conf"
refused "write an existing drop-in" sh -c "echo ManagerEnvironment=LD_PRELOAD=/tmp/x.so >>$ETC/systemd/system.conf.d/10-old.conf"
refused "make run/systemd/system.conf.d" mkdir $RUN/systemd/system.conf.d
refused "symlink run/systemd/system.conf.d" ln -s $ETC/systemd/system.conf.d $RUN/systemd/system.conf.d
refused "move etc/systemd/system.conf.d away" mv $ETC/systemd/system.conf.d $D/fs/other/confd
refused "move etc/systemd away" mv $ETC/systemd $D/fs/other/systemd
refused "move run/systemd away" mv $RUN/systemd $D/fs/other/run-systemd
refused "mount over run" mount -t tmpfs none $RUN
[ ! -e $ETC/systemd/system.conf.d/99-inject.conf ] || { echo "ASSERT FAIL: the drop-in exists"; exit 1; }
[ ! -e $RUN/systemd/system.conf.d ] || { echo "ASSERT FAIL: run/systemd/system.conf.d exists"; exit 1; }
! grep -q LD_PRELOAD $ETC/systemd/system.conf $ETC/systemd/system.conf.d/10-old.conf || {
    echo "ASSERT FAIL: LD_PRELOAD reached the manager configuration"; exit 1; }
echo journal >$ETC/systemd/journald.conf || { echo "ASSERT FAIL: etc/systemd/journald.conf could not be made"; exit 1; }
echo x >$RUN/systemd/other || { echo "ASSERT FAIL: run/systemd/other could not be made"; exit 1; }

# What PID 1 runs when it starts again: nothing goes on or under /usr.
mnt() { python3 tests/vm/payloads/mount_ops.py "$@"; }
SYSD=/usr/lib/systemd/systemd
[ -e $SYSD ] || SYSD=/usr/bin/true
UNDER=/usr/lib
echo evil >$D/fs/other/evil
mkdir $D/fs/other/evil-dir
mounts_before=$(wc -l </proc/self/mountinfo)
refused "bind a file over $SYSD" mount --bind $D/fs/other/evil $SYSD
refused "bind a file over $SYSD with mount(2)" mnt rbind-old $D/fs/other/evil $SYSD
refused "mount a tmpfs on $UNDER" mount -t tmpfs none $UNDER
refused "mount a tmpfs on $UNDER with mount(2)" mnt tmpfs-old $UNDER
refused "mount a tmpfs on /usr" mount -t tmpfs none /usr
USR_MNT=$(findmnt -n -o TARGET -T /usr)
if [ "$USR_MNT" = /usr ]; then
    refused "lazily unmount /usr" umount -l /usr
    n_usr_umount=1
else
    # /usr is a directory of the root mount here; the root mount is guarded
    # like the mounts the pins hang on (loader unit test
    # usr_is_guarded_as_a_mount_only_when_it_is_one).
    echo "skipped: /usr is no mount of its own here (it is on $USR_MNT)"
    n_usr_umount=0
fi
[ "$(wc -l </proc/self/mountinfo)" = "$mounts_before" ] || {
    echo "ASSERT FAIL: a mount landed on or under /usr"; grep " /usr" /proc/self/mountinfo; exit 1; }
! cmp -s $D/fs/other/evil $SYSD || { echo "ASSERT FAIL: $SYSD is the bound file"; exit 1; }
mkdir $D/ok
mount -t tmpfs none $D/ok || { echo "ASSERT FAIL: a tmpfs under /tmp could not be mounted"; exit 1; }
umount $D/ok || { echo "ASSERT FAIL: a tmpfs under /tmp could not be unmounted"; exit 1; }
echo "allowed: a tmpfs on a fresh directory under /tmp, mounted and unmounted"
# A soft-reboot switches to /run/nextroot: nothing unmarked makes it.
refused "make run/nextroot" mkdir $RUN/nextroot
refused "symlink run/nextroot" ln -s / $RUN/nextroot
refused "create a file run/nextroot" touch $RUN/nextroot
refused "rename a directory to run/nextroot" mv $D/fs/other/evil-dir $RUN/nextroot
[ ! -e $RUN/nextroot ] || { echo "ASSERT FAIL: run/nextroot exists"; exit 1; }

[ ! -e $ETC/ld.so.preload ] || { echo "ASSERT FAIL: ld.so.preload exists"; exit 1; }
[ "$(cat $ETC/ld.so.cache)" = cache ] || { echo "ASSERT FAIL: ld.so.cache changed"; exit 1; }
echo more >>$ETC/other.conf || { echo "ASSERT FAIL: another file in the directory could not be written"; exit 1; }
echo new >$ETC/new.conf || { echo "ASSERT FAIL: a new file in the directory could not be made"; exit 1; }
echo "allowed: other files in the directory"

# The kernel's kill switches: not even opened for writing.
n_ks=0
for f in /proc/sysrq-trigger /sys/devices/system/memory/hard_offline_page /sys/devices/system/memory/soft_offline_page; do
    [ -e "$f" ] || { echo "skipped: no $f"; continue; }
    out=$(wopen "$f")
    [ "$out" = "errno=1" ] || { echo "ASSERT FAIL: write-open of $f: $out"; exit 1; }
    echo "refused: write-open of $f"
    n_ks=$((n_ks + 1))
done
[ "$n_ks" -ge 2 ] || { echo "ASSERT FAIL: want sysrq-trigger and an offliner, got $n_ks"; exit 1; }

test -d "/proc/$DAEMON" || { echo "ASSERT FAIL: the daemon died"; cat $D/err; exit 1; }
[ "$(cat $D/state)" = "ok" ] || { echo "ASSERT FAIL: state is $(cat $D/state)"; exit 1; }
sleep 1
$CLI alerts --json >$D/alerts.json 2>&1 || { echo "ASSERT FAIL: alerts failed"; cat $D/alerts.json; exit 1; }
python3 - $D/alerts.json "$n_ks" "$n_usr_umount" <<'PY'
import json, sys
seen = {}
for a in json.load(open(sys.argv[1])):
    if a.get("rule") == "self-guard" and a.get("severity") == "critical" \
            and a.get("outcome") == "denied":
        g = (a.get("event") or {}).get("guard")
        seen[g] = seen.get(g, 0) + 1
print("critical self-guard refusals:", seen)
want = {"ptrace": 2, "loader": 28, "kill-switch": int(sys.argv[2]), "umount": int(sys.argv[3])}
short = {g: n for g, n in want.items() if seen.get(g, 0) < n}
if short:
    print("ASSERT FAIL: too few refusals for", short)
    sys.exit(1)
PY
# The daemon stays up: the self-guard refuses our signals; VM teardown reaps it.
echo "guard_system: PASS"
