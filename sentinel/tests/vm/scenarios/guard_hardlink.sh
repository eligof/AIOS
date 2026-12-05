#!/bin/sh
# Runs inside the VM as root. S5 §1.4: the file guard is keyed by the
# guarded inodes' filesystem identity (FileId), so a guarded file is refused
# however it is reached: through a hardlink made before Sentinel started (a
# marked file in an unguarded directory) -- a write-open, truncate(2) and an
# O_RDONLY|O_TRUNC open -- and through open_by_handle_at (no path walk at
# all); and no new hardlink to it can be made (path_link checks the source).
# No flag (`chattr +i`, `+a`: FS_IOC_SETFLAGS, through inode_file_setattr)
# and no extended attribute (set or removed) of the store's file or
# directory changes, so nothing stops the store, which still writes after
# every attempt. sentineld's own executable is a guarded file (plan
# amendment 9): it cannot be removed, renamed, replaced, linked, chmod'ed or
# made immutable. Every regular file PID 1 maps is one too: the daemon logs
# them (here virtme's init, which maps only itself, from the host's
# read-only virtiofs), and a mount on that file, reached through a bind of
# the virtiofs root, is refused. Keyed by the directory's (mnt_id, ino), the
# old code refused none of these.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

# Everything on a fresh tmpfs: on the VM's overlayfs (/tmp, the repository)
# the kernel's identity of a regular file is not the one statx reports (S5
# §1 spike row f), so a mark on a file itself would never be found there.
D=/tmp/gh
mkdir -p $D
mount -t tmpfs tmpfs $D
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts $D/out $D/bin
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
"$CC" -o $D/handle_open tests/vm/payloads/handle_open.c
# The daemon runs from the tmpfs too (the static build, as packaged), so the
# kernel's identity of its executable is the one statx reports.
BIN=$D/bin/sentineld
strip --strip-debug -o $BIN ./target/x86_64-unknown-linux-gnu/debug/sentineld
: >$D/bin/spare
: >$D/alerts/alerts.jsonl
ln $D/alerts/alerts.jsonl $D/out/old-link # made before Sentinel starts
setfattr -n user.pre -v 1 $D/alerts/alerts.jsonl

$BIN --config /nonexistent/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock --state $D/state >$D/stdout 2>$D/err &
DAEMON=$!
wait_ready $D/err
cat $D/err

eperm() {
    desc=$1
    shift
    rc=0
    timeout 5 "$@" >/dev/null 2>$D/cmd.err || rc=$?
    if [ "$rc" -eq 0 ] || ! grep -qi "not permitted" $D/cmd.err; then
        echo "ASSERT FAIL: $desc was not refused with EPERM (rc=$rc): $(cat $D/cmd.err)"
        exit 1
    fi
    echo "denied: $desc"
}
allowed() {
    desc=$1
    shift
    rc=0
    timeout 5 "$@" >/dev/null 2>$D/cmd.err || rc=$?
    [ "$rc" -eq 0 ] || { echo "ASSERT FAIL: $desc was refused (rc=$rc): $(cat $D/cmd.err)"; exit 1; }
    echo "allowed: $desc"
}
# A mount refused with EPERM, and not in place.
mount_refused() { # desc target cmd...
    desc=$1
    target=$2
    shift 2
    rc=0
    timeout 5 "$@" >$D/cmd.err 2>&1 || rc=$?
    if [ "$rc" -eq 0 ] || ! grep -qiE "not permitted|permission denied|errno=1" $D/cmd.err; then
        echo "ASSERT FAIL: $desc was not refused with EPERM (rc=$rc): $(cat $D/cmd.err)"
        exit 1
    fi
    if grep -qF " $target " /proc/self/mounts; then
        echo "ASSERT FAIL: $desc was mounted anyway"; exit 1
    fi
    echo "denied: $desc"
}
# FileId of a path as the daemon logs it, kind:dev:id:ino (kind 2: not btrfs;
# dev in the kernel's encoding, major << 20 | minor).
file_id() {
    s=$(stat -L -c '%Hd %Ld %i' "$1")
    major=${s%% *}
    rest=${s#* }
    minor=${rest%% *}
    dev=$((major * 1048576 + minor))
    echo "2:$dev:$dev:${rest#* }"
}

# (a) A guarded file reached through an old hardlink, or by handle.
eperm "append through an old hardlink" sh -c "echo x >> $D/out/old-link"
eperm "truncate through an old hardlink" sh -c ": > $D/out/old-link"
eperm "truncate(2) through an old hardlink" python3 -c "import os; os.truncate('$D/out/old-link', 0)"
eperm "an O_RDONLY|O_TRUNC open through an old hardlink" \
    python3 -c "import os; os.open('$D/out/old-link', os.O_RDONLY | os.O_TRUNC)"
eperm "a new hardlink to a guarded file" ln $D/alerts/alerts.jsonl $D/out/new-link
out=$(timeout 5 $D/handle_open $D/alerts/alerts.jsonl $D 2>&1) || true
[ "$out" = "errno=1" ] || { echo "ASSERT FAIL: open_by_handle_at for writing: $out"; exit 1; }
echo "denied: open_by_handle_at for writing"
allowed "read through the old hardlink" cat $D/out/old-link
allowed "an unrelated file beside the old hardlink" sh -c "echo y > $D/out/other"
[ ! -e $D/out/new-link ] || { echo "ASSERT FAIL: the new hardlink exists"; exit 1; }

# (a2) No flag or extended attribute of the store's file or directory
# changes: an immutable or append-only flag would stop the store.
eperm "chattr +i on the alert file" chattr +i $D/alerts/alerts.jsonl
eperm "chattr +a on the alert file" chattr +a $D/alerts/alerts.jsonl
eperm "chattr +i on the store directory" chattr +i $D/alerts
eperm "set an extended attribute of the alert file" setfattr -n user.x -v 1 $D/alerts/alerts.jsonl
eperm "remove an extended attribute of the alert file" setfattr -x user.pre $D/alerts/alerts.jsonl
if lsattr -d $D/alerts $D/alerts/alerts.jsonl | cut -d' ' -f1 | grep -q '[ia]'; then
    echo "ASSERT FAIL: a flag changed"; lsattr -d $D/alerts $D/alerts/alerts.jsonl; exit 1
fi
[ "$(getfattr --only-values -n user.pre $D/alerts/alerts.jsonl)" = 1 ] || {
    echo "ASSERT FAIL: the extended attribute changed"; exit 1; }

# (b) sentineld's own executable is a guarded file. A write-open of a
# running executable fails with ETXTBSY before any LSM hook, so it is not
# tried here; (a) covers write-opens.
want=$(file_id $BIN)
assert_contains $D/err "sentineld: file guard: $BIN is a guarded file ($want)"
eperm "unlink sentineld's executable" rm -f $BIN
eperm "rename sentineld's executable" mv $BIN $D/bin/moved
eperm "replace sentineld's executable (rename over it)" mv $D/bin/spare $BIN
eperm "a new hardlink to sentineld's executable" ln $BIN $D/bin/hl
eperm "chmod sentineld's executable" chmod 0644 $BIN
eperm "chattr +i on sentineld's executable" chattr +i $BIN
if [ ! -x $BIN ] || [ -e $D/bin/moved ] || [ -e $D/bin/hl ]; then
    echo "ASSERT FAIL: sentineld's executable changed"; ls -l $D/bin; exit 1
fi
allowed "write the file beside it" sh -c "echo y > $D/bin/spare"

# (c) PID 1's code: virtme's init, read through /proc/1/map_files -- the
# file on the host's virtiofs, which the overlay over /home hides. Its
# identity is in the daemon's list, and a mount on it, through a bind of
# the virtiofs root (non-recursive: no overlay), is refused.
INIT_MAP=$(find /proc/1/map_files -mindepth 1 -maxdepth 1 | head -n 1)
INIT=$(readlink "$INIT_MAP")
want=$(file_id "$INIT_MAP")
grep -E "sentineld: file guard: [1-9][0-9]* files? PID 1 maps (is|are) guarded" $D/err >$D/pid1.line || {
    echo "ASSERT FAIL: no count of PID 1's guarded files"; cat $D/err; exit 1; }
cat $D/pid1.line
assert_contains $D/pid1.line "$want"
mkdir $D/rootview
mount --bind / $D/rootview
: >$D/blank
mount_refused "a bind on PID 1's executable ($INIT, $want)" "$D/rootview$INIT" \
    mount --bind $D/blank "$D/rootview$INIT"
umount $D/rootview

# The store still writes after every attempt: each refusal above is in the
# alert file, the last one too, read back through the daemon.
sleep 1
$CLI verify >$D/verify 2>&1 || { echo "ASSERT FAIL: verify failed"; cat $D/verify; exit 1; }
assert_contains $D/verify "alert chain is intact"
! grep -qx x $D/alerts/alerts.jsonl || { echo "ASSERT FAIL: a tamper line landed"; exit 1; }
[ -s $D/alerts/alerts.jsonl ] || { echo "ASSERT FAIL: the alert file was truncated"; exit 1; }
test -d "/proc/$DAEMON" || { echo "ASSERT FAIL: the daemon died"; cat $D/err; exit 1; }
$CLI alerts --json >$D/alerts.json 2>&1 || { echo "ASSERT FAIL: alerts failed"; cat $D/alerts.json; exit 1; }
# The old link is not refused (that would deny the store): it is reported.
assert_contains $D/err "alert store: $D/alerts/alerts.jsonl has 2 links"
python3 - $D/alerts.json <<'PY'
import json, sys
seen, critical, links = {}, 0, 0
for a in json.load(open(sys.argv[1])):
    if a.get("severity") == "critical":
        critical += 1
    if a.get("rule") == "self-guard":
        k = ((a.get("event") or {}).get("guard"), a.get("outcome"))
        seen[k] = seen.get(k, 0) + 1
    if a.get("rule") == "alert-store-links" and a.get("severity") == "medium":
        links += 1
print("self-guard alerts:", seen, "critical:", critical, "alert-store-links:", links)
want = {("file", "denied"): 17, ("mount", "denied"): 1}
if seen != want or critical != 18 or links != 1:
    print("ASSERT FAIL: want", want, "18 critical and 1 alert-store-links")
    sys.exit(1)
PY
stored=$(grep -c '"rule":"self-guard"' $D/alerts/alerts.jsonl || true)
[ "$stored" -eq 18 ] || { echo "ASSERT FAIL: want 18 self-guard alerts stored, got $stored"; exit 1; }
tail -n 1 $D/alerts/alerts.jsonl | grep -qF '"guard":"mount"' || {
    echo "ASSERT FAIL: the last refusal is not the last record"; tail -n 1 $D/alerts/alerts.jsonl; exit 1; }
echo "stored: all 18 self-guard alerts, the last refusal last"
# The daemon stays up: the self-guard refuses our signals; VM teardown reaps it.
echo "guard_hardlink: PASS"
