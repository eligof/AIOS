#!/bin/sh
# Runs inside the VM as root. The self-guard keys a guarded directory by
# (mount id, inode number). Two things must hold:
#  (a) everything under the guarded directory, nested entries included, is
#      refused to a non-daemon process (create, write, truncate, rename, link,
#      symlink, mkdir, unlink, rmdir), the guarded directory itself cannot be
#      moved, and a sibling directory on the same mount is untouched;
#  (b) a file or directory on ANOTHER mount whose inode number equals the
#      guarded directory's is not affected. (Keyed by inode number alone, the
#      250th file created in a tmpfs was unwritable and unremovable.)
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

W=/tmp/gc.$$
mkdir -p "$W"
A=$W/a
B=$W/b
C=$W/c
mkdir -p "$A" "$B" "$C"
mount -t tmpfs tmpfs "$A"
mount -t tmpfs tmpfs "$B"
mount -t tmpfs tmpfs "$C"

# A: age the inode counter a little so the guarded directory has a number a
# colliding file can reach in a bounded loop, but not the trivial first one.
i=0
while [ "$i" -lt 20 ]; do : > "$A/pad$i"; i=$((i + 1)); done
mkdir "$A/g" "$A/other"
echo keep > "$A/g/alerts.jsonl"
mkdir "$A/g/sub" "$A/g/emptysub"
echo deep > "$A/g/sub/deep.txt"
GINO=$(stat -c %i "$A/g")
echo "guarded dir ino=$GINO"

./target/debug/ebpf-loadtest load --enforce --selfguard --guard-dir "$A/g" >"$W/ev.jsonl" 2>"$W/ev.err" &
# Do NOT kill/wait the loader: selfguard denies our signals; VM teardown reaps it.
wait_attached "$W/ev.err"
cat "$W/ev.err"

eperm() {
    desc=$1
    shift
    rc=0
    timeout 5 "$@" >/dev/null 2>"$W/err" || rc=$?
    if [ "$rc" -eq 0 ] || ! grep -qi "not permitted" "$W/err"; then
        echo "FAIL: $desc was not refused with EPERM (rc=$rc): $(cat "$W/err")"
        exit 1
    fi
    echo "denied: $desc"
}
allowed() {
    desc=$1
    shift
    rc=0
    timeout 5 "$@" >/dev/null 2>"$W/err" || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "FAIL: $desc was refused (rc=$rc): $(cat "$W/err")"
        exit 1
    fi
    echo "allowed: $desc"
}

# (a) under the guarded directory
eperm "create under guard" sh -c ": > '$A/g/new'"
eperm "write under guard" sh -c "echo x > '$A/g/alerts.jsonl'"
eperm "append under guard" sh -c "echo x >> '$A/g/alerts.jsonl'"
eperm "truncate(2) under guard" python3 -c "import os; os.truncate('$A/g/alerts.jsonl', 0)"
eperm "rename out of guard" mv "$A/g/alerts.jsonl" "$A/other/alerts.jsonl"
eperm "rename into guard" sh -c ": > '$A/other/x'; mv '$A/other/x' '$A/g/x'"
eperm "hard link into guard" ln "$A/other/x" "$A/g/hl"
eperm "symlink into guard" ln -s /etc/passwd "$A/g/sl"
eperm "mkdir under guard" mkdir "$A/g/newdir"
eperm "unlink under guard" rm "$A/g/alerts.jsonl"
eperm "nested write" sh -c "echo x > '$A/g/sub/deep.txt'"
eperm "nested unlink" rm "$A/g/sub/deep.txt"
eperm "nested create" sh -c ": > '$A/g/sub/new'"
eperm "rmdir under guard" rmdir "$A/g/emptysub"
eperm "move the guarded dir" mv "$A/g" "$A/g2"
[ "$(cat "$A/g/alerts.jsonl")" = keep ] || { echo "guarded file changed"; exit 1; }
test -f "$A/g/sub/deep.txt" || { echo "nested file vanished"; exit 1; }
# a sibling on the same mount is not guarded
allowed "write a sibling" sh -c "echo y > '$A/other/x'"
allowed "unlink a sibling" rm "$A/other/x"
allowed "write a pad file" sh -c "echo y > '$A/pad3'"

# (b) the same inode number on another mount
n=0
while :; do
    : > "$B/f$n"
    [ "$(stat -c %i "$B/f$n")" = "$GINO" ] && break
    n=$((n + 1))
    [ "$n" -lt 600 ] || { echo "no file with ino $GINO on $B in 600 tries"; exit 1; }
done
echo "collision: $B/f$n has ino $GINO (guarded dir is ino $GINO on another mount)"
allowed "write a colliding file" sh -c "echo y > '$B/f$n'"
allowed "truncate(2) a colliding file" python3 -c "import os; os.truncate('$B/f$n', 0)"
allowed "rename a colliding file" mv "$B/f$n" "$B/moved"
allowed "unlink a colliding file" rm "$B/moved"
n=0
while :; do
    mkdir "$C/d$n"
    [ "$(stat -c %i "$C/d$n")" = "$GINO" ] && break
    n=$((n + 1))
    [ "$n" -lt 600 ] || { echo "no dir with ino $GINO on $C in 600 tries"; exit 1; }
done
echo "collision: $C/d$n has ino $GINO"
allowed "create in a colliding dir" sh -c ": > '$C/d$n/f'"
allowed "mkdir in a colliding dir" mkdir "$C/d$n/s"
allowed "unlink in a colliding dir" rm "$C/d$n/f"
allowed "rmdir in a colliding dir" rmdir "$C/d$n/s"

sleep 1
grep '"kind":5' "$W/ev.jsonl" | grep -c '"kverdict":1' >"$W/denied.count" || true
echo "denied events: $(cat "$W/denied.count")"
[ "$(cat "$W/denied.count")" -ge 15 ] || { echo "too few denied events"; exit 1; }
echo "guard_collision OK"
