#!/bin/sh
# Runs inside the VM as root. S5 §3.1, review F1: exe_on follows btrfs
# subvolume nesting. Any user may create a subvolume where it may write
# (btrfs subvolume create needs no privilege), and the new subvolume is a
# filesystem identity of its own: matched by identity alone, a binary in it
# escaped a deny on the subvolume it sits in (/var/tmp/x escaped exec-tmp,
# with no namespace and no exe_userns_fs). The exec hook now walks up from
# the image to the btrfs root and takes the exe_on slots of every subvolume
# the image lies under; a walk it cannot finish fails closed.
#   - "vt", a nested subvolume of the top level (as /var/tmp is of the
#     root), is an exe_on root with a deny rule: its binary is refused;
#   - uid 65534 creates vt/u and vt/u/w: their binaries are refused, and so
#     is one 40 directories down in u, and one deeper than the walk's bound
#     (1100 levels: fail closed);
#   - the top level and a sibling subvolume "other" are not under vt: their
#     binaries run, one 40 directories down in "other" too; 1100 down in
#     "other" the walk cannot tell, and refuses (fail closed, the bound's
#     cost: no executable sits a thousand directories deep).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/eos
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts $D/img $D/top
modprobe loop 2>/dev/null || true
truncate -s 256M $D/img/b.img
mkfs.btrfs -q $D/img/b.img
mount -o loop $D/img/b.img $D/top
btrfs subvolume create $D/top/vt >/dev/null
btrfs subvolume create $D/top/other >/dev/null
chmod 1777 $D/top/vt
cp /usr/bin/true $D/top/t
cp /usr/bin/true $D/top/vt/t
cp /usr/bin/true $D/top/other/t
cat >$D/rules/eos.toml <<'TOML'
[[rule]]
id       = "deny-vt"
desc     = "no exec from the vt subvolume"
on       = "exec"
severity = "low"
action   = "deny"
match    = { exe_on = ["/tmp/eos/top/vt"] }
TOML
./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state >$D/out 2>$D/err &
wait_ready $D/err

nobody() { setpriv --reuid=65534 --regid=65534 --clear-groups "$@"; }
# run DEPTH: in the current directory, DEPTH directories down, copy true
# and exec it; prints "ran" or "refused" (EPERM).
cat >$D/deep.py <<'PY'
import errno, os, shutil, subprocess, sys
for _ in range(int(sys.argv[1])):
    os.mkdir("d")
    os.chdir("d")
shutil.copy("/usr/bin/true", "t")
try:
    subprocess.run(["./t"], check=True)
    print("ran")
except PermissionError:
    print("refused")
except OSError as e:
    print("refused" if e.errno == errno.EPERM else "error: %s" % e)
PY
expect() { # expect WANT DESC OUTCOME
    [ "$3" = "$1" ] || { echo "ASSERT FAIL: $2: $3, want $1"; exit 1; }
    echo "$2: $3"
}
outcome() { # outcome CMD...: "ran" or "refused" (EPERM)
    if out=$("$@" 2>&1); then
        echo ran
    else
        case "$out" in
        *"not permitted"*) echo refused ;;
        *) echo "other: $out" ;;
        esac
    fi
}

expect refused "the exe_on subvolume's own binary" "$(outcome $D/top/vt/t)"
nobody btrfs subvolume create $D/top/vt/u >/dev/null
nobody cp /usr/bin/true $D/top/vt/u/t
nobody btrfs subvolume create $D/top/vt/u/w >/dev/null
nobody cp /usr/bin/true $D/top/vt/u/w/t
[ "$(stat -c %d $D/top/vt/u)" != "$(stat -c %d $D/top/vt)" ] || {
    echo "ASSERT FAIL: vt/u is not a filesystem identity of its own"; exit 1; }
expect refused "uid 65534: its nested subvolume vt/u" "$(outcome nobody $D/top/vt/u/t)"
expect refused "uid 65534: a subvolume nested twice, vt/u/w" "$(outcome nobody $D/top/vt/u/w/t)"
expect refused "uid 65534: 40 directories down in vt/u" \
    "$(cd $D/top/vt/u && nobody python3 $D/deep.py 40)"
expect refused "uid 65534: 1100 directories down in vt/u, past the walk's bound" \
    "$(nobody sh -c "mkdir $D/top/vt/u/far && cd $D/top/vt/u/far && python3 $D/deep.py 1100")"
expect ran "the top level, not under vt" "$(outcome $D/top/t)"
expect ran "a sibling subvolume, not under vt" "$(outcome $D/top/other/t)"
expect ran "40 directories down in the sibling" "$(cd $D/top/other && python3 $D/deep.py 40)"
expect refused "1100 directories down in the sibling: the walk fails closed" \
    "$(mkdir $D/top/other/far && cd $D/top/other/far && python3 $D/deep.py 1100)"

sleep 1 # the drain
timeout 20 $CLI alerts --json >$D/alerts.json
n=$(grep -c '"rule": "deny-vt"' $D/alerts.json || true)
[ "$n" -eq 6 ] || { echo "ASSERT FAIL: $n deny-vt alerts, want 6"; cat $D/alerts.json; exit 1; }
echo "deny-vt alerts: $n"
expect_criticals $D/alerts.json
echo "exe_on_subvolume: PASS"
