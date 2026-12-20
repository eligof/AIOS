#!/bin/sh
# Runs inside the VM as root. Code scanning alert #104: when the exec hook's
# btrfs subvolume walk cannot finish (deeper than its bound), it fails
# closed by setting every exe_on slot -- and so every slot an `except =
# { exe_on = ... }` reads, and the rule evaluator let that exception spare
# the image. The hook now also sets F_MOUNT_UNKNOWN, and the evaluator reads
# no exe_on exception for such an image.
#   - "zone" (a subvolume anyone may write) is denied, except its nested
#     subvolume "spared": zone's binary is refused, spared's runs, and one 40
#     directories down in spared too (the walk finishes: the exception holds);
#   - uid 65534 puts a binary 1100 directories down in zone, past the walk's
#     bound: refused, not spared.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/eeu
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts $D/img $D/top
modprobe loop 2>/dev/null || true
truncate -s 256M $D/img/b.img
mkfs.btrfs -q $D/img/b.img
mount -o loop $D/img/b.img $D/top
btrfs subvolume create $D/top/zone >/dev/null
btrfs subvolume create $D/top/zone/spared >/dev/null
chmod 1777 $D/top/zone
cp /usr/bin/true $D/top/zone/t
cp /usr/bin/true $D/top/zone/spared/t
cat >$D/rules/eeu.toml <<'TOML'
[[rule]]
id       = "deny-zone"
desc     = "no exec from the zone subvolume, but from its spared one"
on       = "exec"
severity = "low"
action   = "deny"
match    = { exe_on = ["/tmp/eeu/top/zone"] }
except   = { exe_on = ["/tmp/eeu/top/zone/spared"] }
TOML
./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state >$D/out 2>$D/err &
wait_ready $D/err

nobody() { setpriv --reuid=65534 --regid=65534 --clear-groups "$@"; }
# deep.py DEPTH: in the current directory, DEPTH directories down, copy true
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

expect refused "zone's own binary" "$(outcome $D/top/zone/t)"
expect ran "the spared subvolume's binary" "$(outcome $D/top/zone/spared/t)"
expect ran "40 directories down in spared: the walk finishes, the exception holds" \
    "$(cd $D/top/zone/spared && python3 $D/deep.py 40)"
expect refused "uid 65534: 1100 directories down in zone, past the walk's bound: not spared" \
    "$(nobody sh -c "mkdir $D/top/zone/far && cd $D/top/zone/far && python3 $D/deep.py 1100")"

sleep 1 # the drain
timeout 20 $CLI alerts --json >$D/alerts.json
n=$(grep -c '"rule": "deny-zone"' $D/alerts.json || true)
[ "$n" -eq 2 ] || { echo "ASSERT FAIL: $n deny-zone alerts, want 2"; cat $D/alerts.json; exit 1; }
echo "deny-zone alerts: $n"
expect_criticals $D/alerts.json
echo "exe_on_except_unknown: PASS"
