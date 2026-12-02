#!/bin/sh
# Runs inside the VM as root. Plan amendment 14: the ptrace self-guard
# refuses attach only. Root reads the daemon's /proc/<pid>/exe, cmdline and
# fd links -- what journald does for every line the daemon logs, and ps,
# htop and lsof do -- and no self-guard alert follows. Root's
# ptrace(PTRACE_ATTACH), pidfd_getfd(2) of one of its BPF map fds, and
# reopening its map handles through /proc/<pid>/fd/N all fail, the first two
# as critical self-guard ptrace alerts. The old code refused the reads too,
# each a critical alert.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/pr
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts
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

./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock --state $D/state >$D/out 2>$D/err &
DAEMON=$!
i=0
until grep -qF "sentineld: ready" $D/err 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: never became ready"; cat $D/err; exit 1; }
    sleep 0.2
done

ptrace_refusals() {
    sleep 1
    $CLI alerts --json >$D/alerts.json 2>&1 || { echo "ASSERT FAIL: alerts failed"; cat $D/alerts.json; exit 1; }
    python3 - $D/alerts.json <<'PY'
import json, sys
print(sum(1 for a in json.load(open(sys.argv[1]))
          if a.get("rule") == "self-guard" and (a.get("event") or {}).get("guard") == "ptrace"))
PY
}

# Reads: allowed, and nothing raised.
exe=$(readlink /proc/$DAEMON/exe) || { echo "ASSERT FAIL: root could not read the daemon's exe link"; exit 1; }
echo "exe: $exe"
case $exe in */sentineld) ;; *) echo "ASSERT FAIL: exe link $exe"; exit 1 ;; esac
tr '\0' ' ' </proc/$DAEMON/cmdline >$D/cmdline || { echo "ASSERT FAIL: root could not read the daemon's cmdline"; exit 1; }
assert_contains $D/cmdline "sentineld"
MAPFD=""
for f in "/proc/$DAEMON"/fd/*; do
    [ "$(readlink "$f")" = "anon_inode:bpf-map" ] && { MAPFD=${f##*/}; break; }
done
[ -n "$MAPFD" ] || { echo "ASSERT FAIL: no map fd among the daemon's fd links"; exit 1; }
echo "reads allowed: exe, cmdline, fd links (map fd $MAPFD)"
n=$(ptrace_refusals)
[ "$n" -eq 0 ] || { echo "ASSERT FAIL: $n ptrace self-guard alerts for reads"; exit 1; }
echo "no self-guard alert for the reads"

# Attach and handle-taking: refused.
rc=0
timeout 10 $D/ptrace_probe pid "$DAEMON" || rc=$?
[ "$rc" -ne 0 ] || { echo "ASSERT FAIL: root attached to the daemon"; exit 1; }
echo "refused: ptrace(PTRACE_ATTACH)"
out=$(timeout 10 $D/fd_probe getfd "$DAEMON" "$MAPFD") || true
[ "$out" = "errno=1" ] || { echo "ASSERT FAIL: pidfd_getfd of map fd $MAPFD: $out"; exit 1; }
echo "refused: pidfd_getfd of map fd $MAPFD"
out=$(timeout 10 $D/fd_probe reopen "$DAEMON") || true
case $out in errno=*) ;; *) echo "ASSERT FAIL: reopening the daemon's map fds: $out"; exit 1 ;; esac
echo "refused: reopening a map handle through /proc/$DAEMON/fd ($out)"
n=$(ptrace_refusals)
echo "ptrace self-guard alerts: $n"
[ "$n" -ge 2 ] || { echo "ASSERT FAIL: want the attach and pidfd_getfd refusals as alerts, got $n"; exit 1; }

test -d "/proc/$DAEMON" || { echo "ASSERT FAIL: the daemon died"; cat $D/err; exit 1; }
# The daemon stays up: the self-guard refuses our signals; VM teardown reaps it.
echo "guard_ptrace_read: PASS"
