#!/bin/sh
# Runs inside the VM as root. A program that forks and exits without end is
# taken by a freeze only if it stands still for that moment (code scanning
# alert #81). A user may do as they like with the control groups below their
# own, and PID 1 moves a user's processes for them, so what is frozen there
# does not stand still: the daemon holds all of the user's instead, which only
# root can let go of. A chain is frozen
#   1. in a group of its own, with a pause between two forks and without;
#   2. in one called init.scope, as a service manager's is;
#   3. in one called x\r, and in one no path is short enough for;
#   4. while another program of the user's thaws its group in a loop;
#   5. while another moves it from one group to the next in a loop;
#   6. while PID 1 (here any program of root's) moves it from a login session to
#      what the user's service manager runs, and back, in a loop.
# The daemon is late each time: it is stopped until the chain has gone on for
# hundreds of forks. After each, everything else of the user's runs on. So it
# does
#   7. after a daemon was killed at ten moments of a freeze, once the next runs.
# And a chain is frozen
#   8. with two thousand processes of its own around it. That takes longer than a
#      freeze may hang before a thread of the daemon's lets go for it, here.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/hd
SOCK=$D/sock
mkdir -p $D/rules $D/alerts
chmod 755 $D
cat >$D/rules/hd.toml <<'TOML'
[[rule]]
id       = "freeze-chain"
desc     = "freeze anything that runs the chain"
on       = "exec"
severity = "high"
action   = "freeze"
match    = { exe = ["/tmp/hd/chain"] }
TOML
printf 'storm_brake = 1000\nlockdown_after = "30s"\n' >$D/sentinel.toml
gcc -O2 -static -o $D/chain tests/vm/payloads/fork_chain.c
gcc -O2 -static -o $D/crowd tests/vm/payloads/crowd.c

fail() { echo "ASSERT FAIL: $1"; [ -z "${2:-}" ] || cat "$2"; exit 1; }
cli() { timeout 20 ./target/debug/sentinel --socket $SOCK "$@"; }

# The daemon is killed below, which the self-guard would refuse.
start() {
    ./target/debug/sentineld --no-selfguard --config $D/sentinel.toml --rules $D/rules \
        --alerts $D/alerts --socket $SOCK --state $D/state "$@" >$D/out 2>$D/err &
    DAEMON=$!
    wait_ready $D/err
}
start

# The user's own control groups, given to them as systemd gives them: they may
# make groups in there and move their processes, but the files that rule over
# all of it stay root's.
SLICE=/sys/fs/cgroup/user.slice/user-65534.slice
U=$SLICE/user@65534.service
mkdir -p "$U" $SLICE/session-1.scope
chown 65534:65534 "$U" "$U/cgroup.procs" "$U/cgroup.threads" "$U/cgroup.subtree_control"
mkdir "$U/init.scope"
chown -R 65534:65534 "$U/init.scope"

# as_user.py GROUP CMD...: run CMD as the user in the user's GROUP, a path below
# $U that the user makes; "deep" stands for one that no path is short enough
# for, and "session" for the login session, which is not the user's.
cat >$D/as_user.py <<'PY'
import os
import sys

group, cmd = sys.argv[1], sys.argv[2:]
slice = "/sys/fs/cgroup/user.slice/user-65534.slice"
top = f"{slice}/user@65534.service"
first = f"{slice}/session-1.scope" if group == "session" else f"{top}/init.scope"
with open(f"{first}/cgroup.procs", "w") as f:
    f.write(str(os.getpid()))
os.setgroups([])
os.setresgid(65534, 65534, 65534)
os.setresuid(65534, 65534, 65534)
if group != "session":
    os.chdir(top)
    for name in ["n" * 255] * 18 if group == "deep" else group.split("/"):
        try:
            os.mkdir(name)
        except FileExistsError:
            pass
        os.chdir(name)
    with open("cgroup.procs", "w") as f:
        f.write(str(os.getpid()))
os.chdir("/")
os.execvp(cmd[0], cmd)
PY
# thaw.py GROUP: let go of the user's GROUP, over and over.
cat >$D/thaw.py <<'PY'
import os
import sys

fd = os.open(f"{sys.argv[1]}/cgroup.freeze", os.O_WRONLY)
print("on", flush=True)
while True:
    os.pwrite(fd, b"0", 0)
PY
# move.py A B: move every process in the user's group A to B, and back, over
# and over.
cat >$D/move.py <<'PY'
import sys

a, b = (f"{g}/cgroup.procs" for g in sys.argv[1:3])
print("on", flush=True)
while True:
    with open(a) as f:
        pids = f.read().split()
    for pid in pids:
        try:
            with open(b, "w") as f:
                f.write(pid)
        except OSError:
            pass  # it is gone
    a, b = b, a
PY

# Something else of the user's: it counts, and must go on doing so. Next to the
# count is the longest it stood still, in ms.
cat >$D/other.py <<'PY'
import mmap
import sys
import time

with open(sys.argv[1], "r+b") as f:
    m = mmap.mmap(f.fileno(), 16)
n = longest = 0
last = time.monotonic()
while True:
    time.sleep(0.002)
    now = time.monotonic()
    longest = max(longest, int((now - last) * 1000))
    last = now
    n += 1
    m[:16] = n.to_bytes(8, "little") + longest.to_bytes(8, "little")
PY
counter() { head -c 16 /dev/zero >"$1" && chmod 666 "$1"; }
count() { od -An -tu8 -N8 "$1" | tr -d ' '; }
counter $D/other.n
python3 $D/as_user.py app.slice/other.service python3 $D/other.py $D/other.n &

# hits: the ids of the alerts about a chain, which are those of their
# quarantines too.
hits() {
    cli alerts --json | python3 -c 'import json, sys
for a in json.load(sys.stdin):
    if a["rule"] == "freeze-chain":
        print(a["id"])'
}
# chain GROUP [PAUSE]: a chain in the user's GROUP, which the daemon hears of
# hundreds of forks later. CROWD is how many processes it has besides.
CROWD=
chain() {
    counter $D/n
    kill -STOP $DAEMON
    python3 $D/as_user.py "$1" ${CROWD:+$D/crowd $CROWD} $D/chain $D/n ${2:+"$2"} &
    until [ "$(count $D/n)" -gt 300 ]; do sleep 0.01; done
    kill -CONT $DAEMON
}
# frozen: what is frozen, but for quarantines.
frozen() {
    find /sys/fs/cgroup -name cgroup.freeze -not -path '*/aios-sentinel.slice/*' \
        -exec grep -l 1 {} + 2>/dev/null || true
}
# caught WHAT GROUP [PAUSE]: a chain in the user's GROUP is frozen, all of it,
# and everything else of the user's runs on.
caught() {
    what=$1
    hits >$D/before
    chain "$2" ${3:+"$3"}
    i=0
    until qid=$(hits | grep -vxFf $D/before); do
        i=$((i + 1))
        [ "$i" -le 100 ] || fail "$what: no alert" $D/err
        sleep 0.1
    done
    n=$(count $D/n)
    o=$(count $D/other.n)
    sleep 0.5
    [ "$(count $D/n)" = "$n" ] || {
        cli show "$qid"
        fail "$what: the chain runs on, $n forks and counting" $D/err
    }
    [ "$(count $D/other.n)" -gt "$o" ] || fail "$what: the user's other program stands still" $D/err
    [ -n "$(cat "/sys/fs/cgroup/aios-sentinel.slice/q-$qid/cgroup.procs")" ] ||
        fail "$what: the quarantine holds nothing" $D/err
    cli quarantine kill "$qid" >/dev/null
    [ -z "$(frozen)" ] || fail "$what: still frozen: $(frozen)"
    echo "$what: caught after $n forks"
}

caught "a chain with a pause" app.slice/a.service 200
caught "a chain without one" app.slice/a.service
caught "in a group called init.scope" app.slice/b.service/init.scope 200
caught "in the manager's own" init.scope 200
caught 'in a group called x\r' "app.slice/x$(printf '\r')" 200
caught "in a group nested too deep" deep 200
caught "in a login session" session 200

G=$U/app.slice/thawed.service
python3 $D/as_user.py app.slice/thawed.service true
python3 $D/as_user.py app.slice/helper.service python3 $D/thaw.py "$G" >$D/helper &
until [ -s $D/helper ]; do sleep 0.1; done
for round in 1 2 3 4 5; do
    caught "thawed in a loop, round $round" app.slice/thawed.service 200
done
pkill -f $D/thaw.py

python3 $D/as_user.py app.slice/to.service true
python3 $D/as_user.py app.slice/helper.service \
    python3 $D/move.py "$G" "$U/app.slice/to.service" >$D/helper2 &
until [ -s $D/helper2 ]; do sleep 0.1; done
for round in 1 2 3 4 5; do
    caught "moved in a loop, round $round" app.slice/thawed.service 200
done
pkill -f $D/move.py

python3 $D/move.py $SLICE/session-1.scope "$U/app.slice/to.service" >$D/helper3 &
until [ -s $D/helper3 ]; do sleep 0.1; done
for round in 1 2 3 4 5; do
    caught "moved between sessions in a loop, round $round" session 200
done
pkill -f $D/move.py

stood=$(od -An -tu8 -j8 -N8 $D/other.n | tr -d ' ')
echo "the user's other program stood still for $stood ms at most"
[ "$stood" -lt 1000 ] || fail "that is too long"

# A program of the user's that writes to a file system which takes no writes is
# in a sleep that nothing wakes it from, a freeze neither: the daemon waits for
# it as long as it waits for anything, 100 ms. It takes a chain all the same,
# and there is time to kill it in the middle.
modprobe loop
truncate -s 200M $D/img
mkfs.btrfs -q $D/img
mkdir $D/mnt
mount -o loop $D/img $D/mnt
chmod 777 $D/mnt
fsfreeze -f $D/mnt
python3 $D/as_user.py app.slice/stuck.service sh -c "echo x >$D/mnt/x" &
caught "next to a program that cannot be frozen" app.slice/a.service 200

# killed MS: the daemon is killed so many ms after it hears of a chain, and the
# next one lets go of whatever it held.
held=0
killed() {
    chain app.slice/a.service 200
    sleep "0.$1"
    kill -9 $DAEMON
    wait $DAEMON 2>/dev/null || true
    [ -z "$(frozen)" ] || held=$((held + 1))
    start
    # It may hold them once more itself: the start of the chain can still be
    # in the ring.
    i=0
    until [ -z "$(frozen)" ]; do
        i=$((i + 1))
        [ "$i" -le 30 ] || fail "killed after $1 ms: still frozen: $(frozen)" $D/err
        sleep 0.1
    done
    pkill -9 -x chain || true
    # Thousands of forks happened without a daemon. It gets through them before
    # the next round, or that ends before it hears of its chain.
    sleep 1
}
for ms in 005 010 020 030 040 050 060 070 080 100; do killed $ms; done
fsfreeze -u $D/mnt
o=$(count $D/other.n)
sleep 0.2
[ "$(count $D/other.n)" -gt "$o" ] || fail "the user's other program stands still"
echo "killed 10 times, $held of them while it held the user's programs"
[ "$held" -gt 0 ] || fail "it was never killed in the middle"

kill -9 $DAEMON
wait $DAEMON 2>/dev/null || true
start --test-longest-hold-ms 100
CROWD=2000
caught "with two thousand processes" app.slice/a.service 200
! grep "let go of" $D/err || fail "the daemon let go of it in the middle"

cli verify
echo "hold: PASS"
