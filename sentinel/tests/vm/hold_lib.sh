# What the scenarios about holding a user's programs share (source this file in
# the directory `sentinel`, after lib.sh): a daemon that freezes the chain, a
# user with control groups of their own, and what starts and looks at a chain.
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
    # Its share of the processor, as systemd gives it. Not before it is ready: it
    # guards the group it starts in, and the next daemon could not get in there.
    echo $DAEMON >$OWN/cgroup.procs
}
WEIGHT=$(sed -n 's/^CPUWeight=//p' ../packaging/aios-sentinel/aios_sentinel.slice)
OWN=/sys/fs/cgroup/aios_sentinel.slice/aios-sentinel.service
echo +cpu >/sys/fs/cgroup/cgroup.subtree_control
mkdir -p $OWN
echo "${WEIGHT:?the slice of the daemon has no CPUWeight}" >${OWN%/*}/cpu.weight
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
# A file of its own each time: a chain of an earlier round that is still there,
# as after a daemon was killed, does not count for this one.
counter() { rm -f "$1" && head -c 16 /dev/zero >"$1" && chmod 666 "$1"; }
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
    # Not while it holds the user's programs, for an earlier chain: stopped, it
    # would never let go of them.
    kill -STOP $DAEMON
    i=0
    until [ -z "$(frozen)" ]; do
        i=$((i + 1))
        [ "$i" -le 400 ] || fail "before a chain: still frozen: $(frozen)" $D/err
        kill -CONT $DAEMON
        sleep 0.05
        kill -STOP $DAEMON
    done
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

