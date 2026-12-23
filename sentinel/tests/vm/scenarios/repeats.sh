#!/bin/sh
# Runs inside the VM as root. Spec 2026-12-23 alert grouping: the real daemon
# with the default pack, and real programs that raise an alert again and again.
#   1. `bpftool feature probe` tries many kernel programs. Its refusals are one
#      line of `sentinel alerts`, of `sentinel watch` and on a terminal, and one
#      page; each of them is stored and can be listed.
#   2. A script starts one program from /tmp five times. The page names the two
#      processes that still run, and the `kill` it prints ends both.
#   3. A library preloaded into a shell is one alert, whose page names the
#      programs the shell started.
#   4. A user's loop runs a program from /tmp for 20 s. The log keeps little
#      more than a hundred records of it and everything from before; what
#      another program does amid it is stored and reaches the terminal.
#   5. Twelve such loops at once: more than the kernel has room to report. An
#      alert about a program whose start was lost still says whose it was and
#      what ran, and the log grows little.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/rp
SOCK=$D/sock
mkdir -p $D/alerts $D/user
chown 1000:1000 $D/user
CC=$(command -v cc || command -v clang)
"$CC" -O2 -o $D/exec_loop tests/vm/payloads/exec_loop.c
echo 'int nothing;' | "$CC" -shared -fPIC -o $D/a.so -x c -
cp /usr/bin/sleep $D/napper
cp /usr/bin/true $D/user/t
cp /usr/bin/true $D/user/marker
# A terminal to broadcast to: script(1) gives one, and records what it is sent.
script -q -f -c "sleep 600" $D/tty >/dev/null 2>&1 &

./target/debug/sentineld --config /nonexistent/sentinel.toml \
    --rules "$SENTINEL/../manifest/sentinel/rules" \
    --alerts $D/alerts --socket $SOCK --state $D/state >$D/out 2>$D/err &
wait_ready $D/err

fail() { echo "ASSERT FAIL: $1"; [ -z "${2:-}" ] || cat "$2"; exit 1; }
cli() { timeout 30 ./target/debug/sentinel --socket $SOCK "$@"; }
# The watcher stays until the scenario ends. It is told of nothing until the
# daemon has it on its list, however slow this machine is.
./target/debug/sentinel --socket $SOCK watch >$D/watch 2>&1 &
cp /usr/bin/true $D/hello
i=0
until grep -qF "$D/hello" $D/watch; do
    i=$((i + 1))
    [ "$i" -le 100 ] || fail "the watcher is told of nothing" $D/watch
    $D/hello
    sleep 0.2
done

# group RULE EXE: wait until the newest group of RULE whose first program's path
# ends in EXE has not grown for a second. ID is its first alert, N the highest
# number stored, STORED how many are, and SHOWN how `sentinel alerts` counts it.
group() {
    _g_last=
    _g_i=0
    while :; do
        cli alerts --json >$D/a.json || fail "alerts failed" $D/a.json
        _g_now=$(python3 - $D/a.json "$1" "$2" <<'PY'
import json, sys
path, rule, exe = sys.argv[1:4]
alerts = [a for a in json.load(open(path)) if a["rule"] == rule]
firsts = [a for a in alerts if "repeat_of" not in a and a["process"]["exe"].endswith(exe)]
if firsts:
    group = [firsts[-1]] + [a for a in alerts if a.get("repeat_of") == firsts[-1]["id"]]
    n = group[-1].get("repeat", 1)
    print(firsts[-1]["id"], n, len(group), f"×{n}" + ("+" if n >= 100 else ""))
PY
        )
        [ -z "$_g_now" ] || [ "$_g_now" != "$_g_last" ] || break
        _g_last=$_g_now
        _g_i=$((_g_i + 1))
        [ "$_g_i" -le 60 ] || fail "no settled $1 group about $2" $D/a.json
        sleep 1
    done
    # shellcheck disable=SC2086
    set -- $_g_now
    ID=$1 N=$2 STORED=$3 SHOWN=$4
}
# explained: the page of ID in $D/x, and as one line in $D/flat.
explained() {
    cli explain "${1:-$ID}" >$D/x
    tr -s ' \n' '  ' <$D/x >$D/flat
}
# lines FILE TEXT: how many lines of FILE hold TEXT.
lines() { grep -cF -- "$2" "$1" || true; }

# --- 1. One command, many refusals ---------------------------------------------
bpftool feature probe kernel >/dev/null 2>&1 || true
group self-guard /bpftool
echo "bpftool: $N self-guard alerts, $STORED stored"
[ "$N" -ge 20 ] || fail "bpftool raised only $N self-guard alerts"
[ "$N" -ge 100 ] || [ "$STORED" -eq "$N" ] || fail "$STORED of $N are stored"
cli alerts >$D/list
[ "$(lines $D/list self-guard)" -eq 1 ] || fail "not one line for them" $D/list
grep -qE "^$ID .* denied +$(echo "$SHOWN" | sed 's/+/\\+/')  pid " $D/list || fail "no '$SHOWN' for $ID" $D/list
[ "$(lines $D/watch self-guard)" -eq 1 ] || fail "watch told of them more than once" $D/watch
[ "$(lines $D/tty "sentinel: self-guard")" -eq 1 ] || fail "the terminal was told more than once" $D/tty
assert_contains $D/tty "sentinel explain $ID"
cli alerts --of "$ID" >$D/of
[ "$(wc -l <$D/of)" -eq "$STORED" ] || fail "--of lists $(wc -l <$D/of) of $STORED" $D/of
cli alerts --all >$D/all
[ "$(lines $D/all self-guard)" -eq "$STORED" ] || fail "--all lists $(lines $D/all self-guard) of $STORED"
explained
cat $D/x
assert_contains $D/flat "self-guard · critical · blocked · "
[ "$N" -ge 100 ] || assert_contains $D/flat " · $N times "
[ "$N" -ge 100 ] || assert_contains $D/flat " again $((N - 1)) more times within "
# A repeat's id gives the same page.
cp $D/x $D/first
REPEAT=$(sed -n 2p $D/of | cut -d' ' -f1)
[ "$REPEAT" != "$ID" ] || fail "the second line of --of is the first alert"
explained "$REPEAT"
sed '2d' $D/first >$D/first.rest
sed '2d' $D/x | cmp -s - $D/first.rest || fail "a repeat has another page" $D/x

# --- 2. The processes of a group ----------------------------------------------
cat >$D/again.sh <<SH
for s in 0 0 0 600 600; do $D/napper \$s & done
wait
SH
sh $D/again.sh &
SCRIPT=$!
group exec-tmp /napper
[ "$N" -eq 5 ] || fail "$N alerts for five starts" $D/a.json
explained
cat $D/x
RUNNING=$(pgrep -x napper | sort -n | tr '\n' ' ')
RUNNING=${RUNNING% }
[ "$(echo "$RUNNING" | wc -w)" -eq 2 ] || fail "running: '$RUNNING'"
assert_contains $D/flat "Right now 2 of them are still running: "
KILL=$(grep -E "^ +kill -9 [0-9 ]+$" $D/x | sed 's/^ *//')
# In the order they were started, which need not be that of their numbers.
[ "$(echo "${KILL#kill -9 }" | tr ' ' '\n' | sort -n | xargs)" = "$RUNNING" ] ||
    fail "printed '$KILL', running: $RUNNING"
$KILL
wait $SCRIPT 2>/dev/null || true
explained
assert_contains $D/flat "Right now all of them have ended. What they started may still run. "
grep -q "kill -9" $D/x && fail "still suggests a kill" $D/x

# --- 3. One library, many programs -------------------------------------------
LD_PRELOAD=$D/a.so sh -c '/usr/bin/id; /usr/bin/uname; /usr/bin/date' >/dev/null
group ld-preload sh
[ "$N" -eq 4 ] || fail "$N alerts for a shell and three programs" $D/a.json
explained
cat $D/x
assert_contains $D/flat "it was told to load the extra library \"$D/a.so\""
assert_contains $D/flat "3 more times within "
grep -qE 'also for the programs [^,]*\bid\b[^,]*, [^,]*\buname\b[^,]*, [^,]*\bdate\b' $D/flat || fail "the programs are not named"

# --- 4. A flood ----------------------------------------------------------------
BEFORE=$(cli alerts --json | python3 -c "import json, sys; print(len(json.load(sys.stdin)))")
SIZE=$(cat $D/alerts/*.jsonl | wc -c)
user() { setpriv --reuid=1000 --regid=1000 --clear-groups --reset-env "$@"; }
user $D/exec_loop $D/user/t $D/stop >$D/loop &
LOOP=$!
sleep 10
cp /usr/bin/true /dev/shm/hidden
user /dev/shm/hidden 2>/dev/null || true
sleep 10
touch $D/stop
wait $LOOP
user $D/user/marker
T0=$(date +%s%N)
i=0
until cli alerts --json --since 1m >$D/a.json && grep -qF "$D/user/marker" $D/a.json; do
    i=$((i + 1))
    [ "$i" -le 600 ] || fail "the marker after the flood raised no alert"
    sleep 0.1
done
LAG=$((($(date +%s%N) - T0) / 1000000))
group exec-tmp /user/t
RAN=$(sed -n 's/^ran=\([0-9]*\) .*/\1/p' $D/loop)
GREW=$((($(cat $D/alerts/*.jsonl | wc -c) - SIZE) / 1024))
echo "flood: $RAN runs in 20 s, number $N the last of $STORED stored, the log grew $GREW KiB, $LAG ms behind at the end"
cli status | grep "ring drops"
[ "$RAN" -ge 1000 ] || fail "the loop ran only $RAN times"
[ "$N" -ge 200 ] || fail "the flood's last number is $N"
[ "$N" -le "$RAN" ] || fail "number $N of only $RAN runs"
[ "$STORED" -le 120 ] || fail "$STORED records of one flood"
[ "$GREW" -le 1024 ] || fail "the log grew $GREW KiB"
explained
cat $D/x
assert_contains $D/flat " · at least $N times "
assert_contains $D/flat "(not each of them was stored)"
assert_contains $D/flat "Others may still run: not each of these alerts is known here. "
# What else happened amid it is there, and was told.
group exec-shm /dev/shm/hidden
[ "$N" -eq 1 ] || fail "$N alerts for one start from /dev/shm"
assert_contains $D/tty "sentinel explain $ID"
# As is all from before.
cli alerts --json >$D/a.json
python3 - $D/a.json "$BEFORE" <<'PY' || fail "alerts from before the flood are gone"
import json, sys
alerts = json.load(open(sys.argv[1]))
old = [a for a in alerts[: int(sys.argv[2])] if a["rule"] == "self-guard"]
sys.exit(not (old and "repeat_of" not in old[0]))
PY

# --- 5. Twelve at once ----------------------------------------------------------
cp /usr/bin/true $D/user/many
SIZE=$(cat $D/alerts/*.jsonl | wc -c)
rm $D/stop
LOOPS=
for n in 1 2 3 4 5 6 7 8 9 10 11 12; do
    user $D/exec_loop $D/user/many $D/stop >$D/loop$n &
    LOOPS="$LOOPS $!"
done
sleep 10
touch $D/stop
# shellcheck disable=SC2086
wait $LOOPS
group exec-tmp /user/many
GREW=$((($(cat $D/alerts/*.jsonl | wc -c) - SIZE) / 1024))
RAN=$(cat $D/loop[1-9]* | sed -n 's/^ran=\([0-9]*\) .*/\1/p' | awk '{ n += $1 } END { print n }')
cli status >$D/status
echo "12 loops: $RAN runs in 10 s, the log grew $GREW KiB, $(sed -n 's/^ring drops *//p' $D/status) events lost"
[ "$GREW" -le 4096 ] || fail "the log grew $GREW KiB"
cat $D/alerts/*.jsonl | python3 -c '
import json, sys
about = [a for a in map(json.loads, sys.stdin) if a["rule"] == "exec-tmp"]
nameless = [a for a in about if not a.get("process", {}).get("exe")]
sys.exit(f"{len(nameless)} of {len(about)} alerts name no program" if nameless else 0)
' || fail "some alerts say nothing about whose they are"
cli verify
echo "repeats: PASS"
