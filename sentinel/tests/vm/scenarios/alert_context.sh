#!/bin/sh
# Runs inside the VM as root. Spec 2026-12-23 §3: an alert carries what led to
# it, from the real daemon and the kernel's own records.
#   1. A program in /tmp runs a helper that ends, opens an input device,
#      connects out and becomes a bash on a socket. The reverse-shell alert's
#      context is those four events, in order, with the program that did each,
#      whether it is the system's, and its age; the helper's stays though it
#      has ended. The sibling processes of this script are not in it.
#   2. The alert names the program that started the shell, the boot, the
#      rule's words, and when its process started, as /proc says.
#   3. With 3000 more connects to as many destinations, the starts and the
#      device are still there, and the alert counts what it leaves out.
#   4. A program started as ./rel raises exec-tmp's alert under its own path,
#      not its shell's, and names the shell as what started it.
#   5. The alert chain verifies.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/ac
CLI=./target/debug/sentinel
mkdir -p $D/rules $D/alerts
# The default pack's rule, alone: input-read would alert on the device too.
cat >$D/rules/ac.toml <<'TOML'
[[rule]]
id       = "reverse-shell"
desc     = "Shell or interpreter with stdio on a socket"
on       = "exec"
severity = "high"
action   = "freeze"
match    = { exe = ["/usr/bin/{bash,sh,zsh,dash}"], stdio_socket = true }

[[rule]]
id       = "exec-tmp"
desc     = "Execution from /tmp or /var/tmp"
on       = "exec"
severity = "medium"
action   = "deny"
mode     = "audit"
match    = { exe_on = ["/tmp"] }
TOML
CC=$(command -v cc || command -v clang)
"$CC" -O2 -o $D/x tests/vm/payloads/story.c
# An input device by its number (13:64, event0): the class is not in the name.
mknod $D/kbd c 13 64

./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state >$D/out 2>$D/err &
wait_ready $D/err

# told MARKER FLOOD: run the story and check its alert.
told() {
    $D/x "$2" $D/kbd /usr/bin/bash -c "sleep 60; : $1" >/dev/null 2>&1 &
    i=0
    until timeout 20 $CLI --socket $D/sock alerts --json >$D/a.json 2>&1 &&
        grep -qF "$1" $D/a.json; do
        i=$((i + 1))
        [ "$i" -le 100 ] || { echo "ASSERT FAIL: no alert for $1"; cat $D/a.json; exit 1; }
        sleep 0.2
    done
    python3 - "$1" "$2" $D <<'PY' || { cat $D/err; exit 1; }
import json, os, sys

marker, flood, d = sys.argv[1], int(sys.argv[2]), sys.argv[3]
a = [a for a in json.load(open(f"{d}/a.json"))
     if a["rule"] == "reverse-shell" and marker in a["event"].get("argv", "")][-1]
x = f"{d}/x"


def check(what, got, want):
    if got != want:
        print(json.dumps(a, indent=1))
        sys.exit(f"ASSERT FAIL: {what}: got {got!r}, want {want!r}")


check("outcome", a["outcome"], "frozen")
check("desc", a["desc"], "Shell or interpreter with stdio on a socket")
check("boot", a["boot"], open("/proc/sys/kernel/random/boot_id").read().strip())
p, ctx = a["process"], a["context"]
check("the shell is the system's", (p["exe"], p.get("system")), ("/usr/bin/bash", True))
check("who started it", (a["event"]["by"], a["event"].get("by_system")), (x, None))
# It is frozen, so /proc still answers for it.
ticks = int(open(f"/proc/{p['pid']}/stat").read().rsplit(")", 1)[1].split()[19])
check("its start", p["started_ns"], ticks * 1_000_000_000 // os.sysconf("SC_CLK_TCK"))
# This script's shell is older than the daemon.
check("the shell above", (a["ancestors"][0]["exe"], a["ancestors"][0].get("system")),
      ("/usr/bin/bash", True))

ages = [e["ago_ms"] for e in ctx]
check("oldest first", ages, sorted(ages, reverse=True))
told = [(e["on"], e["exe"], e.get("system"), e.get("by"), e.get("by_system")) for e in ctx]
starts = [("exec", x, None, "/usr/bin/bash", True), ("exec", "/usr/bin/true", True, x, None)]
device = ("open", x, None, None, None)
connect = ("connect", x, None, None, None)
if flood == 0:
    check("the story", told, starts + [device, connect])
    check("the helper", ctx[1]["argv"], "true ac-helper")
    check("the device", ctx[2]["device"], "input")
    check("the connect", (ctx[3]["addr"], ctx[3]["port"]), ("10.0.2.99", 4444))
    if not 300 <= ages[3] < 10_000:
        check("the connect's age", ages[3], "300 ms and a little")
    check("nothing left out", (a.get("context_left_out"), a.get("context_incomplete")), (None, None))
else:
    check("the story through the flood", told, starts + [device] + [connect] * 17)
    check("the newest connect", ctx[-1]["port"], 5000 + flood - 1)
    check("what is left out", a["context_left_out"], flood + 1 - 17)
print(f"{marker}: {len(ctx)} entries, {a.get('context_left_out', 0)} left out")
PY
}

told ac-story 0
told ac-flood 3000

cp /usr/bin/sleep $D/rel
(cd $D && exec ./rel 30) &
i=0
until timeout 20 $CLI --socket $D/sock alerts --json >$D/a.json 2>&1 && python3 - $D <<'PY'
import json, sys
d = sys.argv[1]
hits = [a for a in json.load(open(f"{d}/a.json"))
        if a["rule"] == "exec-tmp" and a["process"]["exe"].endswith("rel")]
if not hits:
    sys.exit(1)
a = hits[-1]
got = (a["process"]["exe"], a["process"].get("system"), a["event"]["exe_unresolved"],
       a["event"]["by"], a["event"].get("by_system"), a["outcome"])
want = (f"{d}/rel", None, False, "/usr/bin/bash", True, "would-deny")
if got != want:
    print(f"ASSERT FAIL: ./rel: got {got}, want {want}")
    sys.exit(1)
print("./rel is named", a["process"]["exe"])
PY
do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: ./rel was not named"; cat $D/a.json; exit 1; }
    sleep 0.2
done
timeout 20 $CLI --socket $D/sock verify
expect_criticals $D/a.json
echo "alert_context: PASS"
