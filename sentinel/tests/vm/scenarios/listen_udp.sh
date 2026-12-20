#!/bin/sh
# Runs inside the VM as root. A UDP socket's bind is judged as a listen (code
# scanning alert #102): UDP never calls listen(2), and a socket bound to a
# non-loopback address takes datagrams from anywhere.
#   - the deny rule on port 8888 (non-loopback) refuses the bind there, and
#     records the refusal; 8889, a loopback bind on 8888 and a bind to port 0
#     (the kernel's pick, as a client's) go through;
#   - the user-space rule on port 8890 raises its alert there, not on 8891.
# The old hooks judged listen(2) only: the deny let 8888 bind, and no rule
# saw a UDP listener at all.
#   - a deny rule on port 8888 (non-loopback) refuses listen() there, and
#     records the refusal; 8889 and a loopback listen on 8888 go through;
#   - a user-space listen rule on port 8890 (`exe` makes it one) raises its
#     alert there, and not on 8891.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/lu
CLI=./target/debug/sentinel
mkdir -p $D/rules $D/alerts
CC=$(command -v cc || command -v clang)
"$CC" -o $D/listen_probe tests/vm/payloads/listen_probe.c
# Low severity: no console broadcast.
cat >$D/rules/listen.toml <<'TOML'
[[rule]]
id       = "deny-listen"
desc     = "no listener on the test port"
on       = "listen"
severity = "low"
action   = "deny"
match    = { port = [8888], listen_scope = "non-loopback" }

[[rule]]
id       = "user-listen"
desc     = "the probe listens on the watched port"
on       = "listen"
severity = "low"
action   = "alert"
match    = { port = [8890], exe = ["/tmp/lu/listen_probe"] }
TOML

./target/debug/sentineld --no-selfguard --config $D/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state >$D/out 2>$D/err &
wait_ready $D/err

# want ADDR PORT RC: listen_probe ... udp exits 3 when bind() fails, 0 when it holds.
want() {
    rc=0
    $D/listen_probe "$1" "$2" udp || rc=$?
    [ "$rc" -eq "$3" ] || { echo "ASSERT FAIL: UDP bind on $1:$2 exited $rc, want $3"; exit 1; }
    echo "udp bind $1:$2 -> $rc"
}
want 0.0.0.0 8888 3
want 0.0.0.0 8889 0
want 127.0.0.1 8888 0
want 0.0.0.0 0 0
want 0.0.0.0 8890 0
want 0.0.0.0 8891 0

tally() {
    python3 -I -c '
import json, sys
alerts = json.load(open(sys.argv[1]))
for rule, port, outcome in (("deny-listen", 8888, "denied"), ("user-listen", 8890, None)):
    mine = [a for a in alerts if a["rule"] == rule]
    ok = [a for a in mine if (a.get("event") or {}).get("port") == port
          and (outcome is None or a.get("outcome") == outcome)]
    print(rule, len(mine), len(ok))' "$1"
}
i=0
until timeout 20 $CLI --socket $D/sock alerts --json >$D/alerts.json 2>/dev/null &&
    tally $D/alerts.json >$D/tally && grep -qx "deny-listen 1 1" $D/tally && grep -qx "user-listen 1 1" $D/tally; do
    i=$((i + 1))
    [ "$i" -le 100 ] || {
        echo "ASSERT FAIL: want 1 denied deny-listen alert on 8888 and 1 user-listen on 8890 (rule, alerts, on the port):"
        cat $D/tally
        exit 1
    }
    sleep 0.2
done
echo "alerts (rule, count, on the port): $(tr '\n' ' ' <$D/tally)"
expect_criticals $D/alerts.json "unguarded-start 1"
echo "listen_udp: PASS"
