#!/bin/sh
# Runs inside the VM as root. An IPv4-mapped IPv6 address (::ffff:a.b.c.d,
# RFC 4291 2.5.5.2) is the IPv4 host a.b.c.d: a dual-stack AF_INET6 socket
# reaches it through that address. The connect hook judges it as the IPv4
# address it is, so
#   A. an IPv4 dest rule denies it, and a rule written in the mapped form
#      denies the plain IPv4 address too;
#   B. the lockdown refuses a mapped non-loopback address and lets
#      ::ffff:127.0.0.1 through, as it does 127.0.0.1.
# The old hook judged it as IPv6: a deny rule on 10.0.2.99 let
# ::ffff:10.0.2.99 through, and the lockdown refused ::ffff:127.0.0.1.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/cm
CLI=./target/debug/sentinel
mkdir -p $D/rules $D/alerts
# Low severity: no console broadcast.
cat >$D/rules/deny.toml <<'TOML'
[[rule]]
id       = "deny-net"
desc     = "no connect to the test address"
on       = "connect"
severity = "low"
action   = "deny"
match    = { dest = ["10.0.2.99/32"], port = [9] }

[[rule]]
id       = "deny-mapped"
desc     = "the same, written as an IPv4-mapped address"
on       = "connect"
severity = "low"
action   = "deny"
match    = { dest = ["::ffff:10.0.2.97/128"], port = [9] }
TOML
printf 'lockdown_after = "2s"\n' >$D/sentinel.toml
cp /bin/true $D/t

# probe 4|6 ADDR: the errno of a UDP connect to ADDR port 9 (0: connected).
# A UDP connect never blocks; python3 lives on /usr, so it runs during the
# lockdown.
probe() {
    python3 -I -c '
import socket, sys
fam = socket.AF_INET6 if sys.argv[1] == "6" else socket.AF_INET
s = socket.socket(fam, socket.SOCK_DGRAM)
try:
    s.connect((sys.argv[2], 9))
    print(0)
except OSError as e:
    print(e.errno)' "$1" "$2"
}
# want 4|6 ADDR eperm|allowed WHEN
want() {
    got=$(probe "$1" "$2")
    case "$3" in
    eperm) [ "$got" -eq 1 ] || { echo "ASSERT FAIL: $4: connect to $2 was not refused (errno $got)"; exit 1; } ;;
    allowed) [ "$got" -ne 1 ] || { echo "ASSERT FAIL: $4: connect to $2 was refused"; exit 1; } ;;
    esac
    echo "$4: AF_INET$([ "$1" = 6 ] && echo 6) $2 -> errno $got ($3)"
}

./target/debug/sentineld --no-selfguard --config $D/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state >$D/out 2>$D/err &
DAEMON=$!
wait_ready $D/err

# A. The rules judge the IPv4 address, in either form.
want 4 10.0.2.99 eperm rules
want 6 ::ffff:10.0.2.99 eperm rules
want 4 10.0.2.97 eperm rules
want 6 ::ffff:10.0.2.97 eperm rules
want 4 10.0.2.98 allowed rules
want 6 ::ffff:10.0.2.98 allowed rules
# Each refusal is recorded as the IPv4 address it reached.
tally() {
    python3 -I -c '
import json, sys
alerts = json.load(open(sys.argv[1]))
for rule, addr in (("deny-net", "10.0.2.99"), ("deny-mapped", "10.0.2.97")):
    mine = [a for a in alerts if a["rule"] == rule]
    ok = [a for a in mine if (a.get("event") or {}).get("addr") == addr]
    print(rule, len(mine), len(ok))' "$1"
}
i=0
until timeout 20 $CLI --socket $D/sock alerts --json >$D/alerts.json 2>/dev/null &&
    tally $D/alerts.json >$D/tally && grep -qx "deny-net 2 2" $D/tally && grep -qx "deny-mapped 2 2" $D/tally; do
    i=$((i + 1))
    [ "$i" -le 100 ] || {
        echo "ASSERT FAIL: want 2 deny-net alerts at 10.0.2.99 and 2 deny-mapped at 10.0.2.97 (rule, alerts, at the address):"
        cat $D/tally
        exit 1
    }
    sleep 0.2
done
echo "alerts (rule, count, at the IPv4 address): $(tr '\n' ' ' <$D/tally)"
expect_criticals $D/alerts.json "unguarded-start 1"

# B. The lockdown: no daemon, the heartbeat stale past lockdown_after.
kill -9 "$DAEMON"
wait "$DAEMON" || true
i=0
while $D/t 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 100 ] || { echo "ASSERT FAIL: no lockdown 20 s after the daemon died"; exit 1; }
    sleep 0.2
done
echo "lockdown: an exec off /usr is refused"
want 6 ::ffff:10.0.2.98 eperm lockdown
want 4 10.0.2.98 eperm lockdown
want 6 2001:db8::1 eperm lockdown
want 6 ::ffff:127.0.0.1 allowed lockdown
want 4 127.0.0.1 allowed lockdown
want 6 ::1 allowed lockdown
echo "connect_mapped: PASS"
