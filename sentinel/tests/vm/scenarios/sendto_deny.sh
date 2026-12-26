#!/bin/sh
# Runs inside the VM as root. A send that names its destination is judged as
# a connect to it: UDP sendto(2), sendmmsg(2), TCP's MSG_FASTOPEN (which
# connects without socket_connect) and io_uring's SENDMSG and SEND-with-a-
# destination all reach socket_sendmsg, which runs the connect hook's
# decision on msg_name (S5 §2 review, F1):
#   A. a dest rule on 10.0.2.99:9 refuses every one of them, to 10.0.2.99 and
#      to ::ffff:10.0.2.99, and records each refusal; a send to an allowed
#      address (DNS-style, port 53) and to loopback goes out, unrecorded;
#   B. with the daemon dead, the lockdown refuses them to a non-loopback
#      IPv4, IPv4-mapped or IPv6 address, lets loopback through, and leaves
#      netlink alone, a connect of a netlink socket included (ip(8) still
#      works), but not a TCP socket whose address claims to be netlink's.
# The old hook checked only the quarantine: every one of these went out.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/sd
CLI=./target/debug/sentinel
mkdir -p $D/rules $D/alerts
cat >$D/rules/deny.toml <<'TOML'
[[rule]]
id       = "deny-net"
desc     = "no traffic to the test address"
on       = "connect"
severity = "low"
action   = "deny"
match    = { dest = ["10.0.2.99/32"], port = [9] }
TOML
printf 'lockdown_after = "2s"\n' >$D/sentinel.toml
cp /bin/true $D/t
CC=$(command -v cc || command -v clang)
# On /usr, so it runs during the lockdown.
"$CC" -O2 -o /usr/bin/sd-send-probe tests/vm/payloads/send_probe.c -luring
P=/usr/bin/sd-send-probe
"$CC" -O2 -o /usr/bin/sd-netlink-connect tests/vm/payloads/netlink_connect.c
# A route, so a send the hook lets through goes out (0) instead of failing
# with ENETUNREACH: 10.0.2.0/24 and 2001:db8::/64 on a dummy link.
ip link add sd0 type dummy
ip addr add 10.0.2.15/24 dev sd0
ip -6 addr add 2001:db8::15/64 dev sd0 nodad
ip link set sd0 up
HOWS="sendto sendmmsg fastopen uring-sendmsg uring-sendto"

# want HOW ADDR PORT eperm|sent WHEN
want() {
    got=$($P "$1" "$2" "$3")
    case "$4" in
    eperm) [ "$got" = 1 ] || { echo "ASSERT FAIL: $5: $1 to $2:$3 was not refused (errno $got)"; exit 1; } ;;
    sent) [ "$got" = 0 ] || { echo "ASSERT FAIL: $5: $1 to $2:$3 did not go out (errno $got)"; exit 1; } ;;
    esac
    echo "$5: $1 to $2:$3 -> $got ($4)"
}
# The LOCKDOWN_COUNTS slot of socket_sendmsg (2), read off the pin.
sendmsg_lockdowns() {
    bpftool -j map lookup pinned /sys/fs/bpf/aios-sentinel/maps/LOCKDOWN_COUNTS key 2 0 0 0 |
        python3 -I -c '
import json, sys
v = json.load(sys.stdin)["value"]
print(v if isinstance(v, int) else int.from_bytes(bytes(int(b, 16) for b in v), "little"))'
}

./target/debug/sentineld --no-selfguard --config $D/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state >$D/out 2>$D/err &
DAEMON=$!
wait_ready $D/err

# A. The dest rule.
refused=0
for how in $HOWS; do
    want "$how" 10.0.2.99 9 eperm rules
    want "$how" ::ffff:10.0.2.99 9 eperm rules
    refused=$((refused + 2))
    want "$how" 10.0.2.98 9 sent rules
done
want sendto 10.0.2.98 53 sent rules
want sendto ::ffff:10.0.2.98 53 sent rules
want sendto 2001:db8::98 53 sent rules
want sendto 127.0.0.1 9 sent rules
want sendto ::1 9 sent rules
# Every refusal is recorded at the IPv4 address it was aimed at, and nothing
# else is.
tally() {
    python3 -I -c '
import json, sys
alerts = json.load(open(sys.argv[1]))
rule = [a for a in alerts if a["rule"] == "deny-net"]
at = [a for a in rule if (a.get("event") or {}).get("addr") == "10.0.2.99"]
denied = [a for a in at if a.get("outcome") == "denied"]
print(len(rule), len(at), len(denied))' "$1"
}
i=0
until timeout 20 $CLI --socket $D/sock alerts --json >$D/alerts.json 2>/dev/null &&
    [ "$(tally $D/alerts.json)" = "$refused $refused $refused" ]; do
    i=$((i + 1))
    [ "$i" -le 100 ] || {
        echo "ASSERT FAIL: want $refused denied deny-net alerts at 10.0.2.99 (all, at it, denied): $(tally $D/alerts.json)"
        exit 1
    }
    sleep 0.2
done
echo "deny-net alerts, denied at 10.0.2.99: $refused"
expect_criticals $D/alerts.json "unguarded-start 1"

# B. The lockdown.
kill -9 "$DAEMON"
wait "$DAEMON" || true
i=0
while $D/t 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 100 ] || { echo "ASSERT FAIL: no lockdown 20 s after the daemon died"; exit 1; }
    sleep 0.2
done
echo "lockdown: an exec off /usr is refused"
before=$(sendmsg_lockdowns)
for how in $HOWS; do
    want "$how" 10.0.2.98 9 eperm lockdown
    want "$how" ::ffff:10.0.2.98 9 eperm lockdown
    want "$how" 2001:db8::99 9 eperm lockdown
done
want sendto 10.0.2.98 53 eperm lockdown
want sendto 127.0.0.1 9 sent lockdown
want sendto ::1 9 sent lockdown
want sendto ::ffff:127.0.0.1 9 sent lockdown
after=$(sendmsg_lockdowns)
[ $((after - before)) -eq 16 ] || { echo "ASSERT FAIL: the sendmsg lockdown count moved $before -> $after, not by 16"; exit 1; }
echo "LOCKDOWN_COUNTS sendmsg: $before -> $after"
# A netlink socket reaches the kernel, not the network: its connect passes.
# The socket decides, not the address: a TCP socket cannot claim to be one.
got=$(/usr/bin/sd-netlink-connect netlink)
[ "$got" = 0 ] || { echo "ASSERT FAIL: a netlink connect was refused during the lockdown (errno $got)"; exit 1; }
got=$(/usr/bin/sd-netlink-connect disguise)
[ "$got" = 1 ] || { echo "ASSERT FAIL: a TCP connect under AF_NETLINK was not refused during the lockdown (errno $got)"; exit 1; }
echo "lockdown: netlink connects, TCP under AF_NETLINK does not"
# ip(8) connects its netlink socket since iproute2 7.4, and before only sent
# on it: a netlink send names a sockaddr_nl, not a network destination.
ip -br link show sd0 >$D/ip.out || { echo "ASSERT FAIL: ip(8) failed during the lockdown"; exit 1; }
echo "lockdown: ip -br link: $(cat $D/ip.out)"
echo "sendto_deny: PASS"
