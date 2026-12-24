#!/bin/sh
# aios-portal: log in to a network that shows a login page first (a hotel's, a train's).
#
# usage: run0 aios-portal [LINK]   begin, on the link of the default route if none is named
#        run0 aios-portal off      end it before the ten minutes are over
#
# Before the login such a network lets nothing out, the lookups over TLS to the servers of
# 90-aios-dot.conf included, so not even the login page is found (spec §5.5). This lets the
# network's own DNS servers answer: unencrypted, seeing every name this machine looks up and
# free to answer anything. So it ends by itself. Nothing else would end it: such settings
# stay on the link, on the next network too (code scanning alert #116).
#
# Environment overrides (tests only):
#   AIOS_PORTAL_SECONDS  how long it lasts (default 600)
set -eu

UNIT=aios-portal
LASTS="${AIOS_PORTAL_SECONDS:-600}"

fail() {
    printf 'aios-portal: %s\n' "$*" >&2
    exit 1
}

# end: run the undo now instead of at its time. False if there is no exception.
end() {
    systemctl start "$UNIT.service" 2>/dev/null || return 1
    systemctl stop "$UNIT.timer"
}

case "$#:${1:-}" in
    0: | 1:[!-]*) ;;
    *) fail "usage: run0 aios-portal [LINK | off]" ;;
esac
[ "$(id -u)" -eq 0 ] || fail "only root can change the DNS servers: run0 aios-portal${1:+ $1}"

if [ "${1:-}" = off ]; then
    end || fail "nothing to end"
    echo "aios-portal: ended; lookups go to AIOS's own servers again, over TLS"
    exit 0
fi

link=${1:-$(ip -4 route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1)}
[ -n "$link" ] || fail "no default route: connect to the network first"
# nmcli prints several as "10.0.0.1 | 10.0.0.2".
servers=$(nmcli -g IP4.DNS device show "$link" | tr -s ' |' ' ')
[ -n "$servers" ] || fail "the network on $link names no DNS server"

# The undo comes first, and on two clocks: one stands still while the machine sleeps, the
# other is the time of day, which the network can set back (NTP).
end || true
systemd-run --quiet --collect --unit="$UNIT" --service-type=oneshot --on-active="${LASTS}s" \
    --on-calendar="$(date -u -d "+$LASTS seconds" '+%F %T UTC')" \
    --timer-property=AccuracySec=1s resolvectl revert "$link"
trap 'end' EXIT
# shellcheck disable=SC2086 # one argument for each server
resolvectl dns "$link" $servers
resolvectl domain "$link" '~.'
resolvectl dnsovertls "$link" no
resolvectl dnssec "$link" no
trap - EXIT

cat <<END
aios-portal: for $((LASTS / 60)) minutes this network's own DNS server answers (${servers}, $link),
unencrypted: it sees every name looked up. Open http://example.com in a browser and log in
on the page that comes instead. Then end it: run0 aios-portal off
END
