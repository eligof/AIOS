#!/bin/sh
# Runs inside the VM as root. S5 §3.5, with the default pack: a module
# autoload caused by a non-root process (here socket() of families no module
# provides) raises module-autoload-user, named after the requester; the same
# requests from root raise nothing, and neither do those of a setuid-root
# helper a user runs (fusermount3's shape: real uid 1000, effective uid 0 --
# the request runs with root's privileges; review F6). The kernel rule keys
# on the effective uid. The old code had no observer, and then keyed on the
# real uid.
# Family 4 (net-pf-4) is the marker: no module provides it and it is not
# built in, so every socket(4, ...) requests it again. (net-pf-43 is smc's:
# the first request loads it, and the family then needs no module.) Alerts
# are raised in ring order, so once a marker's alert is in, everything
# requested before it has been drained.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/mau
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts
cp ../manifest/sentinel/rules/default.toml $D/rules/
CC=$(command -v cc || command -v clang)
"$CC" -O2 -o $D/autoload tests/vm/payloads/autoload.c
chmod 755 $D $D/autoload

./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state >$D/out 2>$D/err &
wait_ready $D/err

as_user() { timeout 20 setpriv --reuid=1000 --regid=1000 --clear-groups "$@"; }
count() {
    timeout 20 $CLI alerts --json >$D/a.json 2>&1 || {
        echo "ASSERT FAIL: alerts failed"; cat $D/a.json; exit 1; }
    grep -c '"rule": "module-autoload-user"' $D/a.json || true
}
markers() { # the net-pf-4 module-autoload-user alerts so far
    count >/dev/null
    python3 - $D/a.json <<'PY'
import json, sys
print(sum(1 for a in json.load(open(sys.argv[1]))
          if a["rule"] == "module-autoload-user" and a["event"].get("name") == "net-pf-4"))
PY
}
wait_markers() { # wait_markers N DESC: the N-th marker alert is in (the drain)
    i=0
    until [ "$(markers)" -ge "$1" ]; do
        i=$((i + 1))
        [ "$i" -le 50 ] || { echo "ASSERT FAIL: $2"; cat $D/a.json; exit 1; }
        sleep 0.2
    done
}

as_user $D/autoload
as_user $D/autoload 4
wait_markers 2 "an unprivileged autoload raised no module-autoload-user"
n=$(count)
python3 - $D/a.json <<'PY' || { echo "ASSERT FAIL: the alert does not name the request and its uid"; cat $D/a.json; exit 1; }
import json, sys
hits = [a for a in json.load(open(sys.argv[1])) if a["rule"] == "module-autoload-user"]
# Every hit is a request (the kernel's except = { uid = [0] } judged the
# requester's effective uid). The process uid is the daemon's table's, read at
# exec, so a requester gone by then may lack it: some hit shows 1000. A
# family's module may ask for more (CAN's can-proto-N): some are net-pf-*.
requests = all(a["event"].get("source") == "request" for a in hits)
uid = any((a.get("process") or {}).get("uid") == 1000 for a in hits)
named = any(a["event"].get("name", "").startswith("net-pf-") for a in hits)
sys.exit(0 if hits and requests and uid and named else 1)
PY
echo "uid 1000 autoload: module-autoload-user ($n alerts, source request, net-pf-*, uid 1000)"

# Root's requests, a setuid-root copy run by uid 1000, then one more
# uid-1000 request as the marker that both were drained: the count grows by
# the marker alone.
cp $D/autoload $D/autoload-suid
chmod 4755 $D/autoload-suid
timeout 20 $D/autoload
as_user $D/autoload-suid
as_user $D/autoload 4
wait_markers 3 "the marker request raised nothing"
m=$(count)
[ "$m" -eq $((n + 1)) ] || {
    echo "ASSERT FAIL: root's or the setuid-root helper's autoloads raised module-autoload-user ($n -> $m)"
    exit 1
}
echo "root and setuid-root autoloads: no alert ($n -> $m, the marker only)"
expect_criticals $D/a.json
echo "module_autoload_user: PASS"
