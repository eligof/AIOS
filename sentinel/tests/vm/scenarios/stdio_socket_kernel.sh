#!/bin/sh
# Runs inside the VM as root. S5 §3.2: stdio_socket is computed in the kernel
# at exec commit (fds 0-2 that are INET/INET6 sockets), so a program that
# exits at once is caught; AF_UNIX (journald's stream) is no network socket.
# The old code read /proc/<pid>/fd and /proc/<pid>/net/* at drain time: for
# a short-lived process there was nothing left to read.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/ssk
CLI=./target/debug/sentinel
mkdir -p $D/rules $D/alerts
cat >$D/rules/ssk.toml <<'TOML'
[[rule]]
id       = "stdio-net"
desc     = "a program with its stdio on a network socket"
on       = "exec"
severity = "low"
action   = "alert"
match    = { stdio_socket = true }

[[rule]]
id       = "ssk-marker"
desc     = "the marker exec"
on       = "exec"
severity = "low"
action   = "alert"
match    = { exe = ["/usr/bin/true"], argv = ["*ssk-done*"] }
TOML
CC=$(command -v cc || command -v clang)
"$CC" -O2 -o $D/stdio_exec tests/vm/payloads/stdio_exec.c

./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state >$D/out 2>$D/err &
wait_ready $D/err

event() { # event MARKER KEY: field KEY of the newest stdio-net alert for MARKER
    python3 - "$1" "$2" $D/a.json <<'PY'
import json, sys
marker, key, path = sys.argv[1:4]
hits = [a for a in json.load(open(path))
        if a["rule"] == "stdio-net" and marker in a["event"].get("argv", "")]
print(json.dumps(hits[-1]["event"].get(key)) if hits else "none")
PY
}
expect() { # expect WANT DESC GOT
    [ "$3" = "$1" ] || { echo "ASSERT FAIL: $2: got $3, want $1"; cat $D/a.json; exit 1; }
    echo "$2: $3"
}

$D/stdio_exec tcp /usr/bin/true ssk-v4
$D/stdio_exec tcp6 /usr/bin/true ssk-v6
$D/stdio_exec unix /usr/bin/true ssk-unix
/usr/bin/true ssk-done
i=0
until timeout 20 $CLI --socket $D/sock alerts --json >$D/a.json 2>&1 && grep -q '"rule": "ssk-marker"' $D/a.json; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: the marker never arrived"; cat $D/a.json; exit 1; }
    sleep 0.2
done
expect "[0, 1, 2]" "an exited program with stdio on TCP" "$(event ssk-v4 stdio_inet_fds)"
expect "[0, 1, 2]" "an exited program with stdio on TCP6" "$(event ssk-v6 stdio_inet_fds)"
expect none "stdio on an AF_UNIX socket" "$(event ssk-unix stdio_inet_fds)"
expect_criticals $D/a.json
echo "stdio_socket_kernel: PASS"
