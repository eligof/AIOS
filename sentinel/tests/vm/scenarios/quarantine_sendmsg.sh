#!/bin/sh
# Runs inside the VM as root. S5 §3.7: a quarantined process's datagram on an
# unconnected UDP socket goes through socket_sendmsg, never socket_connect;
# the guard refuses it there (EPERM), and the parent outside the quarantine
# is not refused. Single process: the loader forks a child into a
# quarantined cgroup. Coverage of an S2 path no scenario ran.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"
timeout 30 ./target/debug/ebpf-loadtest quarantine-selftest --probe sendmsg 2>&1 | tee /tmp/qs.out
assert_contains /tmp/qs.out 'quarantine (sendmsg): child errno 1,'
assert_contains /tmp/qs.out 'quarantine: PASS'
echo "quarantine_sendmsg: PASS"
