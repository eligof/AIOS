#!/bin/sh
# Runs inside the VM as root. S5 §1.3, plan amendment 15: every program load
# but the daemon's is scanned before the verifier, whatever its type. No
# program may call a kfunc of the daemon's deny set: bpf_send_signal_task
# signals any task without passing task_kill, so before this a root
# SYSCALL program run through BPF_PROG_TEST_RUN (bpf_task_from_pid, then
# bpf_send_signal_task) killed the daemon with every guard on. Refused, each
# a critical self-guard alert, the daemon alive: that SYSCALL program, and
# a sched_cls and a socket-filter program calling bpf_send_signal_task.
# Allowed: a SYSCALL program that takes and releases the daemon's task
# without signalling it (and runs), a kfunc outside the set, the cgroup
# program types systemd loads per unit, and a cgroup_skb object loaded
# through libbpf, feature probes included. The daemon's deny set holds the
# ids bpftool reads from the kernel's BTF.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/bc
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts $D/bpffs
cat >$D/rules/min.toml <<'TOML'
[[rule]]
id       = "module-load"
desc     = "a kernel module was loaded"
on       = "module"
severity = "medium"
action   = "alert"
match    = { any = true }
TOML
CC=$(command -v cc || command -v clang)
"$CC" -o $D/bpf_ops tests/vm/payloads/bpf_ops.c
clang -O2 -g -target bpf -c tests/vm/payloads/cgroup_skb.bpf.c -o $D/cgroup_skb.o
kfunc() { # name: its id in the kernel's BTF
    bpftool btf dump file /sys/kernel/btf/vmlinux | sed -n "s/^\[\([0-9]*\)\] FUNC '$1' .*/\1/p"
}
FROM=$(kfunc bpf_task_from_pid)
REL=$(kfunc bpf_task_release)
SEND=$(kfunc bpf_send_signal_task)
CAST=$(kfunc bpf_cast_to_kern_ctx)
for v in "$FROM" "$REL" "$SEND" "$CAST"; do
    [ -n "$v" ] || { echo "ASSERT FAIL: a kfunc is missing from the kernel's BTF"; exit 1; }
done
echo "kfuncs: bpf_task_from_pid $FROM, bpf_task_release $REL, bpf_send_signal_task $SEND"

expect() { # want desc cmd...
    want=$1
    desc=$2
    shift 2
    out=$(timeout 10 "$@" 2>&1) || true
    [ "$out" = "$want" ] || {
        echo "ASSERT FAIL: $desc: got '$out', want '$want'"
        cat $D/err 2>/dev/null || true
        exit 1
    }
    echo "$desc: $out"
}
alive() {
    [ -d "/proc/$1" ] && ! grep -q '^State:[[:space:]]*Z' "/proc/$1/status"
}

# Negative control, before Sentinel: the SYSCALL program kills its target
# (a sleep), and the sched_cls one loads.
sleep 600 &
VICTIM=$!
expect ok "no guard yet: a syscall program sends SIGKILL to sleep $VICTIM" \
    $D/bpf_ops task syscall "$VICTIM" "$FROM" "$REL" "$SEND"
i=0
while alive "$VICTIM"; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: the syscall program did not kill sleep $VICTIM"; exit 1; }
    sleep 0.1
done
wait "$VICTIM" 2>/dev/null || true
echo "no guard yet: sleep $VICTIM is dead"
expect ok "no guard yet: a sched_cls program calling bpf_send_signal_task" \
    $D/bpf_ops task sched_cls 1 "$FROM" "$REL" "$SEND"

./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock --state $D/state >$D/out 2>$D/err &
DAEMON=$!
i=0
until grep -qF "sentineld: ready" $D/err 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: never became ready"; cat $D/err; exit 1; }
    sleep 0.2
done
grep -F "sentineld: kfunc" $D/err || true
assert_contains $D/err "sentineld: kfunc bpf_send_signal_task refused to every program (btf id $SEND)"

expect errno=1 "root: a syscall program sending SIGKILL to the daemon $DAEMON" \
    $D/bpf_ops task syscall "$DAEMON" "$FROM" "$REL" "$SEND"
expect errno=1 "root: a sched_cls program calling bpf_send_signal_task" \
    $D/bpf_ops task sched_cls "$DAEMON" "$FROM" "$REL" "$SEND"
expect errno=1 "root: a socket filter calling bpf_send_signal_task" \
    $D/bpf_ops task socket_filter "$DAEMON" "$FROM" "$REL" "$SEND"
alive "$DAEMON" || { echo "ASSERT FAIL: the daemon died"; cat $D/err; exit 1; }
echo "the daemon $DAEMON is alive"

expect ok "root: a syscall program taking and releasing the daemon's task, run" \
    $D/bpf_ops task syscall "$DAEMON" "$FROM" "$REL"
expect ok "root: a socket filter calling bpf_cast_to_kern_ctx" $D/bpf_ops kfunc socket_filter "$CAST"
expect ok "root: a socket filter" $D/bpf_ops prog socket_filter
for t in cgroup_skb cgroup_sock cgroup_device cgroup_sock_addr; do
    expect ok "root: a $t program, as systemd loads per unit" $D/bpf_ops prog "$t"
done
mount -t bpf none $D/bpffs
if ! bpftool prog load $D/cgroup_skb.o $D/bpffs/count >$D/libbpf.out 2>&1; then
    echo "ASSERT FAIL: libbpf could not load a cgroup_skb object"
    cat $D/libbpf.out
    exit 1
fi
# (Reading the pin back is BPF_OBJ_GET, refused to all but PID 1 and the
# daemon since S5 §1.2: the pin's presence is the proof.)
[ -e $D/bpffs/count ] || { echo "ASSERT FAIL: libbpf pinned no program"; cat $D/libbpf.out; exit 1; }
echo "root: libbpf (bpftool) loaded a cgroup_skb object, its feature probes included"

alive "$DAEMON" || { echo "ASSERT FAIL: the daemon died"; cat $D/err; exit 1; }
[ "$(cat $D/state)" = "ok" ] || { echo "ASSERT FAIL: state is $(cat $D/state)"; exit 1; }
sleep 1
$CLI alerts --json >$D/alerts.json 2>&1 || { echo "ASSERT FAIL: alerts failed"; cat $D/alerts.json; exit 1; }
python3 - $D/alerts.json <<'PY'
import json, sys
scan, other = [], []
for a in json.load(open(sys.argv[1])):
    if a.get("rule") != "self-guard":
        continue
    if a.get("severity") != "critical" or a.get("outcome") != "denied":
        continue
    ev = a.get("event") or {}
    r = (ev.get("guard"), ev.get("cmd"), ev.get("prog_type"),
         ((a.get("process") or {}).get("exe") or "").rsplit("/", 1)[-1])
    print("refused:", r)
    (scan if r[1] == 1002 else other).append(r)
# The scan (cmd 1002, BPF_CMD_PROG_LOAD_HOOK) refused the three programs
# calling bpf_send_signal_task -- syscall, sched_cls, socket filter -- and
# nothing else: no libbpf probe, no cgroup program.
want = sorted([("bpf-load", 1002, 31, "bpf_ops"), ("bpf-load", 1002, 3, "bpf_ops"),
               ("bpf-load", 1002, 1, "bpf_ops")])
if sorted(scan) != want:
    print("ASSERT FAIL: the scan refused", sorted(scan), "want", want)
    sys.exit(1)
# The rest are libbpf's kprobe/tracepoint feature probes in bpftool, refused
# by type at the bpf hook since S5 §1.2, not by the scan.
for r in other:
    if r[0] != "bpf-load" or r[1] != 5 or r[2] not in (2, 5, 7, 17) or r[3] != "bpftool":
        print("ASSERT FAIL: an unexpected refusal", r)
        sys.exit(1)
print("critical self-guard refusals: %d by the scan, %d libbpf probes by type"
      % (len(scan), len(other)))
PY
# The daemon stays up: the self-guard refuses our signals; VM teardown reaps it.
echo "guard_bpf_calls: PASS"
