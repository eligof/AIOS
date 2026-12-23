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
#
# Amendment 15b: no sched_ext scheduler loads while the guard is on -- one
# can starve the daemon's threads under the 30 s watchdog. A struct_ops
# program for sched_ext_ops or sched_ext_ops_cid is refused, the struct
# named by id or through a vmlinux BTF fd; one for tcp_congestion_ops is not.
#
# S5 §4 gauntlet, P3: a kprobe load is refused either way, but libbpf's
# two-instruction feature probe (systemd --user makes them at every login)
# is a low bpf-probe-refused, not a critical self-guard; a three-instruction
# kprobe program is still the critical one.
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
bpftool btf dump file /sys/kernel/btf/vmlinux >$D/btf.txt
kfunc() { # name: its id in the kernel's BTF
    sed -n "s/^\[\([0-9]*\)\] FUNC '$1' .*/\1/p" $D/btf.txt
}
struct() { # name: the id of the struct in the kernel's BTF
    sed -n "s/^\[\([0-9]*\)\] STRUCT '$1' .*/\1/p" $D/btf.txt
}
member() { # struct member: the member's index in the struct
    awk -v s="'$1'" -v m="'$2'" '
        $2 == "STRUCT" && $3 == s { on = 1; i = 0; next }
        on && /^\[/ { exit }
        on { if ($1 == m) { print i; exit } i++ }' $D/btf.txt
}
FROM=$(kfunc bpf_task_from_pid)
REL=$(kfunc bpf_task_release)
SEND=$(kfunc bpf_send_signal_task)
CAST=$(kfunc bpf_cast_to_kern_ctx)
for v in "$FROM" "$REL" "$SEND" "$CAST"; do
    [ -n "$v" ] || { echo "ASSERT FAIL: a kfunc is missing from the kernel's BTF"; exit 1; }
done
echo "kfuncs: bpf_task_from_pid $FROM, bpf_task_release $REL, bpf_send_signal_task $SEND"
SCX=$(struct sched_ext_ops)
SCXCID=$(struct sched_ext_ops_cid)
SCXM=$(member sched_ext_ops enqueue)
SCXCIDM=$(member sched_ext_ops_cid enqueue)
TCP=$(struct tcp_congestion_ops)
TCPM=$(member tcp_congestion_ops ssthresh)
for v in "$SCX" "$SCXM" "$TCP" "$TCPM"; do
    [ -n "$v" ] || { echo "ASSERT FAIL: a struct_ops type is missing from the kernel's BTF"; exit 1; }
done
# The LTS kernel has no sched_ext_ops_cid (6.18): nothing to refuse there.
cid() { [ -n "$SCXCID" ]; }
OPS=2
if cid; then OPS=3; fi
echo "struct_ops: sched_ext_ops $SCX.$SCXM, sched_ext_ops_cid $SCXCID.$SCXCIDM, tcp_congestion_ops $TCP.$TCPM"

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
expect ok "no guard yet: a sched_ext_ops struct_ops program" $D/bpf_ops struct_ops "$SCX" "$SCXM"
if cid; then
    expect ok "no guard yet: a sched_ext_ops_cid struct_ops program" \
        $D/bpf_ops struct_ops "$SCXCID" "$SCXCIDM"
fi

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
assert_contains $D/err "sentineld: struct_ops sched_ext_ops refused to every program (btf id $SCX)"
if cid; then
    assert_contains $D/err "sentineld: struct_ops sched_ext_ops_cid refused to every program (btf id $SCXCID)"
else
    assert_contains $D/err "sentineld: struct_ops sched_ext_ops_cid is not in the kernel's BTF: nothing to refuse"
fi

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
expect errno=1 "root: libbpf's two-instruction kprobe feature probe" $D/bpf_ops probe kprobe
expect errno=1 "root: a three-instruction kprobe program" $D/bpf_ops prog kprobe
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
expect errno=1 "root: a sched_ext_ops struct_ops program" $D/bpf_ops struct_ops "$SCX" "$SCXM"
expect errno=1 "root: a sched_ext_ops struct_ops program, named through a vmlinux BTF fd" \
    $D/bpf_ops struct_ops "$SCX" "$SCXM" vmlinux
if cid; then
    expect errno=1 "root: a sched_ext_ops_cid struct_ops program" \
        $D/bpf_ops struct_ops "$SCXCID" "$SCXCIDM"
fi
expect ok "root: a tcp_congestion_ops struct_ops program" $D/bpf_ops struct_ops "$TCP" "$TCPM"

alive "$DAEMON" || { echo "ASSERT FAIL: the daemon died"; cat $D/err; exit 1; }
[ "$(cat $D/state)" = "ok" ] || { echo "ASSERT FAIL: state is $(cat $D/state)"; exit 1; }
sleep 1
$CLI alerts --json >$D/alerts.json 2>&1 || { echo "ASSERT FAIL: alerts failed"; cat $D/alerts.json; exit 1; }
python3 - $D/alerts.json $OPS <<'PY'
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
# The sched_ext struct_ops loads, refused by what they attach to (cmd 5,
# BPF_PROG_LOAD; type 27, struct_ops).
ops = [r for r in other if r[1] == 5 and r[2] == 27]
other = [r for r in other if r not in ops]
if ops != [("bpf-load", 5, 27, "bpf_ops")] * int(sys.argv[2]):
    print("ASSERT FAIL: the sched_ext refusals are", ops)
    sys.exit(1)
# The three-instruction kprobe program: critical, by type.
kp = [r for r in other if r == ("bpf-load", 5, 2, "bpf_ops")]
other = [r for r in other if r != ("bpf-load", 5, 2, "bpf_ops")]
if len(kp) != 1:
    print("ASSERT FAIL: the kprobe program's critical refusals are", kp)
    sys.exit(1)
# The two-instruction probe: refused, a low bpf-probe-refused, never critical.
probes = [a for a in json.load(open(sys.argv[1])) if a.get("rule") == "bpf-probe-refused"
          and ((a.get("process") or {}).get("exe") or "").endswith("/bpf_ops")]
if [(a["severity"], a["outcome"], a["event"].get("guard"), a["event"].get("prog_type"))
        for a in probes] != [("low", "denied", "bpf-probe", 2)]:
    print("ASSERT FAIL: the probe's alerts are", probes)
    sys.exit(1)
if sorted(scan) != want:
    print("ASSERT FAIL: the scan refused", sorted(scan), "want", want)
    sys.exit(1)
# The rest are libbpf's kprobe/tracepoint feature probes in bpftool, refused
# by type at the bpf hook since S5 §1.2, not by the scan.
for r in other:
    if r[0] != "bpf-load" or r[1] != 5 or r[2] not in (2, 5, 7, 17) or r[3] != "bpftool":
        print("ASSERT FAIL: an unexpected refusal", r)
        sys.exit(1)
print("critical self-guard refusals: %d by the scan, %d sched_ext struct_ops, "
      "1 kprobe program, %d libbpf loads by type; the kprobe probe: one low "
      "bpf-probe-refused" % (len(scan), len(ops), len(other)))
PY
# The daemon stays up: the self-guard refuses our signals; VM teardown reaps it.
echo "guard_bpf_calls: PASS"
