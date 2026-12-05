#!/bin/sh
# Runs inside the VM as root. S5 §1.3: an executable listed in
# [sentinel] bpf_loaders gets the loader mark at exec and may load kprobe,
# tracepoint, raw tracepoint and perf event programs -- but none of them
# calling bpf_probe_write_user, bpf_override_return, bpf_send_signal or
# bpf_send_signal_thread, nor any kfunc (bpf_send_signal_task signals any
# task): each kills, fails or blinds the daemon past task_kill (plan
# amendment 15). Nor a uprobe program that writes its context: zeroing
# pt_regs' ip in the daemon's own functions crashes it (amendment 15b). It
# may not load tracing (fentry), lsm or ext programs, and
# never gets an fd to Sentinel's objects. A copy of it at another inode is
# not listed, and a traced or seccomp'd exec of it is not marked (amendment
# 7): each loads nothing. The old code ignored bpf_loaders: the listed
# loader's kprobe load was refused.
#
# The instruction check runs in the bpf_prog_load LSM hook. Each program it
# refuses loads before Sentinel does (the verifier takes it), and a plain
# kprobe loads under it: the hook saw the instructions, and saw the
# helper's own number (109) -- the verifier rewrites every helper call's
# immediate, so it had not run yet.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/bl
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts $D/fs
cat >$D/rules/min.toml <<'TOML'
[[rule]]
id       = "module-load"
desc     = "a kernel module was loaded"
on       = "module"
severity = "medium"
action   = "alert"
match    = { any = true }
TOML
# The VM's /tmp, /usr and the shared build tree are overlayfs, where the
# kernel's FileId of a file is not the one statx reports (S5 §1 spike row
# f, plan amendment 4): the loader and its copy live on a fresh tmpfs.
mount -t tmpfs none $D/fs
CC=$(command -v cc || command -v clang)
"$CC" -o $D/fs/loader tests/vm/payloads/bpf_ops.c
cp $D/fs/loader $D/fs/other
"$CC" -o $D/traced_exec tests/vm/payloads/traced_exec.c
"$CC" -o $D/seccomp_exec tests/vm/payloads/seccomp_exec.c
printf 'bpf_loaders = ["%s"]\n' "$D/fs/loader" >$D/sentinel.toml
# A kfunc a kprobe and a socket filter may call on their context, by its BTF id.
KFUNC=$(bpftool btf dump file /sys/kernel/btf/vmlinux |
    sed -n "s/^\[\([0-9]*\)\] FUNC 'bpf_cast_to_kern_ctx' .*/\1/p")
[ -n "$KFUNC" ] || { echo "ASSERT FAIL: no bpf_cast_to_kern_ctx in the kernel's BTF"; exit 1; }

expect() { # want desc cmd...
    want=$1
    desc=$2
    shift 2
    out=$(timeout 10 "$@" 2>&1) || true
    [ "$out" = "$want" ] || { echo "ASSERT FAIL: $desc: got '$out', want '$want'"; exit 1; }
    echo "$desc: $out"
}
L=$D/fs/loader
# Negative control: with no Sentinel loaded, every program the loader is
# refused below on what it calls loads -- the verifier takes it.
expect ok "no guard yet: kprobe calling bpf_send_signal" $L helper kprobe 109
expect ok "no guard yet: tracepoint calling bpf_send_signal_thread" $L helper tracepoint 117
expect ok "no guard yet: kprobe calling bpf_override_return" $L helper kprobe 58
expect ok "no guard yet: perf event calling bpf_probe_write_user" $L helper perf_event 36
expect ok "no guard yet: kprobe calling a kfunc" $L kfunc kprobe "$KFUNC"
expect ok "no guard yet: uprobe writing pt_regs" $L ctxwrite uprobe_multi

./target/debug/sentineld --config $D/sentinel.toml --rules $D/rules --alerts $D/alerts \
    --socket $D/sock --state $D/state >$D/out 2>$D/err &
DAEMON=$!
i=0
until grep -qF "sentineld: ready" $D/err 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: never became ready"; cat $D/err; exit 1; }
    sleep 0.2
done
grep -F "bpf loader " $D/err || true
grep -qF "sentineld: bpf loader $D/fs/loader (" $D/err || {
    echo "ASSERT FAIL: the loader was not recorded"; cat $D/err; exit 1; }
line=$(grep -F "guarding BPF objects" $D/err) || { echo "ASSERT FAIL: no guarded-object list"; cat $D/err; exit 1; }
MAP=$(echo "$line" | sed -n 's/.* maps \([0-9]*\).*/\1/p')
PROG=$(echo "$line" | sed -n 's/.* programs \([0-9]*\).*/\1/p')
LINK=$(echo "$line" | sed -n 's/.* links \([0-9]*\).*/\1/p')
if [ -z "$MAP" ] || [ -z "$PROG" ] || [ -z "$LINK" ]; then
    echo "ASSERT FAIL: could not read the ids"
    exit 1
fi

expect ok "listed loader: kprobe" $L prog kprobe
expect ok "listed loader: tracepoint" $L prog tracepoint
expect ok "listed loader: raw tracepoint" $L prog raw_tp
expect ok "listed loader: perf event" $L prog perf_event
expect ok "listed loader: kprobe calling bpf_ktime_get_ns" $L helper kprobe 5
expect ok "listed loader: tracepoint with a bpf-to-bpf call" $L subprog tracepoint
expect ok "listed loader: uprobe" $L prog uprobe_multi
expect errno=1 "listed loader: uprobe writing pt_regs" $L ctxwrite uprobe_multi
expect errno=1 "listed loader: kprobe calling bpf_send_signal" $L helper kprobe 109
expect errno=1 "listed loader: tracepoint calling bpf_send_signal_thread" $L helper tracepoint 117
expect errno=1 "listed loader: kprobe calling bpf_override_return" $L helper kprobe 58
expect errno=1 "listed loader: perf event calling bpf_probe_write_user" $L helper perf_event 36
expect errno=1 "listed loader: kprobe calling a kfunc" $L kfunc kprobe "$KFUNC"
expect ok "listed loader: socket filter calling the same kfunc (no loader type)" $L kfunc socket_filter "$KFUNC"
expect errno=1 "listed loader: tracing (fentry)" $L prog tracing
expect errno=1 "listed loader: lsm" $L prog lsm
expect errno=1 "listed loader: ext" $L prog ext
expect errno=1 "listed loader: Sentinel's map $MAP by id" $L map-id "$MAP"
expect errno=1 "listed loader: Sentinel's program $PROG by id" $L prog-id "$PROG"
expect errno=1 "listed loader: Sentinel's link $LINK by id" $L link-id "$LINK"
expect errno=1 "listed loader: BPF_OBJ_GET of a pin" $L obj-get /sys/fs/bpf/aios-sentinel/maps/CONFIG
expect errno=1 "unlisted copy: kprobe" $D/fs/other prog kprobe
expect errno=1 "unlisted copy: tracing" $D/fs/other prog tracing
expect errno=1 "traced exec of the listed loader: kprobe" $D/traced_exec --run $L prog kprobe
expect errno=1 "seccomp'd exec of the listed loader: kprobe" $D/seccomp_exec $L prog kprobe
echo "the bpf_prog_load hook saw each program's instructions before the verifier"

test -d "/proc/$DAEMON" || { echo "ASSERT FAIL: the daemon died"; cat $D/err; exit 1; }
[ "$(cat $D/state)" = "ok" ] || { echo "ASSERT FAIL: state is $(cat $D/state)"; exit 1; }
sleep 1
$CLI alerts --json >$D/alerts.json 2>&1 || { echo "ASSERT FAIL: alerts failed"; cat $D/alerts.json; exit 1; }
python3 - $D/alerts.json <<'PY'
import json, sys
seen = {}
for a in json.load(open(sys.argv[1])):
    if a.get("rule") != "self-guard":
        continue
    if a.get("severity") != "critical" or a.get("outcome") != "denied":
        continue
    g = (a.get("event") or {}).get("guard")
    seen[g] = seen.get(g, 0) + 1
print("critical self-guard refusals by guard:", seen)
# 5 calls, a context write, 3 types, 2 by the copy, 2 by a driven exec;
# 3 ids and a pin.
want = {"bpf-load": 13, "bpf-fd": 4}
if seen != want:
    print("ASSERT FAIL: want", want)
    sys.exit(1)
PY
# The daemon stays up: the self-guard refuses our signals; VM teardown reaps it.
echo "bpf_loaders: PASS"
