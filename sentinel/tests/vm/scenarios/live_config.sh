#!/bin/sh
# Runs inside the VM as root. S5 §2.4: LoadGeneration puts in force at once
# only what makes Sentinel stricter, worded "(now)", and words every other
# change "(after reboot)":
#  (a) bpf_loaders: removing the loader revokes it now -- also the mark of a
#      loader process already running (LOADER_GEN) -- and adding it back
#      waits for a reboot;
#  (b) lockdown_after: 30 s at boot, lowered to 10 s now (raising it to 25 s
#      waits): after a crash the lockdown arms within 15 s.
# The daemon and the loader run from a fresh tmpfs: on the VM's overlayfs
# the kernel's and statx's FileId disagree and no exec mark would match
# (S5 §1 spike row f). The self-guard stays on: it is what refuses loaders;
# the daemon dies through the debug-only crash trigger. The old daemon
# applied nothing live and worded every line "(after reboot)".
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

# virtme boots without bpffs; systemd mounts it in production (spec 8.1).
grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/lc
cli() { timeout 20 ./target/debug/sentinel --socket $D/sock "$@"; }
mkdir -p $D/rules $D/alerts $D/fs
mount -t tmpfs none $D/fs
cat >$D/rules/min.toml <<'TOML'
[[rule]]
id       = "module-load"
desc     = "a kernel module was loaded"
on       = "module"
severity = "medium"
action   = "alert"
match    = { any = true }
TOML
BIN=$D/fs/sentineld
strip --strip-debug -o $BIN ./target/x86_64-unknown-linux-gnu/debug/sentineld
CC=$(command -v cc || command -v clang)
"$CC" -o $D/fs/loader tests/vm/payloads/bpf_ops.c
L=$D/fs/loader
printf 'lockdown_after = "30s"\nbpf_loaders = ["%s"]\n' "$L" >$D/boot.toml
cp /bin/true $D/t

start() { # start N
    $BIN --config $D/boot.toml --rules $D/rules --alerts $D/alerts --socket $D/sock \
        --state $D/state --test-crash-on "$D/crash$1" >"$D/out$1" 2>"$D/err$1" &
    DAEMON=$!
    wait_ready "$D/err$1"
}
expect() { # expect WANT DESC CMD...
    want=$1
    desc=$2
    shift 2
    out=$(timeout 40 "$@" 2>&1) || true
    [ "$out" = "$want" ] || { echo "ASSERT FAIL: $desc: got '$out', want '$want'"; exit 1; }
    echo "$desc: $out"
}
load() { # load GEN CONFIG OUT
    cli load-generation "$1" $D/rules --config "$2" >"$3" 2>&1 || {
        echo "ASSERT FAIL: load $1 failed"; cat "$3"; exit 1; }
    cat "$3"
}
crash_and_time_the_lockdown() { # N: crash daemon N, assert the lockdown arms in 8..15 s
    t0=$(date +%s%N)
    touch "$D/crash$1"
    wait "$DAEMON" || true
    i=0
    while $D/t 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -le 100 ] || { echo "ASSERT FAIL: no lockdown 20 s after the crash"; exit 1; }
        sleep 0.2
    done
    ms=$(( ($(date +%s%N) - t0) / 1000000 ))
    echo "the lockdown armed $ms ms after the crash"
    if [ "$ms" -lt 8000 ] || [ "$ms" -ge 15000 ]; then
        echo "ASSERT FAIL: lockdown_after is not 10 s ($ms ms)"; exit 1
    fi
}

start 1
expect ok "a listed loader" "$L" prog kprobe

# A loader that is running when it is removed: marked at its exec, it waits.
"$L" after $D/go prog kprobe >$D/late.out 2>&1 &
LATE=$!
i=0
until [ "$(readlink /proc/$LATE/exe 2>/dev/null)" = "$L" ]; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: the waiting loader never ran"; exit 1; }
    sleep 0.1
done

# Tighten: lockdown_after 30 s -> 10 s, the loader removed.
printf 'lockdown_after = "10s"\n' >$D/tight.toml
load gen-2 $D/tight.toml $D/load2
assert_contains $D/load2 "[sentinel] lockdown_after 30s → 10s (now)"
assert_contains $D/load2 "[sentinel] bpf_loaders removes \"$L\" (now)"
touch $D/go
wait "$LATE" || true
[ "$(cat $D/late.out)" = "errno=1" ] || {
    echo "ASSERT FAIL: a loader running when it was removed kept its mark: $(cat $D/late.out)"; exit 1; }
echo "a loader running when it was removed: errno=1"
expect errno=1 "a removed loader, run again" "$L" prog kprobe

# Loosen: both wait for a reboot.
printf 'lockdown_after = "25s"\nbpf_loaders = ["%s"]\n' "$L" >$D/loose.toml
load gen-3 $D/loose.toml $D/load3
assert_contains $D/load3 "[sentinel] lockdown_after 10s → 25s (after reboot)"
assert_contains $D/load3 "[sentinel] bpf_loaders adds \"$L\" (after reboot)"
expect errno=1 "a loader added back before a reboot" "$L" prog kprobe

# Every refusal reached the store before the daemon goes.
i=0
until [ "$(cli alerts --json | grep -c '"guard": "bpf-load"')" -ge 3 ]; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { echo "ASSERT FAIL: the three loader refusals were not alerted"; exit 1; }
    sleep 0.2
done
cli alerts --json >$D/alerts.json
expect_criticals $D/alerts.json "config-changed 2" "self-guard 3"

# (b) A restart in the same boot keeps what was put in force: the loader
#     stays revoked and the kernel holds 10 s, not the boot file's 30 s.
touch $D/crash1
wait "$DAEMON" || true
start 2
cat $D/err2
assert_contains $D/err2 "reusing the pinned kernel side"
assert_contains $D/err2 "restart: running from this boot's snapshot (generation gen-3)"
expect errno=1 "a revoked loader after a restart" "$L" prog kprobe
crash_and_time_the_lockdown 2
echo "live_config: PASS"
