#!/bin/sh
# Runs inside the VM as root. S5 §3.2: one exec-commit event per exec, read
# in the kernel at sched_process_exec, carries argv and an environment
# window clamped to its end; user exec rules run on it.
#   1. A /usr/bin/true that has exited before the daemon reads its record is
#      named with its argv (the old code read /proc at drain time).
#   2. LD_PRELOAD and LD_AUDIT, each the only entry of its environment
#      (env -i: the Critic's short environment), raise ld-preload; a library
#      under /usr, and LD_LIBRARY_PATH alone, do not (S5 §3.2's narrowing).
#   2b. Code scanning alert #99: the same preload under /usr, from a mount
#      namespace of its own or a chroot, raises ld-preload.
#   3. Code scanning alert #85: an LD_PRELOAD after 5000 bytes of padding
#      still raises ld-preload (the kernel walks the whole environment for
#      its LD_* entries), and one hidden among more LD_* entries than the
#      window keeps fails closed: env_truncated, and env_ld.
#   4. Review F3: a commit's executable is resolved in the process's
#      context, never the daemon's. A fexecve'd bash (the kernel names it
#      /dev/fd/N) with stdio on TCP is /usr/bin/bash while it runs, and
#      matches a reverse-shell-shaped rule; an exec of /proc/self/exe names
#      the binary it re-runs. (Followed in the daemon, they named its own
#      fd and its own binary.) A kernel hit is resolved the same way: a
#      denied fexecve from /dev/shm is named /dev/shm/... or, the process
#      gone, kept as /dev/fd/N and marked -- never the daemon's fd N.
#   4b. Code scanning alert #87: a bash on an EROFS image (as AIOS's /usr),
#      bind-mounted under another name in a mount namespace of its own and
#      run with stdio on TCP, is named by its own path here, found by its
#      file handle, and matches the rule written for that path.
#   5. A storm of commits with no daemon running fills COMMITS: the commits
#      are dropped and counted, and every kernel-rule refusal made meanwhile
#      is still on EVENTS for the restarted daemon.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/ecm
CLI=./target/debug/sentinel
mkdir -p $D/rules $D/alerts
cat >$D/rules/ecm.toml <<'TOML'
[[rule]]
id       = "ld-preload"
desc     = "LD_PRELOAD or LD_AUDIT loading a library from outside /usr"
on       = "exec"
severity = "medium"
action   = "alert"
match    = { env_ld = true }

[[rule]]
id       = "commit-marker"
desc     = "a marked /usr/bin/true"
on       = "exec"
severity = "low"
action   = "alert"
match    = { exe = ["/usr/bin/true"], argv = ["*ecm-*"] }

[[rule]]
id       = "ecm-revshell"
desc     = "bash with stdio on a socket (reverse-shell's shape)"
on       = "exec"
severity = "low"
action   = "alert"
match    = { exe = ["/usr/bin/bash"], stdio_socket = true }

[[rule]]
id       = "ecm-alias"
desc     = "the bash on the EROFS image, with stdio on a socket"
on       = "exec"
severity = "low"
action   = "alert"
match    = { exe = ["/tmp/ecm/ro/bash"], stdio_socket = true }

[[rule]]
id       = "ecm-self"
desc     = "the self-exec, by the binary it re-runs"
on       = "exec"
severity = "low"
action   = "alert"
match    = { exe = ["/tmp/ecm/ecm-self"], argv = ["exec_chain 0"] }

[[rule]]
id       = "deny-shm"
desc     = "no exec from /dev/shm"
on       = "exec"
severity = "low"
action   = "deny"
match    = { exe_on = ["/dev/shm"] }
TOML
printf 'lockdown_after = "30s"\n' >$D/sentinel.toml
CC=$(command -v cc || command -v clang)
"$CC" -O2 -o $D/exec_chain tests/vm/payloads/exec_chain.c
"$CC" -O2 -o $D/stdio_exec tests/vm/payloads/stdio_exec.c
# exec_chain 1 under another name: it execs /proc/self/exe once.
cp $D/exec_chain $D/ecm-self
cp /bin/true /dev/shm/ecm-t
cp /bin/true /dev/shm/ecm-fd
mkdir -p $D/ro-src $D/ro
cp /usr/bin/bash $D/ro-src/bash
# The VM's PATH lacks the build host's tools (make tools fetches erofs-utils).
MKFS_EROFS=$(command -v mkfs.erofs || echo "$SENTINEL/../build/hosttools/root/usr/bin/mkfs.erofs")
"$MKFS_EROFS" $D/ro.img $D/ro-src >/dev/null
modprobe loop 2>/dev/null || true
mount -t erofs -o loop,ro $D/ro.img $D/ro

start() {
    ./target/debug/sentineld --no-selfguard --config $D/sentinel.toml --rules $D/rules \
        --alerts $D/alerts --socket $D/sock --state $D/state >$D/out 2>$D/err &
    DAEMON=$!
    wait_ready $D/err
}
# event RULE MARKER KEY: the event field KEY of the newest RULE alert whose
# argv holds MARKER, as JSON ("none" when there is no such alert).
event() {
    timeout 20 $CLI --socket $D/sock alerts --json >$D/a.json 2>&1 || {
        echo "ASSERT FAIL: alerts failed"; cat $D/a.json; exit 1; }
    python3 - "$1" "$2" "$3" $D/a.json <<'PY'
import json, sys
rule, marker, key, path = sys.argv[1:5]
hits = [a for a in json.load(open(path))
        if a["rule"] == rule and marker in a["event"].get("argv", "")]
print(json.dumps(hits[-1]["event"].get(key)) if hits else "none")
PY
}
# proc_exe RULE MARKER: the alert's process exe, as event() reads a field.
proc_exe() {
    timeout 20 $CLI --socket $D/sock alerts --json >$D/a.json 2>&1 || {
        echo "ASSERT FAIL: alerts failed"; cat $D/a.json; exit 1; }
    python3 - "$1" "$2" $D/a.json <<'PY'
import json, sys
rule, marker, path = sys.argv[1:4]
hits = [a for a in json.load(open(path))
        if a["rule"] == rule and marker in a["event"].get("argv", "")]
print(json.dumps((hits[-1].get("process") or {}).get("exe")) if hits else "none")
PY
}
expect() { # expect WANT DESC GOT
    [ "$3" = "$1" ] || { echo "ASSERT FAIL: $2: got $3, want $1"; cat $D/a.json; exit 1; }
    echo "$2: $3"
}
# settle MARKER: wait until the commit-marker alert for MARKER is in.
settle() {
    i=0
    until [ "$(event commit-marker "$1" argv)" != none ]; do
        i=$((i + 1))
        [ "$i" -le 50 ] || { echo "ASSERT FAIL: no commit-marker alert for $1"; cat $D/a.json; exit 1; }
        sleep 0.2
    done
}

start
# 1.
/usr/bin/true ecm-argv-1
settle ecm-argv-1
expect '"/usr/bin/true ecm-argv-1"' "argv of an exited /usr/bin/true" "$(event commit-marker ecm-argv-1 argv)"

# 2. (Each ends with a marker exec, so the drain has passed it.)
env -i LD_PRELOAD=/nonexistent/ecm.so /usr/bin/true ecm-preload 2>/dev/null
env -i LD_AUDIT=/nonexistent/ecm.so /usr/bin/true ecm-audit 2>/dev/null
env -i LD_PRELOAD=/usr/lib/libc.so.6 /usr/bin/true ecm-usr 2>/dev/null
env -i LD_LIBRARY_PATH=/tmp /usr/bin/true ecm-llp
settle ecm-llp
expect true "LD_PRELOAD outside /usr raises ld-preload" "$(event ld-preload ecm-preload env_ld)"
expect true "LD_AUDIT outside /usr raises ld-preload" "$(event ld-preload ecm-audit env_ld)"
expect none "a preload under /usr is quiet" "$(event ld-preload ecm-usr env_ld)"
expect none "LD_LIBRARY_PATH alone is quiet" "$(event ld-preload ecm-llp env_ld)"

# 2b. Code scanning alert #99: the same /usr preload from a process that
#     sees another file tree than PID 1's -- a mount namespace of its own,
#     where a bind mount can put anything at /usr/lib/libc.so.6, or a
#     chroot -- raises ld-preload.
unshare -m env -i LD_PRELOAD=/usr/lib/libc.so.6 /usr/bin/true ecm-ns 2>/dev/null
mkdir -p $D/root
mount --bind / $D/root
chroot $D/root /usr/bin/env -i LD_PRELOAD=/usr/lib/libc.so.6 /usr/bin/true ecm-chroot 2>/dev/null
umount $D/root
/usr/bin/true ecm-ns-end
settle ecm-ns-end
expect true "a /usr preload in a mount namespace of its own raises ld-preload" "$(event ld-preload ecm-ns env_ld)"
expect true "it names the foreign root" "$(event ld-preload ecm-ns foreign_root)"
expect true "so does one in a chroot" "$(event ld-preload ecm-chroot env_ld)"
expect false "the system's tree is no foreign root" "$(event commit-marker ecm-usr foreign_root)"

# 3. 5000 bytes of padding first, then nine LD_* entries.
PAD=$(head -c 5000 /dev/zero | tr '\0' A)
env -i "PAD=$PAD" LD_PRELOAD=/nonexistent/ecm.so /usr/bin/true ecm-padded 2>/dev/null
env -i LD_A=1 LD_B=1 LD_C=1 LD_D=1 LD_E=1 LD_F=1 LD_G=1 LD_H=1 \
    LD_PRELOAD=/nonexistent/ecm.so /usr/bin/true ecm-many 2>/dev/null
settle ecm-many
expect false "a padded environment is walked whole" "$(event commit-marker ecm-padded env_truncated)"
expect true "the LD_PRELOAD past the padding raises ld-preload" "$(event ld-preload ecm-padded env_ld)"
expect true "nine LD_ entries are env_truncated" "$(event commit-marker ecm-many env_truncated)"
expect true "and fail closed" "$(event ld-preload ecm-many env_ld)"

# 4. A fexecve'd bash, alive while the daemon reads its commit (a reverse
#    shell stays connected), and an exec of /proc/self/exe.
$D/stdio_exec tcp -f /usr/bin/bash -c 'sleep 3; :' ecm-fexec &
FEXEC=$!
$D/ecm-self 1
/usr/bin/true ecm-f3-done
settle ecm-f3-done
expect '"/usr/bin/bash"' "a fexecve'd bash with stdio on TCP" "$(proc_exe ecm-revshell ecm-fexec)"
expect false "its exe_unresolved" "$(event ecm-revshell ecm-fexec exe_unresolved)"
expect '"/tmp/ecm/ecm-self"' "an exec of /proc/self/exe" "$(proc_exe ecm-self 'exec_chain 0')"
wait "$FEXEC" || true
# 4b. Here, $D/alias is an empty file; in the namespace, the image's bash.
: >$D/alias
unshare -m --propagation private sh -c \
    "mount --bind $D/ro/bash $D/alias && exec $D/stdio_exec tcp $D/alias -c 'sleep 3; :' ecm-alias" &
ALIAS=$!
sleep 1
/usr/bin/true ecm-alias-done
settle ecm-alias-done
expect '"/tmp/ecm/ro/bash"' "a bind-mount alias is named by the image's own path" "$(proc_exe ecm-alias ecm-alias)"
expect false "its exe_unresolved" "$(event ecm-alias ecm-alias exe_unresolved)"
wait "$ALIAS" || true
# The kernel hit (deny-shm) of a fexecve from /dev/shm.
if $D/stdio_exec unix -f /dev/shm/ecm-fd 2>/dev/null; then
    echo "ASSERT FAIL: a fexecve from /dev/shm ran"; exit 1
fi
/usr/bin/true ecm-fd-done
settle ecm-fd-done
python3 - $D/a.json <<'PY' || { echo "ASSERT FAIL: the denied fexecve's alert"; cat $D/a.json; exit 1; }
import json, sys
hits = [a for a in json.load(open(sys.argv[1])) if a["rule"] == "deny-shm"]
a = hits[-1]
exe, unresolved = (a.get("process") or {}).get("exe"), a["event"].get("exe_unresolved")
print("denied fexecve from /dev/shm: process.exe %s, exe_unresolved %s" % (exe, unresolved))
ok = (exe == "/dev/shm/ecm-fd" and unresolved is False) or \
     (exe.startswith("/dev/fd/") and unresolved is True)
sys.exit(0 if a["outcome"] == "denied" and ok else 1)
PY

# 5. The storm, with no daemon: 5000 chained execs fill COMMITS; 50
#    refused execs from /dev/shm in the meantime put 50 records on EVENTS.
kill -9 "$DAEMON"
wait "$DAEMON" 2>/dev/null || true
$D/exec_chain 5000 &
CHAIN=$!
n=0
while [ "$n" -lt 50 ]; do
    /dev/shm/ecm-t 2>/dev/null && { echo "ASSERT FAIL: an exec from /dev/shm ran"; exit 1; }
    n=$((n + 1))
done
wait "$CHAIN"
echo "storm: 5000 chained execs, 50 refused execs from /dev/shm"
start
# The restart drains EVENTS, and its drop check (every ~4 s) reports COMMITS.
# refusals: the denied execs of /dev/shm/ecm-t. The killed daemon's rules
# judged them, which the restart does not know, so they are named
# previous-generation (S5 §1.6) -- critical, as a kernel denial is.
tally() {
    python3 - $D/a.json <<'PY'
import collections, json, sys
alerts = json.load(open(sys.argv[1]))
by_rule = collections.Counter(
    a["rule"] for a in alerts
    if a.get("outcome") == "denied"
    and (a.get("process") or {}).get("exe") == "/dev/shm/ecm-t")
rings = collections.Counter()
lost = collections.Counter()
for a in alerts:
    if a["rule"] == "sensor-overflow":
        ev = a.get("event") or {}
        rings[ev.get("ring")] += 1
        lost[ev.get("ring")] += ev.get("dropped", 0)
print("refusals", sum(by_rule.values()))
print("refusal_rules", " ".join(f"{r}={n}" for r, n in sorted(by_rule.items())) or "none")
print("overflow_commits", rings.get("commits", 0))
print("overflow_events", rings.get("events", 0))
print("commits_dropped", lost.get("commits", 0))
PY
}
i=0
while :; do
    timeout 20 $CLI --socket $D/sock alerts --json >$D/a.json 2>&1 || true
    tally >$D/tally 2>&1 || true
    d=$(sed -n 's/^refusals //p' $D/tally)
    c=$(sed -n 's/^overflow_commits //p' $D/tally)
    if [ "${d:-0}" -ge 50 ] && [ "${c:-0}" -ge 1 ]; then
        break
    fi
    i=$((i + 1))
    [ "$i" -le 100 ] || { echo "ASSERT FAIL: after the storm:"; cat $D/tally; exit 1; }
    sleep 0.2
done
cat $D/tally
[ "$d" -eq 50 ] || { echo "ASSERT FAIL: $d refusals recorded, want 50"; exit 1; }
[ "$(sed -n 's/^overflow_events //p' $D/tally)" -eq 0 ] || {
    echo "ASSERT FAIL: EVENTS overflowed during a commit storm"; exit 1; }
echo "after the storm: 50 refusals recorded, COMMITS overflowed, EVENTS did not"
# Both rings are touched now: the figure S5 §3.9 records (debug build).
echo "sentineld VmRSS after the storm: $(awk '/^VmRSS/ {print $2, $3}' /proc/$DAEMON/status)"
expect_criticals $D/a.json "previous-generation 50" "unclean-restart 1" "unguarded-start 2"
echo "exec_commit: PASS"
