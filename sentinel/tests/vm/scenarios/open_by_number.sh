#!/bin/sh
# Runs inside the VM as root. Code scanning alert #105: the open hook
# classed a device by the name it was opened under (an ALSA node ending in
# "c" was a microphone, "uinput*" uinput), so root's mknod of an alias with
# an innocent name opened the device unclassed. The daemon now reads the
# kernel's own names in sysfs into DEV_CLASSES, by device number, at start
# and on every 500 ms tick that finds a change.
#   - snd-dummy, loaded after the daemon started (the tick's rescan): an
#     alias "/tmp/innocent" of its capture PCM raises mic-open; an alias
#     "/tmp/fakec" (a name ending in c) of its control node raises nothing;
#   - an alias "/tmp/plain" of uinput (10:223) raises uinput-open.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf

D=/tmp/obn
CLI="./target/debug/sentinel --socket $D/sock"
mkdir -p $D/rules $D/alerts
cat >$D/rules/obn.toml <<'TOML'
[[rule]]
id       = "mic-open"
desc     = "a microphone was opened"
on       = "open"
severity = "low"
action   = "alert"
match    = { device = "mic" }

[[rule]]
id       = "uinput-open"
desc     = "uinput was opened"
on       = "open"
severity = "low"
action   = "alert"
match    = { device = "uinput" }
TOML
./target/debug/sentineld --config /nonexistent/sentinel.toml --rules $D/rules \
    --alerts $D/alerts --socket $D/sock --state $D/state >$D/out 2>$D/err &
wait_ready $D/err

# A sound card the daemon did not see at start.
modprobe snd-dummy
modprobe uinput 2>/dev/null || true
cap=$(cat /sys/class/sound/pcmC*D*c/dev | head -n1)
ctl=$(cat /sys/class/sound/controlC*/dev | head -n1)
uin=$(cat /sys/class/misc/uinput/dev)
echo "capture $cap, control $ctl, uinput $uin"
[ "$uin" = "10:223" ] || { echo "ASSERT FAIL: uinput is $uin"; exit 1; }
sleep 2 # four ticks: DEV_CLASSES has the card

mknod /tmp/innocent c "${cap%:*}" "${cap#*:}"
mknod /tmp/fakec c "${ctl%:*}" "${ctl#*:}"
mknod /tmp/plain c 10 223
# file_open fires before the driver's open, whatever the driver says.
for n in innocent fakec plain; do
    python3 -c 'import os, sys
try:
    os.close(os.open(sys.argv[1], os.O_RDONLY | os.O_NONBLOCK))
except OSError:
    pass' /tmp/$n
done

sleep 1 # the drain
timeout 20 $CLI alerts --json >$D/alerts.json
count() { grep -c "\"rule\": \"$1\"" $D/alerts.json || true; }
[ "$(count mic-open)" -eq 1 ] || {
    echo "ASSERT FAIL: $(count mic-open) mic-open alerts, want 1 (the alias of the capture PCM)"
    cat $D/alerts.json; exit 1; }
grep -q '/tmp/innocent' $D/alerts.json || {
    echo "ASSERT FAIL: the mic-open alert does not name /tmp/innocent"; cat $D/alerts.json; exit 1; }
[ "$(count uinput-open)" -eq 1 ] || {
    echo "ASSERT FAIL: $(count uinput-open) uinput-open alerts, want 1"; cat $D/alerts.json; exit 1; }
echo "mic-open: 1 (/tmp/innocent), none for /tmp/fakec; uinput-open: 1 (/tmp/plain)"
expect_criticals $D/alerts.json
echo "open_by_number: PASS"
