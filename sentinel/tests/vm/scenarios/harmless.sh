#!/bin/sh
# Runs inside the VM as root. Spec 2026-12-23 §4.6: every harmless cause a
# guide gives is done here, with the real program, against the real daemon and
# the default pack; it must raise the alert it explains, and `sentinel explain`
# must name the cause. A line `CASE name rule` starts a case; a unit test of
# guide.rs looks for it. A program this host lacks skips its case, out loud.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SENTINEL=$(cd "$HERE/../../.." && pwd)
# shellcheck disable=SC1091
. "$SENTINEL/tests/vm/lib.sh"
cd "$SENTINEL"

grep -q " /sys/fs/bpf " /proc/mounts || mount -t bpf bpffs /sys/fs/bpf
ip link set lo up

D=/tmp/hl
H=$D/home
SOCK=$D/sock
mkdir -p $D/alerts $H/run
chown -R 1000:1000 $H
chmod 755 $D
chmod 700 $H/run
# Devices to record from, and a second folder exec-tmp watches.
modprobe snd-dummy 2>/dev/null || true
modprobe vivid 2>/dev/null || true
mountpoint -q /var/tmp || mount -t tmpfs -o mode=1777 hl-vartmp /var/tmp
sleep 1
chmod a+rw /dev/video0 /dev/snd/* 2>/dev/null || true

./target/debug/sentineld --config /nonexistent/sentinel.toml \
    --rules "$SENTINEL/../manifest/sentinel/rules" \
    --alerts $D/alerts --socket $SOCK --state $D/state >$D/out 2>$D/err &
wait_ready $D/err

SKIPPED=
alerts() { timeout 20 ./target/debug/sentinel --socket $SOCK alerts --json >$D/a.json; }
# user COMMAND: as the first user, with a home of its own.
user() {
    timeout 60 setpriv --reuid=1000 --regid=1000 --init-groups --reset-env \
        env HOME=$H XDG_RUNTIME_DIR=$H/run PATH=/usr/bin TERM=dumb sh -c "$1" >$D/log 2>&1 || true
}
# CASE NAME RULE: what follows is the everyday thing NAME, which raises RULE.
CASE() {
    NAME=$1 RULE=$2
    alerts
    SEEN=$(python3 -c "import json; print(len(json.load(open('$D/a.json'))))")
}
have() { # have FILE: skip the case without it
    [ -e "$1" ] || { echo "SKIP $NAME: no $1"; SKIPPED="$SKIPPED $NAME"; return 1; }
}
# seen EXE CAUSE: RULE was raised about a program whose path matches EXE ("" for
# none), and its explanation gives this very cause.
seen() {
    i=0
    until alerts && ID=$(python3 - $D/a.json "$SEEN" "$RULE" "$1" <<'PY'
import fnmatch, json, sys
path, seen, rule, exe = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
for a in json.load(open(path))[seen:]:
    if a["rule"] == rule and fnmatch.fnmatch((a.get("process") or {}).get("exe", ""), exe):
        print(a["id"])
        break
else:
    sys.exit(1)
PY
    ); do
        i=$((i + 1))
        [ "$i" -le 40 ] || {
            echo "ASSERT FAIL: $NAME raised no $RULE about '$1'"; cat $D/log; cat $D/a.json; exit 1; }
        sleep 0.3
    done
    ./target/debug/sentinel --socket $SOCK explain "$ID" >$D/explained
    # The page breaks its lines: compare it as one.
    tr -s ' \n' '  ' <$D/explained >$D/flat
    assert_contains $D/flat "Harmless if $2"
    echo "$NAME: $RULE, explained"
}

CASE build_in_tmp exec-tmp
if have /usr/bin/gcc; then
    user "cd $H && printf 'int main(void) { return 0; }' >a.c && gcc a.c -o a && ./a"
    seen '*a' "you just built it"
fi

CASE git_hook_in_tmp exec-tmp
if have /usr/bin/git; then
    user "git init -q $H/r && cd $H/r && printf '#!/bin/sh\nexit 0\n' >.git/hooks/pre-commit &&
        chmod +x .git/hooks/pre-commit &&
        git -c user.name=x -c user.email=x commit -q --allow-empty -m x"
    seen '*.git/hooks/pre-commit' "git ran a hook"
fi

# Before the next case: closing a frozen shell's connections loads the same
# parts of the kernel, and ss would have nothing to ask for.
CASE lists_connections module-autoload-user
user "ss -tulpn"
seen /usr/bin/ss "you used a tool that needs that part of the kernel"

CASE shell_script_on_a_port reverse-shell
if have /usr/bin/systemd-socket-activate; then
    user "systemd-socket-activate --accept --inetd -l 127.0.0.1:9001 /usr/bin/bash -c 'echo hello' &
        sleep 1; curl -s -m 3 telnet://127.0.0.1:9001 </dev/null"
    seen /usr/bin/bash "you set up a script of your own"
fi

# A tab crashes (the signal a bug would end in), and the reporter reads it.
CASE browser_crash_reporter ptrace-other
if have /opt/brave-bin/chrome_crashpad_handler; then
    user "timeout 30 brave --headless --disable-gpu --user-data-dir=$H/b \\
            --remote-debugging-port=0 about:blank &
        i=0; until pkill -SEGV -u 1000 -f '[t]ype=renderer' || [ \$i -ge 20 ]; do
            sleep 1; i=\$((i + 1)); done
        sleep 4; pkill -u 1000 -x brave"
    seen /opt/brave-bin/chrome_crashpad_handler "a browser or one of its tabs crashed"
fi

CASE takes_a_picture camera-open
if have /usr/bin/ffmpeg && have /dev/video0; then
    user "ffmpeg -loglevel error -f v4l2 -i /dev/video0 -frames:v 1 -y $H/a.png"
    seen /usr/bin/ffmpeg "you use a program that shows or records video"
fi

CASE records_sound mic-open
if have /usr/bin/arecord && have /dev/snd/pcmC0D0c; then
    user "arecord -D hw:0 -d 1 $H/a.wav"
    seen /usr/bin/aplay "you use a program that records sound"
fi

CASE web_server user-listener
user "timeout 5 python3 -m http.server 8000"
seen '/usr/bin/python3*' "you started a server yourself"

CASE polls_on_a_timer beacon
user "i=0; while [ \$i -lt 8 ]; do curl -s -m 1 http://10.0.2.99/feed; sleep 2; i=\$((i + 1)); done"
seen /usr/bin/curl "a script or program of yours checks something"

CASE probes_bpf_features bpf-probe-refused
if have /usr/bin/bpftool; then
    bpftool feature probe kernel >/dev/null 2>&1 || true
    seen /usr/bin/bpftool "a system tool looks at what the kernel can do"
fi

# The same tool also tries what only Sentinel may do, and means no harm.
CASE inspects_the_kernel self-guard
if have /usr/bin/bpftool; then
    bpftool feature probe kernel >/dev/null 2>&1 || true
    seen /usr/bin/bpftool "you ran a tool that looks into the kernel"
fi

CASE unmounts_a_watched_folder exe-on-root-gone
while umount /var/tmp 2>/dev/null; do :; done
seen '' "the folder was unmounted"

if [ -n "$SKIPPED" ]; then
    echo "harmless: PASS, but not checked on this host:$SKIPPED"
else
    echo "harmless: PASS"
fi
