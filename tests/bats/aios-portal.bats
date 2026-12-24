#!/usr/bin/env bats
# base/aios-portal.sh: the exception that lets a network with a login page answer lookups,
# against fake ip, nmcli, resolvectl and systemd (spec §5.5, code scanning alert #116).

setup() {
    SCRIPT="$BATS_TEST_DIRNAME/../../base/aios-portal.sh"
    FAKES=$BATS_TEST_TMPDIR/bin
    export CALLS=$BATS_TEST_TMPDIR/calls FAILS=$BATS_TEST_TMPDIR/fails
    mkdir -p "$FAKES"
    : >"$CALLS"
    : >"$FAILS"
    for f in resolvectl systemctl systemd-run; do
        ln -s "$(readlink -f "$BATS_TEST_DIRNAME/fakes/record")" "$FAKES/$f"
    done
    fake id 'echo 0'
    fake ip 'echo "default via 10.0.2.2 dev wlan0 proto dhcp src 10.0.2.15 metric 600"'
    # shellcheck disable=SC2016 # for the fake to expand
    fake nmcli '[ "$*" = "-g IP4.DNS device show wlan0" ] && echo 10.0.2.3'
    # shellcheck disable=SC2016
    fake date 'echo "at($*)"'
    PATH=$FAKES:$PATH
}

# fake NAME BODY: a command on PATH.
fake() {
    rm -f "$FAKES/$1"
    printf '#!/bin/sh\n%s\n' "$2" >"$FAKES/$1"
    chmod +x "$FAKES/$1"
}

# The undo, on both clocks: ten minutes, or that time of day should the machine sleep.
UNDO='systemd-run --quiet --collect --unit=aios-portal --service-type=oneshot --on-active=600s --on-calendar=at(-u -d +600 seconds +%F %T UTC) --timer-property=AccuracySec=1s resolvectl revert'

# opened: what was called from the undo on.
opened() {
    sed -n '/^systemd-run/,$p' "$CALLS"
}

@test "the network's own server answers, and the undo is there before the exception" {
    run sh "$SCRIPT"

    [ "$status" -eq 0 ] || { echo "$output"; return 1; }
    diff <(opened) - <<END
$UNDO wlan0
resolvectl dns wlan0 10.0.2.3
resolvectl domain wlan0 ~.
resolvectl dnsovertls wlan0 no
resolvectl dnssec wlan0 no
END
    [[ $output == *"10.0.2.3"*"unencrypted"*"run0 aios-portal off"* ]]
}

@test "every server the network names is used, on the link that was asked for" {
    fake ip 'exit 1'
    # shellcheck disable=SC2016
    fake nmcli '[ "$*" = "-g IP4.DNS device show eth7" ] && echo "10.0.2.3 | 10.0.2.4"'
    run sh "$SCRIPT" eth7

    [ "$status" -eq 0 ] || { echo "$output"; return 1; }
    grep -qxF "resolvectl dns eth7 10.0.2.3 10.0.2.4" "$CALLS"
    grep -qxF "$UNDO eth7" "$CALLS"
}

@test "an exception that is still there ends before the next begins" {
    run sh "$SCRIPT"

    [ "$status" -eq 0 ]
    [ "$(sed -n '1,/^systemd-run/p' "$CALLS" | grep -v ^systemd-run)" = \
        "$(printf '%s\n' "systemctl start aios-portal.service" "systemctl stop aios-portal.timer")" ]
}

@test "without its undo nothing is opened" {
    echo "$UNDO wlan0" >"$FAILS"
    run sh "$SCRIPT"

    [ "$status" -ne 0 ]
    [ "$(opened)" = "$UNDO wlan0" ]
}

@test "an exception that fails halfway is undone" {
    echo "resolvectl dnsovertls wlan0 no" >"$FAILS"
    run sh "$SCRIPT"

    [ "$status" -ne 0 ]
    [ "$(tail -n 2 "$CALLS")" = \
        "$(printf '%s\n' "systemctl start aios-portal.service" "systemctl stop aios-portal.timer")" ]
    [[ $output != *"off"* ]]
}

@test "no network, or none that names a server: nothing is opened" {
    fake ip ':'
    run sh "$SCRIPT"
    [ "$status" -ne 0 ]
    [[ $output == *"no default route"* ]]

    fake ip 'echo "default via 10.0.2.2 dev wlan0"'
    fake nmcli ':'
    run sh "$SCRIPT"
    [ "$status" -ne 0 ]
    [[ $output == *"names no DNS server"* ]]
    [ ! -s "$CALLS" ]
}

@test "off ends it at once" {
    run sh "$SCRIPT" off

    [ "$status" -eq 0 ]
    [ "$(cat "$CALLS")" = \
        "$(printf '%s\n' "systemctl start aios-portal.service" "systemctl stop aios-portal.timer")" ]

    echo "systemctl start aios-portal.service" >"$FAILS"
    run sh "$SCRIPT" off
    [ "$status" -ne 0 ]
    [[ $output == *"nothing to end"* ]]
}

@test "a user is told to use run0, and nothing is called" {
    fake id 'echo 1000'
    for args in "" off; do
        # shellcheck disable=SC2086 # none, or one
        run sh "$SCRIPT" $args
        [ "$status" -ne 0 ]
        [[ $output == *"run0 aios-portal"* ]]
    done
    [ ! -s "$CALLS" ]
}

@test "what is no link gets the usage, and nothing is called" {
    for args in --help "wlan0 eth0" "off now" "a b c d e f g h i j"; do
        # shellcheck disable=SC2086 # one or more
        run sh "$SCRIPT" $args
        [ "$status" -ne 0 ]
        [[ $output == *"usage: run0 aios-portal [LINK | off]"* ]]
    done
    [ ! -s "$CALLS" ]
}
