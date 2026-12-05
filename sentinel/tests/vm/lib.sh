# Assert helpers for in-VM scenarios (source this file).
assert_contains() {
    grep -qF -- "$2" "$1" || { echo "ASSERT FAIL: '$2' not in $1"; cat "$1"; exit 1; }
}

# wait_attached ERRFILE [SECONDS]: wait until ebpf-loadtest has attached every
# program (its "load: attached" line), instead of a fixed sleep that a busy
# host outruns. Fails the scenario after SECONDS (default 60).
wait_attached() {
    _wa_n=$((${2:-60} * 5))
    _wa_i=0
    until grep -qF "load: attached, streaming events" "$1" 2>/dev/null; do
        _wa_i=$((_wa_i + 1))
        [ "$_wa_i" -le "$_wa_n" ] || { echo "ASSERT FAIL: the loader never attached"; cat "$1"; exit 1; }
        sleep 0.2
    done
}

# wait_ready ERRFILE [SECONDS]: wait until sentineld has printed its
# "sentineld: ready" line, instead of a fixed sleep that a busy host
# outruns. Fails the scenario after SECONDS (default 60).
wait_ready() {
    _wr_n=$((${2:-60} * 5))
    _wr_i=0
    until grep -qF "sentineld: ready" "$1" 2>/dev/null; do
        _wr_i=$((_wr_i + 1))
        [ "$_wr_i" -le "$_wr_n" ] || { echo "ASSERT FAIL: sentineld never became ready"; cat "$1"; exit 1; }
        sleep 0.2
    done
}
