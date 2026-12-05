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

# critical_counts FILE: "rule count" for every rule that raised a critical
# alert, sorted by rule, one per line. FILE is `sentinel alerts --json`
# output (a JSON array) or a store's alerts.jsonl (one object per line).
critical_counts() {
    python3 - "$1" <<'PY'
import collections
import json
import sys

text = open(sys.argv[1]).read().strip()
if text.startswith("["):
    alerts = json.loads(text)
else:
    alerts = [json.loads(line) for line in text.splitlines() if line.strip()]
c = collections.Counter(a["rule"] for a in alerts if a.get("severity") == "critical")
for rule in sorted(c):
    print(rule, c[rule])
PY
}

# expect_criticals FILE ["rule n"]...: the critical alerts in FILE are
# exactly these, by rule and count (none when no pair is given).
expect_criticals() {
    _ec_f=$1
    shift
    _ec_want=$(printf '%s\n' "$@" | LC_ALL=C sort)
    _ec_got=$(critical_counts "$_ec_f")
    [ "$_ec_got" = "$_ec_want" ] || {
        echo "ASSERT FAIL: the critical alerts in $_ec_f are:"
        echo "$_ec_got"
        echo "want:"
        echo "$_ec_want"
        exit 1
    }
    echo "critical alerts: $(echo "$_ec_got" | tr '\n' ' ')"
}
