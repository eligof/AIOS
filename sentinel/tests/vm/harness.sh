#!/usr/bin/env bash
# Usage: harness.sh <scenario>   (scenario = tests/vm/scenarios/<scenario>.sh)
# VM_KERNEL is the kernel it runs on, this computer's unless set: the version of
# an installed one, or the path of a vmlinuz among its modules
# (DIR/usr/lib/modules/VERSION/vmlinuz, after `depmod -b DIR/usr VERSION`).
set -euo pipefail
SCEN="${1:?scenario}"
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH:$ROOT/build/hosttools/root/usr/bin"
( cd "$ROOT/sentinel" && cargo build -p ebpf-loadtest -p sentineld -p sentinel )
# sentineld linked statically, as packaging/aios-sentinel ships it (S5 §1.1),
# for the scenarios that run the trusted daemon (restart_trusted). --target
# keeps +crt-static off build scripts and proc macros.
( cd "$ROOT/sentinel" && RUSTFLAGS="-C target-feature=+crt-static" \
    cargo build --target x86_64-unknown-linux-gnu -p sentineld )
cd "$ROOT"
# virtme-ng shares the host fs at identical absolute paths; the scenario runs as root.
uvx --from virtme-ng==1.42 vng --run "${VM_KERNEL:-$(uname -r)}" --user root \
    --exec "uname -r && sh $ROOT/sentinel/tests/vm/scenarios/${SCEN}.sh"
