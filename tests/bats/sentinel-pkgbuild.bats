#!/usr/bin/env bats
# packaging/aios-sentinel: sentineld is linked statically (S5 §1.1: nothing can
# preload code into it) and the PKGBUILD's check() refuses a dynamic one; the
# unit it installs puts the daemon under no seccomp filter (an exec under one
# earns no trust mark, so a restart would be refused) and in no mount
# namespace of its own (S5 §1.2: sentineld refuses to start outside PID 1's),
# in a slice of its own that shutdown.target does not stop (the daemon takes
# no signal from the manager).
# shellcheck disable=SC2016,SC1090

# The unit directives that make systemd install a seccomp filter in the
# service's processes (man 5 systemd.exec), and NoNewPrivileges=.
SECCOMP_KEYS='SystemCallFilter|SystemCallArchitectures|SystemCallErrorNumber|SystemCallLog'
SECCOMP_KEYS+='|MemoryDenyWriteExecute|RestrictNamespaces|LockPersonality|RestrictRealtime'
SECCOMP_KEYS+='|RestrictSUIDSGID|RestrictAddressFamilies|PrivateDevices|DynamicUser'
SECCOMP_KEYS+='|ProtectKernelTunables|ProtectKernelModules|ProtectKernelLogs|ProtectClock'
SECCOMP_KEYS+='|ProtectHostname|NoNewPrivileges'

# The unit directives that make systemd run the service in a mount namespace
# of its own (man 5 systemd.exec; PrivateNetwork= mounts a private sysfs since
# systemd 258).
NAMESPACE_KEYS='PrivateTmp|PrivateMounts|PrivateNetwork|NetworkNamespacePath|PrivateIPC'
NAMESPACE_KEYS+='|IPCNamespacePath|PrivateUsers|PrivatePIDs|PrivateBPF|ProtectSystem|ProtectHome'
NAMESPACE_KEYS+='|ProtectControlGroups|ProtectProc|ProcSubset|MountAPIVFS|BindLogSockets'
NAMESPACE_KEYS+='|ReadWritePaths|ReadOnlyPaths|InaccessiblePaths|ExecPaths|NoExecPaths'
NAMESPACE_KEYS+='|TemporaryFileSystem|BindPaths|BindReadOnlyPaths|RootDirectory|RootImage'
NAMESPACE_KEYS+='|RootEphemeral|MountImages|ExtensionImages|ExtensionDirectories'

# The unit directives that give the service a requirement on another unit, or
# make one stop it (man 5 systemd.unit; systemd.exec's implicit dependencies:
# WorkingDirectory= and the *Directory= settings add Requires= on the mounts
# their paths need). A stop of that unit reaches the service's: the shutdown
# stops var-log.mount, LogsDirectory= had given the unit Requires= on it, and
# the manager's signals to the daemon were refused at every reboot (S5 §4,
# gauntlet run 2). RootDirectory=/RootImage= are in NAMESPACE_KEYS.
STOP_KEYS='Requires|Requisite|BindsTo|PartOf|Conflicts|StopPropagatedFrom|RequiresMountsFor'
STOP_KEYS+='|WorkingDirectory|RuntimeDirectory|StateDirectory|CacheDirectory|LogsDirectory'
STOP_KEYS+='|ConfigurationDirectory'

setup() {
    ROOT=$(readlink -f "$BATS_TEST_DIRNAME/../..")
    PKGBUILD=$ROOT/packaging/aios-sentinel/PKGBUILD
    UNIT=$ROOT/packaging/aios-sentinel/aios-sentinel.service
    SLICE=$ROOT/packaging/aios-sentinel/aios_sentinel.slice
    SRCDIR=$BATS_TEST_TMPDIR/src
    BIN=$SRCDIR/target/x86_64-unknown-linux-gnu/release
    mkdir -p "$BIN"
}

# run_check: source the PKGBUILD as makepkg would and run its check().
run_check() {
    run bash -c 'error() { echo "ERROR: $*" >&2; }
        AIOS_SRC_ROOT=$1
        srcdir=$2
        source "$3"
        check' _ "$ROOT" "$SRCDIR" "$PKGBUILD"
}

# seccomp_lines UNIT: the lines that set one of SECCOMP_KEYS (a comment naming
# one is not a directive). grep: 0 found, 1 none, 2 unreadable.
seccomp_lines() {
    grep -En "^[[:space:]]*($SECCOMP_KEYS)[[:space:]]*=" "$1"
}

# namespace_lines UNIT: the same for NAMESPACE_KEYS.
namespace_lines() {
    grep -En "^[[:space:]]*($NAMESPACE_KEYS)[[:space:]]*=" "$1"
}

# stop_lines UNIT: the same for STOP_KEYS.
stop_lines() {
    grep -En "^[[:space:]]*($STOP_KEYS)[[:space:]]*=" "$1"
}

@test "build() links statically, for an explicit target" {
    grep -qF -- '-C target-feature=+crt-static' "$PKGBUILD"
    grep -qF -- '--target x86_64-unknown-linux-gnu' "$PKGBUILD"
}

@test "check() accepts a statically linked sentineld" {
    file -b /usr/bin/ldconfig | grep -Eq 'static(-pie|ally)? linked' || skip "no static binary on this host"
    cp /usr/bin/ldconfig "$BIN/sentineld"
    run_check
    [ "$status" -eq 0 ]
}

@test "check() refuses a dynamically linked sentineld" {
    cp /usr/bin/true "$BIN/sentineld"
    run_check
    [ "$status" -ne 0 ]
    [[ "$output" == *"not statically linked"* ]]
}

@test "check() refuses a missing sentineld" {
    run_check
    [ "$status" -ne 0 ]
    [[ "$output" == *"not statically linked"* ]]
}

@test "aios-sentinel.service sets no directive that installs a seccomp filter" {
    run seccomp_lines "$UNIT"
    [ "$status" -eq 1 ] || { echo "status $status: $output"; return 1; }
}

@test "the seccomp check finds a directive, not a comment that names one" {
    cp "$UNIT" "$BATS_TEST_TMPDIR/unit"
    printf '# SystemCallFilter=@system-service\n' >>"$BATS_TEST_TMPDIR/unit"
    run seccomp_lines "$BATS_TEST_TMPDIR/unit"
    [ "$status" -eq 1 ]
    printf '[Service]\n  MemoryDenyWriteExecute = yes\n' >>"$BATS_TEST_TMPDIR/unit"
    run seccomp_lines "$BATS_TEST_TMPDIR/unit"
    [ "$status" -eq 0 ]
    [[ "$output" == *"MemoryDenyWriteExecute = yes"* ]]
}

@test "aios-sentinel.service runs the daemon in no mount namespace of its own" {
    run namespace_lines "$UNIT"
    [ "$status" -eq 1 ] || { echo "status $status: $output"; return 1; }
}

@test "the namespace check finds a directive, not a comment that names one" {
    cp "$UNIT" "$BATS_TEST_TMPDIR/unit"
    printf '# ProtectSystem=strict\n' >>"$BATS_TEST_TMPDIR/unit"
    run namespace_lines "$BATS_TEST_TMPDIR/unit"
    [ "$status" -eq 1 ]
    printf '[Service]\n  PrivateTmp = yes\n' >>"$BATS_TEST_TMPDIR/unit"
    run namespace_lines "$BATS_TEST_TMPDIR/unit"
    [ "$status" -eq 0 ]
    [[ "$output" == *"PrivateTmp = yes"* ]]
}

@test "aios-sentinel.service takes no stop from another unit's" {
    run stop_lines "$UNIT"
    [ "$status" -eq 1 ] || { echo "status $status: $output"; return 1; }
}

@test "the stop check finds a directive, not a comment that names one" {
    cp "$UNIT" "$BATS_TEST_TMPDIR/unit"
    printf '# LogsDirectory=aios/sentinel\n' >>"$BATS_TEST_TMPDIR/unit"
    run stop_lines "$BATS_TEST_TMPDIR/unit"
    [ "$status" -eq 1 ]
    printf '[Service]\n  StateDirectory = aios\n' >>"$BATS_TEST_TMPDIR/unit"
    run stop_lines "$BATS_TEST_TMPDIR/unit"
    [ "$status" -eq 0 ]
    [[ "$output" == *"StateDirectory = aios"* ]]
}

@test "aios-sentinel.service runs in its own slice, is not isolated away and gives up a stop quickly" {
    grep -Eqx 'Slice=aios_sentinel.slice' "$UNIT"
    grep -Eqx 'IgnoreOnIsolate=yes' "$UNIT"
    grep -Eqx 'TimeoutStopSec=5s' "$UNIT"
    grep -Eqx 'OOMScoreAdjust=-1000' "$UNIT"
}

@test "aios-sentinel.service is started again however often it dies" {
    # By default systemd gives up after five deaths in ten seconds, and the
    # kernel side stays locked down until a reboot. The setting counts only in
    # [Unit]: systemd ignores it in [Service].
    grep -Eqx 'Restart=always' "$UNIT"
    sed -n '/^\[Unit\]$/,/^\[Service\]$/p' "$UNIT" | grep -Eqx 'StartLimitIntervalSec=0'
}

@test "aios-sentinel.service starts after the ld.so.cache rebuild it would refuse" {
    grep -Eq '^After=.*\bldconfig\.service\b' "$UNIT"
}

@test "the daemon's slice sits directly under the root slice" {
    # systemd reads every dash of a slice name as a level of the tree: a
    # dash would make implicit parent slices, with default dependencies
    # (stopped at shutdown) and limits of their own the guard cannot see.
    slice=$(sed -n 's/^Slice=//p' "$UNIT")
    [ "$slice" = "$(basename "$SLICE")" ]
    [[ "$slice" != *-* ]] || { echo "dash in $slice"; return 1; }
}

@test "the daemon's slice is not stopped at shutdown" {
    grep -Eqx 'DefaultDependencies=no' "$SLICE"
    grep -Eqx 'IgnoreOnIsolate=yes' "$SLICE"
    run grep -En '^[[:space:]]*(Conflicts|Before|StopWhenUnneeded)[[:space:]]*=' "$SLICE"
    [ "$status" -eq 1 ] || { echo "status $status: $output"; return 1; }
}

@test "the daemon's slice comes first when the processor is busy" {
    # Another user's busy programs made a freeze wait until its time was over.
    [ "$(sed -n '/^\[Slice\]$/,$ s/^CPUWeight=//p' "$SLICE")" = 10000 ]
}

@test "the daemon's slice refuses a manual stop, as its unit does" {
    # S5 §4.0: a stop of the slice reached the unit as a dependency; the
    # manager's signals are refused, so the unit ended failed with the
    # daemon running on unsupervised.
    grep -Eqx 'RefuseManualStop=yes' "$SLICE"
    grep -Eqx 'RefuseManualStop=yes' "$UNIT"
}

@test "package() installs the daemon's slice next to its unit" {
    grep -Fq 'packaging/aios-sentinel/aios_sentinel.slice' "$PKGBUILD"
    grep -Fq '/usr/lib/systemd/system/aios_sentinel.slice' "$PKGBUILD"
}

# Code scanning alert #110: until sentineld runs with its LSM programs attached, no user but
# root logs in. tmpfiles shuts the gate at boot, pam_access reads it, sentineld opens it.
@test "the login gate is shut at boot, read by pam_access and opened by the daemon" {
    TMPF=$ROOT/packaging/aios-sentinel/aios-sentinel-access.tmpfiles
    grep -qx 'f /run/aios/sentinel-access.conf 0644 root root - -:ALL EXCEPT root:ALL\\n' "$TMPF"
    grep -Fq '/usr/lib/tmpfiles.d/aios-sentinel-access.conf' "$PKGBUILD"
    grep -Fq 'ln -s /run/aios/sentinel-access.conf "$pkgdir/etc/security/access.d/aios-sentinel.conf"' "$PKGBUILD"
    grep -Eq '^ExecStart=/usr/bin/sentineld .*--login-gate /run/aios/sentinel-access.conf( |$)' "$UNIT"
}

@test "prepare() fetches the eBPF crate from its own directory, where its build-std config is read" {
    FAKES=$BATS_TEST_TMPDIR/bin
    LOG=$BATS_TEST_TMPDIR/cargo.log
    mkdir -p "$FAKES"
    printf '#!/bin/sh\necho "$PWD $*" >>"%s"\n' "$LOG" >"$FAKES/cargo"
    chmod +x "$FAKES/cargo"
    run bash -c 'error() { echo "ERROR: $*" >&2; }
        PATH=$1:$PATH
        AIOS_SRC_ROOT=$2
        source "$3"
        prepare' _ "$FAKES" "$ROOT" "$PKGBUILD"
    [ "$status" -eq 0 ] || { echo "$output"; return 1; }
    grep -qx "$ROOT/sentinel fetch --locked" "$LOG"
    grep -qx "$ROOT/sentinel/crates/sentinel-ebpf fetch --locked" "$LOG"
}
