#!/usr/bin/env bats
# installer/lib/{manifest,skeleton,secrets,usbguard,boot}.sh: what the installer writes to
# the target, and the root skeleton aios-base ships (spec §2, §4.1, §5.5, §6.2 steps 5, 6,
# 10-12, §9; verified boot spec 2026-12-18 §4.1).
# Literal $ in single quotes is test data; bats runs each test in a subshell.
# shellcheck disable=SC2016,SC2030,SC2031

bats_require_minimum_version 1.5.0

setup() {
    ROOT="$BATS_TEST_DIRNAME/../.."
    LIB="$ROOT/installer/lib"
    for f in common config manifest skeleton secrets usbguard boot; do
        # shellcheck source=/dev/null
        source "$LIB/$f.sh"
    done
    TEMPLATE="$ROOT/manifest/manifest.toml"
    BIN="$BATS_TEST_TMPDIR/bin"
    mkdir -p "$BIN"
    ln -s "$BATS_TEST_DIRNAME/fakes/installer" "$BIN/mkpasswd"
    PATH="$BIN:$PATH"
    export FAKE_SYS="$BATS_TEST_TMPDIR/sys" CALLS="$BATS_TEST_TMPDIR/calls"
    mkdir -p "$FAKE_SYS"
    : >"$CALLS"
    unset AIOS_INSTALL_DRYRUN
}

@test "EXTRA_CMDLINE becomes a TOML string-list body" {
    [ "$(toml_string_list "")" = "" ]
    [ "$(toml_string_list "console=ttyS0,115200")" = '"console=ttyS0,115200"' ]
    [ "$(toml_string_list "quiet  console=ttyS0,115200")" = '"quiet", "console=ttyS0,115200"' ]
}

@test "the default manifest is filled in exactly like the Rust default_manifest test" {
    run render_manifest aios-e2e tester UTC "console=ttyS0,115200" <"$TEMPLATE"

    [ "$status" -eq 0 ]
    expected=$(sed -e 's/@HOSTNAME@/aios-e2e/g' -e 's/@USERNAME@/tester/g' -e 's/@TIMEZONE@/UTC/g' \
        -e 's/@EXTRA_CMDLINE@/"console=ttyS0,115200"/g' "$TEMPLATE")
    [ "$output" = "$expected" ]
    [[ "$output" == *'hostname = "aios-e2e"'* ]]
    [[ "$output" == *'extra_cmdline = ["console=ttyS0,115200"]'* ]]
    [[ "$output" == *'[users.tester.home]'* ]]
    [[ ! "$output" =~ @[A-Z_]+@ ]]
}

@test "an empty EXTRA_CMDLINE renders an empty list, and the trailing newline is kept" {
    render_manifest h tester Asia/Jerusalem "" <"$TEMPLATE" >"$BATS_TEST_TMPDIR/m.toml"

    grep -q '^extra_cmdline = \[\] ' "$BATS_TEST_TMPDIR/m.toml"
    [ "$(tail -c 1 "$BATS_TEST_TMPDIR/m.toml" | od -An -c | tr -d ' ')" = '\n' ]
    [ "$(wc -l <"$BATS_TEST_TMPDIR/m.toml")" -eq "$(wc -l <"$TEMPLATE")" ]
}

@test "invalid values and unknown placeholders are refused" {
    run render_manifest NightCity tester UTC "" <"$TEMPLATE"
    [ "$status" -eq 1 ]
    run render_manifest h Tester UTC "" <"$TEMPLATE"
    [ "$status" -eq 1 ]
    run render_manifest h tester "../x" "" <"$TEMPLATE"
    [ "$status" -eq 1 ]
    run render_manifest h tester UTC "root=/dev/sda" <"$TEMPLATE"
    [ "$status" -eq 1 ]

    run render_manifest h tester UTC "" <<<'hostname = "@HOSTNAME@" # @ROOTPW@'
    [ "$status" -eq 1 ]
    [[ "$output" == *"unknown placeholder @ROOTPW@"* ]]
}

@test "after the rename, every home source the manifest names exists" {
    cp -r "$ROOT/manifest" "$BATS_TEST_TMPDIR/config"
    cfg="$BATS_TEST_TMPDIR/config"

    rename_home_template "$cfg" tester
    render_manifest h tester UTC "" <"$TEMPLATE" >"$cfg/manifest.toml"

    [ ! -e "$cfg/home/@USERNAME@" ]
    sources=$(sed -n 's/^"[^"]*" *= *"\(home\/[^"]*\)"$/\1/p' "$cfg/manifest.toml")
    [ "$(wc -l <<<"$sources")" -eq 24 ]
    while IFS= read -r src; do
        case $src in
            home/tester/*/) [ -d "$cfg/$src" ] || { echo "missing dir $src"; return 1; } ;;
            home/tester/*) [ -f "$cfg/$src" ] || { echo "missing file $src"; return 1; } ;;
            *) echo "source outside home/tester: $src"; return 1 ;;
        esac
    done <<<"$sources"
}

@test "make_skeleton builds the skeleton's directories, modes and links" {
    skel="$BATS_TEST_TMPDIR/skeleton"
    mkdir "$skel"

    make_skeleton "$skel"

    for d in usr etc persist home efi dev run var var/log var/lib var/cache; do
        [ "$(stat -c %a "$skel/$d")" = 755 ] || { echo "bad $d"; return 1; }
    done
    [ "$(stat -c %a "$skel/proc")" = 555 ]
    [ "$(stat -c %a "$skel/sys")" = 555 ]
    [ "$(stat -c %a "$skel/tmp")" = 1777 ]
    [ "$(stat -c %a "$skel/var/tmp")" = 1777 ]
    [ "$(stat -c %a "$skel/root")" = 750 ]
    [ "$(readlink "$skel/bin")" = usr/bin ]
    [ "$(readlink "$skel/sbin")" = usr/bin ]
    [ "$(readlink "$skel/lib")" = usr/lib ]
    [ "$(readlink "$skel/lib64")" = usr/lib ]
    [ "$(readlink "$skel/var/lib/pacman")" = ../../usr/lib/pacman ]
    [ "$(find "$skel" -mindepth 1 | wc -l)" -eq 21 ]
}

@test "the skeleton matches spec §2 word for word" {
    spec="$ROOT/docs/superpowers/specs/2026-11-03-base-iso-design.md"
    dirs=$(sed -n 's/^  - Top-level dirs: `\(.*\)`\.$/\1/p' "$spec" | tr ' ' '\n')
    links=$(grep -o '`[a-z0-9/][a-z0-9/]* → [a-z./][a-z./]*`' "$spec" | tr -d '`' | sed 's/ → / /' | sort)

    [ -n "$dirs" ]
    [ "$(skeleton_entries | awk '$1 == "dir" { print $3 }')" = "$dirs" ]
    [ "$(skeleton_entries | awk '$1 == "link" { print $3, $2 }' | sort)" = "$links" ]
}

@test "the password reaches mkpasswd on stdin and the yescrypt hash comes back" {
    run hash_password 'pa ss$;&|'

    [ "$status" -eq 0 ]
    [ "$output" = '$y$j9T$fakesalt$fakehashfakehashfakehashfakehashfake0' ]
    [ "$(cat "$CALLS")" = "mkpasswd -m yescrypt -s" ]
    [ "$(cat "$FAKE_SYS/mkpasswd.stdin")" = 'pa ss$;&|' ]
    [ "$(wc -l <"$FAKE_SYS/mkpasswd.stdin")" -eq 1 ]
}

@test "a failing mkpasswd or a hash that is not yescrypt is refused" {
    printf '#!/bin/sh\necho "\\$6\\$salt\\$sha512"\n' >"$BIN/mkpasswd.sha"
    chmod +x "$BIN/mkpasswd.sha"
    rm "$BIN/mkpasswd"
    ln -s "$BIN/mkpasswd.sha" "$BIN/mkpasswd"
    run hash_password x
    [ "$status" -eq 1 ]
    [[ "$output" == *"printed an unexpected hash"* ]]

    rm "$BIN/mkpasswd"
    ln -s /bin/false "$BIN/mkpasswd"
    run hash_password x
    [ "$status" -eq 1 ]
    [[ "$output" == *"mkpasswd -m yescrypt -s failed"* ]]
}

@test "USBGuard rules: present devices, then block new HID, then allow the rest" {
    policy='allow id 1d6b:0002 serial "0000:00:14.0" name "xHCI Host Controller" with-interface 09:00:00
allow id 046d:c52b serial "" name "USB Receiver" with-interface { 03:01:01 03:01:02 }'

    run usbguard_rules "$policy"

    [ "$status" -eq 0 ]
    [ "${#lines[@]}" -eq 8 ]
    [ "${lines[1]}" = 'allow id 1d6b:0002 serial "0000:00:14.0" name "xHCI Host Controller" with-interface 09:00:00' ]
    [ "${lines[2]}" = 'allow id 046d:c52b serial "" name "USB Receiver" with-interface { 03:01:01 03:01:02 }' ]
    [ "${lines[5]}" = "block with-interface one-of { 03:*:* }" ]
    [ "${lines[7]}" = "allow" ]
    [ "$(grep -vc '^#' <<<"$output")" -eq 4 ]
}

@test "USBGuard rules without present devices, and a policy that is not all allow rules" {
    run usbguard_rules ""
    [ "$status" -eq 0 ]
    [ "$(grep -v '^#' <<<"$output" | paste -sd'|')" = "block with-interface one-of { 03:*:* }|allow" ]

    run usbguard_rules 'block id 1234:5678'
    [ "$status" -eq 1 ]
    [[ "$output" == *"not an allow rule: block id 1234:5678"* ]]
}

@test "loader.conf matches aios_render::loader_conf" {
    rust=$(sed -n '/^pub fn loader_conf/,/^}/p' "$ROOT/aios-cli/crates/aios-render/src/simple.rs" |
        sed -n 's/^ *"\(.*\)"\.to_string()$/\1/p')

    [ -n "$rust" ]
    [ "$(loader_conf)" = "$(printf '%b' "$rust")" ]
}

@test "the PCR policy key is RSA 3072, else EC P-384, as this machine's TPM can load; never RSA 2048" {
    # Code scanning alerts #84 and #88: RSA 2048, all TPM 2.0 requires, is below CNSA 1.0's
    # 3072, and the TPM loads the key at every unlock. No TPM yet: RSA 3072, unasked.
    export AIOS_TPM_DEVICE="$BATS_TEST_TMPDIR/tpmrm0"
    ln -s "$BATS_TEST_DIRNAME/fakes/installer" "$BIN/tpm2_testparms"
    run --separate-stderr pcr_key_type
    [ "$status" -eq 0 ] && [ "$output" = rsa3072 ] && [ -z "$stderr" ]
    [ ! -s "$CALLS" ]

    : >"$AIOS_TPM_DEVICE"
    printf '%s\n' rsa3072 ecc384 >"$FAKE_SYS/tpm2-algs"
    run --separate-stderr pcr_key_type
    [ "$status" -eq 0 ] && [ "$output" = rsa3072 ] && [ -z "$stderr" ]
    [ "$(cat "$CALLS")" = "tpm2_testparms -T device:$AIOS_TPM_DEVICE rsa3072" ]

    : >"$CALLS"
    echo ecc384 >"$FAKE_SYS/tpm2-algs"
    run --separate-stderr pcr_key_type
    [ "$status" -eq 0 ] && [ "$output" = ecc384 ]
    [ "$stderr" = "aios-install: this TPM cannot load an RSA 3072 key: the PCR policy key is EC P-384" ]
    diff - "$CALLS" <<EOF
tpm2_testparms -T device:$AIOS_TPM_DEVICE rsa3072
tpm2_testparms -T device:$AIOS_TPM_DEVICE ecc384
EOF

    # Neither: an RSA 3072 key all the same, and no TPM binding.
    : >"$FAKE_SYS/tpm2-algs"
    run --separate-stderr pcr_key_type
    [ "$status" -eq 0 ] && [ "$output" = none ]
    [ "$stderr" = "aios-install: this TPM can load neither an RSA 3072 nor an EC P-384 key: the PCR policy key is RSA 3072, aios tpm enroll will refuse this TPM, and the disk unlocks with its passphrase only" ]
}

@test "Setup Mode is read from sbctl status --json" {
    sbctl_setup_mode '{"installed":true,"guid":"x","setup_mode":true,"secure_boot":false,"vendors":[]}'
    sbctl_setup_mode '{ "setup_mode" : true }'
    run sbctl_setup_mode '{"installed":true,"setup_mode":false,"secure_boot":true}'
    [ "$status" -eq 1 ]
    run sbctl_setup_mode ''
    [ "$status" -eq 1 ]
}
