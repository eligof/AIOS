#!/usr/bin/env bats
# initrd/install/aios: what the mkinitcpio hook puts into the initrd (spec §3, §4.6; verified
# boot spec 2026-12-18 §4.3).

setup() {
    HOOK="$BATS_TEST_DIRNAME/../../initrd/install/aios"
    INITRD="$BATS_TEST_DIRNAME/../../initrd"
}

# Source the hook with mkinitcpio's add_* functions replaced by recorders, then call $1.
hook() {
    bash -c '
        add_module() { echo "add_module $*"; }
        add_binary() { echo "add_binary $*"; }
        add_file() { echo "add_file $*"; }
        add_symlink() { echo "add_symlink $*"; }
        . "$1"
        "$2"
    ' _ "$HOOK" "$1"
}

@test "build adds the verity and erofs modules, the tools, the script, both units and their enablement" {
    run hook build

    [ "$status" -eq 0 ]
    [ "${#lines[@]}" -eq 12 ]
    [ "${lines[0]}" = "add_module dm-verity" ]
    [ "${lines[1]}" = "add_module loop" ]
    [ "${lines[2]}" = "add_module erofs" ]
    [ "${lines[3]}" = "add_binary btrfs" ]
    [ "${lines[4]}" = "add_binary veritysetup" ]
    [ "${lines[5]}" = "add_binary /usr/bin/cp /usr/lib/aios/initrd/cp" ]
    [ "${lines[6]}" = "add_file /usr/lib/aios/initrd/aios-root.sh /usr/lib/aios/initrd/aios-root.sh 755" ]
    [ "${lines[7]}" = "add_file /usr/lib/aios/initrd/aios-root.service /usr/lib/systemd/system/aios-root.service" ]
    [ "${lines[8]}" = "add_file /usr/lib/aios/initrd/sysroot-etc.mount /usr/lib/systemd/system/sysroot-etc.mount" ]
    [ "${lines[9]}" = "add_symlink /usr/lib/systemd/system/sysroot.mount.requires/aios-root.service /usr/lib/systemd/system/aios-root.service" ]
    [ "${lines[10]}" = "add_symlink /usr/lib/systemd/system/sysusr-usr.mount.requires/aios-root.service /usr/lib/systemd/system/aios-root.service" ]
    [ "${lines[11]}" = "add_symlink /usr/lib/systemd/system/initrd-fs.target.requires/sysroot-etc.mount /usr/lib/systemd/system/sysroot-etc.mount" ]
}

@test "aios-root.service runs before both mounts of the verified /usr" {
    run grep -x 'Before=sysroot.mount sysusr-usr.mount' "$INITRD/aios-root.service"
    [ "$status" -eq 0 ]
}

@test "aios-root.service fails loudly outside the initrd instead of being skipped" {
    run grep -x 'AssertPathExists=/etc/initrd-release' "$INITRD/aios-root.service"
    [ "$status" -eq 0 ]
    run grep '^ConditionPathExists=' "$INITRD/aios-root.service"
    [ "$status" -eq 1 ]
}

@test "help explains the hook" {
    run hook help

    [ "$status" -eq 0 ]
    [[ "$output" == *"aios.gen="* ]]
    [[ "$output" == *"aios.usrhash="* ]]
    [[ "$output" == *"systemd hook"* ]]
}
