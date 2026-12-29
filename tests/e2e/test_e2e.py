"""The AIOS end-to-end test (spec §1 assertions (a)-(g), §9): install the ISO unattended into a
QEMU VM with OVMF Secure Boot firmware and swtpm, then drive gen-1, gen-2, a rollback and a
failing gen-3 over the serial console. Skipped unless out/aios-*.iso and the VM tools exist.
Run it with `make e2e` (about an hour; it downloads the packages). The transcript of
everything the VM printed is build/e2e/serial.log.

The steps share one VM and run in order; after a failure the rest xfail.
"""

from __future__ import annotations

import re
import shlex
import shutil
import time

import pytest

from .serial import (
    Serial,
    SerialFailure,
    Shell,
    choose_boot_entry,
    expect_unless,
    login_root_shell,
    unlock_luks,
)
from .vm import E2E_INSTALL, Vm, default_config, missing_requirements

USER = E2E_INSTALL["USERNAME"]
HOST = E2E_INSTALL["HOSTNAME"]
PASSWORD = E2E_INSTALL["USER_PASSWORD"]
LUKS = E2E_INSTALL["LUKS_PASSPHRASE"]
SIGNING = E2E_INSTALL["SIGNING_PASSPHRASE"]
# The TPM2 PIN test_12 enrolls.
PIN = "4242"
# The DNS server QEMU's user networking names in its DHCP answers.
NETWORK_DNS = "10.0.2.3"
# Code scanning alert #95: the pam_access rules aios home bind writes.
ACCESS = "/run/aios/home-access.conf"
# chattr +i without e2fsprogs: FS_IOC_GETFLAGS, then FS_IOC_SETFLAGS with FS_IMMUTABLE_FL
# (perl comes with git).
SET_IMMUTABLE = (
    "perl -e 'open(my $f, q(<), $ARGV[0]) or die $!; my $b = pack(q(L), 0);"
    " ioctl($f, 0x80086601, $b) or die $!;"
    " ioctl($f, 0x40086602, pack(q(L), unpack(q(L), $b) | 0x10)) or die $!'"
)
# How the initrd asks for that PIN at boot. systemd-cryptsetup unlocks through the LUKS2
# token plugin and says "Please enter LUKS2 token PIN:" (systemd 262); its TPM2 path, and
# systemd-cryptenroll at enrollment, say "TPM2 PIN".
BOOT_PIN_PROMPT = r"Please enter (?:LUKS2 token|TPM2) PIN"


def apply(args: str = "--yes", passphrase: str = SIGNING) -> str:
    """`aios apply ARGS` with the signing passphrase on its stdin (spec 2026-12-18 §3.2)."""
    return f"printf '%s\\n' {shlex.quote(passphrase)} | aios apply {args}"

# The ISO's serial-console boot entry: its title, and its position in the systemd-boot menu
# (a unit test checks both against iso/efiboot/loader/entries).
ISO_SERIAL_TITLE = "AIOS install medium (x86_64, UEFI, serial console)"
ISO_SERIAL_KEY = "2"

MANIFEST = "/persist/aios/config/manifest.toml"
# (d): add tree to the package list. (f): the test-only cmdline flag that fails aios-health.
ADD_TREE = f"sed -i 's/^  \"pacman-contrib\",$/  \"pacman-contrib\", \"tree\",/' {MANIFEST}"
# `[ask] model = true` (spec 2026-12-26 §6), and a toy in place of the 2.7 GB model: 1.2 MB,
# picks at random, but only from the list, as the server holds any model to it.
TURN_MODEL_ON = f"sed -i 's/^model = false$/model = true/' {MANIFEST}"
TOY_MODEL = (
    "https://huggingface.co/ggml-org/test-model-stories260K/resolve/"
    "479896ec924af6d40fd419ab8f4d1eb2101de00d/stories260K-f32.gguf"
)
TOY_MODEL_SHA256 = "270cba1bd5109f42d03350f60406024560464db173c0e387d91f0426d3bd256d"
ADD_FAIL_HEALTH = (
    f"sed -i 's/^extra_cmdline = \\[\"console=ttyS0,115200\"\\]/"
    f"extra_cmdline = [\"console=ttyS0,115200\", \"aios.test.fail_health=1\"]/' {MANIFEST}"
)
# (l): the flag off again, so gen-5 fails only for its tampered image.
REMOVE_FAIL_HEALTH = (
    f"sed -i 's/^extra_cmdline = \\[\"console=ttyS0,115200\", \"aios.test.fail_health=1\"\\]/"
    f"extra_cmdline = [\"console=ttyS0,115200\"]/' {MANIFEST}"
)

# Everything that outlives a reboot and a user can enter: the three subvolumes, and one of the
# directories bound from /persist.
SUID_PLACES = (f"/home/{USER}", "/persist", "/var/log", "/var/lib/flatpak")

# The partition type "Linux /srv" (Discoverable Partitions Specification).
GPT_SRV = "3b8f8425-20e0-4f3b-907f-1a25a76f98e8"

# How aios-install says it failed: die's error line, or the exit trap's line for a command
# that failed under set -e (installer/lib/common.sh, cleanup.sh). The whole line.
INSTALL_FAILURE = r"aios-install: (?:error: |step \d+ \([^)\n]*\) failed)[^\n]*\n"
# The install's failures at a step that downloads: the preflight's mirror check
# (installer/lib/network.sh) and the bootstrap's pacstrap. QEMU's user networking has failed
# to resolve the mirrors (S5 §4.1); these, and only these, start over on a fresh disk.
NETWORK_FAILURE = re.compile(
    r"aios-install: (?:error: (?:no network: |no CachyOS mirror answered|the package mirrors are unreachable)"
    r"|step (?:1|9) \((?:preflight|bootstrap)\) failed)"
)
INSTALL_ATTEMPTS = 3

# (f): gen-3's main UKI after three failed boots: no tries left (UkiName: +LEFT-DONE).
GEN3_BAD_UKI = "aios-gen-0003-cachyos+0-3.efi"
# (l): gen-5's main UKI after three boots that stopped in the initrd.
GEN5_BAD_UKI = "aios-gen-0005-cachyos+0-3.efi"
# (l): what a boot of a tampered image shows: dm-verity refuses the block (veritysetup's
# "Verity device detected corruption after activation.", or the kernel's "data block N is
# corrupted"), then aios-root.sh stops the boot.
TAMPERED_BOOT = re.compile(
    r"(?:Verity device detected corruption|data block \d+ is corrupted)"
    r".*?aios: generation 0005 does not verify",
    re.S,
)
UKI_DIR = "/efi/EFI/Linux"

# What a generation renders for Sentinel (spec §5.5), and the manifest repo's rule file.
SENTINEL_TOML = "/etc/aios/sentinel/sentinel.toml"
SENTINEL_HOME_BINDS = "/etc/aios/sentinel/home-binds"
SENTINEL_RULES = "/etc/aios/sentinel/rules.d/default.toml"
RULES_REPO = "/persist/aios/config/sentinel/rules"
# The persistence-write rule, from its id line to the next [[rule]]: lower its severity.
LOWER_PERSISTENCE_SEVERITY = (
    "sed -i '/^id       = \"persistence-write\"/,/^\\[\\[rule\\]\\]/"
    f" s/^severity = \"medium\"/severity = \"low\"/' {RULES_REPO}/default.toml"
)
# A rule the validator rejects: `nope` is no predicate.
BAD_RULE = (
    "printf '[[rule]]\\nid = \"x\"\\non = \"exec\"\\nseverity = \"low\"\\naction = \"alert\"\\n"
    f"match = {{ nope = true }}\\n' > {RULES_REPO}/bad.toml"
)

INSTALL_TIMEOUT = 90 * 60
SHUTDOWN_TIMEOUT = 5 * 60
BOOT_TIMEOUT = 10 * 60
APPLY_TIMEOUT = 60 * 60

CONFIG = default_config()

pytestmark = [
    pytest.mark.incremental,
    pytest.mark.skipif(
        bool(missing_requirements(CONFIG)),
        reason="; ".join(missing_requirements(CONFIG)) or "ready",
    ),
]


def expect_install(serial: Serial, pattern: str, timeout: float) -> re.Match[str]:
    """Wait for aios-install to print `pattern`; fail at once when it reports a failure,
    instead of after the timeout."""
    return expect_unless(serial, pattern, INSTALL_FAILURE, timeout)


def is_network_failure(message: str) -> bool:
    """Whether a SerialFailure from expect_install (its message starts with the installer's
    failure line) is a step that downloads."""
    return NETWORK_FAILURE.match(message) is not None


def run_install(serial: Serial) -> None:
    """The ISO's serial boot entry, then aios-install from the fw_cfg config, up to its
    reboot."""
    choose_boot_entry(serial, ISO_SERIAL_TITLE, ISO_SERIAL_KEY, BOOT_TIMEOUT)
    # Any step count: the installer's dry-run golden (tests/bats) pins it.
    expect_install(serial, r"aios-install: step 1/\d+: preflight", BOOT_TIMEOUT)
    expect_install(serial, r"gen-0001 built in /mnt/aios-top", INSTALL_TIMEOUT)
    expect_install(serial, r"aios-install: installation complete", 10 * 60)
    expect_install(serial, r"aios-install: rebooting into AIOS", 60)


def install_from_iso(machine: Machine, attempts: int = INSTALL_ATTEMPTS) -> None:
    """Install the ISO unattended (the VM was started with install=True), then power on from
    the disk. An install that failed at a step that downloads starts over on a fresh disk —
    the preflight changed nothing, and prepare() wipes what a failed bootstrap left — at
    most `attempts` times in all; its transcript is kept as serial-attempt<N>.log. Any other
    failure, and any timeout, fails at once (S5 §4.1)."""
    cfg = machine.vm.cfg
    for attempt in range(1, attempts + 1):
        try:
            run_install(machine.serial)
            break
        except SerialFailure as err:
            if attempt == attempts or not is_network_failure(str(err)):
                raise
            print(f"install attempt {attempt} failed at a network step; starting over: {str(err).splitlines()[0]}")
            machine.vm.stop()
            if cfg.transcript.exists():
                cfg.transcript.rename(cfg.workdir / f"serial-attempt{attempt}.log")
            machine.vm.prepare(E2E_INSTALL)
            machine.vm.start(install=True)
    machine.restart_from_disk()


class Machine:
    """The VM plus the root shell of the current boot."""

    def __init__(self, vm: Vm):
        self.vm = vm
        self.shell: Shell | None = None

    @property
    def serial(self) -> Serial:
        """The console of the current power-on."""
        assert self.vm.serial is not None
        return self.vm.serial

    def restart_from_disk(self) -> None:
        """After the install: QEMU exits at the installer's reboot (-no-reboot). Power on
        again without the ISO and the install config, which would install again."""
        self.vm.wait_until_off(SHUTDOWN_TIMEOUT)
        self.vm.start(install=False)
        self.shell = None

    def boot(self) -> Shell:
        """From power-on or reboot: unlock LUKS, log in, return the root shell."""
        unlock_luks(self.serial, LUKS, BOOT_TIMEOUT)
        self.shell = login_root_shell(self.serial, USER, PASSWORD, HOST, BOOT_TIMEOUT)
        return self.shell

    def reboot(self) -> Shell:
        assert self.shell is not None
        self.shell.send_only("systemctl reboot")
        return self.boot()

    def boot_with_pin(self) -> Shell:
        """From power-on or reboot once test_12 enrolled the TPM: the PIN, then log in."""
        self.serial.expect(BOOT_PIN_PROMPT, BOOT_TIMEOUT)
        time.sleep(0.5)
        self.serial.sendline(PIN)
        # A PIN the policy refused would end at the passphrase prompt, and no login would come.
        self.shell = login_root_shell(self.serial, USER, PASSWORD, HOST, BOOT_TIMEOUT)
        return self.shell

    def power_cycle(self) -> None:
        """Pull the plug and power on from the disk, for a boot that stopped in the initrd
        (its root account is locked, so nothing there reboots). The TPM keeps its state."""
        self.vm.stop()
        self.vm.start(install=False)
        self.shell = None

    def gen(self) -> int:
        """The booted generation, from aios.gen= on the kernel cmdline."""
        assert self.shell is not None
        out = self.shell.check("tr ' ' '\\n' </proc/cmdline | sed -n 's/^aios\\.gen=//p'")
        return int(out)

    def assert_ro_bind(self, path: str) -> None:
        """`path` is a mount point, mounted read-only."""
        assert self.shell is not None
        options = self.shell.check(f"findmnt -no OPTIONS {path}")
        assert has_option(options, "ro"), f"{path} is mounted {options!r}, not read-only"

    def as_user(self, cmd: str) -> str:
        """Run `cmd` as the test user. runuser keeps root's $HOME, so use absolute paths."""
        assert self.shell is not None
        return self.shell.check(f"runuser -u {USER} -- sh -c '{cmd}'")


def umount_tree(shell: Shell, path: str) -> None:
    """`umount -R PATH`, retried for 10 s while something holds it: sentineld opens every
    managed home path for a moment whenever a mount changes, the previous umount included.
    Fails with the processes that have a file, directory or root open below PATH."""
    deadline = time.monotonic() + 10
    while (result := shell.run(f"umount -R {path}")).rc != 0:
        holders = shell.run(f"ls -l /proc/[0-9]*/fd /proc/[0-9]*/cwd /proc/[0-9]*/root 2>/dev/null"
                            f" | grep -e '^/proc' -e '-> {path}' | grep -B1 -e '-> {path}'").output
        print(f"umount -R {path}: {result.output}\nheld by:\n{holders}")
        assert "target is busy" in result.output, result.output
        assert time.monotonic() < deadline, f"{path} stays busy:\n{holders}"
        time.sleep(0.5)


def wait_for_output(shell: Shell, cmd: str, needle: str, timeout: float = 30) -> str:
    """Run `cmd` once a second until its output holds `needle`; returns that output. Fails
    with the last output when `timeout` seconds pass (the daemon is asynchronous)."""
    deadline = time.monotonic() + timeout
    while True:
        output = shell.run(cmd).output
        if needle in output:
            return output
        assert time.monotonic() < deadline, f"no {needle!r} in `{cmd}` within {timeout:.0f}s:\n{output}"
        time.sleep(1)


def assert_sentinel_running(shell: Shell) -> None:
    """The daemon is up and reports `ok` (spec §5.5); the journal says why when it is not."""
    unit = shell.run("systemctl is-active aios-sentinel.service").output
    state = shell.run("cat /run/aios-sentinel/state").output
    if unit != "active" or state != "ok":
        journal = shell.run("journalctl -b -u aios-sentinel --no-pager | tail -50").output
        raise AssertionError(f"aios-sentinel is {unit!r}, state {state!r}:\n{journal}")
    # A freeze must not wait for its turn behind the busy programs of any user.
    weight = shell.check("cat /sys/fs/cgroup/aios_sentinel.slice/cpu.weight")
    assert weight == "10000", weight


def assert_sentinel_rendered(shell: Shell) -> None:
    """The generation rendered Sentinel's config, home-binds and rules, and lists them as
    managed files; the CLI reaches the daemon."""
    for path in (SENTINEL_TOML, SENTINEL_HOME_BINDS, SENTINEL_RULES):
        shell.check(f"test -f {path}")
    toml = shell.check(f"cat {SENTINEL_TOML}")
    assert toml.startswith("# Written by aios. Do not edit."), toml
    assert re.search(r"^enable = true$", toml, re.M), toml
    assert f"/home/{USER}/.config/autostart/" in shell.check(f"cat {SENTINEL_HOME_BINDS}")
    managed = shell.check("cat /etc/aios/managed-files")
    for path in (SENTINEL_TOML, SENTINEL_HOME_BINDS, SENTINEL_RULES):
        assert path in managed.splitlines(), f"{path} is not in /etc/aios/managed-files"
    shell.check("sentinel status")


def bad_gens(status: str) -> list[int]:
    """The generations on the `bad:` line of `aios status` ("bad:     gen-0003, gen-0005")."""
    m = re.search(r"^bad:\s+(.*)$", status, re.M)
    assert m, f"no bad: line in {status!r}"
    return [int(n) for n in re.findall(r"gen-(\d+)", m.group(1))]


def cmdline_usrhash(cmdline: str) -> str:
    """The root hash aios.usrhash= carries on a kernel cmdline: the one the initrd opened /usr
    against (spec 2026-12-18 §4.3). Exactly one value, however often it is given."""
    key = "aios.usrhash="
    values = {t.removeprefix(key) for t in cmdline.split() if t.startswith(key)}
    assert len(values) == 1, f"aios.usrhash= on {cmdline!r}"
    return values.pop()


def verity_digest(table: str) -> str:
    """The root digest of a dm-verity target as `dmsetup table` prints it: "START LENGTH
    verity VERSION DATA HASH DATA_BS HASH_BS BLOCKS HASH_START ALG DIGEST SALT ..."."""
    fields = table.split()
    assert len(fields) >= 13 and fields[2] == "verity", f"not a dm-verity table: {table!r}"
    return fields[11]


def assert_verified_usr(shell: Shell) -> None:
    """Code scanning alert #59 (spec 2026-12-18 §4.4): /usr is the booted generation's EROFS
    image, read-only, on the dm-verity device the initrd opened against the root hash on the
    signed UKI cmdline."""
    assert shell.check("findmnt -fno FSTYPE -M /usr") == "erofs"
    assert shell.check("findmnt -fno SOURCE -M /usr") == "/dev/mapper/aios-usr"
    options = shell.check("findmnt -fno OPTIONS -M /usr")
    assert has_option(options, "ro"), f"/usr is mounted {options!r}"
    digest = verity_digest(shell.check("dmsetup table aios-usr"))
    assert digest == cmdline_usrhash(shell.check("cat /proc/cmdline"))


def has_option(options: str, name: str) -> bool:
    """Whether findmnt's OPTIONS are those of one mount and hold `name` as an element: "ro"
    is not in "rw,errors=remount-ro", and two lines are two mounts stacked on the target."""
    lines = options.strip().splitlines()
    return len(lines) == 1 and name in lines[0].split(",")


def leaked_aios_mounts(findmnt_targets: str) -> list[str]:
    """The mount targets of `findmnt -rno TARGET` at or under /run/aios. `findmnt -Rn
    /run/aios` can't be used: it prints nothing when /run/aios itself is no mount point."""
    return [t for t in findmnt_targets.splitlines() if re.fullmatch(r"/run/aios(/.*)?", t)]


def assert_no_aios_mounts(shell: Shell, message: str) -> None:
    leaked = leaked_aios_mounts(shell.check("findmnt -rno TARGET"))
    assert not leaked, f"{message}: {leaked}"


def should_delete_vm(keep_vm: bool, passed: int, total: int) -> bool:
    """Whether teardown deletes the VM disk and TPM state: only when every test of the module
    passed, and without --keep-vm. A failed, interrupted (Ctrl-C) or partial run keeps them
    to inspect (or boot) what went wrong."""
    return not keep_vm and total > 0 and passed == total


@pytest.fixture(scope="module")
def machine(request: pytest.FixtureRequest):
    vm = Vm(CONFIG)
    try:
        vm.prepare(E2E_INSTALL)
        vm.start(install=True)
        yield Machine(vm)
    finally:
        vm.stop()
    # conftest.py counts the passes of the module's tests in pytest_runtest_makereport.
    module = request.node
    total = sum(1 for item in request.session.items if item.parent is module)
    passed = getattr(module, "_aios_passed", 0)
    if should_delete_vm(request.config.getoption("--keep-vm"), passed, total):
        CONFIG.disk.unlink(missing_ok=True)
        shutil.rmtree(CONFIG.tpm_dir, ignore_errors=True)


def test_01_unattended_install_from_the_iso(machine: Machine) -> None:
    """The serial boot entry, then aios-install from the fw_cfg config, then the reboot,
    which powers the VM on again from the disk alone. An install that failed at a step that
    downloads starts over (install_from_iso)."""
    install_from_iso(machine)


def test_02_gen1_boots_with_secure_boot_and_plan_is_clean(machine: Machine) -> None:
    """(c) aios plan reports no changes on a fresh install. Also: gen-1 is booted, healthy,
    every unit started, and Secure Boot is on with the installer's keys."""
    shell = machine.boot()

    assert machine.gen() == 1
    assert shell.check("systemctl is-active aios-health.service") == "active"
    # A hardening service that fails to start (USBGuard did) leaves the system degraded.
    state = shell.run("systemctl is-system-running --wait", 300)
    assert state.output == "running", shell.run("systemctl --failed --no-legend").output
    assert_sentinel_running(shell)
    assert "enabled (user)" in shell.check("bootctl status 2>/dev/null | grep -i 'secure boot'")
    assert_verified_usr(shell)
    # The btrfs filesystem is compressed with zstd, and shows it: an empty "compress=" (a
    # mount without compress turned the superblock rw in the initrd) fails every read-only
    # remount systemd-shutdown makes. /usr is the generation's EROFS image.
    for path in ("/", "/etc"):
        fs_options = shell.check(f"findmnt -no FS-OPTIONS {path}")
        assert re.search(r"(^|,)compress=zstd(:\d+)?(,|$)", fs_options), f"{path}: {fs_options!r}"
    # What journalctl and git page with, and can scroll back in.
    shell.check("command -v less")
    plan = shell.run("aios plan", 300)
    assert plan.rc == 0, plan.output
    assert "no changes" in plan.output
    assert_sentinel_rendered(shell)


def test_02b_no_network_chooses_the_dns_servers(machine: Machine) -> None:
    """Code scanning alert #116: QEMU's DHCP server names a DNS server. NetworkManager knows
    it, systemd-resolved never hears of it: lookups go over TLS to the servers of
    90-aios-dot.conf, and none to the neighbours. For a login page `aios-portal` lets the
    network's server answer, until it is told to stop or its time is up (spec §5.5)."""
    shell = machine.shell
    assert shell is not None
    link = shell.check("ip -4 route show default | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p' | head -n 1")
    lookup = "resolvectl query --cache=no archlinux.org"

    def assert_ours() -> None:
        for what in ("dns", "domain"):
            assert re.fullmatch(r"Link \d+ \(\S+\):", shell.check(f"resolvectl {what} {link}"))
        assert "encrypted transport: yes" in shell.check(lookup)

    def assert_the_networks() -> None:
        assert shell.check(f"resolvectl dns {link}").endswith(f": {NETWORK_DNS}")
        assert "encrypted transport: no" in shell.check(lookup)

    # The control: this network does name one.
    assert shell.check(f"nmcli -g IP4.DNS device show {link}") == NETWORK_DNS
    assert_ours()
    for protocol in ("llmnr", "mdns"):
        answers = shell.check(f"resolvectl {protocol}").splitlines()
        assert answers and all(line.endswith(": no") for line in answers), answers

    shell.check("aios-portal")
    assert_the_networks()
    assert shell.check("systemctl is-active aios-portal.timer") == "active"
    shell.check("aios-portal off")
    assert_ours()
    assert shell.run("systemctl is-active aios-portal.timer").output == "inactive"
    # Forgotten, it ends by itself.
    shell.check("AIOS_PORTAL_SECONDS=20 aios-portal")
    assert_the_networks()
    time.sleep(25)
    assert_ours()


def test_03_runtime_state_is_ephemeral_and_declared_state_persists(machine: Machine) -> None:
    """(a) runtime writes to /etc, /var/tmp and /root vanish at reboot, /usr is read-only;
    (b) /persist and /home survive, and so does a USBGuard rule added at runtime (spec §5.5);
    (g, part 1) the user can move no parent of a managed home path away, each being a mount
    point; with ~/.ssh's pin taken away, as between two boots, plant a symlink where
    ~/.ssh/authorized_keys is bind-mounted, by moving ~/.ssh away (spec §4.4)."""
    shell = machine.shell
    assert shell is not None
    shell.check("echo e2e | tee /etc/aios-e2e /var/tmp/aios-e2e /root/aios-e2e /persist/aios-e2e")
    # Saved to the rule file in /var/lib/usbguard, as `usbguard allow-device -p` would be.
    shell.check("usbguard append-rule 'block id dead:beef'")
    machine.as_user(f"echo e2e > /home/{USER}/aios-e2e")
    erofs = shell.run("touch /usr/aios-e2e")
    assert erofs.rc != 0
    assert "Read-only file system" in erofs.output
    # (g)'s positive control: the bind the symlink is about to dodge is in place.
    machine.assert_ro_bind(f"/home/{USER}/.ssh/authorized_keys")
    # Code scanning alert #53: zsh would run a planted `<file>.zwc` in place of each
    # managed startup file; each is an empty read-only bind (spec §4.4).
    for rc in (".zshenv", ".zprofile", ".zshrc", ".zlogin", ".zlogout"):
        machine.assert_ro_bind(f"/home/{USER}/{rc}.zwc")
        assert shell.check(f"stat -c %s /home/{USER}/{rc}.zwc") == "0"
    # zsh skips the empty files without a word, and starts.
    started = machine.as_user(f"HOME=/home/{USER} zsh -ic \"echo started\" </dev/null 2>&1")
    assert started == "started", started
    # Code scanning alert #4: every directory between the home and a managed path is a
    # mount point of its own, so the user can move none of them away (spec §4.4). Each is
    # renamed within its own directory, on one mount: across two (a nested pin's parent is
    # a pin) rename(2) fails EXDEV first and mv falls back to copy and delete, which leaves
    # the pin standing but fails for another reason.
    for parent in (".ssh", ".config", ".config/systemd", ".local/share"):
        moved = shell.run(f"runuser -u {USER} -- mv /home/{USER}/{parent} /home/{USER}/{parent}-moved")
        assert moved.rc != 0, f"{parent}: {moved.output}"
        assert "Device or resource busy" in moved.output, moved.output
    # What a user could still do between two boots (from another OS, say): root takes the
    # pin and its binds away, then the user moves ~/.ssh and plants the symlink.
    umount_tree(shell, f"/home/{USER}/.ssh")
    machine.as_user(
        f"cd /home/{USER} && mv .ssh .ssh-moved && mkdir -m 0700 .ssh"
        " && ln -s /etc/nftables.conf .ssh/authorized_keys"
    )
    # Code scanning alert #95, what runtime root could leave for the next boot: ~/.config
    # a read-only btrfs subvolume holding a planted autostart entry, whose owner nothing
    # can set; and ~/.local immutable, so nothing in it can be made or renamed.
    umount_tree(shell, f"/home/{USER}/.config")
    shell.check(
        f"cd /home/{USER} && mv .config .config-e2e && btrfs subvolume create .config"
        " && mkdir -p .config/autostart && echo '[Desktop Entry]' >.config/autostart/aios-e2e.desktop"
        f" && chown -R {USER}: .config && btrfs property set .config ro true"
    )
    shell.check(f"{SET_IMMUTABLE} /home/{USER}/.local")
    assert shell.run(f"mkdir /home/{USER}/.local/aios-e2e").rc != 0, "immutable"
    # What root for a while could leave to be root again after the reboot: setuid programs in
    # everything that persists, and a credential on the ESP, which systemd-stub hands to the
    # signed boot (spec §3 step 9, §5.3).
    for place in SUID_PLACES:
        shell.check(f"install -o root -m 4755 /usr/bin/id {place}/aios-e2e-suid")
    shell.check(
        "mkdir -p /efi/loader/credentials && echo 'f /run/aios-e2e-credential' |"
        " systemd-creds encrypt --with-key=host --name=tmpfiles.extra -"
        " /efi/loader/credentials/tmpfiles.extra.cred"
    )
    # And a partition of the "Linux /srv" type in the gap before the ESP, which systemd would
    # find and mount by itself, with a setuid program in it.
    disk = "/dev/" + shell.check("lsblk -nso NAME,TYPE -l /dev/mapper/aios | awk '$2 == \"disk\" { print $1; exit }'")
    # The installer made two partitions, so this is the third.
    shell.check(
        f"echo 'start=34, size=2014, type={GPT_SRV}' | sfdisk -q --append --no-reread --force {disk}"
        f" && partx -u {disk} && udevadm settle && mkfs.ext4 -q {disk}3"
        f" && mkdir -p /run/e2e-srv && mount {disk}3 /run/e2e-srv"
        " && install -o root -m 4755 /usr/bin/true /run/e2e-srv/planted && umount /run/e2e-srv"
    )
    # What any program of a user can leave: a subvolume in the home whose path is too long
    # for `btrfs subvolume show`, which the initrd once asked about the old root.
    machine.as_user(
        f"cd /home/{USER} && n=$(printf %0255d 0) && for i in $(seq 17); do"
        " mkdir $n && cd ./$n || exit 1; done && btrfs subvolume create deep"
    )
    assert shell.run("btrfs subvolume show /").rc != 0, "the long path should have broken `show`"
    # And a read-only subvolume with another one in it,
    # which the initrd's recursive delete of the old root cannot remove. It once stopped the
    # boot of every generation (spec §3 step 6).
    machine.as_user(
        "cd /var/tmp && btrfs subvolume create locked && btrfs subvolume create locked/inner"
        " && btrfs property set -ts locked ro true"
    )

    shell = machine.reboot()

    assert machine.gen() == 1
    # The old root was set aside, and deleted once the system was up.
    assert "setting it aside as @stale-1" in shell.check("journalctl -b -o cat -u aios-root")
    cleaned = shell.check(
        "for i in $(seq 60); do state=$(systemctl show -P ActiveState aios-clean-roots);"
        " case $state in active|activating|deactivating) sleep 1 ;; *) break ;; esac; done;"
        " systemctl show -P Result -P ExecMainStatus -P ConditionResult aios-clean-roots"
    )
    log = shell.check("journalctl -b -o cat -u aios-clean-roots")
    assert sorted(cleaned.split()) == ["0", "success", "yes"], f"{cleaned}\n{log}"
    left = shell.check(
        "mkdir -p /run/e2e-top && mount -o subvolid=5 /dev/mapper/aios /run/e2e-top"
        " && ls /run/e2e-top; umount /run/e2e-top"
    )
    assert "@root-live" in left and "@home" in left, left
    assert "@stale" not in left, f"{left}\n{log}"
    uid = shell.check(f"id -u {USER}")
    for place in SUID_PLACES:
        planted = f"{place}/aios-e2e-suid"
        assert shell.check(f"stat -c '%u %a' {planted}") == "0 4755"
        assert machine.as_user(f"{planted} -u") == uid, planted
        shell.check(f"rm {planted}")
    shell.check("rm /efi/loader/credentials/tmpfiles.extra.cred")
    assert GPT_SRV in shell.check(f"lsblk -nlo PARTTYPE {disk}"), "the planted partition is gone"
    assert shell.run("findmnt /srv").rc == 1, "the boot mounted the planted partition"
    assert shell.run("test -e /srv/planted").rc == 1
    assert shell.run("test -e /run/aios-e2e-credential").rc == 1, "the boot took the credential"
    # S5 §3.4: /var/tmp is a subvolume of its own, nested in the fresh root.
    assert shell.check("stat -c %i /var/tmp") == "256"
    assert shell.check("stat -c %d /var/tmp") != shell.check("stat -c %d /")
    assert shell.check("stat -c %a /var/tmp") == "1777"
    for gone in ("/etc/aios-e2e", "/var/tmp/aios-e2e", "/root/aios-e2e"):
        assert shell.run(f"test -e {gone}").rc == 1, f"{gone} survived the reboot"
    assert shell.check("cat /persist/aios-e2e") == "e2e"
    assert shell.check(f"cat /home/{USER}/aios-e2e") == "e2e"
    assert "block id dead:beef" in shell.check("usbguard list-rules")


def test_04_a_planted_symlink_does_not_redirect_the_home_bind(machine: Machine) -> None:
    """(g) code scanning alert #56: `aios home bind` followed no symlink. It renamed the
    planted one aside, kept as evidence and reported in the journal, made the file again and
    bound it read-only; findmnt shows no mount on /etc/nftables.conf, and nftables loaded the
    real ruleset. The other bind in the recreated ~/.ssh is in place, ~/.ssh is pinned again,
    and `aios status` finds every managed path bound."""
    shell = machine.shell
    assert shell is not None
    keys = f"/home/{USER}/.ssh/authorized_keys"

    assert shell.run("findmnt -n /etc/nftables.conf").rc == 1
    assert shell.check("systemctl show -p Result --value aios-home.service") == "success"
    assert shell.check(f"readlink {keys}.aios-displaced-1") == "/etc/nftables.conf"
    displaced = shell.check("journalctl -b -u aios-home --no-pager | grep -F 'displaced'")
    assert "authorized_keys" in displaced, displaced
    machine.assert_ro_bind(keys)
    assert shell.check(f"stat -c %s {keys}") == "0"
    machine.assert_ro_bind(f"{keys}2")
    moved = shell.run(f"runuser -u {USER} -- mv /home/{USER}/.ssh /home/{USER}/.ssh-moved-again")
    assert moved.rc != 0 and "Device or resource busy" in moved.output, moved.output
    status = shell.run("aios status", 120)
    assert status.rc == 0, status.output
    assert "home:    every managed path is bound read-only" in status.output, status.output
    # A oneshot without RemainAfterExit: inactive once it has loaded the ruleset.
    assert shell.check("systemctl show -p Result --value nftables.service") == "success"
    assert "policy drop" in shell.check("nft list chain inet filter input")
    # The managed file is intact (sha256sum: base has no cmp).
    assert shell.check("sha256sum </etc/nftables.conf") == shell.check(
        "sha256sum </persist/aios/config/files/nftables.conf"
    )


def test_04b_a_home_path_that_cant_be_made_the_users_is_repaired(machine: Machine) -> None:
    """(g) code scanning alert #95: the read-only subvolume planted at ~/.config was renamed
    aside with its autostart entry and the directory made again, so the managed autostart
    directory under it is bound; ~/.local's immutable flag was cleared. Both are reported,
    and nobody's login is refused."""
    shell = machine.shell
    assert shell is not None
    home = f"/home/{USER}"
    assert shell.check("systemctl show -p Result --value aios-home.service") == "success"
    assert shell.check(f"btrfs property get {home}/.config.aios-displaced-1 ro") == "ro=true"
    assert shell.run(f"test -f {home}/.config.aios-displaced-1/autostart/aios-e2e.desktop").rc == 0
    machine.assert_ro_bind(f"{home}/.config/autostart")
    assert shell.run(f"test -e {home}/.config/autostart/aios-e2e.desktop").rc == 1
    journal = shell.check("journalctl -b -u aios-home --no-pager")
    assert f"displaced {home}/.config (a directory) moved to .config.aios-displaced-1" in journal, journal
    assert f"cleared the immutable flag on {home}/.local" in journal, journal
    machine.as_user(f"mkdir {home}/.local/aios-e2e && rmdir {home}/.local/aios-e2e")
    assert shell.check(f"readlink /etc/security/access.d/aios-home.conf") == ACCESS
    assert shell.check(f"grep -v '^#' {ACCESS} || true") == ""


def test_04c_a_user_with_a_home_path_left_unbound_cannot_log_in(machine: Machine) -> None:
    """(g) code scanning alert #95: a run of aios home bind that leaves one of the user's
    paths unbound (its source in /etc/aios/home gone) refuses the user's logins through pam_access: the user
    manager no longer starts. A run that binds everything lets the user in again."""
    shell = machine.shell
    assert shell is not None
    src = f"/etc/aios/home/{USER}/.zshrc"
    uid = shell.check(f"id -u {USER}")
    shell.check(f"mv {src} {src}.e2e")
    failed = shell.run("aios home bind")
    assert failed.rc != 0, failed.output
    assert f"{USER} cannot log in until every managed path is bound" in failed.output, failed.output
    assert shell.check(f"grep -v '^#' {ACCESS}") == f"-:{USER}:ALL"
    shell.check(f"systemctl stop user@{uid}.service")
    refused = shell.run(f"systemctl start user@{uid}.service")
    assert refused.rc != 0, refused.output
    assert shell.run(f"systemctl is-active user@{uid}.service").output.strip() != "active"

    shell.check(f"mv {src}.e2e {src}")
    shell.check("aios home bind")
    assert shell.check(f"grep -v '^#' {ACCESS} || true") == ""
    shell.check(f"systemctl start user@{uid}.service")


def test_04d_a_full_disk_does_not_stop_the_boot(machine: Machine) -> None:
    """A user fills the disk to the last block and restarts. The initrd cannot rebuild the
    root there, so that boot runs from memory, whole and healthy; with the files gone the
    next one is on the disk again (spec §3 step 6). After test_04 to test_04c, which read the
    log of the boot that test_03 ended with."""
    home = f"/home/{USER}"
    machine.as_user(
        f"cd {home} && n=0; for size in 4G 1G 256M 64M 16M 4M 1M 256K 64K 4K; do"
        " while fallocate -l $size full.$n 2>/dev/null; do n=$((n+1)); done; rm -f full.$n; done"
    )
    before = machine.as_user(f"df -h {home}; head -c 100000 /dev/urandom >{home}/full.more || echo full")
    assert "full" in before.splitlines()[-1], before

    shell = machine.reboot()

    log = shell.check("journalctl -b -o cat -u aios-root")
    assert "this boot runs from memory" in log, log
    for path in ("/", "/etc", "/var/tmp"):
        assert shell.check(f"findmnt -no FSTYPE {path}") == "tmpfs", path
    assert machine.gen() == 1
    assert_verified_usr(shell)
    # The unit runs only while the boot entry is still on trial; the check itself, here.
    healthy = shell.check("/usr/lib/aios/aios-health.sh 2>&1")
    assert "runs from memory" in healthy and "is healthy" in healthy, healthy
    assert_sentinel_running(shell)
    assert "Delete files, then restart" in shell.check("cat /run/motd.d/50-aios-memory")
    # A service that only saves something (a random seed, the journal's catalog) may fail for
    # want of room. What protects the computer, and the network, must run.
    for unit in (
        "aios-sentinel.service", "aios-home.service", "aios-guard.socket", "apparmor.service",
        "usbguard.service", "NetworkManager.service", "systemd-resolved.service",
    ):
        state = shell.run(f"systemctl show -P ActiveState {unit}").output
        assert state == "active", f"{unit} is {state}:\n" + shell.run(f"journalctl -b -u {unit} | tail -20").output
    # nftables.service ends when the rules are loaded.
    rules = shell.check("nft list ruleset")
    assert re.search(r"hook input .*policy drop", rules), rules
    machine.as_user(f"rm {home}/full.*")

    shell = machine.reboot()

    assert shell.check("findmnt -no FSTYPE /") == "btrfs"
    assert "subvol=/@etc-live" in shell.check("findmnt -no OPTIONS /etc")
    assert shell.run("test -e /run/aios/root-in-memory").rc == 1


def test_05_sentinel_alerts_on_persistence_and_guards_the_plan(machine: Machine) -> None:
    """(spec §11.2, §11.3, §5.5) a refused write into a managed home bind raises the
    persistence-write alert; a rule file the validator rejects fails aios plan, naming the
    file and the predicate; an edited rule is summarised in the plan's Sentinel section.
    The edit stays for the next test's apply."""
    shell = machine.shell
    assert shell is not None
    # The bind is read-only: the write is refused, which the daemon sees as write_refused.
    # as_user would raise on the failure, so run it here.
    write = shell.run(f"runuser -u {USER} -- touch /home/{USER}/.config/autostart/aios-e2e.desktop")
    assert write.rc != 0, write.output
    assert "Read-only file system" in write.output
    alerts = wait_for_output(shell, "sentinel alerts --json", "persistence-write")
    assert "persistence-write" in alerts

    shell.check(BAD_RULE)
    bad = shell.run("aios plan", 300)
    assert bad.rc != 0, bad.output
    assert "bad.toml" in bad.output and "nope" in bad.output, bad.output
    shell.check(f"rm {RULES_REPO}/bad.toml")
    clean = shell.run("aios plan", 300)
    assert clean.rc == 0, clean.output
    assert "no changes" in clean.output

    shell.check(LOWER_PERSISTENCE_SEVERITY)
    plan = shell.run("aios plan", 300)
    assert plan.rc == 0, plan.output
    assert "Sentinel:" in plan.output, plan.output
    assert "persistence-write: severity medium \u2192 low" in plan.output, plan.output


def test_06_apply_builds_gen2_with_a_new_package(machine: Machine) -> None:
    """(d) after adding tree to the manifest, aios apply --yes + reboot boots gen-2 with tree.
    The apply also carries the lowered persistence-write severity: the daemon accepts the new
    rules at once (no warning, so the plain reboot line), reports gen-2, and gen-2 renders them."""
    shell = machine.shell
    assert shell is not None
    shell.check(ADD_TREE)
    shell.check(TURN_MODEL_ON)
    applied = shell.check(apply(), APPLY_TIMEOUT)
    assert "reboot to activate gen-0002" in applied, applied
    assert "aios: sentinel: persistence-write: severity medium \u2192 low" in applied, applied
    assert_no_aios_mounts(shell, "apply leaked mounts under /run/aios")
    # The tree that was planned and built is committed, and the repo is clean again.
    repo = "git -C /persist/aios/config"
    assert shell.check(f"{repo} status --porcelain") == ""
    assert shell.check(f"{repo} log -1 --format=%s") == "aios: manifest for gen-0002"
    wait_for_output(shell, "sentinel status", "gen-0002")

    shell = machine.reboot()

    assert machine.gen() == 2
    assert_verified_usr(shell)
    shell.check("command -v tree")
    assert shell.check("systemctl is-active aios-sentinel.service") == "active"
    rule = shell.check(f"grep -A4 'persistence-write' {SENTINEL_RULES}")
    assert 'severity = "low"' in rule, rule


def test_06b_a_question_goes_to_a_model_that_is_locked_in(machine: Machine) -> None:
    """Spec 2026-12-26 §6, with a toy model: without the file there is no socket; with it a
    question starts the server, which has no network and sees none of the user's files; the
    question is in no log; and the server ends with the proxy that needs it."""
    shell = machine.shell
    assert shell is not None
    question = "aios ask what about zqxmarker"
    off = shell.run(question)
    assert off.rc == 1 and "aios ask --get-model" in off.output, off.output

    model = "/persist/aios/models/ask.gguf"
    # As --get-model does it: AppArmor keeps curl itself out of /persist.
    shell.check("mkdir -p /persist/aios/models")
    shell.check(f"curl -fsSL --retry 5 --retry-all-errors {TOY_MODEL} | cat > {model}", 300)
    shell.check(f"echo '{TOY_MODEL_SHA256}  {model}' | sha256sum -c")
    shell.check("systemctl start aios-model.socket")
    assert shell.check("stat -c '%a %U %G' /run/aios-model.sock") == "660 root wheel"
    assert shell.run("systemctl is-active aios-model-server").output == "inactive"

    # A file that is not the one --get-model downloads is not started, so neither is the toy,
    # and it is looked at once for a question, not again and again.
    swapped = shell.run(question, 180)
    assert swapped.rc == 1, swapped.output
    said = shell.check("journalctl -b -o cat -u aios-model-server")
    assert said.count("is not the expected file") == 1, said
    assert shell.run("systemctl is-failed aios-model-server aios-model").output.split() == ["inactive", "active"]
    shell.check(
        "systemctl stop aios-model.service && mkdir -p /run/systemd/system/aios-model-server.service.d"
        " && printf '[Service]\\nExecCondition=\\n' >/run/systemd/system/aios-model-server.service.d/toy.conf"
        " && systemctl daemon-reload"
    )

    asked = shell.run(question, 180)
    status = shell.run("systemctl status --no-pager aios-model aios-model-server").output
    # A toy may also pick nothing.
    assert "Looked at: " in asked.output or "no topic fits" in asked.output, (
        f"{asked.output}\n{status}"
    )
    # `aios fix` in own words: whatever a toy picks, a no does nothing (spec 2026-12-27 §7).
    network = shell.check("systemctl show -P MainPID NetworkManager")
    picked = shell.run("echo n | aios fix what about zqxmarker", 180)
    assert picked.rc == 1, picked.output
    assert "Proceed? [y/N]" in picked.output or "possible now fits this" in picked.output, picked.output
    assert shell.check("systemctl show -P MainPID NetworkManager") == network
    pid = shell.check("systemctl show -P MainPID aios-model-server")
    assert pid != "0", status
    assert shell.check(f"stat -c %U /proc/{pid}") != "root"
    links = shell.check(f"nsenter -t {pid} -n ip -brief link").splitlines()
    assert len(links) == 1 and links[0].startswith("lo "), links
    seen = shell.check(f"nsenter -t {pid} -m find /persist /home /root -type f 2>/dev/null; true")
    assert seen.split() == [model], seen
    # No way out through another service either: of /run it sees its own socket.
    seen = shell.check(f"nsenter -t {pid} -m find /run -mindepth 1 -maxdepth 2")
    assert sorted(seen.split()) == ["/run/aios-model-server", "/run/aios-model-server/model.sock"], seen
    shell.check("journalctl --sync")
    assert shell.run("journalctl -b -u 'aios-model*' | grep -c zqxmarker").output == "0"

    shell.check("systemctl stop aios-model.service")
    wait_for_output(shell, "systemctl is-active aios-model-server; true", "inactive")


def test_07_rollback_boots_gen1_without_the_package(machine: Machine) -> None:
    """(e) aios rollback 1 + reboot boots gen-1, where tree does not exist."""
    shell = machine.shell
    assert shell is not None
    shell.check("aios rollback 1")

    shell = machine.reboot()

    assert machine.gen() == 1
    assert_verified_usr(shell)
    assert shell.run("command -v tree").rc == 1


def test_08_a_failing_generation_falls_back_after_three_boots(machine: Machine) -> None:
    """(f) gen-3 with aios.test.fail_health=1 fails its health check on each of 3 boots; the
    next boot is the previous good generation (gen-2, the newest blessed one)."""
    shell = machine.shell
    assert shell is not None
    shell.check(ADD_FAIL_HEALTH)
    assert "reboot to activate gen-0003" in shell.check(apply(), APPLY_TIMEOUT)

    for attempt in range(1, 4):
        shell = machine.reboot()
        assert machine.gen() == 3, f"boot {attempt} after the apply"
        assert shell.run("systemctl is-failed aios-health.service").output == "failed"

    shell = machine.reboot()

    # gen-2 is blessed (no boot counter), so aios-health does not run on it. The fallback is
    # shown by gen-3's main UKI having no tries left, and by aios status listing it as bad.
    assert machine.gen() == 2
    assert shell.run(f"test -e {UKI_DIR}/{GEN3_BAD_UKI}").rc == 0
    assert 3 in bad_gens(shell.check("aios status"))


def test_09_a_second_apply_without_rebooting_succeeds_and_leaks_no_mounts(machine: Machine) -> None:
    """No stale state (mounts, candidate, lock) from the earlier applies blocks a new one.
    It also brings systemd-boot up to date: both copies on the ESP first get another version,
    which breaks their signatures too, so the firmware would refuse them. test_12 then
    reboots with Secure Boot on and unlocks with the TPM (PCR 7), through the new copy."""
    shell = machine.shell
    assert shell is not None
    assert_no_aios_mounts(shell, "mounts left in the host namespace")
    loaders = "/efi/EFI/systemd/systemd-bootx64.efi /efi/EFI/BOOT/BOOTX64.EFI"
    versions = f"grep -aoh 'LoaderInfo: systemd-boot [^ ]*' {loaders} | sort -u"
    current = shell.check(versions)
    shell.check(f"sed -i 's/LoaderInfo: systemd-boot ./LoaderInfo: systemd-boot 0/' {loaders}")
    assert shell.check(versions) != current
    assert "reboot to activate gen-" in shell.check(apply("--yes --upgrade"), APPLY_TIMEOUT)
    assert shell.check(versions) == current
    assert shell.check("find /efi -name '*.tmp'") == ""
    assert_no_aios_mounts(shell, "the second apply leaked mounts")


def test_10_a_repo_signed_with_the_runtime_keyring_is_refused(machine: Machine) -> None:
    """(i) Code scanning alert #58: root re-signs aios-local's database with pacman's master key
    from the live /etc, which runtime root can read. Every build makes a fresh keyring that
    does not know that key, so the apply fails at packages and no generation appears."""
    shell = machine.shell
    assert shell is not None
    repo = "/persist/aios/repo"
    before = shell.check("aios gen list")
    shell.check(f"cp -a {repo}/aios-local.db.tar.gz.sig /root/db.sig.orig")
    shell.check(
        "gpg --homedir /etc/pacman.d/gnupg --batch --yes --detach-sign "
        f"--output {repo}/aios-local.db.tar.gz.sig {repo}/aios-local.db.tar.gz"
    )
    # A real attacker changes the database too; a newer mtime makes pacman -Sy fetch it (and
    # its signature) instead of keeping the copy it already verified.
    shell.check(f"touch {repo}/aios-local.db.tar.gz")
    result = shell.run(apply("--yes --upgrade"), APPLY_TIMEOUT)
    shell.check(f"cp -a /root/db.sig.orig {repo}/aios-local.db.tar.gz.sig")
    assert result.rc != 0, result.output
    assert "step packages failed" in result.output, result.output
    assert shell.check("aios gen list") == before
    assert_no_aios_mounts(shell, "the refused apply leaked mounts")


def test_11_the_signing_keys_are_locked_and_ukis_carry_a_pcr_signature(machine: Machine) -> None:
    """(j) Code scanning alerts #57 and #67: no signing key lies in the clear anywhere on the
    system; they are in the LUKS2 keystore, which a wrong passphrase does not open, and every
    UKI carries a PCR 11 signature."""
    shell = machine.shell
    assert shell is not None
    assert shell.check("find / /persist /efi -xdev -name db.key 2>/dev/null; true") == ""
    assert shell.check("find /var/lib/sbctl -mindepth 1 2>/dev/null | head -1; true") == ""
    shell.check("cryptsetup isLuks --type luks2 /persist/aios/keys/signing.luks")
    for uki in shell.check("ls /efi/EFI/Linux/").split():
        # The file goes right after the verb: ukify's verb and files are one argparse
        # positional, which an option in between cuts short ("unrecognized arguments").
        sections = shell.check(f"ukify inspect /efi/EFI/Linux/{uki} --json=short")
        assert ".pcrsig" in sections and ".pcrpkey" in sections, f"{uki}: {sections}"
    result = shell.run(apply("--yes --upgrade", "wrong-passphrase"), APPLY_TIMEOUT)
    assert result.rc != 0, result.output
    assert "wrong signing passphrase" in result.output, result.output
    assert "mount-top" not in result.output, "a wrong passphrase stops before any work"
    assert shell.run("findmnt /run/aios/top").rc != 0


def test_12_the_tpm_unlocks_the_disk_with_the_signed_pcr_policy(machine: Machine) -> None:
    """(k) Code scanning alerts #57 and #67: aios tpm enroll binds the disk to PCR 7 and to
    the PCR 11 policy of the keystore's key, with a PIN. The next boot unlocks with the PIN
    alone: the UKI's PCR signature matches in the initrd. Last: from here every boot asks
    for the PIN."""
    shell = machine.shell
    assert shell is not None
    result = shell.run_answering(
        "aios tpm enroll",
        [
            (r"Signing passphrase: ", SIGNING),
            (r"[Pp]assphrase for disk", LUKS),
            (r"TPM2 PIN", PIN),
            (r"TPM2 PIN", PIN),
        ],
        180,
    )
    assert result.rc == 0, result.output
    assert "TPM2 + PIN enrolled" in result.output, result.output
    uuid = shell.check("tr ' ' '\\n' </proc/cmdline | sed -n 's/^rd.luks.name=\\([^=]*\\)=aios$/\\1/p'")
    tokens = shell.check(f"cryptsetup luksDump --dump-json-metadata /dev/disk/by-uuid/{uuid}")
    assert re.search(r'"tpm2-pcrs"\s*:\s*\[\s*7\s*\]', tokens), tokens
    assert re.search(r'"tpm2_pubkey_pcrs"\s*:\s*\[\s*11\s*\]', tokens), tokens

    shell.send_only("systemctl reboot")
    machine.boot_with_pin()


def test_13_a_tampered_generation_image_does_not_boot(machine: Machine) -> None:
    """(l) Code scanning alert #59: nothing root writes to a generation on disk runs at a
    later boot. One byte of gen-5's usr.erofs changes after the apply; dm-verity refuses the
    block against the root hash in the signed UKI, so each of 3 boots stops in the initrd,
    and the next boot is gen-4, the newest generation with boot tries left."""
    shell = machine.shell
    assert shell is not None
    shell.check(REMOVE_FAIL_HEALTH)
    assert "reboot to activate gen-0005" in shell.check(apply(), APPLY_TIMEOUT)
    top = "/run/e2e-top"
    shell.check(f"mkdir -p {top} && mount -o subvolid=5 /dev/mapper/aios {top}")
    shell.check(f"btrfs property set -ts {top}/@gens/0005 ro false")
    # The first byte of the EROFS superblock (offset 1024), in the image's first data block.
    image = f"{top}/@gens/0005/usr.erofs"
    shell.check(f"head -c 1 /dev/zero | dd of={image} bs=1 seek=1024 count=1 conv=notrunc status=none")
    shell.check(f"sync && umount {top}")

    shell.send_only("systemctl reboot")
    for attempt in range(1, 4):
        if attempt > 1:
            machine.power_cycle()
        machine.serial.expect(BOOT_PIN_PROMPT, BOOT_TIMEOUT)
        time.sleep(0.5)
        machine.serial.sendline(PIN)
        machine.serial.expect(TAMPERED_BOOT, BOOT_TIMEOUT)
    machine.power_cycle()
    shell = machine.boot_with_pin()

    assert machine.gen() == 4
    assert_verified_usr(shell)
    assert shell.run(f"test -e {UKI_DIR}/{GEN5_BAD_UKI}").rc == 0
    assert 5 in bad_gens(shell.check("aios status"))
