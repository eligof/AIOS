//! Shared fixtures. Each test binary uses a different subset, hence the `allow`.
#![allow(dead_code)]

/// A manifest that passes every validation rule given the tempdir layout built in `validate.rs`.
pub const VALID: &str = r#"[system]
hostname = "nightcity"
timezone = "Asia/Jerusalem"
locale = "en_US.UTF-8"
keymap = "us"

[kernel]
default = "linux-cachyos"
fallback = "linux-cachyos-lts"
lockdown = "integrity"
extra_cmdline = []

[packages]
install = ["base", "zsh", "git"]

[services]
enable = ["NetworkManager"]

[files]
"/etc/pacman.conf" = { source = "files/pacman.conf" }
"/etc/mkinitcpio.conf" = { source = "files/mkinitcpio.conf" }
"/etc/nftables.conf" = { source = "files/nftables.conf", mode = "0600" }
"/etc/pacman.d/hooks/90-mkinitcpio-install.hook" = { symlink = "/dev/null" }

[persist]
directories = ["/var/lib/NetworkManager", "/var/cache/pacman/pkg"]
files = []

[users.eli]
uid = 1000
groups = ["wheel"]
shell = "/usr/bin/zsh"

[users.eli.home]
".zshrc" = "home/eli/zshrc"
".config/autostart/" = "home/eli/autostart/"
"#;

/// The `files/mkinitcpio.conf` that `VALID` declares: settings and comments only.
pub const MKINITCPIO_CONF: &str = "# managed by AIOS
MODULES=(btrfs)
BINARIES=()
FILES=()
HOOKS=(base systemd autodetect microcode modconf kms keyboard sd-vconsole block sd-encrypt filesystems aios)
COMPRESSION=\"zstd\"
";

/// The `files/pacman.conf` that `VALID` declares: every repo signed, the local one's
/// database too, the mirrorlist a package file.
pub const PACMAN_CONF: &str = "[options]
DBPath   = /usr/lib/pacman/
HookDir  = /etc/pacman.d/hooks/
SigLevel = Required DatabaseOptional

[core]
Include = /etc/pacman.d/mirrorlist

[aios-local]
SigLevel = Required DatabaseRequired
Server = file:///persist/aios/repo
";
