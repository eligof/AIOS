//! The manifest's files under `/etc/modprobe.d` (code scanning alert #107). mkinitcpio's
//! `modconf` hook copies them into the initramfs, and kmod runs the shell line of an
//! `install` or `remove` command as root whenever it loads or unloads that module: in the
//! initramfs, that is before the root is unlocked, with the TPM able to unseal it, at every
//! boot. Root can edit the manifest, so those two commands are refused; the rest of what
//! the files say (`options`, `blacklist`, `alias`, `softdep`) is data.

/// The kmod commands that run a shell line (modprobe.d(5)).
const COMMANDS: &[&str] = &["install", "remove"];

/// Every `install` or `remove` command in the modprobe.d `text`, each naming its line.
pub(crate) fn problems(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut lines = text.split('\n').enumerate();
    while let Some((i, first)) = lines.next() {
        // kmod joins a line that ends in `\` with the next, dropping both, before it reads
        // the command.
        let mut line = first.to_string();
        while line.ends_with('\\') {
            line.pop();
            match lines.next() {
                Some((_, next)) => line.push_str(next),
                None => break,
            }
        }
        // kmod's tokenizer splits at blanks only, so a command may follow leading blanks.
        let cmd = line.split([' ', '\t']).find(|w| !w.is_empty());
        if let Some(cmd) = cmd.filter(|c| COMMANDS.contains(c)) {
            out.push(format!(
                "line {}: `{cmd}` runs a shell command as root whenever the module is \
                 loaded or unloaded, in the initramfs too (mkinitcpio's modconf hook)",
                i + 1
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::problems;

    #[test]
    fn data_passes() {
        let text = "# AIOS
options snd_hda_intel power_save=1
blacklist nouveau
  alias pci:v000010DEd* nvidia
softdep nvidia_drm pre: nvidia
options i915 \\
    enable_guc=3
# install x /bin/sh
";
        assert_eq!(problems(text), Vec::<String>::new());
    }

    #[test]
    fn install_and_remove_are_refused() {
        for (text, line) in [
            ("install btrfs /bin/sh -c 'id'\n", 1),
            ("remove btrfs /bin/true\n", 1),
            ("# c\n  install btrfs /bin/true\n", 2),
            ("\tinstall\tbtrfs /bin/true\n", 1),
            // A command split over lines is one command.
            ("ins\\\ntall btrfs /bin/true\n", 1),
            ("blacklist x\n\\\ninstall btrfs /bin/true\n", 2),
        ] {
            let got = problems(text);
            assert!(
                got.len() == 1 && got[0].starts_with(&format!("line {line}: `")),
                "{text:?}: {got:#?}"
            );
        }
    }
}
