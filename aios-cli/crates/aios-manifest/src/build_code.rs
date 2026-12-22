//! `/etc` paths whose content a program apply runs executes or loads as code (code scanning
//! alert #92). Root can edit the manifest, and apply runs with the signing keys unlocked,
//! so `[files]` may not write there: apply runs no code the manifest supplies. Everything
//! else in `/etc` is ordinary configuration, which the plan lists before apply asks.

use crate::FileEntry;
use std::path::Path;

/// Each path, with what a build does with it. The programs a build runs in the candidate
/// read the candidate's `/etc`: this manifest's once the build has rendered it, the
/// previous generation's (this manifest's at the last apply) while pacman upgrades.
const BUILD_CODE: &[(&str, &str)] = &[
    (
        "/etc/mkinitcpio.conf.d",
        "mkinitcpio appends each *.conf here to mkinitcpio.conf and sources the result as shell",
    ),
    (
        "/etc/mkinitcpio.d",
        "mkinitcpio and its pacman hook source the presets here as shell",
    ),
    (
        "/etc/initcpio",
        "mkinitcpio sources the hook scripts here ahead of its own and runs the post hooks",
    ),
    (
        "/etc/vconsole.conf",
        "mkinitcpio's keymap, consolefont and sd-vconsole hooks source it as shell (aios \
         writes it from [system] keymap)",
    ),
    (
        "/etc/locale.conf",
        "mkinitcpio's keymap hook sources it as shell (aios writes it from [system] locale)",
    ),
    (
        "/etc/ld.so.preload",
        "the dynamic loader loads the libraries it lists into every program apply runs",
    ),
    (
        "/etc/ld.so.cache",
        "the dynamic loader looks up in it every library a program apply runs needs",
    ),
    (
        "/etc/ld.so.conf",
        "ldconfig, which glibc's pacman hook runs, builds ld.so.cache from the directories it \
         lists",
    ),
    (
        "/etc/ld.so.conf.d",
        "ldconfig, which glibc's pacman hook runs, builds ld.so.cache from the directories \
         these list",
    ),
    (
        "/etc/kernel",
        "aios writes the UKI's cmdline here, and a symlink in its place would decide where \
         that cmdline is written and read; kernel-install's plugins and uki.conf live here \
         too",
    ),
    (
        "/etc/pacman.d/hooks",
        "pacman runs each hook's Exec as root while apply installs packages",
    ),
    (
        "/etc/pacman.d/gnupg",
        "gpg reads gpg.conf here, which can name programs it runs (agent-program, \
         dirmngr-program), when pacman verifies packages; apply's keyring step deletes the \
         directory, but bootstrap's package step comes before it",
    ),
    (
        "/etc/tmpfiles.d",
        "systemd's pacman hook runs `systemd-tmpfiles --create` while apply installs \
         packages, and its lines write, copy and link files anywhere, over the programs \
         apply runs next too",
    ),
    (
        "/etc/systemd/ukify.conf",
        "ukify reads it while the PCR key is bound, and it can add an initrd, a stub or a \
         signing key to the UKI apply signs",
    ),
    (
        "/etc/ssl/openssl.cnf",
        "OpenSSL reads it in the programs apply runs that use it (pacman's downloads, \
         ukify, systemd-measure) and loads the providers and engines it names",
    ),
    (
        "/etc/pkcs11",
        "p11-kit loads the module each file here names into the `trust extract` that the \
         ca-certificates pacman hook runs",
    ),
    (
        "/etc/udev/hwdb.d",
        "systemd's pacman hook compiles these into /usr/lib/udev/hwdb.bin, which mkinitcpio \
         copies into the initramfs, where they set device properties before the root is \
         unlocked",
    ),
    (
        "/etc/dkms",
        "dkms sources its framework.conf here as shell when its pacman hook builds modules",
    ),
];

/// Why the `[files]` entry `entry` at `path` would put code into a build, if it would. An
/// entry may not sit at a [`BUILD_CODE`] path or below one, and a symlink may not sit at a
/// directory above one, which decides where that path leads. A symlink to `/dev/null` reads
/// as an empty file (the way a package's file is masked, such as a pacman hook), so it is
/// allowed anywhere. Paths compare component by component, so `//` and `/./` change
/// nothing.
pub(crate) fn refusal(path: &str, entry: &FileEntry) -> Option<String> {
    let symlink = entry.symlink.as_deref();
    if symlink.is_some_and(|target| Path::new(target) == Path::new("/dev/null")) {
        return None;
    }
    let path = Path::new(path);
    BUILD_CODE.iter().find_map(|(code, why)| {
        let code_path = Path::new(code);
        if path == code_path {
            Some(format!("not allowed: {why}"))
        } else if path.starts_with(code_path) {
            Some(format!(
                "not allowed under {code}: {why}; only a symlink to /dev/null, which masks a \
                 package's file, may go there"
            ))
        } else if symlink.is_some() && code_path.starts_with(path) {
            Some(format!(
                "may not be a symlink: it decides where {code} leads, and {why}"
            ))
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file() -> FileEntry {
        FileEntry {
            source: Some("files/x".to_string()),
            symlink: None,
            mode: None,
            owner: None,
            group: None,
        }
    }

    fn symlink(target: &str) -> FileEntry {
        FileEntry {
            source: None,
            symlink: Some(target.to_string()),
            ..file()
        }
    }

    #[test]
    fn every_path_is_absolute_under_etc_and_has_a_reason() {
        for (path, why) in BUILD_CODE {
            assert!(path.starts_with("/etc/") && !path.ends_with('/'), "{path}");
            assert!(!why.is_empty(), "{path}");
        }
    }

    #[test]
    fn a_file_at_or_below_a_path_and_a_symlink_above_one_are_refused() {
        let at = refusal("/etc/ld.so.preload", &file()).unwrap();
        assert!(at.starts_with("not allowed: the dynamic loader"), "{at}");
        let below = refusal("/etc/initcpio/install/evil", &symlink("/persist/x")).unwrap();
        assert!(
            below.starts_with("not allowed under /etc/initcpio: "),
            "{below}"
        );
        // Code scanning alert #112.
        let hwdb = refusal("/etc/udev/hwdb.d/90-x.hwdb", &file()).unwrap();
        assert!(
            hwdb.starts_with("not allowed under /etc/udev/hwdb.d: "),
            "{hwdb}"
        );
        let above = refusal("/etc/pacman.d", &symlink("/persist/aios/repo")).unwrap();
        assert!(
            above.starts_with("may not be a symlink: it decides where /etc/pacman.d/hooks leads"),
            "{above}"
        );
    }

    #[test]
    fn a_symlink_to_dev_null_is_allowed_anywhere() {
        for path in [
            "/etc/pacman.d/hooks/90-mkinitcpio-install.hook",
            "/etc/tmpfiles.d/x.conf",
            "/etc/ld.so.preload",
            "/etc/pacman.d",
        ] {
            assert_eq!(refusal(path, &symlink("/dev/null")), None, "{path}");
            assert_eq!(refusal(path, &symlink("/dev//null")), None, "{path}");
        }
    }

    #[test]
    fn a_file_above_a_path_or_beside_one_is_allowed() {
        for path in [
            "/etc/pacman.d",
            "/etc/pacman.d/mirrorlist",
            "/etc/pacman.d/hooks.bak",
            "/etc/ld.so.conf.d.bak",
            "/etc/initcpio-notes",
            "/etc/systemd/system/x.service",
            "/etc/ssl/certs/x.pem",
            "/etc/kernelx",
            "/etc/udev/rules.d/70-x.rules",
        ] {
            assert_eq!(refusal(path, &file()), None, "{path}");
        }
        assert_eq!(refusal("/etc/ssl/certs", &symlink("/etc/x")), None);
    }
}
