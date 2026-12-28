use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "aios",
    version,
    about = "Change an AIOS system through its manifest: plan, apply, roll back"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show what `aios apply` would change compared with the booted generation
    Plan,
    /// Build the next generation from the manifest (also a full system upgrade)
    Apply {
        /// Do not ask for confirmation
        #[arg(long)]
        yes: bool,
        /// Build a new generation even if the manifest has no changes: a full
        /// `pacman -Syu` with the same manifest
        #[arg(long)]
        upgrade: bool,
    },
    /// Show the booted, default and bad generations and runtime changes to /etc
    Status,
    /// Inspect generations
    Gen {
        #[command(subcommand)]
        command: GenCommand,
    },
    /// Boot generation N at the next reboot (no generation is touched)
    Rollback {
        /// Generation number, e.g. 7 or 0007
        #[arg(value_parser = clap::value_parser!(u32).range(1..=9999))]
        gen: u32,
        /// Boot it even if it is marked bad (it failed to boot and has no tries left)
        #[arg(long)]
        force: bool,
    },
    /// Delete old generations
    Gc {
        /// Number of newest generations to keep
        #[arg(long, default_value_t = 5)]
        keep: usize,
    },
    /// Set a user's password hash (used from the next apply)
    Passwd {
        /// User declared in the manifest
        user: String,
    },
    /// Secure Boot key management
    Secureboot {
        #[command(subcommand)]
        command: EnrollCommand,
    },
    /// TPM2 unlock of the LUKS volume
    Tpm {
        #[command(subcommand)]
        command: EnrollCommand,
    },
    /// The signing keystore: the Secure Boot and PCR signing keys, locked by the signing
    /// passphrase
    Keys {
        #[command(subcommand)]
        command: KeysCommand,
    },
    /// Managed home paths (`[users.<u>.home]`)
    Home {
        #[command(subcommand)]
        command: HomeCommand,
    },
    /// Look something up on this computer: read-only, offline, no root needed. Without a
    /// question: the list of topics
    Ask {
        /// A topic, e.g. `storage`, or a question in your own words, which needs the local
        /// model (`[ask] model = true` in the manifest)
        #[arg(value_name = "QUESTION")]
        question: Vec<String>,
        /// Download the local model, 2.7 GB (root)
        #[arg(long, conflicts_with = "question")]
        get_model: bool,
        /// For aios-model-server.service: is this file the model `--get-model` downloads?
        #[arg(long, hide = true, value_name = "FILE", conflicts_with_all = ["question", "get_model"])]
        check_model: Option<PathBuf>,
    },
    /// Repair something, with an administrator's password for each repair. Without a repair:
    /// what is possible now
    Fix {
        /// `restart SERVICE`, `network`, `usb NUMBER`, or what is wrong in your own words, which
        /// needs the local model (`[ask] model = true` in the manifest)
        #[arg(value_name = "REPAIR")]
        repair: Vec<String>,
        /// Show the log of repairs and check that nobody changed it (root)
        #[arg(long, conflicts_with = "repair")]
        log: bool,
    },
    /// Installer only: build gen-1 in a mounted btrfs top level
    Bootstrap {
        /// Mount point of the new filesystem's top level (subvolid=5)
        #[arg(long)]
        target: PathBuf,
        /// Mount point of the new ESP
        #[arg(long)]
        esp: PathBuf,
        /// The manifest file, normally <target>/@persist/aios/config/manifest.toml; its
        /// directory is the manifest repo
        #[arg(long)]
        manifest: PathBuf,
        /// UUID of the LUKS2 partition (`cryptsetup luksUUID <partition>`)
        #[arg(long)]
        luks_uuid: String,
        /// The signing keys, unlocked: a directory holding `sbctl/` and `pcr/` (the
        /// installer's tmpfs)
        #[arg(long)]
        keys: PathBuf,
    },
}

impl Command {
    /// Mounts the top level, read-write or (plan, status, gen list, rollback's check) at
    /// its own read-only `ro.<pid>`, so it runs in a private mount namespace
    /// (`Context::private_mounts`): not even a SIGKILL leaves a mount in the host's.
    pub fn needs_private_mounts(&self) -> bool {
        matches!(
            self,
            Command::Plan
                | Command::Status
                | Command::Gen { .. }
                | Command::Apply { .. }
                | Command::Bootstrap { .. }
                | Command::Gc { .. }
                | Command::Rollback { .. }
                | Command::Secureboot { .. }
                | Command::Tpm { .. }
                | Command::Keys { .. }
        )
    }
}

#[derive(Debug, Subcommand)]
pub enum GenCommand {
    /// List generations: id, created, manifest commit, boot state, kernels
    List,
}

#[derive(Debug, Subcommand)]
pub enum KeysCommand {
    /// Installer only: seal a directory holding `sbctl/` and `pcr/` into a new keystore;
    /// the signing passphrase on stdin
    Seal {
        #[arg(long)]
        from: PathBuf,
        #[arg(long)]
        store: PathBuf,
    },
    /// Change the signing passphrase
    Passwd,
}

#[derive(Debug, Subcommand)]
pub enum HomeCommand {
    /// At boot (aios-home.service): bind each managed home path read-only, renaming aside
    /// whatever was planted in its way
    Bind,
}

#[derive(Debug, Subcommand)]
pub enum EnrollCommand {
    /// Enroll (see `aios <command> enroll --help`)
    Enroll,
}

#[cfg(test)]
mod tests {
    use super::Cli;
    use clap::Parser;

    fn needs_private_mounts(args: &[&str]) -> bool {
        let cli = Cli::try_parse_from(std::iter::once("aios").chain(args.iter().copied()))
            .unwrap_or_else(|e| panic!("{args:?}: {e}"));
        cli.command.needs_private_mounts()
    }

    /// Every command that mounts anything, read-only ones included, so that even a
    /// SIGKILL can't leave a mount behind in the host's namespace.
    #[test]
    fn every_command_that_mounts_runs_in_a_private_namespace() {
        for args in [
            &["plan"][..],
            &["status"],
            &["gen", "list"],
            &["apply", "--yes"],
            &["rollback", "7"],
            &["gc"],
            &[
                "bootstrap",
                "--target",
                "/mnt",
                "--esp",
                "/mnt/efi",
                "--manifest",
                "/mnt/m.toml",
                "--luks-uuid",
                "u",
                "--keys",
                "/run/k",
            ],
            // The unlocked keys' tmpfs and binds stay in the command's namespace.
            &["secureboot", "enroll"],
            &["tpm", "enroll"],
            &["keys", "passwd"],
            &["keys", "seal", "--from", "/run/k", "--store", "/mnt/k.luks"],
        ] {
            assert!(needs_private_mounts(args), "{args:?}");
        }
        for args in [
            &["passwd", "eli"][..],
            // Its binds are for the host's namespace (base ISO spec §4.4).
            &["home", "bind"],
            &["ask", "storage"],
            &["fix", "network"],
            &["fix", "--log"],
        ] {
            assert!(!needs_private_mounts(args), "{args:?}");
        }
    }
}
