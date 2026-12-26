//! Everything `aios` does to the running system, behind [`CommandRunner`], so every test
//! runs without root against a [`FakeRunner`] and tempdirs.

mod apply;
pub mod btrfs;
mod error;
pub mod etcfs;
mod facts;
pub mod gens_fs;
pub mod home;
pub mod keystore;
mod layout;
mod manifest_tree;
pub mod ops;
mod probe;
mod runner;
mod steps;
mod sys;
pub mod tpm;
mod trust;

pub use apply::{apply, ApplyCtx, ApplyOutcome, Mode};
pub use error::ExecError;
pub use facts::{read_hashes, MachineFacts};
pub use layout::{generation_etc, hardening_cmdline, skeleton, Layout};
pub use manifest_tree::{freeze_manifest, ManifestTree};
pub use probe::{parse_unit_state, read_etc_entry, DirProbe};
pub use runner::{
    escape_unprintable, run_ok, status_error, Cmd, CommandRunner, Effect, FakeRunner, Output,
    RealRunner, SUBVOLUME_ROOT_INO,
};
pub use steps::{Step, StepError};
pub use sys::{
    days_since_epoch, luks_uuid_from_cmdline, parse_df_avail, parse_efivar_utf16, rfc3339_utc,
    sha256_file, sha256_hex, unit_file_name,
};
pub use trust::check_trusted_dirs;
