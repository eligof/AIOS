use super::{with_top, BootState};
use crate::sys::{O_NOFOLLOW, O_NONBLOCK};
use crate::{gens_fs, CommandRunner, ExecError, Layout};
use aios_gen::{GenId, GenerationMeta};
use std::fs;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// The largest `generation.toml` `aios gen list` reads.
const META_READ_MAX: u64 = 64 << 10;

/// One line of `aios gen list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenRow {
    pub gen: GenId,
    /// From `generation.toml`; `?` when it can't be read.
    pub created: String,
    pub commit: String,
    pub kernels: Vec<String>,
    /// Any of `booted`, `default`, `bad`.
    pub states: Vec<&'static str>,
}

/// `aios gen list`: mount the top level read-only, read every generation, unmount.
pub fn gen_list(runner: &dyn CommandRunner, layout: &Layout) -> Result<Vec<GenRow>, ExecError> {
    with_top(runner, layout, true, |top| gen_rows(runner, top))
}

/// Every complete generation in `@gens` of the (mounted) top level, ascending
/// ([`gens_fs::list_gens`]), with what its `@gens/NNNN/generation.toml` says (verified boot
/// spec 2026-12-18 §4.2). That file is for display only and never trusted.
pub fn gen_rows(runner: &dyn CommandRunner, layout: &Layout) -> Result<Vec<GenRow>, ExecError> {
    let state = BootState::read(layout)?;
    let bad = state.bad();
    let gens = gens_fs::list_gens(runner, layout)?;
    Ok(gens
        .into_iter()
        .map(|gen| {
            let meta = read_meta(&layout.gen_dir(gen).join("generation.toml"));
            let mut states = Vec::new();
            if state.booted == Some(gen) {
                states.push("booted");
            }
            if state.default_gen() == Some(gen) {
                states.push("default");
            }
            if bad.contains(&gen) {
                states.push("bad");
            }
            let unknown = || "?".to_string();
            GenRow {
                gen,
                created: meta.as_ref().map_or_else(unknown, |m| m.created.clone()),
                commit: meta
                    .as_ref()
                    .map_or_else(unknown, |m| m.manifest_commit.clone()),
                kernels: meta.map(|m| m.kernels).unwrap_or_default(),
                states,
            }
        })
        .collect())
}

/// The generation metadata at `path`, if it is a regular file of at most
/// [`META_READ_MAX`] bytes that parses. It is read through one descriptor, opened without
/// following a symlink or waiting on a FIFO: whatever is in `@gens` can't make the listing
/// read something else, hang or fill memory.
fn read_meta(path: &Path) -> Option<GenerationMeta> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > META_READ_MAX {
        return None;
    }
    let mut text = String::new();
    file.take(META_READ_MAX).read_to_string(&mut text).ok()?;
    GenerationMeta::from_toml(&text).ok()
}

/// The `aios gen list` table.
pub fn render_gen_list(rows: &[GenRow]) -> String {
    let mut out = format!(
        "{:<4}  {:<20}  {:<7}  {:<14}  KERNELS\n",
        "GEN", "CREATED", "COMMIT", "STATE"
    );
    for row in rows {
        let states = if row.states.is_empty() {
            "-".to_string()
        } else {
            row.states.join(",")
        };
        out.push_str(&format!(
            "{:<4}  {:<20}  {:<7}  {:<14}  {}\n",
            row.gen.to_string(),
            row.created,
            row.commit,
            states,
            row.kernels.join(", ")
        ));
    }
    out
}
