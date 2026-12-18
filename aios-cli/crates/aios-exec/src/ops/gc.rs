use super::{with_top, BootState};
use crate::{btrfs, gens_fs, CommandRunner, ExecError, Layout};
use aios_gen::{gc_select, Flavor, GenId};
use std::collections::BTreeSet;
use std::fs;

/// Where gc runs, which decides the generation it must spare as booted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GcMode {
    /// On a running AIOS system (`aios gc`, apply's ESP-space gc): the generation
    /// `aios.gen=` names is booted. Without one, gc refuses to delete anything.
    Running,
    /// `aios bootstrap`'s ESP-space gc, on a target nothing has booted from yet.
    Bootstrap,
}

/// `aios gc`: mount the top level, delete old and unbootable generations
/// ([`gc_mounted`]), then every in-flight image (`@gens/.NNNN.tmp`) a failed or interrupted
/// apply left: `aios gc` holds the exclusive lock, so no apply is building one (verified
/// boot spec 2026-12-18 §4.2). Those deletes are not synced: an image that comes back after
/// a power loss is deleted again. Unmount. Returns the deleted generations, ascending.
pub fn gc(
    runner: &dyn CommandRunner,
    layout: &Layout,
    keep: usize,
) -> Result<Vec<GenId>, ExecError> {
    with_top(runner, layout, false, |top| {
        let deleted = gc_mounted(runner, top, keep, GcMode::Running)?;
        for gen in gens_fs::list_image_tmps(top)? {
            btrfs::delete_recursive(runner, &top.image_tmp(gen))?;
        }
        Ok(deleted)
    })
}

/// Delete generations (`@gens/NNNN`) beyond the newest `keep`, never the booted one, the
/// default (the `bootctl` override and the newest good one) or gen-1. Also delete every
/// generation that can't boot, except the booted one (verified boot spec 2026-12-18 §4.4):
/// an incomplete `@gens/NNNN` ([`gens_fs::check_gen`]), a complete one without a main UKI
/// on the ESP, and UKIs whose generation is not complete. A UKI of an incomplete generation
/// never counts as the newest good one either. In-flight images (`@gens/.NNNN.tmp`) are
/// never touched: apply's `esp-space` step runs this while its own image is one. A
/// generation's UKIs go first, and the ESP directory is fsynced before `@gens/NNNN` is
/// deleted, so no UKI outlives its generation even after a power loss; a `btrfs filesystem
/// sync` makes the deletes durable. A symlink or anything else that is not a subvolume at a
/// generation's name fails the delete ([`btrfs::delete_recursive`]). Needs the top level
/// mounted. Returns every generation something was deleted of, ascending. In
/// [`GcMode::Running`] it refuses when the booted generation is unknown, and in
/// [`GcMode::Bootstrap`] there is none to spare.
pub fn gc_mounted(
    runner: &dyn CommandRunner,
    layout: &Layout,
    keep: usize,
    mode: GcMode,
) -> Result<Vec<GenId>, ExecError> {
    let state = BootState::read(layout)?;
    let booted = match mode {
        GcMode::Running => Some(state.booted.ok_or_else(|| {
            ExecError::new("cannot determine the booted generation; refusing to garbage-collect")
        })?),
        GcMode::Bootstrap => None,
    };
    let names = gens_fs::list_gen_names(layout)?;
    let complete = gens_fs::list_gens(runner, layout)?;
    let mains: BTreeSet<GenId> = state
        .ukis
        .iter()
        .filter(|u| u.name.flavor == Flavor::Main)
        .map(|u| u.name.gen)
        .collect();
    let newest = state
        .ukis
        .iter()
        .filter(|u| u.name.flavor == Flavor::Main && !u.name.is_bad())
        .map(|u| u.name.gen)
        .filter(|gen| complete.contains(gen))
        .max();
    let protected: Vec<GenId> = [booted, state.default_override, newest]
        .into_iter()
        .flatten()
        .collect();
    let mut doomed = gc_select(&complete, keep, &protected);
    let unbootable = names
        .iter()
        .copied()
        .chain(state.ukis.iter().map(|u| u.name.gen))
        .filter(|gen| !(complete.contains(gen) && mains.contains(gen)))
        .filter(|gen| Some(*gen) != booted);
    doomed.extend(unbootable);
    doomed.sort();
    doomed.dedup();
    for gen in &doomed {
        let ukis: Vec<_> = state.ukis.iter().filter(|u| u.name.gen == *gen).collect();
        for uki in &ukis {
            let path = layout.uki_dir().join(&uki.file);
            fs::remove_file(&path).map_err(|e| ExecError::io(&path, e))?;
        }
        if !ukis.is_empty() {
            runner.sync_dir(&layout.uki_dir())?;
        }
        btrfs::delete_recursive(runner, &layout.gen_dir(*gen))?;
    }
    if !doomed.is_empty() {
        btrfs::filesystem_sync(runner, &layout.top)?;
    }
    Ok(doomed)
}
