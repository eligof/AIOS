use crate::MachineFacts;
use crate::{
    days_since_epoch, generation_etc, read_hashes, CommandRunner, DirProbe, ExecError, Layout,
};
use aios_gen::gen_from_cmdline;
use aios_manifest::Manifest;
use aios_plan::{build_plan, Inputs, Plan};
use std::fs;
use std::path::Path;
use std::time::SystemTime;

/// `aios plan`: diff the manifest against the booted generation. Its `/etc` comes from the
/// booted, verified image (`/usr/lib/aios/generation/etc`, with no top-level mount; verified
/// boot spec 2026-12-18 §4.4), packages and units from the running system. Renders with the
/// booted generation's id, so a generation built from this exact manifest shows "no
/// changes". `repo_root` holds the manifest's sources: the repo itself, or the tree apply
/// builds from.
pub fn plan(
    runner: &dyn CommandRunner,
    layout: &Layout,
    repo_root: &Path,
    manifest: &Manifest,
    facts: &MachineFacts,
    now: SystemTime,
) -> Result<Plan, ExecError> {
    let cmdline = fs::read_to_string(&layout.proc_cmdline)
        .map_err(|e| ExecError::io(&layout.proc_cmdline, e))?;
    let booted = gen_from_cmdline(&cmdline).ok_or_else(|| {
        ExecError::new(
            "cannot tell the booted generation: no single aios.gen= on the kernel cmdline",
        )
    })?;
    let ctx = facts.render_ctx(booted)?;
    let hashes = read_hashes(layout, manifest)?;
    let etc = generation_etc(&layout.usr);
    if !etc.is_dir() {
        return Err(ExecError(format!("{} is missing", etc.display())));
    }
    let probe = DirProbe::new(etc, runner, None);
    let inputs = Inputs {
        manifest,
        repo_root,
        ctx: &ctx,
        hashes: &hashes,
        today_days: days_since_epoch(now),
    };
    build_plan(&inputs, &probe).map_err(|e| ExecError(e.to_string()))
}
