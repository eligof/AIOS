use super::{read_ukis, with_top};
use crate::{gens_fs, run_ok, Cmd, CommandRunner, ExecError, Layout};
use aios_gen::{Flavor, GenId, UkiName};

/// Make generation `gen` the default boot entry (`bootctl set-default`, spec §4.2). Needs
/// its main-kernel UKI on the ESP, not marked bad (its boot counter ran out) unless
/// `force`, and a complete `@gens/NNNN`, checked with the top level mounted read-only
/// ([`gens_fs::check_gen`]; verified boot spec 2026-12-18 §4.4): no symlink and nothing but
/// a subvolume holding both image files as regular files, as the initrd requires. Returns
/// the entry id. Nothing in `@gens` is touched.
pub fn rollback(
    runner: &dyn CommandRunner,
    layout: &Layout,
    gen: GenId,
    force: bool,
) -> Result<String, ExecError> {
    let mains: Vec<UkiName> = read_ukis(&layout.uki_dir())?
        .into_iter()
        .map(|u| u.name)
        .filter(|name| name.gen == gen && name.flavor == Flavor::Main)
        .collect();
    let entry = mains
        .first()
        .map(UkiName::entry_id)
        .ok_or_else(|| ExecError(format!("no boot entry for gen-{gen}")))?;
    if !force && mains.iter().any(UkiName::is_bad) {
        return Err(ExecError(format!(
            "gen-{gen} is marked bad (its boot tries ran out); use --force to boot it anyway"
        )));
    }
    with_top(runner, layout, true, |top| {
        gens_fs::check_gen(runner, top, gen)
            .map_err(|problem| ExecError(format!("gen-{gen} is not installed: {problem}")))
    })?;
    run_ok(runner, &Cmd::new("bootctl").args(["set-default", &entry]))?;
    Ok(entry)
}
