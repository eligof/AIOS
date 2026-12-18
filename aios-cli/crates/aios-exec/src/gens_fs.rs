//! The generations in `@gens` (spec 2026-12-18 §4.1), read from the mounted top level. A
//! generation is complete when `@gens/NNNN` is a subvolume holding `usr.erofs` and
//! `usr.verity` as regular files. `@gens` itself must not be a symlink, as in the initrd
//! (§4.3). Nothing here is trusted: the root hash lives only in the signed UKI cmdline.

use crate::{CommandRunner, ExecError, Layout};
use aios_gen::{parse_gen_dir, parse_image_tmp, GenId};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

/// The files a complete generation holds, in the order [`check_gen`] checks them.
const IMAGE_FILES: [&str; 2] = ["usr.erofs", "usr.verity"];

/// Every generation named in `@gens` (`NNNN`), complete or not, ascending. In-flight images
/// (`.NNNN.tmp`) are not generations. The next id is the highest + 1.
pub fn list_gen_names(layout: &Layout) -> Result<Vec<GenId>, ExecError> {
    list_parsed(layout, parse_gen_dir)
}

/// Every in-flight image in `@gens` (`.NNNN.tmp`), ascending.
pub fn list_image_tmps(layout: &Layout) -> Result<Vec<GenId>, ExecError> {
    list_parsed(layout, parse_image_tmp)
}

/// The complete generations in `@gens`, ascending. An I/O error while checking one fails the
/// listing, so it never passes for an incomplete generation.
pub fn list_gens(runner: &dyn CommandRunner, layout: &Layout) -> Result<Vec<GenId>, ExecError> {
    let mut complete = Vec::new();
    for gen in list_gen_names(layout)? {
        if inspect(runner, layout, gen)?.is_ok() {
            complete.push(gen);
        }
    }
    Ok(complete)
}

/// `Ok` iff generation `gen` is complete: `@gens` is not a symlink, `@gens/NNNN` is a
/// subvolume root, not a symlink, and holds `usr.erofs` and `usr.verity` as regular files
/// (not symlinks). `Err` names the first problem, or the path and error of a failed file
/// access.
pub fn check_gen(runner: &dyn CommandRunner, layout: &Layout, gen: GenId) -> Result<(), String> {
    inspect(runner, layout, gen).unwrap_or_else(|e| Err(e.to_string()))
}

/// [`check_gen`]'s verdict, with a failed file access as the outer `Err`.
fn inspect(
    runner: &dyn CommandRunner,
    layout: &Layout,
    gen: GenId,
) -> Result<Result<(), String>, ExecError> {
    if is_symlink(&layout.gens())? {
        return Ok(Err("@gens is a symlink, not a subvolume".to_string()));
    }
    let name = gen.gens_dir();
    let dir = layout.gen_dir(gen);
    let problem = match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_symlink() => "is a symlink, not a subvolume",
        Ok(meta) if !runner.is_subvolume_root(&meta) => "is not a subvolume",
        Ok(_) => return check_files(&dir, &name),
        Err(e) if e.kind() == ErrorKind::NotFound => "is missing",
        Err(e) => return Err(ExecError::io(&dir, e)),
    };
    Ok(Err(format!("{name} {problem}")))
}

/// The image files in generation directory `dir`, named `name` in problems.
fn check_files(dir: &Path, name: &str) -> Result<Result<(), String>, ExecError> {
    for file in IMAGE_FILES {
        let path = dir.join(file);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_file() => {}
            Ok(_) => return Ok(Err(format!("{name}/{file} is not a regular file"))),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Ok(Err(format!("{name} has no {file}")))
            }
            Err(e) => return Err(ExecError::io(&path, e)),
        }
    }
    Ok(Ok(()))
}

/// Something is at `path` and it is a symlink (`lstat`). Nothing there is not one.
fn is_symlink(path: &Path) -> Result<bool, ExecError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(meta.file_type().is_symlink()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(ExecError::io(path, e)),
    }
}

/// The ids `parse` finds among the entry names of `@gens`, ascending. A symlinked `@gens` is
/// refused: `read_dir` would follow it, and gc deletes what is listed.
fn list_parsed(layout: &Layout, parse: fn(&str) -> Option<GenId>) -> Result<Vec<GenId>, ExecError> {
    let gens = layout.gens();
    if is_symlink(&gens)? {
        return Err(ExecError(format!(
            "{} is a symlink, not a subvolume",
            gens.display()
        )));
    }
    let entries = match fs::read_dir(&gens) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(ExecError(format!("{} is missing", gens.display())))
        }
        Err(e) => return Err(ExecError::io(&gens, e)),
    };
    let mut ids = Vec::new();
    for entry in entries {
        let name = entry.map_err(|e| ExecError::io(&gens, e))?.file_name();
        ids.extend(name.to_str().and_then(parse));
    }
    ids.sort_unstable();
    Ok(ids)
}
