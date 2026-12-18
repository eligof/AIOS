use super::{copy_tree, mkdir, Run};
use crate::layout::generation_dir;
use crate::{btrfs, generation_etc, run_ok, Cmd, ExecError};
use aios_plan::GENERATION_TOML;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

impl Run<'_> {
    /// Verified boot spec 2026-12-18 §4.2: build the generation in `@gens/.NNNN.tmp`, which
    /// finalize renames to `@gens/NNNN`. The candidate's `/etc` goes into its `/usr`
    /// (`/usr/lib/aios/generation/etc`, replacing the copy the booted image brought along),
    /// `generation.toml` next to the image (for `aios gen list`; never trusted), then the
    /// EROFS image of `/usr` and its dm-verity hash tree. The root hash, which only the
    /// signed UKI cmdline carries, is kept for `uki`. No fsync here: finalize's `btrfs
    /// filesystem sync` after the rename flushes both files before any UKI is installed.
    pub(super) fn image(&mut self) -> Result<(), ExecError> {
        let (runner, l) = (self.ctx.runner, self.ctx.layout);
        let tmp = l.image_tmp(self.gen);
        btrfs::create(runner, &tmp)?;
        self.image_tmp = true;

        let usr = l.cand.join("usr");
        let dir = generation_dir(&usr);
        remove(&dir)?;
        if let Some(parent) = dir.parent() {
            mkdir(parent)?;
        }
        let io = |e: std::io::Error| ExecError::io(&dir, e);
        fs::create_dir(&dir).map_err(io)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(io)?;
        copy_tree(runner, &l.cand.join("etc"), &generation_etc(&usr))?;

        let meta = l.cand.join(GENERATION_TOML.trim_start_matches('/'));
        fs::copy(&meta, tmp.join("generation.toml")).map_err(|e| ExecError::io(&meta, e))?;

        let (erofs, verity) = (tmp.join("usr.erofs"), tmp.join("usr.verity"));
        let mkfs = Cmd::new("mkfs.erofs")
            .arg("-zzstd")
            .arg_path(&erofs)
            .arg_path(&usr);
        run_ok(runner, &mkfs)?;
        let format = Cmd::new("veritysetup")
            .arg("format")
            .arg_path(&erofs)
            .arg_path(&verity);
        let out = run_ok(runner, &format)?;
        self.usrhash = Some(parse_root_hash(&out.stdout_text())?);
        Ok(())
    }
}

/// Remove whatever is at `path`, if anything: a directory tree, or a file or symlink (never
/// what a symlink points to).
fn remove(path: &Path) -> Result<(), ExecError> {
    let io = |e: std::io::Error| ExecError::io(path, e);
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(path).map_err(io),
        Ok(_) => fs::remove_file(path).map_err(io),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io(e)),
    }
}

/// The root hash in what `veritysetup format` printed: the value of its only `Root hash:`
/// line, which must be 64 lowercase hex digits (a sha256 digest, as `aios-root.sh` requires
/// of `aios.usrhash=`). Anything else is an error quoting what was found.
fn parse_root_hash(stdout: &str) -> Result<String, ExecError> {
    let found: Vec<&str> = stdout
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Root hash:"))
        .map(str::trim)
        .collect();
    match found.as_slice() {
        [] => Err(ExecError::new("veritysetup printed no \"Root hash:\" line")),
        [hash]
            if hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) =>
        {
            Ok(hash.to_string())
        }
        [other] => Err(ExecError(format!(
            "veritysetup printed the root hash {other:?}, not 64 lowercase hex digits"
        ))),
        several => Err(ExecError(format!(
            "veritysetup printed {} \"Root hash:\" lines: {}",
            several.len(),
            several
                .iter()
                .map(|h| format!("{h:?}"))
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "4392712c1a9e0f8d7b6a5c4e3d2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f";

    /// What `veritysetup format` prints (cryptsetup 2.7), with `root` as the root hash line.
    fn format_output(root: &str) -> String {
        format!(
            "VERITY header information for /run/aios/top/@gens/.0008.tmp/usr.verity\n\
             UUID:            \t2b2c9e3a-4f2e-4b8e-9c71-0d4e5f6a7b8c\n\
             Hash type:       \t1\n\
             Data blocks:     \t262144\n\
             Data block size: \t4096\n\
             Hash blocks:     \t2065\n\
             Hash block size: \t4096\n\
             Hash algorithm:  \tsha256\n\
             Salt:            \t9f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0\n\
             {root}\n"
        )
    }

    #[test]
    fn the_root_hash_line_gives_the_hash() {
        let out = format_output(&format!("Root hash:      \t{HASH}"));
        assert_eq!(parse_root_hash(&out), Ok(HASH.to_string()));
        let out = format_output(&format!("  Root hash:{HASH}  \r"));
        assert_eq!(parse_root_hash(&out), Ok(HASH.to_string()));
    }

    #[test]
    fn a_hash_that_is_not_64_lowercase_hex_digits_is_refused() {
        let upper = HASH.to_uppercase();
        let (short, long) = (&HASH[1..], format!("{HASH}0"));
        let spaced = format!("{} {}", &HASH[..32], &HASH[32..]);
        let nonhex = format!("{}g", &HASH[1..]);
        for bad in [upper.as_str(), short, &long, &spaced, &nonhex, ""] {
            let out = format_output(&format!("Root hash:      \t{bad}"));
            assert_eq!(
                parse_root_hash(&out),
                Err(ExecError(format!(
                    "veritysetup printed the root hash {bad:?}, not 64 lowercase hex digits"
                )))
            );
        }
    }

    #[test]
    fn exactly_one_root_hash_line_is_needed() {
        let out = format_output("");
        assert_eq!(
            parse_root_hash(&out),
            Err(ExecError::new("veritysetup printed no \"Root hash:\" line"))
        );
        let other = HASH.replace('4', "5");
        let out = format_output(&format!("Root hash: {HASH}\nRoot hash: {other}"));
        assert_eq!(
            parse_root_hash(&out),
            Err(ExecError(format!(
                "veritysetup printed 2 \"Root hash:\" lines: {HASH:?}, {other:?}"
            )))
        );
        let out = format_output(&format!("Root hash: {HASH}\nRoot hash: {HASH}"));
        assert!(parse_root_hash(&out).is_err(), "even when they agree");
    }

    #[test]
    fn control_characters_in_what_was_found_are_escaped() {
        let out = format_output("Root hash: \u{1b}[2Jgone");
        assert_eq!(
            parse_root_hash(&out),
            Err(ExecError::new(
                "veritysetup printed the root hash \"\\u{1b}[2Jgone\", not 64 lowercase hex digits"
            ))
        );
    }
}
