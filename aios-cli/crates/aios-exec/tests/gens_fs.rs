use aios_exec::gens_fs::{check_gen, list_gen_names, list_gens, list_image_tmps};
use aios_exec::{FakeRunner, Layout};
use aios_gen::GenId;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

/// A layout in a tempdir with an empty `@gens`.
fn machine() -> (TempDir, Layout) {
    let dir = tempfile::tempdir().unwrap();
    let layout = Layout::under(dir.path());
    fs::create_dir_all(layout.gens()).unwrap();
    (dir, layout)
}

/// A runner that counts every directory as a subvolume.
fn subvolumes() -> FakeRunner {
    let mut fake = FakeRunner::new();
    fake.emulate_subvolumes();
    fake
}

/// `@gens/NNNN` holding `usr.erofs` and `usr.verity`.
fn complete(layout: &Layout, n: u32) -> PathBuf {
    let dir = layout.gen_dir(GenId(n));
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("usr.erofs"), "erofs").unwrap();
    fs::write(dir.join("usr.verity"), "verity").unwrap();
    dir
}

fn ids(ns: &[u32]) -> Vec<GenId> {
    ns.iter().map(|&n| GenId(n)).collect()
}

#[test]
fn a_complete_generation_is_listed() {
    let (_dir, l) = machine();
    complete(&l, 1);
    let fake = subvolumes();
    assert_eq!(check_gen(&fake, &l, GenId(1)), Ok(()));
    assert_eq!(list_gens(&fake, &l).unwrap(), ids(&[1]));
    assert_eq!(list_gen_names(&l).unwrap(), ids(&[1]));
    assert!(fake.calls().is_empty(), "nothing runs");
}

#[test]
fn check_gen_names_the_first_problem() {
    let (_dir, l) = machine();
    complete(&l, 9);
    let gens = l.gens();
    // 2: a symlink to a complete generation
    symlink("0009", gens.join("0002")).unwrap();
    // 3: a regular file (emulation counts only directories)
    fs::write(gens.join("0003"), "x").unwrap();
    // 4: no image at all
    fs::create_dir(gens.join("0004")).unwrap();
    // 5: usr.erofs is a symlink to a regular file
    let dir = complete(&l, 5);
    fs::remove_file(dir.join("usr.erofs")).unwrap();
    symlink("../0009/usr.erofs", dir.join("usr.erofs")).unwrap();
    // 6: usr.erofs is a directory
    let dir = complete(&l, 6);
    fs::remove_file(dir.join("usr.erofs")).unwrap();
    fs::create_dir(dir.join("usr.erofs")).unwrap();
    // 7: no usr.verity
    let dir = complete(&l, 7);
    fs::remove_file(dir.join("usr.verity")).unwrap();
    // 8: usr.verity is a symlink
    let dir = complete(&l, 8);
    fs::remove_file(dir.join("usr.verity")).unwrap();
    symlink("../0009/usr.verity", dir.join("usr.verity")).unwrap();
    // 10: usr.verity is a directory
    let dir = complete(&l, 10);
    fs::remove_file(dir.join("usr.verity")).unwrap();
    fs::create_dir(dir.join("usr.verity")).unwrap();

    let fake = subvolumes();
    let cases = [
        (1, "@gens/0001 is missing"),
        (2, "@gens/0002 is a symlink, not a subvolume"),
        (3, "@gens/0003 is not a subvolume"),
        (4, "@gens/0004 has no usr.erofs"),
        (5, "@gens/0005/usr.erofs is not a regular file"),
        (6, "@gens/0006/usr.erofs is not a regular file"),
        (7, "@gens/0007 has no usr.verity"),
        (8, "@gens/0008/usr.verity is not a regular file"),
        (10, "@gens/0010/usr.verity is not a regular file"),
    ];
    for (n, problem) in cases {
        assert_eq!(check_gen(&fake, &l, GenId(n)), Err(problem.to_string()));
    }
    assert_eq!(check_gen(&fake, &l, GenId(9)), Ok(()));
    assert_eq!(list_gens(&fake, &l).unwrap(), ids(&[9]));
    assert_eq!(
        list_gen_names(&l).unwrap(),
        ids(&[2, 3, 4, 5, 6, 7, 8, 9, 10])
    );
}

#[test]
fn a_plain_directory_is_not_a_subvolume() {
    // Without emulation the fake applies the real check (inode 256), which no plain
    // directory passes.
    let (_dir, l) = machine();
    complete(&l, 1);
    let fake = FakeRunner::new();
    assert_eq!(
        check_gen(&fake, &l, GenId(1)),
        Err("@gens/0001 is not a subvolume".to_string())
    );
    assert_eq!(list_gens(&fake, &l).unwrap(), []);
    assert_eq!(list_gen_names(&l).unwrap(), ids(&[1]));
}

#[test]
fn listings_are_ascending_and_skip_other_names() {
    let (_dir, l) = machine();
    for n in [12, 3, 1000, 1, 100] {
        complete(&l, n);
    }
    // an in-flight image, complete-looking, and a stale one that is a plain file
    let tmp = l.image_tmp(GenId(4));
    fs::create_dir(&tmp).unwrap();
    fs::write(tmp.join("usr.erofs"), "erofs").unwrap();
    fs::write(tmp.join("usr.verity"), "verity").unwrap();
    fs::write(l.image_tmp(GenId(2)), "x").unwrap();
    for junk in [
        "0000",
        "007",
        "00070",
        "abcd",
        "0007.tmp",
        ".0007",
        ".007.tmp",
        ".0000.tmp",
        ".0007.tmp.x",
        "@usr-gen-0005",
    ] {
        fs::create_dir(l.gens().join(junk)).unwrap();
    }
    let fake = subvolumes();
    assert_eq!(list_gens(&fake, &l).unwrap(), ids(&[1, 3, 12, 100, 1000]));
    assert_eq!(list_gen_names(&l).unwrap(), ids(&[1, 3, 12, 100, 1000]));
    assert_eq!(list_image_tmps(&l).unwrap(), ids(&[2, 4]));
}

#[test]
fn an_empty_gens_lists_nothing() {
    let (_dir, l) = machine();
    let fake = subvolumes();
    assert_eq!(list_gens(&fake, &l).unwrap(), []);
    assert_eq!(list_gen_names(&l).unwrap(), []);
    assert_eq!(list_image_tmps(&l).unwrap(), []);
}

#[test]
fn a_missing_gens_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let l = Layout::under(dir.path());
    let fake = subvolumes();
    let missing = format!("{} is missing", l.gens().display());
    assert_eq!(list_gen_names(&l).unwrap_err().to_string(), missing);
    assert_eq!(list_image_tmps(&l).unwrap_err().to_string(), missing);
    assert_eq!(list_gens(&fake, &l).unwrap_err().to_string(), missing);
    assert_eq!(
        check_gen(&fake, &l, GenId(1)),
        Err("@gens/0001 is missing".to_string())
    );
}

#[test]
fn other_io_errors_name_the_path() {
    let dir = tempfile::tempdir().unwrap();
    let l = Layout::under(dir.path());
    fs::create_dir_all(&l.top).unwrap();
    fs::write(l.gens(), "not a directory").unwrap();
    let fake = subvolumes();
    let gens: &Path = &l.gens();
    let err = list_gen_names(&l).unwrap_err().to_string();
    assert!(err.starts_with(&format!("{}: ", gens.display())), "{err}");
    let err = list_image_tmps(&l).unwrap_err().to_string();
    assert!(err.starts_with(&format!("{}: ", gens.display())), "{err}");
    let err = check_gen(&fake, &l, GenId(1)).unwrap_err();
    let gen_dir = l.gen_dir(GenId(1));
    assert!(
        err.starts_with(&format!("{}: ", gen_dir.display())),
        "{err}"
    );
}

#[test]
fn an_unreadable_generation_fails_the_listing() {
    // An I/O error is not an incomplete generation: listing it as one would let gc delete
    // the UKIs of a generation that may be fine.
    let (_dir, l) = machine();
    complete(&l, 1);
    let dir = complete(&l, 2);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    let readable = fs::symlink_metadata(dir.join("usr.erofs")).is_ok();
    let fake = subvolumes();
    let (check, list) = (check_gen(&fake, &l, GenId(2)), list_gens(&fake, &l));
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    if readable {
        return; // root reads anything; nothing to check
    }
    let erofs = dir.join("usr.erofs");
    let denied = format!("{}: Permission denied (os error 13)", erofs.display());
    assert_eq!(check, Err(denied.clone()));
    assert_eq!(list.unwrap_err().to_string(), denied);
}

/// `read_dir` follows a symlink, and gc deletes what the listings name: a symlinked `@gens`
/// would hand it another tree. The initrd refuses one too (verified boot spec 2026-12-18
/// §4.3).
#[test]
fn a_symlinked_gens_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let l = Layout::under(dir.path());
    fs::create_dir_all(&l.top).unwrap();
    let elsewhere = dir.path().join("elsewhere");
    for name in ["0001", ".0002.tmp"] {
        fs::create_dir_all(elsewhere.join(name)).unwrap();
    }
    fs::write(elsewhere.join("0001/usr.erofs"), "erofs").unwrap();
    fs::write(elsewhere.join("0001/usr.verity"), "verity").unwrap();
    symlink(&elsewhere, l.gens()).unwrap();
    let fake = subvolumes();
    let refused = format!("{} is a symlink, not a subvolume", l.gens().display());
    assert_eq!(list_gen_names(&l).unwrap_err().to_string(), refused);
    assert_eq!(list_image_tmps(&l).unwrap_err().to_string(), refused);
    assert_eq!(list_gens(&fake, &l).unwrap_err().to_string(), refused);
    assert_eq!(
        check_gen(&fake, &l, GenId(1)),
        Err("@gens is a symlink, not a subvolume".to_string())
    );
    // Dangling, too.
    fs::remove_file(l.gens()).unwrap();
    symlink("missing", l.gens()).unwrap();
    assert_eq!(list_gen_names(&l).unwrap_err().to_string(), refused);
    assert!(fake.calls().is_empty());
}
