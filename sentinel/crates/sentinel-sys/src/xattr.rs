//! Notes on files, in their extended attributes.

use std::ffi::CStr;
use std::io;
use std::path::Path;

use crate::fileid::cpath;

/// Note `value` on `path` as `name`; an empty value takes the note away.
pub fn set(path: &Path, name: &CStr, value: &[u8]) -> io::Result<()> {
    let path = cpath(path)?;
    // SAFETY: C strings, and a buffer of the length given.
    let rc = unsafe {
        if value.is_empty() {
            libc::removexattr(path.as_ptr(), name.as_ptr())
        } else {
            let (at, len) = (value.as_ptr().cast(), value.len());
            libc::setxattr(path.as_ptr(), name.as_ptr(), at, len, 0)
        }
    };
    if rc == 0 {
        return Ok(());
    }
    match io::Error::last_os_error() {
        e if value.is_empty() && e.raw_os_error() == Some(libc::ENODATA) => Ok(()),
        e => Err(e),
    }
}

/// What is noted on `path` as `name`; nothing, when there is no such note.
pub fn get(path: &Path, name: &CStr) -> io::Result<Vec<u8>> {
    let path = cpath(path)?;
    // As long as a value may be (`XATTR_SIZE_MAX`).
    let mut value = vec![0u8; 65_536];
    // SAFETY: C strings, and a buffer of the length given.
    let n = unsafe {
        libc::getxattr(
            path.as_ptr(),
            name.as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    if n < 0 {
        return match io::Error::last_os_error() {
            e if e.raw_os_error() == Some(libc::ENODATA) => Ok(Vec::new()),
            e => Err(e),
        };
    }
    value.truncate(n as usize);
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_note_is_there_until_it_is_taken_away() {
        // Where user attributes are kept: a tmpfs has them since Linux 6.6.
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let (path, name) = (dir.path(), c"user.aios-test");
        assert_eq!(get(path, name).unwrap(), b"");
        set(path, name, b"").unwrap();
        for value in [&b"one"[..], b"\xff\0", b"1"] {
            set(path, name, value).unwrap();
            assert_eq!(get(path, name).unwrap(), value);
        }
        set(path, name, b"").unwrap();
        assert_eq!(get(path, name).unwrap(), b"");
        assert!(get(Path::new("/nonexistent"), name).is_err());
        assert!(set(Path::new("/nonexistent"), name, b"").is_err());
    }
}
