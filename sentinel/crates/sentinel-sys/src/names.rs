//! Kernel text that holds names users choose: of a program, a control group,
//! a mount point. Nothing makes those UTF-8, and one byte that is not had the
//! whole file refused: a process in such a control group was not frozen, and
//! with such a mount the rules on `/dev/shm` and `/tmp` were gone.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

/// U+10F780 to U+10F7FF, which no script uses, stand for the bytes 0x80 to
/// 0xff where those are no UTF-8. Where a name has one of these characters
/// itself, its bytes have stand-ins as well, so that no two names read alike.
const STAND_INS: u32 = 0x10_f700;

fn stand_in(byte: u8) -> char {
    char::from_u32(STAND_INS + u32::from(byte)).unwrap_or(char::REPLACEMENT_CHARACTER)
}

/// The byte `c` stands for, if it is a stand-in.
fn stands_for(c: char) -> Option<u8> {
    let byte = u8::try_from(u32::from(c).checked_sub(STAND_INS)?).ok()?;
    (byte >= 0x80).then_some(byte)
}

/// `bytes` as text: UTF-8 as it is, any other byte as a stand-in.
/// [`bytes_of`] turns it back.
pub fn text_of(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for part in bytes.utf8_chunks() {
        for c in part.valid().chars() {
            if stands_for(c).is_some() {
                out.extend(c.encode_utf8(&mut [0; 4]).bytes().map(stand_in));
            } else {
                out.push(c);
            }
        }
        out.extend(part.invalid().iter().copied().map(stand_in));
    }
    out
}

/// The bytes [`text_of`] made `text` of.
pub fn bytes_of(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for c in text.chars() {
        match stands_for(c) {
            Some(byte) => out.push(byte),
            None => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    out
}

/// The path [`text_of`] made `text` of.
pub fn path_of(text: &str) -> PathBuf {
    OsString::from_vec(bytes_of(text)).into()
}

/// A file of kernel text, whatever is in it ([`text_of`]).
pub fn read(path: impl AsRef<Path>) -> std::io::Result<String> {
    Ok(text_of(&std::fs::read(path)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_bytes_become_text_and_come_back() {
        let all: Vec<u8> = (0..=255).collect();
        let cut = &"שלום".as_bytes()[..3];
        for name in [
            &b"/user.slice/a b"[..],
            b"",
            &all,
            cut,
            b"x\xff",
            b"\xff\xfe\xc3",
        ] {
            let text = text_of(name);
            assert_eq!(bytes_of(&text), name, "{text:?}");
        }
        for plain in [
            "/user.slice/app-x\\x2dy.scope",
            "קובץ",
            "\u{fffd}",
            "\u{10ffff}",
        ] {
            assert_eq!(text_of(plain.as_bytes()), plain, "text stays as it is");
        }
    }

    /// Two names never read as one: a user could otherwise have what Sentinel does to one of
    /// their control groups done to another.
    #[test]
    fn no_name_can_pass_for_another() {
        let odd = b"x\xff";
        let same = text_of(odd);
        assert_ne!(same.as_bytes(), odd);
        let posing = text_of(same.as_bytes());
        assert_ne!(posing, same);
        assert_eq!(bytes_of(&posing), same.as_bytes());
    }

    #[test]
    fn a_file_is_read_whatever_it_holds() {
        let dir = tempfile::tempdir().unwrap();
        let odd = dir.path().join(path_of(&text_of(b"n\xff")));
        std::fs::write(&odd, b"0::/x\xff\nnext\n").unwrap();
        let text = read(&odd).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert_eq!(bytes_of(text.lines().next().unwrap()), b"0::/x\xff");
        assert!(read(dir.path().join("missing")).is_err());
    }
}
