//! Characters that stand for bytes which are no UTF-8, in names users choose:
//! of a program, a control group, a mount point (`sentinel_sys::names`).

/// U+10F780 to U+10F7FF, which no script uses, stand for the bytes 0x80 to
/// 0xff where those are no UTF-8.
const STAND_INS: u32 = 0x10_f700;

/// What stands for `byte`.
pub fn of(byte: u8) -> char {
    char::from_u32(STAND_INS + u32::from(byte)).unwrap_or(char::REPLACEMENT_CHARACTER)
}

/// The byte `c` stands for, if it is a stand-in.
pub fn byte(c: char) -> Option<u8> {
    let byte = u8::try_from(u32::from(c).checked_sub(STAND_INS)?).ok()?;
    (byte >= 0x80).then_some(byte)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stand_in_stands_for_one_byte() {
        for b in 0x80..=0xff {
            assert_eq!(byte(of(b)), Some(b));
        }
        for c in ['a', '\u{fffd}', '\u{10f77f}', '\u{10f800}', '\u{10ffff}'] {
            assert_eq!(byte(c), None, "{c:?}");
        }
    }
}
