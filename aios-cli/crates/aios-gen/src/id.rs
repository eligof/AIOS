use std::fmt;
use std::str::FromStr;

/// Generation number. Displayed zero-padded to 4 digits so lexical order equals numeric order.
///
/// Prefer `GenId::new`; the tuple field is public for tests and literals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GenId(pub u32);

/// Highest representable generation (4 digits).
pub const MAX_GEN: u32 = 9999;

impl GenId {
    /// `Some` only for `1..=MAX_GEN`.
    pub const fn new(n: u32) -> Option<GenId> {
        if n >= 1 && n <= MAX_GEN {
            Some(GenId(n))
        } else {
            None
        }
    }

    pub const fn get(self) -> u32 {
        self.0
    }

    /// `@gens/NNNN`, the generation's subvolume, relative to the top level (spec 2026-12-18
    /// §4.1).
    pub fn gens_dir(self) -> String {
        format!("@gens/{self}")
    }

    /// `@gens/.NNNN.tmp`, where apply builds the generation's image before it renames it to
    /// [`GenId::gens_dir`].
    pub fn image_tmp(self) -> String {
        format!("@gens/.{self}.tmp")
    }
}

impl fmt::Display for GenId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        debug_assert!(
            self.0 >= 1 && self.0 <= MAX_GEN,
            "GenId out of range: {}",
            self.0
        );
        write!(f, "{:04}", self.0)
    }
}

impl FromStr for GenId {
    type Err = String;

    /// Accepts exactly four ASCII digits with a value of at least 1.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() != 4 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("generation id must be 4 digits, got {s:?}"));
        }
        let n: u32 = s
            .parse()
            .map_err(|e| format!("bad generation id {s:?}: {e}"))?;
        if n == 0 {
            return Err("generation id 0000 is not valid".to_string());
        }
        Ok(GenId(n))
    }
}

/// The generation an entry of `@gens` names: exactly `NNNN` (a name, not a path; spec
/// 2026-12-18 §4.1).
pub fn parse_gen_dir(name: &str) -> Option<GenId> {
    name.parse().ok()
}

/// The generation an in-flight image in `@gens` belongs to: exactly `.NNNN.tmp`.
pub fn parse_image_tmp(name: &str) -> Option<GenId> {
    name.strip_prefix('.')?.strip_suffix(".tmp")?.parse().ok()
}

/// Next generation id (max + 1), or `None` once `MAX_GEN` is used.
pub fn next_id(existing: &[GenId]) -> Option<GenId> {
    let max = existing.iter().map(|g| g.0).max().unwrap_or(0);
    if max > MAX_GEN {
        return None;
    }
    GenId::new(max.checked_add(1)?)
}

/// The generation named by `aios.gen=NNNN` tokens on a kernel cmdline.
///
/// The kernel and systemd honour the last occurrence, and manifest `extra_cmdline` is appended
/// after ours, so duplicates are suspect. Returns `None` if there is no token, if any token
/// fails to parse, or if the parsed values disagree; `Some` only when every token names the
/// same generation.
pub fn gen_from_cmdline(cmdline: &str) -> Option<GenId> {
    let mut found: Option<GenId> = None;
    for value in cmdline
        .split_whitespace()
        .filter_map(|token| token.strip_prefix("aios.gen="))
    {
        let id: GenId = value.parse().ok()?;
        match found {
            Some(prev) if prev != id => return None,
            _ => found = Some(id),
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_is_zero_padded() {
        assert_eq!(GenId(7).to_string(), "0007");
        assert_eq!(GenId(1234).to_string(), "1234");
    }

    #[test]
    fn parse_requires_four_digits_and_nonzero() {
        assert_eq!("0007".parse::<GenId>(), Ok(GenId(7)));
        assert!("7".parse::<GenId>().is_err());
        assert!("00007".parse::<GenId>().is_err());
        assert!("0000".parse::<GenId>().is_err());
        assert!("00a7".parse::<GenId>().is_err());
        assert!("+007".parse::<GenId>().is_err());
    }

    #[test]
    fn generation_paths_in_gens() {
        assert_eq!(GenId(7).gens_dir(), "@gens/0007");
        assert_eq!(GenId(1234).gens_dir(), "@gens/1234");
        assert_eq!(GenId(7).image_tmp(), "@gens/.0007.tmp");
    }

    #[test]
    fn parse_gen_dir_names() {
        assert_eq!(parse_gen_dir("0007"), Some(GenId(7)));
        assert_eq!(parse_gen_dir("9999"), Some(GenId(9999)));
        for name in [
            "007",
            "00070",
            "abcd",
            ".0007.tmp",
            "0007.tmp",
            "0000",
            "",
            "+007",
            "@gens/0007",
        ] {
            assert_eq!(parse_gen_dir(name), None, "{name:?}");
        }
    }

    #[test]
    fn parse_image_tmp_names() {
        assert_eq!(parse_image_tmp(".0007.tmp"), Some(GenId(7)));
        for name in [
            "0007.tmp",
            ".007.tmp",
            ".0000.tmp",
            ".0007.tmp.x",
            ".0007",
            "0007",
            "..0007.tmp",
            ".tmp",
            "@gens/.0007.tmp",
        ] {
            assert_eq!(parse_image_tmp(name), None, "{name:?}");
        }
    }

    #[test]
    fn gens_entry_names_round_trip() {
        let gen = GenId(42);
        let dir = gen.gens_dir();
        let tmp = gen.image_tmp();
        assert_eq!(
            parse_gen_dir(dir.strip_prefix("@gens/").unwrap()),
            Some(gen)
        );
        assert_eq!(
            parse_image_tmp(tmp.strip_prefix("@gens/").unwrap()),
            Some(gen)
        );
    }

    #[test]
    fn next_id_is_max_plus_one() {
        assert_eq!(next_id(&[]), Some(GenId(1)));
        assert_eq!(next_id(&[GenId(1), GenId(5), GenId(3)]), Some(GenId(6)));
        assert_eq!(next_id(&[GenId(MAX_GEN)]), None);
    }

    #[test]
    fn next_id_never_overflows() {
        assert_eq!(next_id(&[GenId(u32::MAX)]), None);
        assert_eq!(next_id(&[GenId(1), GenId(MAX_GEN + 1)]), None);
    }

    #[test]
    fn new_validates_range() {
        assert_eq!(GenId::new(0), None);
        assert_eq!(GenId::new(10000), None);
        assert_eq!(GenId::new(1), Some(GenId(1)));
        assert_eq!(GenId::new(9999), Some(GenId(9999)));
        assert_eq!(GenId(42).get(), 42);
    }

    #[test]
    fn duplicate_cmdline_tokens() {
        assert_eq!(gen_from_cmdline("aios.gen=0001 aios.gen=0002"), None);
        assert_eq!(
            gen_from_cmdline("aios.gen=0003 quiet aios.gen=0003"),
            Some(GenId(3))
        );
        assert_eq!(gen_from_cmdline("aios.gen=0003 aios.gen=bad"), None);
        assert_eq!(gen_from_cmdline("aios.gen=bad aios.gen=0003"), None);
    }

    #[test]
    fn gen_from_cmdline_finds_token() {
        let cmdline = "rd.luks.name=x=aios root=/dev/mapper/aios aios.gen=0042 quiet";
        assert_eq!(gen_from_cmdline(cmdline), Some(GenId(42)));
        assert_eq!(gen_from_cmdline("quiet splash"), None);
        assert_eq!(gen_from_cmdline("aios.gen=42"), None);
        assert_eq!(gen_from_cmdline("xaios.gen=0042"), None);
    }
}
