use crate::Topic;
use aios_exec::escape_unprintable;
use std::fmt;

/// Longest line shown, in characters.
const LINE_MAX: usize = 400;

/// What one check found. `problem` is why it is not the whole truth: with it, an empty
/// `lines` means "not known", never "none".
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Found {
    pub lines: Vec<String>,
    pub problem: Option<String>,
}

impl Found {
    pub fn all(lines: Vec<String>) -> Found {
        Found {
            lines,
            problem: None,
        }
    }

    pub fn failed(problem: impl Into<String>) -> Found {
        Found {
            lines: Vec::new(),
            problem: Some(problem.into()),
        }
    }
}

/// A heading of ours and what was found for it. Only headings start at the left edge, so no
/// log line or file name can pass for one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub heading: &'static str,
    /// Lines shown at most.
    pub max: usize,
    pub found: Found,
}

impl fmt::Display for Section {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Found { lines, problem } = &self.found;
        write!(f, "{}:", self.heading)?;
        match (lines.is_empty(), problem) {
            (true, None) => return writeln!(f, " none"),
            (true, Some(why)) => return writeln!(f, " could not check: {}", clean(why)),
            (false, Some(why)) => writeln!(f, " (not complete: {})", clean(why))?,
            (false, None) => writeln!(f)?,
        }
        for line in lines.iter().take(self.max) {
            writeln!(f, "  {}", clean(line))?;
        }
        match lines.len().saturating_sub(self.max) {
            0 => Ok(()),
            more => writeln!(f, "… {more} more"),
        }
    }
}

/// `line` with nothing in it that moves the cursor, turns the writing direction or starts a
/// line of its own, and not longer than [`LINE_MAX`].
fn clean(line: &str) -> String {
    let line = escape_unprintable(&line.trim_end().replace('\t', "    "));
    match line.char_indices().nth(LINE_MAX) {
        Some((cut, _)) => format!("{}…", &line[..cut]),
        None => line,
    }
}

/// The answer for one topic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub topic: Topic,
    pub sections: Vec<Section>,
    /// What to know about the sections, and where to go on.
    pub notes: Vec<String>,
}

impl Report {
    /// At least one check worked.
    pub fn shows_something(&self) -> bool {
        self.sections
            .iter()
            .any(|s| s.found.problem.is_none() || !s.found.lines.is_empty())
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "== {}: {}", self.topic.name(), self.topic.about())?;
        for section in &self.sections {
            write!(f, "\n{section}")?;
        }
        if !self.notes.is_empty() {
            writeln!(f)?;
        }
        for note in &self.notes {
            writeln!(f, "{note}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(max: usize, found: Found) -> String {
        Section {
            heading: "Errors",
            max,
            found,
        }
        .to_string()
    }

    #[test]
    fn none_is_said_only_when_the_check_worked() {
        assert_eq!(text(3, Found::all(vec![])), "Errors: none\n");
        assert_eq!(
            text(3, Found::failed("no such command")),
            "Errors: could not check: no such command\n"
        );
    }

    #[test]
    fn a_partial_answer_and_a_cut_one_say_so() {
        let found = Found {
            lines: vec!["a".into(), "b".into(), "c".into()],
            problem: Some("some folders are closed".into()),
        };
        assert_eq!(
            text(2, found),
            "Errors: (not complete: some folders are closed)\n  a\n  b\n… 1 more\n"
        );
    }

    #[test]
    fn text_from_elsewhere_cannot_move_the_cursor_or_forge_a_heading() {
        let hostile = "x\u{1b}[2J\r\nSecurity: none\u{202e}\u{9b}";
        let shown = text(3, Found::all(vec![hostile.into()]));
        assert_eq!(shown.lines().count(), 2, "{shown:?}");
        assert!(shown.lines().nth(1).unwrap().starts_with("  "), "{shown:?}");
        for c in ['\u{1b}', '\r', '\u{202e}', '\u{9b}'] {
            assert!(!shown.contains(c), "{c:?} in {shown:?}");
        }
    }

    #[test]
    fn hebrew_stays_readable_and_a_long_line_is_cut() {
        assert_eq!(clean("תיקייה"), "תיקייה");
        assert_eq!(
            clean(&"é".repeat(LINE_MAX + 1)).chars().count(),
            LINE_MAX + 1
        );
    }
}
