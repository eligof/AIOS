//! Text that reaches a terminal.

/// `s` with every character a terminal would act on escaped (code scanning alerts #2,
/// #3): the C0 controls, DEL and the C1 controls (`char::is_control`) as `\xNN` or
/// `\u{NN}`, and the Unicode bidirectional overrides and isolates, which reorder what a
/// reader sees, as `\u{NNNN}`. An alert's executable path and message are any user's
/// choice -- a file in /dev/shm may be named `\x1b]52;c;...\x07` -- and the TTY
/// broadcast and `sentinel alerts` print them to root's terminal. So is a byte of a name
/// that is no text (`sentinel_common::stand_in`), as `\xNN`: what stands for it may show
/// nothing. Everything else, other non-ASCII text included, is kept as it is.
pub fn terminal_safe(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let n = c as u32;
        if let Some(byte) = sentinel_common::stand_in::byte(c) {
            out.push_str(&format!("\\x{byte:02x}"));
        } else if n < 0x20 || n == 0x7f {
            out.push_str(&format!("\\x{n:02x}"));
        } else if c.is_control() || is_bidi_control(c) {
            out.push_str(&format!("\\u{{{n:x}}}"));
        } else {
            out.push(c);
        }
    }
    out
}

/// The Unicode bidirectional overrides and isolates, which reorder what a reader sees.
pub fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_is_kept() {
        for s in ["/usr/bin/bash -i", "/home/u/café/日本", ""] {
            assert_eq!(terminal_safe(s), s);
        }
    }

    #[test]
    fn controls_are_escaped() {
        assert_eq!(
            terminal_safe("a\x1b]52;c;x\x07b\r\n\t\x7f"),
            r"a\x1b]52;c;x\x07b\x0d\x0a\x09\x7f"
        );
        assert_eq!(terminal_safe("\u{9b}2J"), r"\u{9b}2J");
        assert_eq!(terminal_safe("a\u{202e}b\u{2066}c"), r"a\u{202e}b\u{2066}c");
        let odd = format!("/x{}", sentinel_common::stand_in::of(0xff));
        assert_eq!(terminal_safe(&odd), r"/x\xff");
    }

    #[test]
    fn nothing_a_terminal_acts_on_is_left() {
        let all: String = (0u32..0x3000).filter_map(char::from_u32).collect();
        let out = terminal_safe(&all);
        assert!(!out.chars().any(|c| c.is_control() || is_bidi_control(c)));
    }
}
