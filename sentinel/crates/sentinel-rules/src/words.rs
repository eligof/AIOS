//! Sentinel's words for what programs chose: names, arguments, addresses
//! (spec 2026-12-23 §4.3). Whatever a program picked is quoted and escaped, so
//! it can neither act on the terminal nor pass for Sentinel's own words.

use std::net::IpAddr;

use crate::text::terminal_safe;

/// A space inside quotes, until the page is written. No line is broken there:
/// words a program chose must not start a line, where Sentinel's commands
/// stand. No text brings one itself, as `quoted` escapes it.
pub const HARD_SPACE: char = '\u{a0}';

/// How wide a page is, and how narrow a terminal may make it. Lines are broken
/// by [`wrap`], not by the terminal: it would start the next one at its edge,
/// with whatever a program chose.
pub const WIDTH: usize = 80;
pub const NARROWEST: usize = 40;

/// How texts are shown on a page: a quoted one fits a line of it.
#[derive(Debug, Clone, Copy)]
pub struct Words {
    /// The most columns a quoted text takes, its quotes aside.
    room: usize,
}

impl Words {
    /// For lines of `width` columns: the quotes, a bracket and a mark after
    /// them have room too.
    pub const fn new(width: usize) -> Words {
        let room = width.saturating_sub(6);
        Words {
            room: if room < 12 { 12 } else { room },
        }
    }

    /// `s` in double quotes. Quotes and backslashes in it are escaped, so it
    /// cannot end the quotes and go on as something Sentinel says; so is every
    /// character that [`readable`] does not vouch for. A long text loses its
    /// middle, and says how much.
    pub fn quoted(&self, s: &str) -> String {
        let chars: Vec<String> = s.chars().map(escaped).collect();
        if chars.iter().map(|c| columns(c)).sum::<usize>() <= self.room {
            return in_quotes(&chars);
        }
        let fits = |room: usize, from: &mut dyn Iterator<Item = &String>| {
            let mut used = 0;
            from.take_while(|c| {
                used += columns(c);
                used <= room
            })
            .count()
        };
        let head = fits(self.room * 3 / 5, &mut chars.iter());
        let tail = fits(self.room * 2 / 5 - 1, &mut chars.iter().rev());
        format!(
            "{} [{} characters left out] {}",
            in_quotes(&chars[..head]),
            chars.len() - head - tail,
            in_quotes(&chars[chars.len() - tail..])
        )
    }

    /// A program: one of the system's by its file's name, any other by its
    /// full path in quotes. A download named `systemd` must not read as
    /// systemd.
    pub fn program(&self, exe: &str, system: bool) -> String {
        if exe.is_empty() {
            return "an unknown program".to_string();
        }
        if system {
            if let Some(name) = exe.rsplit('/').next().filter(|n| plain(n)) {
                // systemd starts every service through this helper.
                return name.strip_suffix("-executor").unwrap_or(name).to_string();
            }
        }
        if exe.starts_with("/dev/fd/") || exe.starts_with("/proc/self/fd/") {
            return format!("a program without a file name ({})", self.quoted(exe));
        }
        self.quoted(exe)
    }

    /// A message of the daemon's. What it quotes, a control group's name for
    /// one, may be a user's choice, and is shown as any other such text.
    pub fn message(&self, s: &str) -> String {
        let mut out = String::new();
        let mut rest = s;
        while let Some((own, chosen)) = rest.split_once('"') {
            let end = closing_quote(chosen).unwrap_or(chosen.len());
            out.push_str(&terminal_safe(own));
            out.push_str(&self.quoted(&chosen[..end]));
            rest = chosen.get(end + 1..).unwrap_or("");
        }
        out.push_str(&terminal_safe(rest));
        out
    }

    /// An address as a person writes it, and where that is.
    pub fn address(&self, s: &str) -> (String, &'static str) {
        match s.trim_matches(['[', ']']).parse::<IpAddr>() {
            Ok(ip) => {
                let ip = ip.to_canonical();
                (ip.to_string(), place(ip))
            }
            Err(_) => (self.quoted(s), "address not understood"),
        }
    }
}

/// A part of a text, escaped, in quotes. Letters written from right to left
/// would pull what stands next to them to their other side on a terminal that
/// reorders text, so one with such letters is isolated from its neighbours.
fn in_quotes(chars: &[String]) -> String {
    let text = chars.concat();
    if text.chars().any(|c| ('\u{5d0}'..='\u{64a}').contains(&c)) {
        format!("\u{2066}\"{text}\"\u{2069}")
    } else {
        format!("\"{text}\"")
    }
}

/// Where the quotes opened before `s` close: at the first one that no
/// backslash escapes.
fn closing_quote(s: &str) -> Option<usize> {
    let mut escaped = false;
    s.char_indices()
        .find(|(_, c)| {
            let closes = *c == '"' && !escaped;
            escaped = *c == '\\' && !escaped;
            closes
        })
        .map(|(i, _)| i)
}

fn escaped(c: char) -> String {
    match c {
        '"' | '\\' => format!("\\{c}"),
        ' ' => HARD_SPACE.to_string(),
        '!'..='~' => c.to_string(),
        c if readable(c) => c.to_string(),
        c => match sentinel_common::stand_in::byte(c) {
            Some(byte) => format!("\\x{byte:02x}"),
            None => format!("\\u{{{:x}}}", c as u32),
        },
    }
}

/// A letter or digit of a script whose characters stand alone and can be seen:
/// Latin, Greek and Cyrillic, Hebrew and Arabic, Japanese, Chinese and Korean.
/// A list of what is shown, not of what is not: other scripts hold marks that
/// change their neighbours, and letters that show nothing.
fn readable(c: char) -> bool {
    c.is_alphanumeric()
        && matches!(c,
            '\u{c0}'..='\u{24f}'
            | '\u{370}'..='\u{52f}'
            | '\u{5d0}'..='\u{5ea}'
            | '\u{620}'..='\u{64a}'
            | '\u{3041}'..='\u{30ff}'
            | '\u{3400}'..='\u{9fff}'
            | '\u{ac00}'..='\u{d7a3}')
}

/// How wide `s` is on a terminal, or wider: many letters of other scripts take
/// two columns.
pub fn columns(s: &str) -> usize {
    s.chars()
        .map(|c| match c {
            '\u{2066}' | '\u{2069}' => 0,
            HARD_SPACE => 1,
            c if c.is_ascii() => 1,
            _ => 2,
        })
        .sum()
}

/// `s` in lines of at most `width` columns, broken at spaces but those
/// inside quotes ([`HARD_SPACE`]); a longer word has a line of its own.
pub fn wrap(s: &str, width: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for w in s.split(' ') {
        match lines.last_mut() {
            Some(l) if columns(l) + 1 + columns(w) <= width => {
                l.push(' ');
                l.push_str(w);
            }
            _ => lines.push(w.to_string()),
        }
    }
    lines
}

/// Only characters that mean nothing to a shell or a terminal: what may stand
/// outside quotes, and what a suggested command may carry.
pub fn plain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-@".contains(&b))
}

fn place(ip: IpAddr) -> &'static str {
    let local = match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                // Carrier-grade NAT and VPNs such as Tailscale: 100.64.0.0/10.
                || (a == 100 && (64..128).contains(&b))
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            // fc00::/7, fe80::/10, ff00::/8.
            first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80 || first & 0xff00 == 0xff00
        }
    };
    if ip.is_loopback() {
        "this computer"
    } else if ip.is_unspecified() {
        "every network"
    } else if local {
        "a private or local network"
    } else {
        "internet"
    }
}

/// A length of time, as short as it can be said.
pub fn span(ms: u64) -> String {
    let s = ms / 1000;
    match s {
        _ if ms < 100 => "0.1 s".to_string(),
        0..=9 => format!("{}.{} s", s, ms % 1000 / 100),
        10..=119 => format!("{s} s"),
        120..=7199 => format!("{} min", s / 60),
        7200..=172_799 => format!("{} h", s / 3600),
        _ => format!("{} days", s / 86_400),
    }
}

/// `n` of something: "1 event", "3 events".
pub fn count(n: u64, one: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {one}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The page's usual width.
    const W: Words = Words { room: 58 };

    #[test]
    fn quoted_text_cannot_leave_its_quotes_or_touch_the_terminal() {
        for (text, want) in [
            ("/home/u/x", r#""/home/u/x""#),
            ("/home/u/my file", r#""/home/u/my file""#),
            // It would end the quotes and speak as Sentinel.
            (
                r#"/tmp/x" (a system program) "#,
                r#""/tmp/x\" (a system program) ""#,
            ),
            (r"C:\x", r#""C:\\x""#),
            // An escape spelled out in a name is not an escape.
            (r"\u{1b}", r#""\\u{1b}""#),
            (
                "a\x1b]52;c;x\x07\r\nb",
                r#""a\u{1b}]52;c;x\u{7}\u{d}\u{a}b""#,
            ),
            (
                "a\u{202e}b\u{200b}c\u{9b}2J",
                r#""a\u{202e}b\u{200b}c\u{9b}2J""#,
            ),
            // Other quotes, line separators and wide spaces only look like ours.
            (
                "x\u{201d} \u{2028}\u{3000}",
                r#""x\u{201d} \u{2028}\u{3000}""#,
            ),
            ("/home/u/é-ж", "\"/home/u/é-ж\""),
            // A byte that is no text, and one spelled out.
            ("/x\u{10f7ff}", r#""/x\xff""#),
            (r"/x\xff", r#""/x\\xff""#),
            ("", r#""""#),
        ] {
            assert_eq!(W.quoted(text).replace(HARD_SPACE, " "), want);
        }
        // A hard space of its own is not one of ours.
        assert_eq!(W.quoted("a\u{a0}b"), r#""a\u{a0}b""#);
    }

    #[test]
    fn a_long_text_loses_its_middle_and_says_so() {
        let whole = "a".repeat(58);
        assert_eq!(W.quoted(&whole), format!("\"{whole}\""));
        let (head, tail) = ("h".repeat(34), "t".repeat(22));
        assert_eq!(
            W.quoted(&format!("{head}{}{tail}", "m".repeat(1_000))),
            format!("\"{head}\" [1000 characters left out] \"{tail}\"")
        );
        // One column over: something is always left out, never twice shown.
        assert!(W
            .quoted(&"a".repeat(59))
            .contains("[3 characters left out]"));
        // A character is escaped whole or left out whole.
        let bells = W.quoted(&"\x07".repeat(100));
        assert!(bells.starts_with(r#""\u{7}\u{7}"#) && bells.ends_with(r#"\u{7}""#));
        assert!(!bells.contains('\x07'));
    }

    /// No part of a quoted text is wider than a line of the page, whatever it is made of and
    /// however narrow the page.
    #[test]
    fn a_quoted_text_fits_a_line_and_is_never_broken() {
        for width in [0, 24, 40, 64] {
            let w = Words::new(width);
            for unit in ["a", " ", "\"", "\x1b", "é", "漢", "ש", "x y", "\u{10fffd}"] {
                for n in [1, 11, 12, 13, 57, 58, 59, 500] {
                    let q = w.quoted(&unit.repeat(n));
                    for part in q.split(' ') {
                        assert!(
                            columns(part) <= w.room + 2,
                            "{width} {unit:?} x {n}: {part}"
                        );
                    }
                    for part in q.split(" [") {
                        let part = part.trim_start_matches('\u{2066}');
                        assert!(part.starts_with('"') || part.contains("left out"), "{q}");
                    }
                }
            }
        }
    }

    /// Nothing invisible, nothing that changes its neighbour, nothing that turns the line round.
    #[test]
    fn only_letters_that_can_be_seen_are_shown() {
        for shown in ["é", "Ж", "λ", "漢", "カ", "한"] {
            assert_eq!(W.quoted(shown), format!("\"{shown}\""));
        }
        assert_eq!(W.quoted("קובץ"), "\u{2066}\"קובץ\"\u{2069}", "set apart");
        assert_eq!(W.quoted("ملف"), "\u{2066}\"ملف\"\u{2069}");
        for hidden in [
            '\u{3164}',
            '\u{115f}',
            '\u{1160}',
            '\u{ffa0}',
            '\u{5b0}',
            '\u{345}',
            '\u{e01}',
            '\u{2067}',
            '\u{2069}',
            '\u{200d}',
            '\u{feff}',
            '\u{1f600}',
        ] {
            assert_eq!(
                W.quoted(&hidden.to_string()),
                format!("\"\\u{{{:x}}}\"", hidden as u32)
            );
        }
    }

    #[test]
    fn only_a_system_program_goes_by_its_name() {
        for (exe, system, want) in [
            ("/usr/bin/zsh", true, "zsh"),
            ("/usr/lib/systemd/systemd", true, "systemd"),
            ("/usr/lib/systemd/systemd-executor", true, "systemd"),
            ("/usr/bin/python3.14", true, "python3.14"),
            ("/usr/bin/[", true, r#""/usr/bin/[""#),
            ("/home/u/systemd", false, r#""/home/u/systemd""#),
            // Not known to be the system's, whatever the path says.
            ("/usr/bin/zsh", false, r#""/usr/bin/zsh""#),
            ("", true, "an unknown program"),
            (
                "/dev/fd/4",
                false,
                r#"a program without a file name ("/dev/fd/4")"#,
            ),
        ] {
            assert_eq!(W.program(exe, system), want, "{exe}");
        }
    }

    #[test]
    fn what_may_stand_outside_quotes() {
        for ok in ["zsh", "01JCZZZZZZZZZZZZZZZZZZZZZZ", "user@1000.service"] {
            assert!(plain(ok), "{ok}");
        }
        for bad in [
            "", "-rf", "a b", "a;b", "a$b", "a/b", "a`b", "é", "a\nb", "a'b",
        ] {
            assert!(!plain(bad), "{bad:?}");
        }
        assert!(!plain(&"x".repeat(101)));
    }

    #[test]
    fn an_address_says_where_it_is() {
        for (s, shown, place) in [
            ("203.0.113.7", "203.0.113.7", "internet"),
            ("192.168.1.20", "192.168.1.20", "a private or local network"),
            ("100.100.1.1", "100.100.1.1", "a private or local network"),
            ("100.128.0.1", "100.128.0.1", "internet"),
            ("224.0.0.251", "224.0.0.251", "a private or local network"),
            ("127.0.0.1", "127.0.0.1", "this computer"),
            ("0.0.0.0", "0.0.0.0", "every network"),
            ("[0:0:0:0:0:0:0:0]", "::", "every network"),
            (
                "[2a00:1450:4001:0:0:0:0:200e]",
                "2a00:1450:4001::200e",
                "internet",
            ),
            (
                "[fe80:0:0:0:1:2:3:4]",
                "fe80::1:2:3:4",
                "a private or local network",
            ),
            (
                "[fd00:0:0:0:0:0:0:1]",
                "fd00::1",
                "a private or local network",
            ),
            // An IPv4 address in IPv6 clothes is that address.
            ("[0:0:0:0:0:ffff:7f00:1]", "127.0.0.1", "this computer"),
            (
                "evil\" (internet",
                r#""evil\" (internet""#,
                "address not understood",
            ),
        ] {
            let (addr, at) = W.address(s);
            assert_eq!(
                (addr.replace(HARD_SPACE, " ").as_str(), at),
                (shown, place),
                "{s}"
            );
        }
    }

    #[test]
    fn spans_are_short() {
        for (ms, want) in [
            (0, "0.1 s"),
            (99, "0.1 s"),
            (900, "0.9 s"),
            (2_149, "2.1 s"),
            (10_000, "10 s"),
            (119_999, "119 s"),
            (240_000, "4 min"),
            (7_200_000, "2 h"),
            (172_800_000, "2 days"),
        ] {
            assert_eq!(span(ms), want);
        }
        assert_eq!(
            (count(1, "event"), count(3, "event")),
            ("1 event".into(), "3 events".into())
        );
    }
}
