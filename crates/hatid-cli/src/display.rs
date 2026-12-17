//! Human-readable output. Text from the server is shown with control characters escaped, so a
//! display name cannot clear the screen, move the cursor or add lines. `--json` output is never
//! escaped.

use std::fmt::Write as _;

/// The text with every control character (C0, DEL and C1) written as `\u{..}`. Other characters,
/// including non-ASCII letters, are kept as they are.
#[must_use]
pub fn escape_control(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_characters_are_escaped_and_other_text_is_kept() {
        let escaped = escape_control("Jos\u{e9}\nEve\u{1b}[2J\u{9b}\u{7f}\t");
        assert_eq!(escaped, "Jos\u{e9}\\u{a}Eve\\u{1b}[2J\\u{9b}\\u{7f}\\u{9}");
        assert!(!escaped.chars().any(char::is_control), "{escaped:?}");
    }
}
