use std::borrow::Cow;

/// Make text that came from agents safe to print on a terminal: control
/// characters other than tab (ESC, CR, BEL, ...) and bidirectional-override
/// characters are shown as `\u{..}` escapes instead of being interpreted.
pub fn sanitize(text: &str) -> Cow<'_, str> {
    if !text.chars().any(is_unsafe) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if is_unsafe(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

fn is_unsafe(c: char) -> bool {
    (c.is_control() && c != '\t')
        || matches!(
            c,
            '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
        )
}

#[cfg(test)]
mod tests {
    use super::sanitize;

    #[test]
    fn escapes_terminal_controls() {
        assert_eq!(sanitize("plain"), "plain");
        assert_eq!(sanitize("a\x1b[2Jb"), "a\\u{1b}[2Jb");
        assert_eq!(sanitize("x\ry\n"), "x\\u{d}y\\u{a}");
        assert_eq!(sanitize("\u{202E}txt"), "\\u{202e}txt");
        assert_eq!(sanitize("héllo\tworld"), "héllo\tworld");
    }
}
