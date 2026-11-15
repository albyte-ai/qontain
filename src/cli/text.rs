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

/// Characters of an agent id or image digest shown in tables and status
/// lines.
const SHORT_ID_LEN: usize = 12;

/// The first [`SHORT_ID_LEN`] characters of an id or digest.
pub fn short_id(id: &str) -> &str {
    id.get(..SHORT_ID_LEN).unwrap_or(id)
}

#[cfg(test)]
mod tests;
