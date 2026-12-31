#![forbid(unsafe_code)]
//! Terminal/C0/C1/bidi memo sanitizer, byte-for-byte equivalent to
//! `gram_cli_v1::tui::sanitize_terminal_text`. Kept local so the mobile crate
//! does not depend on the CLI's TUI stack.

/// Escape ASCII C0 controls/DEL as `\xNN`, C1 controls and bidi embeddings,
/// overrides, isolates and marks as `\u{NNNN}`. Printable text, including
/// non-ASCII letters, is unchanged.
pub fn sanitize_terminal_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        let code = character as u32;
        if code < 0x20 || code == 0x7f {
            out.push_str(&format!("\\x{code:02x}"));
        } else if (0x80..=0x9f).contains(&code)
            || (0x202a..=0x202e).contains(&code)
            || (0x2066..=0x2069).contains(&code)
        {
            out.push_str(&format!("\\u{{{code:04x}}}"));
        } else {
            out.push(character);
        }
    }
    out
}

/// Decode memo bytes for display using the same lossy UTF-8 + escaping path as
/// the CLI's `display_payment_memo`.
pub fn display_memo_bytes(memo: &[u8]) -> String {
    sanitize_terminal_text(&String::from_utf8_lossy(memo))
}
