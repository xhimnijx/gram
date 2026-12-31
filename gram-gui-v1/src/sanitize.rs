//! Sanitization for untrusted text (RPC errors, chain names, memos, miner
//! strings) and bounded sanitized activity log ring buffer.
//!
//! Byte-for-byte compatible with `gram_cli_v1::tui::sanitize_terminal_text` and
//! `gram_mobile_ffi::sanitize::sanitize_terminal_text`: ASCII C0 controls and
//! DEL (`< 0x20`, `0x7f`) become `\xNN`, and Unicode C1 controls (`U+0080..=U+009F`)
//! plus bidirectional embedding/override/isolate controls (`U+202A..=U+202E`,
//! `U+2066..=U+2069`) become `\u{NNNN}`.

use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum entries retained in the GUI diagnostics activity log ring buffer.
pub const MAX_ACTIVITY_ENTRIES: usize = 256;

/// Maximum UTF-8 byte length kept for a single sanitized untrusted string in UI
/// logs or banners.
pub const MAX_SANITIZED_LEN: usize = 1024;

/// Escape ASCII C0 controls/DEL (`\xNN`), Unicode C1 controls (`\u{NNNN}`),
/// and Unicode bidirectional override/embedding/isolate characters (`\u{NNNN}`).
/// Normal printable text (including non-ASCII Unicode letters) passes through
/// unchanged.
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

/// Sanitize untrusted text and clamp it to `max_chars` characters so huge
/// remote payloads cannot bloat UI state or logs.
pub fn sanitize_bounded(text: &str, max_chars: usize) -> String {
    let cleaned = sanitize_terminal_text(text);
    if cleaned.chars().count() <= max_chars {
        return cleaned;
    }
    let mut truncated: String = cleaned.chars().take(max_chars.saturating_sub(3)).collect();
    truncated.push_str("...");
    truncated
}

/// Decode memo bytes for display with lossy UTF-8 + C0/C1/bidi escaping.
pub fn display_memo_bytes(memo: &[u8]) -> String {
    sanitize_terminal_text(&String::from_utf8_lossy(memo))
}

/// One sanitized entry in the diagnostics ring buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivityEntry {
    pub timestamp_secs: u64,
    pub category: String,
    pub message: String,
}

/// Bounded ring buffer of sanitized activity entries for Security & Diagnostics.
#[derive(Clone, Debug, Default)]
pub struct ActivityLog {
    entries: VecDeque<ActivityEntry>,
    capacity: usize,
}

impl ActivityLog {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            entries: VecDeque::with_capacity(cap),
            capacity: cap,
        }
    }

    pub fn push(&mut self, category: &str, message: &str) {
        let timestamp_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let entry = ActivityEntry {
            timestamp_secs,
            category: sanitize_bounded(category, 32),
            message: sanitize_bounded(message, MAX_SANITIZED_LEN),
        };
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(entry);
    }

    pub fn entries(&self) -> Vec<ActivityEntry> {
        self.entries.iter().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}
