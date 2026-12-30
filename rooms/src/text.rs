//! Sanitising owner-supplied room text before it reaches an index entry.
//!
//! Room names and descriptions are written by whoever owns the room, so they are
//! untrusted input that ends up in a DOM text node, a terminal (`atlasctl show`)
//! and `--json` output. The contract's own `check_structure` rejects raw control
//! characters, which would make an unsanitised hostile name an entry nobody can
//! publish; stripping here means the entry is publishable AND harmless.
//!
//! What is removed, and why each class matters:
//! - C0/C1 controls (ANSI escape, CR/LF): terminal injection.
//! - Every Unicode format character (category Cf): bidi overrides and isolates,
//!   zero-width characters, soft hyphen, ALM, tag characters. These make a name
//!   render as something other than what it is, or let two rooms look identical.
//! - Variation selectors and the invisible fillers (CGJ, Hangul and Khmer
//!   fillers), which Cf does not cover.
//! - Line/paragraph separators (U+2028/2029): treated as whitespace.
//!
//! Whitespace of any kind collapses to one space and the ends are trimmed, so a
//! card is always a single line.

fn is_invisible(c: char) -> bool {
    use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};
    // Every format character (Cf) covers the bidi controls, zero-width
    // characters, ALM (U+061C), soft hyphen, interlinear annotations
    // (U+FFF9-FFFB), U+180E and the tag block, including ones added by later
    // Unicode versions. The ranges below are what Cf does not cover.
    c.general_category() == GeneralCategory::Format
        || matches!(c,
            // variation selectors, which change how a neighbour renders
            '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}'
            | '\u{180B}'..='\u{180D}' | '\u{180F}'
            // combining grapheme joiner and the invisible Hangul/Khmer fillers
            | '\u{034F}' | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}'
            | '\u{3164}' | '\u{FFA0}')
}

/// Clean `s` to a single printable line of at most `max_bytes` UTF-8 bytes,
/// cut on a character boundary. `None` when nothing printable is left.
pub fn sanitize_line(s: &str, max_bytes: usize) -> Option<String> {
    sanitize_line_checked(s, max_bytes).0
}

/// Like [`sanitize_line`], also returning `true` if any printable character was
/// dropped because it would exceed `max_bytes`.
pub fn sanitize_line_checked(s: &str, max_bytes: usize) -> (Option<String>, bool) {
    let mut out = String::with_capacity(s.len().min(max_bytes));
    let mut pending_space = false;
    let mut truncated = false;
    for c in s.chars() {
        if is_invisible(c) {
            continue;
        }
        if c.is_whitespace() || c == '\u{2028}' || c == '\u{2029}' {
            pending_space = !out.is_empty();
            continue;
        }
        if c.is_control() {
            continue;
        }
        let need = c.len_utf8() + usize::from(pending_space);
        if out.len() + need > max_bytes {
            truncated = true;
            break;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        out.push(c);
    }
    if out.is_empty() {
        (None, truncated)
    } else {
        (Some(out), truncated)
    }
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

const MAX_DECODE_PASSES: usize = 8;

fn percent_decode_once(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(hi), Some(lo)) = (hex_val(b[i + 1]), hex_val(b[i + 2])) {
                out.push(hi * 16 + lo);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// Decode up to `MAX_DECODE_PASSES` layers of percent-encoding, returning `None`
/// if another pass would still change the bytes (linear `O(N)` worst-case time,
/// failing closed on deeply nested `%2525...` payloads).
fn percent_decode_bounded(input: &[u8]) -> Option<Vec<u8>> {
    let mut cur = input.to_vec();
    for _ in 0..MAX_DECODE_PASSES {
        let next = percent_decode_once(&cur);
        if next == cur {
            return Some(cur);
        }
        cur = next;
    }
    (percent_decode_once(&cur) == cur).then_some(cur)
}

fn is_redaction_terminator(b: Option<u8>) -> bool {
    match b {
        None => true,
        Some(c) => {
            c.is_ascii_whitespace()
                || matches!(c, b'&' | b'#' | b'"' | b'\'' | b')' | b']' | b'>' | b'`')
        }
    }
}

fn decoded_has_unredacted_invitation(s: &str) -> bool {
    let Some(mut dec) = percent_decode_bounded(s.as_bytes()) else {
        return true;
    };
    dec.make_ascii_lowercase();
    let has_literal_marker = s.to_ascii_lowercase().contains("[redacted]");
    let needle = b"invitation=";
    let redacted = b"[redacted]";
    for (i, w) in dec.windows(needle.len()).enumerate() {
        if w != needle {
            continue;
        }
        if i > 0 && !matches!(dec[i - 1], b'?' | b'&' | b'#' | b';' | b'/' | b'%') {
            continue;
        }
        let val = &dec[i + needle.len()..];
        if has_literal_marker
            && val.starts_with(redacted)
            && is_redaction_terminator(val.get(redacted.len()).copied())
        {
            continue;
        }
        return true;
    }
    false
}

/// Redact any `invitation=` URL parameter secret values in `s` (raw, mixed-case,
/// or percent-encoded) without truncating surrounding prose.
///
/// Kept in sync with `redact_secrets` in `crawler/src/main.rs`.
pub fn redact_invitation_secrets(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    let mut out = String::with_capacity(s.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find("invitation") {
        let pos = cursor + rel;
        let after_key = pos + "invitation".len();
        let boundary_ok = pos == 0
            || matches!(s.as_bytes()[pos - 1], b'?' | b'&' | b'#' | b';' | b'/')
            || (pos >= 3
                && matches!(
                    &lower.as_bytes()[pos - 3..pos],
                    b"%3f" | b"%26" | b"%23" | b"%3b"
                ));
        let eq_len = if lower[after_key..].starts_with('=') {
            Some(1)
        } else if lower[after_key..].starts_with("%3d") {
            Some(3)
        } else {
            None
        };
        if let (true, Some(eq_n)) = (boundary_ok, eq_len) {
            let val_start = after_key + eq_n;
            out.push_str(&s[cursor..val_start]);
            out.push_str("[REDACTED]");
            let scan_from = if lower[val_start..].starts_with("[redacted]") {
                val_start + "[redacted]".len()
            } else {
                val_start
            };
            let end_rel = s[scan_from..]
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '&' | '#' | '"' | '\'' | ')' | ']' | '>' | '`')
                })
                .unwrap_or(s.len() - scan_from);
            cursor = scan_from + end_rel;
        } else {
            out.push_str(&s[cursor..after_key]);
            cursor = after_key;
        }
    }
    out.push_str(&s[cursor..]);
    if !decoded_has_unredacted_invitation(&out) {
        return out;
    }
    // Obfuscated key spelling (such as `%69nvitation%3dSECRET`) or non-converging
    // nested `%2525...` escapes: redact only the whitespace-free token that
    // carries it so surrounding prose survives.
    let mut rebuilt = String::with_capacity(out.len());
    let mut idx = 0;
    while idx < out.len() {
        let rest = &out[idx..];
        if let Some(ws_len) = rest
            .chars()
            .next()
            .filter(|c| c.is_whitespace())
            .map(char::len_utf8)
        {
            rebuilt.push_str(&rest[..ws_len]);
            idx += ws_len;
            continue;
        }
        let tok_len = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let tok = &rest[..tok_len];
        if decoded_has_unredacted_invitation(tok) {
            if let Some(q) = tok.find(['?', '#', '%']) {
                if tok.as_bytes()[q] == b'%' {
                    rebuilt.push_str(&tok[..q]);
                } else {
                    rebuilt.push_str(&tok[..=q]);
                }
                rebuilt.push_str("[REDACTED]");
            } else {
                rebuilt.push_str("[REDACTED]");
            }
        } else {
            rebuilt.push_str(tok);
        }
        idx += tok_len;
    }
    rebuilt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_passes_unchanged() {
        assert_eq!(
            sanitize_line("Rust Chat", 200).as_deref(),
            Some("Rust Chat")
        );
        assert_eq!(
            sanitize_line("Café 日本", 200).as_deref(),
            Some("Café 日本")
        );
    }

    #[test]
    fn terminal_escapes_and_newlines_are_neutralised() {
        // ESC is dropped and the rest of the sequence is then just text, which is
        // harmless without the escape; CR/LF collapse to a space.
        let got = sanitize_line("a\x1b[31mred\r\nline", 200).unwrap();
        assert!(!got.contains('\x1b') && !got.contains('\r') && !got.contains('\n'));
        assert_eq!(got, "a[31mred line");
    }

    #[test]
    fn bidi_and_zero_width_are_removed() {
        let got = sanitize_line("ad\u{202E}min\u{200B}\u{FEFF}!", 200).unwrap();
        assert_eq!(got, "admin!");
    }

    #[test]
    fn category_format_characters_and_fillers_are_removed() {
        // ALM, CGJ, Hangul fillers, Mongolian vowel separator, variation
        // selectors, interlinear annotation anchors.
        let got = sanitize_line(
            "a\u{061C}b\u{034F}c\u{115F}d\u{1160}e\u{3164}f\u{180E}g\u{FE0F}h\u{E0100}i\u{FFF9}j",
            200,
        )
        .unwrap();
        assert_eq!(got, "abcdefghij");
    }

    #[test]
    fn tag_characters_are_removed() {
        assert_eq!(
            sanitize_line("hi\u{E0041}\u{E0042}", 200).as_deref(),
            Some("hi")
        );
    }

    #[test]
    fn whitespace_collapses_and_trims() {
        assert_eq!(
            sanitize_line("  a \t\n  b\u{2028}c  ", 200).as_deref(),
            Some("a b c")
        );
    }

    #[test]
    fn nothing_printable_is_none() {
        assert_eq!(sanitize_line("", 10), None);
        assert_eq!(sanitize_line(" \u{200B}\x07\n", 10), None);
    }

    #[test]
    fn truncates_on_a_char_boundary_within_the_byte_budget() {
        // Each of these is 3 bytes; a budget of 7 fits two, never splits a third.
        let got = sanitize_line("日本語", 7).unwrap();
        assert_eq!(got, "日本");
        assert!(got.len() <= 7);
        // A trailing separator is never emitted.
        let got = sanitize_line("ab cd", 3).unwrap();
        assert_eq!(got, "ab");
    }

    #[test]
    fn redaction_preserves_surrounding_prose_and_subsequent_params() {
        assert_eq!(
            redact_invitation_secrets("x#INVITATION%3dABC&y=1"),
            "x#INVITATION%3d[REDACTED]&y=1"
        );
        assert_eq!(
            redact_invitation_secrets(
                "Anyone here? join https://freenet.org/open#raAqMhMG7KUpXBU2SxgCQ3Vh4PYjttxdSWd9ftV7RLv/?%69nvitation%3dSECRET99 and chat"
            ),
            "Anyone here? join https://freenet.org/open#[REDACTED] and chat"
        );
    }

    #[test]
    fn redaction_bounds_nested_percent_encoding_and_rejects_redacted_prefix_spoofing() {
        let hostile = format!("%2{}", "52".repeat(200_000));
        let start = std::time::Instant::now();
        assert_eq!(redact_invitation_secrets(&hostile), "[REDACTED]");
        let took = start.elapsed();
        // Linear takes 0.1 to 0.2 s in a debug build, and quadratic takes minutes.
        // The room between them is for a busy host.
        assert!(
            took.as_secs() < 10,
            "redact_invitation_secrets took {took:?}"
        );
        assert_eq!(
            redact_invitation_secrets("x?invitation=[REDACTED]SECRET99&y=1"),
            "x?invitation=[REDACTED]&y=1"
        );
        assert_eq!(
            redact_invitation_secrets("x?%69nvitation=%5BREDACTED%5DSECRET99"),
            "x?[REDACTED]"
        );
        let nested = format!(
            "ok https://freenet.org/open#%2{}569nvitation=SECRET99 end",
            "52".repeat(20)
        );
        assert_eq!(
            redact_invitation_secrets(&nested),
            "ok https://freenet.org/open#[REDACTED] end"
        );
        let deep = format!(
            "ok https://freenet.org/open#{}69nvitation=SECRET99 end",
            "%25".repeat(20)
        );
        assert_eq!(
            redact_invitation_secrets(&deep),
            "ok https://freenet.org/open#[REDACTED] end"
        );
    }
}
