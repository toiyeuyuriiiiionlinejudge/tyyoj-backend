//! Server-side script-injection rejection and HTML/Markdown rich-text
//! sanitization backed by `ammonia`.
//!
//! All user-supplied text fields undergo [`reject_script_injection`] before DB
//! persistence (returning `400 Bad Request` on active script tags, dangerous
//! containers, `on*=` event handlers, or executable URI schemes), followed by
//! strict `ammonia` HTML allowlisting.

use ammonia::{Builder, UrlRelative, UrlRelativeEvaluate};
use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};
use std::borrow::Cow;
use std::collections::HashSet;

/// Standardized error message returned with HTTP 400 when active script injection is detected.
pub const SCRIPT_INJECTION_ERROR_MSG: &str =
    "Invalid content: embedded scripts or unsafe markup are not allowed.";

const STRIPPED_DANGEROUS_TAGS: &[&str] = &[
    "script", "style", "iframe", "object", "embed", "applet", "base", "meta", "form", "input",
    "svg", "math",
];

const REJECTED_ACTIVE_TAGS: &[&str] = &[
    "script", "iframe", "object", "embed", "applet", "base", "meta", "form", "svg", "math",
];

/// Structured API error returned by input validation helpers and handlers.
#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: &'static str,
}

impl ApiError {
    /// Creates a `400 Bad Request` error for script injection rejection.
    pub fn script_injection() -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: SCRIPT_INJECTION_ERROR_MSG,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        crate::error::json_error_msg(self.status, self.message)
    }
}

struct SafeMediaRelativeUrl;

impl UrlRelativeEvaluate<'_> for SafeMediaRelativeUrl {
    fn evaluate<'u>(&self, url: &'u str) -> Option<Cow<'u, str>> {
        if url.starts_with("//") {
            return None;
        }
        if url.starts_with("/media/") || url.starts_with("/avatars/") || url.starts_with('#') {
            Some(Cow::Borrowed(url))
        } else {
            None
        }
    }
}

/// Decodes one pass of common named and numeric HTML character entities while
/// stripping ASCII NUL bytes and zero-width characters.
fn decode_entities_once(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw
        .chars()
        .filter(|&c| !matches!(c, '\0' | '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}'))
        .collect();
    let n = chars.len();
    let mut i = 0;

    while i < n {
        if chars[i] == '&'
            && let Some((ch, consumed)) = parse_html_entity(&chars[i..])
        {
            if ch != '\0' {
                out.push(ch);
            }
            i += consumed;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn parse_html_entity(slice: &[char]) -> Option<(char, usize)> {
    if slice.len() < 3 || slice[0] != '&' {
        return None;
    }

    if slice[1] == '#' {
        let is_hex = slice.get(2).is_some_and(|c| *c == 'x' || *c == 'X');
        let start = if is_hex { 3 } else { 2 };
        let mut end = start;
        while end < slice.len() && end - start < 8 {
            let c = slice[end];
            let valid = if is_hex {
                c.is_ascii_hexdigit()
            } else {
                c.is_ascii_digit()
            };
            if !valid {
                break;
            }
            end += 1;
        }
        if end == start {
            return None;
        }
        let digits: String = slice[start..end].iter().collect();
        let code = if is_hex {
            u32::from_str_radix(&digits, 16).ok()?
        } else {
            digits.parse::<u32>().ok()?
        };
        let ch = char::from_u32(code)?;
        let consumed = if slice.get(end) == Some(&';') {
            end + 1
        } else {
            end
        };
        return Some((ch, consumed));
    }

    // Named entities relevant to markup/scheme obfuscation (up to 10 chars + ';')
    let semi = slice[1..slice.len().min(12)]
        .iter()
        .position(|&c| c == ';')?;
    let name: String = slice[1..=semi].iter().collect();
    let ch = match name.to_ascii_lowercase().as_str() {
        "lt" => '<',
        "gt" => '>',
        "amp" => '&',
        "quot" => '"',
        "apos" => '\'',
        "colon" => ':',
        "tab" => '\t',
        "newline" => '\n',
        _ => return None,
    };
    Some((ch, semi + 2))
}

fn has_forbidden_tag(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        if bytes[i] == b'<' {
            let mut j = i + 1;
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < len && bytes[j] == b'/' {
                j += 1;
                while j < len && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
            }
            let ident_start = j;
            while j < len && bytes[j].is_ascii_lowercase() {
                j += 1;
            }
            if j > ident_start {
                let tag = &lower[ident_start..j];
                if REJECTED_ACTIVE_TAGS.contains(&tag) {
                    let boundary = j == len
                        || (!bytes[j].is_ascii_alphanumeric()
                            && bytes[j] != b'_'
                            && bytes[j] != b'-');
                    if boundary {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

fn has_dom_event_handler(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i + 5 <= len {
        let prev_ok = i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
        if prev_ok && bytes[i] == b'o' && bytes[i + 1] == b'n' {
            let mut j = i + 2;
            while j < len && bytes[j].is_ascii_lowercase() && (j - (i + 2)) <= 24 {
                j += 1;
            }
            let attr_len = j - (i + 2);
            if (2..=24).contains(&attr_len) {
                let mut k = j;
                while k < len && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < len && bytes[k] == b'=' {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn has_executable_uri_scheme(lower: &str, compact: &str) -> bool {
    for target in [lower, compact] {
        if target.contains("javascript:")
            || target.contains("vbscript:")
            || target.contains("data:text/html")
            || target.contains("data:application/xhtml+xml")
        {
            return true;
        }
    }
    false
}

/// Inspects untrusted user text (including null-byte-stripped, HTML-entity-decoded,
/// and whitespace-normalized forms) and immediately rejects active script injection
/// vectors with `400 Bad Request`.
///
/// # Arguments
/// * `input` - Raw text submitted through comments, blogs, tickets, clarifications,
///   bios, organization notices/descriptions, or problem statements.
///
/// # Errors
/// Returns [`ApiError`] (`400 Bad Request`) when `<script`, embedded active containers
/// (`<iframe>`, `<object>`, `<embed>`, `<applet>`, `<base>`, `<meta>`, `<form>`, `<svg>`,
/// `<math>`), `on*=` attributes, or executable URI schemes (`javascript:`, `vbscript:`,
/// `data:text/html`, `data:application/xhtml+xml`) are detected.
pub fn reject_script_injection(input: &str) -> Result<(), ApiError> {
    if input.is_empty() {
        return Ok(());
    }

    let pass1 = decode_entities_once(input);
    let pass2 = decode_entities_once(&pass1);

    for variant in [input, pass1.as_str(), pass2.as_str()] {
        let lower = variant.to_ascii_lowercase();
        let compact: String = lower
            .chars()
            .filter(|c| !c.is_control() && !c.is_whitespace())
            .collect();

        if has_forbidden_tag(&lower)
            || has_dom_event_handler(&lower)
            || has_executable_uri_scheme(&lower, &compact)
        {
            return Err(ApiError::script_injection());
        }
    }

    Ok(())
}

/// Checks whether a Markdown link/image destination starts with a forbidden URI scheme
/// after stripping whitespace, ASCII control characters, and simple HTML character escapes.
fn is_dangerous_markdown_scheme(raw_target: &str) -> bool {
    let trimmed = raw_target.trim();
    if trimmed.starts_with("//") {
        return true;
    }

    let collapsed: String = trimmed
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();

    if collapsed.starts_with("javascript:")
        || collapsed.starts_with("vbscript:")
        || collapsed.starts_with("data:")
        || collapsed.contains("&#")
    {
        return collapsed.starts_with("javascript:")
            || collapsed.starts_with("vbscript:")
            || collapsed.starts_with("data:")
            || collapsed.contains("script:");
    }
    false
}

/// Neutralizes Markdown link and image destinations carrying dangerous schemes
/// such as `[click](javascript:alert(1))` or `![x](data:text/html,...)`.
fn scrub_dangerous_markdown_links(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b']'
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'('
            && let Some(rel_end) = input[i + 2..].find(')')
        {
            let target = &input[i + 2..i + 2 + rel_end];
            if !target.contains('\n') && is_dangerous_markdown_scheme(target) {
                out.push_str("](#blocked)");
                i += 2 + rel_end + 1;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// Sanitizes user-authored Markdown/HTML rich text using `ammonia` before
/// database persistence and public API responses.
///
/// # Arguments
/// * `input` - Pre-validated rich-text string.
///
/// # Returns
/// Sanitized UTF-8 string with active markup allowlisted while keeping safe
/// formatting, `http`/`https`/`mailto` links, and `/media/` or `/avatars/` paths.
pub fn sanitize_rich_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }

    let allowed_schemes: HashSet<&'static str> = ["http", "https", "mailto"].into_iter().collect();
    let generic_attrs: HashSet<&'static str> = ["lang", "title"].into_iter().collect();

    let mut builder = Builder::default();
    builder
        .add_clean_content_tags(STRIPPED_DANGEROUS_TAGS.iter().copied())
        .rm_tags(STRIPPED_DANGEROUS_TAGS.iter().copied())
        .url_schemes(allowed_schemes)
        .generic_attributes(generic_attrs)
        .url_relative(UrlRelative::Custom(Box::new(SafeMediaRelativeUrl)));

    let cleaned = builder.clean(input).to_string();
    scrub_dangerous_markdown_links(&cleaned)
}

/// Sanitizes single-line plain-text titles and headings (e.g. blog or announcement
/// titles) by stripping all HTML tags and removing content inside script/style/SVG blocks.
///
/// # Arguments
/// * `input` - Untrusted title string.
///
/// # Returns
/// Trimmed tag-free title string.
pub fn sanitize_plain_title(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut builder = Builder::empty();
    builder.add_clean_content_tags(STRIPPED_DANGEROUS_TAGS.iter().copied());
    builder.clean(input).to_string().trim().to_string()
}

/// Enforces [`reject_script_injection`] first (`400 Bad Request` on active script
/// vectors) and then normalizes safe rich text through [`sanitize_rich_text`].
pub fn reject_and_sanitize_rich(input: &str) -> Result<String, ApiError> {
    reject_script_injection(input)?;
    Ok(sanitize_rich_text(input))
}

/// Enforces [`reject_script_injection`] first (`400 Bad Request` on active script
/// vectors) and then strips markup to a clean title via [`sanitize_plain_title`].
pub fn reject_and_sanitize_title(input: &str) -> Result<String, ApiError> {
    reject_script_injection(input)?;
    Ok(sanitize_plain_title(input))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_obfuscated_script_and_event_vectors() {
        assert!(reject_script_injection("<ScR\0iPt>alert(1)</script>").is_err());
        assert!(reject_script_injection("&lt;script&gt;alert(1)&lt;/script&gt;").is_err());
        assert!(reject_script_injection("<img src=x onerror=\"alert(1)\">").is_err());
        assert!(reject_script_injection("<svg onload=alert(1)>").is_err());
        assert!(reject_script_injection("[click](java\tscript:alert(1))").is_err());
        assert!(reject_script_injection("&#106;avascript:alert(1)").is_err());
        assert!(reject_script_injection("<iframe src=https://evil.test>").is_err());
    }

    #[test]
    fn permits_clean_competitive_programming_markdown_and_math() {
        let safe = "Given two integers $a, b \\le 10^9$ (`a < b`), compute **sum**: $$\\sum_{i=1}^n i$$";
        assert!(reject_script_injection(safe).is_ok());
        assert_eq!(sanitize_rich_text("Hello **Yuri** $O(N \\log N)$"), "Hello **Yuri** $O(N \\log N)$");
    }

    #[test]
    fn strips_active_html_xss_and_preserves_markdown_math() {
        let raw = "Hello **Yuri** $O(N \\log N)$ <script>alert(1)</script><img src=x onerror=alert(2)><svg onload=alert(3)>x</svg>";
        let clean = sanitize_rich_text(raw);
        assert!(!clean.contains("<script"));
        assert!(!clean.contains("alert(1)"));
        assert!(!clean.contains("onerror"));
        assert!(!clean.contains("<svg"));
        assert!(clean.contains("**Yuri**"));
        assert!(clean.contains("$O(N \\log N)$"));
        assert!(clean.contains("<img>"));
        assert!(!clean.contains("src=\"x\""));
    }

    #[test]
    fn filters_url_schemes_and_preserves_media_paths() {
        let raw = concat!(
            "<a href=\"javascript:alert(1)\">bad</a> ",
            "<a href=\"/media/",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "\">ok</a> ",
            "<a href=\"/avatars/",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.webp",
            "\">av</a> ",
            "[md](javascript:alert(9))"
        );
        let clean = sanitize_rich_text(raw);
        assert!(!clean.to_lowercase().contains("javascript:"));
        assert!(clean.contains("/media/aaaaaaaaaaaaaaaa"));
        assert!(clean.contains("/avatars/bbbbbbbbbbbbbbbb"));
        assert!(clean.contains("[md](#blocked)"));
    }
}
