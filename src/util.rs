//! Small stateless helpers: time, randomness, encoding, hashes.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

/// Unix time in milliseconds according to the server clock.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Unix time in seconds.
pub fn now_s() -> i64 {
    i64::try_from(now_ms() / 1000).unwrap_or(i64::MAX)
}

/// Cryptographically secure random bytes from the operating system. A failure here cannot be
/// recovered from (no randomness means no secure tokens), so the call panics.
/// Year, month and day of a Unix time in UTC (proleptic Gregorian calendar, no time zone
/// database; algorithm "civil_from_days" by Howard Hinnant).
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

/// `YYYY-MM-DD` (UTC) from Unix seconds.
pub fn utc_date(unix_s: i64) -> String {
    let (year, month, day) = civil(unix_s.div_euclid(86_400));
    format!("{year:04}-{month:02}-{day:02}")
}

/// `YYYY-MM-DD hh:mm UTC` from Unix seconds.
pub fn utc_minute(unix_s: i64) -> String {
    let secs = unix_s.rem_euclid(86_400);
    format!(
        "{} {:02}:{:02} UTC",
        utc_date(unix_s),
        secs / 3600,
        secs % 3600 / 60
    )
}

/// `YYYYMMDD-hhmmss` (UTC), for file names; sorts by time.
pub fn utc_stamp(unix_s: i64) -> String {
    let secs = unix_s.rem_euclid(86_400);
    format!(
        "{}-{:02}{:02}{:02}",
        utc_date(unix_s).replace('-', ""),
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

/// The Unix time of a [`utc_stamp`]; `None` for anything else.
pub fn parse_utc_stamp(stamp: &str) -> Option<i64> {
    let digits = |range: std::ops::Range<usize>| {
        let part = stamp.get(range)?;
        part.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| part.parse::<i64>().ok())?
    };
    let (year, month, day) = (digits(0..4)?, digits(4..6)?, digits(6..8)?);
    let time = digits(9..11)? * 3600 + digits(11..13)? * 60 + digits(13..15)?;
    // "days_from_civil", the inverse of `civil`.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (month + 9) % 12;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + (153 * mp + 2) / 5 + day - 1;
    let unix_s = (era * 146_097 + doe - 719_468) * 86_400 + time;
    // Only the exact form comes back unchanged (no 31 February, no 25 o'clock).
    (utc_stamp(unix_s) == stamp).then_some(unix_s)
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    #[allow(clippy::expect_used)]
    getrandom::fill(&mut out)
        .expect("the operating system's random number generator is unavailable");
    out
}

/// 32 random bytes as base64url without padding (43 characters).
pub fn random_token() -> String {
    b64(&random_bytes::<32>())
}

/// 16 random bytes as base64url (22 characters); for identifiers that are not secrets.
pub fn random_id() -> String {
    b64(&random_bytes::<16>())
}

pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Strict base64url without padding; anything else is an error.
pub fn unb64(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text.as_bytes()).ok()
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// SHA-256 of a token as hex; this is how tokens are stored in the database.
pub fn token_hash(token: &str) -> String {
    hex(&sha256(token.as_bytes()))
}

/// HMAC-SHA256 with the server secret, as hex.
pub fn hmac_hex(key: &[u8], parts: &[&[u8]]) -> String {
    #[allow(clippy::expect_used)]
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts keys of any length");
    for part in parts {
        let len = u32::try_from(part.len()).unwrap_or(u32::MAX);
        mac.update(&len.to_be_bytes());
        mac.update(part);
    }
    hex(&mac.finalize().into_bytes())
}

/// Constant-time comparison.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Identifiers generated by the server or a client: `[A-Za-z0-9_-]`, 1 to `max` characters.
pub fn is_id(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Opaque external identifiers (project and account ID of the website): no control characters.
pub fn is_opaque(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

/// Invisible formatting characters that let one text pass for another: bidi controls and
/// zero-width characters. The joiners (U+200C, U+200D) and the tag characters stay allowed in
/// names: Persian and Indic scripts need the joiners, emoji sequences and flags need both.
pub fn is_hidden(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
    )
}

/// Characters allowed in names and mail values from input: no control and no invisible
/// formatting characters.
pub fn visible(c: char) -> bool {
    !c.is_control() && !is_hidden(c)
}

/// Normalizes an email address for comparisons (lowercase, trimmed). Roughly checks the shape:
/// exactly one `@`, both parts non-empty, no whitespace, control or invisible characters (the
/// joiners and tag characters included), at most 254 characters.
pub fn normalize_email(raw: &str) -> Option<String> {
    let email = raw.trim().to_lowercase();
    let invisible =
        |c: char| !visible(c) || matches!(c, '\u{200C}' | '\u{200D}' | '\u{E0000}'..='\u{E007F}');
    if email.len() > 254 || email.chars().any(|c| c.is_whitespace() || invisible(c)) {
        return None;
    }
    let (local, domain) = email.split_once('@')?;
    if local.is_empty() || domain.len() < 3 || domain.contains('@') || !domain.contains('.') {
        return None;
    }
    if domain.starts_with('.') || domain.ends_with('.') || local.contains(['<', '>', '"', ',', ';'])
    {
        return None;
    }
    Some(email)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_is_normalized_and_checked() {
        assert_eq!(
            normalize_email(" A@Example.ORG "),
            Some("a@example.org".into())
        );
        assert_eq!(normalize_email("a@b"), None);
        assert_eq!(normalize_email("a b@example.org"), None);
        assert_eq!(normalize_email("a@@example.org"), None);
        assert_eq!(normalize_email("<a>@example.org"), None);
        assert_eq!(normalize_email("a@example.org\r\nBcc: x@y.z"), None);
        assert_eq!(normalize_email("a\u{200B}@example.org"), None);
    }

    #[test]
    fn invisible_characters_are_recognized() {
        assert!(!visible('\u{202E}'), "right-to-left override");
        assert!(!visible('\u{200B}'), "zero width space");
        assert!(!visible('\u{FEFF}'));
        assert!(!visible('\n'));
        assert!(visible('ä') && visible('a') && visible(' ') && visible('日'));
        // Joiners and tag characters are part of real text: an emoji family, a Persian word
        // with a zero-width non-joiner, the flag of Scotland.
        for text in [
            "👨\u{200D}👩\u{200D}👧",
            "می\u{200C}خواهم",
            "🏴\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}",
        ] {
            assert!(text.chars().all(visible), "{text}");
        }
        assert_eq!(normalize_email("a\u{200D}b@example.org"), None);
        assert_eq!(normalize_email("a\u{E0061}@example.org"), None);
    }

    #[test]
    fn identifiers() {
        assert!(is_id("abc-DEF_09", 64));
        assert!(!is_id("", 64));
        assert!(!is_id("a b", 64));
        assert!(is_opaque("projekt 12 / ä", 128));
        assert!(!is_opaque("a\nb", 128));
    }

    #[test]
    fn base64url_is_strict() {
        assert_eq!(unb64(&b64(b"hangar")), Some(b"hangar".to_vec()));
        assert_eq!(unb64("aGFuZ2Fy="), None);
        assert_eq!(unb64("aGFu+2Fy"), None);
    }

    #[test]
    fn utc_time() {
        assert_eq!(utc_minute(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc_minute(951_782_400), "2000-02-29 00:00 UTC");
        assert_eq!(utc_minute(1_794_225_600), "2026-11-09 12:00 UTC");
        assert_eq!(utc_minute(-60), "1969-12-31 23:59 UTC");
    }

    #[test]
    fn stamps_in_file_names() {
        assert_eq!(utc_stamp(1_794_225_661), "20261109-120101");
        for t in [0, 951_782_400, 951_868_800, 1_794_225_661, 4_102_444_799] {
            assert_eq!(parse_utc_stamp(&utc_stamp(t)), Some(t));
        }
        for bad in [
            "",
            "20261109",
            "20260231-000000",
            "20261109-250000",
            "20261109-1201011",
            "2026110a-120101",
            "20261109_120101",
            "äöüäöüäöü",
        ] {
            assert_eq!(parse_utc_stamp(bad), None, "{bad}");
        }
    }
}
