//! Bounded response-phase data-loss prevention (DLP) for unmasked payment
//! card numbers (PANs).
//!
//! Legitimate web applications return masked card values (such as
//! `************1234`), never full unmasked 13–19 digit PANs. To avoid false
//! positives on timestamps, 64-bit Snowflake IDs, order numbers, and hashes,
//! detection requires both strict IIN/BIN + Luhn validation and either:
//! 1. **Structured card field context** (`"cardNum"`, `"card_number"`,
//!    `<cardNumber>`, `cc_num=`, etc.) immediately preceding a valid PAN, or
//! 2. **Bulk extraction statistical ratio**: at least `bulk_threshold`
//!    distinct valid PANs whose Luhn pass ratio across IIN-matching candidates
//!    meets `min_luhn_ratio` (random IIN-matching numbers pass Luhn at ~10%,
//!    whereas leaked card tables pass at ~100%).
//!
//! Raw PAN values are never retained or emitted to logs.

use std::collections::HashSet;

use http::HeaderMap;

use crate::config::CreditCardDlp;

const MAX_SCAN_BYTES: usize = 1024 * 1024;
const MAX_TRACKED_PANS: usize = 1024;
const BINARY_SNIFF_BYTES: usize = 512;
const FIELD_LOOKBACK_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingKind {
    StructuredField,
    BulkRatio,
}

impl FindingKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StructuredField => "structured_field",
            Self::BulkRatio => "bulk_ratio",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finding {
    pub kind: FindingKind,
    pub count: usize,
}

/// Whether a response without response-body rules carries an explicit textual
/// or structured `Content-Type` worth buffering for credit-card DLP.
///
/// Streaming / untyped / SSE / media / script responses return `false` so
/// header-only configurations and untyped dripping streams are never delayed.
pub fn should_buffer_for_dlp(headers: &HeaderMap) -> bool {
    let Some(content_type) = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let media = normalize_media_type(content_type);
    matches!(
        media.as_str(),
        "application/json"
            | "text/plain"
            | "text/html"
            | "text/csv"
            | "text/tab-separated-values"
            | "text/xml"
            | "application/xml"
            | "application/x-www-form-urlencoded"
            | "application/sql"
    ) || media.ends_with("+json")
        || media.ends_with("+xml")
}

/// Whether an already-buffered response body should be skipped because its
/// declared media type or leading bytes indicate binary/asset content.
fn is_skippable_media(headers: &HeaderMap, body: &[u8]) -> bool {
    if let Some(content_type) = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
    {
        let media = normalize_media_type(content_type);
        if media == "text/event-stream"
            || media.starts_with("image/")
            || media.starts_with("video/")
            || media.starts_with("audio/")
            || media.starts_with("font/")
            || matches!(
                media.as_str(),
                "application/javascript"
                    | "text/javascript"
                    | "application/ecmascript"
                    | "text/css"
                    | "application/wasm"
                    | "application/pdf"
                    | "application/zip"
                    | "application/gzip"
                    | "application/x-tar"
                    | "application/x-gzip"
            )
        {
            return true;
        }
    }
    let sniff = &body[..body.len().min(BINARY_SNIFF_BYTES)];
    sniff.contains(&0)
}

fn normalize_media_type(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// Inspect a decoded response body (or WebSocket server-to-client text frame)
/// for unmasked credit-card PAN leakage.
pub fn inspect_credit_cards(
    headers: &HeaderMap,
    body: &[u8],
    policy: &CreditCardDlp,
    uri_path: &str,
) -> Option<Finding> {
    if !policy.is_active() || body.len() < 13 || policy.is_path_excluded(uri_path) {
        return None;
    }
    if is_skippable_media(headers, body) {
        return None;
    }

    let slice = &body[..body.len().min(MAX_SCAN_BYTES)];
    let mut iin_candidates = 0usize;
    let mut valid_pan_occurrences = 0usize;
    let mut unique_valid_pans: HashSet<u64> = HashSet::new();

    let mut pos = 0usize;
    while pos < slice.len() {
        if !slice[pos].is_ascii_digit() {
            pos += 1;
            continue;
        }
        // Reject candidates glued to preceding identifier, decimal, or hex bytes.
        if pos > 0 && is_boundary_glued(slice[pos - 1]) {
            while pos < slice.len() && slice[pos].is_ascii_digit() {
                pos += 1;
            }
            continue;
        }

        let start = pos;
        let Some((digits, len, end)) = read_pan_candidate(slice, start) else {
            // Advance past the current contiguous digit run to guarantee O(N).
            while pos < slice.len() && slice[pos].is_ascii_digit() {
                pos += 1;
            }
            continue;
        };
        pos = end;

        if !matches_card_iin(&digits[..len]) {
            continue;
        }
        iin_candidates += 1;

        if all_same_digit(&digits[..len]) || !luhn_valid(&digits[..len]) {
            continue;
        }
        valid_pan_occurrences += 1;

        if preceded_by_card_field(slice, start) {
            return Some(Finding {
                kind: FindingKind::StructuredField,
                count: 1,
            });
        }

        if unique_valid_pans.len() < MAX_TRACKED_PANS {
            unique_valid_pans.insert(fnv1a_digits(&digits[..len]));
        }
    }

    if unique_valid_pans.len() >= policy.bulk_threshold && iin_candidates > 0 {
        let ratio = (valid_pan_occurrences as f64) / (iin_candidates as f64);
        if ratio >= policy.min_luhn_ratio {
            return Some(Finding {
                kind: FindingKind::BulkRatio,
                count: unique_valid_pans.len(),
            });
        }
    }
    None
}

fn is_boundary_glued(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'_'
}

/// Read a single contiguous or uniformly separated (`-` or ` `) 13–19 digit
/// candidate starting at `start`. Returns `(digits, digit_count, next_index)`.
fn read_pan_candidate(slice: &[u8], start: usize) -> Option<([u8; 19], usize, usize)> {
    let mut digits = [0u8; 19];
    let mut len = 0usize;
    let mut sep: Option<u8> = None;
    let mut groups = [0u8; 6];
    let mut group_count = 0usize;
    let mut current_group = 0u8;

    let mut i = start;
    while i < slice.len() {
        let b = slice[i];
        if b.is_ascii_digit() {
            if len == 19 {
                // 20+ digits: not a PAN; advance to end of contiguous run.
                return None;
            }
            digits[len] = b - b'0';
            len += 1;
            current_group = current_group.saturating_add(1);
            i += 1;
        } else if (b == b'-' || b == b' ')
            && current_group > 0
            && i + 1 < slice.len()
            && slice[i + 1].is_ascii_digit()
            && (sep.is_none() || sep == Some(b))
        {
            if group_count >= groups.len() {
                return None;
            }
            // Only treat a separator as part of the PAN when the first group
            // has the canonical 4-digit card prefix length; this immediately
            // drops dates (YYYY-MM-DD), phone numbers, and ISBNs.
            if group_count == 0 && current_group != 4 {
                break;
            }
            if group_count > 0 && !matches!(current_group, 4 | 6) {
                break;
            }
            sep = Some(b);
            groups[group_count] = current_group;
            group_count += 1;
            current_group = 0;
            i += 1;
        } else {
            break;
        }
    }

    if len < 13 || (i < slice.len() && is_boundary_glued(slice[i])) {
        return None;
    }

    if sep.is_some() {
        if group_count >= groups.len() || current_group == 0 {
            return None;
        }
        groups[group_count] = current_group;
        group_count += 1;
        if !valid_separated_groups(&groups[..group_count]) {
            return None;
        }
    }

    Some((digits, len, i))
}

fn valid_separated_groups(groups: &[u8]) -> bool {
    match groups {
        // Standard 4-digit grouped Visa / Mastercard / JCB / Discover / UnionPay
        [4, 4, 4, 1..=4] => true,
        [4, 4, 4, 4, 1..=3] => true,
        // Amex 15-digit (4-6-5)
        [4, 6, 5] => true,
        // Diners Club 14-digit (4-6-4)
        [4, 6, 4] => true,
        _ => false,
    }
}

/// Strict IIN/BIN prefix and length check for the 7 major payment networks:
/// Visa, Mastercard, American Express, Discover, JCB, Diners Club, and UnionPay.
fn matches_card_iin(digits: &[u8]) -> bool {
    let len = digits.len();
    if len < 13 {
        return false;
    }
    let d1 = digits[0];
    let d2 = u16::from(digits[0]) * 10 + u16::from(digits[1]);
    let d3 = d2 * 10 + u16::from(digits[2]);
    let d4 = d3 * 10 + u16::from(digits[3]);
    let d6 = u32::from(d4) * 100 + u32::from(digits[4]) * 10 + u32::from(digits[5]);

    // Visa: starts with 4; length 13, 16, or 19
    if d1 == 4 && matches!(len, 13 | 16 | 19) {
        return true;
    }
    // Mastercard: 51-55 or 2221-2720; length 16
    if len == 16 && ((51..=55).contains(&d2) || (2221..=2720).contains(&d4)) {
        return true;
    }
    // American Express: 34 or 37; length 15
    if len == 15 && matches!(d2, 34 | 37) {
        return true;
    }
    // Discover: 6011, 644-649, 65, or 622126-622925; length 16 or 19
    if matches!(len, 16 | 19)
        && (d4 == 6011
            || (644..=649).contains(&d3)
            || d2 == 65
            || (622_126..=622_925).contains(&d6))
    {
        return true;
    }
    // JCB: 3528-3589; length 16..=19
    if (16..=19).contains(&len) && (3528..=3589).contains(&d4) {
        return true;
    }
    // Diners Club: 300-305, 3095, 36, 38-39; length 14..=19
    if (14..=19).contains(&len)
        && ((300..=305).contains(&d3) || d4 == 3095 || d2 == 36 || matches!(d2, 38 | 39))
    {
        return true;
    }
    // UnionPay: 62; length 16..=19
    if (16..=19).contains(&len) && d2 == 62 {
        return true;
    }
    false
}

fn all_same_digit(digits: &[u8]) -> bool {
    digits
        .first()
        .is_some_and(|first| digits.iter().all(|digit| digit == first))
}

fn luhn_valid(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for &digit in digits.iter().rev() {
        let mut value = u32::from(digit);
        if double {
            value *= 2;
            if value > 9 {
                value -= 9;
            }
        }
        sum += value;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn fnv1a_digits(digits: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &digit in digits {
        hash ^= u64::from(digit);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Whether `slice[..start]` immediately ends with a structured credit-card
/// field key (JSON `"cardNum":`, XML `<cardNumber>`, form/KV `card_number=`).
fn preceded_by_card_field(slice: &[u8], start: usize) -> bool {
    let window_start = start.saturating_sub(FIELD_LOOKBACK_BYTES);
    let prefix = &slice[window_start..start];
    let mut i = prefix.len();

    // Skip trailing whitespace and at most one opening quote around the value.
    while i > 0 && prefix[i - 1].is_ascii_whitespace() {
        i -= 1;
    }
    if i > 0 && matches!(prefix[i - 1], b'"' | b'\'') {
        i -= 1;
        while i > 0 && prefix[i - 1].is_ascii_whitespace() {
            i -= 1;
        }
    }
    if i == 0 {
        return false;
    }

    let delim = prefix[i - 1];
    i -= 1;
    match delim {
        b':' | b'=' => {
            while i > 0 && prefix[i - 1].is_ascii_whitespace() {
                i -= 1;
            }
            if i > 0 && matches!(prefix[i - 1], b'"' | b'\'' | b'`') {
                i -= 1;
            }
            let key_end = i;
            while i > 0
                && (prefix[i - 1].is_ascii_alphanumeric() || matches!(prefix[i - 1], b'_' | b'-'))
            {
                i -= 1;
            }
            is_card_field_name(&prefix[i..key_end])
        }
        b'>' => {
            // Find opening `<` of an XML/HTML tag such as `<cardNumber>` or `<ns:card_num attr="1">`.
            let tag_end = i;
            let Some(open_rel) = prefix[..tag_end].iter().rposition(|&b| b == b'<') else {
                return false;
            };
            let inside = &prefix[open_rel + 1..tag_end];
            if inside.starts_with(b"/") || inside.starts_with(b"!") {
                return false;
            }
            let tag_token = inside
                .split(|&b| b.is_ascii_whitespace())
                .next()
                .unwrap_or(b"");
            let local = tag_token.rsplit(|&b| b == b':').next().unwrap_or(tag_token);
            is_card_field_name(local)
        }
        _ => false,
    }
}

fn is_card_field_name(raw: &[u8]) -> bool {
    if raw.is_empty() || raw.len() > 32 {
        return false;
    }
    let mut normalized = String::with_capacity(raw.len());
    for &byte in raw {
        if byte == b'_' || byte == b'-' {
            continue;
        }
        if !byte.is_ascii_alphanumeric() {
            return false;
        }
        normalized.push(byte.to_ascii_lowercase() as char);
    }
    matches!(
        normalized.as_str(),
        "cardnum"
            | "cardnumber"
            | "creditcard"
            | "creditcardnumber"
            | "creditcardnum"
            | "ccnum"
            | "ccnumber"
            | "cardno"
            | "ccno"
            | "pan"
            | "primaryaccountnumber"
            | "cardpan"
            | "paymentcard"
            | "paymentcardnumber"
            | "carddigits"
            | "fullcardnum"
            | "fullcardnumber"
            | "unmaskedcard"
            | "unmaskedcardnum"
            | "unmaskedcardnumber"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ResponseDlpMode;
    use http::HeaderValue;
    use http::header::CONTENT_TYPE;
    use regex::Regex;

    fn default_policy() -> CreditCardDlp {
        CreditCardDlp {
            mode: ResponseDlpMode::Block,
            bulk_threshold: 5,
            min_luhn_ratio: 0.7,
            exclude_paths: Vec::new(),
        }
    }

    fn json_headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        h
    }

    fn make_luhn_card(prefix: &str, seed: u64, total_len: usize) -> String {
        let mut digits: Vec<u8> = prefix.bytes().map(|b| b - b'0').collect();
        let mut state = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        while digits.len() + 1 < total_len {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            digits.push(((state >> 33) % 10) as u8);
        }
        for check in 0..10u8 {
            digits.push(check);
            if luhn_valid(&digits) {
                return digits.into_iter().map(|d| (b'0' + d) as char).collect();
            }
            digits.pop();
        }
        unreachable!("luhn check digit always exists")
    }

    #[test]
    fn blocks_single_unmasked_pan_in_structured_card_fields() {
        let policy = default_policy();
        let headers = json_headers();

        // JSON string and numeric fields (including Juice Shop `cardNum` and Stripe test card)
        for body in [
            r#"{"status":"success","data":[{"UserId":1,"cardNum":4242424242424242}]}"#,
            r#"{"card_number": "4000-0013-0951-4313", "expMonth": 12}"#,
            r#"{"pan": "3782 822463 10005"}"#,
            r#"<payment><cardNumber>5555555555554444</cardNumber></payment>"#,
            r#"card_num=4242421311514309&exp=12/2095"#,
        ] {
            let found = inspect_credit_cards(&headers, body.as_bytes(), &policy, "/api/Cards");
            assert_eq!(
                found,
                Some(Finding {
                    kind: FindingKind::StructuredField,
                    count: 1
                }),
                "expected structured-field hit for: {body}"
            );
        }
    }

    #[test]
    fn allows_masked_cards_and_invalid_luhn_numbers() {
        let policy = default_policy();
        let headers = json_headers();

        // Masked Juice Shop / PCI-compliant responses must pass.
        assert_eq!(
            inspect_credit_cards(
                &headers,
                br#"{"status":"success","data":[{"UserId":4,"cardNum":"************2754","expMonth":12,"expYear":2092}]}"#,
                &policy,
                "/api/Cards"
            ),
            None
        );

        // Invalid Luhn checksum even inside a cardNum field does not fire.
        assert_eq!(
            inspect_credit_cards(
                &headers,
                br#"{"cardNum":"4242424242424243"}"#,
                &policy,
                "/api/Cards"
            ),
            None
        );

        // Non-card numeric IDs / timestamps / phones / dates pass.
        assert_eq!(
            inspect_credit_cards(
                &headers,
                br#"{"id":1798543520123456,"createdAt":1798543520123,"date":"2026-12-29 21:40:02","phone":"090-1234-5678","isbn":"978-4-12-345678-9"}"#,
                &policy,
                "/api/Orders"
            ),
            None
        );
    }

    #[test]
    fn blocks_bulk_unlabeled_pan_dump_even_with_many_timestamps() {
        let policy = default_policy();
        let headers = json_headers();

        // Simulates `UNION SELECT cardNum, createdAt FROM Cards` dumped into generic
        // `description` fields alongside Unix millisecond timestamps (13 digits starting with 1).
        let mut rows = Vec::new();
        for idx in 1..=20u64 {
            let prefix = match idx % 3 {
                0 => "400000",
                1 => "424242",
                _ => "555555",
            };
            let pan = make_luhn_card(prefix, idx, 16);
            let ts_ms = 1_798_543_520_000u64 + idx;
            rows.push(format!(r#"{{"description":"{pan}","ts":{ts_ms}}}"#));
        }
        let body = format!(r#"{{"data":[{}]}}"#, rows.join(","));

        let found =
            inspect_credit_cards(&headers, body.as_bytes(), &policy, "/rest/products/search");
        assert_eq!(
            found,
            Some(Finding {
                kind: FindingKind::BulkRatio,
                count: 20
            })
        );
    }

    #[test]
    fn does_not_false_positive_on_many_random_16_digit_ids() {
        let policy = default_policy();
        let headers = json_headers();

        // 200 sequential 16-digit IDs starting with `4` (Visa IIN):
        // exactly 10% (20) pass Luhn -> ratio 0.10 < 0.70 -> must NOT block.
        let mut ids = Vec::new();
        for idx in 0..200u64 {
            ids.push(format!(
                r#"{{"traceId":"{}"}}"#,
                4_000_001_000_000_000u64 + idx
            ));
        }
        let body = format!(r#"{{"items":[{}]}}"#, ids.join(","));
        assert_eq!(
            inspect_credit_cards(&headers, body.as_bytes(), &policy, "/api/traces"),
            None
        );
    }

    #[test]
    fn respects_exclude_paths_and_media_skip() {
        let mut policy = default_policy();
        policy.exclude_paths = vec![Regex::new(r"^/docs/stripe-test-cards$").unwrap()];

        let headers = json_headers();
        let body = br#"{"cardNum":"4242424242424242"}"#;
        assert_eq!(
            inspect_credit_cards(&headers, body, &policy, "/docs/stripe-test-cards"),
            None
        );
        // Traversal attempt does NOT satisfy `all()` normalized path forms.
        assert!(
            inspect_credit_cards(
                &headers,
                body,
                &policy,
                "/docs/stripe-test-cards/../api/cards"
            )
            .is_some()
        );

        // JavaScript bundles and binary responses are skipped.
        let mut js = HeaderMap::new();
        js.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/javascript"),
        );
        assert_eq!(
            inspect_credit_cards(&js, body, &default_policy(), "/main.js"),
            None
        );

        let mut binary = b"\x00\x01\x02".to_vec();
        binary.extend_from_slice(body);
        assert_eq!(
            inspect_credit_cards(&HeaderMap::new(), &binary, &default_policy(), "/dump.bin"),
            None
        );
    }
}
