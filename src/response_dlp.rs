//! Bounded response-phase data-loss prevention (DLP) for unmasked payment
//! card numbers (PANs) and bulk email exfiltration.
//!
//! Credit-card DLP runs globally because legitimate web applications return
//! masked card values (such as `************1234`), never full unmasked 13–19
//! digit PANs. To avoid false positives on timestamps, 64-bit Snowflake IDs,
//! order numbers, and hashes, PAN detection requires both strict IIN/BIN +
//! Luhn validation and either:
//! 1. **Structured card field context** (`"cardNum"`, `"card_number"`,
//!    `<cardNumber>`, `cc_num=`, etc.) immediately preceding a valid PAN, or
//! 2. **Bulk extraction statistical ratio**: at least `bulk_threshold`
//!    distinct valid PANs whose Luhn pass ratio across IIN-matching candidates
//!    meets `min_luhn_ratio` (random IIN-matching numbers pass Luhn at ~10%,
//!    whereas leaked card tables pass at ~100%).
//!
//! Email DLP defaults to `scope: engaged` so ordinary users experience zero
//! false positives and zero extra buffering, while confirmed attackers cannot
//! bulk-exfiltrate user email directories (JSON, HTML, CSV, text, or raw
//! `SQLite format 3\0` database dumps).
//!
//! Raw PAN values and email addresses are never retained or emitted to logs.

use std::collections::HashSet;

use http::HeaderMap;

use crate::config::{CreditCardDlp, EmailDlp};

const MAX_SCAN_BYTES: usize = 1024 * 1024;
const MAX_TRACKED_PANS: usize = 1024;
const BINARY_SNIFF_BYTES: usize = 512;
const FIELD_LOOKBACK_BYTES: usize = 64;
const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";
const MAX_EMAIL_LOCAL_LEN: usize = 64;
const MAX_EMAIL_DOMAIN_LEN: usize = 253;
const MAX_EMAIL_LABEL_LEN: usize = 63;
const MIN_EMAIL_TLD_LEN: usize = 2;
const MAX_EMAIL_TLD_LEN: usize = 24;
const URL_SCHEME_LOOKBACK_BYTES: usize = 64;
/// Streaming overlap guard retaining enough bytes across chunk boundaries so
/// no RFC email span (`64 + 1 + 253`) or preceding URL scheme lookback (`64`)
/// plus delimiter guard bytes can ever be split across chunks.
const STREAM_TAIL_GUARD_BYTES: usize = MAX_EMAIL_DOMAIN_LEN + 2;
const STREAM_PREFIX_GUARD_BYTES: usize = MAX_EMAIL_LOCAL_LEN + URL_SCHEME_LOOKBACK_BYTES + 2;
const STREAM_OVERLAP_BYTES: usize = STREAM_TAIL_GUARD_BYTES + STREAM_PREFIX_GUARD_BYTES;
const MASKED_EMAIL_SUFFIX: &[u8] = b"***@***.invalid";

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailFindingKind {
    TextBulk,
    SqliteDump,
    SourceDrip,
    SessionDrip,
    RouteDrip,
}

impl EmailFindingKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TextBulk => "text_bulk",
            Self::SqliteDump => "sqlite_dump",
            Self::SourceDrip => "source_drip",
            Self::SessionDrip => "session_drip",
            Self::RouteDrip => "route_drip",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmailFinding {
    pub kind: EmailFindingKind,
    pub count: usize,
}

/// Maximum distinct email hashes forwarded from a single response to cumulative
/// drip trackers (never stores raw addresses).
pub const MAX_DRIP_SAMPLE_HASHES: usize = 64;

/// Result of a single linear `@`-anchored email inspection pass over a response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailInspection {
    /// Set when this single response alone met or exceeded `policy.min_unique`.
    pub bulk: Option<EmailFinding>,
    /// Bounded 64-bit hashes of distinct lowercased email addresses observed in
    /// the inspected prefix (at least 1 when `Some(EmailInspection)` is returned).
    pub unique_hashes: Vec<u64>,
    /// True when the response began with the `SQLite format 3\0` header.
    pub is_sqlite_dump: bool,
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

/// Whether a response carries a `Content-Type` worth buffering for email DLP.
/// Extends `should_buffer_for_dlp` with SQLite / generic binary download types
/// when `include_sqlite_dump` is enabled.
pub fn should_buffer_for_email_dlp(headers: &HeaderMap, include_sqlite_dump: bool) -> bool {
    should_buffer_for_email_dlp_mode(headers, include_sqlite_dump, true)
}

/// Whether a response carries a `Content-Type` worth buffering for unengaged
/// masking (`scope: tiered`). Buffers all textual, structured, and HTML
/// responses (`should_buffer_for_dlp`) plus explicit SQLite/SQL media types
/// while leaving generic `application/octet-stream` downloads unbuffered for
/// unengaged visitors.
pub fn should_buffer_for_email_masking(headers: &HeaderMap, include_sqlite_dump: bool) -> bool {
    should_buffer_for_email_dlp_mode(headers, include_sqlite_dump, false)
}

fn should_buffer_for_email_dlp_mode(
    headers: &HeaderMap,
    include_sqlite_dump: bool,
    include_octet_stream: bool,
) -> bool {
    if should_buffer_for_dlp(headers) {
        return true;
    }
    if !include_sqlite_dump {
        return false;
    }
    let Some(content_type) = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let media = normalize_media_type(content_type);
    if include_octet_stream && media == "application/octet-stream" {
        return true;
    }
    matches!(
        media.as_str(),
        "application/vnd.sqlite3" | "application/x-sqlite3" | "application/x-sql"
    )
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

/// Inspect a decoded response body (or WebSocket server-to-client frame) for
/// bulk email address exfiltration.
///
/// Scans at most `MAX_SCAN_BYTES` (1 MiB) in a single linear pass anchored on
/// `@` bytes and returns immediately once `policy.min_unique` distinct
/// case-insensitive email addresses are observed. Raw email strings are never
/// retained or emitted.
pub fn inspect_emails(
    headers: &HeaderMap,
    body: &[u8],
    policy: &EmailDlp,
    uri_path: &str,
) -> Option<EmailFinding> {
    inspect_emails_detailed(headers, body, policy, uri_path)?.bulk
}

/// Single-pass email inspection returning both a single-response bulk verdict
/// (`>= policy.min_unique`) and the bounded set of distinct lowercased email
/// hashes observed when `>= 1` address is present, so cumulative IP/session/route
/// drip budgets run with zero additional scanning and zero raw PII storage.
pub fn inspect_emails_detailed(
    headers: &HeaderMap,
    body: &[u8],
    policy: &EmailDlp,
    uri_path: &str,
) -> Option<EmailInspection> {
    if !policy.is_active() || body.len() < 6 || policy.is_path_excluded(uri_path) {
        return None;
    }
    let is_sqlite_dump = policy.include_sqlite_dump && body.starts_with(SQLITE_MAGIC);
    if !is_sqlite_dump && is_skippable_media(headers, body) {
        return None;
    }

    let slice = &body[..body.len().min(MAX_SCAN_BYTES)];
    let target = policy.min_unique.max(1);
    let mut unique_emails: HashSet<u64> = HashSet::with_capacity(target.min(MAX_TRACKED_PANS));

    for (at, &byte) in slice.iter().enumerate() {
        if byte != b'@' {
            continue;
        }
        let Some((local, domain)) = parse_email_at(slice, at, is_sqlite_dump) else {
            continue;
        };
        unique_emails.insert(fnv1a_email_lowercase(local, domain));
        if unique_emails.len() >= target {
            let count = unique_emails.len();
            let unique_hashes = unique_emails
                .into_iter()
                .take(MAX_DRIP_SAMPLE_HASHES)
                .collect();
            return Some(EmailInspection {
                bulk: Some(EmailFinding {
                    kind: if is_sqlite_dump {
                        EmailFindingKind::SqliteDump
                    } else {
                        EmailFindingKind::TextBulk
                    },
                    count,
                }),
                unique_hashes,
                is_sqlite_dump,
            });
        }
    }

    if unique_emails.is_empty() || !policy.drip.is_active() {
        return None;
    }

    let unique_hashes = unique_emails
        .into_iter()
        .take(MAX_DRIP_SAMPLE_HASHES)
        .collect();
    Some(EmailInspection {
        bulk: None,
        unique_hashes,
        is_sqlite_dump,
    })
}

fn parse_email_at(slice: &[u8], at: usize, is_sqlite_dump: bool) -> Option<(&[u8], &[u8])> {
    let (start, end) = parse_email_span_at(slice, at, is_sqlite_dump)?;
    Some((&slice[start..at], &slice[at + 1..end]))
}

fn parse_email_span_at(slice: &[u8], at: usize, is_sqlite_dump: bool) -> Option<(usize, usize)> {
    let mut local_start = at;
    while local_start > 0
        && at - local_start < MAX_EMAIL_LOCAL_LEN
        && is_email_local_byte(slice[local_start - 1])
    {
        local_start -= 1;
    }
    let local_len = at - local_start;
    if local_len == 0 {
        return None;
    }
    if local_start > 0 && slice[local_start - 1] == b'@' {
        return None;
    }
    // In normal text mode, reject local parts exceeding RFC 5321's 64-byte
    // limit. In SQLite dumps, adjacent text columns or varint headers can sit
    // directly before the email with no delimiter, so keeping the trailing
    // 64 valid bytes preserves detection.
    if !is_sqlite_dump && local_start > 0 && is_email_local_byte(slice[local_start - 1]) {
        return None;
    }
    if is_sqlite_dump {
        while local_start < at && slice[local_start] == b'.' {
            local_start += 1;
        }
    }
    let local = &slice[local_start..at];
    if local.is_empty()
        || local[0] == b'.'
        || local[local.len() - 1] == b'.'
        || local.windows(2).any(|pair| pair == b"..")
        || !local.iter().any(u8::is_ascii_alphanumeric)
    {
        return None;
    }
    if !is_sqlite_dump && preceded_by_url_scheme(slice, local_start) {
        return None;
    }

    let domain_start = at + 1;
    if is_sqlite_dump {
        return parse_sqlite_email_domain(slice, domain_start)
            .map(|domain| (local_start, domain_start + domain.len()));
    }
    let mut domain_end = domain_start;
    while domain_end < slice.len()
        && domain_end - domain_start <= MAX_EMAIL_DOMAIN_LEN
        && is_email_domain_byte(slice[domain_end])
    {
        domain_end += 1;
    }
    if domain_end < slice.len()
        && (slice[domain_end] == b'@' || is_email_domain_byte(slice[domain_end]))
    {
        return None;
    }
    if domain_end > domain_start && slice[domain_end - 1] == b'.' {
        domain_end -= 1;
    }
    let domain = &slice[domain_start..domain_end];
    if domain.len() < 4 || domain.len() > MAX_EMAIL_DOMAIN_LEN {
        return None;
    }
    let last_dot = domain.iter().rposition(|&b| b == b'.')?;
    let tld = &domain[last_dot + 1..];
    if !(MIN_EMAIL_TLD_LEN..=MAX_EMAIL_TLD_LEN).contains(&tld.len())
        || !tld.iter().all(u8::is_ascii_alphabetic)
        || is_non_email_asset_extension(tld)
    {
        return None;
    }

    let mut label_count = 0usize;
    for label in domain.split(|&b| b == b'.') {
        if label.is_empty()
            || label.len() > MAX_EMAIL_LABEL_LEN
            || label[0] == b'-'
            || label[label.len() - 1] == b'-'
        {
            return None;
        }
        label_count += 1;
    }
    if label_count < 2 {
        return None;
    }

    Some((local_start, domain_end))
}

fn write_masked_email(out: &mut Vec<u8>, local: &[u8]) {
    let first = local
        .iter()
        .find(|b| b.is_ascii_alphanumeric())
        .copied()
        .unwrap_or(b'x')
        .to_ascii_lowercase();
    out.push(first);
    out.extend_from_slice(MASKED_EMAIL_SUFFIX);
}

/// Bounded streaming email redactor that replaces every detected email address
/// with `<first>***@***.invalid` while retaining a fixed overlap tail
/// (`385` bytes) so addresses straddling arbitrary chunk boundaries are never
/// split or leaked.
#[derive(Debug, Default)]
pub struct StreamingEmailMasker {
    tail: Vec<u8>,
    masked_count: usize,
}

impl StreamingEmailMasker {
    pub fn new() -> Self {
        Self {
            tail: Vec::with_capacity(STREAM_OVERLAP_BYTES * 2),
            masked_count: 0,
        }
    }

    /// Feed the next decoded chunk and return bytes that are safe to forward
    /// downstream with all complete email addresses masked.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        if chunk.is_empty() {
            return Vec::new();
        }
        self.tail.extend_from_slice(chunk);
        if self.tail.len() <= STREAM_OVERLAP_BYTES {
            return Vec::new();
        }

        let max_at_inclusive = self.tail.len() - STREAM_TAIL_GUARD_BYTES;
        let mut out = Vec::with_capacity(self.tail.len());
        let mut cursor = 0usize;
        let mut search = 0usize;

        while search <= max_at_inclusive {
            let Some(rel_at) = self.tail[search..=max_at_inclusive]
                .iter()
                .position(|&b| b == b'@')
            else {
                break;
            };
            let at = search + rel_at;
            if let Some((start, end)) = parse_email_span_at(&self.tail, at, false)
                && start >= cursor
            {
                out.extend_from_slice(&self.tail[cursor..start]);
                write_masked_email(&mut out, &self.tail[start..at]);
                self.masked_count = self.masked_count.saturating_add(1);
                cursor = end;
                search = end;
            } else {
                search = at + 1;
            }
        }

        let safe_flush = self.tail.len() - STREAM_OVERLAP_BYTES;
        let flush_end = safe_flush.max(cursor);
        if flush_end > cursor {
            out.extend_from_slice(&self.tail[cursor..flush_end]);
        }
        self.tail.drain(..flush_end);
        out
    }

    /// Flush all remaining bytes at EOF with email redaction applied.
    pub fn finish(&mut self) -> Vec<u8> {
        if self.tail.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(self.tail.len());
        let mut cursor = 0usize;
        let mut search = 0usize;

        while search < self.tail.len() {
            let Some(rel_at) = self.tail[search..].iter().position(|&b| b == b'@') else {
                break;
            };
            let at = search + rel_at;
            if let Some((start, end)) = parse_email_span_at(&self.tail, at, false)
                && start >= cursor
            {
                out.extend_from_slice(&self.tail[cursor..start]);
                write_masked_email(&mut out, &self.tail[start..at]);
                self.masked_count = self.masked_count.saturating_add(1);
                cursor = end;
                search = end;
            } else {
                search = at + 1;
            }
        }

        out.extend_from_slice(&self.tail[cursor..]);
        self.tail.clear();
        out
    }

    pub fn masked_count(&self) -> usize {
        self.masked_count
    }
}

/// Mask every email address in a complete decoded byte slice to
/// `<first>***@***.invalid`, returning `(masked_bytes, masked_occurrences)`.
pub fn mask_emails_bytes(input: &[u8]) -> (Vec<u8>, usize) {
    let mut masker = StreamingEmailMasker::new();
    let mut out = masker.push_chunk(input);
    out.extend_from_slice(&masker.finish());
    (out, masker.masked_count())
}

/// Extract a domain right after `@` inside a verified `SQLite format 3\0`
/// database file. SQLite B-tree leaf cells pack adjacent column payloads back
/// to back with no separators (e.g. `example.comf978958c...customer127.0.0.1`),
/// so scanning left-to-right accepts the domain as soon as a valid label is
/// followed by `.` and an ASCII alphabetic TLD prefix.
fn parse_sqlite_email_domain(slice: &[u8], domain_start: usize) -> Option<&[u8]> {
    let limit = slice.len().min(domain_start + MAX_EMAIL_DOMAIN_LEN);
    let mut pos = domain_start;
    let mut valid_prefix_labels = 0usize;
    while pos < limit {
        let label_start = pos;
        while pos < limit
            && pos - label_start <= MAX_EMAIL_LABEL_LEN
            && (slice[pos].is_ascii_alphanumeric() || slice[pos] == b'-')
        {
            pos += 1;
        }
        let label = &slice[label_start..pos];
        if label.is_empty() {
            return None;
        }
        let at_dot = pos < limit && slice[pos] == b'.';
        if valid_prefix_labels >= 1 {
            let alpha_len = label
                .iter()
                .take_while(|byte| byte.is_ascii_alphabetic())
                .count();
            let tld_len = alpha_len.min(MAX_EMAIL_TLD_LEN);
            if tld_len >= MIN_EMAIL_TLD_LEN {
                let tld = &label[..tld_len];
                // If this label is cleanly separated by another `.` (e.g.
                // `mail.co.uk`), try continuing first if the next segment also
                // starts a valid label; otherwise accept this TLD.
                let pure_label = label.len() <= MAX_EMAIL_LABEL_LEN
                    && label[0] != b'-'
                    && label[label.len() - 1] != b'-';
                if at_dot && pure_label && pos + 1 < limit && slice[pos + 1].is_ascii_alphabetic() {
                    valid_prefix_labels += 1;
                    pos += 1;
                    continue;
                }
                if !is_non_email_asset_extension(tld) {
                    return Some(&slice[domain_start..label_start + tld_len]);
                }
            }
        }
        if !at_dot
            || label.len() > MAX_EMAIL_LABEL_LEN
            || label[0] == b'-'
            || label[label.len() - 1] == b'-'
        {
            return None;
        }
        valid_prefix_labels += 1;
        pos += 1;
    }
    None
}

fn is_email_local_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-')
}

/// Reject URL userinfo such as `https://user:pass@host.example.com/path`
/// while preserving `mailto:alice@example.com` and query parameters such as
/// `?email=alice@example.com`.
fn preceded_by_url_scheme(slice: &[u8], local_start: usize) -> bool {
    let min_pos = local_start.saturating_sub(URL_SCHEME_LOOKBACK_BYTES);
    let mut i = local_start;
    while i > min_pos {
        let prev = slice[i - 1];
        if prev == b'/' {
            return i >= 3 && &slice[i - 3..i] == b"://";
        }
        if is_email_local_byte(prev) || prev == b':' {
            i -= 1;
            continue;
        }
        break;
    }
    false
}

/// Reject unambiguous static-asset / media / code file extensions that appear
/// in retina asset names (`logo@2x.png`) or versioned bundle paths
/// (`app@1.2.js`) without excluding IANA country-code TLDs.
fn is_non_email_asset_extension(tld: &[u8]) -> bool {
    let mut lower = [0u8; MAX_EMAIL_TLD_LEN];
    if tld.len() > lower.len() {
        return false;
    }
    for (dst, &src) in lower.iter_mut().zip(tld.iter()) {
        *dst = src.to_ascii_lowercase();
    }
    matches!(
        &lower[..tld.len()],
        b"png"
            | b"jpg"
            | b"jpeg"
            | b"gif"
            | b"webp"
            | b"svg"
            | b"avif"
            | b"ico"
            | b"bmp"
            | b"tiff"
            | b"css"
            | b"scss"
            | b"less"
            | b"js"
            | b"mjs"
            | b"cjs"
            | b"jsx"
            | b"tsx"
            | b"map"
            | b"woff"
            | b"woff2"
            | b"ttf"
            | b"otf"
            | b"eot"
            | b"wasm"
            | b"pdf"
            | b"gz"
            | b"tar"
            | b"tgz"
            | b"bz2"
            | b"xz"
            | b"mp3"
            | b"mp4"
            | b"m4a"
            | b"m4v"
            | b"webm"
            | b"ogg"
            | b"wav"
            | b"flac"
            | b"json"
            | b"xml"
            | b"yaml"
            | b"yml"
            | b"toml"
            | b"html"
            | b"htm"
            | b"xhtml"
            | b"txt"
            | b"bak"
            | b"tmp"
            | b"sqlite"
            | b"sqlite3"
            | b"exe"
            | b"dll"
            | b"dylib"
            | b"class"
            | b"jar"
            | b"war"
            | b"min"
            | b"chunk"
            | b"bundle"
    )
}

fn fnv1a_email_lowercase(local: &[u8], domain: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in local {
        hash ^= u64::from(byte.to_ascii_lowercase());
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash ^= u64::from(b'@');
    hash = hash.wrapping_mul(0x0100_0000_01b3);
    for &byte in domain {
        hash ^= u64::from(byte.to_ascii_lowercase());
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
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

    fn default_email_policy() -> EmailDlp {
        EmailDlp {
            mode: ResponseDlpMode::Block,
            scope: crate::config::EmailDlpScope::Tiered,
            exempt_operators: true,
            min_unique: 5,
            include_probing: true,
            include_sqlite_dump: true,
            exclude_paths: Vec::new(),
            drip: crate::config::EmailDrip {
                enabled: true,
                window: std::time::Duration::from_secs(15 * 60),
                source_min_unique: 10,
                route_min_unique: 30,
                route_min_sources: 3,
                route_duration: std::time::Duration::from_secs(15 * 60),
            },
        }
    }

    #[test]
    fn email_dlp_blocks_bulk_json_html_csv_and_deduplicates_case_insensitively() {
        let policy = default_email_policy();
        let headers = json_headers();

        // Juice Shop `/api/Users` style payload with 20 distinct customer emails.
        let users: Vec<String> = (1..=20)
            .map(|i| {
                format!(r#"{{"id":{i},"email":"customer{i:04}@juice-sh.op","role":"customer"}}"#)
            })
            .collect();
        let json_body = format!(r#"{{"status":"success","data":[{}]}}"#, users.join(","));
        assert_eq!(
            inspect_emails(&headers, json_body.as_bytes(), &policy, "/api/Users"),
            Some(EmailFinding {
                kind: EmailFindingKind::TextBulk,
                count: 5,
            })
        );

        // HTML table and CSV dumps are also detected.
        let mut html_headers = HeaderMap::new();
        html_headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        let html_body = "<table><tr><td>a@ex.com</td><td>b@ex.org</td><td>c@ex.net</td><td>d@ex.io</td><td>e@ex.jp</td></tr></table>";
        assert_eq!(
            inspect_emails(&html_headers, html_body.as_bytes(), &policy, "/admin/users"),
            Some(EmailFinding {
                kind: EmailFindingKind::TextBulk,
                count: 5,
            })
        );

        let mut csv_headers = HeaderMap::new();
        csv_headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/csv"));
        let csv_body =
            "id,email\n1,u1@foo.co\n2,u2@foo.co\n3,u3@foo.co\n4,u4@foo.co\n5,u5@foo.co\n";
        assert_eq!(
            inspect_emails(&csv_headers, csv_body.as_bytes(), &policy, "/export.csv"),
            Some(EmailFinding {
                kind: EmailFindingKind::TextBulk,
                count: 5,
            })
        );

        // Repeated identical email across mixed cases counts as 1 unique (< 5) -> allowed.
        let repeated = r#"{"events":[
            {"actor":"Alice@Example.COM"},
            {"actor":"alice@example.com"},
            {"actor":"ALICE@EXAMPLE.COM"},
            {"actor":"alice@Example.com"},
            {"actor":"Alice@example.com"},
            {"actor":"alice@example.com"}
        ]}"#;
        assert_eq!(
            inspect_emails(&headers, repeated.as_bytes(), &policy, "/api/activity"),
            None
        );

        // Single-user profile or small receipt (< 5 distinct emails) -> allowed.
        let four = r#"{"u1":"a@ex.com","u2":"b@ex.com","u3":"c@ex.com","u4":"d@ex.com"}"#;
        assert_eq!(
            inspect_emails(&headers, four.as_bytes(), &policy, "/rest/user/whoami"),
            None
        );
    }

    #[test]
    fn email_dlp_avoids_false_positives_on_assets_css_npm_and_url_userinfo() {
        let policy = default_email_policy();
        let headers = json_headers();

        let benign = r#"{
            "css": "@media (min-width: 768px) { @keyframes spin {} }",
            "packages": ["@angular/core", "@types/node", "@babel/core", "@vue/runtime-core", "@sveltejs/kit"],
            "assets": ["logo@2x.png", "hero@3x.webp", "sprite@2x.svg", "icon@2x.jpg", "app@1.2.js", "theme@2.css", "bundle@4.0.json"],
            "urls": [
                "https://user1:pass1@db1.internal.example.com:5432/app",
                "https://user2:pass2@db2.internal.example.com:5432/app",
                "https://user3:pass3@db3.internal.example.com:5432/app",
                "https://user4:pass4@db4.internal.example.com:5432/app",
                "https://user5:pass5@db5.internal.example.com:5432/app",
                "https://admin@cache.internal.example.com/status"
            ],
            "invalid": ["a@b@c.com", ".leading@ex.com", "trailing.@ex.com", "two..dots@ex.com", "___@ex.com"]
        }"#;
        assert_eq!(
            inspect_emails(&headers, benign.as_bytes(), &policy, "/api/config"),
            None
        );

        // `mailto:` and query-parameter emails ARE detected.
        let mailto = "mailto:u1@ex.com mailto:u2@ex.com https://shop.ex/?email=u3@ex.com https://shop.ex/?email=u4@ex.com mailto:u5@ex.com";
        assert_eq!(
            inspect_emails(&headers, mailto.as_bytes(), &policy, "/api/contacts"),
            Some(EmailFinding {
                kind: EmailFindingKind::TextBulk,
                count: 5,
            })
        );

        // JS bundles and arbitrary NUL-bearing binary blobs are skipped.
        let mut js = HeaderMap::new();
        js.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/javascript"),
        );
        let emails = b"a@ex.com b@ex.com c@ex.com d@ex.com e@ex.com f@ex.com";
        assert_eq!(inspect_emails(&js, emails, &policy, "/main.js"), None);

        let mut bin = b"\x89PNG\r\n\x1a\n\x00\x00".to_vec();
        bin.extend_from_slice(emails);
        assert_eq!(
            inspect_emails(&HeaderMap::new(), &bin, &policy, "/image.bin"),
            None
        );

        // `exclude_paths` requires every normalized path form to match.
        let mut excluded = default_email_policy();
        excluded.exclude_paths = vec![Regex::new(r"^/admin/directory$").unwrap()];
        assert_eq!(
            inspect_emails(&headers, emails, &excluded, "/admin/directory"),
            None
        );
        assert!(
            inspect_emails(&headers, emails, &excluded, "/admin/directory/../api/Users").is_some()
        );
    }

    #[test]
    fn email_dlp_detects_sqlite_binary_dumps_with_adjacent_columns_and_respects_toggle() {
        let mut octet_headers = HeaderMap::new();
        octet_headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        assert!(should_buffer_for_email_dlp(&octet_headers, true));
        assert!(!should_buffer_for_email_dlp(&octet_headers, false));
        assert!(!should_buffer_for_dlp(&octet_headers));

        let mut sqlite_headers = HeaderMap::new();
        sqlite_headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/vnd.sqlite3"),
        );
        assert!(should_buffer_for_email_dlp(&sqlite_headers, true));

        // Simulate a SQLite 3 database header + B-tree leaf cells where `email`
        // is packed directly against a 32-char MD5 password hash, role text,
        // and an IPv4 column (`127.0.0.1` containing dots) with no delimiter.
        let mut dump = Vec::from(SQLITE_MAGIC);
        dump.extend_from_slice(&[0u8; 84]);
        for idx in 1..=8u32 {
            dump.extend_from_slice(&[0x00, 0x05, b'U', b'M']);
            dump.extend_from_slice(
                format!(
                    "mason.hoffmann.{idx:04}@example.comf978958ca3f378f115c31f2fca8f85a4customer127.0.0.1"
                )
                .as_bytes(),
            );
            dump.push(0x00);
        }

        let policy = default_email_policy();
        assert_eq!(
            inspect_emails(&octet_headers, &dump, &policy, "/backup/juiceshop.sqlite"),
            Some(EmailFinding {
                kind: EmailFindingKind::SqliteDump,
                count: 5,
            })
        );

        let mut no_sqlite = default_email_policy();
        no_sqlite.include_sqlite_dump = false;
        assert_eq!(
            inspect_emails(
                &octet_headers,
                &dump,
                &no_sqlite,
                "/backup/juiceshop.sqlite"
            ),
            None
        );
    }

    #[test]
    fn streaming_email_masker_matches_one_shot_across_arbitrary_chunk_sizes() {
        let input = concat!(
            r#"{"status":"success","data":["#,
            r#"{"email":"Admin@juice-sh.op","url":"https://user:pass@host.example.com/p","img":"logo@2x.png"},"#,
            r#"{"email":"bob.smith+tag@sub.example.co.uk","note":"Contact carol@example.org."},"#,
            r#"{"html":"<a href=\"mailto:dave@example.net\">Dave &lt;eve_99@corp.io&gt;</a>"},"#,
            r#"{"long":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1234@very-long-domain-segment-example.example.com"}"#,
            r#"]}"#
        )
        .as_bytes();

        let (expected, expected_count) = mask_emails_bytes(input);
        assert_eq!(expected_count, 6);
        let expected_str = std::str::from_utf8(&expected).expect("valid utf8");
        assert!(expected_str.contains(r#""email":"a***@***.invalid""#));
        assert!(expected_str.contains(r#""email":"b***@***.invalid""#));
        assert!(expected_str.contains(r#"Contact c***@***.invalid."#));
        assert!(expected_str.contains(r#"mailto:d***@***.invalid"#));
        assert!(expected_str.contains(r#"&lt;e***@***.invalid&gt;"#));
        assert!(expected_str.contains(r#""long":"a***@***.invalid""#));
        // URL userinfo and retina asset names remain unmasked.
        assert!(expected_str.contains("https://user:pass@host.example.com/p"));
        assert!(expected_str.contains("logo@2x.png"));
        // Output stays strictly valid JSON and does not re-trigger inspect_emails.
        let _: serde_json::Value = serde_json::from_str(expected_str).expect("valid masked json");
        assert_eq!(
            inspect_emails(
                &json_headers(),
                &expected,
                &default_email_policy(),
                "/api/Users"
            ),
            None
        );

        // Every chunk size — including 1-byte and boundary-straddling sizes —
        // must produce the exact same bytes and count as one-shot masking.
        for chunk_size in [
            1usize, 2, 3, 7, 13, 31, 64, 128, 255, 318, 320, 384, 385, 512,
        ] {
            let mut masker = StreamingEmailMasker::new();
            let mut actual = Vec::new();
            for chunk in input.chunks(chunk_size) {
                actual.extend_from_slice(&masker.push_chunk(chunk));
            }
            actual.extend_from_slice(&masker.finish());
            assert_eq!(
                actual, expected,
                "streaming mismatch at chunk_size={chunk_size}"
            );
            assert_eq!(
                masker.masked_count(),
                expected_count,
                "count mismatch at chunk_size={chunk_size}"
            );
        }
    }
}
