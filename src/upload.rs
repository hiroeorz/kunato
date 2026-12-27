//! Bounded inspection of `multipart/form-data` uploads.
//!
//! A part that carries a `filename` is treated as a file upload. Its declared
//! `Content-Type` (or, when that is generic or absent, its filename extension)
//! is compared with the bytes of the part: executable, server-side script, or
//! markup content behind an image, PDF, office, media, or font claim is
//! rejected. A part that claims such a type must also start with that format's
//! signature, so plain text or source code renamed to `.jpg` or `.pdf` is
//! rejected even when it contains no dangerous marker. This closes the
//! MIME-spoofing class where an upload filter trusts the declared type while
//! the upstream stores an executable or HTML file.
//!
//! The check shares the multipart boundary, part, and body limits with rule
//! inspection and never copies the body. It runs before rule evaluation, so an
//! `ALLOW` rule cannot bypass it. Uploaded gzip and ZIP archives are limited to
//! `limits.upload_expansion`, but nested archives and encrypted entries are not
//! expanded. It is deliberately a heuristic: server-side script markers are
//! scanned throughout the inspected part, but executable and markup detection
//! beyond the leading bytes, a matching signature followed by script code, an
//! unsupported boundary interpretation, archive contents, or an upload larger
//! than `max_body_bytes` without `body_inspection: stream` is not fully
//! inspected.

use std::io::Read;

use flate2::read::{DeflateDecoder, MultiGzDecoder};
use http::header::{CONTENT_TYPE, HeaderMap};
use http::{Method, StatusCode, Uri};

use crate::config::{UploadExpansion, UploadImageLimits, UploadInspection};
use crate::decoding::{MultipartPart, multipart_boundaries, multipart_parts, percent_decode_forms};

const SAFE_EXTENSIONS: &[&str] = &[
    "jpg", "jpeg", "jpe", "png", "gif", "webp", "avif", "heic", "heif", "bmp", "tif", "tiff",
    "ico", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "rtf", "mp3",
    "mp4", "m4a", "wav", "ogg", "flac", "webm", "mov", "avi", "mkv", "woff", "woff2", "ttf", "otf",
];

const ACTIVE_WEB_EXTENSIONS: &[&str] =
    &["html", "htm", "xhtml", "shtml", "shtm", "svg", "js", "mjs"];

/// Extensions that explicitly name executable or server-side script content.
/// A file with one of these names is not treated as a safe claim: the
/// application has been told what it is.
const EXPLICIT_DANGEROUS_EXTENSIONS: &[&str] = &[
    "exe", "dll", "so", "dylib", "elf", "bin", "sh", "bash", "zsh", "ps1", "bat", "cmd", "vbs",
    "wsf", "hta", "php", "php3", "php4", "php5", "php7", "php8", "pht", "phtml", "phps", "pgif",
    "phar", "inc", "htaccess", "ini", "jsp", "jspx", "jspf", "jspa", "asp", "aspx", "ashx", "asmx",
    "cgi", "pl", "py", "rb", "war", "jar",
];

/// Server-side handler extensions that Apache/IIS multi-extension configs can
/// execute even when followed by a benign trailing extension (`shell.php.jpg`).
/// Ambiguous two-letter locale codes such as `.pl.` are intentionally omitted.
const EMBEDDED_SCRIPT_EXTENSIONS: &[&str] = &[
    "php", "php3", "php4", "php5", "php7", "php8", "pht", "phtml", "phps", "pgif", "phar", "jsp",
    "jspx", "jspf", "jspa", "asp", "aspx", "ashx", "asmx", "cgi",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DangerousKind {
    Executable,
    Script,
    ActiveWeb,
    /// The part claims a safe type but its leading bytes are not that format.
    FormatMismatch,
    /// The declared type and the filename extension promise different things.
    ClaimMismatch,
    /// The upload decompresses past `limits.upload_expansion`.
    ArchiveExpansion,
    /// The upload claims to be an archive that cannot be parsed.
    ArchiveMalformed,
    /// The archive uses encryption or a compression method the inspector
    /// cannot expand.
    ArchiveUnsupported,
    /// The archive expands to executable, script, or active web content.
    ArchiveContent,
    /// The declared image dimensions exceed `limits.upload_image`.
    ImageDimensions,
}

impl DangerousKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Executable => "executable",
            Self::Script => "script",
            Self::ActiveWeb => "active-web",
            Self::FormatMismatch => "format-mismatch",
            Self::ClaimMismatch => "claim-mismatch",
            Self::ArchiveExpansion => "archive-expansion",
            Self::ArchiveMalformed => "archive-malformed",
            Self::ArchiveUnsupported => "archive-unsupported",
            Self::ArchiveContent => "archive-content",
            Self::ImageDimensions => "image-dimensions",
        }
    }
}

#[derive(Debug)]
pub(crate) struct Rejection {
    pub(crate) filename: String,
    pub(crate) declared: Option<String>,
    pub(crate) kind: DangerousKind,
}

impl Rejection {
    pub(crate) fn status(&self) -> StatusCode {
        match self.kind {
            DangerousKind::ArchiveExpansion => StatusCode::PAYLOAD_TOO_LARGE,
            DangerousKind::ArchiveMalformed | DangerousKind::ArchiveUnsupported => {
                StatusCode::BAD_REQUEST
            }
            DangerousKind::ImageDimensions => StatusCode::PAYLOAD_TOO_LARGE,
            _ => StatusCode::FORBIDDEN,
        }
    }

    pub(crate) fn message(&self) -> &'static str {
        match self.kind {
            DangerousKind::ArchiveExpansion => "upload expands beyond the configured limit",
            DangerousKind::ArchiveMalformed => "upload archive could not be parsed",
            DangerousKind::ArchiveUnsupported => {
                "upload archive uses compression or encryption that cannot be inspected"
            }
            DangerousKind::ArchiveContent => "upload archive contains executable or script content",
            DangerousKind::ImageDimensions => "image dimensions exceed the configured limit",
            _ => "upload content does not match its declared type",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Claim {
    /// The upload claims to be an image, document, media, or font file.
    Safe,
    /// The upload claims to be HTML, SVG, or JavaScript.
    ActiveWeb,
    /// The upload explicitly names an executable or server-side script.
    ExplicitDangerous,
    /// The upload declares no useful type and has no recognised extension.
    Generic,
}

/// True when the request declares a `multipart/form-data` body.
pub(crate) fn is_multipart(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(is_multipart_media_type)
}

/// Checks every file part in a multipart body. Returns the first rejection, or
/// `None` when the request is not an inspectable multipart upload or nothing
/// dangerous was found.
pub(crate) fn inspect_with_limits(
    headers: &HeaderMap,
    body: &[u8],
    mode: UploadInspection,
    expansion: UploadExpansion,
    image: UploadImageLimits,
) -> Option<Rejection> {
    if mode == UploadInspection::Off || body.is_empty() {
        return None;
    }
    let content_type = headers.get(CONTENT_TYPE)?.to_str().ok()?;
    if !is_multipart_media_type(content_type) {
        return None;
    }
    let Ok(boundaries) = multipart_boundaries(content_type) else {
        return None;
    };
    if boundaries.is_empty() {
        return None;
    }

    let mut budget = expansion.max_total_bytes;
    for boundary in &boundaries {
        let Some(parts) = multipart_parts(body, boundary) else {
            continue;
        };
        for part in parts {
            let Some(rejection) = inspect_part(part, mode, expansion, image, &mut budget) else {
                continue;
            };
            return Some(rejection);
        }
    }
    None
}

#[cfg(test)]
fn inspect(
    headers: &HeaderMap,
    body: &[u8],
    mode: UploadInspection,
    expansion: UploadExpansion,
) -> Option<Rejection> {
    inspect_with_limits(headers, body, mode, expansion, UploadImageLimits::default())
}

/// True when a non-multipart write request names an executable or server-side
/// script, claims a binary/safe media type, or names an archive, so its raw
/// body must be scanned too. Applications that store generated or authored
/// files through an API disable this by setting `upload_inspection: off`.
pub(crate) fn wants_raw_inspection(method: &Method, uri: &Uri, headers: &HeaderMap) -> bool {
    matches!(*method, Method::POST | Method::PUT | Method::PATCH)
        && raw_claim_needs_inspection(uri, headers)
}

fn raw_claim_needs_inspection(uri: &Uri, headers: &HeaderMap) -> bool {
    let media_type = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
        });
    if let Some(media_type) = &media_type {
        if is_explicit_dangerous_media_type(media_type) || is_script_media_type(media_type) {
            return true;
        }
        // `application/octet-stream` and safe media types are how raw uploads
        // arrive; a script, executable, or archive hidden behind them was
        // previously not inspected at all.
        if media_type == "application/octet-stream"
            || is_safe_media_type(media_type)
            || matches!(
                media_type.as_str(),
                "application/zip"
                    | "application/x-zip-compressed"
                    | "application/gzip"
                    | "application/x-gzip"
                    | "application/x-tar"
                    | "application/x-bzip2"
                    | "application/x-xz"
                    | "application/zstd"
                    | "application/x-7z-compressed"
                    | "application/vnd.rar"
            )
        {
            return true;
        }
    }
    let path = uri.path();
    if !path.contains('.') && !path.contains('%') {
        return false;
    }
    percent_decode_forms(path)
        .iter()
        .any(|form| path_claims_dangerous_extension(form))
}

fn path_claims_dangerous_extension(path: &str) -> bool {
    path.split(['/', '\\'])
        .any(|segment| extension_claim(segment) == Claim::ExplicitDangerous)
}

/// Checks the raw body of a non-multipart request whose declared type or path
/// can carry executable content or an archive. Returns the first rejection, or
/// `None` when the request is not in scope or the body is ordinary application
/// data.
pub(crate) fn inspect_raw(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
    mode: UploadInspection,
    expansion: UploadExpansion,
) -> Option<Rejection> {
    if mode == UploadInspection::Off || body.is_empty() || is_multipart(headers) {
        return None;
    }
    if !wants_raw_inspection(method, uri, headers) {
        return None;
    }
    let filename = uri
        .path()
        .rsplit('/')
        .next()
        .unwrap_or_else(|| uri.path())
        .to_owned();
    let declared = declared_media_type(headers);
    let mut budget = expansion.max_total_bytes;
    if expansion.enabled
        && let Some(kind) = archive_expansion_rejection_value(body, expansion, &mut budget)
    {
        return Some(Rejection {
            filename,
            declared,
            kind,
        });
    }
    let base_claim = claim_for(declared.as_deref(), &filename);
    let claim = if base_claim == Claim::Generic
        && percent_decode_forms(&filename)
            .iter()
            .any(|form| extension_claim(form) == Claim::ExplicitDangerous)
    {
        Claim::ExplicitDangerous
    } else {
        base_claim
    };
    let kind = match dangerous_content(body) {
        Some(kind) => kind,
        None if claim == Claim::Safe => {
            let format = expected_format(declared.as_deref(), &filename)?;
            if format.matches(body) {
                return None;
            }
            DangerousKind::FormatMismatch
        }
        None => return None,
    };
    blocks_raw(mode, claim, kind).then_some(Rejection {
        filename,
        declared,
        kind,
    })
}

/// Raw-upload mode is narrower than multipart `mismatch` mode: an explicitly
/// dangerous type or filename is always scanned, while an ordinary JSON or
/// text API body is not. A safe media claim is still checked for a script
/// payload or a missing format signature because that is exactly how a
/// webshell is smuggled through an image endpoint.
fn blocks_raw(mode: UploadInspection, claim: Claim, kind: DangerousKind) -> bool {
    match mode {
        UploadInspection::Off => false,
        UploadInspection::Mismatch => match claim {
            Claim::Safe => true,
            Claim::ActiveWeb => kind == DangerousKind::Executable,
            Claim::ExplicitDangerous => {
                matches!(kind, DangerousKind::Executable | DangerousKind::Script)
            }
            Claim::Generic => false,
        },
        UploadInspection::Strict => match claim {
            Claim::ExplicitDangerous => {
                matches!(kind, DangerousKind::Executable | DangerousKind::Script)
            }
            _ => blocks(mode, claim, kind),
        },
    }
}

fn declared_media_type(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(CONTENT_TYPE)?.to_str().ok()?;
    let media_type = value.split(';').next()?.trim();
    (!media_type.is_empty()).then(|| media_type.to_ascii_lowercase())
}

fn inspect_part(
    part: MultipartPart<'_>,
    mode: UploadInspection,
    expansion: UploadExpansion,
    image: UploadImageLimits,
    budget: &mut usize,
) -> Option<Rejection> {
    let filename = part.filename()?;
    if part.value.is_empty() {
        return None;
    }
    let declared = part.declared_content_type();
    if mode != UploadInspection::Off && claim_mismatch(mode, declared.as_deref(), &filename) {
        return Some(Rejection {
            filename,
            declared,
            kind: DangerousKind::ClaimMismatch,
        });
    }
    if mode != UploadInspection::Off
        && let Some(kind) = archive_expansion_rejection(&part, expansion, budget)
    {
        return Some(Rejection {
            filename,
            declared,
            kind,
        });
    }
    let claim = claim_for(declared.as_deref(), &filename);
    let kind = match mode {
        UploadInspection::Off => return None,
        UploadInspection::Mismatch
            if matches!(claim, Claim::ExplicitDangerous | Claim::Generic) =>
        {
            return None;
        }
        UploadInspection::Mismatch if claim == Claim::ActiveWeb => {
            if !is_executable(part.value) {
                return None;
            }
            DangerousKind::Executable
        }
        _ => match dangerous_content(part.value) {
            Some(kind) => kind,
            None if claim == Claim::Safe => {
                let format = expected_format(declared.as_deref(), &filename)?;
                if format.matches(part.value) {
                    if format.is_image()
                        && image_dimensions(format, part.value).is_some_and(|(width, height)| {
                            image_limit_exceeded(width, height, image)
                        })
                    {
                        return Some(Rejection {
                            filename,
                            declared,
                            kind: DangerousKind::ImageDimensions,
                        });
                    }
                    return None;
                }
                DangerousKind::FormatMismatch
            }
            None => return None,
        },
    };
    blocks(mode, claim, kind).then_some(Rejection {
        filename,
        declared,
        kind,
    })
}

const ZIP_LOCAL_HEADER: &[u8; 4] = b"PK\x03\x04";
const ZIP_CENTRAL_HEADER: &[u8; 4] = b"PK\x01\x02";
const ZIP_END_OF_CENTRAL_DIRECTORY: &[u8; 4] = b"PK\x05\x06";
const ZIP64_END_OF_CENTRAL_DIRECTORY: &[u8; 4] = b"PK\x06\x06";
const ZIP64_END_OF_CENTRAL_DIRECTORY_LOCATOR: &[u8; 4] = b"PK\x06\x07";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArchiveKind {
    Gzip,
    Zip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpansionError {
    TooLarge,
    Malformed,
    Unsupported,
}

#[derive(Debug, Default, Clone, Copy)]
struct Expansion {
    bytes: u64,
    dangerous: Option<DangerousKind>,
}

/// Scan a decompressed stream in bounded chunks. A marker can straddle a
/// decoder chunk boundary, so each chunk is checked alone, across a bounded
/// overlap tail, and with streaming state for long `<% ... %>` scriptlets and
/// `<script ... runat="server">` tags.
#[derive(Debug, Default)]
struct ContentScanner {
    tail: Vec<u8>,
    asp_pending_close: bool,
    asp_in_block_comment: bool,
    asp_post_comment_buf: Vec<u8>,
    asp_collecting_head: bool,
    script_tag_open: bool,
    script_saw_runat: bool,
    script_saw_server: bool,
    dangerous: Option<DangerousKind>,
}

impl ContentScanner {
    const TAIL_BYTES: usize = 1024;
    const ASP_HEAD_CAP: usize = 256;

    fn push(&mut self, chunk: &[u8]) {
        if self.dangerous.is_some() || chunk.is_empty() {
            return;
        }
        if archive_content_kind(chunk).is_some() {
            self.dangerous = Some(DangerousKind::ArchiveContent);
            return;
        }
        if !self.tail.is_empty() {
            let prefix_len = chunk.len().min(Self::TAIL_BYTES);
            let mut joined = Vec::with_capacity(self.tail.len() + prefix_len);
            joined.extend_from_slice(&self.tail);
            joined.extend_from_slice(&chunk[..prefix_len]);
            if archive_content_kind(&joined).is_some() {
                self.dangerous = Some(DangerousKind::ArchiveContent);
                return;
            }
            self.advance_stream_state(&joined, self.tail.len());
            if self.dangerous.is_some() {
                return;
            }
            if chunk.len() > prefix_len {
                self.advance_stream_state(chunk, prefix_len);
                if self.dangerous.is_some() {
                    return;
                }
            }
            // Keep the last TAIL_BYTES of the logical stream.
            if chunk.len() >= Self::TAIL_BYTES {
                self.tail.clear();
                self.tail
                    .extend_from_slice(&chunk[chunk.len() - Self::TAIL_BYTES..]);
            } else {
                let keep_from_old = Self::TAIL_BYTES.saturating_sub(chunk.len());
                if self.tail.len() > keep_from_old {
                    let drop = self.tail.len() - keep_from_old;
                    self.tail.drain(..drop);
                }
                self.tail.extend_from_slice(chunk);
            }
        } else {
            self.advance_stream_state(chunk, 0);
            if self.dangerous.is_some() {
                return;
            }
            let keep = chunk.len().min(Self::TAIL_BYTES);
            self.tail.extend_from_slice(&chunk[chunk.len() - keep..]);
        }
    }

    fn advance_stream_state(&mut self, buf: &[u8], start: usize) {
        let mut index = start;
        while index < buf.len() {
            if self.asp_pending_close {
                if buf[index..].windows(2).any(|w| w == b"%>") {
                    self.dangerous = Some(DangerousKind::ArchiveContent);
                    return;
                }
                // Still open across this chunk.
                break;
            }
            if self.asp_in_block_comment {
                if let Some(pos) = buf[index..].windows(2).position(|w| w == b"*/") {
                    self.asp_in_block_comment = false;
                    self.asp_collecting_head = true;
                    self.asp_post_comment_buf.clear();
                    index += pos + 2;
                    continue;
                }
                break;
            }
            if self.asp_collecting_head {
                let slice = &buf[index..];
                let close = slice.windows(2).position(|w| w == b"%>");
                let take_end = close.unwrap_or(slice.len());
                let room = Self::ASP_HEAD_CAP.saturating_sub(self.asp_post_comment_buf.len());
                let take = take_end.min(room);
                self.asp_post_comment_buf.extend_from_slice(&slice[..take]);
                let trimmed = skip_asp_prefixes(&self.asp_post_comment_buf);
                if trimmed.starts_with(b"/*") && !trimmed.windows(2).any(|w| w == b"*/") {
                    self.asp_collecting_head = false;
                    self.asp_in_block_comment = true;
                    break;
                }
                if asp_scriptlet_head_matches(trimmed) {
                    self.asp_collecting_head = false;
                    self.asp_post_comment_buf.clear();
                    if close.is_some() {
                        self.dangerous = Some(DangerousKind::ArchiveContent);
                        return;
                    }
                    self.asp_pending_close = true;
                    break;
                }
                if close.is_some() || self.asp_post_comment_buf.len() >= Self::ASP_HEAD_CAP {
                    self.asp_collecting_head = false;
                    self.asp_post_comment_buf.clear();
                    index += close.map_or(take, |c| c + 2);
                    continue;
                }
                break;
            }
            if self.script_tag_open {
                let slice = &buf[index..];
                let end = slice.iter().position(|&b| b == b'>');
                let attrs = slice[..end.unwrap_or(slice.len())].to_ascii_lowercase();
                if attrs.windows(5).any(|w| w == b"runat") {
                    self.script_saw_runat = true;
                }
                if attrs.windows(6).any(|w| w == b"server") {
                    self.script_saw_server = true;
                }
                if self.script_saw_runat && self.script_saw_server {
                    self.dangerous = Some(DangerousKind::ArchiveContent);
                    return;
                }
                if let Some(pos) = end {
                    self.script_tag_open = false;
                    self.script_saw_runat = false;
                    self.script_saw_server = false;
                    index += pos + 1;
                    continue;
                }
                break;
            }
            if buf[index..].starts_with(b"<%") {
                let rest = &buf[index + 2..];
                if let Some(close) = rest.windows(2).position(|w| w == b"%>") {
                    if asp_scriptlet_head_matches(&rest[..close]) {
                        self.dangerous = Some(DangerousKind::ArchiveContent);
                        return;
                    }
                    index += 2 + close + 2;
                    continue;
                }
                let trimmed = skip_asp_prefixes(rest);
                if trimmed.starts_with(b"/*") {
                    self.asp_in_block_comment = true;
                    break;
                }
                if asp_scriptlet_head_matches(rest) {
                    self.asp_pending_close = true;
                    break;
                }
                if rest.len() < Self::ASP_HEAD_CAP {
                    self.asp_collecting_head = true;
                    self.asp_post_comment_buf.clear();
                    self.asp_post_comment_buf.extend_from_slice(rest);
                    break;
                }
            } else if buf.len().saturating_sub(index) >= 7
                && buf[index..index + 7].eq_ignore_ascii_case(b"<script")
            {
                let rest = &buf[index + 7..];
                if rest.iter().position(|&b| b == b'>').is_none() {
                    let lower = rest.to_ascii_lowercase();
                    self.script_tag_open = true;
                    self.script_saw_runat = lower.windows(5).any(|w| w == b"runat");
                    self.script_saw_server = lower.windows(6).any(|w| w == b"server");
                    if self.script_saw_runat && self.script_saw_server {
                        self.dangerous = Some(DangerousKind::ArchiveContent);
                        return;
                    }
                    break;
                }
            }
            index += 1;
        }
    }
}

/// Archive entries commonly contain XML (OOXML, ODF, SVG) that starts with
/// `<`, so generic active-web detection would reject legitimate documents.
/// Only executable and server-side script markers are strong enough to reject
/// an otherwise valid archive.
fn archive_content_kind(value: &[u8]) -> Option<DangerousKind> {
    match dangerous_content(value) {
        Some(DangerousKind::Script | DangerousKind::Executable) => {
            Some(DangerousKind::ArchiveContent)
        }
        _ => None,
    }
}

struct ZipEntry {
    flags: u16,
    method: u16,
    crc: u32,
    compressed: u64,
    uncompressed: u64,
    local_offset: u64,
    next: usize,
}

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut index = 0;
    while index < 256 {
        let mut crc = index as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[index] = crc;
        index += 1;
    }
    table
};

fn crc32(bytes: &[u8]) -> u32 {
    crc32_update(0xffff_ffff, bytes) ^ 0xffff_ffff
}

fn crc32_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &byte in bytes {
        crc = (crc >> 8) ^ CRC32_TABLE[((crc ^ u32::from(byte)) & 0xff) as usize];
    }
    crc
}

/// Rejects an uploaded gzip or ZIP archive whose contents expand past the
/// configured budget. Detection uses the leading gzip magic or a valid ZIP
/// end-of-central-directory record, so a renamed part or a self-extracting
/// prefix does not hide the archive. The budget is shared by every archive in
/// the request. Returns `None` when the part is not an archive, the budget is
/// disabled, or the expansion fits.
fn archive_expansion_rejection(
    part: &MultipartPart<'_>,
    expansion: UploadExpansion,
    budget: &mut usize,
) -> Option<DangerousKind> {
    archive_expansion_rejection_value(archive_value(part.value), expansion, budget)
}

fn archive_expansion_rejection_value(
    value: &[u8],
    expansion: UploadExpansion,
    budget: &mut usize,
) -> Option<DangerousKind> {
    if !expansion.enabled {
        return None;
    }
    let kind = if value.starts_with(&[0x1f, 0x8b]) {
        ArchiveKind::Gzip
    } else if find_zip_end(value).is_some() {
        ArchiveKind::Zip
    } else if unsupported_archive_magic(value) {
        // Do not claim to inspect a format this build cannot expand. Reject it
        // so a BZIP2/XZ/Zstandard/7z/RAR bomb cannot pass as an ordinary file.
        return Some(DangerousKind::ArchiveUnsupported);
    } else {
        return None;
    };
    let limit = expansion.max_bytes.min(*budget);
    if limit == 0 {
        return Some(DangerousKind::ArchiveExpansion);
    }
    let result = match kind {
        ArchiveKind::Gzip => gzip_expansion(value, limit),
        ArchiveKind::Zip => zip_expansion(value, limit, expansion.max_entries),
    };
    match result {
        Ok(expansion) => {
            let expanded = usize::try_from(expansion.bytes).unwrap_or(usize::MAX);
            *budget = budget.saturating_sub(expanded);
            expansion.dangerous
        }
        Err(ExpansionError::TooLarge) => Some(DangerousKind::ArchiveExpansion),
        Err(ExpansionError::Malformed) => Some(DangerousKind::ArchiveMalformed),
        Err(ExpansionError::Unsupported) => Some(DangerousKind::ArchiveUnsupported),
    }
}

fn unsupported_archive_magic(value: &[u8]) -> bool {
    value.starts_with(b"BZh")
        || value.starts_with(b"\xfd7zXZ\x00")
        || value.starts_with(b"\x28\xb5\x2f\xfd")
        || value.starts_with(b"7z\xbc\xaf\x27\x1c")
        || value.starts_with(b"Rar!\x1a\x07")
}

/// The multipart framing leaves the CRLF that precedes the boundary on the
/// part value; an archive parser must not see it as trailing content.
fn archive_value(value: &[u8]) -> &[u8] {
    value
        .strip_suffix(b"\r\n")
        .or_else(|| value.strip_suffix(b"\n"))
        .unwrap_or(value)
}

fn gzip_expansion(value: &[u8], limit: usize) -> Result<Expansion, ExpansionError> {
    let mut decoder = MultiGzDecoder::new(value);
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0usize;
    let mut scanner = ContentScanner::default();
    loop {
        match decoder.read(&mut buffer) {
            Ok(0) => {
                return Ok(Expansion {
                    bytes: total as u64,
                    dangerous: scanner.dangerous,
                });
            }
            Ok(read) => {
                total = total.saturating_add(read);
                if total > limit {
                    return Err(ExpansionError::TooLarge);
                }
                scanner.push(&buffer[..read]);
                if scanner.dangerous.is_some() {
                    return Ok(Expansion {
                        bytes: total as u64,
                        dangerous: scanner.dangerous,
                    });
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(ExpansionError::Malformed),
        }
    }
}

fn zip_expansion(
    value: &[u8],
    limit: usize,
    max_entries: usize,
) -> Result<Expansion, ExpansionError> {
    let end = find_zip_end(value).ok_or(ExpansionError::Malformed)?;
    let (entries, directory_offset, directory_size, central_end) = zip_directory(value, end)?;
    if entries > max_entries as u64 {
        return Err(ExpansionError::TooLarge);
    }
    if entries == 0 {
        // A streaming extractor follows local file headers instead of the
        // central directory, so an archive that declares an empty central
        // directory must not contain any. Otherwise a small deflate bomb can
        // hide behind a zero-count EOCD and reach the origin's extractor.
        if value[..end]
            .windows(4)
            .any(|window| window == &ZIP_LOCAL_HEADER[..])
        {
            return Err(ExpansionError::Malformed);
        }
        return Ok(Expansion::default());
    }
    // A self-extracting archive may carry an arbitrary prefix before the
    // first local header. The central directory records offsets relative to
    // the original archive start, so derive the prefix length from the EOCD
    // position and apply it to every offset.
    let claimed_end = directory_offset
        .checked_add(directory_size)
        .ok_or(ExpansionError::Malformed)?;
    let concat = (central_end as u64)
        .checked_sub(claimed_end)
        .ok_or(ExpansionError::Malformed)?;
    let directory_offset = directory_offset
        .checked_add(concat)
        .ok_or(ExpansionError::Malformed)?;
    let directory_end = directory_offset
        .checked_add(directory_size)
        .ok_or(ExpansionError::Malformed)?;
    if directory_end > value.len() as u64 {
        return Err(ExpansionError::Malformed);
    }
    let concat = usize::try_from(concat).map_err(|_| ExpansionError::Malformed)?;
    let directory_offset =
        usize::try_from(directory_offset).map_err(|_| ExpansionError::Malformed)?;
    let directory_end = usize::try_from(directory_end).map_err(|_| ExpansionError::Malformed)?;
    let mut position = directory_offset;
    let mut parsed = Vec::with_capacity(usize::try_from(entries).unwrap_or(0));
    for _ in 0..entries {
        let mut entry = parse_zip_entry(value, position, directory_end)?;
        entry.local_offset = entry
            .local_offset
            .checked_add(concat as u64)
            .ok_or(ExpansionError::Malformed)?;
        position = entry.next;
        parsed.push(entry);
    }
    // A hybrid archive can list one harmless entry in the central directory
    // while hiding additional local headers that streaming unzip clients still
    // expand. Walk the local headers and require every one to be listed.
    validate_local_entries(value, &parsed, concat, directory_offset)?;
    let mut total = Expansion::default();
    for entry in &parsed {
        let remaining = limit.saturating_sub(total.bytes as usize);
        let expanded = zip_entry_expansion(value, entry, remaining)?;
        total.bytes = total
            .bytes
            .checked_add(expanded.bytes)
            .ok_or(ExpansionError::Malformed)?;
        if total.bytes > limit as u64 {
            return Err(ExpansionError::TooLarge);
        }
        if total.dangerous.is_none() {
            total.dangerous = expanded.dangerous;
        }
    }
    Ok(total)
}

fn validate_local_entries(
    value: &[u8],
    entries: &[ZipEntry],
    start: usize,
    directory_offset: usize,
) -> Result<(), ExpansionError> {
    let mut by_offset = std::collections::HashMap::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        if by_offset.insert(entry.local_offset, index).is_some() {
            return Err(ExpansionError::Malformed);
        }
    }
    let mut position = start;
    let mut seen = 0usize;
    while position < directory_offset {
        if value.get(position..position + 4) != Some(&ZIP_LOCAL_HEADER[..]) {
            return Err(ExpansionError::Malformed);
        }
        let flags = read_u16(value, position + 6)?;
        let method = read_u16(value, position + 8)?;
        let local_crc = read_u32(value, position + 14)?;
        let mut local_compressed = read_u32(value, position + 18)? as u64;
        let mut local_uncompressed = read_u32(value, position + 22)? as u64;
        let name = read_u16(value, position + 26)? as usize;
        let extra = read_u16(value, position + 28)? as usize;
        let extra_start = position
            .checked_add(30)
            .and_then(|end| end.checked_add(name))
            .ok_or(ExpansionError::Malformed)?;
        let header_end = extra_start
            .checked_add(extra)
            .ok_or(ExpansionError::Malformed)?;
        if header_end > directory_offset {
            return Err(ExpansionError::Malformed);
        }
        let Some(&index) = by_offset.get(&(position as u64)) else {
            return Err(ExpansionError::Malformed);
        };
        let entry = &entries[index];
        if flags != entry.flags || method != entry.method {
            return Err(ExpansionError::Malformed);
        }
        if local_compressed == u32::MAX as u64 || local_uncompressed == u32::MAX as u64 {
            let mut cursor = extra_start;
            let mut found = false;
            while cursor + 4 <= header_end {
                let id = read_u16(value, cursor)?;
                let size = read_u16(value, cursor + 2)? as usize;
                let data = cursor + 4;
                let data_end = data.checked_add(size).ok_or(ExpansionError::Malformed)?;
                if data_end > header_end {
                    return Err(ExpansionError::Malformed);
                }
                if id == 0x0001 {
                    let mut field = data;
                    if local_uncompressed == u32::MAX as u64 {
                        check_field(value, field, data_end)?;
                        local_uncompressed = read_u64(value, field)?;
                        field += 8;
                    }
                    if local_compressed == u32::MAX as u64 {
                        check_field(value, field, data_end)?;
                        local_compressed = read_u64(value, field)?;
                    }
                    found = true;
                    break;
                }
                cursor = data_end;
            }
            if !found
                || local_compressed == u32::MAX as u64
                || local_uncompressed == u32::MAX as u64
            {
                return Err(ExpansionError::Malformed);
            }
        }
        if flags & 0x08 == 0 {
            // Streaming extractors (such as Java ZipInputStream) read local
            // headers rather than the central directory. Any mismatch in size
            // or CRC lets hidden payload bytes reach the extractor unscanned.
            if local_compressed != entry.compressed
                || local_uncompressed != entry.uncompressed
                || local_crc != entry.crc
            {
                return Err(ExpansionError::Malformed);
            }
        } else {
            let zeroed = local_crc == 0 && local_compressed == 0 && local_uncompressed == 0;
            let matches_central = local_crc == entry.crc
                && local_compressed == entry.compressed
                && local_uncompressed == entry.uncompressed;
            if !zeroed && !matches_central {
                return Err(ExpansionError::Malformed);
            }
        }
        let compressed = entry.compressed;
        let data_end = header_end
            .checked_add(usize::try_from(compressed).map_err(|_| ExpansionError::Malformed)?)
            .ok_or(ExpansionError::Malformed)?;
        if data_end > directory_offset {
            return Err(ExpansionError::Malformed);
        }
        let mut next = data_end;
        if flags & 0x08 != 0 && next < directory_offset {
            let listed = value.get(next..next + 4) == Some(&ZIP_LOCAL_HEADER[..]);
            if !listed {
                let dd_start = if value.get(next..next + 4) == Some(b"PK\x07\x08") {
                    next.checked_add(4).ok_or(ExpansionError::Malformed)?
                } else {
                    next
                };
                let matches_32 = dd_start.checked_add(12).is_some_and(|end| {
                    end <= directory_offset
                        && read_u32(value, dd_start).ok() == Some(entry.crc)
                        && read_u32(value, dd_start + 4).ok().map(u64::from)
                            == Some(entry.compressed)
                        && read_u32(value, dd_start + 8).ok().map(u64::from)
                            == Some(entry.uncompressed)
                });
                let matches_64 = dd_start.checked_add(20).is_some_and(|end| {
                    end <= directory_offset
                        && read_u32(value, dd_start).ok() == Some(entry.crc)
                        && read_u64(value, dd_start + 4).ok() == Some(entry.compressed)
                        && read_u64(value, dd_start + 12).ok() == Some(entry.uncompressed)
                });
                if matches_32
                    && (dd_start + 12 == directory_offset
                        || value.get(dd_start + 12..dd_start + 16) == Some(&ZIP_LOCAL_HEADER[..]))
                {
                    next = dd_start + 12;
                } else if matches_64
                    && (dd_start + 20 == directory_offset
                        || value.get(dd_start + 20..dd_start + 24) == Some(&ZIP_LOCAL_HEADER[..]))
                {
                    next = dd_start + 20;
                } else {
                    return Err(ExpansionError::Malformed);
                }
            }
        }
        if next > directory_offset {
            return Err(ExpansionError::Malformed);
        }
        position = next;
        seen += 1;
    }
    if position != directory_offset || seen != entries.len() {
        return Err(ExpansionError::Malformed);
    }
    Ok(())
}

fn find_zip_end(value: &[u8]) -> Option<usize> {
    let minimum = 22;
    if value.len() < minimum {
        return None;
    }
    let last = value.len() - minimum;
    let first = last.saturating_sub(65_535);
    for position in (first..=last).rev() {
        if value.get(position..position + 4) != Some(&ZIP_END_OF_CENTRAL_DIRECTORY[..]) {
            continue;
        }
        let comment = read_u16(value, position + 20).ok()? as usize;
        // Trailing bytes after the EOCD are not part of the archive but common
        // in uploads (and a one-byte suffix must not hide a bomb). The central
        // directory check below still rejects a chance EOCD signature.
        if position
            .checked_add(minimum)
            .and_then(|end| end.checked_add(comment))
            .is_none_or(|end| end > value.len())
        {
            continue;
        }
        if zip_eocd_has_central_directory(value, position) {
            return Some(position);
        }
    }
    None
}

fn zip_eocd_has_central_directory(value: &[u8], position: usize) -> bool {
    let entries = read_u16(value, position + 10).unwrap_or(0);
    let size = read_u32(value, position + 12).unwrap_or(0) as u64;
    let offset = read_u32(value, position + 16).unwrap_or(0) as u64;
    if entries == 0 && size == 0 {
        return true;
    }
    if entries == u16::MAX || size == u32::MAX as u64 || offset == u32::MAX as u64 {
        return position >= 20
            && value.get(position - 20..position - 16)
                == Some(&ZIP64_END_OF_CENTRAL_DIRECTORY_LOCATOR[..]);
    }
    let Some(claimed_end) = offset.checked_add(size) else {
        return false;
    };
    let Some(prefix) = (position as u64).checked_sub(claimed_end) else {
        return false;
    };
    let Some(central_start) = prefix.checked_add(offset) else {
        return false;
    };
    let Ok(central_start) = usize::try_from(central_start) else {
        return false;
    };
    value.get(central_start..central_start.saturating_add(4)) == Some(&ZIP_CENTRAL_HEADER[..])
}

fn zip_directory(value: &[u8], end: usize) -> Result<(u64, u64, u64, usize), ExpansionError> {
    let disk = read_u16(value, end + 4)?;
    let directory_disk = read_u16(value, end + 6)?;
    if disk != 0 || directory_disk != 0 {
        return Err(ExpansionError::Malformed);
    }
    let mut entries = read_u16(value, end + 10)? as u64;
    let mut directory_size = read_u32(value, end + 12)? as u64;
    let mut directory_offset = read_u32(value, end + 16)? as u64;
    let mut central_end = end;
    if entries == u16::MAX as u64
        || directory_size == u32::MAX as u64
        || directory_offset == u32::MAX as u64
    {
        let locator = end.checked_sub(20).ok_or(ExpansionError::Malformed)?;
        if value.get(locator..locator + 4) != Some(&ZIP64_END_OF_CENTRAL_DIRECTORY_LOCATOR[..]) {
            return Err(ExpansionError::Malformed);
        }
        let record = read_u64(value, locator + 8)?;
        let record = usize::try_from(record).map_err(|_| ExpansionError::Malformed)?;
        let record_end = record.checked_add(4).ok_or(ExpansionError::Malformed)?;
        if value.get(record..record_end) != Some(&ZIP64_END_OF_CENTRAL_DIRECTORY[..]) {
            return Err(ExpansionError::Malformed);
        }
        entries = read_u64(value, record + 32)?;
        directory_size = read_u64(value, record + 40)?;
        directory_offset = read_u64(value, record + 48)?;
        central_end = record;
    }
    Ok((entries, directory_offset, directory_size, central_end))
}

fn parse_zip_entry(value: &[u8], position: usize, end: usize) -> Result<ZipEntry, ExpansionError> {
    let fixed_end = position.checked_add(46).ok_or(ExpansionError::Malformed)?;
    if fixed_end > end || value.get(position..position + 4) != Some(&ZIP_CENTRAL_HEADER[..]) {
        return Err(ExpansionError::Malformed);
    }
    let flags = read_u16(value, position + 8)?;
    let method = read_u16(value, position + 10)?;
    let crc = read_u32(value, position + 16)?;
    let mut compressed = read_u32(value, position + 20)? as u64;
    let mut uncompressed = read_u32(value, position + 24)? as u64;
    let name = read_u16(value, position + 28)? as usize;
    let extra = read_u16(value, position + 30)? as usize;
    let comment = read_u16(value, position + 32)? as usize;
    let mut local_offset = read_u32(value, position + 42)? as u64;
    let extra_start = fixed_end
        .checked_add(name)
        .ok_or(ExpansionError::Malformed)?;
    let extra_end = extra_start
        .checked_add(extra)
        .ok_or(ExpansionError::Malformed)?;
    if extra_end > end {
        return Err(ExpansionError::Malformed);
    }
    if uncompressed == u32::MAX as u64
        || compressed == u32::MAX as u64
        || local_offset == u32::MAX as u64
    {
        let mut cursor = extra_start;
        let mut found = false;
        while cursor + 4 <= extra_end {
            let id = read_u16(value, cursor)?;
            let size = read_u16(value, cursor + 2)? as usize;
            let data = cursor + 4;
            let data_end = data.checked_add(size).ok_or(ExpansionError::Malformed)?;
            if data_end > extra_end {
                return Err(ExpansionError::Malformed);
            }
            if id == 0x0001 {
                let mut field = data;
                if uncompressed == u32::MAX as u64 {
                    check_field(value, field, data_end)?;
                    uncompressed = read_u64(value, field)?;
                    field += 8;
                }
                if compressed == u32::MAX as u64 {
                    check_field(value, field, data_end)?;
                    compressed = read_u64(value, field)?;
                    field += 8;
                }
                if local_offset == u32::MAX as u64 {
                    check_field(value, field, data_end)?;
                    local_offset = read_u64(value, field)?;
                }
                found = true;
                break;
            }
            cursor = data_end;
        }
        if !found
            || uncompressed == u32::MAX as u64
            || compressed == u32::MAX as u64
            || local_offset == u32::MAX as u64
        {
            return Err(ExpansionError::Malformed);
        }
    }
    let next = fixed_end
        .checked_add(name)
        .and_then(|value| value.checked_add(extra))
        .and_then(|value| value.checked_add(comment))
        .ok_or(ExpansionError::Malformed)?;
    if next > end {
        return Err(ExpansionError::Malformed);
    }
    Ok(ZipEntry {
        flags,
        method,
        crc,
        compressed,
        uncompressed,
        local_offset,
        next,
    })
}

fn check_field(value: &[u8], field: usize, data_end: usize) -> Result<(), ExpansionError> {
    let field_end = field.checked_add(8).ok_or(ExpansionError::Malformed)?;
    if field_end > data_end || field_end > value.len() {
        return Err(ExpansionError::Malformed);
    }
    Ok(())
}

fn zip_entry_expansion(
    value: &[u8],
    entry: &ZipEntry,
    remaining: usize,
) -> Result<Expansion, ExpansionError> {
    if entry.flags & 1 != 0 {
        return Err(ExpansionError::Unsupported);
    }
    match entry.method {
        0 => {
            if entry.compressed != entry.uncompressed {
                return Err(ExpansionError::Malformed);
            }
            let (data, data_end) = zip_data_range(value, entry)?;
            let data = &value[data..data_end];
            if crc32(data) != entry.crc {
                return Err(ExpansionError::Malformed);
            }
            Ok(Expansion {
                bytes: entry.compressed,
                dangerous: archive_content_kind(data),
            })
        }
        8 => zip_deflate_expansion(value, entry, remaining),
        _ => Err(ExpansionError::Unsupported),
    }
}

fn zip_data_range(value: &[u8], entry: &ZipEntry) -> Result<(usize, usize), ExpansionError> {
    let start = usize::try_from(entry.local_offset).map_err(|_| ExpansionError::Malformed)?;
    let header_end = start.checked_add(30).ok_or(ExpansionError::Malformed)?;
    if header_end > value.len() || value.get(start..start + 4) != Some(&ZIP_LOCAL_HEADER[..]) {
        return Err(ExpansionError::Malformed);
    }
    let name = read_u16(value, start + 26)? as usize;
    let extra = read_u16(value, start + 28)? as usize;
    let data = header_end
        .checked_add(name)
        .and_then(|value| value.checked_add(extra))
        .ok_or(ExpansionError::Malformed)?;
    let compressed = usize::try_from(entry.compressed).map_err(|_| ExpansionError::Malformed)?;
    let data_end = data
        .checked_add(compressed)
        .ok_or(ExpansionError::Malformed)?;
    if data_end > value.len() {
        return Err(ExpansionError::Malformed);
    }
    Ok((data, data_end))
}

fn zip_deflate_expansion(
    value: &[u8],
    entry: &ZipEntry,
    remaining: usize,
) -> Result<Expansion, ExpansionError> {
    if entry.compressed == 0 {
        if entry.uncompressed != 0 || entry.crc != 0 {
            return Err(ExpansionError::Malformed);
        }
        return Ok(Expansion::default());
    }
    let (data, data_end) = zip_data_range(value, entry)?;
    let mut decoder = DeflateDecoder::new(&value[data..data_end]);
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0usize;
    let mut crc = 0xffff_ffff;
    let mut scanner = ContentScanner::default();
    loop {
        match decoder.read(&mut buffer) {
            Ok(0) => {
                if total as u64 != entry.uncompressed || crc ^ 0xffff_ffff != entry.crc {
                    return Err(ExpansionError::Malformed);
                }
                return Ok(Expansion {
                    bytes: total as u64,
                    dangerous: scanner.dangerous,
                });
            }
            Ok(read) => {
                total = total.saturating_add(read);
                if total > remaining {
                    return Err(ExpansionError::TooLarge);
                }
                crc = crc32_update(crc, &buffer[..read]);
                scanner.push(&buffer[..read]);
                if scanner.dangerous.is_some() {
                    return Ok(Expansion {
                        bytes: total as u64,
                        dangerous: scanner.dangerous,
                    });
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(ExpansionError::Malformed),
        }
    }
}

fn read_u16(value: &[u8], offset: usize) -> Result<u16, ExpansionError> {
    let end = offset.checked_add(2).ok_or(ExpansionError::Malformed)?;
    let bytes = value.get(offset..end).ok_or(ExpansionError::Malformed)?;
    let bytes: [u8; 2] = bytes.try_into().map_err(|_| ExpansionError::Malformed)?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32(value: &[u8], offset: usize) -> Result<u32, ExpansionError> {
    let end = offset.checked_add(4).ok_or(ExpansionError::Malformed)?;
    let bytes = value.get(offset..end).ok_or(ExpansionError::Malformed)?;
    let bytes: [u8; 4] = bytes.try_into().map_err(|_| ExpansionError::Malformed)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64(value: &[u8], offset: usize) -> Result<u64, ExpansionError> {
    let end = offset.checked_add(8).ok_or(ExpansionError::Malformed)?;
    let bytes = value.get(offset..end).ok_or(ExpansionError::Malformed)?;
    let bytes: [u8; 8] = bytes.try_into().map_err(|_| ExpansionError::Malformed)?;
    Ok(u64::from_le_bytes(bytes))
}

fn is_multipart_media_type(content_type: &str) -> bool {
    content_type.split(';').next().is_some_and(|media_type| {
        media_type
            .trim()
            .eq_ignore_ascii_case("multipart/form-data")
    })
}

fn claim_for(declared: Option<&str>, filename: &str) -> Claim {
    if let Some(media_type) = declared {
        if is_active_web_media_type(media_type) {
            return Claim::ActiveWeb;
        }
        if is_explicit_dangerous_media_type(media_type) || is_script_media_type(media_type) {
            return Claim::ExplicitDangerous;
        }
        if is_safe_media_type(media_type) {
            return Claim::Safe;
        }
    }
    extension_claim(filename)
}

/// True when the part carries a verified binary container: a safe media claim
/// whose bytes start with that format's signature. Body targets skip such a
/// payload because the upload checks inspect the file content, while form
/// fields, filenames, and unverified file claims stay in scope.
pub(crate) fn is_verified_binary_part(
    declared: Option<&str>,
    filename: &str,
    value: &[u8],
) -> bool {
    claim_for(declared, filename) == Claim::Safe
        && expected_format(declared, filename).is_some_and(|format| format.matches(value))
}

fn extension_claim(filename: &str) -> Claim {
    let Some(extension) = extension(filename) else {
        return Claim::Generic;
    };
    if ACTIVE_WEB_EXTENSIONS.contains(&extension.as_str()) {
        Claim::ActiveWeb
    } else if EXPLICIT_DANGEROUS_EXTENSIONS.contains(&extension.as_str()) {
        Claim::ExplicitDangerous
    } else if SAFE_EXTENSIONS.contains(&extension.as_str()) {
        Claim::Safe
    } else {
        Claim::Generic
    }
}

fn extension(filename: &str) -> Option<String> {
    let basename = filename.rsplit(['/', '\\']).next().unwrap_or(filename);
    // NUL bytes and trailing dots or whitespace are stripped by some upstream
    // path and filename handlers, so they must not hide the extension here.
    let cleaned: String = basename
        .chars()
        .filter(|character| *character != '\0')
        .collect();
    let basename = cleaned.trim_end_matches(|character: char| {
        character == '.' || character == ';' || character.is_ascii_whitespace()
    });
    let (_, extension) = basename.rsplit_once('.')?;
    let extension = extension.trim().to_ascii_lowercase();
    (!extension.is_empty()).then_some(extension)
}

fn is_safe_media_type(media_type: &str) -> bool {
    (media_type.starts_with("image/") && media_type != "image/svg+xml")
        || media_type == "application/pdf"
        || media_type.starts_with("audio/")
        || media_type.starts_with("video/")
        || media_type.starts_with("font/")
        || media_type.starts_with("application/vnd.openxmlformats-officedocument.")
        || matches!(
            media_type,
            "application/msword"
                | "application/vnd.ms-excel"
                | "application/vnd.ms-powerpoint"
                | "application/vnd.ms-fontobject"
                | "application/vnd.oasis.opendocument.text"
                | "application/vnd.oasis.opendocument.spreadsheet"
                | "application/vnd.oasis.opendocument.presentation"
        )
}

fn is_active_web_media_type(media_type: &str) -> bool {
    matches!(
        media_type,
        "text/html"
            | "application/xhtml+xml"
            | "image/svg+xml"
            | "application/javascript"
            | "text/javascript"
            | "application/ecmascript"
            | "text/ecmascript"
            | "application/x-javascript"
    )
}

fn is_explicit_dangerous_media_type(media_type: &str) -> bool {
    matches!(
        media_type,
        "application/x-msdownload"
            | "application/x-msdos-program"
            | "application/x-dosexec"
            | "application/x-executable"
            | "application/x-elf"
            | "application/x-sh"
            | "application/x-shellscript"
            | "application/x-php"
            | "application/x-httpd-php"
            | "application/java-archive"
            | "application/wasm"
    ) || media_type == "application/vnd.microsoft.portable-executable"
}

fn is_script_media_type(media_type: &str) -> bool {
    matches!(
        media_type,
        "application/php"
            | "text/php"
            | "text/x-php"
            | "text/x-shellscript"
            | "text/x-sh"
            | "application/x-csh"
            | "application/x-perl"
            | "text/x-perl"
            | "application/x-ruby"
            | "text/x-ruby"
            | "application/x-python"
            | "text/x-python"
            | "application/x-bat"
            | "text/x-bat"
            | "application/x-powershell"
            | "text/x-powershell"
    )
}

fn blocks(mode: UploadInspection, claim: Claim, kind: DangerousKind) -> bool {
    match mode {
        UploadInspection::Off => false,
        UploadInspection::Mismatch => match claim {
            Claim::Safe => true,
            Claim::ActiveWeb => kind == DangerousKind::Executable,
            Claim::ExplicitDangerous | Claim::Generic => false,
        },
        UploadInspection::Strict => match kind {
            DangerousKind::Executable
            | DangerousKind::Script
            | DangerousKind::FormatMismatch
            | DangerousKind::ClaimMismatch
            | DangerousKind::ArchiveExpansion
            | DangerousKind::ArchiveMalformed
            | DangerousKind::ArchiveUnsupported
            | DangerousKind::ArchiveContent
            | DangerousKind::ImageDimensions => true,
            DangerousKind::ActiveWeb => claim != Claim::ActiveWeb,
        },
    }
}

fn has_embedded_script_extension(filename: &str) -> bool {
    let basename = filename.rsplit(['/', '\\']).next().unwrap_or(filename);
    let cleaned: String = basename
        .chars()
        .filter(|character| *character != '\0')
        .collect();
    let basename = cleaned.trim_end_matches(|character: char| {
        character == '.' || character == ';' || character.is_ascii_whitespace()
    });
    let segments: Vec<&str> = basename.split('.').collect();
    if segments.len() < 3 {
        return false;
    }
    segments[1..segments.len() - 1].iter().any(|segment| {
        let lowered = segment.trim().to_ascii_lowercase();
        EMBEDDED_SCRIPT_EXTENSIONS.contains(&lowered.as_str())
    })
}

/// Whether the declared media type and the filename extension promise
/// different things. A safe claim hides an active or executable name, and in
/// `strict` mode an active or dangerous claim must not hide behind a safe
/// extension (nor carry an embedded server-side script double extension such as
/// `shell.php.jpg`).
fn claim_mismatch(mode: UploadInspection, declared: Option<&str>, filename: &str) -> bool {
    if mode == UploadInspection::Strict && has_embedded_script_extension(filename) {
        return true;
    }
    let Some(declared) = declared else {
        return false;
    };
    let claimed = claim_for(Some(declared), filename);
    let from_extension = extension_claim(filename);
    match claimed {
        Claim::Safe => matches!(from_extension, Claim::ActiveWeb | Claim::ExplicitDangerous),
        Claim::ActiveWeb => {
            from_extension == Claim::ExplicitDangerous
                || (mode == UploadInspection::Strict && from_extension == Claim::Safe)
        }
        Claim::ExplicitDangerous => {
            mode == UploadInspection::Strict
                && matches!(from_extension, Claim::Safe | Claim::ActiveWeb)
        }
        Claim::Generic => false,
    }
}

/// The format a safe claim promises, verified from the leading bytes of the
/// part. Claims for formats without an entry here are not verified, so
/// uncommon but legitimate types keep working.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpectedFormat {
    Jpeg,
    Png,
    Gif,
    Webp,
    AvifHeic,
    Bmp,
    Tiff,
    Icon,
    Pdf,
    Zip,
    LegacyOffice,
    Rtf,
    Mp3,
    Mp4,
    Ogg,
    Wav,
    Avi,
    Flac,
    Ebml,
    Woff,
    Woff2,
    Sfnt,
}

impl ExpectedFormat {
    fn matches(self, value: &[u8]) -> bool {
        match self {
            Self::Jpeg => value.starts_with(b"\xff\xd8\xff"),
            Self::Png => value.starts_with(b"\x89PNG\r\n\x1a\n"),
            Self::Gif => value.starts_with(b"GIF87a") || value.starts_with(b"GIF89a"),
            Self::Webp => riff(value, b"WEBP"),
            Self::AvifHeic => isobmff_image(value),
            Self::Wav => riff(value, b"WAVE"),
            Self::Avi => riff(value, b"AVI "),
            Self::Bmp => value.starts_with(b"BM"),
            Self::Tiff => {
                value.starts_with(b"II*\x00")
                    || value.starts_with(b"MM\x00*")
                    || value.starts_with(b"II+\x00")
                    || value.starts_with(b"MM\x00+")
            }
            Self::Icon => value.starts_with(b"\x00\x00\x01\x00"),
            Self::Pdf => value
                .get(..value.len().min(1024))
                .is_some_and(|head| head.windows(5).any(|window| window == b"%PDF-")),
            Self::Zip => {
                value.starts_with(b"PK\x03\x04")
                    || value.starts_with(b"PK\x05\x06")
                    || value.starts_with(b"PK\x07\x08")
            }
            Self::LegacyOffice => {
                value.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
                    || value.starts_with(b"{\\rtf")
            }
            Self::Rtf => value.starts_with(b"{\\rtf"),
            Self::Mp3 => {
                value.starts_with(b"ID3")
                    || (value.len() >= 2 && value[0] == 0xff && value[1] & 0xe0 == 0xe0)
            }
            Self::Mp4 => {
                if value.len() < 8 {
                    return false;
                }
                let atom = &value[4..8];
                atom == b"ftyp"
                    || atom == b"moov"
                    || atom == b"mdat"
                    || atom == b"wide"
                    || atom == b"free"
                    || atom == b"skip"
            }
            Self::Ogg => value.starts_with(b"OggS"),
            Self::Flac => value.starts_with(b"fLaC"),
            Self::Ebml => value.starts_with(b"\x1a\x45\xdf\xa3"),
            Self::Woff => value.starts_with(b"wOFF"),
            Self::Woff2 => value.starts_with(b"wOF2"),
            Self::Sfnt => {
                value.starts_with(b"\x00\x01\x00\x00")
                    || value.starts_with(b"true")
                    || value.starts_with(b"ttcf")
                    || value.starts_with(b"OTTO")
            }
        }
    }
}

fn riff(value: &[u8], kind: &[u8; 4]) -> bool {
    value.len() >= 12 && value.starts_with(b"RIFF") && value[8..12] == *kind
}

impl ExpectedFormat {
    fn is_image(self) -> bool {
        matches!(
            self,
            Self::Jpeg
                | Self::Png
                | Self::Gif
                | Self::Webp
                | Self::AvifHeic
                | Self::Bmp
                | Self::Tiff
                | Self::Icon
        )
    }
}

fn read_u16_at(value: &[u8], offset: usize, big_endian: bool) -> Option<u16> {
    let bytes: [u8; 2] = value.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(if big_endian {
        u16::from_be_bytes(bytes)
    } else {
        u16::from_le_bytes(bytes)
    })
}

fn read_u32_at(value: &[u8], offset: usize, big_endian: bool) -> Option<u32> {
    let bytes: [u8; 4] = value.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(if big_endian {
        u32::from_be_bytes(bytes)
    } else {
        u32::from_le_bytes(bytes)
    })
}

fn read_u64_be_at(value: &[u8], offset: usize) -> Option<u64> {
    read_u64_at(value, offset, true)
}

fn read_u64_at(value: &[u8], offset: usize, big_endian: bool) -> Option<u64> {
    let bytes: [u8; 8] = value.get(offset..offset.checked_add(8)?)?.try_into().ok()?;
    Some(if big_endian {
        u64::from_be_bytes(bytes)
    } else {
        u64::from_le_bytes(bytes)
    })
}

fn read_u24_le_at(value: &[u8], offset: usize) -> Option<u32> {
    let bytes = value.get(offset..offset.checked_add(3)?)?;
    Some(u32::from(bytes[0]) | (u32::from(bytes[1]) << 8) | (u32::from(bytes[2]) << 16))
}

fn image_limit_exceeded(width: u32, height: u32, limits: UploadImageLimits) -> bool {
    if width == 0 || height == 0 {
        return false;
    }
    let width = u64::from(width);
    let height = u64::from(height);
    (limits.max_width != 0 && width > limits.max_width as u64)
        || (limits.max_height != 0 && height > limits.max_height as u64)
        || (limits.max_pixels != 0 && width.saturating_mul(height) > limits.max_pixels)
}

fn image_dimensions(format: ExpectedFormat, value: &[u8]) -> Option<(u32, u32)> {
    match format {
        ExpectedFormat::Png => png_dimensions(value),
        ExpectedFormat::Jpeg => jpeg_dimensions(value),
        ExpectedFormat::Gif => gif_dimensions(value),
        ExpectedFormat::Webp => webp_dimensions(value),
        ExpectedFormat::AvifHeic => avif_heic_dimensions(value),
        ExpectedFormat::Bmp => bmp_dimensions(value),
        ExpectedFormat::Tiff => tiff_dimensions(value),
        ExpectedFormat::Icon => icon_dimensions(value),
        _ => None,
    }
}

const ISOBMFF_IMAGE_BRANDS: &[&[u8]] = &[
    b"avif", b"avis", b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"hevm", b"hevs",
    b"mif1", b"msf1",
];

fn box_header(value: &[u8], offset: usize, limit: usize) -> Option<(usize, usize, [u8; 4])> {
    if offset.checked_add(8)? > limit {
        return None;
    }
    let size32 = read_u32_at(value, offset, true)?;
    let box_type: [u8; 4] = value.get(offset + 4..offset + 8)?.try_into().ok()?;
    let (header, size) = match size32 {
        0 => (8, limit.checked_sub(offset)?),
        1 => {
            if offset.checked_add(16)? > limit {
                return None;
            }
            (
                16,
                usize::try_from(read_u64_be_at(value, offset + 8)?).ok()?,
            )
        }
        size => (8, usize::try_from(size).ok()?),
    };
    let box_end = offset.checked_add(size)?;
    if size < header || box_end > limit {
        return None;
    }
    Some((header, box_end, box_type))
}

fn isobmff_image(value: &[u8]) -> bool {
    let Some((header, box_end, box_type)) = box_header(value, 0, value.len()) else {
        return false;
    };
    if box_type != *b"ftyp" || header.checked_add(8).is_none_or(|end| end > box_end) {
        return false;
    }
    let content = header;
    let major = &value[content..content + 4];
    if ISOBMFF_IMAGE_BRANDS.contains(&major) {
        return true;
    }
    let mut offset = content + 8;
    while offset + 4 <= box_end {
        let brand = &value[offset..offset + 4];
        if ISOBMFF_IMAGE_BRANDS.contains(&brand) {
            return true;
        }
        offset += 4;
    }
    false
}

fn avif_heic_dimensions(value: &[u8]) -> Option<(u32, u32)> {
    let mut max = None;
    scan_avif_heic_boxes(value, 0, value.len(), 0, &mut max);
    max
}

fn scan_avif_heic_boxes(
    value: &[u8],
    start: usize,
    end: usize,
    depth: u8,
    max: &mut Option<(u32, u32)>,
) {
    if depth > 16 {
        return;
    }
    let mut offset = start;
    while offset.checked_add(8).is_some_and(|next| next <= end) {
        let Some((header, box_end, box_type)) = box_header(value, offset, end) else {
            return;
        };
        let Some(content) = offset.checked_add(header) else {
            return;
        };
        if box_type == *b"ispe" {
            if content.checked_add(12).is_some_and(|next| next <= box_end) {
                let width = read_u32_at(value, content + 4, true).unwrap_or(0);
                let height = read_u32_at(value, content + 8, true).unwrap_or(0);
                if width > 0 && height > 0 {
                    *max = Some(match *max {
                        Some((previous_width, previous_height)) => {
                            (previous_width.max(width), previous_height.max(height))
                        }
                        None => (width, height),
                    });
                }
            }
        } else if box_type == *b"meta" {
            if let Some(child_start) = content.checked_add(4)
                && child_start <= box_end
            {
                scan_avif_heic_boxes(value, child_start, box_end, depth + 1, max);
            }
        } else if box_type == *b"iprp" || box_type == *b"ipco" {
            scan_avif_heic_boxes(value, content, box_end, depth + 1, max);
        }
        if box_end <= offset {
            return;
        }
        offset = box_end;
    }
}

fn png_dimensions(value: &[u8]) -> Option<(u32, u32)> {
    if value.get(12..16)? != b"IHDR" {
        return None;
    }
    if read_u32_at(value, 8, true)? != 13 {
        return None;
    }
    let bit_depth = *value.get(24)?;
    let color_type = *value.get(25)?;
    let compression = *value.get(26)?;
    let filter = *value.get(27)?;
    let interlace = *value.get(28)?;
    if !matches!(bit_depth, 1 | 2 | 4 | 8 | 16)
        || !matches!(color_type, 0 | 2 | 3 | 4 | 6)
        || compression != 0
        || filter != 0
        || interlace > 1
    {
        return None;
    }
    Some((read_u32_at(value, 16, true)?, read_u32_at(value, 20, true)?))
}

fn gif_dimensions(value: &[u8]) -> Option<(u32, u32)> {
    Some((
        u32::from(read_u16_at(value, 6, false)?),
        u32::from(read_u16_at(value, 8, false)?),
    ))
}

fn bmp_dimensions(value: &[u8]) -> Option<(u32, u32)> {
    let header_size = read_u32_at(value, 14, false)?;
    match header_size {
        12 => Some((
            u32::from(read_u16_at(value, 18, false)?),
            u32::from(read_u16_at(value, 20, false)?),
        )),
        size if size >= 40 => {
            let width = read_u32_at(value, 18, false)? as i32;
            let height = read_u32_at(value, 22, false)? as i32;
            Some((width.unsigned_abs(), height.unsigned_abs()))
        }
        _ => None,
    }
}

fn icon_dimensions(value: &[u8]) -> Option<(u32, u32)> {
    if value.len() < 22 || value.get(2) != Some(&1) || value.get(3) != Some(&0) {
        return None;
    }
    let width = if value[6] == 0 {
        256
    } else {
        u32::from(value[6])
    };
    let height = if value[7] == 0 {
        256
    } else {
        u32::from(value[7])
    };
    Some((width, height))
}

fn tiff_dimensions(value: &[u8]) -> Option<(u32, u32)> {
    let classic_le = value.starts_with(b"II*\x00");
    let classic_be = value.starts_with(b"MM\x00*");
    if classic_le || classic_be {
        let big_endian = classic_be;
        let ifd = read_u32_at(value, 4, big_endian)? as usize;
        let count = read_u16_at(value, ifd, big_endian)?;
        if count > 4096 {
            return None;
        }
        let mut width = None;
        let mut height = None;
        for index in 0..usize::from(count) {
            let entry = ifd.checked_add(2)?.checked_add(index.checked_mul(12)?)?;
            let tag = read_u16_at(value, entry, big_endian)?;
            let kind = read_u16_at(value, entry.checked_add(2)?, big_endian)?;
            let count = read_u32_at(value, entry.checked_add(4)?, big_endian)?;
            if count != 1 {
                continue;
            }
            let field = entry.checked_add(8)?;
            let dimension = match kind {
                3 => read_u16_at(value, field, big_endian).map(u32::from),
                4 => read_u32_at(value, field, big_endian),
                _ => None,
            };
            match tag {
                256 => width = dimension,
                257 => height = dimension,
                _ => {}
            }
            if width.is_some() && height.is_some() {
                break;
            }
        }
        return Some((width?, height?));
    }

    let bigtiff_le = value.starts_with(b"II+\x00");
    let bigtiff_be = value.starts_with(b"MM\x00+");
    if !bigtiff_le && !bigtiff_be {
        return None;
    }
    let big_endian = bigtiff_be;
    if read_u16_at(value, 4, big_endian)? != 8 || read_u16_at(value, 6, big_endian)? != 0 {
        return None;
    }
    let ifd = usize::try_from(read_u64_at(value, 8, big_endian)?).ok()?;
    let count = read_u64_at(value, ifd, big_endian)?;
    if count > 4096 {
        return None;
    }
    let mut width = None;
    let mut height = None;
    for index in 0..(count as usize) {
        let entry = ifd.checked_add(8)?.checked_add(index.checked_mul(20)?)?;
        let tag = read_u16_at(value, entry, big_endian)?;
        let kind = read_u16_at(value, entry.checked_add(2)?, big_endian)?;
        let val_count = read_u64_at(value, entry.checked_add(4)?, big_endian)?;
        if val_count != 1 {
            continue;
        }
        let field = entry.checked_add(12)?;
        let dimension = match kind {
            3 => read_u16_at(value, field, big_endian).map(u32::from),
            4 => read_u32_at(value, field, big_endian),
            16 => {
                read_u64_at(value, field, big_endian).map(|v| u32::try_from(v).unwrap_or(u32::MAX))
            }
            _ => None,
        };
        match tag {
            256 => width = dimension,
            257 => height = dimension,
            _ => {}
        }
        if width.is_some() && height.is_some() {
            break;
        }
    }
    Some((width?, height?))
}

fn jpeg_dimensions(value: &[u8]) -> Option<(u32, u32)> {
    let mut index = 2usize;
    let mut segments = 0usize;
    while index < value.len() && segments < 4096 {
        if value.get(index) != Some(&0xff) {
            return None;
        }
        let mut marker_index = index.checked_add(1)?;
        while value.get(marker_index) == Some(&0xff) {
            marker_index = marker_index.checked_add(1)?;
        }
        let marker = *value.get(marker_index)?;
        index = marker_index.checked_add(1)?;
        if marker == 0xda || marker == 0xd9 {
            return None;
        }
        if marker == 0xd8 || marker == 0x01 || (0xd0..=0xd7).contains(&marker) {
            continue;
        }
        let length = usize::from(read_u16_at(value, index, true)?);
        if length < 2 {
            return None;
        }
        let payload = index.checked_add(2)?;
        if matches!(marker, 0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf) {
            let height = read_u16_at(value, payload.checked_add(1)?, true)?;
            let width = read_u16_at(value, payload.checked_add(3)?, true)?;
            return Some((u32::from(width), u32::from(height)));
        }
        index = index.checked_add(length)?;
        segments += 1;
    }
    None
}

fn webp_dimensions(value: &[u8]) -> Option<(u32, u32)> {
    let mut index = 12usize;
    let mut chunks = 0usize;
    while index.checked_add(8)? <= value.len() && chunks < 32 {
        let kind = value.get(index..index.checked_add(4)?)?;
        let length = read_u32_at(value, index.checked_add(4)?, false)? as usize;
        let data = index.checked_add(8)?;
        let end = data.checked_add(length)?;
        if end > value.len() {
            return None;
        }
        if kind == b"VP8X" {
            return Some((
                read_u24_le_at(value, data.checked_add(4)?)?.checked_add(1)?,
                read_u24_le_at(value, data.checked_add(7)?)?.checked_add(1)?,
            ));
        }
        if kind == b"VP8 " {
            return Some((
                u32::from(read_u16_at(value, data.checked_add(6)?, false)? & 0x3fff),
                u32::from(read_u16_at(value, data.checked_add(8)?, false)? & 0x3fff),
            ));
        }
        if kind == b"VP8L" {
            let bits = read_u32_at(value, data.checked_add(1)?, false)?;
            return Some(((bits & 0x3fff) + 1, ((bits >> 14) & 0x3fff) + 1));
        }
        index = end.checked_add(length & 1)?;
        chunks += 1;
    }
    None
}

/// The format a safe claim promises. A declared safe type wins over the
/// filename, mirroring [`claim_for`]; a declared type the inspection cannot
/// verify disables the signature check instead of guessing from the name.
fn expected_format(declared: Option<&str>, filename: &str) -> Option<ExpectedFormat> {
    if let Some(media_type) = declared {
        if let Some(format) = format_for_media_type(media_type) {
            return Some(format);
        }
        if is_safe_media_type(media_type) {
            // A safe but unverifiable type (`image/heic`) must not disable the
            // signature check the filename promises.
            return format_for_extension(filename);
        }
    }
    format_for_extension(filename)
}

fn format_for_media_type(media_type: &str) -> Option<ExpectedFormat> {
    let format = match media_type {
        "image/jpeg" | "image/jpg" | "image/pjpeg" => ExpectedFormat::Jpeg,
        "image/png" | "image/apng" => ExpectedFormat::Png,
        "image/gif" => ExpectedFormat::Gif,
        "image/webp" => ExpectedFormat::Webp,
        "image/avif"
        | "image/avif-sequence"
        | "image/heic"
        | "image/heic-sequence"
        | "image/heif"
        | "image/heif-sequence" => ExpectedFormat::AvifHeic,
        "image/bmp" | "image/x-bmp" | "image/x-ms-bmp" => ExpectedFormat::Bmp,
        "image/tiff" | "image/x-tiff" => ExpectedFormat::Tiff,
        "image/x-icon" | "image/vnd.microsoft.icon" => ExpectedFormat::Icon,
        "application/pdf" => ExpectedFormat::Pdf,
        "application/msword" | "application/vnd.ms-excel" | "application/vnd.ms-powerpoint" => {
            ExpectedFormat::LegacyOffice
        }
        "application/rtf" | "text/rtf" => ExpectedFormat::Rtf,
        "audio/mpeg" | "audio/mp3" => ExpectedFormat::Mp3,
        "audio/mp4" | "audio/x-m4a" | "video/mp4" | "video/quicktime" => ExpectedFormat::Mp4,
        "audio/ogg" | "video/ogg" | "application/ogg" => ExpectedFormat::Ogg,
        "audio/wav" | "audio/wave" | "audio/x-wav" => ExpectedFormat::Wav,
        "video/x-msvideo" | "video/avi" => ExpectedFormat::Avi,
        "audio/flac" | "audio/x-flac" => ExpectedFormat::Flac,
        "video/webm" | "video/x-matroska" | "audio/webm" => ExpectedFormat::Ebml,
        "font/woff" | "application/font-woff" => ExpectedFormat::Woff,
        "font/woff2" | "application/font-woff2" => ExpectedFormat::Woff2,
        "font/ttf"
        | "font/otf"
        | "application/font-sfnt"
        | "application/x-font-ttf"
        | "application/x-font-otf" => ExpectedFormat::Sfnt,
        _ if media_type.starts_with("application/vnd.openxmlformats-officedocument.")
            || media_type.starts_with("application/vnd.oasis.opendocument.") =>
        {
            ExpectedFormat::Zip
        }
        _ => return None,
    };
    Some(format)
}

fn format_for_extension(filename: &str) -> Option<ExpectedFormat> {
    let extension = extension(filename)?;
    let format = match extension.as_str() {
        "jpg" | "jpeg" | "jpe" => ExpectedFormat::Jpeg,
        "png" => ExpectedFormat::Png,
        "gif" => ExpectedFormat::Gif,
        "webp" => ExpectedFormat::Webp,
        "avif" | "heic" | "heif" => ExpectedFormat::AvifHeic,
        "bmp" => ExpectedFormat::Bmp,
        "tif" | "tiff" => ExpectedFormat::Tiff,
        "ico" => ExpectedFormat::Icon,
        "pdf" => ExpectedFormat::Pdf,
        "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" => ExpectedFormat::Zip,
        "doc" | "xls" | "ppt" => ExpectedFormat::LegacyOffice,
        "rtf" => ExpectedFormat::Rtf,
        "mp3" => ExpectedFormat::Mp3,
        "mp4" | "m4a" | "mov" => ExpectedFormat::Mp4,
        "ogg" => ExpectedFormat::Ogg,
        "wav" => ExpectedFormat::Wav,
        "avi" => ExpectedFormat::Avi,
        "flac" => ExpectedFormat::Flac,
        "webm" | "mkv" => ExpectedFormat::Ebml,
        "woff" => ExpectedFormat::Woff,
        "woff2" => ExpectedFormat::Woff2,
        "ttf" | "otf" => ExpectedFormat::Sfnt,
        _ => return None,
    };
    Some(format)
}

fn dangerous_content(value: &[u8]) -> Option<DangerousKind> {
    if is_executable(value) {
        return Some(DangerousKind::Executable);
    }
    let start = leading_content_start(value);
    let leading = &value[start..];
    if starts_with_ignore_ascii_case(leading, b"<?php")
        || starts_with_ignore_ascii_case(leading, b"<?=")
        || leading.starts_with(b"<%")
        || leading.starts_with(b"#!")
        || contains_script_marker(value)
        || contains_short_script_tag(value)
    {
        return Some(DangerousKind::Script);
    }
    if leading.starts_with(b"<") {
        return Some(DangerousKind::ActiveWeb);
    }
    None
}

fn is_executable(value: &[u8]) -> bool {
    const MAGICS: &[&[u8]] = &[
        b"\x7fELF",
        b"MZ",
        b"\xca\xfe\xba\xbe",
        b"\xca\xfe\xba\xbf",
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
        b"\x00asm",
    ];
    MAGICS.iter().any(|magic| value.starts_with(magic))
}

fn leading_content_start(value: &[u8]) -> usize {
    let mut start = if value.starts_with(b"\xef\xbb\xbf") {
        3
    } else {
        0
    };
    while start < value.len() && value[start].is_ascii_whitespace() {
        start += 1;
    }
    start
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn contains_script_marker(bytes: &[u8]) -> bool {
    if bytes.len() >= 5
        && bytes
            .windows(5)
            .any(|window| window.eq_ignore_ascii_case(b"<?php"))
    {
        return true;
    }
    contains_open_echo(bytes)
        || contains_asp_scriptlet(bytes)
        || contains_jsp_tag(bytes)
        || contains_server_script_tag(bytes)
        || contains_source_or_config_marker(bytes)
}

/// Script and web-server configuration files do not need a shebang or a tag.
/// Match line-oriented markers for Python, Ruby, Node.js, Apache `.htaccess`,
/// and PHP `.user.ini`, which otherwise pass as extensionless octet-stream
/// uploads.
fn contains_source_or_config_marker(bytes: &[u8]) -> bool {
    const CONFIG_PREFIXES: &[&[u8]] = &[
        b"addtype",
        b"addhandler",
        b"sethandler",
        b"options",
        b"rewriterule",
        b"rewriteengine",
        b"php_value",
        b"php_flag",
        b"php_admin_value",
        b"php_admin_flag",
        b"auto_prepend_file",
        b"auto_append_file",
        b"include_path",
        b"open_basedir",
        b"disable_functions",
        b"errordocument",
        b"satisfy",
    ];
    for line in bytes.split(|byte| *byte == b'\n' || *byte == b'\r') {
        let line = trim_ascii_start(line);
        if line.is_empty() {
            continue;
        }
        if line.starts_with(b"import ")
            || line.starts_with(b"from ") && line.windows(8).any(|window| window == b" import ")
            || line.starts_with(b"def ")
            || line.starts_with(b"class ")
            || line.starts_with(b"package ")
            || line.starts_with(b"use strict")
        {
            return true;
        }
        if line.windows(8).any(|window| window == b"require(")
            || line.windows(9).any(|window| window == b"require (")
            || line.starts_with(b"require ")
            || line.starts_with(b"require'")
            || line.starts_with(b"require\"")
            || line.windows(7).any(|window| window == b"require")
                && line.windows(9).any(|window| window == b"require '")
        {
            return true;
        }
        if CONFIG_PREFIXES.iter().any(|prefix| {
            line.len() >= prefix.len() && line[..prefix.len()].eq_ignore_ascii_case(prefix)
        }) {
            return true;
        }
    }
    false
}

fn trim_ascii_start(mut value: &[u8]) -> &[u8] {
    while matches!(value.first(), Some(b' ' | b'\t')) {
        value = &value[1..];
    }
    value
}

/// JSP documents use XML element syntax (`<jsp:scriptlet>`,
/// `<jsp:directive.page ...>`) instead of the `<%` delimiters.
fn contains_jsp_tag(bytes: &[u8]) -> bool {
    bytes.len() >= 5
        && bytes
            .windows(5)
            .any(|window| window.eq_ignore_ascii_case(b"<jsp:"))
}

/// ASP.NET Web Forms put server code in a plain `<script runat="server">` tag.
fn contains_server_script_tag(bytes: &[u8]) -> bool {
    let mut index = 0;
    while index + 7 <= bytes.len() {
        if !bytes[index..index + 7].eq_ignore_ascii_case(b"<script") {
            index += 1;
            continue;
        }
        let rest = &bytes[index + 7..];
        let tag_len = rest
            .iter()
            .position(|&byte| byte == b'>')
            .unwrap_or(rest.len());
        let attributes = rest[..tag_len].to_ascii_lowercase();
        if attributes.windows(5).any(|window| window == b"runat")
            && attributes.windows(6).any(|window| window == b"server")
        {
            return true;
        }
        index += 7 + tag_len;
    }
    false
}

/// `<?=` is only three bytes, so scrambled image or media content contains it
/// by chance; the expression that follows must look like one.
fn contains_open_echo(bytes: &[u8]) -> bool {
    bytes.len() >= 4
        && bytes
            .windows(4)
            .any(|window| window[..3].eq_ignore_ascii_case(b"<?=") && is_code_start(window[3]))
}

fn skip_asp_prefixes(mut rest: &[u8]) -> &[u8] {
    loop {
        let before = rest.len();
        rest = skip_ascii_spaces(rest);
        if let Some(tail) = strip_block_comment(rest) {
            // Stop skipping if the block comment was unterminated (consumed to end).
            if rest.windows(2).any(|w| w == b"*/") {
                rest = tail;
            }
        } else if rest.starts_with(b"//")
            && let Some(tail) = strip_line_comment(rest)
        {
            rest = tail;
        }
        if rest.len() == before {
            return rest;
        }
    }
}

fn asp_scriptlet_head_matches(rest: &[u8]) -> bool {
    const KEYWORDS: &[&[u8]] = &[
        b"out",
        b"if",
        b"for",
        b"while",
        b"do",
        b"switch",
        b"int",
        b"long",
        b"float",
        b"double",
        b"char",
        b"boolean",
        b"byte",
        b"short",
        b"void",
        b"String",
        b"Object",
        b"request",
        b"response",
        b"session",
        b"application",
        b"pageContext",
        b"Runtime",
        b"System",
        b"Class",
        b"Thread",
        b"new",
        b"try",
        b"catch",
        b"finally",
        b"throw",
        b"return",
        b"break",
        b"continue",
        b"print",
        b"write",
        b"eval",
        b"import",
        b"include",
        b"taglib",
        b"page",
        b"Response",
        b"Request",
        b"Server",
        b"class",
        b"public",
        b"private",
        b"protected",
        b"static",
        b"else",
        b"case",
        b"package",
        b"interface",
        b"extends",
        b"implements",
        b"this",
        b"super",
    ];
    let Some(&first) = rest.first() else {
        return false;
    };
    match first {
        b'=' | b'@' | b'!' | b'#' => rest.get(1).is_some_and(|byte| is_code_start(*byte)),
        _ => {
            let rest = skip_asp_prefixes(rest);
            let name_len = rest
                .iter()
                .take(64)
                .take_while(|byte| byte.is_ascii_alphanumeric() || **byte == b'_')
                .count();
            if name_len == 0 {
                false
            } else {
                let name = &rest[..name_len];
                let after = skip_ascii_spaces(&rest[name_len..]);
                let call = name_len >= 3 && matches!(after.first(), Some(b'(' | b'.' | b'['));
                call || KEYWORDS
                    .iter()
                    .any(|keyword| name.eq_ignore_ascii_case(keyword))
            }
        }
    }
}

/// `<%` starts an ASP or JSP scriptlet. Two- and three-byte coincidences are
/// common in compressed media, so the tag must be closed with `%>` somewhere in
/// the inspected buffer and begin with a real scriptlet opening (after optional
/// whitespace or comments): an echo/directive marker, a language keyword, or a
/// longer identifier used as a call or member access.
fn contains_asp_scriptlet(bytes: &[u8]) -> bool {
    let mut index = 0;
    while index + 2 < bytes.len() {
        if bytes[index] == b'<' && bytes[index + 1] == b'%' {
            let rest = &bytes[index + 2..];
            // ASP and JSP require the block to close with `%>`. Searching the
            // remaining slice once guarantees linear time: if no `%>` exists
            // anywhere in the suffix, no later opener can close either.
            let Some(close) = rest.windows(2).position(|window| window == b"%>") else {
                return false;
            };
            if asp_scriptlet_head_matches(&rest[..close]) {
                return true;
            }
            index += 2;
            continue;
        }
        index += 1;
    }
    false
}

fn is_code_start(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || byte.is_ascii_whitespace()
        || matches!(
            byte,
            b'$' | b'(' | b'[' | b'"' | b'\'' | b'_' | b'/' | b'\\' | b'`'
        )
}

/// PHP short open tags (`<?`) are only detected when what follows looks like a
/// statement: a call, a variable with an assignment or member access, a
/// namespaced function, a closed backtick command, or a language construct
/// followed by an expression. Whitespace, `@`, empty statements (`;`), block
/// openers (`{`), unary operators (`!`, `+`, `-`, `~`), and comments may sit
/// between the tag and the first statement, and a short leading dummy
/// expression statement (`<?1;system(...)`) followed by `;` within the same
/// tag is also inspected. A bare two-byte scan would match random bytes inside
/// compressed images and media, and XML processing instructions (`<?xml`,
/// `<?xpacket`, `<?mso-application`) must not match.
fn contains_short_script_tag(bytes: &[u8]) -> bool {
    let mut index = 0;
    while index + 1 < bytes.len() {
        if bytes[index] != b'<' || bytes[index + 1] != b'?' {
            index += 1;
            continue;
        }
        let mut rest = &bytes[index + 2..];
        let mut consumed = 0;
        // `<?=` is the echo shorthand; what follows is an expression, possibly
        // behind a comment or unary operator.
        if rest.first() == Some(&b'=') {
            rest = &rest[1..];
            consumed = 1;
        }
        let after_prefix = skip_short_tag_prefixes(rest);
        consumed += rest.len() - after_prefix.len();
        if short_tag_body(after_prefix) || trailing_short_tag_statement(after_prefix) {
            return true;
        }
        index += 2 + consumed;
    }
    false
}

/// Skip whitespace, error-suppression `@`, empty-statement `;`, compound block
/// `{`, unary expression prefixes (`!`, `+`, `-`, `~`), and PHP comments that
/// may precede a statement inside a short open tag.
fn skip_short_tag_prefixes(mut rest: &[u8]) -> &[u8] {
    loop {
        let before = rest.len();
        rest = skip_ascii_spaces(rest);
        let leading = rest
            .iter()
            .take(16)
            .take_while(|byte| matches!(**byte, b'@' | b';' | b'{' | b'!' | b'+' | b'-' | b'~'))
            .count();
        rest = &rest[leading..];
        if let Some(tail) = strip_block_comment(rest) {
            rest = tail;
        } else if let Some(tail) = strip_line_comment(rest) {
            rest = tail;
        }
        if rest.len() == before {
            return rest;
        }
    }
}

/// Inspect up to a few subsequent `;`-separated statements within the same
/// ASCII PHP short tag so a benign-looking leading literal (`<?1;system(...)`,
/// `<?"a";echo shell_exec(...)`) cannot hide an executable statement behind it.
/// Stops at `?>`, XML processing instructions, or non-ASCII/control bytes so
/// compressed image data and XML headers are never misclassified.
fn trailing_short_tag_statement(mut rest: &[u8]) -> bool {
    const MAX_SCAN_BYTES: usize = 128;
    const MAX_STATEMENTS: usize = 4;

    if is_xml_processing_instruction(rest) {
        return false;
    }
    let mut scanned = 0usize;
    for _ in 0..MAX_STATEMENTS {
        let limit = (MAX_SCAN_BYTES.saturating_sub(scanned)).min(rest.len());
        let mut semi = None;
        for pos in 0..limit {
            if rest[pos..].starts_with(b"?>") {
                return false;
            }
            let byte = rest[pos];
            if byte == b';' {
                semi = Some(pos);
                break;
            }
            if !(matches!(byte, b'\t' | b'\r' | b'\n') || (0x20..=0x7e).contains(&byte)) {
                return false;
            }
        }
        let Some(pos) = semi else {
            return false;
        };
        scanned += pos + 1;
        let next = skip_short_tag_prefixes(&rest[pos + 1..]);
        if short_tag_body(next) {
            return true;
        }
        rest = next;
    }
    false
}

fn is_xml_processing_instruction(rest: &[u8]) -> bool {
    let name_len = rest
        .iter()
        .take(32)
        .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(**byte, b'_' | b'-'))
        .count();
    let name = &rest[..name_len];
    name.eq_ignore_ascii_case(b"xml")
        || name.eq_ignore_ascii_case(b"xpacket")
        || name.eq_ignore_ascii_case(b"mso-application")
}

fn strip_block_comment(value: &[u8]) -> Option<&[u8]> {
    let body = value.strip_prefix(b"/*")?;
    // The comment may be arbitrarily long: a fixed 256-byte window let a longer
    // comment hide the tag. An unterminated comment runs to the end of the
    // part, so there is nothing left to execute.
    match body.windows(2).position(|window| window == b"*/") {
        Some(end) => Some(&body[end + 2..]),
        None => Some(&[]),
    }
}

fn strip_line_comment(value: &[u8]) -> Option<&[u8]> {
    let body = value
        .strip_prefix(b"//")
        .or_else(|| value.strip_prefix(b"#"))?;
    for index in 0..body.len() {
        if matches!(body[index], b'\n' | b'\r') {
            return Some(&body[index + 1..]);
        }
        // In PHP a closing `?>` ends the script block even inside a `//` or
        // `#` comment, so the comment must not swallow a following `<?` tag.
        if body[index..].starts_with(b"?>") {
            return Some(&body[index..]);
        }
    }
    Some(&[])
}

/// The body of a short tag must look like a statement: a call, a variable with
/// an assignment or member access, a namespaced function, a closed backtick
/// command, or a language construct followed by an expression. A bare name is
/// not enough because compressed pixels contain `<?if`, `<?$x` and similar
/// byte coincidences at a rate that rejects legitimate photographs.
fn short_tag_body(rest: &[u8]) -> bool {
    short_tag_body_depth(rest, 0)
}

fn short_tag_body_depth(rest: &[u8], depth: u8) -> bool {
    const KEYWORDS: &[&[u8]] = &[
        b"echo",
        b"print",
        b"system",
        b"exec",
        b"eval",
        b"shell_exec",
        b"passthru",
        b"assert",
        b"include",
        b"include_once",
        b"require",
        b"require_once",
        b"if",
        b"foreach",
        b"while",
        b"switch",
        b"function",
        b"class",
        b"return",
        b"die",
        b"exit",
        b"isset",
        b"unset",
        b"empty",
        b"global",
        b"static",
        b"new",
        b"use",
        b"fn",
        b"match",
        b"var_dump",
        b"file_get_contents",
        b"call_user_func",
        b"declare",
        b"namespace",
        b"trait",
        b"interface",
        b"abstract",
        b"final",
        b"throw",
        b"try",
        b"yield",
    ];
    const MAX_NAME_BYTES: usize = 64;

    let rest = skip_ascii_spaces(rest);
    let Some(&first) = rest.first() else {
        return false;
    };
    match first {
        b'$' => return variable_statement(rest),
        b'(' => return parenthesized_callable(rest),
        b'\\' => return namespaced_call(rest),
        b'`' => return backtick_command(rest),
        _ => {}
    }
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    let name_len = rest
        .iter()
        .take(MAX_NAME_BYTES)
        .take_while(|byte| byte.is_ascii_alphanumeric() || **byte == b'_')
        .count();
    let name = &rest[..name_len];
    if name.eq_ignore_ascii_case(b"xml") {
        return false;
    }
    let after = skip_ascii_spaces(&rest[name_len..]);
    // A call needs a name long enough that compressed bytes rarely form one.
    // Two-letter language keywords such as `if(` still pass the keyword check.
    if after.first() == Some(&b'(') {
        return name.len() >= 3
            || KEYWORDS
                .iter()
                .any(|keyword| name.eq_ignore_ascii_case(keyword));
    }
    if !KEYWORDS
        .iter()
        .any(|keyword| name.eq_ignore_ascii_case(keyword))
    {
        return false;
    }
    // A language construct must be followed by an expression: a literal,
    // variable, backtick, parenthesized expression, or nested call/construct
    // (for example `echo shell_exec($_GET["c"])` or `print @system("id")`).
    if matches!(
        after.first().copied(),
        Some(b'$' | b'"' | b'\'' | b'\\' | b'`')
    ) || after.first().is_some_and(u8::is_ascii_digit)
    {
        return true;
    }
    if depth >= 2 {
        return false;
    }
    let expr = skip_short_tag_prefixes(after);
    if expr.first() == Some(&b'(') {
        let inner = skip_ascii_spaces(&expr[1..]);
        return inner.first().is_some_and(|byte| is_code_start(*byte))
            && inner.iter().take(64).any(|byte| *byte == b')');
    }
    short_tag_body_depth(expr, depth + 1)
}

/// A variable needs an assignment, a call, an index, or a member access after
/// the name (`<?$x=$_GET['cmd'];`, `<?$f();`); a bare `<?$x` is a coincidence.
fn variable_statement(rest: &[u8]) -> bool {
    const MAX_NAME_BYTES: usize = 64;

    let after_dollar = &rest[1..];
    let name_len = after_dollar
        .iter()
        .take(MAX_NAME_BYTES)
        .take_while(|byte| byte.is_ascii_alphanumeric() || **byte == b'_')
        .count();
    if name_len == 0 {
        return false;
    }
    let after = skip_ascii_spaces(&after_dollar[name_len..]);
    matches!(
        after.first().copied(),
        Some(b'=' | b';' | b'(' | b'[' | b'.' | b',' | b')' | b'?' | b':')
    ) || after.starts_with(b"->")
}

/// A leading backslash calls into the global namespace: `\system(...)`.
fn namespaced_call(rest: &[u8]) -> bool {
    const MAX_NAME_BYTES: usize = 64;

    let after_backslash = &rest[1..];
    let name_len = after_backslash
        .iter()
        .take(MAX_NAME_BYTES)
        .take_while(|byte| byte.is_ascii_alphanumeric() || **byte == b'_')
        .count();
    name_len > 0 && skip_ascii_spaces(&after_backslash[name_len..]).first() == Some(&b'(')
}

/// A backtick runs a shell command, but the command must be closed before the
/// tag ends and be followed by a statement terminator (`<? \`id\`;`).
fn backtick_command(rest: &[u8]) -> bool {
    const MAX_COMMAND_BYTES: usize = 128;

    let body = &rest[1..];
    let Some(close) = body
        .iter()
        .take(MAX_COMMAND_BYTES)
        .position(|byte| *byte == b'`')
    else {
        return false;
    };
    if close == 0 {
        return false;
    }
    let after = skip_ascii_spaces(&body[close + 1..]);
    matches!(after.first().copied(), Some(b';' | b'?'))
}

/// A parenthesized callable (`(system)(...)`, `($f)(...)`) is only treated as
/// code when an identifier or variable fills the parentheses and the closing
/// paren is followed by something that can start a call or argument list.
fn parenthesized_callable(rest: &[u8]) -> bool {
    const MAX_NAME_BYTES: usize = 64;

    let inner = skip_ascii_spaces(&rest[1..]);
    let name_len = inner
        .iter()
        .take(MAX_NAME_BYTES)
        .take_while(|byte| byte.is_ascii_alphanumeric() || **byte == b'_' || **byte == b'$')
        .count();
    if name_len == 0 {
        return false;
    }
    let after = skip_ascii_spaces(&inner[name_len..]);
    if after.first() != Some(&b')') {
        return false;
    }
    matches!(
        skip_ascii_spaces(&after[1..]).first(),
        Some(b'(' | b';' | b',' | b'[' | b'-' | b':')
    )
}

fn skip_ascii_spaces(value: &[u8]) -> &[u8] {
    let skip = value
        .iter()
        .take_while(|byte| matches!(**byte, b' ' | b'\t' | b'\r' | b'\n'))
        .count();
    &value[skip..]
}

#[cfg(test)]
mod tests {
    use http::header::HeaderValue;

    use super::*;

    fn inspect(headers: &HeaderMap, body: &[u8], mode: UploadInspection) -> Option<Rejection> {
        super::inspect(headers, body, mode, UploadExpansion::disabled())
    }

    fn headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("multipart/form-data; boundary=X"),
        );
        headers
    }

    fn body(parts: &[(&str, Option<&str>, &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        for (filename, content_type, value) in parts {
            body.extend_from_slice(b"--X\r\n");
            body.extend_from_slice(
                format!(
                    "Content-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n"
                )
                .as_bytes(),
            );
            if let Some(content_type) = content_type {
                body.extend_from_slice(format!("Content-Type: {content_type}\r\n").as_bytes());
            }
            body.extend_from_slice(b"\r\n");
            body.extend_from_slice(value);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(b"--X--\r\n");
        body
    }

    fn inspect_mismatch(body: &[u8]) -> Option<Rejection> {
        inspect(&headers(), body, UploadInspection::Mismatch)
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        use std::io::Write;

        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(data).expect("write gzip");
        encoder.finish().expect("finish gzip")
    }

    fn zip(data: &[u8], method: u16) -> Vec<u8> {
        use std::io::Write;

        let name = b"entry.bin";
        let payload = if method == 8 {
            let mut encoder =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
            encoder.write_all(data).expect("write deflate");
            encoder.finish().expect("finish deflate")
        } else {
            data.to_vec()
        };
        let crc = crc32(data);
        let mut archive = Vec::new();
        archive.extend_from_slice(&ZIP_LOCAL_HEADER[..]);
        archive.extend_from_slice(&20u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&method.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&crc.to_le_bytes());
        archive.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        archive.extend_from_slice(&(data.len() as u32).to_le_bytes());
        archive.extend_from_slice(&(name.len() as u16).to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(name);
        archive.extend_from_slice(&payload);
        let directory_offset = archive.len();
        archive.extend_from_slice(&ZIP_CENTRAL_HEADER[..]);
        archive.extend_from_slice(&20u16.to_le_bytes());
        archive.extend_from_slice(&20u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&method.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&crc.to_le_bytes());
        archive.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        archive.extend_from_slice(&(data.len() as u32).to_le_bytes());
        archive.extend_from_slice(&(name.len() as u16).to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u32.to_le_bytes());
        archive.extend_from_slice(&0u32.to_le_bytes());
        archive.extend_from_slice(name);
        let directory_size = archive.len() - directory_offset;
        archive.extend_from_slice(&ZIP_END_OF_CENTRAL_DIRECTORY[..]);
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&1u16.to_le_bytes());
        archive.extend_from_slice(&1u16.to_le_bytes());
        archive.extend_from_slice(&(directory_size as u32).to_le_bytes());
        archive.extend_from_slice(&(directory_offset as u32).to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive
    }

    fn zip64_stored(name: &[u8], data: &[u8]) -> Vec<u8> {
        let crc = crc32(data);
        let mut archive = Vec::new();
        archive.extend_from_slice(&ZIP_LOCAL_HEADER[..]);
        archive.extend_from_slice(&20u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&crc.to_le_bytes());
        archive.extend_from_slice(&(data.len() as u32).to_le_bytes());
        archive.extend_from_slice(&(data.len() as u32).to_le_bytes());
        archive.extend_from_slice(&(name.len() as u16).to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(name);
        archive.extend_from_slice(data);
        let directory_offset = archive.len();
        archive.extend_from_slice(&ZIP_CENTRAL_HEADER[..]);
        archive.extend_from_slice(&45u16.to_le_bytes());
        archive.extend_from_slice(&45u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&crc.to_le_bytes());
        archive.extend_from_slice(&u32::MAX.to_le_bytes());
        archive.extend_from_slice(&u32::MAX.to_le_bytes());
        archive.extend_from_slice(&(name.len() as u16).to_le_bytes());
        archive.extend_from_slice(&28u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u32.to_le_bytes());
        archive.extend_from_slice(&u32::MAX.to_le_bytes());
        archive.extend_from_slice(name);
        archive.extend_from_slice(&0x0001u16.to_le_bytes());
        archive.extend_from_slice(&24u16.to_le_bytes());
        archive.extend_from_slice(&(data.len() as u64).to_le_bytes());
        archive.extend_from_slice(&(data.len() as u64).to_le_bytes());
        archive.extend_from_slice(&0u64.to_le_bytes());
        let directory_size = archive.len() - directory_offset;
        let zip64_record = archive.len();
        archive.extend_from_slice(&ZIP64_END_OF_CENTRAL_DIRECTORY[..]);
        archive.extend_from_slice(&44u64.to_le_bytes());
        archive.extend_from_slice(&45u16.to_le_bytes());
        archive.extend_from_slice(&45u16.to_le_bytes());
        archive.extend_from_slice(&0u32.to_le_bytes());
        archive.extend_from_slice(&0u32.to_le_bytes());
        archive.extend_from_slice(&1u64.to_le_bytes());
        archive.extend_from_slice(&1u64.to_le_bytes());
        archive.extend_from_slice(&(directory_size as u64).to_le_bytes());
        archive.extend_from_slice(&(directory_offset as u64).to_le_bytes());
        archive.extend_from_slice(&ZIP64_END_OF_CENTRAL_DIRECTORY_LOCATOR[..]);
        archive.extend_from_slice(&0u32.to_le_bytes());
        archive.extend_from_slice(&(zip64_record as u64).to_le_bytes());
        archive.extend_from_slice(&1u32.to_le_bytes());
        archive.extend_from_slice(&ZIP_END_OF_CENTRAL_DIRECTORY[..]);
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&u16::MAX.to_le_bytes());
        archive.extend_from_slice(&u16::MAX.to_le_bytes());
        archive.extend_from_slice(&u32::MAX.to_le_bytes());
        archive.extend_from_slice(&u32::MAX.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive
    }

    fn expansion(max_bytes: usize) -> UploadExpansion {
        UploadExpansion {
            enabled: true,
            max_bytes,
            max_total_bytes: max_bytes,
            max_entries: 4096,
        }
    }

    #[test]
    fn uploaded_gzip_expansion_is_bounded() {
        let archive = gzip(&vec![b'a'; 128 * 1024]);
        let body = body(&[("data.tar.gz", Some("application/gzip"), &archive)]);
        let rejection = super::inspect(
            &headers(),
            &body,
            UploadInspection::Strict,
            expansion(32 * 1024),
        )
        .expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::ArchiveExpansion);
        assert_eq!(rejection.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn uploaded_gzip_with_script_content_is_rejected() {
        let archive = gzip(b"<?php echo 'pwn'; ?>");
        let body = body(&[("pwn.txt", Some("application/gzip"), &archive)]);
        let rejection = super::inspect(
            &headers(),
            &body,
            UploadInspection::Strict,
            expansion(1024 * 1024),
        )
        .expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::ArchiveContent);
        assert_eq!(rejection.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn uploaded_stored_zip_with_script_content_is_rejected() {
        let archive = zip(b"<?php echo 'pwn'; ?>", 0);
        let body = body(&[("pwn.zip", Some("application/zip"), &archive)]);
        let rejection = super::inspect(
            &headers(),
            &body,
            UploadInspection::Strict,
            expansion(1024 * 1024),
        )
        .expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::ArchiveContent);
    }

    #[test]
    fn uploaded_deflated_zip_with_script_content_is_rejected() {
        let archive = zip(b"<?php echo 'pwn'; ?>", 8);
        let body = body(&[("pwn.zip", Some("application/zip"), &archive)]);
        let rejection = super::inspect(
            &headers(),
            &body,
            UploadInspection::Strict,
            expansion(1024 * 1024),
        )
        .expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::ArchiveContent);
    }

    #[test]
    fn uploaded_gzip_with_script_marker_split_across_chunks_is_rejected() {
        let mut payload = vec![b'a'; 64 * 1024 - 2];
        payload.extend_from_slice(b"<?php echo 'pwn'; ?>");
        let archive = gzip(&payload);
        let body = body(&[("pwn.txt", Some("application/gzip"), &archive)]);
        let rejection = super::inspect(
            &headers(),
            &body,
            UploadInspection::Strict,
            expansion(2 * 1024 * 1024),
        )
        .expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::ArchiveContent);
    }

    #[test]
    fn small_gzip_and_stored_zip_pass_the_expansion_budget() {
        let gzip_body = body(&[("data.tar.gz", Some("application/gzip"), &gzip(b"hello"))]);
        assert!(
            super::inspect(
                &headers(),
                &gzip_body,
                UploadInspection::Strict,
                expansion(1024),
            )
            .is_none()
        );
        let stored = zip(b"hello", 0);
        let zip_body = body(&[("data.zip", Some("application/zip"), &stored)]);
        assert!(
            super::inspect(
                &headers(),
                &zip_body,
                UploadInspection::Strict,
                expansion(1024),
            )
            .is_none()
        );
    }

    #[test]
    fn zip64_archives_are_parsed() {
        let archive = zip64_stored(b"entry.bin", b"hello");
        let body = body(&[("data.zip", Some("application/zip"), &archive)]);
        assert!(
            super::inspect(&headers(), &body, UploadInspection::Strict, expansion(1024),).is_none()
        );
    }

    #[test]
    fn uploaded_zip_deflate_expansion_is_bounded() {
        let archive = zip(&vec![b'a'; 128 * 1024], 8);
        let body = body(&[("data.zip", Some("application/zip"), &archive)]);
        let rejection = super::inspect(
            &headers(),
            &body,
            UploadInspection::Strict,
            expansion(32 * 1024),
        )
        .expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::ArchiveExpansion);
    }

    #[test]
    fn zip_entry_count_is_bounded() {
        let archive = zip(b"hello", 0);
        let body = body(&[("data.zip", Some("application/zip"), &archive)]);
        let rejection = super::inspect(
            &headers(),
            &body,
            UploadInspection::Strict,
            UploadExpansion {
                enabled: true,
                max_bytes: 1024,
                max_total_bytes: 1024,
                max_entries: 0,
            },
        )
        .expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::ArchiveExpansion);
    }

    #[test]
    fn empty_central_directory_cannot_hide_local_entries() {
        let mut archive = zip(&vec![b'a'; 128 * 1024], 8);
        let end = archive
            .windows(4)
            .rposition(|window| window == ZIP_END_OF_CENTRAL_DIRECTORY)
            .expect("end of central directory");
        archive[end + 10..end + 12].copy_from_slice(&0u16.to_le_bytes());
        archive[end + 12..end + 16].copy_from_slice(&0u32.to_le_bytes());
        archive[end + 16..end + 20].copy_from_slice(&0u32.to_le_bytes());

        let body = body(&[("data.zip", Some("application/zip"), &archive)]);
        let rejection =
            super::inspect(&headers(), &body, UploadInspection::Strict, expansion(1024))
                .expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::ArchiveMalformed);
        assert_eq!(rejection.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn zip_entry_crc_mismatch_is_rejected() {
        for method in [0, 8] {
            let mut archive = zip(b"hello world", method);
            let central = archive
                .windows(4)
                .position(|window| window == ZIP_CENTRAL_HEADER)
                .expect("central directory");
            archive[central + 16..central + 20].copy_from_slice(&0xdead_beefu32.to_le_bytes());
            let body = body(&[("data.zip", Some("application/zip"), &archive)]);
            let rejection =
                super::inspect(&headers(), &body, UploadInspection::Strict, expansion(1024))
                    .expect("rejected");
            assert_eq!(rejection.kind, DangerousKind::ArchiveMalformed);
            assert_eq!(rejection.status(), StatusCode::BAD_REQUEST);
        }
    }

    #[test]
    fn a_genuinely_empty_zip_still_passes() {
        let mut archive = Vec::new();
        archive.extend_from_slice(&ZIP_END_OF_CENTRAL_DIRECTORY[..]);
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u32.to_le_bytes());
        archive.extend_from_slice(&0u32.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());

        let body = body(&[("data.zip", Some("application/zip"), &archive)]);
        assert!(
            super::inspect(&headers(), &body, UploadInspection::Strict, expansion(1024),).is_none()
        );
    }

    #[test]
    fn unsupported_zip_compression_and_encryption_are_rejected() {
        let archive = zip(b"hello", 12);
        let archive_body = body(&[("data.zip", Some("application/zip"), &archive)]);
        assert_eq!(
            super::inspect(
                &headers(),
                &archive_body,
                UploadInspection::Strict,
                expansion(1024),
            )
            .expect("unsupported method")
            .kind,
            DangerousKind::ArchiveUnsupported
        );

        let mut encrypted = zip(b"hello", 0);
        encrypted[6..8].copy_from_slice(&1u16.to_le_bytes());
        let central = encrypted
            .windows(4)
            .position(|window| window == ZIP_CENTRAL_HEADER)
            .expect("central header");
        encrypted[central + 8..central + 10].copy_from_slice(&1u16.to_le_bytes());
        let encrypted_body = body(&[("data.zip", Some("application/zip"), &encrypted)]);
        assert_eq!(
            super::inspect(
                &headers(),
                &encrypted_body,
                UploadInspection::Strict,
                expansion(1024),
            )
            .expect("encrypted entry")
            .kind,
            DangerousKind::ArchiveUnsupported
        );
    }

    #[test]
    fn local_entries_missing_from_the_central_directory_are_rejected() {
        let mut archive = zip(b"hello", 0);
        let central = archive
            .windows(4)
            .position(|window| window == ZIP_CENTRAL_HEADER)
            .expect("central header");
        let hidden = zip(b"hidden", 0);
        let hidden_end = hidden
            .windows(4)
            .position(|window| window == ZIP_CENTRAL_HEADER)
            .expect("hidden central header");
        let inserted = hidden[..hidden_end].to_vec();
        archive.splice(central..central, inserted.iter().copied());
        let eocd = archive
            .windows(4)
            .position(|window| window == ZIP_END_OF_CENTRAL_DIRECTORY)
            .expect("eocd");
        let offset = u32::from_le_bytes(archive[eocd + 16..eocd + 20].try_into().expect("offset"));
        archive[eocd + 16..eocd + 20]
            .copy_from_slice(&(offset + inserted.len() as u32).to_le_bytes());
        let body = body(&[("data.zip", Some("application/zip"), &archive)]);
        assert_eq!(
            super::inspect(&headers(), &body, UploadInspection::Strict, expansion(1024),)
                .expect("hybrid archive")
                .kind,
            DangerousKind::ArchiveMalformed
        );
    }

    #[test]
    fn archive_expansion_is_ignored_when_disabled() {
        let archive = gzip(&vec![b'a'; 128 * 1024]);
        let body = body(&[("data.tar.gz", Some("application/gzip"), &archive)]);
        assert!(
            super::inspect(
                &headers(),
                &body,
                UploadInspection::Strict,
                UploadExpansion::disabled(),
            )
            .is_none()
        );
    }

    #[test]
    fn unparseable_archive_claims_are_left_to_the_existing_checks() {
        let body = body(&[("data.zip", Some("application/zip"), b"not a zip")]);
        assert!(
            super::inspect(&headers(), &body, UploadInspection::Strict, expansion(1024)).is_none()
        );
    }

    #[test]
    fn malformed_archives_with_a_valid_header_or_eocd_are_rejected() {
        let gzip_body = body(&[("data.gz", Some("application/gzip"), b"\x1f\x8bnot gzip")]);
        let rejection = super::inspect(
            &headers(),
            &gzip_body,
            UploadInspection::Strict,
            expansion(1024),
        )
        .expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::ArchiveMalformed);
        assert_eq!(rejection.status(), StatusCode::BAD_REQUEST);

        let mut zip = vec![0u8; 22];
        zip[18..22].copy_from_slice(&ZIP_CENTRAL_HEADER[..]);
        zip.extend_from_slice(&ZIP_END_OF_CENTRAL_DIRECTORY[..]);
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&4u32.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        let zip_body = body(&[("data.zip", Some("application/zip"), &zip)]);
        let rejection = super::inspect(
            &headers(),
            &zip_body,
            UploadInspection::Strict,
            expansion(1024),
        )
        .expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::ArchiveMalformed);
    }

    #[test]
    fn zip_with_prepended_bytes_is_still_bounded() {
        let archive = zip(&vec![b'a'; 128 * 1024], 8);
        let mut prefixed = b"JUNK".to_vec();
        prefixed.extend_from_slice(&archive);
        let body = body(&[("data.zip", Some("application/zip"), &prefixed)]);
        let rejection = super::inspect(
            &headers(),
            &body,
            UploadInspection::Strict,
            expansion(32 * 1024),
        )
        .expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::ArchiveExpansion);
    }

    #[test]
    fn zip_with_trailing_bytes_is_still_bounded() {
        let mut archive = zip(&vec![b'a'; 128 * 1024], 8);
        archive.extend_from_slice(b"JUNK");
        let body = body(&[("data.zip", Some("application/zip"), &archive)]);
        let rejection = super::inspect(
            &headers(),
            &body,
            UploadInspection::Strict,
            expansion(32 * 1024),
        )
        .expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::ArchiveExpansion);
    }

    #[test]
    fn zip_name_normalization_and_content_detection_are_bounded() {
        let archive = zip(&vec![b'a'; 128 * 1024], 8);
        for (filename, content_type) in [
            ("data.zip ", Some("application/octet-stream")),
            ("data.zip.", Some("application/octet-stream")),
            ("data.bin", Some("application/octet-stream")),
            ("data.zip", None),
        ] {
            let body = body(&[(filename, content_type, &archive)]);
            let rejection = super::inspect(
                &headers(),
                &body,
                UploadInspection::Strict,
                expansion(32 * 1024),
            )
            .expect("rejected");
            assert_eq!(rejection.kind, DangerousKind::ArchiveExpansion);
        }
    }

    #[test]
    fn expansion_budget_is_shared_across_parts() {
        let first = gzip(&vec![b'a'; 64 * 1024]);
        let second = gzip(&vec![b'b'; 64 * 1024]);
        let body = body(&[
            ("first.gz", Some("application/gzip"), &first),
            ("second.gz", Some("application/gzip"), &second),
        ]);
        let rejection = super::inspect(
            &headers(),
            &body,
            UploadInspection::Strict,
            UploadExpansion {
                enabled: true,
                max_bytes: 128 * 1024,
                max_total_bytes: 96 * 1024,
                max_entries: 4096,
            },
        )
        .expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::ArchiveExpansion);
    }

    #[test]
    fn recognises_multipart_content_types() {
        assert!(is_multipart(&headers()));
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("multipart/form-data; boundary=X"),
        );
        assert!(is_multipart(&headers));
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        assert!(!is_multipart(&headers));
    }

    #[test]
    fn benign_uploads_pass() {
        for (filename, media_type, value) in [
            (
                "photo.jpg",
                "image/jpeg",
                b"\xff\xd8\xff\xe0JFIF".as_slice(),
            ),
            ("sheet.pdf", "application/pdf", b"%PDF-1.7\n"),
            ("archive.zip", "application/zip", b"PK\x03\x04"),
            ("report.docx", "application/octet-stream", b"PK\x03\x04"),
        ] {
            let body = body(&[(filename, Some(media_type), value)]);
            assert!(
                inspect_mismatch(&body).is_none(),
                "false positive for {filename} ({media_type})"
            );
        }
    }

    #[test]
    fn script_content_behind_an_image_claim_is_rejected() {
        let body = body(&[(
            "photo.jpg",
            Some("image/jpeg"),
            b"\xff\xd8\xff\xe0<?php system($_GET['cmd']); ?>",
        )]);
        let rejection = inspect_mismatch(&body).expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::Script);
        assert_eq!(rejection.filename, "photo.jpg");
        assert_eq!(rejection.declared.as_deref(), Some("image/jpeg"));
    }

    #[test]
    fn markup_behind_a_pdf_claim_is_rejected() {
        let body = body(&[(
            "document.pdf",
            Some("application/pdf"),
            b"<html><script>alert(1)</script></html>",
        )]);
        let rejection = inspect_mismatch(&body).expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::ActiveWeb);
    }

    #[test]
    fn executable_behind_an_image_claim_is_rejected() {
        let body = body(&[("image.png", Some("image/png"), b"\x7fELF\x02\x01\x01")]);
        let rejection = inspect_mismatch(&body).expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::Executable);
    }

    #[test]
    fn a_safe_extension_is_a_claim_when_the_type_is_generic() {
        let body = body(&[(
            "photo.jpg",
            Some("application/octet-stream"),
            b"<svg onload=alert(1)>",
        )]);
        let rejection = inspect_mismatch(&body).expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::ActiveWeb);
    }

    #[test]
    fn rejects_a_claim_that_hides_a_dangerous_extension() {
        let php = body(&[("shell.php", Some("image/heic"), b"print(1)")]);
        let rejection = inspect(&headers(), &php, UploadInspection::Strict).expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::ClaimMismatch);

        let html = body(&[("photo.jpg", Some("text/html"), b"<html></html>")]);
        let rejection = inspect(&headers(), &html, UploadInspection::Strict).expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::ClaimMismatch);

        // The documented active-type upload keeps passing: the extension
        // promises markup too.
        let page = body(&[("page.html", Some("text/html"), b"<html></html>")]);
        assert!(inspect(&headers(), &page, UploadInspection::Strict).is_none());

        let php_as_html = body(&[(
            "shell.php",
            Some("text/html"),
            b"<html><?php system($_GET['c']); ?></html>",
        )]);
        assert!(inspect_mismatch(&php_as_html).is_some());
        assert!(inspect(&headers(), &php_as_html, UploadInspection::Strict).is_some());

        let html_with_php = body(&[(
            "page.html",
            Some("text/html"),
            b"<html><?php system($_GET['c']); ?></html>",
        )]);
        let rejection =
            inspect(&headers(), &html_with_php, UploadInspection::Strict).expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::Script);
    }

    #[test]
    fn unverifiable_safe_types_still_verify_the_filename_signature() {
        let bytes = body(&[("photo.jpg", Some("image/jxl"), b"not a jpeg")]);
        let rejection = inspect(&headers(), &bytes, UploadInspection::Strict).expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::FormatMismatch);

        let bytes = body(&[("photo.jpg", Some("image/jxl"), b"\xff\xd8\xff\xe0JFIF")]);
        assert!(inspect(&headers(), &bytes, UploadInspection::Strict).is_none());
    }

    #[test]
    fn generic_uploads_are_only_checked_in_strict_mode() {
        let executable_body = body(&[(
            "tool",
            Some("application/octet-stream"),
            b"\x7fELF\x02\x01\x01",
        )]);
        assert!(inspect_mismatch(&executable_body).is_none());
        let rejection =
            inspect(&headers(), &executable_body, UploadInspection::Strict).expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::Executable);

        let script_body = body(&[(
            "notes.txt",
            Some("application/octet-stream"),
            b"<?php echo 'snippet'; ?>",
        )]);
        assert!(inspect_mismatch(&script_body).is_none());
        assert!(inspect(&headers(), &script_body, UploadInspection::Strict).is_some());
    }

    #[test]
    fn explicitly_active_and_executable_claims_are_respected() {
        let html = body(&[(
            "page.html",
            Some("text/html"),
            b"<!doctype html><script>alert(1)</script>",
        )]);
        assert!(inspect_mismatch(&html).is_none());

        let executable = body(&[(
            "installer.exe",
            Some("application/x-msdownload"),
            b"MZ\x90\x00",
        )]);
        assert!(inspect_mismatch(&executable).is_none());
        assert!(inspect(&headers(), &executable, UploadInspection::Strict).is_some());
    }

    #[test]
    fn a_web_file_with_binary_content_is_rejected() {
        let body = body(&[("page.html", Some("text/html"), b"\x7fELF\x02\x01\x01")]);
        assert!(inspect_mismatch(&body).is_some());
    }

    #[test]
    fn leading_whitespace_and_bom_do_not_hide_markup() {
        let body = body(&[(
            "photo.png",
            Some("image/png"),
            b"\xef\xbb\xbf \r\n<?php echo 1;",
        )]);
        assert!(inspect_mismatch(&body).is_some());
    }

    #[test]
    fn invalid_filename_bytes_do_not_hide_an_extension() {
        let mut body = Vec::new();
        body.extend_from_slice(
            b"--X\r\nContent-Disposition: form-data; name=\"file\"; filename=\"",
        );
        body.extend_from_slice(
            b"\xffphoto.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n<?php echo 1;\r\n--X--\r\n",
        );
        let rejection = inspect_mismatch(&body).expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::Script);
    }

    #[test]
    fn a_gif_php_polyglot_is_rejected() {
        let body = body(&[(
            "pixel.gif",
            Some("image/gif"),
            b"GIF89a\x01\x00\x01\x00<?php echo 1; ?>",
        )]);
        let rejection = inspect_mismatch(&body).expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::Script);
    }

    #[test]
    fn a_deep_gif_php_polyglot_is_rejected() {
        let mut value = b"GIF89a\x01\x00\x01\x00".to_vec();
        value.extend(std::iter::repeat_n(b'A', 4096));
        value.extend_from_slice(b"<?php echo 1; ?>");
        let body = body(&[("pixel.gif", Some("image/gif"), &value)]);
        let rejection = inspect_mismatch(&body).expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::Script);
        assert_eq!(rejection.filename, "pixel.gif");
    }

    #[test]
    fn deep_script_markers_are_case_insensitive() {
        let mut value = b"\xff\xd8\xff\xe0JFIF".to_vec();
        value.extend(std::iter::repeat_n(b'\0', 4096));
        value.extend_from_slice(b"<?PHP echo 1; ?>");
        let body = body(&[("photo.jpg", Some("image/jpeg"), &value)]);
        let rejection = inspect_mismatch(&body).expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::Script);
    }

    #[test]
    fn a_large_benign_image_passes() {
        let mut value = b"GIF89a\x01\x00\x01\x00".to_vec();
        value.extend(std::iter::repeat_n(b'\0', 8192));
        let body = body(&[("pixel.gif", Some("image/gif"), &value)]);
        assert!(inspect_mismatch(&body).is_none());
    }

    #[test]
    fn non_file_parts_are_ignored() {
        let mut body = Vec::new();
        body.extend_from_slice(
            b"--X\r\nContent-Disposition: form-data; name=\"comment\"\r\n\r\n<?php echo 1; ?>\r\n--X--\r\n",
        );
        assert!(inspect_mismatch(&body).is_none());
    }

    #[test]
    fn malformed_and_oversized_bodies_are_not_inspected() {
        let mut body =
            b"--X\r\nContent-Disposition: form-data; filename=\"x.jpg\"\r\n\r\n<?php".to_vec();
        assert!(inspect_mismatch(&body).is_none());
        body.extend_from_slice(b"\r\n--X--\r\n");
        assert!(inspect_mismatch(&body).is_some());

        let mut flood = Vec::new();
        for _ in 0..65 {
            flood.extend_from_slice(
                b"--X\r\nContent-Disposition: form-data; filename=\"x.jpg\"\r\n\r\n\x7fELF\r\n",
            );
        }
        flood.extend_from_slice(b"--X--\r\n");
        assert!(inspect_mismatch(&flood).is_none());
    }

    #[test]
    fn every_declared_boundary_interpretation_is_checked() {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("multipart/form-data; boundary=safe; boundary=other"),
        );
        let body = b"--safe\r\nContent-Disposition: form-data; filename=\"safe.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n\xff\xd8\xff\xe0OK\r\n--safe--\r\n--other\r\nContent-Disposition: form-data; filename=\"evil.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n<?php echo 1;\r\n--other--\r\n";
        let rejection = inspect(&headers, body, UploadInspection::Mismatch).expect("rejected");
        assert_eq!(rejection.filename, "evil.jpg");
    }

    #[test]
    fn content_that_is_not_the_claimed_format_is_rejected() {
        for (filename, media_type, value) in [
            ("photo.jpg", "image/jpeg", b"puts \"hi\"".as_slice()),
            ("photo.png", "image/png", b"\xff\xd8\xff\xe0JFIF"),
            ("report.pdf", "application/pdf", b"puts 1\n"),
            ("sheet.docx", "application/octet-stream", b"puts 1\n"),
            ("pixel.gif", "image/gif", b"\x89PNG\r\n\x1a\n"),
            ("photo.jpg", "text/plain", b"echo hi\n"),
        ] {
            let body = body(&[(filename, Some(media_type), value)]);
            let rejection = inspect_mismatch(&body)
                .unwrap_or_else(|| panic!("accepted {filename} ({media_type})"));
            assert_eq!(rejection.kind, DangerousKind::FormatMismatch, "{filename}");
        }
    }

    #[test]
    fn matching_signatures_pass_for_every_verifiable_family() {
        for (filename, media_type, value) in [
            ("a.jpg", "image/jpeg", b"\xff\xd8\xff\xe0JFIF".as_slice()),
            ("a.png", "image/png", b"\x89PNG\r\n\x1a\n"),
            ("a.webp", "image/webp", b"RIFF\x24\x00\x00\x00WEBPVP8 "),
            ("a.gif", "image/gif", b"GIF89a\x01\x00"),
            ("a.bmp", "image/bmp", b"BM\x00\x00\x00\x00"),
            ("a.tiff", "image/tiff", b"II*\x00\x08\x00"),
            ("a.ico", "image/x-icon", b"\x00\x00\x01\x00\x01\x00"),
            ("a.pdf", "application/pdf", b"%PDF-1.7\n"),
            ("a.docx", "application/octet-stream", b"PK\x03\x04docx"),
            (
                "a.doc",
                "application/octet-stream",
                b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1doc",
            ),
            ("a.rtf", "application/rtf", b"{\\rtf1\\ansi"),
            ("a.mp3", "audio/mpeg", b"ID3\x04\x00"),
            ("a.mp4", "video/mp4", b"\x00\x00\x00\x18ftypmp42"),
            ("a.ogg", "audio/ogg", b"OggS\x00\x02"),
            ("a.wav", "audio/wav", b"RIFF\x24\x00\x00\x00WAVEfmt "),
            ("a.avi", "video/x-msvideo", b"RIFF\x24\x00\x00\x00AVI LIST"),
            ("a.flac", "audio/flac", b"fLaC\x00\x00"),
            ("a.webm", "video/webm", b"\x1a\x45\xdf\xa3\x01\x00"),
            ("a.woff", "font/woff", b"wOFF\x00\x01"),
            ("a.woff2", "font/woff2", b"wOF2\x00\x01"),
            ("a.ttf", "font/ttf", b"\x00\x01\x00\x00\x00\x0c"),
            ("a.otf", "font/otf", b"OTTO\x00\x0c"),
        ] {
            let body = body(&[(filename, Some(media_type), value)]);
            assert!(
                inspect_mismatch(&body).is_none(),
                "false positive for {filename} ({media_type})"
            );
        }
    }

    #[test]
    fn a_pdf_header_may_follow_a_short_junk_prefix() {
        let value = b"\xef\xbb\xbfjunk\r\n%PDF-1.4\n";
        let body = body(&[("report.pdf", Some("application/pdf"), value)]);
        assert!(inspect_mismatch(&body).is_none());
    }

    #[test]
    fn unverifiable_safe_claims_are_not_signature_checked() {
        for (filename, media_type) in [("photo.jxl", "image/jxl"), ("track.opus", "audio/x-opus")] {
            let body = body(&[(filename, Some(media_type), b"not that format")]);
            assert!(
                inspect_mismatch(&body).is_none(),
                "signature check applied to {media_type}"
            );
        }
    }

    #[test]
    fn the_signature_check_reads_only_the_leading_bytes() {
        let mut value = b"\xff\xd8\xff\xe0JFIF".to_vec();
        value.extend(std::iter::repeat_n(b'A', 4096));
        let body = body(&[("photo.jpg", Some("image/jpeg"), &value)]);
        assert!(inspect_mismatch(&body).is_none());
    }

    fn uri(path: &str) -> Uri {
        format!("http://example.com{path}").parse().expect("uri")
    }

    fn raw(method: Method, path: &str, content_type: &str, value: &[u8]) -> Option<Rejection> {
        let mut headers = HeaderMap::new();
        if !content_type.is_empty() {
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_str(content_type).expect("type"),
            );
        }
        inspect_raw(
            &method,
            &uri(path),
            &headers,
            value,
            UploadInspection::Mismatch,
            UploadExpansion::default(),
        )
    }

    #[test]
    fn source_and_web_server_config_markers_are_detected() {
        for value in [
            b"import os\nos.system('id')".as_slice(),
            b"from pathlib import Path\nPath('/tmp').write_text('x')",
            b"const fs = require('fs')\nfs.readFileSync('/etc/passwd')",
            b"AddType application/x-httpd-php .jpg",
            b"auto_prepend_file=/tmp/shell.php",
        ] {
            assert!(contains_script_marker(value), "{value:?}");
        }
        assert!(!contains_script_marker(
            b"ordinary notes about imports and classes"
        ));
    }

    #[test]
    fn marker_bytes_inside_compressed_media_do_not_match() {
        let mut value = b"\x89PNG\r\n\x1a\n".to_vec();
        value.extend_from_slice(b"<%u\xae\xd3\x0f<%i#E<?=\xedi\xbb<%\xdd\x1c<%Wt=\x83<%I\x8c\xd9");
        let body = body(&[("photo.png", Some("image/png"), &value)]);
        assert!(inspect_mismatch(&body).is_none());
    }

    #[test]
    fn real_world_images_with_marker_like_bytes_pass() {
        for (filename, media_type, value) in [
            (
                "photo.png",
                "image/png",
                include_bytes!("../tests/fixtures/real-world-infographic.png").as_slice(),
            ),
            (
                "diagram.webp",
                "image/webp",
                include_bytes!("../tests/fixtures/real-world-response-diagram.webp").as_slice(),
            ),
        ] {
            let body = body(&[(filename, Some(media_type), value)]);
            assert!(
                inspect_mismatch(&body).is_none(),
                "{filename} rejected as mismatch"
            );
            assert!(
                inspect(&headers(), &body, UploadInspection::Strict).is_none(),
                "{filename} rejected in strict mode"
            );
        }
    }

    #[test]
    fn asp_and_echo_markers_still_match_when_code_follows() {
        for marker in [
            b"<% out.print(1); %>".as_slice(),
            b"<%= 1 %>",
            b"<%if (x) {}%>",
            b"<%@ page import=\"java.io.*\" %>",
            b"<%! int x; %>",
            b"<%Runtime.getRuntime();%>",
            b"<%response.getWriter().print(1);%>",
            b"<?= $x ?>",
            b"<?=htmlspecialchars($x)?>",
            b"<?= 1 ?>",
            b"<?php echo 1; ?>",
            b"<?PHP echo 1; ?>",
        ] {
            assert!(contains_script_marker(marker), "{marker:?}");
        }
        // An unclosed block is a parse error in ASP and JSP, and compressed
        // pixels produce these openers by chance.
        for marker in [b"<%#i\xff".as_slice(), b"<%=x", b"<% out.print(1);"] {
            assert!(!contains_script_marker(marker), "{marker:?}");
        }
    }

    #[test]
    fn short_tags_are_detected_only_when_the_body_looks_like_code() {
        for value in [
            b"<? system($_GET['cmd']);".as_slice(),
            b"<?$x=$_GET['cmd'];",
            b"<?\n echo 'hi';",
            b"<?phpinfo();",
            b"<?@eval($_GET['cmd']);",
            b"<?@ system('id');",
            b"<?/*x*/system($_GET['cmd']);",
            b"<?/* a */ @ include('x');",
            b"<?//x\nsystem('id');",
            b"<?#x\nsystem('id');",
            b"<?(system)(\"id\");",
            b"<?($f)(1);",
            b"<? \\system('id');",
            b"<? `id`;",
            b"<?=/*c*/system('id') ?>",
            b"\xff\xd8\xff\xe0JFIF<? shell_exec('id');",
            b"\xff\xd8\xff\xe0<?#?><? system($_GET['c']); ?>",
            b"\x89PNG\r\n\x1a\n<?;echo \"RCE-\".(7*6).\"-X\"; echo shell_exec($_GET[\"c\"]); ?>",
            b"<?;;;system('id');?>",
            b"<?{echo shell_exec($_GET['c']);}",
            b"<?!system($_GET['c']);?>",
            b"<?+passthru('id');?>",
            b"<? echo shell_exec($_GET['c']); ?>",
            b"<? print @system('id'); ?>",
            b"<? echo (7*6); ?>",
            b"<?1;system($_GET['c']);?>",
            b"<?'a';echo shell_exec('id');?>",
        ] {
            assert!(contains_short_script_tag(value), "{value:?}");
        }
        for value in [
            b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>".as_slice(),
            b"<?xml version=\"1.0\"?><note>a; system('id');</note>",
            b"<?xpacket begin=\"\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>",
            b"<?mso-application progid=\"Word.Document\"?>",
            b"<? not a tag ?",
            b"<?/* unterminated system('id');",
            b"<? /* only a comment */ ?>",
            b"<?(1)",
            b"<?(system) nonsense",
            b"<?;not code;",
            b"<? echo plainword",
            b"\x3c\x3f\x00\x01\x02",
            b"<?if~",
            b"<?$vp\xff\x00",
            b"<?\\\x1b\x00",
            b"<?Xe(",
            b"<?`id",
            b"<?$x",
        ] {
            assert!(!contains_short_script_tag(value), "{value:?}");
        }
    }

    #[test]
    fn jsp_and_aspnet_server_markers_are_detected() {
        for value in [
            b"<?xml version=\"1.0\"?><jsp:root><jsp:scriptlet>Runtime.getRuntime().exec(\"id\")</jsp:scriptlet></jsp:root>".as_slice(),
            b"<html><script runat=\"server\">Response.Write(1)</script></html>",
            b"<html><script language=\"C#\" runat=server>Response.Write(1)</script></html>",
        ] {
            assert!(contains_script_marker(value), "{value:?}");
        }
        assert!(
            !contains_script_marker(b"<html><script>alert(1)</script></html>"),
            "client-side script tags are not server code"
        );
    }

    #[test]
    fn a_short_tag_behind_an_image_claim_is_rejected() {
        let body = body(&[(
            "photo.jpg",
            Some("image/jpeg"),
            b"\xff\xd8\xff\xe0JFIF<? system($_GET['cmd']); ?>".as_slice(),
        )]);
        let rejection = inspect_mismatch(&body).expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::Script);
    }

    #[test]
    fn a_short_tag_is_detected_even_for_an_unverifiable_safe_type() {
        let body = body(&[(
            "photo.heic",
            Some("image/heic"),
            b"\xff\xd8\xff\xe0<? system('id');".as_slice(),
        )]);
        let rejection = inspect_mismatch(&body).expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::Script);
    }

    #[test]
    fn xml_processing_instructions_in_a_safe_claim_pass() {
        let body = body(&[(
            "report.docx",
            Some("application/octet-stream"),
            b"PK\x03\x04<?xml version=\"1.0\"?><Types/>".as_slice(),
        )]);
        assert!(inspect_mismatch(&body).is_none());
    }

    #[test]
    fn raw_bodies_with_a_dangerous_claim_are_inspected() {
        for (path, content_type, value) in [
            (
                "/upload/polyglot.php",
                "application/x-httpd-php",
                b"<?php eval($_GET['cmd']);?>".as_slice(),
            ),
            (
                "/upload/notes",
                "text/x-php",
                b"\xff\xd8\xff\xe0JFIF<? system('id');",
            ),
            ("/files/shell.PHP", "application/octet-stream", b"<?= 1 ?>"),
            (
                "/upload/polyglot%2Ephp",
                "application/octet-stream",
                b"<?php echo 1;",
            ),
            ("/upload/tool.php", "image/jpeg", b"\x7fELF\x02\x01\x01"),
            ("/upload/tool.sh", "text/plain", b"#!/bin/sh\necho hi"),
        ] {
            let rejection = raw(Method::PUT, path, content_type, value)
                .unwrap_or_else(|| panic!("accepted {path} ({content_type})"));
            assert_eq!(rejection.filename, path.rsplit('/').next().unwrap_or(path));
        }
    }

    #[test]
    fn raw_bodies_without_a_binary_claim_are_not_inspected() {
        for (path, content_type) in [
            ("/api/notes", "application/json"),
            ("/index.html", "text/html"),
        ] {
            assert!(
                raw(Method::POST, path, content_type, b"<?php echo 1;").is_none(),
                "inspected {path} ({content_type})"
            );
        }
    }

    #[test]
    fn safe_raw_claims_still_reject_script_payloads_and_format_mismatches() {
        for (path, content_type) in [
            ("/upload/photo.jpg", "image/jpeg"),
            ("/upload/report.pdf", "application/pdf"),
        ] {
            assert!(
                raw(Method::POST, path, content_type, b"<?php echo 1;").is_some(),
                "accepted script behind {path} ({content_type})"
            );
        }
    }

    #[test]
    fn a_php_route_with_an_ordinary_body_is_not_rejected() {
        let value = b"{\"query\":\"annual report\",\"page\":2}";
        assert!(raw(Method::POST, "/api/items.php", "application/json", value).is_none());
        assert!(
            raw(
                Method::PUT,
                "/upload/polyglot.php",
                "image/jpeg",
                b"JPEGDATA"
            )
            .is_some(),
            "a body that does not start with the claimed image signature must be rejected"
        );
    }

    #[test]
    fn raw_inspection_covers_write_methods_and_skips_the_rest() {
        assert!(raw(Method::POST, "/x.php", "", b"<?php echo 1;").is_some());
        assert!(raw(Method::PUT, "/x.php", "", b"<?php echo 1;").is_some());
        assert!(raw(Method::PATCH, "/x.php", "", b"<?php echo 1;").is_some());
        assert!(raw(Method::GET, "/x.php", "", b"<?php echo 1;").is_none());
    }

    #[test]
    fn raw_inspection_skips_multipart_and_disabled_modes() {
        let headers = headers();
        assert!(
            inspect_raw(
                &Method::POST,
                &uri("/upload/x.php"),
                &headers,
                b"<?php echo 1;",
                UploadInspection::Mismatch,
                UploadExpansion::default(),
            )
            .is_none()
        );
        assert!(
            inspect_raw(
                &Method::PUT,
                &uri("/upload/x.php"),
                &HeaderMap::new(),
                b"<?php echo 1;",
                UploadInspection::Off,
                UploadExpansion::disabled(),
            )
            .is_none()
        );
    }

    #[test]
    fn disabled_inspection_accepts_everything() {
        let body = body(&[("x.jpg", Some("image/jpeg"), b"<?php echo 1;")]);
        assert!(inspect(&headers(), &body, UploadInspection::Off).is_none());
    }

    fn png_header(width: u32, height: u32) -> Vec<u8> {
        let mut value = b"\x89PNG\r\n\x1a\n".to_vec();
        value.extend_from_slice(&13u32.to_be_bytes());
        value.extend_from_slice(b"IHDR");
        value.extend_from_slice(&width.to_be_bytes());
        value.extend_from_slice(&height.to_be_bytes());
        value.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
        value
    }

    fn avif_header(width: u32, height: u32, brand: &[u8; 4]) -> Vec<u8> {
        let mut value = Vec::new();
        value.extend_from_slice(&24u32.to_be_bytes());
        value.extend_from_slice(b"ftyp");
        value.extend_from_slice(brand);
        value.extend_from_slice(&0u32.to_be_bytes());
        value.extend_from_slice(b"mif1");
        value.extend_from_slice(brand);
        value.extend_from_slice(&48u32.to_be_bytes());
        value.extend_from_slice(b"meta");
        value.extend_from_slice(&[0, 0, 0, 0]);
        value.extend_from_slice(&36u32.to_be_bytes());
        value.extend_from_slice(b"iprp");
        value.extend_from_slice(&28u32.to_be_bytes());
        value.extend_from_slice(b"ipco");
        value.extend_from_slice(&20u32.to_be_bytes());
        value.extend_from_slice(b"ispe");
        value.extend_from_slice(&[0, 0, 0, 0]);
        value.extend_from_slice(&width.to_be_bytes());
        value.extend_from_slice(&height.to_be_bytes());
        value
    }

    #[test]
    fn image_dimensions_are_parsed_from_common_headers() {
        assert_eq!(
            image_dimensions(ExpectedFormat::Png, &png_header(100_000, 80_000)),
            Some((100_000, 80_000))
        );

        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&2u16.to_le_bytes());
        gif.extend_from_slice(&3u16.to_le_bytes());
        assert_eq!(image_dimensions(ExpectedFormat::Gif, &gif), Some((2, 3)));

        let mut bmp = vec![0u8; 26];
        bmp[..2].copy_from_slice(b"BM");
        bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
        bmp[18..22].copy_from_slice(&7i32.to_le_bytes());
        bmp[22..26].copy_from_slice(&9i32.to_le_bytes());
        assert_eq!(image_dimensions(ExpectedFormat::Bmp, &bmp), Some((7, 9)));

        let mut jpeg = vec![
            0xff, 0xd8, 0xff, 0xc0, 0x00, 0x11, 0x08, 0x00, 0x02, 0x00, 0x03, 0x03,
        ];
        jpeg.extend_from_slice(&[0u8; 20]);
        assert_eq!(image_dimensions(ExpectedFormat::Jpeg, &jpeg), Some((3, 2)));

        let mut webp = b"RIFF\0\0\0\0WEBPVP8X".to_vec();
        webp.extend_from_slice(&10u32.to_le_bytes());
        webp.extend_from_slice(&[0, 0, 0, 0, 99, 0, 0, 49, 0, 0]);
        assert_eq!(
            image_dimensions(ExpectedFormat::Webp, &webp),
            Some((100, 50))
        );

        let mut tiff = b"II*\0".to_vec();
        tiff.extend_from_slice(&8u32.to_le_bytes());
        tiff.extend_from_slice(&2u16.to_le_bytes());
        tiff.extend_from_slice(&256u16.to_le_bytes());
        tiff.extend_from_slice(&4u16.to_le_bytes());
        tiff.extend_from_slice(&1u32.to_le_bytes());
        tiff.extend_from_slice(&11u32.to_le_bytes());
        tiff.extend_from_slice(&257u16.to_le_bytes());
        tiff.extend_from_slice(&4u16.to_le_bytes());
        tiff.extend_from_slice(&1u32.to_le_bytes());
        tiff.extend_from_slice(&13u32.to_le_bytes());
        tiff.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            image_dimensions(ExpectedFormat::Tiff, &tiff),
            Some((11, 13))
        );

        let mut ico = vec![0u8; 22];
        ico[2] = 1;
        ico[4] = 1;
        ico[6] = 4;
        ico[7] = 5;
        assert_eq!(image_dimensions(ExpectedFormat::Icon, &ico), Some((4, 5)));

        for brand in [*b"avif", *b"heic"] {
            let avif = avif_header(100_000, 80_000, &brand);
            assert_eq!(
                image_dimensions(ExpectedFormat::AvifHeic, &avif),
                Some((100_000, 80_000))
            );
            assert!(ExpectedFormat::AvifHeic.matches(&avif));
        }
        assert!(!ExpectedFormat::AvifHeic.matches(b"not an ISOBMFF image"));
        assert_eq!(
            expected_format(None, "photo.avif"),
            Some(ExpectedFormat::AvifHeic)
        );
        assert_eq!(
            expected_format(None, "photo.heic"),
            Some(ExpectedFormat::AvifHeic)
        );
    }

    #[test]
    fn avif_heic_claims_are_signature_verified() {
        let bad = body(&[("photo.avif", Some("image/avif"), b"not avif")]);
        let rejection = inspect_mismatch(&bad).expect("rejected");
        assert_eq!(rejection.kind, DangerousKind::FormatMismatch);
    }

    #[test]
    fn upload_image_dimensions_are_bounded() {
        let limits = UploadImageLimits {
            max_width: 10_000,
            max_height: 10_000,
            max_pixels: 100_000_000,
        };
        let normal_png = png_header(1_000, 1_000);
        let normal = body(&[("photo.png", Some("image/png"), &normal_png)]);
        assert!(
            super::inspect_with_limits(
                &headers(),
                &normal,
                UploadInspection::Strict,
                UploadExpansion::disabled(),
                limits,
            )
            .is_none()
        );

        let huge_png = png_header(100_000, 100_000);
        let huge = body(&[("photo.png", Some("image/png"), &huge_png)]);
        let rejection = super::inspect_with_limits(
            &headers(),
            &huge,
            UploadInspection::Strict,
            UploadExpansion::disabled(),
            limits,
        )
        .expect("huge image rejected");
        assert_eq!(rejection.kind, DangerousKind::ImageDimensions);
        assert_eq!(rejection.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            rejection.message(),
            "image dimensions exceed the configured limit"
        );

        for (filename, media_type, brand) in [
            ("photo.avif", "image/avif", *b"avif"),
            ("photo.heic", "image/heic", *b"heic"),
        ] {
            let normal_avif = avif_header(1_000, 1_000, &brand);
            let normal_avif_body = body(&[(filename, Some(media_type), &normal_avif)]);
            assert!(
                super::inspect_with_limits(
                    &headers(),
                    &normal_avif_body,
                    UploadInspection::Strict,
                    UploadExpansion::disabled(),
                    limits,
                )
                .is_none(),
                "{media_type} normal image rejected"
            );

            let huge_avif = avif_header(100_000, 100_000, &brand);
            let huge_avif_body = body(&[(filename, Some(media_type), &huge_avif)]);
            let rejection = super::inspect_with_limits(
                &headers(),
                &huge_avif_body,
                UploadInspection::Strict,
                UploadExpansion::disabled(),
                limits,
            )
            .expect("huge AVIF/HEIC rejected");
            assert_eq!(rejection.kind, DangerousKind::ImageDimensions);
        }

        let disabled = UploadImageLimits {
            max_width: 0,
            max_height: 0,
            max_pixels: 0,
        };
        assert!(
            super::inspect_with_limits(
                &headers(),
                &huge,
                UploadInspection::Strict,
                UploadExpansion::disabled(),
                disabled,
            )
            .is_none()
        );
    }

    #[test]
    fn recognized_media_types_and_extensions_are_classified() {
        assert_eq!(claim_for(Some("image/png"), "a.bin"), Claim::Safe);
        assert_eq!(claim_for(Some("image/svg+xml"), "a.png"), Claim::ActiveWeb);
        assert_eq!(claim_for(Some("text/plain"), "a.html"), Claim::ActiveWeb);
        assert_eq!(claim_for(Some("text/plain"), "a.jpg"), Claim::Safe);
        assert_eq!(
            claim_for(Some("application/octet-stream"), "a.jpg."),
            Claim::Safe
        );
        assert_eq!(
            claim_for(Some("application/octet-stream"), "a.jpg "),
            Claim::Safe
        );
        assert_eq!(
            claim_for(Some("application/octet-stream"), "a.jpg\0"),
            Claim::Safe
        );
        assert_eq!(
            claim_for(Some("application/octet-stream"), "a.jp\0g"),
            Claim::Safe
        );
        assert_eq!(
            claim_for(Some("application/octet-stream"), "a.php"),
            Claim::ExplicitDangerous
        );
        assert_eq!(
            claim_for(Some("application/octet-stream"), "a.jspf"),
            Claim::ExplicitDangerous
        );
        assert_eq!(
            claim_for(Some("application/octet-stream"), "a.jspf;"),
            Claim::ExplicitDangerous
        );
        assert_eq!(
            claim_for(Some("application/octet-stream"), "a.jspa"),
            Claim::ExplicitDangerous
        );
        assert_eq!(
            claim_for(Some("application/octet-stream"), "a.jspa;"),
            Claim::ExplicitDangerous
        );
        assert_eq!(claim_for(Some("text/plain"), "a.shtm"), Claim::ActiveWeb);
        assert_eq!(claim_for(Some("text/plain"), "a.shtml;"), Claim::ActiveWeb);
        assert_eq!(
            claim_for(Some("application/octet-stream"), "a.unknown"),
            Claim::Generic
        );
    }

    #[test]
    fn strict_mode_rejects_embedded_script_double_extensions_and_allows_benign_multi_dot() {
        let jpeg = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9";
        let make_body = |filename: &str, ctype: &str, payload: &[u8]| {
            let mut body = Vec::new();
            body.extend_from_slice(
                format!(
                    "--X\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: {ctype}\r\n\r\n"
                )
                .as_bytes(),
            );
            body.extend_from_slice(payload);
            body.extend_from_slice(b"\r\n--X--\r\n");
            body
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            "multipart/form-data; boundary=X".parse().unwrap(),
        );

        for evil in [
            "shell.php.jpg",
            "payload.phtml.png",
            "shell.aspx.gif",
            "x.jsp.jpeg",
        ] {
            let body = make_body(evil, "image/jpeg", jpeg);
            let rejected = inspect(&headers, &body, UploadInspection::Strict)
                .expect("double extension must be rejected in strict mode");
            assert_eq!(rejected.kind, DangerousKind::ClaimMismatch, "{evil}");
        }

        for benign in ["photo.v2.jpg", "doc.pl.jpg", "report.2026.jpeg"] {
            let body = make_body(benign, "image/jpeg", jpeg);
            assert!(
                inspect(&headers, &body, UploadInspection::Strict).is_none(),
                "{benign} must pass"
            );
        }
    }

    #[test]
    fn long_and_comment_prefixed_asp_jsp_scriptlets_are_rejected_behind_jpeg() {
        let jpeg = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9";
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            "multipart/form-data; boundary=X".parse().unwrap(),
        );
        let payloads = [
            format!("hello\n<% out.print(1); /* {} */ %>\n", "A".repeat(120)),
            format!(
                "hello\n<% /* {} */ Runtime.getRuntime().exec(request.getParameter(\"cmd\")); %>\n",
                "X".repeat(120)
            ),
            format!(
                "hello\n<% // {}\nClass.forName(\"java.lang.Runtime\"); %>\n",
                "Y".repeat(90)
            ),
        ];
        for scriptlet in payloads {
            let mut body = Vec::new();
            body.extend_from_slice(
                b"--X\r\nContent-Disposition: form-data; name=\"file\"; filename=\"photo.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n",
            );
            body.extend_from_slice(jpeg);
            body.extend_from_slice(scriptlet.as_bytes());
            body.extend_from_slice(b"\r\n--X--\r\n");
            let rejected = inspect(&headers, &body, UploadInspection::Strict)
                .unwrap_or_else(|| panic!("long scriptlet must be rejected: {scriptlet}"));
            assert_eq!(rejected.kind, DangerousKind::Script);
        }
    }

    #[test]
    fn archive_scanner_catches_markers_split_across_64k_chunks() {
        let mut raw = vec![b'A'; 65_536 - 4];
        raw.extend_from_slice(b"<% Runtime.getRuntime().exec(\"id\"); %>");
        let mut gz = Vec::new();
        {
            use flate2::Compression;
            use flate2::write::GzEncoder;
            use std::io::Write;
            let mut encoder = GzEncoder::new(&mut gz, Compression::default());
            encoder.write_all(&raw).expect("write gzip");
            encoder.finish().expect("finish gzip");
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            "multipart/form-data; boundary=X".parse().unwrap(),
        );
        let mut body = Vec::new();
        body.extend_from_slice(
            b"--X\r\nContent-Disposition: form-data; name=\"file\"; filename=\"archive.gz\"\r\nContent-Type: application/gzip\r\n\r\n",
        );
        body.extend_from_slice(&gz);
        body.extend_from_slice(b"\r\n--X--\r\n");
        let rejected = super::inspect(
            &headers,
            &body,
            UploadInspection::Strict,
            UploadExpansion::default(),
        )
        .expect("split ASP/JSP marker across 64 KiB gzip chunk must be rejected");
        assert_eq!(rejected.kind, DangerousKind::ArchiveContent);
    }

    #[test]
    fn zip_with_local_nonzero_and_central_zero_sizes_is_rejected() {
        // Build a stored ZIP whose local header declares 16 bytes of ELF data
        // while the central directory claims 0 compressed / 0 uncompressed bytes.
        let elf = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        let name = b"bin";
        let mut zip = Vec::new();
        // Local file header
        zip.extend_from_slice(b"PK\x03\x04");
        zip.extend_from_slice(&20u16.to_le_bytes()); // version
        zip.extend_from_slice(&0u16.to_le_bytes()); // flags
        zip.extend_from_slice(&0u16.to_le_bytes()); // method = store
        zip.extend_from_slice(&0u32.to_le_bytes()); // mod time/date
        zip.extend_from_slice(&crc32(elf).to_le_bytes());
        zip.extend_from_slice(&(elf.len() as u32).to_le_bytes()); // local compressed
        zip.extend_from_slice(&(elf.len() as u32).to_le_bytes()); // local uncompressed
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes()); // extra len
        zip.extend_from_slice(name);
        zip.extend_from_slice(elf);
        let cd_offset = zip.len() as u32;
        // Central directory header claiming 0/0 sizes
        zip.extend_from_slice(b"PK\x01\x02");
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes()); // crc = 0
        zip.extend_from_slice(&0u32.to_le_bytes()); // central compressed = 0
        zip.extend_from_slice(&0u32.to_le_bytes()); // central uncompressed = 0
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes()); // local offset
        zip.extend_from_slice(name);
        let cd_size = (zip.len() as u32) - cd_offset;
        // EOCD
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&cd_size.to_le_bytes());
        zip.extend_from_slice(&cd_offset.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());

        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            "multipart/form-data; boundary=X".parse().unwrap(),
        );
        let mut body = Vec::new();
        body.extend_from_slice(
            b"--X\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.zip\"\r\nContent-Type: application/zip\r\n\r\n",
        );
        body.extend_from_slice(&zip);
        body.extend_from_slice(b"\r\n--X--\r\n");
        let rejected = super::inspect(
            &headers,
            &body,
            UploadInspection::Strict,
            UploadExpansion::default(),
        )
        .expect("local/central ZIP size mismatch must be rejected");
        assert_eq!(rejected.kind, DangerousKind::ArchiveMalformed);
    }

    #[test]
    fn bigtiff_oversized_dimensions_are_parsed_and_rejected() {
        // Minimal little-endian BigTIFF with width=50000, height=50000.
        let mut tiff = Vec::new();
        tiff.extend_from_slice(b"II+\x00");
        tiff.extend_from_slice(&8u16.to_le_bytes()); // offset byte size
        tiff.extend_from_slice(&0u16.to_le_bytes()); // reserved
        tiff.extend_from_slice(&16u64.to_le_bytes()); // IFD offset
        // IFD at offset 16: 2 entries
        tiff.extend_from_slice(&2u64.to_le_bytes());
        // Tag 256 (width), type 4 (LONG), count 1, value 50000
        tiff.extend_from_slice(&256u16.to_le_bytes());
        tiff.extend_from_slice(&4u16.to_le_bytes());
        tiff.extend_from_slice(&1u64.to_le_bytes());
        tiff.extend_from_slice(&50_000u32.to_le_bytes());
        tiff.extend_from_slice(&0u32.to_le_bytes());
        // Tag 257 (height), type 4 (LONG), count 1, value 50000
        tiff.extend_from_slice(&257u16.to_le_bytes());
        tiff.extend_from_slice(&4u16.to_le_bytes());
        tiff.extend_from_slice(&1u64.to_le_bytes());
        tiff.extend_from_slice(&50_000u32.to_le_bytes());
        tiff.extend_from_slice(&0u32.to_le_bytes());
        tiff.extend_from_slice(&0u64.to_le_bytes()); // next IFD

        assert_eq!(tiff_dimensions(&tiff), Some((50_000, 50_000)));
    }
}
