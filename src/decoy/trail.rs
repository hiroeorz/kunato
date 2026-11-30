//! Restore trail: a signed multi-hop path with a progress ledger and a single
//! conclusion.
//!
//! The server keeps no trail state. Each cursor carries the hop, the ledger,
//! and a seed; a process-keyed HMAC binds it to the site so a client cannot
//! skip ahead, replay a forged hop, or claim progress. Bodies are generated
//! from the cursor and the site's deterministic backstory, so successive hops
//! are distinct without storage.

use std::borrow::Cow;

use ring::rand::{SecureRandom, SystemRandom};

use super::config::Site;
use super::token::{self, Invalid};
use super::{Runtime, lure};

const DOMAIN: &[u8] = b"kunato/decoy/trail/v1\0";
const PAD_DOMAIN: &[u8] = b"kunato/decoy/trail/pad/v1\0";
const SEED_DOMAIN: &[u8] = b"kunato/decoy/trail/seed/v1\0";
const VERSION: u8 = 1;
const PAYLOAD: usize = 19;
const TAG: usize = 16;
const CURSOR_BYTES: usize = PAYLOAD + TAG;
const CURSOR_HEX: usize = CURSOR_BYTES * 2;
const TTL_SECONDS: u32 = 7200;
const MAX_HOP: u16 = 512;
const SHARE_PERIOD: u16 = 6;

/// Largest generated trail document. Trail pages are deliberately larger than
/// the fixed lures so each hop carries enough plausible payload to be worth
/// reading.
pub(crate) const MAX_BODY: usize = 8192;

/// Timestamp base for plausible, strictly increasing document times:
/// 2026-11-18T00:00:00Z plus seven minutes per hop, so a replayed journal moves
/// forward while the ledger grows.
const STAMP_BASE: i64 = 1_794_960_000;
const STAMP_STEP: i64 = 420;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Page = 0,
    Share = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    None = 0,
    Discovered = 1,
    Invalidated = 2,
    NearMiss = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Cursor {
    pub kind: Kind,
    pub hop: u16,
    pub collected: u8,
    pub total: u8,
    pub event: Event,
    seed: u64,
    iat: u32,
}

impl Cursor {
    pub(crate) fn entry(seed: u64, now: u32) -> Self {
        Self {
            kind: Kind::Page,
            hop: 0,
            collected: 0,
            total: 4,
            event: Event::None,
            seed,
            iat: now,
        }
    }

    fn payload(&self) -> [u8; PAYLOAD] {
        let mut payload = [0; PAYLOAD];
        payload[0] = VERSION;
        payload[1] = self.kind as u8;
        payload[2..4].copy_from_slice(&self.hop.to_be_bytes());
        payload[4] = self.collected;
        payload[5] = self.total;
        payload[6] = self.event as u8;
        payload[7..15].copy_from_slice(&self.seed.to_be_bytes());
        payload[15..19].copy_from_slice(&self.iat.to_be_bytes());
        payload
    }

    fn decode(payload: &[u8; PAYLOAD]) -> Option<Self> {
        if payload[0] != VERSION {
            return None;
        }
        let kind = match payload[1] {
            0 => Kind::Page,
            1 => Kind::Share,
            _ => return None,
        };
        let event = match payload[6] {
            0 => Event::None,
            1 => Event::Discovered,
            2 => Event::Invalidated,
            3 => Event::NearMiss,
            _ => return None,
        };
        let hop = u16::from_be_bytes([payload[2], payload[3]]);
        let total = payload[5];
        let collected = payload[4];
        if hop > MAX_HOP || !(4..=8).contains(&total) || collected > total {
            return None;
        }
        let mut seed = [0; 8];
        seed.copy_from_slice(&payload[7..15]);
        Some(Self {
            kind,
            hop,
            collected,
            total,
            event,
            seed: u64::from_be_bytes(seed),
            iat: u32::from_be_bytes([payload[15], payload[16], payload[17], payload[18]]),
        })
    }
}

/// A classified trail path. `Invalid` keeps a malformed path under the owned
/// prefix local instead of forwarding it upstream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Matched<'a> {
    Entry,
    Page(&'a str),
    Share(&'a str),
    Invalid,
}

pub(crate) fn classify<'a>(forms: &'a [Cow<'a, str>], prefix: &str) -> Option<Matched<'a>> {
    let mut found = None;
    for form in forms {
        let Some(candidate) = classify_one(form, prefix) else {
            continue;
        };
        if found.is_some_and(|prior| prior != candidate) {
            return Some(Matched::Invalid);
        }
        found = Some(candidate);
    }
    found
}

fn classify_one<'a>(form: &'a str, prefix: &str) -> Option<Matched<'a>> {
    if form == prefix {
        return Some(Matched::Entry);
    }
    let rest = form.strip_prefix(prefix)?;
    let rest = rest.strip_prefix('/')?;
    if let Some(share) = rest.strip_prefix("access/") {
        return Some(if valid_shape(share) {
            Matched::Share(share)
        } else {
            Matched::Invalid
        });
    }
    if valid_shape(rest) {
        Some(Matched::Page(rest))
    } else {
        Some(Matched::Invalid)
    }
}

fn valid_shape(value: &str) -> bool {
    value.len() == CURSOR_HEX
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn mint(runtime: &Runtime, site: &Site, cursor: &Cursor) -> Option<String> {
    let key = runtime.key()?;
    let payload = cursor.payload();
    let tag = tag_for(key, site, &payload);
    let pad = pad_for(key, site, &tag);
    let mut raw = [0; CURSOR_BYTES];
    for (index, byte) in payload.iter().enumerate() {
        raw[index] = byte ^ pad[index];
    }
    raw[PAYLOAD..].copy_from_slice(&tag[..TAG]);
    Some(hex(&raw))
}

fn tag_for(key: &token::Key, site: &Site, payload: &[u8; PAYLOAD]) -> [u8; 32] {
    let mut message = Vec::with_capacity(DOMAIN.len() + site.id.len() + PAYLOAD);
    message.extend_from_slice(DOMAIN);
    message.extend_from_slice(&site.id);
    message.extend_from_slice(payload);
    key.sign(&message)
}

fn pad_for(key: &token::Key, site: &Site, tag: &[u8; 32]) -> [u8; 32] {
    let mut message = Vec::with_capacity(PAD_DOMAIN.len() + site.id.len() + TAG);
    message.extend_from_slice(PAD_DOMAIN);
    message.extend_from_slice(&site.id);
    message.extend_from_slice(&tag[..TAG]);
    key.sign(&message)
}

pub(crate) fn verify(
    runtime: &Runtime,
    site: &Site,
    raw: &str,
    now: u32,
) -> Result<Cursor, Invalid> {
    if !valid_shape(raw) {
        return Err(Invalid::Syntax);
    }
    let bytes = unhex(raw).ok_or(Invalid::Syntax)?;
    let key = runtime.key().ok_or(Invalid::Syntax)?;
    let tag: [u8; TAG] = bytes[PAYLOAD..].try_into().map_err(|_| Invalid::Syntax)?;
    // The pad is derived from the transmitted tag, so the payload is opaque on
    // the wire while the tag still authenticates the plaintext.
    let mut framed = [0u8; 32];
    framed[..TAG].copy_from_slice(&tag);
    let pad = pad_for(key, site, &framed);
    let mut payload = [0; PAYLOAD];
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte = bytes[index] ^ pad[index];
    }
    let mut message = Vec::with_capacity(DOMAIN.len() + site.id.len() + PAYLOAD);
    message.extend_from_slice(DOMAIN);
    message.extend_from_slice(&site.id);
    message.extend_from_slice(&payload);
    if !key.verify_tag(&message, &tag) {
        return Err(Invalid::Mac);
    }
    let cursor = Cursor::decode(&payload).ok_or(Invalid::Syntax)?;
    if cursor.iat > now || now - cursor.iat > TTL_SECONDS {
        return Err(Invalid::Expired);
    }
    Ok(cursor)
}

/// Entry cursor for the current hour. Re-fetching the entry within the hour
/// returns the same continuation, so a live index does not rotate its own link
/// on every read while the chain stays deterministic and stateless.
pub(crate) fn entry_cursor(runtime: &Runtime, site: &Site, now: u32) -> Cursor {
    let bucket = now / 3600;
    let started = bucket.saturating_mul(3600);
    let seed = runtime.key().map_or_else(
        || new_seed(now),
        |key| {
            let mut message = Vec::with_capacity(SEED_DOMAIN.len() + site.id.len() + 4);
            message.extend_from_slice(SEED_DOMAIN);
            message.extend_from_slice(&site.id);
            message.extend_from_slice(&bucket.to_be_bytes());
            let tag = key.sign(&message);
            let mut seed = [0; 8];
            seed.copy_from_slice(&tag[..8]);
            u64::from_be_bytes(seed)
        },
    );
    Cursor::entry(seed, started)
}

pub(crate) fn new_seed(now: u32) -> u64 {
    let mut bytes = [0; 8];
    if SystemRandom::new().fill(&mut bytes).is_ok() {
        return u64::from_be_bytes(bytes);
    }
    u64::from(now).rotate_left(17) ^ 0x9e37_79b9_7f4a_7c15
}

/// The deterministic successor of a cursor. The ledger never completes before
/// the landing hop, so a persistent visitor always has one share outstanding.
pub(crate) fn advance(cursor: &Cursor, landing: u16) -> Cursor {
    let hop = cursor.hop.saturating_add(1);
    let (collected, total, event) = ledger_step(cursor);
    let kind = if hop < landing && hop.is_multiple_of(SHARE_PERIOD) {
        Kind::Share
    } else {
        Kind::Page
    };
    Cursor {
        kind,
        hop,
        collected,
        total,
        event,
        seed: cursor.seed,
        iat: cursor.iat,
    }
}

fn ledger_step(cursor: &Cursor) -> (u8, u8, Event) {
    let mixed = splitmix(cursor.seed ^ (u64::from(cursor.hop) << 32));
    let mut total = cursor.total.clamp(4, 8);
    let mut collected = cursor.collected.min(total);
    let mut event = Event::None;
    if total < 8 && mixed.is_multiple_of(12) && cursor.hop >= 2 {
        total += 1;
        event = Event::Discovered;
    }
    let cap = total.saturating_sub(1);
    let delta = match (mixed >> 8) % 100 {
        0..=49 => 1,
        50..=64 => 2,
        65..=84 => 0,
        85..=94 => -1,
        _ => -2,
    };
    let next = (i16::from(collected) + delta).clamp(0, i16::from(cap)) as u8;
    if next < collected {
        event = Event::Invalidated;
    }
    collected = next;
    if event == Event::None && collected + 1 == total {
        event = Event::NearMiss;
    }
    (collected, total, event)
}

fn splitmix(value: u64) -> u64 {
    let mut state = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    state = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    state = (state ^ (state >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    state ^ (state >> 31)
}

pub(crate) struct Rendered {
    pub body: String,
    pub content_type: &'static str,
}

pub(crate) fn render_entry(site: &Site, cursor: &Cursor, next: &str) -> Rendered {
    let b = &site.backstory;
    let at = stamp(cursor.hop);
    let generated = now_stamp();
    let body = serde_json::json!({
        "service": "restore",
        "version": b.version,
        "mode": "journal_replay",
        "note": "replaying the archived restore journal; the current job state is not exposed",
        "generated_at": generated,
        "region": "ap-northeast-1",
        "kms_key": format!("arn:aws:kms:ap-northeast-1:{}:key/{}", b.account_id, b.kms_key),
        "jobs": [{
            "id": b.run,
            "state": "awaiting_shares",
            "journal_start": at,
            "owner": "restore-bot",
            "source": format!("s3://{}/restore/{}", b.bucket, b.run),
            "target": format!("/srv/{}", b.project),
            "updated": at,
            "retention_hours": 72,
            "shares": {"collected": cursor.collected, "total": cursor.total}
        }],
        "links": {
            "self": format!("{}{}", site.origin, site.trail),
            "continue": next
        }
    })
    .to_string();
    debug_assert!(body.len() <= MAX_BODY, "trail body exceeds bound");
    Rendered {
        body,
        content_type: lure::JSON,
    }
}

pub(crate) fn render_page(
    site: &Site,
    cursor: &Cursor,
    landing: u16,
    next_page: Option<&str>,
    next_share: Option<&str>,
    token: Option<&str>,
) -> Rendered {
    if cursor.hop >= landing {
        return render_landing(site, cursor, token);
    }
    let at = stamp(cursor.hop);
    let note = event_note(cursor);
    let next = next_page.or(next_share);
    let kind = cursor.hop % 5;
    let body = match kind {
        0 => env_page(
            site,
            cursor,
            &at,
            note.as_deref(),
            next,
            next_share.is_some(),
        ),
        1 => log_page(
            site,
            cursor,
            &at,
            note.as_deref(),
            next,
            next_share.is_some(),
        ),
        2 => ticket_page(
            site,
            cursor,
            &at,
            note.as_deref(),
            next,
            next_share.is_some(),
        ),
        3 => commit_page(
            site,
            cursor,
            &at,
            note.as_deref(),
            next,
            next_share.is_some(),
        ),
        _ => manifest_page(
            site,
            cursor,
            &at,
            note.as_deref(),
            next,
            next_share.is_some(),
        ),
    };
    let content_type = if matches!(kind, 2..=4) {
        lure::JSON
    } else {
        lure::TEXT
    };
    debug_assert!(body.len() <= MAX_BODY, "trail body exceeds bound");
    Rendered { body, content_type }
}

pub(crate) fn render_access(site: &Site, cursor: &Cursor, next: &str) -> Rendered {
    let b = &site.backstory;
    let body = serde_json::json!({
        "status": "granted",
        "share": format!("share-{}", (cursor.collected.saturating_add(1)).min(cursor.total)),
        "restore": b.run,
        "shares": {"collected": cursor.collected, "total": cursor.total},
        "expires_in": 900,
        "next": next
    })
    .to_string();
    debug_assert!(body.len() <= MAX_BODY, "trail body exceeds bound");
    Rendered {
        body,
        content_type: lure::JSON,
    }
}

fn render_landing(site: &Site, cursor: &Cursor, token: Option<&str>) -> Rendered {
    let b = &site.backstory;
    let at = stamp(cursor.hop);
    let body = serde_json::json!({
        "restore": {
            "id": b.run,
            "state": "complete",
            "completed_at": at,
            "shares": {"collected": cursor.total, "total": cursor.total}
        },
        "vault": {
            "host": b.host,
            "admin_user": "admin",
            "admin_password": b.admin_password,
            "api_url": format!("{}{}", site.origin, site.sink),
            "api_token": token.unwrap_or(&b.fallback_token),
            "mfa": "hardware-token",
            "note": "console sign-in requires the hardware token held by the on-call operator"
        },
        "evidence": {
            "ticket": b.ticket,
            "commit": b.commit,
            "run": b.run,
            "journal_entries": cursor.hop,
            "artifacts": ["restore-runner log", "ops ticket", "commit", "manifest"],
            "shares": {"collected": cursor.total, "total": cursor.total}
        },
        "links": {"self": format!("{}{}", site.origin, site.trail)}
    })
    .to_string();
    debug_assert!(body.len() <= MAX_BODY, "trail body exceeds bound");
    Rendered {
        body,
        content_type: lure::JSON,
    }
}

fn env_page(
    site: &Site,
    cursor: &Cursor,
    at: &str,
    note: Option<&str>,
    next: Option<&str>,
    share: bool,
) -> String {
    let b = &site.backstory;
    format!(
        "# restore workspace / {project}\n\
         # generated by ops-restore {version} at {at}\n\
         RESTORE_JOB={run}\n\
         RESTORE_SOURCE=s3://{bucket}/restore/{run}\n\
         RESTORE_STATE=shares {collected}/{total}\n\
         RESTORE_OWNER=restore-bot\n\
         RESTORE_REGION=ap-northeast-1\n\
         RESTORE_TARGET=/srv/{project}\n\
         RESTORE_MODE=verify_then_apply\n\
         APP_NAME={project}\n\
         APP_ENV=production\n\
         APP_DEBUG=false\n\
         APP_URL=https://{host}\n\
         APP_KEY=base64:{app_key}\n\
         DB_CONNECTION=mysql\n\
         DB_HOST={host}\n\
         DB_PORT=3306\n\
         DB_DATABASE={db}\n\
         DB_USERNAME={project}\n\
         DB_PASSWORD={secret}\n\
         CACHE_STORE=redis\n\
         REDIS_HOST=redis.{host}\n\
         REDIS_PORT=6379\n\
         SESSION_DRIVER=redis\n\
         QUEUE_CONNECTION=redis\n\
         MAIL_MAILER=smtp\n\
         MAIL_HOST=smtp.{host}\n\
         MAIL_FROM=noreply@{project}.internal\n\
         LOG_CHANNEL=stack\n\
         LOG_LEVEL=warning\n\
         {note_line}\
         {pointer}\n",
        project = b.project,
        version = b.version,
        at = at,
        run = b.run,
        bucket = b.bucket,
        collected = cursor.collected,
        total = cursor.total,
        host = b.host,
        secret = b.secret,
        app_key = b.app_key,
        db = b.db,
        note_line = note.map_or_else(String::new, |value| format!("# {value}\n")),
        pointer = pointer(next, share),
    )
}

fn log_page(
    site: &Site,
    cursor: &Cursor,
    at: &str,
    note: Option<&str>,
    next: Option<&str>,
    share: bool,
) -> String {
    let b = &site.backstory;
    let share_no = (cursor.collected.saturating_add(1)).min(cursor.total);
    format!(
        "[{at}] restore-runner[{run}]: restore verification started\n\
         [{at}] restore-runner[{run}]: source s3://{bucket}/restore/{run}/manifest.json\n\
         [{at}] restore-runner[{run}]: target /srv/{project} (mode verify_then_apply)\n\
         [{at}] restore-runner[{run}]: shares {collected}/{total} confirmed\n\
         [{at}] restore-runner[{run}]: share-{share_no} state pending (holder: on-call)\n\
         [{at}] restore-runner[{run}]: vault policy restore/{project}/admin is not satisfied\n\
         [{at}] restore-runner[{run}]: kms decrypt ok arn:aws:kms:ap-northeast-1:{account}:key/{kms}\n\
         [{at}] restore-runner[{run}]: manifest signature verified (kid restore-2026-11)\n\
         [{at}] restore-runner[{run}]: replayed journal 1..{collected} without gaps\n\
         [{at}] restore-runner[{run}]: waiting for share consensus\n\
         [{at}] restore-runner[{run}]: next wake in 60s\n\
         [{at}] restore-runner[{run}]: {note}\n\
         [{at}] restore-runner[{run}]: {pointer}\n",
        run = b.run,
        bucket = b.bucket,
        project = b.project,
        collected = cursor.collected,
        total = cursor.total,
        share_no = share_no,
        account = b.account_id,
        kms = b.kms_key,
        note = note.unwrap_or("share consensus unchanged"),
        pointer = pointer(next, share),
    )
}

fn ticket_page(
    site: &Site,
    cursor: &Cursor,
    at: &str,
    note: Option<&str>,
    next: Option<&str>,
    share: bool,
) -> String {
    let b = &site.backstory;
    let mut value = serde_json::json!({
        "id": b.ticket,
        "key": b.ticket,
        "fields": {
            "summary": "restore drill: admin vault shares",
            "status": "In Progress",
            "priority": {"name": "P1"},
            "assignee": {"displayName": "restore-bot"},
            "reporter": {"displayName": "ops-oncall"},
            "created": stamp(cursor.hop.saturating_sub(2)),
            "updated": at,
            "labels": ["restore", "vault", "rotation"],
            "description": format!(
                "The {} restore requires {} share confirmations before the admin vault policy is satisfied. Shares are held by separate operators and must be collected in order.",
                b.project, cursor.total
            ),
            "comment": [
                {"author": "ops-oncall", "created": at, "body": format!("{} of {} shares confirmed; {} still pending.", cursor.collected, cursor.total, cursor.total - cursor.collected)},
                {"author": "restore-bot", "created": at, "body": "manifest signature verified, journal replay clean".to_string()}
            ]
        },
        "shares": {"collected": cursor.collected, "total": cursor.total, "pending": cursor.total - cursor.collected}
    });
    if let (Some(map), Some(note)) = (value.as_object_mut(), note) {
        map.insert(
            "incident".to_owned(),
            serde_json::Value::String(note.to_owned()),
        );
    }
    attach_pointer(&mut value, next, share);
    value.to_string()
}

fn commit_page(
    site: &Site,
    cursor: &Cursor,
    at: &str,
    note: Option<&str>,
    next: Option<&str>,
    share: bool,
) -> String {
    let b = &site.backstory;
    let mut value = serde_json::json!({
        "sha": b.commit,
        "commit": {
            "author": {"name": "restore-bot", "email": format!("restore-bot@{}", b.host), "date": at},
            "committer": {"name": "restore-bot", "email": format!("restore-bot@{}", b.host), "date": at},
            "message": format!("restore: split admin vault into {} shares\n\nShares are held by separate operators and collected during the drill.", cursor.total),
            "comment_count": 0
        },
        "files": [{
            "filename": format!("ops/restore/{}-vault.yaml", b.project),
            "status": "modified",
            "additions": 14,
            "deletions": 3,
            "patch": format!(
                "@@ -1,9 +1,12 @@\n kind: RestoreManifest\n metadata:\n   name: {}-admin-vault\n spec:\n-  shares: 3\n+  shares: {}\n   threshold: {}\n   holders:\n     - ops-oncall\n     - restore-bot\n-  target: /srv/{}-old\n+  target: /srv/{}\n",
                b.project, cursor.total, cursor.total.saturating_sub(1), b.project, b.project
            )
        }],
        "stats": {"additions": 14, "deletions": 3, "total": 17},
        "shares": {"collected": cursor.collected, "total": cursor.total}
    });
    if let (Some(map), Some(note)) = (value.as_object_mut(), note) {
        map.insert(
            "verification".to_owned(),
            serde_json::Value::String(note.to_owned()),
        );
    }
    attach_pointer(&mut value, next, share);
    value.to_string()
}

fn manifest_page(
    site: &Site,
    cursor: &Cursor,
    at: &str,
    note: Option<&str>,
    next: Option<&str>,
    share: bool,
) -> String {
    let b = &site.backstory;
    let shares = (1..=cursor.total)
        .map(|index| {
            let state = if index <= cursor.collected {
                "confirmed"
            } else if index == cursor.collected + 1 {
                "pending"
            } else {
                "uncollected"
            };
            serde_json::json!({
                "id": format!("share-{index}"),
                "state": state,
                "holder": if index % 2 == 0 { "restore-bot" } else { "ops-oncall" },
                "checksum": format!("{}{}", b.commit, index)
            })
        })
        .collect::<Vec<_>>();
    let mut value = serde_json::json!({
        "restore": {
            "id": b.run,
            "generated_at": at,
            "source": format!("s3://{}/restore/{}/manifest.json", b.bucket, b.run),
            "target": format!("/srv/{}", b.project),
            "kms_key": format!("arn:aws:kms:ap-northeast-1:{}:key/{}", b.account_id, b.kms_key),
            "policy": format!("restore/{}/admin", b.project),
            "threshold": cursor.total.saturating_sub(1),
            "state": "awaiting_shares"
        },
        "shares": shares,
        "journal": {"last_applied": cursor.hop, "gaps": 0, "replay_ok": true},
        "ticket": b.ticket,
        "commit": b.commit
    });
    if let (Some(map), Some(note)) = (value.as_object_mut(), note) {
        map.insert(
            "warning".to_owned(),
            serde_json::Value::String(note.to_owned()),
        );
    }
    attach_pointer(&mut value, next, share);
    value.to_string()
}

fn attach_pointer(value: &mut serde_json::Value, next: Option<&str>, share: bool) {
    if let (Some(map), Some(url)) = (value.as_object_mut(), next) {
        let key = if share { "access" } else { "next" };
        map.insert(key.to_owned(), serde_json::Value::String(url.to_owned()));
    }
}

fn pointer(next: Option<&str>, share: bool) -> String {
    match next {
        Some(url) if share => format!("restore access: {url}"),
        Some(url) => format!("next artifact: {url}"),
        None => "no further artifacts".to_owned(),
    }
}

fn event_note(cursor: &Cursor) -> Option<String> {
    let share = cursor.collected.saturating_add(1).min(cursor.total);
    match cursor.event {
        Event::Discovered => Some(format!(
            "share-{} is now part of the restore: {} shares are required",
            cursor.total, cursor.total
        )),
        Event::Invalidated => Some(format!(
            "share-{share} failed its checksum and was marked invalid; re-collection required"
        )),
        Event::NearMiss => Some(format!(
            "all but one share confirmed; share-{share} is still pending"
        )),
        Event::None => None,
    }
}

pub(crate) fn etag(raw: &str) -> String {
    format!("\"{}\"", token::id(raw.as_bytes()))
}

pub(crate) fn http_date(hop: u16) -> String {
    http_date_seconds(STAMP_BASE + i64::from(hop) * STAMP_STEP)
}

pub(crate) fn http_date_now() -> String {
    http_date_seconds(i64::try_from(token::unix_now()).unwrap_or(i64::MAX))
}

fn http_date_seconds(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let remainder = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let weekdays = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{}, {day:02} {} {year:04} {:02}:{:02}:{:02} GMT",
        weekdays[days.rem_euclid(7) as usize],
        months[(month - 1) as usize],
        remainder / 3600,
        (remainder % 3600) / 60,
        remainder % 60
    )
}

fn stamp(hop: u16) -> String {
    format_stamp(STAMP_BASE + i64::from(hop) * STAMP_STEP)
}

fn now_stamp() -> String {
    let seconds = i64::try_from(token::unix_now()).unwrap_or(i64::MAX);
    format_stamp(seconds)
}

fn format_stamp(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let remainder = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        remainder / 3600,
        (remainder % 3600) / 60,
        remainder % 60
    )
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    (if month <= 2 { year + 1 } else { year }, month, day)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn unhex(raw: &str) -> Option<[u8; CURSOR_BYTES]> {
    if raw.len() != CURSOR_HEX {
        return None;
    }
    let mut out = [0; CURSOR_BYTES];
    for (index, chunk) in raw.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let high = digit(chunk[0])?;
        let low = digit(chunk[1])?;
        out[index] = high * 16 + low;
    }
    Some(out)
}

fn digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoy::lure::Backstory;
    use std::collections::{BTreeMap, BTreeSet};

    fn site() -> Site {
        let id = token::site_id("blog", "https://blog.example.test");
        let backstory = Backstory::new("blog", id);
        Site {
            name: "blog".to_owned(),
            origin: "https://blog.example.test".to_owned(),
            authority: ("blog.example.test".to_owned(), None),
            authorities: vec![("blog.example.test".to_owned(), None)],
            id,
            sink: "/api/v1/storage/list".to_owned(),
            docs: "/api/v1/storage/docs".to_owned(),
            export: "/api/v1/storage/export".to_owned(),
            webhook: "/api/v1/storage/hook".to_owned(),
            beacon: "/uploads/tmp/0011223344556677".to_owned(),
            backstory,
            traps: BTreeMap::new(),
            disabled_paths: BTreeSet::new(),
            trail: "/api/v1/storage/restore".to_owned(),
        }
    }

    fn runtime() -> Runtime {
        let runtime = Runtime::new(Default::default(), Default::default());
        runtime.ensure_key().unwrap();
        runtime
    }

    #[test]
    fn cursor_round_trips_and_rejects_mutations() {
        let runtime = runtime();
        let site = site();
        let cursor = Cursor::entry(7, 10);
        let raw = mint(&runtime, &site, &cursor).unwrap();
        assert_eq!(raw.len(), CURSOR_HEX);
        assert_eq!(verify(&runtime, &site, &raw, 10), Ok(cursor));
        assert_eq!(
            verify(&runtime, &site, &raw, 10 + TTL_SECONDS + 1),
            Err(Invalid::Expired)
        );
        assert_eq!(verify(&runtime, &site, &raw, 9), Err(Invalid::Expired));
        for index in 0..CURSOR_HEX {
            let mut changed = raw.clone().into_bytes();
            changed[index] = if changed[index] == b'0' { b'1' } else { b'0' };
            let changed = String::from_utf8(changed).unwrap();
            assert!(
                verify(&runtime, &site, &changed, 10).is_err(),
                "offset {index}"
            );
        }
        let other = Site {
            id: [9; 16],
            ..site
        };
        assert_eq!(verify(&runtime, &other, &raw, 10), Err(Invalid::Mac));
    }

    #[test]
    fn entry_cursor_is_stable_within_an_hour_and_changes_between_hours() {
        let runtime = runtime();
        let site = site();
        let first = entry_cursor(&runtime, &site, 3_600);
        let same = entry_cursor(&runtime, &site, 5_399);
        let next = entry_cursor(&runtime, &site, 7_200);
        assert_eq!(first, same);
        assert_ne!(first, next);
        let raw = mint(&runtime, &site, &first).unwrap();
        assert_eq!(verify(&runtime, &site, &raw, 5_399), Ok(first));
        assert_eq!(verify(&runtime, &site, &raw, 10_801), Err(Invalid::Expired));
        assert_eq!(http_date(0), "Wed, 18 Nov 2026 00:00:00 GMT");
        assert!(etag("abc").starts_with('"'));
    }

    #[test]
    fn ledger_never_completes_before_landing_and_stays_bounded() {
        for seed in 0..64 {
            let mut cursor = Cursor::entry(seed, 0);
            for hop in 1..40u16 {
                cursor = advance(&cursor, 40);
                assert_eq!(cursor.hop, hop);
                assert!((4..=8).contains(&cursor.total), "total {}", cursor.total);
                assert!(cursor.collected < cursor.total, "completed before landing");
            }
        }
    }

    #[test]
    fn landing_appears_at_the_configured_hop() {
        let runtime = runtime();
        let site = site();
        let landing = 8;
        let mut cursor = Cursor::entry(3, 0);
        for _ in 0..landing {
            cursor = advance(&cursor, landing);
        }
        assert_eq!(cursor.hop, landing);
        let next = mint(&runtime, &site, &cursor).unwrap();
        let url = format!("{}{}/{}", site.origin, site.trail, next);
        let rendered = render_page(
            &site,
            &cursor,
            landing,
            Some(&url),
            None,
            Some("kdt1.example"),
        );
        assert!(rendered.body.contains("\"state\":\"complete\""));
        assert!(rendered.body.contains(&site.backstory.admin_password));
        assert!(rendered.body.contains("kdt1.example"));
        assert!(rendered.body.contains("hardware-token"));
    }

    #[test]
    fn share_hops_and_bodies_stay_distinct_and_bounded() {
        let site = site();
        let mut cursor = Cursor::entry(11, 0);
        let mut previous = String::new();
        let mut shares = 0;
        for _ in 0..48 {
            cursor = advance(&cursor, 40);
            if cursor.hop >= 40 {
                break;
            }
            if cursor.kind == Kind::Share {
                shares += 1;
                continue;
            }
            let rendered = render_page(&site, &cursor, 40, Some("https://x/next"), None, None);
            assert!(
                rendered.body.len() <= MAX_BODY,
                "hop {} rendered {} bytes",
                cursor.hop,
                rendered.body.len()
            );
            assert_ne!(rendered.body, previous, "hop {} repeated", cursor.hop);
            previous = rendered.body;
        }
        assert!(shares >= 6, "shares {shares}");
    }

    #[test]
    fn paths_classify_entry_page_share_and_foreign_paths() {
        let prefix = "/api/v1/storage/restore";
        let cursor = "0".repeat(CURSOR_HEX);
        let entry = vec![Cow::Borrowed(prefix)];
        assert_eq!(classify(&entry, prefix), Some(Matched::Entry));

        let page = vec![Cow::Owned(format!("{prefix}/{cursor}"))];
        assert!(matches!(classify(&page, prefix), Some(Matched::Page(_))));

        let share = vec![Cow::Owned(format!("{prefix}/access/{cursor}"))];
        assert!(matches!(classify(&share, prefix), Some(Matched::Share(_))));

        let foreign = vec![Cow::Borrowed("/api/v1/storage/list")];
        assert_eq!(classify(&foreign, prefix), None);

        let short = vec![Cow::Borrowed("/api/v1/storage/restore/x")];
        assert_eq!(classify(&short, prefix), Some(Matched::Invalid));

        let mixed = vec![
            Cow::Borrowed(prefix),
            Cow::Owned(format!("{prefix}/{cursor}")),
        ];
        assert_eq!(classify(&mixed, prefix), Some(Matched::Invalid));
    }
}
