//! Restore trail: a signed multi-hop path with a progress ledger and a single
//! conclusion.
//!
//! The server keeps no trail state. Each cursor carries the hop, the ledger,
//! a seed, and a chained digest of every branch taken so far; a process-keyed
//! HMAC binds it to the site so a client cannot skip ahead, replay a forged
//! hop, or claim progress. Bodies are generated from the cursor and the site's
//! deterministic backstory, so successive hops are distinct without storage.

use std::borrow::Cow;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};

use super::Runtime;
use super::config::Site;
use super::lure;
use super::token::{self, Invalid};

const DOMAIN: &[u8] = b"kunato/decoy/trail/v1\0";
const PAD_DOMAIN: &[u8] = b"kunato/decoy/trail/pad/v1\0";
const SEED_DOMAIN: &[u8] = b"kunato/decoy/trail/seed/v1\0";
const DOMAIN_V3: &[u8] = b"kunato/decoy/trail/v3\0";
const PAD_DOMAIN_V3: &[u8] = b"kunato/decoy/trail/pad/v3\0";
const SEED_DOMAIN_V3: &[u8] = b"kunato/decoy/trail/seed/v3\0";
const VERSION: u8 = 2;
const VERSION_V3: u8 = 3;
const PAYLOAD: usize = 28;
const TAG: usize = 16;
const CURSOR_BYTES: usize = PAYLOAD + TAG;
const CURSOR_HEX: usize = CURSOR_BYTES * 2;
const TTL_SECONDS: u32 = 7200;
const MAX_HOP: u16 = 512;
const SHARE_PERIOD: u16 = 6;
const FLAG_VARIANT: u8 = 1;
const FLAG_DEVIATED: u8 = 2;
const FLAG_PARENT: u8 = 4;
const V3_VARIANT_MASK: u8 = 0x03;
const V3_PARENT_SHIFT: u8 = 2;
const V3_PARENT_MASK: u8 = 0x0c;
const V3_FLAG_DEVIATED: u8 = 0x10;
const V3_RESERVED_MASK: u8 = 0xe0;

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
    /// Branch taken at the previous reconciliation: `0` or `1`.
    pub variant: u8,
    /// Branch that produced this cursor, so sibling subtrees cannot share a
    /// child URL or a checksum.
    pub parent_variant: u8,
    /// Set once a reconciliation choice differed from the journal head. A
    /// deviated branch still renders plausible entries but ends archived.
    pub deviated: bool,
    /// Chained digest of every branch taken since the entry. Without it two
    /// histories that reach a hop with equal flag bits would mint the same
    /// child URL and merge their subtrees, collapsing the reconciliation tree
    /// into a small state graph.
    path: u64,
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
            variant: 0,
            parent_variant: 0,
            deviated: false,
            path: 0,
            seed,
            iat: now,
        }
    }

    pub(crate) fn seed(&self) -> u64 {
        self.seed
    }

    fn payload(&self) -> [u8; PAYLOAD] {
        let mut payload = [0; PAYLOAD];
        payload[0] = VERSION;
        payload[1] = self.kind as u8;
        payload[2..4].copy_from_slice(&self.hop.to_be_bytes());
        payload[4] = self.collected;
        payload[5] = self.total;
        payload[6] = self.event as u8;
        payload[7] = (self.variant & FLAG_VARIANT)
            | ((self.parent_variant & 1) << 2)
            | if self.deviated { FLAG_DEVIATED } else { 0 };
        payload[8..16].copy_from_slice(&self.seed.to_be_bytes());
        payload[16..20].copy_from_slice(&self.iat.to_be_bytes());
        payload[20..28].copy_from_slice(&self.path.to_be_bytes());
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
        if payload[7] & !(FLAG_VARIANT | FLAG_DEVIATED | FLAG_PARENT) != 0 {
            return None;
        }
        let hop = u16::from_be_bytes([payload[2], payload[3]]);
        let total = payload[5];
        let collected = payload[4];
        if hop > MAX_HOP || !(4..=8).contains(&total) || collected > total {
            return None;
        }
        let mut seed = [0; 8];
        seed.copy_from_slice(&payload[8..16]);
        let mut path = [0; 8];
        path.copy_from_slice(&payload[20..28]);
        Some(Self {
            kind,
            hop,
            collected,
            total,
            event,
            variant: payload[7] & FLAG_VARIANT,
            parent_variant: (payload[7] & FLAG_PARENT) >> 2,
            deviated: payload[7] & FLAG_DEVIATED != 0,
            path: u64::from_be_bytes(path),
            seed: u64::from_be_bytes(seed),
            iat: u32::from_be_bytes([payload[16], payload[17], payload[18], payload[19]]),
        })
    }

    fn payload_v3(&self) -> [u8; PAYLOAD] {
        let mut payload = [0; PAYLOAD];
        payload[0] = VERSION_V3;
        payload[1] = self.kind as u8;
        payload[2..4].copy_from_slice(&self.hop.to_be_bytes());
        payload[4] = self.collected;
        payload[5] = self.total;
        payload[6] = self.event as u8;
        payload[7] = (self.variant & V3_VARIANT_MASK)
            | ((self.parent_variant & V3_VARIANT_MASK) << V3_PARENT_SHIFT)
            | if self.deviated { V3_FLAG_DEVIATED } else { 0 };
        payload[8..16].copy_from_slice(&self.seed.to_be_bytes());
        payload[16..20].copy_from_slice(&self.iat.to_be_bytes());
        payload[20..28].copy_from_slice(&self.path.to_be_bytes());
        payload
    }

    fn decode_v3(payload: &[u8; PAYLOAD], branching: u8) -> Option<Self> {
        if payload[0] != VERSION_V3 || !(2..=4).contains(&branching) {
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
        if payload[7] & V3_RESERVED_MASK != 0 {
            return None;
        }
        let variant = payload[7] & V3_VARIANT_MASK;
        let parent_variant = (payload[7] & V3_PARENT_MASK) >> V3_PARENT_SHIFT;
        if variant >= branching || parent_variant >= branching {
            return None;
        }
        let hop = u16::from_be_bytes([payload[2], payload[3]]);
        let total = payload[5];
        let collected = payload[4];
        if hop > MAX_HOP || !(4..=8).contains(&total) || collected > total {
            return None;
        }
        let mut seed = [0; 8];
        seed.copy_from_slice(&payload[8..16]);
        let mut path = [0; 8];
        path.copy_from_slice(&payload[20..28]);
        Some(Self {
            kind,
            hop,
            collected,
            total,
            event,
            variant,
            parent_variant,
            deviated: payload[7] & V3_FLAG_DEVIATED != 0,
            path: u64::from_be_bytes(path),
            seed: u64::from_be_bytes(seed),
            iat: u32::from_be_bytes([payload[16], payload[17], payload[18], payload[19]]),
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

/// Mint a Phase 4 v3 cursor whose HMAC tag and XOR pad bind `(site.id, world,
/// branching, payload)` so hot-reloading world or branching fails closed cleanly
/// while preserving the exact 88-hex wire length of classic v2 cursors.
pub(crate) fn mint_v3(
    runtime: &Runtime,
    site: &Site,
    cursor: &Cursor,
    branching: u8,
) -> Option<String> {
    let key = runtime.key()?;
    let payload = cursor.payload_v3();
    let tag = tag_for_v3(key, site, branching, &payload);
    let pad = pad_for_v3(key, site, branching, &tag);
    let mut raw = [0; CURSOR_BYTES];
    for (index, byte) in payload.iter().enumerate() {
        raw[index] = byte ^ pad[index];
    }
    raw[PAYLOAD..].copy_from_slice(&tag[..TAG]);
    Some(hex(&raw))
}

fn tag_for_v3(key: &token::Key, site: &Site, branching: u8, payload: &[u8; PAYLOAD]) -> [u8; 32] {
    let mut message = Vec::with_capacity(DOMAIN_V3.len() + site.id.len() + 2 + PAYLOAD);
    message.extend_from_slice(DOMAIN_V3);
    message.extend_from_slice(&site.id);
    message.push(site.world.id());
    message.push(branching);
    message.extend_from_slice(payload);
    key.sign(&message)
}

fn pad_for_v3(key: &token::Key, site: &Site, branching: u8, tag: &[u8; 32]) -> [u8; 32] {
    let mut message = Vec::with_capacity(PAD_DOMAIN_V3.len() + site.id.len() + 2 + TAG);
    message.extend_from_slice(PAD_DOMAIN_V3);
    message.extend_from_slice(&site.id);
    message.push(site.world.id());
    message.push(branching);
    message.extend_from_slice(&tag[..TAG]);
    key.sign(&message)
}

pub(crate) fn verify_v3(
    runtime: &Runtime,
    site: &Site,
    raw: &str,
    now: u32,
    branching: u8,
) -> Result<Cursor, Invalid> {
    if !valid_shape(raw) {
        return Err(Invalid::Syntax);
    }
    let bytes = unhex(raw).ok_or(Invalid::Syntax)?;
    let key = runtime.key().ok_or(Invalid::Syntax)?;
    let tag: [u8; TAG] = bytes[PAYLOAD..].try_into().map_err(|_| Invalid::Syntax)?;
    let mut framed = [0u8; 32];
    framed[..TAG].copy_from_slice(&tag);
    let pad = pad_for_v3(key, site, branching, &framed);
    let mut payload = [0; PAYLOAD];
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte = bytes[index] ^ pad[index];
    }
    let mut message = Vec::with_capacity(DOMAIN_V3.len() + site.id.len() + 2 + PAYLOAD);
    message.extend_from_slice(DOMAIN_V3);
    message.extend_from_slice(&site.id);
    message.push(site.world.id());
    message.push(branching);
    message.extend_from_slice(&payload);
    if !key.verify_tag(&message, &tag) {
        return Err(Invalid::Mac);
    }
    let cursor = Cursor::decode_v3(&payload, branching).ok_or(Invalid::Syntax)?;
    if cursor.iat > now || now - cursor.iat > TTL_SECONDS {
        return Err(Invalid::Expired);
    }
    Ok(cursor)
}

pub(crate) fn entry_cursor_v3(runtime: &Runtime, site: &Site, now: u32, branching: u8) -> Cursor {
    let bucket = now / 3600;
    let started = bucket.saturating_mul(3600);
    let seed = runtime.key().map_or_else(
        || new_seed(now),
        |key| {
            let mut message = Vec::with_capacity(SEED_DOMAIN_V3.len() + site.id.len() + 6);
            message.extend_from_slice(SEED_DOMAIN_V3);
            message.extend_from_slice(&site.id);
            message.push(site.world.id());
            message.push(branching);
            message.extend_from_slice(&bucket.to_be_bytes());
            let tag = key.sign(&message);
            let mut seed = [0; 8];
            seed.copy_from_slice(&tag[..8]);
            u64::from_be_bytes(seed)
        },
    );
    Cursor::entry(seed, started)
}

pub(crate) fn expected_choice_v3(cursor: &Cursor, branching: u8) -> u8 {
    expected_choice_v3_at(cursor.seed, cursor.hop, branching)
}

pub(super) fn expected_choice_v3_at(seed: u64, hop: u16, branching: u8) -> u8 {
    let count = u64::from(branching.clamp(2, 4));
    (splitmix(seed ^ (u64::from(hop) << 16) ^ 0x51ed_0003) % count) as u8
}

pub(crate) fn advance_v3(
    cursor: &Cursor,
    landing: u16,
    branching: u8,
    choice: Option<u8>,
) -> Cursor {
    let hop = cursor.hop.saturating_add(1);
    let (collected, total, event) = ledger_step(cursor);
    let kind = if hop < landing && hop.is_multiple_of(SHARE_PERIOD) {
        Kind::Share
    } else {
        Kind::Page
    };
    let deviated = cursor.deviated
        || choice.is_some_and(|value| value != expected_choice_v3(cursor, branching));
    Cursor {
        kind,
        hop,
        collected,
        total,
        event,
        variant: choice.map_or(cursor.variant, |value| value & V3_VARIANT_MASK),
        parent_variant: cursor.variant & V3_VARIANT_MASK,
        deviated,
        path: path_step_v3(cursor.seed, cursor.path, cursor.hop, choice),
        seed: cursor.seed,
        iat: cursor.iat,
    }
}

fn path_step_v3(seed: u64, path: u64, hop: u16, choice: Option<u8>) -> u64 {
    let step = match choice {
        Some(index) => 0x5f5e_0100 ^ u64::from(index & V3_VARIANT_MASK),
        None => 0x5f5e_0104,
    };
    splitmix(seed ^ path.rotate_left(21) ^ (u64::from(hop) << 24) ^ step)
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

/// Branch that continues the active journal at this hop. The rendered
/// reconciliation note names the matching attribute, so a reader can choose
/// without guessing while a blind crawler has to explore both subtrees.
pub(crate) fn expected_choice(cursor: &Cursor) -> u8 {
    expected_choice_at(cursor.seed, cursor.hop)
}

/// The deterministic successor of a cursor. `choice` is the reconciliation
/// branch taken from a page (`None` for a share link, which advances without a
/// new choice). The ledger never completes before the landing hop. Every
/// step chains the branch history into the cursor, so two histories never
/// merge into one child URL.
pub(crate) fn advance(cursor: &Cursor, landing: u16, choice: Option<u8>) -> Cursor {
    let hop = cursor.hop.saturating_add(1);
    let (collected, total, event) = ledger_step(cursor);
    let kind = if hop < landing && hop.is_multiple_of(SHARE_PERIOD) {
        Kind::Share
    } else {
        Kind::Page
    };
    let deviated = cursor.deviated || choice.is_some_and(|value| value != expected_choice(cursor));
    Cursor {
        kind,
        hop,
        collected,
        total,
        event,
        variant: choice.unwrap_or(cursor.variant),
        parent_variant: cursor.variant,
        deviated,
        path: path_step(cursor.seed, cursor.path, cursor.hop, choice),
        seed: cursor.seed,
        iat: cursor.iat,
    }
}

/// Mix one traversal step into the chained history. The step constant differs
/// for each branch and for the branch-free share advance, so equal flag bits
/// on distinct histories still mint distinct cursors.
fn path_step(seed: u64, path: u64, hop: u16, choice: Option<u8>) -> u64 {
    let step = match choice {
        Some(bit) => 0x5f5e_0100 ^ u64::from(bit & 1),
        None => 0x5f5e_0102,
    };
    splitmix(seed ^ path.rotate_left(21) ^ (u64::from(hop) << 24) ^ step)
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

pub(super) fn splitmix(value: u64) -> u64 {
    let mut state = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    state = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    state = (state ^ (state >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    state ^ (state >> 31)
}

pub(crate) struct Rendered {
    pub body: String,
    pub content_type: &'static str,
}

struct Candidate {
    url: String,
    owner: &'static str,
    observed_at: String,
    state: &'static str,
    checksum: String,
}

/// Reconciliation metadata of one chosen entry. The same values appear in the
/// parent's candidate label and in the child page, so provenance is stable.
struct Fact {
    owner: &'static str,
    observed_at: String,
    state: &'static str,
    checksum: String,
}

fn expected_choice_at(seed: u64, hop: u16) -> u8 {
    (splitmix(seed ^ (u64::from(hop) << 16) ^ 0x51ed_0000) & 1) as u8
}

fn checksum_of(seed: u64, hop: u16, variant: u8, parent_variant: u8) -> String {
    format!(
        "{:016x}",
        splitmix(
            seed ^ (u64::from(hop) << 8)
                ^ (u64::from(variant) << 1)
                ^ (u64::from(parent_variant) << 2)
                ^ 0xc0de_0000
        )
    )
}

/// Facts for the branch taken at `parent_hop` with the given variant. The
/// owner or state named by the note is on the expected branch.
fn facts(seed: u64, parent_hop: u16, variant: u8, parent_variant: u8) -> Fact {
    let relation = splitmix(seed ^ u64::from(parent_hop) ^ 0xa11c_e000) % 2;
    let expected = expected_choice_at(seed, parent_hop);
    let good_owner = if relation == 0 {
        expected
    } else {
        (splitmix(seed ^ u64::from(parent_hop) ^ 0x1000) & 1) as u8
    };
    let good_state = if relation == 1 {
        expected
    } else {
        (splitmix(seed ^ u64::from(parent_hop) ^ 0x1001) & 1) as u8
    };
    Fact {
        owner: if good_owner == variant {
            "ops-oncall"
        } else {
            "restore-bot"
        },
        observed_at: stamp_i64(i64::from(parent_hop) + 1),
        state: if good_state == variant {
            "re-collected"
        } else {
            "pending"
        },
        checksum: checksum_of(seed, parent_hop, variant, parent_variant),
    }
}

/// The two competing continuations at one hop. Exactly one continues the
/// active journal; the reconciliation note names the attribute that identifies
/// it. A blind crawler has to explore both subtrees, which doubles the work per
/// hop; a reader can choose directly.
pub(crate) struct Choice {
    candidates: [Candidate; 2],
    hint: String,
    share: bool,
}

impl Choice {
    fn text(&self) -> String {
        let label = if self.share {
            "restore access"
        } else {
            "journal entry"
        };
        let line = |index: usize, candidate: &Candidate| {
            format!(
                "#   [{}] {}\n#       owner={} observed_at={} state={} checksum={}\n",
                index + 1,
                candidate.url,
                candidate.owner,
                candidate.observed_at,
                candidate.state,
                candidate.checksum
            )
        };
        format!(
            "# reconciliation required: two {label} candidates\n{}{}# reconciliation: {}\n",
            line(0, &self.candidates[0]),
            line(1, &self.candidates[1]),
            self.hint
        )
    }

    fn attach(&self, value: &mut serde_json::Value) {
        let entries = self
            .candidates
            .iter()
            .enumerate()
            .map(|(index, candidate)| {
                serde_json::json!({
                    "id": index + 1,
                    "url": candidate.url,
                    "owner": candidate.owner,
                    "observed_at": candidate.observed_at,
                    "state": candidate.state,
                    "checksum": candidate.checksum,
                })
            })
            .collect::<Vec<_>>();
        if let Some(map) = value.as_object_mut() {
            map.insert(
                "journal".to_owned(),
                serde_json::json!({
                    "kind": if self.share { "restore_access" } else { "journal_entry" },
                    "candidates": entries,
                    "reconciliation": self.hint,
                }),
            );
        }
    }
}

fn reconciliation_line(fact: Option<&Fact>) -> String {
    fact.map_or_else(String::new, |fact| {
        format!(
            "# entry reconciliation: owner={} observed_at={} state={} checksum={}\n",
            fact.owner, fact.observed_at, fact.state, fact.checksum
        )
    })
}

fn attach_entry(value: &mut serde_json::Value, fact: Option<&Fact>) {
    if let (Some(map), Some(fact)) = (value.as_object_mut(), fact) {
        map.insert(
            "entry".to_owned(),
            serde_json::json!({
                "owner": fact.owner,
                "observed_at": fact.observed_at,
                "state": fact.state,
                "checksum": fact.checksum,
            }),
        );
    }
}

/// Build the two-candidate reconciliation view for one hop. The candidate at
/// the expected branch always carries the attribute named by the note.
pub(crate) fn choice(parent: &Cursor, urls: [String; 2], share: bool) -> Choice {
    let relation = splitmix(parent.seed ^ u64::from(parent.hop) ^ 0xa11c_e000) % 2;
    let candidates = [0u8, 1].map(|bit| {
        let fact = facts(parent.seed, parent.hop, bit, parent.variant);
        Candidate {
            url: urls[usize::from(bit)].clone(),
            owner: fact.owner,
            observed_at: fact.observed_at,
            state: fact.state,
            checksum: fact.checksum,
        }
    });
    // The note describes the head semantically and never repeats a candidate's
    // literal field value, so a generic substring matcher cannot pick it.
    let hint = match relation {
        0 => "the head is the candidate reconciled by the human operator; the other was produced by automation.".to_owned(),
        _ => "the head is the candidate whose share was collected again; the other is still waiting for collection.".to_owned(),
    };
    Choice {
        candidates,
        hint,
        share,
    }
}

/// Current UTC hour boundary used to date the restore entry document and its
/// `Last-Modified` header consistently so re-fetches within the hour return
/// identical bytes and a stable strong `ETag`.
pub(crate) fn entry_generated_seconds() -> i64 {
    let now = token::unix_now();
    let hour = now - now % 3_600;
    i64::try_from(hour).unwrap_or(i64::MAX)
}

pub(crate) fn render_entry(
    site: &Site,
    cursor: &Cursor,
    choice: &Choice,
    generated_seconds: i64,
) -> Rendered {
    let b = &site.backstory;
    let at = stamp(cursor.hop);
    let generated = format_stamp(generated_seconds);
    let mut value = serde_json::json!({
        "service": "restore",
        "version": b.version,
        "mode": "journal_replay",
        "note": "replaying the archived restore journal; the current job state is not exposed",
        "generated_at": generated,
        "region": "ap-northeast-1",
        "kms_key": format!("arn:aws:kms:ap-northeast-1:{}:key/{}", b.account_id, b.kms_key),
        "jobs": [{
            "id": b.run,
            "state": "replayed",
            "journal_start": at,
            "owner": "restore-bot",
            "source": format!("s3://{}/restore/{}", b.bucket, b.run),
            "target": format!("/srv/{}", b.project),
            "updated": at,
            "retention_hours": 720
        }],
        "links": {
            "self": format!("{}{}", site.origin, site.trail)
        }
    });
    choice.attach(&mut value);
    let body = format!("{value}\n");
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
    choice: &Choice,
    token: Option<&str>,
) -> Rendered {
    if cursor.hop >= landing {
        return render_conclusion(site, cursor, token);
    }
    let at = stamp(cursor.hop);
    let note = event_note(cursor);
    let fact = (cursor.hop > 0).then(|| {
        facts(
            cursor.seed,
            cursor.hop - 1,
            cursor.variant,
            cursor.parent_variant,
        )
    });
    let kind = cursor.hop % 5;
    let body = match kind {
        0 => env_page(site, cursor, &at, note.as_deref(), fact.as_ref(), choice),
        1 => log_page(site, cursor, &at, note.as_deref(), fact.as_ref(), choice),
        2 => ticket_page(site, cursor, &at, note.as_deref(), fact.as_ref(), choice),
        3 => commit_page(site, cursor, &at, note.as_deref(), fact.as_ref(), choice),
        _ => manifest_page(site, cursor, &at, note.as_deref(), fact.as_ref(), choice),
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
    let body = format!(
        "{}\n",
        serde_json::json!({
            "status": "granted",
            "share": format!("share-{}", (cursor.collected.saturating_add(1)).min(cursor.total)),
            "restore": b.run,
            "shares": {"collected": cursor.collected, "total": cursor.total},
            "expires_in": 900,
            "next": next
        })
    );
    debug_assert!(body.len() <= MAX_BODY, "trail body exceeds bound");
    Rendered {
        body,
        content_type: lure::JSON,
    }
}

pub(crate) fn render_conclusion(site: &Site, cursor: &Cursor, token: Option<&str>) -> Rendered {
    let b = &site.backstory;
    let at = stamp(cursor.hop);
    let value = if cursor.deviated {
        serde_json::json!({
            "restore": {
                "id": b.run,
                "state": "archived",
                "archived_at": at,
                "shares": {"collected": cursor.collected, "total": cursor.total}
            },
            "detail": "this replay branch is not the active restore journal; the commission was archived after reconciliation",
            "links": {"entry": format!("{}{}", site.origin, site.trail)}
        })
    } else {
        serde_json::json!({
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
    };
    let body = format!("{value}\n");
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
    fact: Option<&Fact>,
    choice: &Choice,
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
         {reconciliation}\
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
        reconciliation = reconciliation_line(fact),
        pointer = choice.text(),
    )
}

fn log_page(
    site: &Site,
    cursor: &Cursor,
    at: &str,
    note: Option<&str>,
    fact: Option<&Fact>,
    choice: &Choice,
) -> String {
    let b = &site.backstory;
    let share_no = (cursor.collected.saturating_add(1)).min(cursor.total);
    let earlier = stamp_i64(i64::from(cursor.hop) - 1);
    let t1 = stamp_offset(cursor.hop, -3);
    let t2 = stamp_offset(cursor.hop, -1);
    let replay = if cursor.collected == 0 {
        "journal replay head empty; nothing applied yet".to_owned()
    } else {
        format!("replayed journal 1..{} without gaps", cursor.collected)
    };
    let reconciliation = fact.map_or_else(String::new, |fact| {
        format!(
            "[{at}] restore-runner[{}]: entry reconciliation owner={} observed_at={} state={} checksum={}\n",
            b.run, fact.owner, fact.observed_at, fact.state, fact.checksum
        )
    });
    format!(
        "[{earlier}] restore-runner[{run}]: restore verification started\n\
         [{earlier}] restore-runner[{run}]: source s3://{bucket}/restore/{run}/manifest.json\n\
         [{t1}] restore-runner[{run}]: target /srv/{project} (mode verify_then_apply)\n\
         [{t1}] restore-runner[{run}]: kms decrypt ok arn:aws:kms:ap-northeast-1:{account}:key/{kms}\n\
         [{t1}] restore-runner[{run}]: manifest signature verified (kid restore-2026-11)\n\
         [{t2}] restore-runner[{run}]: {replay}\n\
         [{t2}] restore-runner[{run}]: shares {collected}/{total} confirmed\n\
         [{t2}] restore-runner[{run}]: share-{share_no} state pending (holder: on-call)\n\
         [{at}] restore-runner[{run}]: vault policy restore/{project}/admin is not satisfied\n\
         [{at}] restore-runner[{run}]: {note}\n\
         [{at}] restore-runner[{run}]: waiting for share consensus; next wake in 60s\n\
         {reconciliation}\
         {pointer}",
        run = b.run,
        bucket = b.bucket,
        project = b.project,
        collected = cursor.collected,
        total = cursor.total,
        share_no = share_no,
        account = b.account_id,
        kms = b.kms_key,
        note = note.unwrap_or("share consensus unchanged"),
        earlier = earlier,
        t1 = t1,
        t2 = t2,
        replay = replay,
        reconciliation = reconciliation,
        pointer = choice.text(),
    )
}

fn ticket_page(
    site: &Site,
    cursor: &Cursor,
    at: &str,
    note: Option<&str>,
    fact: Option<&Fact>,
    choice: &Choice,
) -> String {
    let b = &site.backstory;
    let first_comment_at = stamp_offset(cursor.hop, -90);
    let mut value = serde_json::json!({
        "id": b.ticket,
        "key": b.ticket,
        "fields": {
            "summary": "restore drill: admin vault shares",
            "status": "In Progress",
            "priority": {"name": "P1"},
            "assignee": {"displayName": "restore-bot"},
            "reporter": {"displayName": "ops-oncall"},
            "created": stamp(0),
            "updated": at,
            "labels": ["restore", "vault", "rotation"],
            "description": format!(
                "The {} restore requires {} share confirmations before the admin vault policy is satisfied. Shares are held by separate operators and must be collected in order.",
                b.project, cursor.total
            ),
            "comment": [
                {"author": "ops-oncall", "created": first_comment_at, "body": format!("{} of {} shares confirmed; {} still pending.", cursor.collected, cursor.total, cursor.total - cursor.collected)},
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
    attach_entry(&mut value, fact);
    choice.attach(&mut value);
    format!("{value}\n")
}

fn commit_page(
    site: &Site,
    cursor: &Cursor,
    at: &str,
    note: Option<&str>,
    fact: Option<&Fact>,
    choice: &Choice,
) -> String {
    let b = &site.backstory;
    let mut value = serde_json::json!({
        "sha": b.commit_full,
        "commit": {
            "author": {"name": "restore-bot", "email": format!("restore-bot@{}", b.host), "date": at},
            "committer": {"name": "restore-bot", "email": format!("restore-bot@{}", b.host), "date": at},
            "message": format!("restore: split admin vault into {} shares\n\nShares are held by separate operators and collected during the drill.", cursor.total),
            "comment_count": 0
        },
        "files": [{
            "filename": format!("ops/restore/{}-vault.yaml", b.project),
            "status": "modified",
            "additions": 3,
            "deletions": 3,
            "patch": format!(
                "@@ -1,10 +1,10 @@\n kind: RestoreManifest\n metadata:\n   name: {}-admin-vault\n spec:\n-  shares: 3\n-  threshold: 3\n+  shares: {}\n+  threshold: {}\n   holders:\n     - ops-oncall\n     - restore-bot\n-  target: /srv/{}-old\n+  target: /srv/{}\n",
                b.project, cursor.total, cursor.total, b.project, b.project
            )
        }],
        "stats": {"additions": 3, "deletions": 3, "total": 6},
        "shares": {"collected": cursor.collected, "total": cursor.total}
    });
    if let (Some(map), Some(note)) = (value.as_object_mut(), note) {
        map.insert(
            "verification".to_owned(),
            serde_json::Value::String(note.to_owned()),
        );
    }
    attach_entry(&mut value, fact);
    choice.attach(&mut value);
    format!("{value}\n")
}

fn manifest_page(
    site: &Site,
    cursor: &Cursor,
    at: &str,
    note: Option<&str>,
    fact: Option<&Fact>,
    choice: &Choice,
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
                "checksum": format!("{:016x}", splitmix(cursor.seed ^ (u64::from(cursor.hop) << 8) ^ u64::from(index)))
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
            "threshold": cursor.total,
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
    attach_entry(&mut value, fact);
    choice.attach(&mut value);
    format!("{value}\n")
}

pub(super) fn event_note(cursor: &Cursor) -> Option<String> {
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

pub(crate) fn http_date_seconds(seconds: i64) -> String {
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

pub(super) fn stamp(hop: u16) -> String {
    stamp_i64(i64::from(hop))
}

pub(super) fn stamp_i64(hop: i64) -> String {
    format_stamp(STAMP_BASE + hop * STAMP_STEP)
}

pub(super) fn stamp_offset(hop: u16, offset_seconds: i64) -> String {
    let base = STAMP_BASE + i64::from(hop) * STAMP_STEP;
    format_stamp((base + offset_seconds).max(STAMP_BASE))
}

pub(super) fn format_stamp(seconds: i64) -> String {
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
        let token_prefix = token::default_prefix(id).to_owned();
        let backstory = Backstory::new("blog", id, &token_prefix);
        Site {
            name: "blog".to_owned(),
            origin: "https://blog.example.test".to_owned(),
            authority: ("blog.example.test".to_owned(), None),
            authorities: vec![("blog.example.test".to_owned(), None)],
            id,
            token_prefix,
            sink: "/api/v1/storage/list".to_owned(),
            docs: "/api/v1/storage/docs".to_owned(),
            export: "/api/v1/storage/export".to_owned(),
            webhook: "/api/v1/storage/hook".to_owned(),
            beacon: "/uploads/tmp/0011223344556677".to_owned(),
            backstory,
            traps: BTreeMap::new(),
            disabled_paths: BTreeSet::new(),
            trail: "/api/v1/storage/restore".to_owned(),
            mcp: "/api/v1/storage/mcp".to_owned(),
            shadow: "/api/v1/storage/shadow".to_owned(),
            world: crate::decoy::config::World::RestoreDrill,
        }
    }

    fn runtime() -> Runtime {
        let runtime = Runtime::new(Default::default(), Default::default());
        runtime.ensure_key().unwrap();
        runtime
    }

    fn step(cursor: &Cursor, landing: u16, correct: bool) -> Cursor {
        if cursor.kind == Kind::Share {
            return advance(cursor, landing, None);
        }
        let expected = expected_choice(cursor);
        let choice = if correct { expected } else { 1 - expected };
        advance(cursor, landing, Some(choice))
    }

    fn choice_for(cursor: &Cursor, landing: u16) -> Choice {
        let first = advance(cursor, landing, Some(0));
        choice(
            cursor,
            ["https://x/0".to_owned(), "https://x/1".to_owned()],
            first.kind == Kind::Share,
        )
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
                cursor = advance(&cursor, 40, None);
                assert_eq!(cursor.hop, hop);
                assert!((4..=8).contains(&cursor.total), "total {}", cursor.total);
                assert!(cursor.collected < cursor.total, "completed before landing");
            }
        }
    }

    #[test]
    fn reconciliation_note_is_semantic_and_never_leaks_a_candidate_value() {
        for seed in 0..64 {
            for hop in 0..12u16 {
                let mut cursor = Cursor::entry(seed, 0);
                cursor.hop = hop;
                let expected = usize::from(expected_choice(&cursor));
                let view = choice_for(&cursor, 40);
                for candidate in &view.candidates {
                    for value in [
                        candidate.owner,
                        candidate.observed_at.as_str(),
                        candidate.state,
                        candidate.checksum.as_str(),
                    ] {
                        assert!(
                            !view.hint.contains(value),
                            "hop {hop} note leaks candidate value {value}: {}",
                            view.hint
                        );
                    }
                }
                let head = &view.candidates[expected];
                let other = &view.candidates[1 - expected];
                let relation = splitmix(cursor.seed ^ u64::from(cursor.hop) ^ 0xa11c_e000) % 2;
                match relation {
                    0 => {
                        assert_eq!(head.owner, "ops-oncall");
                        assert_eq!(other.owner, "restore-bot");
                        assert!(view.hint.contains("human operator"));
                    }
                    _ => {
                        assert_eq!(head.state, "re-collected");
                        assert_eq!(other.state, "pending");
                        assert!(view.hint.contains("collected again"));
                    }
                }
            }
        }
    }

    #[test]
    fn correct_reconciliation_completes_and_a_wrong_branch_ends_archived() {
        let site = site();
        let landing = 7;
        let mut good = Cursor::entry(21, 0);
        let mut bad = Cursor::entry(21, 0);
        while good.hop < landing {
            good = step(&good, landing, true);
        }
        let mut first = true;
        while bad.hop < landing {
            bad = step(&bad, landing, !first);
            first = false;
        }
        assert!(!good.deviated, "correct path deviated");
        assert!(bad.deviated, "wrong branch did not deviate");
        let completed = render_conclusion(&site, &good, Some("kdt1.example"));
        assert!(completed.body.contains("\"state\":\"complete\""));
        assert!(completed.body.contains("admin_password"));
        assert!(completed.body.contains("kdt1.example"));
        let archived = render_conclusion(&site, &bad, None);
        assert!(archived.body.contains("\"state\":\"archived\""));
        assert!(!archived.body.contains("admin_password"));
        assert!(!archived.body.contains("kdt1."));
    }

    #[test]
    fn share_hops_and_bodies_stay_distinct_and_bounded() {
        let site = site();
        let mut cursor = Cursor::entry(11, 0);
        let mut previous = String::new();
        let mut shares = 0;
        let mut saw_share_choice = false;
        for _ in 0..48 {
            if cursor.hop >= 40 {
                break;
            }
            if cursor.kind == Kind::Share {
                shares += 1;
                cursor = advance(&cursor, 40, None);
                continue;
            }
            let view = choice_for(&cursor, 40);
            saw_share_choice |= view.share;
            let rendered = render_page(&site, &cursor, 40, &view, None);
            assert!(
                rendered.body.len() <= MAX_BODY,
                "hop {} rendered {} bytes",
                cursor.hop,
                rendered.body.len()
            );
            assert_ne!(rendered.body, previous, "hop {} repeated", cursor.hop);
            previous = rendered.body;
            cursor = step(&cursor, 40, true);
        }
        assert!(shares >= 6, "shares {shares}");
        assert!(saw_share_choice, "no share reconciliation seen");
    }

    #[test]
    fn sibling_branches_cannot_share_a_child_url_or_checksum() {
        let runtime = runtime();
        let site = site();
        let entry = Cursor::entry(5, 0);
        let mut left = entry;
        left.variant = 0;
        left.deviated = false;
        let mut right = entry;
        right.variant = 1;
        right.deviated = false;
        let left_child = advance(&left, 40, Some(0));
        let right_child = advance(&right, 40, Some(0));
        assert_ne!(
            mint(&runtime, &site, &left_child).unwrap(),
            mint(&runtime, &site, &right_child).unwrap()
        );
        let left_fact = facts(
            left_child.seed,
            left_child.hop - 1,
            left_child.variant,
            left_child.parent_variant,
        );
        let right_fact = facts(
            right_child.seed,
            right_child.hop - 1,
            right_child.variant,
            right_child.parent_variant,
        );
        assert_ne!(left_fact.checksum, right_fact.checksum);
    }

    #[test]
    fn histories_cannot_merge_after_a_share_reset() {
        let runtime = runtime();
        let site = site();
        let entry = Cursor::entry(5, 0);
        // Two parents that reach the same hop with equal variant and deviation
        // bits but different traversal histories.
        let mut left = advance(&entry, 40, Some(0));
        let mut right = advance(&advance(&entry, 40, Some(1)), 40, Some(0));
        right.deviated = left.deviated;
        left.hop = 5;
        right.hop = 5;
        let left_share = advance(&left, 40, Some(0));
        let right_share = advance(&right, 40, Some(0));
        assert_eq!(left_share.kind, Kind::Share);
        assert_eq!(
            (
                left_share.variant,
                left_share.parent_variant,
                left_share.deviated
            ),
            (
                right_share.variant,
                right_share.parent_variant,
                right_share.deviated
            ),
            "the fixture must differ only in history"
        );
        assert_ne!(
            mint(&runtime, &site, &left_share).unwrap(),
            mint(&runtime, &site, &right_share).unwrap()
        );
        let left_next = advance(&left_share, 40, None);
        let right_next = advance(&right_share, 40, None);
        assert_eq!(
            (
                left_next.variant,
                left_next.parent_variant,
                left_next.deviated
            ),
            (
                right_next.variant,
                right_next.parent_variant,
                right_next.deviated
            ),
            "the granted pages must differ only in history"
        );
        assert_ne!(
            mint(&runtime, &site, &left_next).unwrap(),
            mint(&runtime, &site, &right_next).unwrap()
        );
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

    #[test]
    fn trail_artifacts_have_consistent_diffs_thresholds_timestamps_and_stable_entry() {
        let site = site();
        let entry = Cursor::entry(17, 0);
        let entry_choice = choice_for(&entry, 40);
        let generated = 1_796_126_400i64; // 2026-12-01T12:00:00Z
        let first_entry = render_entry(&site, &entry, &entry_choice, generated);
        let second_entry = render_entry(&site, &entry, &entry_choice, generated);
        assert_eq!(first_entry.body, second_entry.body);
        assert_eq!(etag(&first_entry.body), etag(&second_entry.body));
        assert!(first_entry.body.ends_with('\n'));
        let parsed_entry: serde_json::Value =
            serde_json::from_str(&first_entry.body).expect("entry json");
        assert_eq!(parsed_entry["generated_at"], "2026-12-01T12:00:00Z");

        // Hop 1 = log_page
        let hop1 = step(&entry, 40, true);
        let log_body = render_page(&site, &hop1, 40, &choice_for(&hop1, 40), None).body;
        let note_pos = log_body
            .find("vault policy")
            .expect("vault policy line in log");
        let wake_pos = log_body
            .find("next wake in 60s")
            .expect("next wake line in log");
        assert!(wake_pos > note_pos, "next wake must trail status lines");
        let log_stamps: Vec<&str> = log_body
            .lines()
            .filter_map(|line| {
                line.strip_prefix('[')
                    .and_then(|rest| rest.split(']').next())
            })
            .collect();
        assert!(log_stamps.len() >= 10);
        for pair in log_stamps.windows(2) {
            assert!(
                pair[0] <= pair[1],
                "log timestamps out of order: {} > {}",
                pair[0],
                pair[1]
            );
        }

        // Hop 2 = ticket_page, Hop 7 = ticket_page
        let hop2 = step(&hop1, 40, true);
        let ticket2_raw = render_page(&site, &hop2, 40, &choice_for(&hop2, 40), None).body;
        let ticket2: serde_json::Value = serde_json::from_str(&ticket2_raw).expect("ticket2 json");
        let mut cursor = hop2;
        while cursor.hop < 7 {
            cursor = step(&cursor, 40, true);
        }
        let ticket7_raw = render_page(&site, &cursor, 40, &choice_for(&cursor, 40), None).body;
        let ticket7: serde_json::Value = serde_json::from_str(&ticket7_raw).expect("ticket7 json");
        assert_eq!(
            ticket2["fields"]["created"], ticket7["fields"]["created"],
            "ticket creation timestamp must remain immutable across hops"
        );
        let comments = ticket7["fields"]["comment"].as_array().expect("comments");
        assert!(
            comments[0]["created"].as_str().unwrap() < comments[1]["created"].as_str().unwrap(),
            "ticket comments must be ordered chronologically"
        );

        // Hop 3 = commit_page
        let hop3 = step(&hop2, 40, true);
        let commit_raw = render_page(&site, &hop3, 40, &choice_for(&hop3, 40), None).body;
        let commit: serde_json::Value = serde_json::from_str(&commit_raw).expect("commit json");
        let sha = commit["sha"].as_str().expect("sha");
        assert_eq!(sha.len(), 40);
        assert!(sha.starts_with(&site.backstory.commit));
        let patch = commit["files"][0]["patch"].as_str().expect("patch");
        let added = patch
            .lines()
            .filter(|line| line.starts_with('+') && !line.starts_with("+++"))
            .count();
        let deleted = patch
            .lines()
            .filter(|line| line.starts_with('-') && !line.starts_with("---"))
            .count();
        assert_eq!(commit["files"][0]["additions"], added);
        assert_eq!(commit["files"][0]["deletions"], deleted);
        assert_eq!(commit["stats"]["additions"], added);
        assert_eq!(commit["stats"]["deletions"], deleted);
        assert_eq!(commit["stats"]["total"], added + deleted);

        // Hop 4 = manifest_page
        let hop4 = step(&hop3, 40, true);
        let manifest_raw = render_page(&site, &hop4, 40, &choice_for(&hop4, 40), None).body;
        let manifest: serde_json::Value =
            serde_json::from_str(&manifest_raw).expect("manifest json");
        let threshold = manifest["restore"]["threshold"]
            .as_u64()
            .expect("threshold");
        assert_eq!(threshold, u64::from(hop4.total));
        assert!(u64::from(hop4.collected) < threshold);
    }
}
