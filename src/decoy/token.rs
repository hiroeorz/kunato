#[cfg(test)]
use aws_lc_rs::rand::SecureRandom;
use aws_lc_rs::{constant_time, digest, hmac, rand::SystemRandom};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MASKED_BODY_LEN: usize = 43;
pub const MAX_PREFIX_BYTES: usize = 16;
pub const JWT_MAX_BYTES: usize = 1024;
/// Lifetime of a fixed-lure JWT. The token mimics a standing service
/// credential: it is dated at a deterministic daily rotation boundary and
/// rotates there, so a lure visitor never sees an `iat` equal to request time.
pub const JWT_WINDOW_SECONDS: u64 = 86_400;
const JWT_HEADER: &[u8] = br#"{"alg":"HS256","typ":"JWT"}"#;
const JWT_HEADER_B64: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
const MIN_VERIFY_TAG_BYTES: usize = 12;
const JWT_SKEW_SECONDS: u64 = 60;
const CRED_DOMAIN: &[u8] = b"kunato/decoy/cred/v2\0";
const CRED_PAD_DOMAIN: &[u8] = b"kunato/decoy/cred-pad/v2\0";
const NONCE_DOMAIN: &[u8] = b"kunato/decoy/nonce/v2\0";
const PHANTOM_NONCE_DOMAIN: &[u8] = b"kunato/decoy/phantom-nonce/v2\0";
const JWT_NONCE_DOMAIN: &[u8] = b"kunato/decoy/nonce/v1\0";
const ETAG_DOMAIN: &[u8] = b"kunato/decoy/etag/v1\0";
const MODIFIED_DOMAIN: &[u8] = b"kunato/decoy/modified/v1\0";
const VERSION_PURPOSE_CRED: u8 = 0x21;
const VERSION_PURPOSE_PHANTOM: u8 = 0x22;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenPurpose {
    Credential,
    Phantom,
}

impl TokenPurpose {
    fn wire_byte(self) -> u8 {
        match self {
            Self::Credential => VERSION_PURPOSE_CRED,
            Self::Phantom => VERSION_PURPOSE_PHANTOM,
        }
    }

    fn from_wire(byte: u8) -> Option<Self> {
        match byte {
            VERSION_PURPOSE_CRED => Some(Self::Credential),
            VERSION_PURPOSE_PHANTOM => Some(Self::Phantom),
            _ => None,
        }
    }
}
const PAYLOAD_BYTES: usize = 16;
const TAG_BYTES: usize = 16;
const WIRE_BYTES: usize = PAYLOAD_BYTES + TAG_BYTES;
const B62_ALPHABET: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Realistic vendor-neutral prefixes used when a site does not declare a
/// custom `token_prefix`. Selected deterministically from the site identity.
pub const PREFIXES: [&str; 8] = [
    "sk_live_", "ak_live_", "pk_prod_", "tk_prod_", "svc_key_", "ops_tok_", "int_key_", "api_sec_",
];

pub fn default_prefix(site: [u8; 16]) -> &'static str {
    PREFIXES[usize::from(site[0]) % PREFIXES.len()]
}

pub struct Key(hmac::Key);

pub fn stable_iat(now: u64, ttl: u64) -> Result<u64, &'static str> {
    if ttl == 0 || ttl > 86_400 {
        return Err("invalid token lifetime");
    }
    Ok(now - now % ttl)
}

fn jwt_window_offset(site: [u8; 16], ttl: u64) -> u64 {
    if ttl < 14_400 {
        return 0;
    }
    u64::from(u16::from_be_bytes([site[4], site[5]]) % 240) * 60
}

fn stable_iat_with_offset(now: u64, ttl: u64, offset: u64) -> Result<u64, &'static str> {
    if ttl == 0 || ttl > 86_400 {
        return Err("invalid token lifetime");
    }
    if offset == 0 || now < offset {
        return Ok(now - now % ttl);
    }
    let shifted = now - offset;
    Ok(shifted - shifted % ttl + offset)
}

pub fn standing_jwt_iat(site: [u8; 16], now: u64, ttl: u64) -> Result<u64, &'static str> {
    let offset = jwt_window_offset(site, ttl);
    stable_iat_with_offset(now, ttl, offset)
}

impl Key {
    pub fn generate() -> Result<Self, &'static str> {
        hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
            .map(Self)
            .map_err(|_| "token entropy unavailable")
    }

    #[cfg(test)]
    pub fn mint(
        &self,
        prefix: &str,
        site: [u8; 16],
        now: u64,
        ttl: u64,
    ) -> Result<String, &'static str> {
        let mut nonce = [0; 6];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| "nonce entropy unavailable")?;
        self.mint_with_nonce(prefix, site, now, ttl, nonce)
    }

    #[cfg(test)]
    fn mint_with_nonce(
        &self,
        prefix: &str,
        site: [u8; 16],
        now: u64,
        ttl: u64,
        nonce: [u8; 6],
    ) -> Result<String, &'static str> {
        self.mint_with_nonce_purpose(prefix, site, now, ttl, nonce, TokenPurpose::Credential)
    }

    fn mint_with_nonce_purpose(
        &self,
        prefix: &str,
        site: [u8; 16],
        now: u64,
        ttl: u64,
        nonce: [u8; 6],
        purpose: TokenPurpose,
    ) -> Result<String, &'static str> {
        if ttl == 0 || ttl > 86_400 {
            return Err("invalid token lifetime");
        }
        let iat = u32::try_from(now).map_err(|_| "token time overflow")?;
        let ttl_u32 = u32::try_from(ttl).map_err(|_| "invalid token lifetime")?;
        now.checked_add(ttl).ok_or("token time overflow")?;
        let ttl_be = ttl_u32.to_be_bytes();
        let mut payload = [0u8; PAYLOAD_BYTES];
        payload[0] = purpose.wire_byte();
        payload[1..5].copy_from_slice(&iat.to_be_bytes());
        payload[5..8].copy_from_slice(&ttl_be[1..4]);
        payload[8] = 0;
        payload[9] = 0;
        payload[10..16].copy_from_slice(&nonce);

        let tag_full = self.cred_tag(&site, &payload);
        let mut tag = [0u8; TAG_BYTES];
        tag.copy_from_slice(&tag_full[..TAG_BYTES]);
        let pad_full = self.cred_pad(&site, &tag);

        let mut raw = [0u8; WIRE_BYTES];
        for index in 0..PAYLOAD_BYTES {
            raw[index] = payload[index] ^ pad_full[index];
        }
        raw[PAYLOAD_BYTES..].copy_from_slice(&tag);
        Ok(format!("{prefix}{}", b62_encode(&raw)))
    }

    /// Mint a masked token that is stable inside a `ttl`-second window. Fixed
    /// lures are static files, so repeated fetches return identical credentials
    /// until the window boundary rotates them.
    pub fn mint_stable(
        &self,
        prefix: &str,
        site: [u8; 16],
        now: u64,
        ttl: u64,
    ) -> Result<String, &'static str> {
        self.mint_stable_purpose(prefix, site, now, ttl, TokenPurpose::Credential)
    }

    /// Mint a window-stable masked token with an explicit purpose (`Credential`
    /// for fixed lures or `Phantom` for Stage-3 staging grants).
    pub fn mint_stable_purpose(
        &self,
        prefix: &str,
        site: [u8; 16],
        now: u64,
        ttl: u64,
        purpose: TokenPurpose,
    ) -> Result<String, &'static str> {
        let iat = stable_iat(now, ttl)?;
        let iat_u32 = u32::try_from(iat).map_err(|_| "token time overflow")?;
        let domain = match purpose {
            TokenPurpose::Credential => NONCE_DOMAIN,
            TokenPurpose::Phantom => PHANTOM_NONCE_DOMAIN,
        };
        self.mint_with_nonce_purpose(
            prefix,
            site,
            iat,
            ttl,
            self.derive_nonce_v2(domain, &site, iat_u32),
            purpose,
        )
    }

    /// Mint a JWT that is stable inside a `ttl`-second window. Fixed lures
    /// present a standing service credential dated at a deterministic daily
    /// rotation boundary rather than the visiting request time.
    pub fn mint_jwt_stable(
        &self,
        site: [u8; 16],
        now: u64,
        ttl: u64,
        issuer: &str,
    ) -> Result<String, &'static str> {
        let iat = standing_jwt_iat(site, now, ttl)?;
        self.mint_jwt_with_nonce(site, iat, ttl, issuer, self.derive_jwt_nonce(&site, iat))
    }

    fn derive_nonce_v2(&self, domain: &[u8], site: &[u8; 16], iat: u32) -> [u8; 6] {
        let mut message = Vec::with_capacity(domain.len() + 20);
        message.extend_from_slice(domain);
        message.extend_from_slice(site);
        message.extend_from_slice(&iat.to_be_bytes());
        let tag = hmac::sign(&self.0, &message);
        let mut nonce = [0; 6];
        nonce.copy_from_slice(&tag.as_ref()[..6]);
        nonce
    }

    fn derive_jwt_nonce(&self, site: &[u8; 16], iat: u64) -> [u8; 16] {
        let mut message = Vec::with_capacity(JWT_NONCE_DOMAIN.len() + 24);
        message.extend_from_slice(JWT_NONCE_DOMAIN);
        message.extend_from_slice(site);
        message.extend_from_slice(&iat.to_be_bytes());
        let tag = hmac::sign(&self.0, &message);
        let mut nonce = [0; 16];
        nonce.copy_from_slice(&tag.as_ref()[..16]);
        nonce
    }

    fn cred_tag(&self, site: &[u8; 16], payload: &[u8; PAYLOAD_BYTES]) -> [u8; 32] {
        let mut message = Vec::with_capacity(CRED_DOMAIN.len() + site.len() + PAYLOAD_BYTES);
        message.extend_from_slice(CRED_DOMAIN);
        message.extend_from_slice(site);
        message.extend_from_slice(payload);
        self.sign(&message)
    }

    fn cred_pad(&self, site: &[u8; 16], tag: &[u8; TAG_BYTES]) -> [u8; 32] {
        let mut message = Vec::with_capacity(CRED_PAD_DOMAIN.len() + site.len() + TAG_BYTES);
        message.extend_from_slice(CRED_PAD_DOMAIN);
        message.extend_from_slice(site);
        message.extend_from_slice(tag);
        self.sign(&message)
    }

    #[cfg(test)]
    pub fn verify(&self, token: &Parsed, site: [u8; 16], now: u64) -> Result<u64, Invalid> {
        self.verify_purpose(token, site, now).map(|(age, _)| age)
    }

    pub fn verify_purpose(
        &self,
        token: &Parsed,
        site: [u8; 16],
        now: u64,
    ) -> Result<(u64, TokenPurpose), Invalid> {
        let pad = self.cred_pad(&site, &token.tag);
        let mut payload = [0u8; PAYLOAD_BYTES];
        for index in 0..PAYLOAD_BYTES {
            payload[index] = token.masked[index] ^ pad[index];
        }
        let mut message = Vec::with_capacity(CRED_DOMAIN.len() + site.len() + PAYLOAD_BYTES);
        message.extend_from_slice(CRED_DOMAIN);
        message.extend_from_slice(&site);
        message.extend_from_slice(&payload);
        if !self.verify_tag(&message, &token.tag) {
            return Err(Invalid::Mac);
        }
        let purpose = TokenPurpose::from_wire(payload[0]).ok_or(Invalid::Syntax)?;
        if payload[8] != 0 || payload[9] != 0 {
            return Err(Invalid::Syntax);
        }
        let iat = u64::from(u32::from_be_bytes([
            payload[1], payload[2], payload[3], payload[4],
        ]));
        let ttl = u64::from(u32::from_be_bytes([0, payload[5], payload[6], payload[7]]));
        if ttl == 0 || ttl > 86_400 || iat > now || now >= iat.saturating_add(ttl) {
            return Err(Invalid::Expired);
        }
        Ok((now - iat, purpose))
    }

    /// Sign an arbitrary domain-separated message. The restore-trail cursor
    /// uses its own purpose domain over the same process key.
    pub fn sign(&self, message: &[u8]) -> [u8; 32] {
        let tag = hmac::sign(&self.0, message);
        let mut out = [0; 32];
        out.copy_from_slice(tag.as_ref());
        out
    }

    pub fn verify_tag(&self, message: &[u8], tag: &[u8]) -> bool {
        let expected = hmac::sign(&self.0, message);
        let expected = expected.as_ref();
        if tag.len() < MIN_VERIFY_TAG_BYTES || tag.len() > expected.len() {
            return false;
        }
        constant_time::verify_slices_are_equal(&expected[..tag.len()], tag).is_ok()
    }

    fn mint_jwt_with_nonce(
        &self,
        site: [u8; 16],
        now: u64,
        ttl: u64,
        issuer: &str,
        nonce: [u8; 16],
    ) -> Result<String, &'static str> {
        let exp = now.checked_add(ttl).ok_or("jwt time overflow")?;
        let header = b64(JWT_HEADER);
        let payload = serde_json::json!({
            "iss": issuer,
            "sub": "internal-api",
            "aud": hex(&site),
            "iat": now,
            "exp": exp,
            "jti": hex(&nonce),
        })
        .to_string();
        let payload = b64(payload.as_bytes());
        let signing = format!("{header}.{payload}");
        let mac = hmac::sign(&self.0, signing.as_bytes());
        Ok(format!("{signing}.{}", b64(mac.as_ref())))
    }

    /// Verify a JWT minted by this process. Wall-clock `exp` is required for
    /// tool compatibility; a restart rotates the key and invalidates every
    /// token, as with masked credentials.
    pub fn verify_jwt(&self, raw: &[u8], site: [u8; 16], now: u64) -> Result<u64, Invalid> {
        if raw.len() > JWT_MAX_BYTES || !raw.starts_with(b"eyJ") {
            return Err(Invalid::Syntax);
        }
        let text = std::str::from_utf8(raw).map_err(|_| Invalid::Syntax)?;
        let mut parts = text.split('.');
        let header_b64 = parts.next().ok_or(Invalid::Syntax)?;
        let payload_b64 = parts.next().ok_or(Invalid::Syntax)?;
        let signature_b64 = parts.next().ok_or(Invalid::Syntax)?;
        if parts.next().is_some()
            || header_b64 != JWT_HEADER_B64
            || payload_b64.is_empty()
            || signature_b64.len() != 43
        {
            return Err(Invalid::Syntax);
        }
        let signature = b64_decode(signature_b64).ok_or(Invalid::Syntax)?;
        let signing = format!("{header_b64}.{payload_b64}");
        hmac::verify(&self.0, signing.as_bytes(), &signature).map_err(|_| Invalid::Mac)?;
        let payload_bytes = b64_decode(payload_b64).ok_or(Invalid::Syntax)?;
        let claims: serde_json::Value =
            serde_json::from_slice(&payload_bytes).map_err(|_| Invalid::Syntax)?;
        if claims.get("aud").and_then(|value| value.as_str()) != Some(hex(&site).as_str()) {
            return Err(Invalid::Scope);
        }
        let iat = claims
            .get("iat")
            .and_then(|value| value.as_u64())
            .ok_or(Invalid::Syntax)?;
        let exp = claims
            .get("exp")
            .and_then(|value| value.as_u64())
            .ok_or(Invalid::Syntax)?;
        if claims.get("jti").and_then(|value| value.as_str()).is_none() {
            return Err(Invalid::Syntax);
        }
        if iat > now.saturating_add(JWT_SKEW_SECONDS)
            || exp <= now
            || exp <= iat
            || exp - iat > 86400
        {
            return Err(Invalid::Expired);
        }
        Ok(now.saturating_sub(iat))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    Syntax,
    Mac,
    Expired,
    Scope,
}

pub struct Parsed {
    masked: [u8; PAYLOAD_BYTES],
    tag: [u8; TAG_BYTES],
}

impl Parsed {
    pub fn parse(raw: &[u8], prefix: &[u8]) -> Result<Self, Invalid> {
        if raw.len() != prefix.len() + MASKED_BODY_LEN || !raw.starts_with(prefix) {
            return Err(Invalid::Syntax);
        }
        let bytes = b62_decode(&raw[prefix.len()..]).ok_or(Invalid::Syntax)?;
        let mut masked = [0u8; PAYLOAD_BYTES];
        let mut tag = [0u8; TAG_BYTES];
        masked.copy_from_slice(&bytes[..PAYLOAD_BYTES]);
        tag.copy_from_slice(&bytes[PAYLOAD_BYTES..]);
        Ok(Self { masked, tag })
    }
}

pub fn site_id(name: &str, origin: &str) -> [u8; 16] {
    let mut hash = digest::Context::new(&digest::SHA256);
    hash.update(b"kunato/decoy/site/v1\0");
    for value in [name, origin] {
        hash.update(&(value.len() as u16).to_be_bytes());
        hash.update(value.as_bytes());
    }
    let hash = hash.finish();
    let mut id = [0; 16];
    id.copy_from_slice(&hash.as_ref()[..16]);
    id
}

pub fn id(raw: &[u8]) -> String {
    hex(&digest::digest(&digest::SHA256, raw).as_ref()[..16])
}

/// Deterministic `ETag` for a static lure inside one `token_ttl` window so
/// `HEAD` and `GET` return identical validators without minting or logging on
/// `HEAD`.
pub fn lure_etag(site: [u8; 16], template: &str, window_start: u64) -> String {
    let mut hash = digest::Context::new(&digest::SHA256);
    hash.update(ETAG_DOMAIN);
    hash.update(&site);
    hash.update(&(template.len() as u16).to_be_bytes());
    hash.update(template.as_bytes());
    hash.update(&window_start.to_be_bytes());
    let digest = hash.finish();
    format!("\"{}\"", hex(&digest.as_ref()[..16]))
}

/// Plausible deployment-artifact `Last-Modified` timestamp derived per site
/// and template. Templates that embed a daily-rotated standing JWT are anchored
/// at or slightly after that JWT's `iat` (never in the future) so the file's
/// HTTP modification time never predates the credential inside it; other static
/// documents are distributed across the preceding 1..=28 days with second-level
/// precision.
pub fn lure_modified_seconds(site: [u8; 16], template: &str, now_unix: u64, uses_jwt: bool) -> i64 {
    let mut hash = digest::Context::new(&digest::SHA256);
    hash.update(MODIFIED_DOMAIN);
    hash.update(&site);
    hash.update(&(template.len() as u16).to_be_bytes());
    hash.update(template.as_bytes());
    let digest = hash.finish();
    let d = digest.as_ref();
    let ts = if uses_jwt {
        let jwt_iat = standing_jwt_iat(site, now_unix, JWT_WINDOW_SECONDS).unwrap_or(now_unix);
        let delay = u64::from(d[0] % 45) + 1;
        let candidate = jwt_iat.saturating_add(delay);
        if candidate <= now_unix {
            candidate
        } else {
            jwt_iat
        }
    } else {
        let day_start = now_unix - now_unix % 86_400;
        let days_back = u64::from(d[0] % 28) + 1;
        let time_of_day = u64::from(u32::from_be_bytes([0, d[1], d[2], d[3]]) % 86_400);
        day_start
            .saturating_sub(days_back * 86_400)
            .saturating_add(time_of_day)
    };
    i64::try_from(ts).unwrap_or(i64::MAX)
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn b62_encode(bytes: &[u8; WIRE_BYTES]) -> String {
    let mut num = *bytes;
    let mut out = [0u8; MASKED_BODY_LEN];
    for slot in out.iter_mut().rev() {
        let mut rem = 0u16;
        for byte in &mut num {
            let acc = (rem << 8) | u16::from(*byte);
            *byte = (acc / 62) as u8;
            rem = acc % 62;
        }
        *slot = B62_ALPHABET[usize::from(rem)];
    }
    debug_assert!(num == [0; WIRE_BYTES]);
    String::from_utf8(out.to_vec()).unwrap_or_default()
}

pub fn b62_decode(raw: &[u8]) -> Option<[u8; WIRE_BYTES]> {
    if raw.len() != MASKED_BODY_LEN {
        return None;
    }
    let mut num = [0u8; WIRE_BYTES];
    for &ch in raw {
        let digit = match ch {
            b'0'..=b'9' => ch - b'0',
            b'A'..=b'Z' => ch - b'A' + 10,
            b'a'..=b'z' => ch - b'a' + 36,
            _ => return None,
        };
        let mut carry = u16::from(digit);
        for byte in num.iter_mut().rev() {
            let acc = u16::from(*byte) * 62 + carry;
            *byte = (acc & 0xff) as u8;
            carry = acc >> 8;
        }
        if carry != 0 {
            return None;
        }
    }
    Some(num)
}

pub(super) fn b64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        out.push(ALPHABET[(chunk[0] >> 2) as usize] as char);
        out.push(ALPHABET[(((chunk[0] & 0x03) << 4) | (second >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(((second & 0x0f) << 2) | (third >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(third & 0x3f) as usize] as char);
        }
    }
    out
}

pub(super) fn b64_decode(input: &str) -> Option<Vec<u8>> {
    if input.len() % 4 == 1 {
        return None;
    }
    b64_decode_inner(input, true)
}

/// Lenient unpadded base64url decoder for inspecting attacker-supplied third-party
/// JWT header/payload segments in Phantom oracles. Never use for verifying
/// Kunato-issued credentials, Shadow tokens, or MCP session tokens.
pub(super) fn b64_decode_lenient(input: &str) -> Option<Vec<u8>> {
    b64_decode_inner(input.trim_end_matches('='), false)
}

fn b64_decode_inner(input: &str, strict: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    if strict && bits > 0 && buffer != 0 {
        return None;
    }
    Some(out)
}

fn is_b64url(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
}

pub fn jwt_end(bytes: &[u8]) -> Option<usize> {
    let max = bytes.len().min(JWT_MAX_BYTES);
    let slice = &bytes[..max];
    let mut first = 0;
    while first < max && is_b64url(slice[first]) {
        first += 1;
    }
    if first == 0 || first >= max || slice[first] != b'.' {
        return None;
    }
    let mut second = first + 1;
    while second < max && is_b64url(slice[second]) {
        second += 1;
    }
    if second == first + 1 || second >= max || slice[second] != b'.' {
        return None;
    }
    let signature_start = second + 1;
    if signature_start + 43 > max {
        return None;
    }
    if !slice[signature_start..signature_start + 43]
        .iter()
        .all(|&byte| is_b64url(byte))
    {
        return None;
    }
    Some(signature_start + 43)
}

pub(super) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 15) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_masked_token_authenticates_all_fields_and_expires_at_boundary() {
        let key = Key(hmac::Key::new(hmac::HMAC_SHA256, &[42; 32]));
        let site = site_id("blog", "https://example.test");
        let prefix = "ak_prod_";
        let raw = key.mint_with_nonce(prefix, site, 10, 60, [7; 6]).unwrap();
        assert_eq!(hex(&site), "c6643fdfd90d5540ab9c38eb95ee7f2a");
        assert_eq!(raw, "ak_prod_TsQH0ASxSpbRqMdTWHEkYrrNuhwyfaSCnzWyczzbsDt");
        assert_eq!(raw.len(), prefix.len() + MASKED_BODY_LEN);
        assert_eq!(
            key.verify(
                &Parsed::parse(raw.as_bytes(), prefix.as_bytes()).unwrap(),
                site,
                69
            ),
            Ok(59)
        );
        assert_eq!(
            key.verify(
                &Parsed::parse(raw.as_bytes(), prefix.as_bytes()).unwrap(),
                site,
                70
            ),
            Err(Invalid::Expired)
        );
        assert_eq!(
            key.verify(
                &Parsed::parse(raw.as_bytes(), prefix.as_bytes()).unwrap(),
                [0; 16],
                11
            ),
            Err(Invalid::Mac)
        );
        assert_eq!(
            key.verify(
                &Parsed::parse(raw.as_bytes(), prefix.as_bytes()).unwrap(),
                site,
                9
            ),
            Err(Invalid::Expired)
        );
        for index in 0..raw.len() {
            let mut changed = raw.as_bytes().to_vec();
            changed[index] = if changed[index] == b'0' { b'1' } else { b'0' };
            if let Ok(parsed) = Parsed::parse(&changed, prefix.as_bytes()) {
                assert!(key.verify(&parsed, site, 11).is_err(), "offset {index}");
            }
        }
    }

    #[test]
    fn base62_codec_round_trips_extremes_and_rejects_overflow_and_bad_chars() {
        for sample in [[0x00u8; 32], [0xffu8; 32], [0x5au8; 32]] {
            let encoded = b62_encode(&sample);
            assert_eq!(encoded.len(), MASKED_BODY_LEN);
            assert_eq!(b62_decode(encoded.as_bytes()), Some(sample));
        }
        // `62^43 - 1` overflows 256 bits and must be rejected canonically.
        assert_eq!(b62_decode(&[b'z'; MASKED_BODY_LEN]), None);
        assert_eq!(b62_decode(&[b'0'; MASKED_BODY_LEN - 1]), None);
        assert_eq!(b62_decode(&[b'0'; MASKED_BODY_LEN + 1]), None);
        let mut bad = [b'0'; MASKED_BODY_LEN];
        bad[10] = b'_';
        assert_eq!(b62_decode(&bad), None);
    }

    #[test]
    fn jwt_round_trips_and_rejects_wrong_site_expiry_and_mutations() {
        let key = Key(hmac::Key::new(hmac::HMAC_SHA256, &[7; 32]));
        let site = site_id("blog", "https://example.test");
        let raw = key
            .mint_jwt_with_nonce(site, 1_000, 1_800, "blog.internal", [3; 16])
            .unwrap();
        assert!(raw.len() <= JWT_MAX_BYTES);
        let payload = raw.split('.').nth(1).expect("payload");
        let claims: serde_json::Value =
            serde_json::from_slice(&b64_decode(payload).expect("base64")).expect("json");
        assert_eq!(
            claims.get("iss").and_then(|value| value.as_str()),
            Some("blog.internal")
        );
        assert_eq!(key.verify_jwt(raw.as_bytes(), site, 1_100), Ok(100));
        assert_eq!(
            key.verify_jwt(raw.as_bytes(), [0; 16], 1_100),
            Err(Invalid::Scope)
        );
        assert_eq!(
            key.verify_jwt(raw.as_bytes(), site, 2_801),
            Err(Invalid::Expired)
        );
        let signature_start = raw.rfind('.').expect("signature separator") + 1;
        let mut tampered = raw.into_bytes();
        tampered[signature_start] = if tampered[signature_start] == b'A' {
            b'B'
        } else {
            b'A'
        };
        assert!(key.verify_jwt(&tampered, site, 1_100).is_err());
        let header = b64(br#"{"alg":"none","typ":"JWT"}"#);
        let payload = b64(br#"{"aud":"x","iat":1,"exp":2,"jti":"a"}"#);
        let unsigned = format!("{header}.{payload}.{}", "A".repeat(43));
        assert_eq!(
            key.verify_jwt(unsigned.as_bytes(), site, 1_100),
            Err(Invalid::Syntax)
        );
    }

    #[test]
    fn stable_mints_are_constant_inside_the_window_and_rotate_at_the_boundary() {
        let key = Key(hmac::Key::new(hmac::HMAC_SHA256, &[9; 32]));
        let site = site_id("blog", "https://example.test");
        let prefix = default_prefix(site);
        let first = key.mint_stable(prefix, site, 1_000, 60).unwrap();
        assert_eq!(first, key.mint_stable(prefix, site, 1_010, 60).unwrap());
        assert_ne!(first, key.mint_stable(prefix, site, 1_020, 60).unwrap());
        assert_eq!(
            key.verify(
                &Parsed::parse(first.as_bytes(), prefix.as_bytes()).unwrap(),
                site,
                1_019
            ),
            Ok(59)
        );
        assert_eq!(
            key.verify(
                &Parsed::parse(first.as_bytes(), prefix.as_bytes()).unwrap(),
                site,
                1_020
            ),
            Err(Invalid::Expired)
        );
        let jwt = key
            .mint_jwt_stable(site, 1_000, 60, "blog.internal")
            .unwrap();
        assert_eq!(
            jwt,
            key.mint_jwt_stable(site, 1_010, 60, "blog.internal")
                .unwrap()
        );
        assert_ne!(
            jwt,
            key.mint_jwt_stable(site, 1_020, 60, "blog.internal")
                .unwrap()
        );
        assert_eq!(key.verify_jwt(jwt.as_bytes(), site, 1_019), Ok(59));

        let offset = jwt_window_offset(site, JWT_WINDOW_SECONDS);
        assert!(offset < 14_400);
        let start = 86_400 + offset;
        let standing = key
            .mint_jwt_stable(site, start + 1_200, JWT_WINDOW_SECONDS, "blog.internal")
            .unwrap();
        assert_eq!(
            standing,
            key.mint_jwt_stable(
                site,
                start + JWT_WINDOW_SECONDS - 1,
                JWT_WINDOW_SECONDS,
                "blog.internal"
            )
            .unwrap(),
            "the standing JWT must not rotate inside its daily window"
        );
        assert_ne!(
            standing,
            key.mint_jwt_stable(
                site,
                start + JWT_WINDOW_SECONDS,
                JWT_WINDOW_SECONDS,
                "blog.internal"
            )
            .unwrap()
        );
        let payload = standing.split('.').nth(1).expect("payload");
        let decoded = b64_decode(payload).expect("base64");
        let claims: serde_json::Value = serde_json::from_slice(&decoded).expect("claims");
        assert_eq!(claims["iat"], start);
        assert_eq!(claims["exp"], start + JWT_WINDOW_SECONDS);
        assert_eq!(
            key.verify_jwt(standing.as_bytes(), site, start + 1_200),
            Ok(1_200)
        );
    }

    #[test]
    fn minting_is_unique_and_process_keys_are_isolated() {
        let key = Key::generate().unwrap();
        let other = Key::generate().unwrap();
        let prefix = "sk_live_";
        let first = key.mint(prefix, [1; 16], 0, 60).unwrap();
        assert_ne!(first, key.mint(prefix, [1; 16], 0, 60).unwrap());
        assert_eq!(
            other.verify(
                &Parsed::parse(first.as_bytes(), prefix.as_bytes()).unwrap(),
                [1; 16],
                0
            ),
            Err(Invalid::Mac)
        );
        for ttl in [0, 86401] {
            assert!(key.mint(prefix, [1; 16], 0, ttl).is_err());
        }
    }

    #[test]
    fn lure_modified_seconds_never_predates_standing_jwt_and_varies_by_template() {
        let site = site_id("blog", "https://blog.example.com");
        let offset = jwt_window_offset(site, JWT_WINDOW_SECONDS);
        let day_start = 1_796_083_200u64; // 2026-12-01T00:00:00Z
        let jwt_start = day_start + offset;

        for delta in [0u64, 1, 10, 45, 1_200, 50_000, JWT_WINDOW_SECONDS - 1] {
            let now = jwt_start + delta;
            let expected_iat = standing_jwt_iat(site, now, JWT_WINDOW_SECONDS).unwrap();
            assert_eq!(expected_iat, jwt_start);
            for tpl in ["dotenv", "kube-config"] {
                let modified = lure_modified_seconds(site, tpl, now, true);
                let modified_u64 = u64::try_from(modified).unwrap();
                assert!(
                    modified_u64 >= expected_iat && modified_u64 <= now,
                    "{tpl} at delta={delta}: modified {modified_u64} outside [{expected_iat}, {now}]"
                );
            }
        }

        let sample_now = jwt_start + 3_600;
        let dotenv_mod = lure_modified_seconds(site, "dotenv", sample_now, true);
        let kube_mod = lure_modified_seconds(site, "kube-config", sample_now, true);
        let robots_mod = lure_modified_seconds(site, "robots-txt", sample_now, false);
        let sql_mod = lure_modified_seconds(site, "sql-dump", sample_now, false);
        let git_mod = lure_modified_seconds(site, "git-config", sample_now, false);
        let notes_mod = lure_modified_seconds(site, "notes", sample_now, false);
        let distinct: std::collections::BTreeSet<i64> = [
            dotenv_mod, kube_mod, robots_mod, sql_mod, git_mod, notes_mod,
        ]
        .into_iter()
        .collect();
        assert_eq!(
            distinct.len(),
            6,
            "templates must carry distinct Last-Modified dates"
        );
        for non_jwt in [robots_mod, sql_mod, git_mod, notes_mod] {
            assert!(u64::try_from(non_jwt).unwrap() < day_start);
        }
    }

    #[test]
    fn phantom_purpose_tokens_are_distinct_from_credentials_and_authenticate_separately() {
        let key = Key(hmac::Key::new(hmac::HMAC_SHA256, &[19; 32]));
        let site = site_id("blog", "https://blog.example.com");
        let prefix = default_prefix(site);
        let cred = key
            .mint_stable_purpose(prefix, site, 1_000, 1_800, TokenPurpose::Credential)
            .unwrap();
        let phantom = key
            .mint_stable_purpose(prefix, site, 1_000, 1_800, TokenPurpose::Phantom)
            .unwrap();
        assert_ne!(cred, phantom);
        assert_eq!(cred.len(), phantom.len());
        assert_eq!(
            key.verify_purpose(
                &Parsed::parse(cred.as_bytes(), prefix.as_bytes()).unwrap(),
                site,
                1_100
            ),
            Ok((1_100, TokenPurpose::Credential))
        );
        assert_eq!(
            key.verify_purpose(
                &Parsed::parse(phantom.as_bytes(), prefix.as_bytes()).unwrap(),
                site,
                1_100
            ),
            Ok((1_100, TokenPurpose::Phantom))
        );
        assert_eq!(
            key.verify_purpose(
                &Parsed::parse(phantom.as_bytes(), prefix.as_bytes()).unwrap(),
                [0; 16],
                1_100
            ),
            Err(Invalid::Mac)
        );
        assert_eq!(
            super::super::log_path(&format!("/p/{phantom}")),
            "[redacted]"
        );
    }

    #[test]
    fn verify_tag_rejects_empty_and_short_tags() {
        let key = Key(hmac::Key::new(hmac::HMAC_SHA256, &[55; 32]));
        let full = key.sign(b"test-message");
        assert!(!key.verify_tag(b"test-message", &[]));
        assert!(!key.verify_tag(b"test-message", &full[..1]));
        assert!(!key.verify_tag(b"test-message", &full[..11]));
        assert!(key.verify_tag(b"test-message", &full[..12]));
        assert!(key.verify_tag(b"test-message", &full[..16]));
        assert!(key.verify_tag(b"test-message", &full));
        let mut bad = full[..16].to_vec();
        bad[15] ^= 0x01;
        assert!(!key.verify_tag(b"test-message", &bad));
    }

    #[test]
    fn b64_decode_rejects_non_canonical_lengths_and_trailing_bits() {
        assert_eq!(b64(JWT_HEADER), JWT_HEADER_B64);
        // len % 4 == 1 is never valid canonical base64url.
        assert_eq!(b64_decode("A"), None);
        assert_eq!(b64_decode(&format!("{}A", "A".repeat(96))), None);
        assert_eq!(b64_decode(&format!("{}B", "A".repeat(32))), None);

        // Mutating the low 2 ignored bits of the 43rd char of a minted JWT signature must fail.
        let key = Key(hmac::Key::new(hmac::HMAC_SHA256, &[71; 32]));
        let site = site_id("blog", "https://example.test");
        let raw = key
            .mint_jwt_with_nonce(site, 1_000, 1_800, "blog.internal", [9; 16])
            .unwrap();
        let last_idx = raw.len() - 1;
        let last = raw.as_bytes()[last_idx];
        // Base64url alphabet maps every 4th char to 00 in low 2 bits; +1 flips bit 0.
        const ALPH: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let pos = ALPH.iter().position(|&b| b == last).unwrap();
        assert_eq!(pos & 0b11, 0, "canonical 43rd char has zero low 2 bits");
        for flip in 1..=3 {
            let mut malleable = raw.clone().into_bytes();
            malleable[last_idx] = ALPH[pos | flip];
            assert_eq!(
                key.verify_jwt(&malleable, site, 1_100),
                Err(Invalid::Syntax),
                "non-canonical trailing bits flip={flip} must be rejected"
            );
        }
    }

    #[test]
    fn verify_jwt_checks_mac_before_payload_json_and_scope() {
        let key = Key(hmac::Key::new(hmac::HMAC_SHA256, &[83; 32]));
        let site = site_id("blog", "https://example.test");
        // Forged JWT with valid Kunato header + mismatched aud must fail with Invalid::Mac, not Invalid::Scope.
        let payload = b64(br#"{"aud":"wrong-site","iat":1000,"exp":2000,"jti":"abc"}"#);
        let forged = format!("{JWT_HEADER_B64}.{payload}.{}", "A".repeat(43));
        assert_eq!(
            key.verify_jwt(forged.as_bytes(), site, 1_100),
            Err(Invalid::Mac)
        );
        // Forged JWT with non-JSON payload also fails with Invalid::Mac before JSON parse.
        let bad_payload = b64(b"not-json-at-all");
        let forged_bad = format!("{JWT_HEADER_B64}.{bad_payload}.{}", "A".repeat(43));
        assert_eq!(
            key.verify_jwt(forged_bad.as_bytes(), site, 1_100),
            Err(Invalid::Mac)
        );
    }

    #[test]
    fn jwt_end_rejects_non_b64url_delimiters_and_bounds_to_max_bytes() {
        let key = Key(hmac::Key::new(hmac::HMAC_SHA256, &[91; 32]));
        let site = site_id("blog", "https://example.test");
        let jwt = key
            .mint_jwt_with_nonce(site, 1_000, 1_800, "blog.internal", [4; 16])
            .unwrap();
        assert_eq!(jwt_end(jwt.as_bytes()), Some(jwt.len()));

        // Leading eyJ followed by delimiters must NOT span across into the real JWT.
        let prefixed = format!("eyJ&tok={jwt}");
        assert_eq!(jwt_end(prefixed.as_bytes()), None);
        let json_prefixed = format!(r#"eyJ","jwt":"{jwt}"#);
        assert_eq!(jwt_end(json_prefixed.as_bytes()), None);

        // Oversized span (> JWT_MAX_BYTES) must return None.
        let oversized = format!(
            "eyJ{}.{}.{}",
            "a".repeat(600),
            "b".repeat(500),
            "A".repeat(43)
        );
        assert_eq!(jwt_end(oversized.as_bytes()), None);
    }
}
