#[cfg(test)]
use ring::rand::SecureRandom;
use ring::{digest, hmac, rand::SystemRandom};
use std::time::{SystemTime, UNIX_EPOCH};

pub const TOKEN_BYTES: usize = 169;
pub const JWT_MAX_BYTES: usize = 1024;
/// Lifetime of a fixed-lure JWT. The token mimics a standing service
/// credential: it is dated at the last day boundary and rotates there, so a
/// lure visitor never sees a `iat` that matches the request time.
pub const JWT_WINDOW_SECONDS: u64 = 86_400;
const JWT_HEADER: &[u8] = br#"{"alg":"HS256","typ":"JWT"}"#;
const JWT_SKEW_SECONDS: u64 = 60;
const DOMAIN: &[u8] = b"kunato/decoy/credential/v1\0";
const NONCE_DOMAIN: &[u8] = b"kunato/decoy/nonce/v1\0";

pub struct Key(hmac::Key);

fn stable_iat(now: u64, ttl: u64) -> Result<u64, &'static str> {
    if ttl == 0 || ttl > 86_400 {
        return Err("invalid token lifetime");
    }
    Ok(now - now % ttl)
}

impl Key {
    pub fn generate() -> Result<Self, &'static str> {
        hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
            .map(Self)
            .map_err(|_| "token entropy unavailable")
    }

    #[cfg(test)]
    pub fn mint(&self, site: [u8; 16], now: u64, ttl: u64) -> Result<String, &'static str> {
        let mut nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| "nonce entropy unavailable")?;
        self.mint_with_nonce(site, now, ttl, nonce)
    }

    fn mint_with_nonce(
        &self,
        site: [u8; 16],
        now: u64,
        ttl: u64,
        nonce: [u8; 16],
    ) -> Result<String, &'static str> {
        let exp = now.checked_add(ttl).ok_or("token time overflow")?;
        let message = message(now, exp, &site, &nonce);
        let mac = hmac::sign(&self.0, &message);
        Ok(format!(
            "kdt1.{now:016x}.{exp:016x}.{}.{}.{}",
            hex(&site),
            hex(&nonce),
            hex(mac.as_ref())
        ))
    }

    /// Mint a token that is stable inside a `ttl`-second window. Fixed lures
    /// are static files, so repeated fetches must return the same credential;
    /// only the window boundary rotates it.
    pub fn mint_stable(&self, site: [u8; 16], now: u64, ttl: u64) -> Result<String, &'static str> {
        let iat = stable_iat(now, ttl)?;
        self.mint_with_nonce(site, iat, ttl, self.derive_nonce(&site, iat))
    }

    /// Mint a JWT that is stable inside a `ttl`-second window. Fixed lures
    /// present a standing service credential: the claims are dated at the
    /// window start and only the boundary rotates them.
    pub fn mint_jwt_stable(
        &self,
        site: [u8; 16],
        now: u64,
        ttl: u64,
        issuer: &str,
    ) -> Result<String, &'static str> {
        let iat = stable_iat(now, ttl)?;
        self.mint_jwt_with_nonce(site, iat, ttl, issuer, self.derive_nonce(&site, iat))
    }

    fn derive_nonce(&self, site: &[u8; 16], iat: u64) -> [u8; 16] {
        let mut message = Vec::with_capacity(NONCE_DOMAIN.len() + 24);
        message.extend_from_slice(NONCE_DOMAIN);
        message.extend_from_slice(site);
        message.extend_from_slice(&iat.to_be_bytes());
        let tag = hmac::sign(&self.0, &message);
        let mut nonce = [0; 16];
        nonce.copy_from_slice(&tag.as_ref()[..16]);
        nonce
    }

    pub fn verify(&self, token: &Parsed, site: [u8; 16], now: u64) -> Result<u64, Invalid> {
        if token.site != site {
            return Err(Invalid::Scope);
        }
        hmac::verify(
            &self.0,
            &message(token.iat, token.exp, &token.site, &token.nonce),
            &token.mac,
        )
        .map_err(|_| Invalid::Mac)?;
        if token.iat > now
            || token.exp <= token.iat
            || token.exp - token.iat > 86400
            || now >= token.exp
        {
            return Err(Invalid::Expired);
        }
        Ok(now - token.iat)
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
        if tag.len() > expected.len() {
            return false;
        }
        let mut difference = 0;
        for (left, right) in expected[..tag.len()].iter().zip(tag) {
            difference |= left ^ right;
        }
        difference == 0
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
    /// token, as with `kdt1`.
    pub fn verify_jwt(&self, raw: &[u8], site: [u8; 16], now: u64) -> Result<u64, Invalid> {
        if raw.len() > JWT_MAX_BYTES || !raw.starts_with(b"eyJ") {
            return Err(Invalid::Syntax);
        }
        let text = std::str::from_utf8(raw).map_err(|_| Invalid::Syntax)?;
        let mut parts = text.split('.');
        let header_b64 = parts.next().ok_or(Invalid::Syntax)?;
        let payload_b64 = parts.next().ok_or(Invalid::Syntax)?;
        let signature_b64 = parts.next().ok_or(Invalid::Syntax)?;
        if parts.next().is_some() {
            return Err(Invalid::Syntax);
        }
        let header_bytes = b64_decode(header_b64).ok_or(Invalid::Syntax)?;
        let header: serde_json::Value =
            serde_json::from_slice(&header_bytes).map_err(|_| Invalid::Syntax)?;
        if header.get("alg").and_then(|value| value.as_str()) != Some("HS256") {
            return Err(Invalid::Syntax);
        }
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
        let signature = b64_decode(signature_b64).ok_or(Invalid::Syntax)?;
        let signing = format!("{header_b64}.{payload_b64}");
        hmac::verify(&self.0, signing.as_bytes(), &signature).map_err(|_| Invalid::Mac)?;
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
    iat: u64,
    exp: u64,
    site: [u8; 16],
    nonce: [u8; 16],
    mac: [u8; 32],
}

impl Parsed {
    pub fn parse(raw: &[u8]) -> Result<Self, Invalid> {
        if raw.len() != TOKEN_BYTES
            || !raw.starts_with(b"kdt1.")
            || [21, 38, 71, 104].iter().any(|&i| raw[i] != b'.')
        {
            return Err(Invalid::Syntax);
        }
        Ok(Self {
            iat: u64::from_be_bytes(unhex(&raw[5..21])?),
            exp: u64::from_be_bytes(unhex(&raw[22..38])?),
            site: unhex(&raw[39..71])?,
            nonce: unhex(&raw[72..104])?,
            mac: unhex(&raw[105..169])?,
        })
    }
}

fn message(iat: u64, exp: u64, site: &[u8; 16], nonce: &[u8; 16]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(DOMAIN.len() + 48);
    bytes.extend_from_slice(DOMAIN);
    bytes.extend_from_slice(&iat.to_be_bytes());
    bytes.extend_from_slice(&exp.to_be_bytes());
    bytes.extend_from_slice(site);
    bytes.extend_from_slice(nonce);
    bytes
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

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn b64(bytes: &[u8]) -> String {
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

fn b64_decode(input: &str) -> Option<Vec<u8>> {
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
    Some(out)
}

fn is_b64url(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
}

pub fn jwt_end(bytes: &[u8]) -> Option<usize> {
    let first = bytes.iter().position(|byte| *byte == b'.')?;
    let second = first + 1 + bytes[first + 1..].iter().position(|byte| *byte == b'.')?;
    if first == 0 || second == first + 1 {
        return None;
    }
    let signature_start = second + 1;
    let mut end = signature_start;
    while end < bytes.len() && end - signature_start < 43 && is_b64url(bytes[end]) {
        end += 1;
    }
    (end - signature_start == 43).then_some(end)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 15) as usize] as char);
    }
    out
}

fn unhex<const N: usize>(raw: &[u8]) -> Result<[u8; N], Invalid> {
    if raw.len() != N * 2 {
        return Err(Invalid::Syntax);
    }
    let digit = |c| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(Invalid::Syntax),
    };
    let mut out = [0; N];
    for (dest, pair) in out.iter_mut().zip(raw.as_chunks::<2>().0) {
        *dest = digit(pair[0])? * 16 + digit(pair[1])?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_token_authenticates_all_fields_and_expires_at_boundary() {
        let key = Key(hmac::Key::new(hmac::HMAC_SHA256, &[42; 32]));
        let site = site_id("blog", "https://example.test");
        let raw = key.mint_with_nonce(site, 10, 60, [7; 16]).unwrap();
        assert_eq!(hex(&site), "c6643fdfd90d5540ab9c38eb95ee7f2a");
        assert_eq!(
            raw,
            concat!(
                "kdt1.000000000000000a.0000000000000046.",
                "c6643fdfd90d5540ab9c38eb95ee7f2a.07070707070707070707070707070707.",
                "55e22e7cbbeaf2ebecf62554ee4da28975e25bd2626bb9c5fef6ece780e40358"
            )
        );
        assert_eq!(raw.len(), TOKEN_BYTES);
        assert_eq!(
            key.verify(&Parsed::parse(raw.as_bytes()).unwrap(), site, 69),
            Ok(59)
        );
        assert_eq!(
            key.verify(&Parsed::parse(raw.as_bytes()).unwrap(), site, 70),
            Err(Invalid::Expired)
        );
        assert_eq!(
            key.verify(&Parsed::parse(raw.as_bytes()).unwrap(), [0; 16], 11),
            Err(Invalid::Scope)
        );
        assert_eq!(
            key.verify(&Parsed::parse(raw.as_bytes()).unwrap(), site, 9),
            Err(Invalid::Expired)
        );
        for index in 0..TOKEN_BYTES {
            let mut changed = raw.as_bytes().to_vec();
            changed[index] = if changed[index] == b'0' { b'1' } else { b'0' };
            if let Ok(parsed) = Parsed::parse(&changed) {
                assert!(key.verify(&parsed, site, 11).is_err(), "offset {index}");
            }
        }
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
        let first = key.mint_stable(site, 1_000, 60).unwrap();
        assert_eq!(first, key.mint_stable(site, 1_010, 60).unwrap());
        assert_ne!(first, key.mint_stable(site, 1_020, 60).unwrap());
        assert_eq!(
            key.verify(&Parsed::parse(first.as_bytes()).unwrap(), site, 1_019),
            Ok(59)
        );
        assert_eq!(
            key.verify(&Parsed::parse(first.as_bytes()).unwrap(), site, 1_020),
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
        let standing = key
            .mint_jwt_stable(site, 90_000, JWT_WINDOW_SECONDS, "blog.internal")
            .unwrap();
        assert_eq!(
            standing,
            key.mint_jwt_stable(site, 172_799, JWT_WINDOW_SECONDS, "blog.internal")
                .unwrap(),
            "the standing JWT must not rotate inside the day window"
        );
        let payload = standing.split('.').nth(1).expect("payload");
        let decoded = b64_decode(payload).expect("base64");
        let claims: serde_json::Value = serde_json::from_slice(&decoded).expect("claims");
        assert_eq!(claims["iat"], 86_400);
        assert_eq!(claims["exp"], 86_400 + JWT_WINDOW_SECONDS);
        assert_eq!(key.verify_jwt(standing.as_bytes(), site, 90_000), Ok(3_600));
    }

    #[test]
    fn minting_is_unique_and_process_keys_are_isolated() {
        let key = Key::generate().unwrap();
        let other = Key::generate().unwrap();
        let first = key.mint([1; 16], 0, 60).unwrap();
        assert_ne!(first, key.mint([1; 16], 0, 60).unwrap());
        assert_eq!(
            other.verify(&Parsed::parse(first.as_bytes()).unwrap(), [1; 16], 0),
            Err(Invalid::Mac)
        );
        for ttl in [0, 86401] {
            let raw = key.mint([1; 16], 0, ttl).unwrap();
            assert!(
                key.verify(&Parsed::parse(raw.as_bytes()).unwrap(), [1; 16], 0)
                    .is_err()
            );
        }
    }
}
