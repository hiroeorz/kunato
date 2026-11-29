//! Strict, bounded query-string parsing shared by the loopback admin and
//! console HTTP listeners.
//!
//! Every accepted value on these listeners is plain ASCII (an address, a
//! name, a duration, or a number), so percent-encoding is a caller error
//! rather than something to decode: rejecting it keeps the parser and its
//! error surface identical across both listeners.

use std::collections::BTreeMap;

/// Parse `key=value` pairs separated by `&`. Rejects unknown or duplicate
/// keys, percent-encoding, pairs without a name and value, and query strings
/// longer than `max_bytes`.
pub(crate) fn strict_params<'a>(
    query: Option<&'a str>,
    allowed: &[&str],
    max_bytes: usize,
) -> Result<BTreeMap<&'a str, &'a str>, String> {
    let mut params = BTreeMap::new();
    let Some(query) = query else {
        return Ok(params);
    };
    if query.len() > max_bytes {
        return Err("query string is too long".to_owned());
    }
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            return Err("malformed query string".to_owned());
        };
        if key.is_empty() || value.is_empty() {
            return Err("query parameters must have a name and a value".to_owned());
        }
        if key.contains('%') || value.contains('%') {
            return Err("percent-encoding is not supported".to_owned());
        }
        if !allowed.contains(&key) {
            return Err(format!("unknown query parameter `{key}`"));
        }
        if params.insert(key, value).is_some() {
            return Err(format!("duplicate query parameter `{key}`"));
        }
    }
    Ok(params)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_only_known_plain_pairs() {
        let parsed = strict_params(
            Some("client=192.0.2.10&function=admin"),
            &["client", "function"],
            512,
        )
        .expect("query");
        assert_eq!(parsed.get("client").copied(), Some("192.0.2.10"));
        assert_eq!(parsed.get("function").copied(), Some("admin"));
        assert!(
            strict_params(None, &["client"], 512)
                .expect("empty")
                .is_empty()
        );
    }

    #[test]
    fn rejects_unknown_duplicate_encoded_and_oversized_input() {
        for (query, expected) in [
            ("client", "malformed query string"),
            ("client=&function=admin", "must have a name and a value"),
            ("client=192.0.2.10&client=192.0.2.11", "duplicate"),
            ("client=192.0.2.10&unknown=1", "unknown query parameter"),
            ("client=192.0.2.%31%30", "percent-encoding"),
            ("", "malformed query string"),
        ] {
            let error =
                strict_params(Some(query), &["client", "function"], 512).expect_err("invalid");
            assert!(error.contains(expected), "{query}: {error}");
        }
        let long = format!("client={}", "1".repeat(600));
        let error = strict_params(Some(&long), &["client"], 512).expect_err("too long");
        assert!(error.contains("too long"), "{error}");
    }
}
