//! Web Key Directory (WKD) key lookup.
//!
//! Implements the WKD protocol (draft-koch-openpgp-webkey-service)
//! to discover OpenPGP public keys by email address.

use sha1::{Digest, Sha1};

use keychainpgp_core::SequoiaEngine;

/// z-base-32 alphabet (RFC 6189).
const ZBASE32_ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";

/// Encode bytes as z-base-32.
fn zbase32_encode(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }

    let mut result = String::new();
    let mut buffer: u64 = 0;
    let mut bits_in_buffer = 0;

    for &byte in data {
        buffer = (buffer << 8) | u64::from(byte);
        bits_in_buffer += 8;

        while bits_in_buffer >= 5 {
            bits_in_buffer -= 5;
            let index = ((buffer >> bits_in_buffer) & 0x1F) as usize;
            result.push(ZBASE32_ALPHABET[index] as char);
        }
    }

    if bits_in_buffer > 0 {
        let index = ((buffer << (5 - bits_in_buffer)) & 0x1F) as usize;
        result.push(ZBASE32_ALPHABET[index] as char);
    }

    result
}

/// WKD hash of the local part of an email address.
fn wkd_hash(local_part: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(local_part.to_lowercase().as_bytes());
    let hash = hasher.finalize();
    zbase32_encode(&hash)
}

/// Reject domains that are IP addresses. WKD is defined for hostnames.
fn validate_wkd_domain(domain: &str) -> Result<(), String> {
    let host = domain
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(domain);
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Err(format!(
            "WKD lookup does not accept an IP address: {domain}"
        ));
    }
    if domain.is_empty()
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
        || !domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(format!("Invalid WKD domain: {domain}"));
    }
    Ok(())
}

fn wkd_url(
    host: &str,
    domain: Option<&str>,
    hash: &str,
    local: &str,
) -> Result<reqwest::Url, String> {
    let path = match domain {
        Some(domain) => format!("/.well-known/openpgpkey/{domain}/hu/{hash}"),
        None => format!("/.well-known/openpgpkey/hu/{hash}"),
    };
    let mut url = reqwest::Url::parse(&format!("https://{host}{path}"))
        .map_err(|e| format!("Invalid WKD URL: {e}"))?;
    url.query_pairs_mut().append_pair("l", local);
    Ok(url)
}

/// Keep certificates whose self-signed user ID is `email`.
///
/// A WKD response for a different address is an error and must not be imported.
pub fn require_wkd_identity(bytes: &[u8], email: &str) -> Result<Vec<u8>, String> {
    SequoiaEngine::new()
        .public_certs_for_email(bytes, email)
        .map_err(|e| e.to_string())
}

async fn fetch_wkd(
    client: &reqwest::Client,
    url: &reqwest::Url,
) -> Result<Option<Vec<u8>>, String> {
    let response = client
        .get(url.clone())
        .send()
        .await
        .map_err(|e| format!("WKD lookup failed: {e}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !response.status().is_success() {
        return Err(super::http::error_status(response).await);
    }
    let bytes = super::http::read_limited(response, super::http::KEY_BODY_LIMIT).await?;
    if bytes.is_empty() {
        Ok(None)
    } else {
        Ok(Some(bytes))
    }
}

/// Look up a public key via WKD.
///
/// Tries the advanced method first, then the direct method. The returned bytes
/// are the public certificates that bind `email`.
pub async fn wkd_lookup(email: &str, proxy_url: Option<&str>) -> Result<Vec<u8>, String> {
    let (local, domain) = email
        .split_once('@')
        .ok_or_else(|| format!("Invalid email address: {email}"))?;
    if local.is_empty() {
        return Err(format!("Invalid email address: {email}"));
    }
    validate_wkd_domain(domain)?;

    let hash = wkd_hash(local);
    let client = super::http::build_http_client(10, proxy_url)?;
    let advanced = wkd_url(&format!("openpgpkey.{domain}"), Some(domain), &hash, local)?;
    if let Some(bytes) = fetch_wkd(&client, &advanced).await? {
        return require_wkd_identity(&bytes, email);
    }

    let direct = wkd_url(domain, None, &hash, local)?;
    if let Some(bytes) = fetch_wkd(&client, &direct).await? {
        return require_wkd_identity(&bytes, email);
    }

    Err(format!("No WKD key found for {email}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zbase32_encode() {
        // Test vector: SHA-1 of "Joe" is a known value
        let hash = {
            let mut h = Sha1::new();
            h.update(b"joe");
            h.finalize()
        };
        let encoded = zbase32_encode(&hash);
        // z-base-32 encoding of SHA-1 should be 32 chars
        assert_eq!(encoded.len(), 32);
    }

    #[test]
    fn test_wkd_hash_deterministic() {
        let h1 = wkd_hash("alice");
        let h2 = wkd_hash("alice");
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_wkd_hash_case_insensitive() {
        let h1 = wkd_hash("Alice");
        let h2 = wkd_hash("alice");
        assert_eq!(h1, h2);
    }

    #[test]
    fn local_part_is_percent_encoded() {
        let url = wkd_url("example.com", None, "hash", "a b+c").unwrap();
        let query = url.query().unwrap();
        assert!(
            query.contains("l=a+b%2Bc") || query.contains("l=a%20b%2Bc"),
            "{query}"
        );
        assert!(!query.contains(' '));
    }

    #[tokio::test]
    async fn ip_addresses_are_rejected() {
        let err = wkd_lookup("a@127.0.0.1", None).await.unwrap_err();
        assert!(err.to_lowercase().contains("ip"), "{err}");
        let err = wkd_lookup("a@[::1]", None).await.unwrap_err();
        assert!(err.to_lowercase().contains("ip"), "{err}");
    }

    #[test]
    fn a_different_address_is_rejected() {
        use keychainpgp_core::CryptoEngine;
        use keychainpgp_core::types::{KeyGenOptions, UserId};

        let engine = SequoiaEngine::new();
        let key = engine
            .generate_key_pair(KeyGenOptions::new(UserId::new(
                "Alice",
                "alice@example.com",
            )))
            .unwrap();
        let err = require_wkd_identity(&key.public_key, "bob@example.com").unwrap_err();
        assert!(err.contains("self-signed"), "{err}");
        assert!(require_wkd_identity(&key.public_key, "alice@example.com").is_ok());
    }
}
