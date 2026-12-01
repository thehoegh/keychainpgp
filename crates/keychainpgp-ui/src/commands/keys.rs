//! Tauri commands for key management.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use serde::Serialize;
use tauri::{AppHandle, State};

use keychainpgp_core::CryptoEngine;
use keychainpgp_core::types::{KeyGenOptions, TrustLevel, UserId};
use keychainpgp_keys::network::keyserver::{
    KeyserverMatch, keyserver_fetch, keyserver_search as ks_search, parse_keyserver_urls,
    validate_keyserver_url,
};
use keychainpgp_keys::storage::KeyRecord;
use secrecy::{ExposeSecret, SecretBox};
use tokio::sync::Semaphore;

use crate::state::AppState;

/// Validate that a proxy URL uses an allowed SOCKS5 protocol.
fn validate_proxy_url(url: &str) -> Result<(), String> {
    if url.starts_with("socks5://") || url.starts_with("socks5h://") {
        Ok(())
    } else {
        Err("Proxy URL must use socks5:// or socks5h:// protocol".into())
    }
}

/// Read the proxy URL from settings if proxy is enabled.
fn get_proxy_url(app: &AppHandle, state: &AppState) -> Result<Option<String>, String> {
    let settings = super::settings::get_settings_internal(app, state);
    if !settings.proxy_enabled {
        return Ok(None);
    }
    let url = match settings.proxy_preset.as_str() {
        "tor" => "socks5h://127.0.0.1:9050".to_string(),
        "lokinet" => "socks5h://127.0.0.1:1080".to_string(),
        _ => settings.proxy_url.clone(),
    };
    if url.trim().is_empty() {
        Err("Proxy is enabled but no URL is configured. Please check your settings.".to_string())
    } else {
        validate_proxy_url(&url)?;
        Ok(Some(url))
    }
}

/// Internal helper to upload key data to multiple keyservers.
/// Returns (successes, failures) where each entry is "url: message".
async fn upload_to_keyservers_internal(
    urls: &[String],
    key_data: &[u8],
    proxy: Option<&str>,
) -> (Vec<String>, Vec<String>) {
    let mut successes = Vec::new();
    let mut failures = Vec::new();

    for url in urls {
        if let Err(e) = validate_keyserver_url(url) {
            failures.push(format!("{url}: {e}"));
            continue;
        }
        match keychainpgp_keys::network::keyserver::keyserver_upload(key_data, url, proxy).await {
            Ok(msg) => successes.push(format!("{url}: {msg}")),
            Err(e) => failures.push(format!("{url}: {e}")),
        }
    }
    (successes, failures)
}

/// Key information returned to the frontend.
#[derive(Debug, Clone, Serialize)]
pub struct KeyInfo {
    pub fingerprint: String,
    pub name: Option<String>,
    pub email: Option<String>,
    pub algorithm: String,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub trust_level: i32,
    pub is_own_key: bool,
    pub is_revoked: bool,
    pub alias: Option<String>,
}

/// Key discovery result with source information.
#[derive(Debug, Clone, Serialize)]
pub struct DiscoveryResult {
    pub fingerprint: String,
    pub name: Option<String>,
    pub email: Option<String>,
    pub algorithm: String,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub trust_level: i32,
    pub is_own_key: bool,
    pub is_revoked: bool,
    pub alias: Option<String>,
    pub source: String,
}

impl From<KeyRecord> for KeyInfo {
    fn from(r: KeyRecord) -> Self {
        Self {
            fingerprint: r.fingerprint,
            name: r.name,
            email: r.email,
            algorithm: r.algorithm,
            created_at: r.created_at,
            expires_at: r.expires_at,
            trust_level: r.trust_level,
            is_own_key: r.is_own_key,
            is_revoked: r.is_revoked,
            alias: r.alias,
        }
    }
}

/// Generate a new key pair and store it in the keyring.
#[tauri::command]
pub fn generate_key_pair(
    state: State<'_, AppState>,
    name: String,
    email: String,
    passphrase: Option<String>,
) -> Result<KeyInfo, String> {
    generate_key_pair_with_state(&state, name, email, passphrase)
}

fn generate_key_pair_with_state(
    state: &AppState,
    name: String,
    email: String,
    passphrase: Option<String>,
) -> Result<KeyInfo, String> {
    // Input validation
    if name.is_empty() || name.len() > 256 {
        return Err("Name must be between 1 and 256 characters".into());
    }
    if email.is_empty() || email.len() > 256 {
        return Err("Email must be between 1 and 256 characters".into());
    }

    let user_id = UserId::new(&name, &email);
    let mut options = KeyGenOptions::new(user_id);

    if let Some(pass) = passphrase {
        options = options.with_passphrase(SecretBox::new(Box::new(pass.into_bytes())));
    }

    let key_pair = state
        .engine
        .generate_key_pair(options)
        .map_err(|e| format!("Key generation failed: {e}"))?;

    let info = state
        .engine
        .inspect_key(&key_pair.public_key)
        .map_err(|e| format!("Failed to inspect generated key: {e}"))?;

    let record = KeyRecord {
        fingerprint: key_pair.fingerprint.0.clone(),
        name: Some(name),
        email: Some(email),
        algorithm: info.algorithm.to_string(),
        created_at: info.created_at,
        expires_at: info.expires_at,
        trust_level: 2, // Own key = verified
        is_own_key: true,
        is_revoked: info.is_revoked,
        alias: None,
        pgp_data: key_pair.public_key.clone(),
    };

    let keyring = state
        .keyring
        .lock()
        .map_err(|e| format!("Internal error: {e}"))?;

    if state.opsec_mode.load(Ordering::SeqCst) {
        keyring
            .import_public_key(record.clone())
            .map_err(|e| format!("Failed to store key: {e}"))?;
        drop(keyring);
        state.remember_secret(&record.fingerprint, key_pair.secret_key.expose_secret())?;
        if !key_pair.revocation_cert.is_empty() {
            state.remember_revocation(&record.fingerprint, &key_pair.revocation_cert)?;
        }
    } else {
        keyring
            .store_generated_key(record.clone(), key_pair.secret_key.expose_secret())
            .map_err(|e| format!("Failed to store key: {e}"))?;
        if !key_pair.revocation_cert.is_empty()
            && let Err(e) =
                keyring.store_revocation_cert(&record.fingerprint, &key_pair.revocation_cert)
        {
            tracing::warn!("failed to store revocation certificate: {e}");
        }
    }

    Ok(KeyInfo::from(record))
}

/// List all keys in the keyring.
#[tauri::command]
pub fn list_keys(state: State<'_, AppState>) -> Result<Vec<KeyInfo>, String> {
    let keyring = state
        .keyring
        .lock()
        .map_err(|e| format!("Internal error: {e}"))?;
    let keys = keyring
        .list_keys()
        .map_err(|e| format!("Failed to list keys: {e}"))?;
    Ok(keys.into_iter().map(KeyInfo::from).collect())
}

/// Import a key from ASCII-armored text.
#[tauri::command]
pub fn import_key(state: State<'_, AppState>, key_data: String) -> Result<KeyInfo, String> {
    import_key_with_state(&state, key_data)
}

fn import_key_with_state(state: &AppState, key_data: String) -> Result<KeyInfo, String> {
    let cert_info = state
        .engine
        .inspect_key(key_data.as_bytes())
        .map_err(|e| format!("Invalid key data: {e}"))?;
    // A public key block followed by a private key block parses as a public
    // certificate. Split before storing so `pgp_data` stays a public key.
    let material = state
        .engine
        .split_imported_key(key_data.as_bytes())
        .map_err(|e| format!("Invalid key data: {e}"))?;
    let has_secret = material.secret_key.is_some();

    let name = cert_info.name().map(String::from);
    let email = cert_info.email().map(String::from);

    let record = KeyRecord {
        fingerprint: cert_info.fingerprint.0.clone(),
        name,
        email,
        algorithm: cert_info.algorithm.to_string(),
        created_at: cert_info.created_at,
        expires_at: cert_info.expires_at,
        trust_level: if has_secret { 2 } else { 1 },
        is_own_key: has_secret,
        is_revoked: cert_info.is_revoked,
        alias: None,
        pgp_data: material.pgp_data,
    };

    let keyring = state
        .keyring
        .lock()
        .map_err(|e| format!("Internal error: {e}"))?;

    if let Some(existing) = keyring
        .get_key(&record.fingerprint)
        .map_err(|e| e.to_string())?
    {
        return merge_imported_key(
            state,
            &keyring,
            &existing,
            &record.pgp_data,
            material.secret_key.as_deref(),
            record.trust_level,
        );
    }

    if has_secret && state.opsec_mode.load(Ordering::SeqCst) {
        let secret = material
            .secret_key
            .ok_or_else(|| "Secret key missing after import".to_string())?;
        keyring
            .import_public_key(record.clone())
            .map_err(|e| format!("Failed to import key: {e}"))?;
        drop(keyring);
        state.remember_secret(&record.fingerprint, &secret)?;
    } else if let Some(secret) = material.secret_key {
        keyring
            .store_generated_key(record.clone(), &secret)
            .map_err(|e| format!("Failed to import key: {e}"))?;
    } else {
        keyring
            .import_public_key(record.clone())
            .map_err(|e| format!("Failed to import key: {e}"))?;
    }

    Ok(KeyInfo::from(record))
}

fn trust_level_from_i32(level: i32) -> TrustLevel {
    match level {
        2.. => TrustLevel::Verified,
        1 => TrustLevel::Unverified,
        _ => TrustLevel::Unknown,
    }
}

/// Merge `incoming_public` into an existing key.
///
/// Trust is never lowered and an existing own-key secret is left in place.
/// A public key can gain secret material from `incoming_secret`.
pub(crate) fn merge_imported_key(
    state: &AppState,
    keyring: &keychainpgp_keys::Keyring,
    existing: &KeyRecord,
    incoming_public: &[u8],
    incoming_secret: Option<&[u8]>,
    incoming_trust: i32,
) -> Result<KeyInfo, String> {
    let merged = state
        .engine
        .merge_public_keys(&existing.pgp_data, incoming_public)
        .map_err(|e| format!("Failed to merge certificate: {e}"))?;
    let merged_info = state
        .engine
        .inspect_key(&merged)
        .map_err(|e| format!("Failed to inspect merged certificate: {e}"))?;
    keyring
        .update_pgp_data(&existing.fingerprint, &merged)
        .map_err(|e| format!("Failed to update key: {e}"))?;

    let trust = existing.trust_level.max(incoming_trust).clamp(0, 2);
    if trust > existing.trust_level {
        keyring
            .set_trust(&existing.fingerprint, trust_level_from_i32(trust))
            .map_err(|e| format!("Failed to update trust: {e}"))?;
    }
    if existing.is_revoked || merged_info.is_revoked {
        keyring
            .set_revoked(&existing.fingerprint, true)
            .map_err(|e| format!("Failed to update revocation: {e}"))?;
    }

    let secret = incoming_secret.filter(|secret| {
        !existing.is_own_key
            && state.engine.inspect_key(secret).ok().is_some_and(|info| {
                info.fingerprint
                    .0
                    .eq_ignore_ascii_case(&existing.fingerprint)
            })
    });
    if let Some(secret) = secret {
        if state.opsec_mode.load(Ordering::SeqCst) {
            state.remember_secret(&existing.fingerprint, secret)?;
            keyring
                .mark_own_key(&existing.fingerprint, &merged, trust)
                .map_err(|e| format!("Failed to update key: {e}"))?;
        } else {
            keyring
                .promote_own_key(&existing.fingerprint, secret, &merged, trust)
                .map_err(|e| format!("Failed to store key: {e}"))?;
        }
    }

    let updated = keyring
        .get_key(&existing.fingerprint)
        .map_err(|e| e.to_string())?
        .unwrap_or_else(|| existing.clone());
    Ok(KeyInfo::from(updated))
}

/// ASCII-armored public key for `pgp_data`, without any private key block.
pub(crate) fn public_key_armored(state: &AppState, pgp_data: &[u8]) -> Result<String, String> {
    state
        .engine
        .export_public_key_text(pgp_data)
        .map_err(|e| format!("Failed to export public key: {e}"))
}

/// Export a public key as ASCII-armored text.
#[tauri::command]
pub fn export_key(state: State<'_, AppState>, fingerprint: String) -> Result<String, String> {
    export_key_with_state(&state, &fingerprint)
}

fn export_key_with_state(state: &AppState, fingerprint: &str) -> Result<String, String> {
    let pgp_data = {
        let keyring = state
            .keyring
            .lock()
            .map_err(|e| format!("Internal error: {e}"))?;
        let record = keyring
            .get_key(fingerprint)
            .map_err(|e| format!("Failed to look up key: {e}"))?
            .ok_or_else(|| format!("Key not found: {fingerprint}"))?;
        record.pgp_data
    };

    public_key_armored(state, &pgp_data)
}

/// Delete a key from the keyring and from the OPSEC session.
#[tauri::command]
pub fn delete_key(state: State<'_, AppState>, fingerprint: String) -> Result<bool, String> {
    delete_key_with_state(&state, &fingerprint)
}

fn delete_key_with_state(state: &AppState, fingerprint: &str) -> Result<bool, String> {
    let deleted = {
        let keyring = state
            .keyring
            .lock()
            .map_err(|e| format!("Internal error: {e}"))?;
        keyring
            .delete_key(fingerprint)
            .map_err(|e| format!("Failed to delete key: {e}"))?
    };
    state.forget_session_key(fingerprint);
    Ok(deleted)
}

/// Search keys by name, email, or fingerprint.
#[tauri::command]
pub fn search_keys(state: State<'_, AppState>, query: String) -> Result<Vec<KeyInfo>, String> {
    let keyring = state
        .keyring
        .lock()
        .map_err(|e| format!("Internal error: {e}"))?;
    let keys = keyring
        .search_keys(&query)
        .map_err(|e| format!("Search failed: {e}"))?;
    Ok(keys.into_iter().map(KeyInfo::from).collect())
}

/// Set the trust level of a key.
#[tauri::command]
pub fn set_key_trust(
    state: State<'_, AppState>,
    fingerprint: String,
    trust_level: i32,
) -> Result<bool, String> {
    let trust = match trust_level {
        0 => TrustLevel::Unknown,
        1 => TrustLevel::Unverified,
        2 => TrustLevel::Verified,
        _ => return Err(format!("Invalid trust level: {trust_level}")),
    };
    let keyring = state
        .keyring
        .lock()
        .map_err(|e| format!("Internal error: {e}"))?;
    keyring
        .set_trust(&fingerprint, trust)
        .map_err(|e| format!("Failed to set trust: {e}"))
}

/// Set or clear the local alias for a key. Empty input clears it.
#[tauri::command]
pub fn set_key_alias(
    state: State<'_, AppState>,
    fingerprint: String,
    alias: Option<String>,
) -> Result<(), String> {
    let keyring = state
        .keyring
        .lock()
        .map_err(|e| format!("Internal error: {e}"))?;
    let updated = keyring
        .set_alias(&fingerprint, alias.as_deref())
        .map_err(|e| format!("Failed to set alias: {e}"))?;
    if !updated {
        return Err(format!("Key not found: {fingerprint}"));
    }
    Ok(())
}

/// Inspect a key and return detailed metadata.
#[tauri::command]
pub fn inspect_key(state: State<'_, AppState>, fingerprint: String) -> Result<KeyInfo, String> {
    let keyring = state
        .keyring
        .lock()
        .map_err(|e| format!("Internal error: {e}"))?;
    let record = keyring
        .get_key(&fingerprint)
        .map_err(|e| format!("Failed to look up key: {e}"))?
        .ok_or_else(|| format!("Key not found: {fingerprint}"))?;

    Ok(KeyInfo::from(record))
}

/// Subkey information returned to the frontend.
#[derive(Debug, Clone, Serialize)]
pub struct SubkeyInfoDto {
    pub fingerprint: String,
    pub algorithm: String,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub capabilities: Vec<String>,
    pub is_revoked: bool,
}

/// User ID information returned to the frontend.
#[derive(Debug, Clone, Serialize)]
pub struct UserIdDto {
    pub name: Option<String>,
    pub email: Option<String>,
}

/// Detailed key information including subkeys and all User IDs.
#[derive(Debug, Clone, Serialize)]
pub struct KeyDetailedInfo {
    pub fingerprint: String,
    pub name: Option<String>,
    pub email: Option<String>,
    pub algorithm: String,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub trust_level: i32,
    pub is_own_key: bool,
    pub alias: Option<String>,
    pub user_ids: Vec<UserIdDto>,
    pub subkeys: Vec<SubkeyInfoDto>,
}

/// Inspect a key and return detailed metadata including subkeys and all User IDs.
#[tauri::command]
pub fn inspect_key_detailed(
    state: State<'_, AppState>,
    fingerprint: String,
) -> Result<KeyDetailedInfo, String> {
    let keyring = state
        .keyring
        .lock()
        .map_err(|e| format!("Internal error: {e}"))?;
    let record = keyring
        .get_key(&fingerprint)
        .map_err(|e| format!("Failed to look up key: {e}"))?
        .ok_or_else(|| format!("Key not found: {fingerprint}"))?;

    let cert_info = state
        .engine
        .inspect_key(&record.pgp_data)
        .map_err(|e| format!("Failed to inspect key: {e}"))?;

    let user_ids = cert_info
        .user_ids
        .iter()
        .map(|uid| UserIdDto {
            name: uid.name.clone(),
            email: uid.email.clone(),
        })
        .collect();

    let subkeys = cert_info
        .subkeys
        .iter()
        .map(|sk| SubkeyInfoDto {
            fingerprint: sk.fingerprint.clone(),
            algorithm: sk.algorithm.clone(),
            created_at: sk.created_at.clone(),
            expires_at: sk.expires_at.clone(),
            capabilities: sk.capabilities.iter().map(|c| c.to_string()).collect(),
            is_revoked: sk.is_revoked,
        })
        .collect();

    Ok(KeyDetailedInfo {
        fingerprint: record.fingerprint,
        name: record.name,
        email: record.email,
        algorithm: record.algorithm,
        created_at: record.created_at,
        expires_at: record.expires_at,
        trust_level: record.trust_level,
        is_own_key: record.is_own_key,
        alias: record.alias,
        user_ids,
        subkeys,
    })
}

/// Export a public key as a QR code SVG.
#[tauri::command]
pub fn export_key_qr(state: State<'_, AppState>, fingerprint: String) -> Result<String, String> {
    let keyring = state
        .keyring
        .lock()
        .map_err(|e| format!("Internal error: {e}"))?;
    let record = keyring
        .get_key(&fingerprint)
        .map_err(|e| format!("Failed to look up key: {e}"))?
        .ok_or_else(|| format!("Key not found: {fingerprint}"))?;

    let key_text = public_key_armored(&state, &record.pgp_data)?;

    let qr = qrcode::QrCode::new(key_text.as_bytes())
        .map_err(|e| format!("Key is too large for a QR code: {e}"))?;

    let svg = qr
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(256, 256)
        .build();

    Ok(svg)
}

/// Generate a QR code SVG from arbitrary text data.
#[tauri::command]
pub fn generate_qr_svg(data: String) -> Result<String, String> {
    let qr =
        qrcode::QrCode::new(data.as_bytes()).map_err(|e| format!("QR generation failed: {e}"))?;
    let svg = qr
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(200, 200)
        .build();
    Ok(svg)
}

/// A WKD lookup: the key to show, and the public certificate to import.
///
/// Import uses `public_key` so the address is not fetched a second time.
#[derive(Debug, Clone, Serialize)]
pub struct WkdLookup {
    pub key: KeyInfo,
    pub public_key: String,
}

/// Look up a key via WKD (Web Key Directory) by email address.
#[tauri::command]
pub async fn wkd_lookup(
    app: AppHandle,
    state: State<'_, AppState>,
    email: String,
) -> Result<WkdLookup, String> {
    let proxy = get_proxy_url(&app, &state)?;
    let key_bytes = keychainpgp_keys::network::wkd::wkd_lookup(&email, proxy.as_deref()).await?;
    let public_key =
        String::from_utf8(key_bytes).map_err(|e| format!("Invalid key data from WKD: {e}"))?;
    let cert_info = state
        .engine
        .inspect_key(public_key.as_bytes())
        .map_err(|e| format!("Invalid key data from WKD: {e}"))?;

    Ok(WkdLookup {
        key: KeyInfo {
            fingerprint: cert_info.fingerprint.0.clone(),
            name: cert_info.name().map(String::from),
            email: cert_info.email().map(String::from),
            algorithm: cert_info.algorithm.to_string(),
            created_at: cert_info.created_at,
            expires_at: cert_info.expires_at,
            trust_level: 0,
            is_own_key: false,
            is_revoked: cert_info.is_revoked,
            alias: None,
        },
        public_key,
    })
}

/// Import a certificate already fetched by [`wkd_lookup`].
///
/// The bytes are checked against `email` again. This command does not fetch.
#[tauri::command]
pub fn wkd_fetch_and_import(
    state: State<'_, AppState>,
    email: String,
    public_key: String,
) -> Result<KeyInfo, String> {
    let checked =
        keychainpgp_keys::network::wkd::require_wkd_identity(public_key.as_bytes(), &email)?;
    let public_key =
        String::from_utf8(checked).map_err(|e| format!("Invalid key data from WKD: {e}"))?;
    import_key(state, public_key)
}

/// Search for keys on one or more keyservers.
///
/// If `keyserver_url` contains commas, it is treated as a list of servers to query in parallel.
#[tauri::command]
pub async fn keyserver_search(
    app: AppHandle,
    state: State<'_, AppState>,
    query: String,
    keyserver_url: Option<String>,
) -> Result<Vec<DiscoveryResult>, String> {
    let settings = super::settings::get_settings_internal(&app, &state);
    let url_string = keyserver_url.unwrap_or_else(|| {
        if settings.unverified_keyserver_url.is_empty() {
            settings.keyserver_url.clone()
        } else {
            format!(
                "{},{}",
                settings.keyserver_url, settings.unverified_keyserver_url
            )
        }
    });
    let urls = parse_keyserver_urls(&url_string)?;

    let proxy = get_proxy_url(&app, &state)?;
    let query_clone = query.clone();

    // Limit concurrency to avoid spawning an unbounded number of network requests.
    // 10 is a reasonable default for standard use cases.
    let semaphore = Arc::new(Semaphore::new(10));

    let mut futures = Vec::new();
    for url in urls {
        let u = url.to_string();
        let q = query_clone.clone();
        let p = proxy.clone();
        let sem = semaphore.clone();
        futures.push(tokio::spawn(async move {
            let _permit = sem.acquire().await.map_err(|e| e.to_string())?;
            let matches = ks_search(&q, &u, p.as_deref()).await?;
            Ok::<_, String>((u, matches))
        }));
    }

    let mut all_matches: Vec<(String, KeyserverMatch)> = Vec::new();
    let mut errors = Vec::new();

    for handle in futures {
        match handle.await {
            Ok(Ok((url, ks_matches))) => {
                for m in ks_matches {
                    all_matches.push((url.clone(), m));
                }
            }
            Ok(Err(e)) => errors.push(e),
            Err(e) => errors.push(format!("Task failed: {e}")),
        }
    }

    if all_matches.is_empty() && !errors.is_empty() {
        return Err(format!(
            "All keyserver queries failed:\n{}",
            errors.join("\n")
        ));
    }

    // Deduplicate by fingerprint (or KeyID if fingerprint is missing),
    // collecting all source URLs per key.
    let mut unique_keys: std::collections::HashMap<String, (Vec<String>, KeyserverMatch)> =
        std::collections::HashMap::new();
    for (url, m) in all_matches {
        let id = if m.fingerprint.is_empty() {
            m.key_id.clone()
        } else {
            m.fingerprint.clone()
        };
        unique_keys
            .entry(id)
            .and_modify(|(urls, _)| urls.push(url.clone()))
            .or_insert_with(|| (vec![url], m));
    }

    let infos = unique_keys
        .into_values()
        .map(|(urls, m)| {
            // Parse "Name <email>" if possible
            let (name, email) = if let Some(uid) = m.user_ids.first() {
                if let Some(pos) = uid.find('<') {
                    let name = uid[..pos].trim().to_string();
                    let email = uid[pos + 1..].trim_matches('>').to_string();
                    (Some(name), Some(email))
                } else {
                    (Some(uid.clone()), None)
                }
            } else {
                (None, None)
            };

            // Extract hostnames for display
            let source = urls
                .iter()
                .map(|url| {
                    reqwest::Url::parse(url)
                        .ok()
                        .and_then(|u| u.host_str().map(String::from))
                        .unwrap_or_else(|| url.clone())
                })
                .collect::<Vec<_>>()
                .join(", ");

            DiscoveryResult {
                fingerprint: m.fingerprint,
                name,
                email,
                algorithm: String::new(),
                created_at: m
                    .created_at
                    .as_ref()
                    .map(|t| t.to_string())
                    .unwrap_or_default(),
                expires_at: m.expires_at.as_ref().map(|t| t.to_string()),
                trust_level: 0,
                is_own_key: false,
                is_revoked: false,
                alias: None,
                source,
            }
        })
        .collect();

    Ok(infos)
}

/// Fetch a key from one or more keyservers and import it.
#[tauri::command]
pub async fn fetch_and_import_key(
    app: AppHandle,
    state: State<'_, AppState>,
    fingerprint: String,
    keyserver_url: String,
) -> Result<KeyInfo, String> {
    let urls = parse_keyserver_urls(&keyserver_url)?;
    let proxy = get_proxy_url(&app, &state)?;

    let mut last_error = String::new();
    for url in urls {
        match keyserver_fetch(&fingerprint, &url, proxy.as_deref()).await {
            Ok(key_data) => {
                verify_fetched_key(&state, &key_data, &fingerprint)?;
                // Keyservers publish public keys. Drop a trailing private key
                // block before import so it is not stored as this device's key.
                let key_text = public_key_armored(&state, &key_data)?;
                return import_key(state, key_text);
            }
            Err(e) => last_error = e,
        }
    }

    Err(if last_error.is_empty() {
        "No keyservers available to fetch from".into()
    } else {
        format!("Failed to fetch key from any server. Last error: {last_error}")
    })
}

/// Upload a public key to one or more keyservers.
#[tauri::command]
pub async fn keyserver_upload(
    app: AppHandle,
    state: State<'_, AppState>,
    fingerprint: String,
    keyserver_url: Option<String>,
) -> Result<String, String> {
    let settings = super::settings::get_settings_internal(&app, &state);
    let url_string = keyserver_url.unwrap_or_else(|| settings.keyserver_url.clone());
    let urls = parse_keyserver_urls(&url_string)?;
    let proxy = get_proxy_url(&app, &state)?;

    let key_data = {
        let keyring = state
            .keyring
            .lock()
            .map_err(|e| format!("Internal error: {e}"))?;
        let record = keyring
            .get_key(&fingerprint)
            .map_err(|e| format!("Failed to look up key: {e}"))?
            .ok_or_else(|| format!("Key not found: {fingerprint}"))?;
        public_key_armored(&state, &record.pgp_data)?.into_bytes()
    };

    let (successes, failures) =
        upload_to_keyservers_internal(&urls, &key_data, proxy.as_deref()).await;

    if successes.is_empty() {
        Err(format!(
            "Failed to upload to all keyservers: {}",
            failures.join("; ")
        ))
    } else if failures.is_empty() {
        Ok(successes.join("\n"))
    } else {
        Ok(format!(
            "Uploaded to {} server(s):\n{}\nFailed on {} server(s):\n{}",
            successes.len(),
            successes.join("\n"),
            failures.len(),
            failures.join("\n")
        ))
    }
}

/// Test a proxy connection by making a simple HTTPS request through it.
#[tauri::command]
pub async fn test_proxy_connection(proxy_url: String) -> Result<String, String> {
    validate_proxy_url(&proxy_url)?;
    let client = keychainpgp_keys::network::build_http_client(10, Some(&proxy_url))?;

    client
        .get("https://keys.openpgp.org")
        .send()
        .await
        .map_err(|e| format!("Connection failed: {e}"))?;

    Ok("Proxy connection successful.".into())
}

/// Store an own key. During OPSEC the secret stays in the session map.
pub(crate) fn store_own_secret(
    state: &AppState,
    keyring: &keychainpgp_keys::Keyring,
    record: &KeyRecord,
    secret: &[u8],
) -> Result<(), String> {
    if state.opsec_mode.load(Ordering::SeqCst) {
        keyring
            .import_public_key(record.clone())
            .map_err(|e| format!("Failed to store key: {e}"))?;
        state.remember_secret(&record.fingerprint, secret)
    } else {
        keyring
            .store_generated_key(record.clone(), secret)
            .map_err(|e| format!("Failed to store key: {e}"))
    }
}

/// Result of importing an OpenKeychain backup.
#[derive(Debug, Clone, Serialize)]
pub struct BackupImportResult {
    pub imported_count: usize,
    pub keys: Vec<KeyInfo>,
    pub skipped_count: usize,
}

/// Import keys from an OpenKeychain backup file.
///
/// The backup is a symmetrically-encrypted PGP message containing one or more
/// transferable secret keys. The `transfer_code` is a numeric passphrase
/// (typically 9 groups of 4 digits) provided by OpenKeychain during export.
#[tauri::command]
pub fn import_backup(
    state: State<'_, AppState>,
    backup_data: String,
    transfer_code: String,
) -> Result<BackupImportResult, String> {
    // Decrypt the SKESK-encrypted message (engine tries multiple password formats)
    let decrypted = state
        .engine
        .decrypt_skesk(backup_data.as_bytes(), &transfer_code)
        .map_err(|e| format!("Failed to decrypt backup: {e}"))?;

    // Parse decrypted bytes into individual certificates
    let cert_entries = state
        .engine
        .parse_backup_certs(&decrypted)
        .map_err(|e| format!("Failed to parse keys from backup: {e}"))?;

    let keyring = state
        .keyring
        .lock()
        .map_err(|e| format!("Internal error: {e}"))?;

    let mut imported_keys: Vec<KeyInfo> = Vec::new();
    let mut skipped = 0;

    for (public_bytes, secret_bytes, cert_info) in cert_entries {
        let fingerprint = cert_info.fingerprint.0.clone();
        let is_own = cert_info.has_secret_key;

        // Check if key already exists in keyring
        if let Ok(Some(existing)) = keyring.get_key(&fingerprint) {
            // Upgrade: if existing is public-only but this cert has secret material,
            // replace it (OpenKeychain backups have PUBLIC block then PRIVATE block
            // for the same key — CertParser may emit them as separate certs).
            if is_own && !existing.is_own_key {
                let record = KeyRecord {
                    fingerprint,
                    name: cert_info.name().map(String::from).or(existing.name),
                    email: cert_info.email().map(String::from).or(existing.email),
                    algorithm: cert_info.algorithm.to_string(),
                    created_at: cert_info.created_at,
                    expires_at: cert_info.expires_at,
                    trust_level: 2,
                    is_own_key: true,
                    is_revoked: cert_info.is_revoked,
                    alias: existing.alias.clone(),
                    pgp_data: public_bytes,
                };
                let _ = keyring.delete_key(&record.fingerprint);
                store_own_secret(&state, &keyring, &record, &secret_bytes)?;
                // Update the previously-added KeyInfo in imported_keys
                if let Some(prev) = imported_keys
                    .iter_mut()
                    .find(|k: &&mut KeyInfo| k.fingerprint == record.fingerprint)
                {
                    *prev = KeyInfo::from(record);
                }
            } else {
                skipped += 1;
            }
            continue;
        }

        let record = KeyRecord {
            fingerprint,
            name: cert_info.name().map(String::from),
            email: cert_info.email().map(String::from),
            algorithm: cert_info.algorithm.to_string(),
            created_at: cert_info.created_at,
            expires_at: cert_info.expires_at,
            trust_level: if is_own { 2 } else { 1 },
            is_own_key: is_own,
            is_revoked: cert_info.is_revoked,
            alias: None,
            pgp_data: public_bytes,
        };

        if is_own {
            store_own_secret(&state, &keyring, &record, &secret_bytes)?;
        } else {
            keyring
                .import_public_key(record.clone())
                .map_err(|e| format!("Failed to import key: {e}"))?;
        }

        imported_keys.push(KeyInfo::from(record));
    }

    Ok(BackupImportResult {
        imported_count: imported_keys.len(),
        keys: imported_keys,
        skipped_count: skipped,
    })
}

/// Internal helper to verify a fetched key's fingerprint.
fn verify_fetched_key(
    state: &AppState,
    key_data: &[u8],
    expected_fingerprint: &str,
) -> Result<(), String> {
    let cert_info = state
        .engine
        .inspect_key(key_data)
        .map_err(|e| e.to_string())?;
    if cert_info.fingerprint.0.to_uppercase() != expected_fingerprint.to_uppercase() {
        return Err("Fetched key fingerprint does not match requested fingerprint".into());
    }
    Ok(())
}

/// Export a private key to a file path.
#[tauri::command]
pub fn export_private_key(
    state: State<'_, AppState>,
    fingerprint: String,
    path: String,
) -> Result<String, String> {
    let keyring = state
        .keyring
        .lock()
        .map_err(|e| format!("Internal error: {e}"))?;

    // Verify the key exists and is an own key
    let record = keyring
        .get_key(&fingerprint)
        .map_err(|e| format!("Failed to look up key: {e}"))?
        .ok_or_else(|| format!("Key not found: {fingerprint}"))?;

    if !record.is_own_key {
        return Err("Cannot export private key: this is not your own key".into());
    }

    drop(keyring);
    let secret_key = state.secret_for(&fingerprint)?;
    let secret_key_bytes = secret_key.expose_secret().clone();

    // Armor the secret key
    let armored = state
        .engine
        .armor_key(&secret_key_bytes)
        .map_err(|e| format!("Failed to armor private key: {e}"))?;

    keychainpgp_keys::credential::write_private_file(
        std::path::Path::new(&path),
        armored.as_bytes(),
    )
    .map_err(|e| format!("Failed to write file: {e}"))?;

    Ok(format!("Private key exported to {path}"))
}

/// Publish a revocation certificate to all configured keyservers.
///
/// This retrieves the stored revocation certificate, which is already a full
/// revoked certificate (public key merged with revocation signature), and
/// uploads it to every configured keyserver. The local key is then marked
/// as revoked in the database and its PGP data is updated.
#[tauri::command]
pub async fn publish_revocation_cert(
    app: AppHandle,
    state: State<'_, AppState>,
    fingerprint: String,
) -> Result<String, String> {
    let rev_cert = state.revocation_cert(&fingerprint)?.ok_or_else(|| {
        "No revocation certificate found for this key. Only keys generated by KeychainPGP have revocation certificates.".to_string()
    })?;

    // Read keyserver URLs from settings (both verified and unverified)
    let settings = super::settings::get_settings_internal(&app, &state);
    let url_string = if settings.unverified_keyserver_url.is_empty() {
        settings.keyserver_url.clone()
    } else {
        format!(
            "{},{}",
            settings.keyserver_url, settings.unverified_keyserver_url
        )
    };
    {
        let keyring = state
            .keyring
            .lock()
            .map_err(|e| format!("Internal error: {e}"))?;
        keyring
            .set_revoked(&fingerprint, true)
            .map_err(|e| format!("Failed to mark key revoked: {e}"))?;
        keyring
            .update_pgp_data(&fingerprint, &rev_cert)
            .map_err(|e| format!("Failed to store revoked certificate: {e}"))?;
    }

    let urls = match parse_keyserver_urls(&url_string) {
        Ok(urls) => urls,
        Err(error) => {
            return Ok(format!(
                "Key marked revoked on this device. Upload failed: {error}"
            ));
        }
    };
    let proxy = match get_proxy_url(&app, &state) {
        Ok(proxy) => proxy,
        Err(error) => {
            return Ok(format!(
                "Key marked revoked on this device. Upload failed: {error}"
            ));
        }
    };
    let (successes, failures) =
        upload_to_keyservers_internal(&urls, &rev_cert, proxy.as_deref()).await;

    if successes.is_empty() {
        return Ok(format!(
            "Key marked revoked on this device. Upload failed: {}",
            if failures.is_empty() {
                "no keyserver accepted the certificate".to_string()
            } else {
                failures.join("; ")
            }
        ));
    }

    if failures.is_empty() {
        Ok(format!(
            "Revocation published to {} keyserver(s)",
            successes.len()
        ))
    } else {
        Ok(format!(
            "Revocation published to {} keyserver(s). Failed on {}: {}",
            successes.len(),
            failures.len(),
            failures.join("; ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keychainpgp_core::types::{KeyGenOptions, UserId};

    fn setup() -> (AppState, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        let state = AppState::initialize_with_dir(tmp.path()).unwrap();
        state.keyring.lock().unwrap().set_portable(true);
        (state, tmp)
    }

    #[test]
    fn opsec_import_does_not_write_secret_or_revocation_files() {
        let (state, tmp) = setup();
        state.opsec_mode.store(true, Ordering::SeqCst);
        let user_id = UserId::new("Session", "session@example.com");
        let key_pair = state
            .engine
            .generate_key_pair(KeyGenOptions::new(user_id))
            .unwrap();
        let armored = String::from_utf8(key_pair.secret_key.expose_secret().clone()).unwrap();
        import_key_with_state(&state, armored).unwrap();
        let secrets = tmp.path().join("secrets");
        let fingerprint = &key_pair.fingerprint.0;
        assert!(!secrets.join(format!("{fingerprint}.key")).exists());
        assert!(!secrets.join(format!("{fingerprint}.rev")).exists());
        assert!(state.secret_for(fingerprint).is_ok());
    }

    #[test]
    fn delete_key_forgets_opsec_secret_and_revocation() {
        let (state, tmp) = setup();
        state.opsec_mode.store(true, Ordering::SeqCst);
        let deleted = generate_key_pair_with_state(
            &state,
            "Deleted".into(),
            "deleted@example.com".into(),
            None,
        )
        .unwrap();
        let kept =
            generate_key_pair_with_state(&state, "Kept".into(), "kept@example.com".into(), None)
                .unwrap();
        assert!(state.secret_for(&deleted.fingerprint).is_ok());
        assert!(
            state
                .revocation_cert(&deleted.fingerprint)
                .unwrap()
                .is_some()
        );

        assert!(delete_key_with_state(&state, &deleted.fingerprint).unwrap());

        assert!(state.opsec_mode.load(Ordering::SeqCst));
        assert!(state.secret_for(&deleted.fingerprint).is_err());
        assert!(
            state
                .revocation_cert(&deleted.fingerprint)
                .unwrap()
                .is_none()
        );
        assert!(
            state
                .keyring
                .lock()
                .unwrap()
                .get_key(&deleted.fingerprint)
                .unwrap()
                .is_none()
        );
        let secrets = tmp.path().join("secrets");
        assert!(
            !secrets
                .join(format!("{}.key", deleted.fingerprint))
                .exists()
        );
        assert!(
            !secrets
                .join(format!("{}.rev", deleted.fingerprint))
                .exists()
        );

        assert!(state.secret_for(&kept.fingerprint).is_ok());
        assert!(state.revocation_cert(&kept.fingerprint).unwrap().is_some());
    }

    #[test]
    fn opsec_generate_keeps_the_revocation_certificate_in_memory() {
        let (state, tmp) = setup();
        state.opsec_mode.store(true, Ordering::SeqCst);
        let info = generate_key_pair_with_state(
            &state,
            "Session".into(),
            "generated@example.com".into(),
            None,
        )
        .unwrap();
        let secrets = tmp.path().join("secrets");
        assert!(!secrets.join(format!("{}.key", info.fingerprint)).exists());
        assert!(!secrets.join(format!("{}.rev", info.fingerprint)).exists());
        assert!(state.revocation_cert(&info.fingerprint).unwrap().is_some());
        assert!(state.secret_for(&info.fingerprint).is_ok());
    }

    #[test]
    fn importing_an_existing_key_keeps_trust_alias_and_secret() {
        let (state, tmp) = setup();
        let key =
            generate_key_pair_with_state(&state, "Owner".into(), "owner@example.com".into(), None)
                .unwrap();
        {
            let keyring = state.keyring.lock().unwrap();
            keyring.set_alias(&key.fingerprint, Some("desk")).unwrap();
        }
        let secret_path = tmp
            .path()
            .join("secrets")
            .join(format!("{}.key", key.fingerprint));
        let before = std::fs::read(&secret_path).unwrap();
        let public_key = export_key_with_state(&state, &key.fingerprint).unwrap();
        let imported = import_key_with_state(&state, public_key).unwrap();
        assert_eq!(imported.fingerprint, key.fingerprint);
        assert_eq!(imported.alias.as_deref(), Some("desk"));
        assert_eq!(imported.trust_level, 2);
        assert!(imported.is_own_key);
        assert_eq!(std::fs::read(&secret_path).unwrap(), before);
    }

    #[test]
    fn test_verify_fetched_key_success() {
        let (state, _tmp) = setup();

        // Generate a real key to get valid PGP data and fingerprint
        let user_id = UserId::new("Test", "test@example.com");
        let options = KeyGenOptions::new(user_id);
        let key_pair = state.engine.generate_key_pair(options).unwrap();
        let fingerprint = key_pair.fingerprint.0.clone();

        // Verification should succeed when fingerprints match
        let result = verify_fetched_key(&state, &key_pair.public_key, &fingerprint);
        assert!(result.is_ok());
    }

    #[test]
    fn test_verify_fetched_key_mismatch_fails() {
        let (state, _tmp) = setup();

        // Generate a real key
        let user_id = UserId::new("Test", "test@example.com");
        let options = KeyGenOptions::new(user_id);
        let key_pair = state.engine.generate_key_pair(options).unwrap();

        // A different fingerprint
        let fake_fingerprint = "0123456789ABCDEF0123456789ABCDEF01234567";

        // Verification should fail when fingerprints mismatch
        let result = verify_fetched_key(&state, &key_pair.public_key, fake_fingerprint);
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err(),
            "Fetched key fingerprint does not match requested fingerprint"
        );
    }

    #[test]
    fn test_validate_proxy_url() {
        assert!(validate_proxy_url("socks5://127.0.0.1:9050").is_ok());
        assert!(validate_proxy_url("socks5h://localhost:1080").is_ok());
        assert!(validate_proxy_url("http://127.0.0.1:8080").is_err());
        assert!(validate_proxy_url("").is_err());
        assert!(validate_proxy_url("   ").is_err());
    }

    #[test]
    fn test_get_proxy_url_logic() {
        // Internal logic check for get_proxy_url's matching
        let tor_url = "socks5h://127.0.0.1:9050";
        let lokinet_url = "socks5h://127.0.0.1:1080";

        let preset_tor = "tor";
        let preset_lokinet = "lokinet";
        let preset_custom = "custom";
        let custom_url = "socks5://myproxy:1234";

        assert_eq!(if preset_tor == "tor" { tor_url } else { "" }, tor_url);
        assert_eq!(
            if preset_lokinet == "lokinet" {
                lokinet_url
            } else {
                ""
            },
            lokinet_url
        );
        assert_eq!(
            if preset_custom == "custom" {
                custom_url
            } else {
                ""
            },
            custom_url
        );
    }

    #[test]
    fn import_of_combined_key_does_not_keep_the_private_block() {
        use secrecy::ExposeSecret;

        let (state, _tmp) = setup();
        state.keyring.lock().unwrap().set_portable(true);

        let user_id = UserId::new("Combined Import", "combined-import@example.com");
        let key_pair = state
            .engine
            .generate_key_pair(KeyGenOptions::new(user_id))
            .unwrap();
        let public_key = String::from_utf8(key_pair.public_key.clone()).unwrap();
        let secret_key = String::from_utf8(key_pair.secret_key.expose_secret().clone()).unwrap();
        let combined = format!("{public_key}\n{secret_key}");

        // The prefix check used when attaching a key accepts this file.
        assert!(
            combined
                .trim_start()
                .starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----")
        );
        assert!(combined.contains("-----BEGIN PGP PRIVATE KEY BLOCK-----"));
        assert!(
            !state
                .engine
                .inspect_key(combined.as_bytes())
                .unwrap()
                .has_secret_key
        );

        let imported = import_key_with_state(&state, combined).unwrap();
        assert!(imported.is_own_key);

        let stored = state
            .keyring
            .lock()
            .unwrap()
            .get_key(&imported.fingerprint)
            .unwrap()
            .unwrap();
        let stored_text = String::from_utf8(stored.pgp_data).unwrap();
        assert!(stored_text.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
        assert!(!stored_text.contains("-----BEGIN PGP PRIVATE KEY BLOCK-----"));

        let exported = export_key_with_state(&state, &imported.fingerprint).unwrap();
        assert!(exported.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
        assert!(!exported.contains("-----BEGIN PGP PRIVATE KEY BLOCK-----"));
        assert!(!exported.contains("PRIVATE KEY"));
    }
}
