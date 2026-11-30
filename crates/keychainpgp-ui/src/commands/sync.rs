//! Key sync commands for transferring keys between devices.

use std::sync::atomic::Ordering;

use serde::Serialize;
use tauri::State;

use keychainpgp_core::CryptoEngine;
use secrecy::ExposeSecret;

use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct SyncBundle {
    /// Passphrase to share with the receiving device.
    pub passphrase: String,
    /// QR code parts (each is an SVG string).
    pub qr_parts: Vec<String>,
    /// The entire encrypted bundle as base64 for file export.
    pub file_data: String,
}

/// Export all own keys as an encrypted bundle for sync.
#[tauri::command]
pub fn export_key_bundle(
    state: State<'_, AppState>,
    qr_part_size: Option<u32>,
) -> Result<SyncBundle, String> {
    export_key_bundle_with_state(&state, qr_part_size)
}

fn export_key_bundle_with_state(
    state: &AppState,
    qr_part_size: Option<u32>,
) -> Result<SyncBundle, String> {
    let keyring = state
        .keyring
        .lock()
        .map_err(|e| format!("Internal error: {e}"))?;

    let all_keys = keyring
        .list_keys()
        .map_err(|e| format!("Failed to list keys: {e}"))?;

    // Build bundle of all keys (own keys with secret material + contact public keys)
    let mut entries = Vec::new();
    for key in &all_keys {
        let secret_key = if key.is_own_key {
            if state.opsec_mode.load(Ordering::SeqCst) {
                state
                    .opsec_secret_keys
                    .lock()
                    .ok()
                    .and_then(|keys| keys.get(&key.fingerprint).map(|secret| secret.to_vec()))
            } else if keyring.has_secret_key(&key.fingerprint) {
                keyring
                    .get_secret_key(&key.fingerprint)
                    .ok()
                    .map(|secret| secret.expose_secret().clone())
            } else {
                None
            }
        } else {
            None
        };

        let public_key = super::keys::public_key_armored(state, &key.pgp_data)?.into_bytes();
        entries.push(keychainpgp_keys::sync::KeyBundleEntry {
            fingerprint: key.fingerprint.clone(),
            public_key,
            secret_key,
            trust_level: key.trust_level,
            alias: key.alias.clone(),
        });
    }

    if entries.is_empty() {
        return Err("No keys to export. Generate or import a key first.".into());
    }

    let bundle = keychainpgp_keys::sync::KeyBundle {
        version: 2,
        keys: entries,
    };

    // Generate random passphrase
    let passphrase = keychainpgp_keys::sync::generate_sync_passphrase();

    // Serialize, compress, and encrypt with passphrase (SKESK)
    let bundle_json =
        serde_json::to_vec(&bundle).map_err(|e| format!("Serialization failed: {e}"))?;

    let compressed = keychainpgp_keys::sync::compress(&bundle_json)
        .map_err(|e| format!("Compression failed: {e}"))?;

    let encrypted = state
        .engine
        .encrypt_symmetric(&compressed, passphrase.as_bytes())
        .map_err(|e| format!("Encryption failed: {e}"))?;

    // Split into QR-sized parts with fountain parity codes
    let part_size = qr_part_size.unwrap_or(200) as usize;
    let parts = keychainpgp_keys::sync::split_for_qr_with_size(&encrypted, part_size)
        .map_err(|e| format!("QR split failed: {e}"))?;

    let data_qr_parts: Result<Vec<String>, String> = parts
        .iter()
        .map(|data| {
            let code = qrcode::QrCode::new(data.as_bytes())
                .map_err(|e| format!("QR generation failed: {e}"))?;
            Ok(code
                .render::<qrcode::render::svg::Color>()
                .min_dimensions(256, 256)
                .build())
        })
        .collect();

    let qr_parts = data_qr_parts?;

    let file_data = keychainpgp_keys::sync::base64_encode(&encrypted);

    Ok(SyncBundle {
        passphrase,
        qr_parts,
        file_data,
    })
}

/// Import a key bundle (from QR scan sequence or file).
#[tauri::command]
pub fn import_key_bundle(
    state: State<'_, AppState>,
    encrypted_data: String,
    passphrase: String,
) -> Result<usize, String> {
    import_key_bundle_with_state(&state, encrypted_data, passphrase)
}

fn import_key_bundle_with_state(
    state: &AppState,
    encrypted_data: String,
    passphrase: String,
) -> Result<usize, String> {
    let encrypted = keychainpgp_keys::sync::base64_decode(&encrypted_data)
        .map_err(|e| format!("Invalid data: {e}"))?;

    let decrypted = state
        .engine
        .decrypt_skesk(&encrypted, &passphrase)
        .map_err(|e| format!("Decryption failed — check the passphrase: {e}"))?;

    // Decompress if compressed (v2), or use raw JSON (v1 backward compat)
    let json_data = keychainpgp_keys::sync::decompress_or_raw(&decrypted)
        .map_err(|e| format!("Decompression failed: {e}"))?;

    let bundle: keychainpgp_keys::sync::KeyBundle =
        serde_json::from_slice(&json_data).map_err(|e| format!("Invalid bundle format: {e}"))?;

    if bundle.version > 2 {
        return Err(format!(
            "Unsupported bundle version: {}. Please update KeychainPGP.",
            bundle.version
        ));
    }

    let keyring = state
        .keyring
        .lock()
        .map_err(|e| format!("Internal error: {e}"))?;

    let mut imported = 0;
    for entry in &bundle.keys {
        let public_key = super::keys::public_key_armored(state, &entry.public_key)?;
        let cert_info = state
            .engine
            .inspect_key(public_key.as_bytes())
            .map_err(|e| format!("Invalid key in bundle: {e}"))?;
        let fingerprint = cert_info.fingerprint.0;
        let secret = entry.secret_key.as_deref().filter(|secret| {
            state
                .engine
                .inspect_key(secret)
                .ok()
                .is_some_and(|info| info.fingerprint.0.eq_ignore_ascii_case(&fingerprint))
        });
        let trust_level = entry.trust_level.clamp(0, 2);
        let existing = keyring
            .get_key(&fingerprint)
            .map_err(|e| format!("Failed to look up key: {e}"))?;

        if let Some(existing_key) = existing.as_ref() {
            super::keys::merge_imported_key(
                state,
                &keyring,
                existing_key,
                public_key.as_bytes(),
                if existing_key.is_own_key {
                    None
                } else {
                    secret
                },
                trust_level,
            )?;
            imported += 1;
            continue;
        }

        let record = keychainpgp_keys::KeyRecord {
            fingerprint,
            name: cert_info.user_ids.first().and_then(|u| u.name.clone()),
            email: cert_info.user_ids.first().and_then(|u| u.email.clone()),
            algorithm: format!("{}", cert_info.algorithm),
            created_at: cert_info.created_at,
            expires_at: cert_info.expires_at,
            trust_level,
            is_own_key: secret.is_some(),
            is_revoked: cert_info.is_revoked,
            alias: entry.alias.clone(),
            pgp_data: public_key.into_bytes(),
        };

        if let Some(secret) = secret {
            super::keys::store_own_secret(state, &keyring, &record, secret)?;
        } else {
            keyring
                .import_public_key(record)
                .map_err(|e| format!("Failed to import key: {e}"))?;
        }

        imported += 1;
    }

    Ok(imported)
}

/// Save sync bundle data to a file chosen by the user.
#[tauri::command]
pub fn save_sync_file(path: String, data: String) -> Result<(), String> {
    keychainpgp_keys::credential::write_private_file(std::path::Path::new(&path), data.as_bytes())
        .map_err(|e| format!("Failed to save file: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use keychainpgp_core::types::{KeyGenOptions, UserId};
    use keychainpgp_keys::storage::KeyRecord;
    use secrecy::ExposeSecret;

    fn setup() -> (AppState, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        let state = AppState::initialize_with_dir(tmp.path()).unwrap();
        state.keyring.lock().unwrap().set_portable(true);
        (state, tmp)
    }

    fn generate(
        state: &AppState,
        name: &str,
        email: &str,
    ) -> keychainpgp_core::types::GeneratedKeyPair {
        state
            .engine
            .generate_key_pair(KeyGenOptions::new(UserId::new(name, email)))
            .unwrap()
    }

    fn seal(state: &AppState, bundle: keychainpgp_keys::sync::KeyBundle) -> String {
        let json = serde_json::to_vec(&bundle).unwrap();
        let compressed = keychainpgp_keys::sync::compress(&json).unwrap();
        let encrypted = state
            .engine
            .encrypt_symmetric(&compressed, b"sync-pass")
            .unwrap();
        keychainpgp_keys::sync::base64_encode(&encrypted)
    }

    #[test]
    fn export_rejects_a_zero_part_size() {
        let (state, _tmp) = setup();
        let key = generate(&state, "Export", "export@example.com");
        let info = state.engine.inspect_key(&key.public_key).unwrap();
        state
            .keyring
            .lock()
            .unwrap()
            .store_generated_key(
                KeyRecord {
                    fingerprint: key.fingerprint.0.clone(),
                    name: Some("Export".into()),
                    email: Some("export@example.com".into()),
                    algorithm: info.algorithm.to_string(),
                    created_at: info.created_at,
                    expires_at: info.expires_at,
                    trust_level: 2,
                    is_own_key: true,
                    is_revoked: false,
                    alias: None,
                    pgp_data: key.public_key.clone(),
                },
                key.secret_key.expose_secret(),
            )
            .unwrap();
        let error = export_key_bundle_with_state(&state, Some(0)).unwrap_err();
        assert!(error.contains("zero"), "{error}");
    }

    #[test]
    fn import_uses_the_certificate_not_the_claimed_fingerprint() {
        let (state, tmp) = setup();
        let real = generate(&state, "Real", "real@example.com");
        let other = generate(&state, "Other", "other@example.com");
        let bundle = keychainpgp_keys::sync::KeyBundle {
            version: 2,
            keys: vec![keychainpgp_keys::sync::KeyBundleEntry {
                fingerprint: "DEADBEEF".into(),
                public_key: real.public_key.clone(),
                secret_key: Some(other.secret_key.expose_secret().clone()),
                trust_level: 99,
                alias: Some("kept".into()),
            }],
        };
        let imported =
            import_key_bundle_with_state(&state, seal(&state, bundle), "sync-pass".into()).unwrap();
        assert_eq!(imported, 1);
        let stored = state
            .keyring
            .lock()
            .unwrap()
            .get_key(&real.fingerprint.0)
            .unwrap()
            .unwrap();
        assert!(!stored.is_own_key);
        assert_eq!(stored.trust_level, 2);
        assert_eq!(stored.alias.as_deref(), Some("kept"));
        assert!(
            state
                .keyring
                .lock()
                .unwrap()
                .get_key("DEADBEEF")
                .unwrap()
                .is_none()
        );
        assert!(
            !tmp.path()
                .join("secrets")
                .join(format!("{}.key", real.fingerprint.0))
                .exists()
        );
    }

    #[test]
    fn import_does_not_replace_an_existing_own_key() {
        let (state, tmp) = setup();
        let key = generate(&state, "Own", "own@example.com");
        let info = state.engine.inspect_key(&key.public_key).unwrap();
        state
            .keyring
            .lock()
            .unwrap()
            .store_generated_key(
                KeyRecord {
                    fingerprint: key.fingerprint.0.clone(),
                    name: Some("Own".into()),
                    email: Some("own@example.com".into()),
                    algorithm: info.algorithm.to_string(),
                    created_at: info.created_at,
                    expires_at: info.expires_at,
                    trust_level: 2,
                    is_own_key: true,
                    is_revoked: false,
                    alias: Some("mine".into()),
                    pgp_data: key.public_key.clone(),
                },
                key.secret_key.expose_secret(),
            )
            .unwrap();
        let secret_path = tmp
            .path()
            .join("secrets")
            .join(format!("{}.key", key.fingerprint.0));
        let before = std::fs::read(&secret_path).unwrap();
        let bundle = keychainpgp_keys::sync::KeyBundle {
            version: 2,
            keys: vec![keychainpgp_keys::sync::KeyBundleEntry {
                fingerprint: "NOTTHEKEY".into(),
                public_key: key.public_key.clone(),
                secret_key: Some(b"not a secret key".to_vec()),
                trust_level: 0,
                alias: Some("replaced".into()),
            }],
        };
        let imported =
            import_key_bundle_with_state(&state, seal(&state, bundle), "sync-pass".into()).unwrap();
        assert_eq!(imported, 1);
        assert_eq!(std::fs::read(&secret_path).unwrap(), before);
        let stored = state
            .keyring
            .lock()
            .unwrap()
            .get_key(&key.fingerprint.0)
            .unwrap()
            .unwrap();
        assert_eq!(stored.alias.as_deref(), Some("mine"));
        assert_eq!(stored.trust_level, 2);
    }
}
