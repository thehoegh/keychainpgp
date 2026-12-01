//! Tauri commands for encryption and decryption.

use serde::Serialize;
use tauri::State;

use keychainpgp_core::CryptoEngine;
use secrecy::ExposeSecret;

use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct EncryptResult {
    /// Whether encryption succeeded.
    pub success: bool,
    /// Human-readable status message.
    pub message: String,
}

#[derive(Debug, Serialize)]
pub struct DecryptResult {
    /// Whether decryption succeeded.
    pub success: bool,
    /// The decrypted plaintext (empty if failed).
    pub plaintext: String,
    /// Human-readable status message.
    pub message: String,
}

/// Shared encrypt logic: encrypt plaintext for given recipients, return armored ciphertext.
fn encrypt_impl(
    state: &AppState,
    plaintext: &str,
    recipient_fingerprints: &[String],
) -> Result<String, String> {
    let keyring = state
        .keyring
        .lock()
        .map_err(|e| format!("Internal error: {e}"))?;

    let mut recipient_keys = Vec::new();
    for fp in recipient_fingerprints {
        let record = keyring
            .get_key(fp)
            .map_err(|e| format!("Failed to look up key: {e}"))?
            .ok_or_else(|| format!("Key not found: {fp}"))?;
        if record.is_revoked {
            return Err(format!("no usable encryption key for {fp}"));
        }
        let public_key = super::keys::public_key_armored(state, &record.pgp_data)?;
        recipient_keys.push(public_key.into_bytes());
    }

    drop(keyring);

    let ciphertext = state
        .engine
        .encrypt(plaintext.as_bytes(), &recipient_keys)
        .map_err(|e| format!("Encryption failed: {e}"))?;

    String::from_utf8(ciphertext)
        .map_err(|_| "Internal error: encrypted output is not valid text".to_string())
}

/// Encrypt the current clipboard content for the given recipients.
#[cfg(desktop)]
#[tauri::command]
pub fn encrypt_clipboard(
    state: State<'_, AppState>,
    recipient_fingerprints: Vec<String>,
) -> Result<EncryptResult, String> {
    let clipboard_text = keychainpgp_clipboard::monitor::read_clipboard_text()
        .map_err(|e| {
            format!("Your clipboard is empty. Copy some text first, then try again. ({e})")
        })?
        .ok_or_else(|| {
            "Your clipboard is empty. Copy some text first, then try again.".to_string()
        })?;

    let armored = encrypt_impl(&state, &clipboard_text, &recipient_fingerprints)?;

    keychainpgp_clipboard::monitor::write_clipboard_text(&armored)
        .map_err(|e| format!("Failed to write to clipboard: {e}"))?;

    Ok(EncryptResult {
        success: true,
        message: "Message encrypted and copied to clipboard.".into(),
    })
}

/// Encrypt a given text for the given recipients (does not touch clipboard).
#[tauri::command]
pub fn encrypt_text(
    state: State<'_, AppState>,
    text: String,
    recipient_fingerprints: Vec<String>,
) -> Result<EncryptResult, String> {
    let armored = encrypt_impl(&state, &text, &recipient_fingerprints)?;

    Ok(EncryptResult {
        success: true,
        message: armored,
    })
}

/// Own keys that can be used for a secret-key operation.
fn own_key_records(state: &AppState) -> Result<Vec<keychainpgp_keys::storage::KeyRecord>, String> {
    let keyring = state
        .keyring
        .lock()
        .map_err(|e| format!("Internal error: {e}"))?;
    Ok(keyring
        .list_keys()
        .map_err(|e| format!("Failed to list keys: {e}"))?
        .into_iter()
        .filter(|key| key.is_own_key)
        .collect())
}

fn cache_passphrase(state: &AppState, fingerprint: &str, passphrase: &str) {
    if let Ok(mut cache) = state.passphrase_cache.lock() {
        cache.store(fingerprint, passphrase.as_bytes());
    }
}

fn passphrase_for<'a>(
    state: &'a AppState,
    fingerprint: &str,
    supplied: Option<&'a str>,
    cached: &'a mut Option<Vec<u8>>,
) -> Option<&'a [u8]> {
    if let Some(passphrase) = supplied {
        return Some(passphrase.as_bytes());
    }
    *cached = state
        .passphrase_cache
        .lock()
        .ok()
        .and_then(|cache| cache.get(fingerprint).map(|bytes| bytes.to_vec()));
    cached.as_deref()
}

/// Choose the error after every own key failed.
///
/// A protected key returns `BadPassphrase` before decrypt or sign runs.
/// Another own key can fail because it is not a recipient or its secret is
/// missing, and that must not hide the locked key.
fn own_key_operation_error(
    saw_secret: bool,
    saw_locked: bool,
    passphrase: Option<&str>,
    last_error: Option<String>,
    no_secret: &str,
    fallback: String,
) -> String {
    if !saw_secret {
        return no_secret.to_string();
    }
    if saw_locked {
        return if passphrase.is_some() {
            "incorrect passphrase".into()
        } else {
            "This private key requires a passphrase.".into()
        };
    }
    last_error.unwrap_or(fallback)
}

/// Shared decrypt logic: decrypt ciphertext, return plaintext.
fn decrypt_impl(
    state: &AppState,
    ciphertext: &str,
    passphrase: Option<&str>,
) -> Result<DecryptResult, String> {
    if keychainpgp_core::armor::detect_pgp_block(ciphertext.as_bytes())
        != Some(keychainpgp_core::armor::PgpBlockKind::Message)
    {
        return Err("The text doesn't contain a valid encrypted message. \
             Make sure you have the entire message, including the BEGIN and END lines."
            .into());
    }

    let own_keys = own_key_records(state)?;
    if own_keys.is_empty() {
        return Err("You don't have any private keys. Generate or import a key first.".into());
    }

    let mut saw_locked = false;
    let mut saw_secret = false;
    let mut last_error = None;

    for key_record in &own_keys {
        let secret_key = match state.secret_for(&key_record.fingerprint) {
            Ok(secret_key) => secret_key,
            Err(_) => continue,
        };
        saw_secret = true;
        let mut cached = None;
        let supplied = passphrase_for(state, &key_record.fingerprint, passphrase, &mut cached);
        match state.engine.decrypt_with_secret(
            ciphertext.as_bytes(),
            secret_key.expose_secret(),
            supplied,
        ) {
            Ok(operation) => {
                if operation.used_passphrase
                    && let Some(passphrase) = passphrase
                {
                    cache_passphrase(state, &key_record.fingerprint, passphrase);
                }
                return Ok(DecryptResult {
                    success: true,
                    plaintext: String::from_utf8_lossy(&operation.output).into_owned(),
                    message: "Message decrypted successfully.".into(),
                });
            }
            Err(keychainpgp_core::Error::BadPassphrase) => saw_locked = true,
            Err(error) => last_error = Some(error.to_string()),
        }
    }

    Err(own_key_operation_error(
        saw_secret,
        saw_locked,
        passphrase,
        last_error,
        "No private key for this message is loaded. In OPSEC mode only keys created or imported in this session can be used.",
        "You don't have the private key needed to decrypt this message. \
         It may have been encrypted for a different key."
            .into(),
    ))
}

/// Decrypt the current clipboard content.
#[cfg(desktop)]
#[tauri::command]
pub fn decrypt_clipboard(
    state: State<'_, AppState>,
    passphrase: Option<String>,
) -> Result<DecryptResult, String> {
    let clipboard_text = keychainpgp_clipboard::monitor::read_clipboard_text()
        .map_err(|e| format!("Could not read clipboard: {e}"))?
        .ok_or_else(|| "Your clipboard is empty. Copy an encrypted message first.".to_string())?;

    decrypt_impl(&state, &clipboard_text, passphrase.as_deref())
}

/// Decrypt a given text (does not touch clipboard).
#[tauri::command]
pub fn decrypt_text(
    state: State<'_, AppState>,
    text: String,
    passphrase: Option<String>,
) -> Result<DecryptResult, String> {
    decrypt_impl(&state, &text, passphrase.as_deref())
}

#[derive(Debug, Serialize)]
pub struct SignResult {
    pub success: bool,
    pub message: String,
}

#[derive(Debug, Serialize)]
pub struct VerifyResultInfo {
    pub valid: bool,
    pub signer_name: Option<String>,
    pub signer_email: Option<String>,
    pub signer_fingerprint: Option<String>,
    pub trust_level: i32,
    pub message: String,
    /// Literal bytes covered by the signature. Empty when the signature is not valid.
    pub content: String,
}

/// Shared sign logic: sign plaintext, return armored signed text.
fn sign_impl(
    state: &AppState,
    plaintext: &str,
    passphrase: Option<&str>,
    fingerprint: Option<&str>,
) -> Result<String, String> {
    let mut own_keys = own_key_records(state)?;
    own_keys.retain(|key| !key.is_revoked);
    if let Some(fingerprint) = fingerprint {
        own_keys.retain(|key| key.fingerprint.eq_ignore_ascii_case(fingerprint));
        if own_keys.is_empty() {
            return Err(format!("Signing key not found: {fingerprint}"));
        }
    }

    if own_keys.is_empty() {
        return Err("You don't have any private keys. Generate or import a key first.".into());
    }
    if fingerprint.is_none() && own_keys.len() > 1 {
        return Err("Choose which key to sign with.".into());
    }

    let mut saw_locked = false;
    let mut saw_secret = false;
    let mut last_error = None;

    for key_record in &own_keys {
        let secret_key = match state.secret_for(&key_record.fingerprint) {
            Ok(secret_key) => secret_key,
            Err(_) => continue,
        };
        saw_secret = true;
        let mut cached = None;
        let supplied = passphrase_for(state, &key_record.fingerprint, passphrase, &mut cached);
        match state.engine.sign_with_secret(
            plaintext.as_bytes(),
            secret_key.expose_secret(),
            supplied,
        ) {
            Ok(operation) => {
                if operation.used_passphrase
                    && let Some(passphrase) = passphrase
                {
                    cache_passphrase(state, &key_record.fingerprint, passphrase);
                }
                return String::from_utf8(operation.output)
                    .map_err(|_| "Internal error: signed output is not valid text".to_string());
            }
            Err(keychainpgp_core::Error::BadPassphrase) => saw_locked = true,
            Err(error) => last_error = Some(error.to_string()),
        }
    }

    Err(own_key_operation_error(
        saw_secret,
        saw_locked,
        passphrase,
        last_error,
        "No private key for signing is loaded. In OPSEC mode only keys created or imported in this session can be used.",
        "Failed to sign.".into(),
    ))
}

/// Shared verify logic: verify signed text against all keys in keyring.
fn verify_impl(state: &AppState, signed_text: &str) -> Result<VerifyResultInfo, String> {
    let keyring = state
        .keyring
        .lock()
        .map_err(|e| format!("Internal error: {e}"))?;
    let all_keys = keyring
        .list_keys()
        .map_err(|e| format!("Failed to list keys: {e}"))?;

    if all_keys.is_empty() {
        return Ok(VerifyResultInfo {
            valid: false,
            signer_name: None,
            signer_email: None,
            signer_fingerprint: None,
            trust_level: 0,
            message: "No keys in keyring to verify against.".into(),
            content: String::new(),
        });
    }

    for key_record in &all_keys {
        if key_record.is_revoked {
            continue;
        }
        let public_key = match super::keys::public_key_armored(state, &key_record.pgp_data) {
            Ok(public_key) => public_key,
            Err(_) => continue,
        };
        match state
            .engine
            .verify(signed_text.as_bytes(), public_key.as_bytes())
        {
            Ok(result) if result.valid => {
                return Ok(VerifyResultInfo {
                    valid: true,
                    signer_name: key_record.name.clone(),
                    signer_email: key_record.email.clone(),
                    signer_fingerprint: result.signer_fingerprint,
                    trust_level: key_record.trust_level,
                    message: format!(
                        "Valid signature from {}.",
                        key_record.name.as_deref().unwrap_or("unknown")
                    ),
                    content: String::from_utf8_lossy(&result.content).into_owned(),
                });
            }
            _ => continue,
        }
    }

    Ok(VerifyResultInfo {
        valid: false,
        signer_name: None,
        signer_email: None,
        signer_fingerprint: None,
        trust_level: 0,
        message: "Signature could not be verified. The signer's key may not be in your keyring."
            .into(),
        content: String::new(),
    })
}

/// Sign the current clipboard content with the user's private key.
#[cfg(desktop)]
#[tauri::command]
pub fn sign_clipboard(
    state: State<'_, AppState>,
    passphrase: Option<String>,
    fingerprint: Option<String>,
) -> Result<SignResult, String> {
    let clipboard_text = keychainpgp_clipboard::monitor::read_clipboard_text()
        .map_err(|e| format!("Could not read clipboard: {e}"))?
        .ok_or_else(|| "Your clipboard is empty. Copy some text first.".to_string())?;

    let signed_text = sign_impl(
        &state,
        &clipboard_text,
        passphrase.as_deref(),
        fingerprint.as_deref(),
    )?;

    keychainpgp_clipboard::monitor::write_clipboard_text(&signed_text)
        .map_err(|e| format!("Failed to write to clipboard: {e}"))?;

    Ok(SignResult {
        success: true,
        message: "Message signed and copied to clipboard.".into(),
    })
}

/// Sign a given text (does not touch clipboard, returns signed text in message).
#[tauri::command]
pub fn sign_text(
    state: State<'_, AppState>,
    text: String,
    passphrase: Option<String>,
    fingerprint: Option<String>,
) -> Result<SignResult, String> {
    let signed_text = sign_impl(&state, &text, passphrase.as_deref(), fingerprint.as_deref())?;

    Ok(SignResult {
        success: true,
        message: signed_text,
    })
}

/// Verify a signed message on the clipboard.
#[cfg(desktop)]
#[tauri::command]
pub fn verify_clipboard(state: State<'_, AppState>) -> Result<VerifyResultInfo, String> {
    let clipboard_text = keychainpgp_clipboard::monitor::read_clipboard_text()
        .map_err(|e| format!("Could not read clipboard: {e}"))?
        .ok_or_else(|| "Your clipboard is empty. Copy a signed message first.".to_string())?;

    verify_impl(&state, &clipboard_text)
}

/// Verify a signed message from text (does not touch clipboard).
#[tauri::command]
pub fn verify_text(state: State<'_, AppState>, text: String) -> Result<VerifyResultInfo, String> {
    verify_impl(&state, &text)
}

/// Clear all cached passphrases.
#[tauri::command]
pub fn clear_passphrase_cache(state: State<'_, AppState>) -> Result<(), String> {
    let mut cache = state
        .passphrase_cache
        .lock()
        .map_err(|e| format!("Internal error: {e}"))?;
    cache.clear_all();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use keychainpgp_core::types::{KeyGenOptions, UserId};
    use keychainpgp_keys::storage::KeyRecord;
    use secrecy::{ExposeSecret, SecretBox};
    use std::sync::atomic::Ordering;

    /// Create an AppState backed by a temporary directory.
    fn setup() -> (AppState, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        let state = AppState::initialize_with_dir(tmp.path()).unwrap();
        state.keyring.lock().unwrap().set_portable(true);
        (state, tmp)
    }

    /// Generate a key pair, store it in the keyring, and return the fingerprint.
    fn generate_and_store(state: &AppState, name: &str, email: &str) -> String {
        generate_and_store_with_passphrase(state, name, email, None)
    }

    /// Generate a key pair with optional passphrase, store it, return the fingerprint.
    fn generate_and_store_with_passphrase(
        state: &AppState,
        name: &str,
        email: &str,
        passphrase: Option<&str>,
    ) -> String {
        let user_id = UserId::new(name, email);
        let mut options = KeyGenOptions::new(user_id);
        if let Some(pp) = passphrase {
            options = options.with_passphrase(SecretBox::new(Box::new(pp.as_bytes().to_vec())));
        }

        let key_pair = state.engine.generate_key_pair(options).unwrap();
        let info = state.engine.inspect_key(&key_pair.public_key).unwrap();

        let record = KeyRecord {
            fingerprint: key_pair.fingerprint.0.clone(),
            name: Some(name.to_string()),
            email: Some(email.to_string()),
            algorithm: info.algorithm.to_string(),
            created_at: info.created_at,
            expires_at: info.expires_at,
            trust_level: 2,
            is_own_key: true,
            is_revoked: info.is_revoked,
            alias: None,
            pgp_data: key_pair.public_key.clone(),
        };

        let keyring = state.keyring.lock().unwrap();
        keyring
            .store_generated_key(record, key_pair.secret_key.expose_secret())
            .unwrap();

        key_pair.fingerprint.0.clone()
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let (state, _tmp) = setup();
        let fp = generate_and_store(&state, "Alice", "alice@test.com");

        let plaintext = "Hello, this is a secret message!";
        let ciphertext = encrypt_impl(&state, plaintext, &[fp]).unwrap();
        assert!(ciphertext.contains("BEGIN PGP MESSAGE"));

        let result = decrypt_impl(&state, &ciphertext, None).unwrap();
        assert!(result.success);
        assert_eq!(result.plaintext, plaintext);
    }

    #[test]
    fn test_encrypt_decrypt_with_passphrase() {
        let (state, _tmp) = setup();
        let fp = generate_and_store_with_passphrase(
            &state,
            "Bob",
            "bob@test.com",
            Some("strong-passphrase"),
        );

        let plaintext = "Passphrase-protected message";
        let ciphertext = encrypt_impl(&state, plaintext, &[fp]).unwrap();

        let result = decrypt_impl(&state, &ciphertext, Some("strong-passphrase")).unwrap();
        assert!(result.success);
        assert_eq!(result.plaintext, plaintext);
    }

    #[test]
    fn test_decrypt_wrong_passphrase_fails() {
        let (state, _tmp) = setup();
        let fp = generate_and_store_with_passphrase(
            &state,
            "Carol",
            "carol@test.com",
            Some("correct-passphrase"),
        );

        let plaintext = "Secret";
        let ciphertext = encrypt_impl(&state, plaintext, &[fp]).unwrap();

        let result = decrypt_impl(&state, &ciphertext, Some("wrong-passphrase"));
        assert!(result.is_err());
    }

    #[test]
    fn test_sign_verify_roundtrip() {
        let (state, _tmp) = setup();
        generate_and_store(&state, "Dave", "dave@test.com");

        let plaintext = "This message is authentic.";
        let signed = sign_impl(&state, plaintext, None, None).unwrap();
        assert!(signed.contains("BEGIN PGP MESSAGE"));

        let result = verify_impl(&state, &signed).unwrap();
        assert!(result.valid);
        assert_eq!(result.signer_name.as_deref(), Some("Dave"));
    }

    #[test]
    fn test_sign_verify_with_passphrase() {
        let (state, _tmp) = setup();
        generate_and_store_with_passphrase(&state, "Eve", "eve@test.com", Some("sign-passphrase"));

        let plaintext = "Signed with passphrase";
        let signed = sign_impl(&state, plaintext, Some("sign-passphrase"), None).unwrap();

        let result = verify_impl(&state, &signed).unwrap();
        assert!(result.valid);
    }

    #[test]
    fn test_decrypt_no_own_keys() {
        let (state, _tmp) = setup();
        // No keys stored — decrypt should fail
        let pgp_msg = "-----BEGIN PGP MESSAGE-----\n\nwA0D\n-----END PGP MESSAGE-----";
        let result = decrypt_impl(&state, pgp_msg, None);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("don't have any private keys"));
    }

    #[test]
    fn test_decrypt_wrong_key_fails() {
        let (state, _tmp) = setup();

        // Generate two key pairs
        let fp_alice = generate_and_store(&state, "Alice2", "alice2@test.com");
        let _fp_bob = generate_and_store(&state, "Bob2", "bob2@test.com");

        // Encrypt only for Alice
        let ciphertext =
            encrypt_impl(&state, "For Alice only", std::slice::from_ref(&fp_alice)).unwrap();

        // Delete Alice's key, keep only Bob's
        {
            let keyring = state.keyring.lock().unwrap();
            keyring.delete_key(&fp_alice).unwrap();
        }

        // Bob cannot decrypt Alice's message
        let result = decrypt_impl(&state, &ciphertext, None);
        assert!(result.is_err());
    }

    #[test]
    fn test_verify_wrong_key_fails() {
        let (state, _tmp) = setup();
        let fp_signer = generate_and_store(&state, "Signer", "signer@test.com");

        let signed = sign_impl(&state, "Authentic message", None, None).unwrap();

        // Delete the signer key
        {
            let keyring = state.keyring.lock().unwrap();
            keyring.delete_key(&fp_signer).unwrap();
        }

        // Add a different key
        generate_and_store(&state, "Other", "other@test.com");

        // Verification should fail (wrong key)
        let result = verify_impl(&state, &signed).unwrap();
        assert!(!result.valid);
    }

    #[test]
    fn test_full_crypto_roundtrip() {
        let (state, _tmp) = setup();

        // Generate sender and recipient
        let fp_sender = generate_and_store(&state, "Sender", "sender@test.com");
        let fp_recipient = generate_and_store(&state, "Recipient", "recipient@test.com");

        let plaintext = "Confidential message from Sender to Recipient";

        // Encrypt for recipient
        let ciphertext =
            encrypt_impl(&state, plaintext, std::slice::from_ref(&fp_recipient)).unwrap();

        // Recipient decrypts
        let decrypted = decrypt_impl(&state, &ciphertext, None).unwrap();
        assert!(decrypted.success);
        assert_eq!(decrypted.plaintext, plaintext);

        let signed = sign_impl(&state, plaintext, None, Some(&fp_sender)).unwrap();

        // Verify signature
        let verified = verify_impl(&state, &signed).unwrap();
        assert!(verified.valid);

        // Delete sender, keep recipient — re-sign should still work with recipient's key
        {
            let keyring = state.keyring.lock().unwrap();
            keyring.delete_key(&fp_sender).unwrap();
        }
        let signed2 = sign_impl(&state, "Another message", None, None).unwrap();
        let verified2 = verify_impl(&state, &signed2).unwrap();
        assert!(verified2.valid);
        assert_eq!(verified2.signer_name.as_deref(), Some("Recipient"));
    }

    #[test]
    fn test_verify_skips_a_revoked_signer() {
        let (state, _tmp) = setup();
        let fingerprint = generate_and_store(&state, "Revoked", "revoked@test.com");
        let signed = sign_impl(&state, "hello", None, None).unwrap();
        {
            let keyring = state.keyring.lock().unwrap();
            keyring.set_revoked(&fingerprint, true).unwrap();
        }
        let result = verify_impl(&state, &signed).unwrap();
        assert!(!result.valid);
        assert!(result.content.is_empty());
    }

    #[test]
    fn opsec_decrypt_does_not_read_a_secret_already_on_disk() {
        let (state, tmp) = setup();
        let fingerprint = generate_and_store(&state, "Disk", "disk@test.com");
        let ciphertext =
            encrypt_impl(&state, "on disk", std::slice::from_ref(&fingerprint)).unwrap();
        assert!(
            tmp.path()
                .join("secrets")
                .join(format!("{fingerprint}.key"))
                .exists()
        );
        state.opsec_mode.store(true, Ordering::SeqCst);
        let error = decrypt_impl(&state, &ciphertext, None).unwrap_err();
        assert!(error.contains("OPSEC"), "{error}");
    }

    #[test]
    fn passphrase_is_cached_only_when_it_unlocked_the_key() {
        let (state, _tmp) = setup();
        let open = generate_and_store(&state, "Open", "open-cache@test.com");
        let locked = generate_and_store_with_passphrase(
            &state,
            "Locked",
            "locked-cache@test.com",
            Some("correct horse"),
        );

        let wrong = sign_impl(&state, "hi", Some("nope"), Some(&locked)).unwrap_err();
        assert!(wrong.contains("passphrase"), "{wrong}");
        assert!(
            state
                .passphrase_cache
                .lock()
                .unwrap()
                .get(&locked)
                .is_none()
        );

        sign_impl(&state, "hi", Some("correct horse"), Some(&locked)).unwrap();
        assert!(
            state
                .passphrase_cache
                .lock()
                .unwrap()
                .get(&locked)
                .is_some()
        );
        assert!(state.passphrase_cache.lock().unwrap().get(&open).is_none());

        state.passphrase_cache.lock().unwrap().clear_all();
        sign_impl(&state, "hi", Some("unused"), Some(&open)).unwrap();
        assert!(state.passphrase_cache.lock().unwrap().get(&open).is_none());
    }

    #[test]
    fn wrong_passphrase_and_wrong_key_are_different_errors() {
        let (state, _tmp) = setup();
        let locked = generate_and_store_with_passphrase(
            &state,
            "Locked",
            "locked-err@test.com",
            Some("correct horse"),
        );
        let ciphertext = encrypt_impl(&state, "secret", &[locked]).unwrap();
        let wrong = decrypt_impl(&state, &ciphertext, Some("nope")).unwrap_err();
        assert!(wrong.contains("incorrect passphrase"), "{wrong}");

        let (state, _tmp) = setup();
        let recipient = generate_and_store(&state, "Recipient", "recipient-err@test.com");
        let ciphertext =
            encrypt_impl(&state, "for them", std::slice::from_ref(&recipient)).unwrap();
        state
            .keyring
            .lock()
            .unwrap()
            .delete_key(&recipient)
            .unwrap();
        generate_and_store(&state, "Bystander", "bystander@test.com");
        let missing = decrypt_impl(&state, &ciphertext, None).unwrap_err();
        assert!(!missing.contains("passphrase"), "{missing}");
    }

    #[test]
    fn locked_recipient_asks_for_passphrase_when_another_own_key_fails() {
        // Keys are listed by name. The unlocked key is not a recipient, so it
        // fails before and after the protected recipient is tried.
        for (open_name, locked_name) in [("Alice", "Zoe"), ("Zoe", "Alice")] {
            let (state, _tmp) = setup();
            let _open =
                generate_and_store(&state, open_name, &format!("{open_name}@lock-order.test"));
            let locked = generate_and_store_with_passphrase(
                &state,
                locked_name,
                &format!("{locked_name}@lock-order.test"),
                Some("correct horse"),
            );
            let ciphertext = encrypt_impl(&state, "secret", &[locked]).unwrap();

            let missing = decrypt_impl(&state, &ciphertext, None).unwrap_err();
            assert!(
                missing.contains("requires a passphrase"),
                "{open_name} then {locked_name}: {missing}"
            );

            let wrong = decrypt_impl(&state, &ciphertext, Some("nope")).unwrap_err();
            assert!(
                wrong.contains("incorrect passphrase"),
                "{open_name} then {locked_name}: {wrong}"
            );

            let opened = decrypt_impl(&state, &ciphertext, Some("correct horse")).unwrap();
            assert_eq!(opened.plaintext, "secret");
        }
    }

    #[test]
    fn encrypt_rejects_a_revoked_recipient_even_when_another_key_works() {
        let (state, _tmp) = setup();
        let usable = generate_and_store(&state, "Usable", "usable@test.com");
        let revoked = generate_and_store(&state, "Revoked", "revoked-enc@test.com");
        state
            .keyring
            .lock()
            .unwrap()
            .set_revoked(&revoked, true)
            .unwrap();
        let error = encrypt_impl(&state, "hello", &[usable, revoked]).unwrap_err();
        assert!(error.contains("no usable encryption key"), "{error}");
    }

    #[test]
    fn signing_with_several_keys_requires_a_fingerprint() {
        let (state, _tmp) = setup();
        generate_and_store(&state, "One", "one@test.com");
        generate_and_store(&state, "Two", "two@test.com");
        let error = sign_impl(&state, "hi", None, None).unwrap_err();
        assert!(error.contains("Choose"), "{error}");
    }
}
