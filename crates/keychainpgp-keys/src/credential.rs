//! Secret key storage.
//!
//! The OS credential store is written first when this build has a persistent
//! backend (macOS Keychain, Windows Credential Manager, Linux Secret Service).
//! Android and any other target whose `keyring` backend does not persist
//! credentials use the file store only. The file is base64 with mode 0600 on
//! Unix. It is not encrypted. It is written when portable mode is on, or when
//! the OS store returns an error. A failed OS update deletes any OS entry for
//! that fingerprint before the file is used, so an older OS secret cannot hide
//! the file.

use std::path::{Path, PathBuf};

use secrecy::SecretBox;
use zeroize::Zeroize;

use crate::encoding::{base64_decode, base64_encode};
use crate::error::{Error, Result};

const SERVICE_NAME: &str = "keychainpgp";

/// Install the platform credential store once. macOS uses the Keychain,
/// Windows the Credential Manager, and other Unix systems the Secret Service.
/// Android has no store here, so credentials stay in the file store.
fn ensure_os_store() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        #[cfg(target_os = "macos")]
        let store = apple_native_keyring_store::keychain::Store::new();
        #[cfg(target_os = "windows")]
        let store = windows_native_keyring_store::Store::new();
        #[cfg(all(
            unix,
            not(any(target_os = "macos", target_os = "ios", target_os = "android"))
        ))]
        let store = zbus_secret_service_keyring_store::Store::new();
        #[cfg(any(
            target_os = "macos",
            target_os = "windows",
            all(
                unix,
                not(any(target_os = "macos", target_os = "ios", target_os = "android"))
            )
        ))]
        match store {
            Ok(store) => keyring_core::set_default_store(store),
            Err(err) => tracing::warn!("OS credential store unavailable: {err}"),
        }
    });
}

fn os_entry(fingerprint: &str) -> keyring_core::Result<keyring_core::Entry> {
    ensure_os_store();
    keyring_core::Entry::new(SERVICE_NAME, fingerprint)
}

/// Abstraction over secret key storage.
///
/// Tries the OS credential store first, falls back to file-based storage.
/// In portable mode, the OS credential store is skipped entirely to leave
/// no traces on the host system.
pub struct CredentialStore {
    secrets_dir: PathBuf,
    /// When true, skip OS credential store (DPAPI/Keychain/Secret Service).
    portable: bool,
}

impl CredentialStore {
    /// Create a new credential store backed by both the OS keyring and a file fallback.
    pub fn new(data_dir: &Path) -> Result<Self> {
        let secrets_dir = data_dir.join("secrets");
        std::fs::create_dir_all(&secrets_dir)?;
        Ok(Self {
            secrets_dir,
            portable: false,
        })
    }

    /// Enable or disable portable mode (skips OS credential store).
    pub fn set_portable(&mut self, portable: bool) {
        self.portable = portable;
    }

    /// Store a private key in the OS credential store, or in the base64 file
    /// when that store is not persistent or the write fails.
    pub fn store_secret_key(&self, fingerprint: &str, secret_key: &[u8]) -> Result<()> {
        Self::validate_fingerprint(fingerprint)?;

        if self.portable || !os_store_persists() {
            return self.store_to_file(fingerprint, secret_key);
        }

        let encoded = base64_encode(secret_key);
        match os_entry(fingerprint).and_then(|entry| entry.set_secret(encoded.as_bytes())) {
            Ok(()) => {
                // The OS entry is the copy that will be read. Drop a file left
                // by an earlier fallback so it cannot come back later.
                let path = self.secret_key_path(fingerprint);
                if path.exists() {
                    let _ = std::fs::remove_file(path);
                }
                Ok(())
            }
            Err(_) => {
                if let Ok(entry) = os_entry(fingerprint) {
                    let _ = entry.delete_credential();
                }
                self.store_to_file(fingerprint, secret_key)
            }
        }
    }

    /// Retrieve a private key. Tries OS credential store first (unless portable),
    /// falls back to file.
    pub fn get_secret_key(&self, fingerprint: &str) -> Result<SecretBox<Vec<u8>>> {
        Self::validate_fingerprint(fingerprint)?;

        // Try OS credential store first (skip in portable mode)
        if !self.portable
            && let Ok(entry) = os_entry(fingerprint)
            && let Ok(mut encoded) = entry.get_secret()
            && let Ok(text) = std::str::from_utf8(&encoded)
            && let Ok(decoded) = base64_decode(text)
        {
            encoded.zeroize();
            return Ok(SecretBox::new(Box::new(decoded)));
        }

        // Fall back to file-based storage
        self.load_from_file(fingerprint)
    }

    /// Delete a private key from both stores.
    pub fn delete_secret_key(&self, fingerprint: &str) -> Result<()> {
        Self::validate_fingerprint(fingerprint)?;

        // Try OS credential store (ignore errors, skip in portable mode)
        if !self.portable
            && let Ok(entry) = os_entry(fingerprint)
        {
            let _ = entry.delete_credential();
        }

        // Overwrite file with zeros before deleting to minimize residual data on disk.
        // NOTE: On SSDs with wear-leveling, overwritten data may persist in other blocks.
        let path = self.secret_key_path(fingerprint);
        if path.exists() {
            if let Ok(metadata) = std::fs::metadata(&path) {
                let _ = std::fs::write(&path, vec![0u8; metadata.len() as usize]);
            }
            std::fs::remove_file(&path)?;
        }

        // Also overwrite any revocation cert
        let rev_path = self.secrets_dir.join(format!("{fingerprint}.rev"));
        if rev_path.exists() {
            if let Ok(metadata) = std::fs::metadata(&rev_path) {
                let _ = std::fs::write(&rev_path, vec![0u8; metadata.len() as usize]);
            }
            let _ = std::fs::remove_file(&rev_path);
        }

        Ok(())
    }

    /// Store a revocation certificate for the given key.
    pub fn store_revocation_cert(&self, fingerprint: &str, rev_cert: &[u8]) -> Result<()> {
        Self::validate_fingerprint(fingerprint)?;
        let path = self.secrets_dir.join(format!("{fingerprint}.rev"));
        write_private_file(&path, rev_cert).map_err(|e| Error::CredentialStore {
            reason: format!("failed to write revocation cert: {e}"),
        })
    }

    /// Retrieve a revocation certificate for the given key.
    pub fn get_revocation_cert(&self, fingerprint: &str) -> Result<Option<Vec<u8>>> {
        Self::validate_fingerprint(fingerprint)?;
        let path = self.secrets_dir.join(format!("{fingerprint}.rev"));
        if !path.exists() {
            return Ok(None);
        }
        let data = std::fs::read(&path).map_err(|e| Error::CredentialStore {
            reason: format!("failed to read revocation cert: {e}"),
        })?;
        Ok(Some(data))
    }

    /// Check if a secret key exists in either store.
    pub fn has_secret_key(&self, fingerprint: &str) -> bool {
        if Self::validate_fingerprint(fingerprint).is_err() {
            return false;
        }

        // Check OS credential store (skip in portable mode)
        if !self.portable
            && let Ok(entry) = os_entry(fingerprint)
            && entry.get_secret().is_ok()
        {
            return true;
        }

        // Check file store
        self.secret_key_path(fingerprint).exists()
    }

    /// Validate that a fingerprint contains only hex characters (prevents path traversal).
    fn validate_fingerprint(fingerprint: &str) -> Result<()> {
        if fingerprint.is_empty() || !fingerprint.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(Error::CredentialStore {
                reason: format!("invalid fingerprint: must be hex only, got '{fingerprint}'"),
            });
        }
        Ok(())
    }

    fn secret_key_path(&self, fingerprint: &str) -> PathBuf {
        self.secrets_dir.join(format!("{fingerprint}.key"))
    }

    fn store_to_file(&self, fingerprint: &str, secret_key: &[u8]) -> Result<()> {
        let path = self.secret_key_path(fingerprint);
        let encoded = base64_encode(secret_key);
        write_private_file(&path, encoded.as_bytes()).map_err(|e| Error::CredentialStore {
            reason: format!("failed to write secret key file: {e}"),
        })
    }

    fn load_from_file(&self, fingerprint: &str) -> Result<SecretBox<Vec<u8>>> {
        let path = self.secret_key_path(fingerprint);
        let mut encoded = std::fs::read(&path).map_err(|e| Error::CredentialStore {
            reason: format!("failed to read secret key file: {e}"),
        })?;

        let text = std::str::from_utf8(&encoded).map_err(|e| Error::CredentialStore {
            reason: format!("failed to decode secret key: {e}"),
        })?;
        let decoded = base64_decode(text).map_err(|e| Error::CredentialStore {
            reason: format!("failed to decode secret key: {e}"),
        })?;

        encoded.zeroize();
        Ok(SecretBox::new(Box::new(decoded)))
    }
}

fn os_store_persists() -> bool {
    use keyring_core::CredentialPersistence;
    ensure_os_store();
    keyring_core::get_default_store().is_some_and(|store| {
        matches!(
            store.persistence(),
            CredentialPersistence::UntilReboot | CredentialPersistence::UntilDelete
        )
    })
}

/// Write `bytes` to `path` as a new file with mode 0600 on Unix.
///
/// The bytes land in a temporary file in the same directory and are renamed
/// into place. Used for secret keys, revocation certificates, private-key
/// exports, and sync files.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut temporary = path.to_path_buf();
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("secret");
    temporary.set_file_name(format!("{name}.tmp"));

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(bytes)?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&temporary, bytes)?;
    }

    std::fs::rename(&temporary, path)
}

/// Set an existing file to mode 0600 on Unix.
pub fn restrict_private_file(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(path)?.permissions();
        permissions.set_mode(0o600);
        std::fs::set_permissions(path, permissions)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_file_fallback_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let mut store = CredentialStore::new(tmp.path()).unwrap();
        store.set_portable(true);

        let secret = b"-----BEGIN PGP PRIVATE KEY BLOCK-----\nfake secret key data\n-----END PGP PRIVATE KEY BLOCK-----";
        store.store_to_file("ABCD1234", secret).unwrap();

        assert!(store.secret_key_path("ABCD1234").exists());

        let retrieved = store.load_from_file("ABCD1234").unwrap();
        use secrecy::ExposeSecret;
        assert_eq!(retrieved.expose_secret().as_slice(), secret);
    }

    #[test]
    fn test_file_fallback_delete() {
        let tmp = tempfile::tempdir().unwrap();
        let mut store = CredentialStore::new(tmp.path()).unwrap();
        store.set_portable(true);

        store.store_to_file("ABCD1234", b"secret").unwrap();
        assert!(store.secret_key_path("ABCD1234").exists());

        store.delete_secret_key("ABCD1234").unwrap();
        assert!(!store.secret_key_path("ABCD1234").exists());
    }

    #[test]
    fn test_base64_roundtrip() {
        let data = b"Hello, World! This is test data with special chars: \x00\xFF\x80";
        let encoded = base64_encode(data);
        let decoded = base64_decode(&encoded).unwrap();
        assert_eq!(decoded, data);
    }

    #[cfg(unix)]
    #[test]
    fn secret_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let mut store = CredentialStore::new(tmp.path()).unwrap();
        store.set_portable(true);
        store.store_secret_key("ABCD1234", b"secret").unwrap();
        let mode = std::fs::metadata(store.secret_key_path("ABCD1234"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[derive(Debug)]
    struct FailCredential;

    impl keyring_core::api::CredentialApi for FailCredential {
        fn set_secret(&self, _: &[u8]) -> keyring_core::Result<()> {
            Err(keyring_core::Error::PlatformFailure(Box::new(
                std::io::Error::other("store unavailable"),
            )))
        }

        fn get_secret(&self) -> keyring_core::Result<Vec<u8>> {
            Err(keyring_core::Error::NoEntry)
        }

        fn delete_credential(&self) -> keyring_core::Result<()> {
            OS_DELETES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }

        fn get_credential(
            &self,
        ) -> keyring_core::Result<Option<std::sync::Arc<keyring_core::Credential>>> {
            Ok(None)
        }

        fn get_specifiers(&self) -> Option<(String, String)> {
            None
        }

        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    #[derive(Debug)]
    struct FailStore;

    impl keyring_core::api::CredentialStoreApi for FailStore {
        fn vendor(&self) -> String {
            "fail-store".to_string()
        }

        fn id(&self) -> String {
            "fail-store".to_string()
        }

        fn build(
            &self,
            _: &str,
            _: &str,
            _: Option<&std::collections::HashMap<&str, &str>>,
        ) -> keyring_core::Result<keyring_core::Entry> {
            Ok(keyring_core::Entry::new_with_credential(
                std::sync::Arc::new(FailCredential),
            ))
        }

        fn as_any(&self) -> &dyn std::any::Any {
            self
        }

        fn persistence(&self) -> keyring_core::CredentialPersistence {
            keyring_core::CredentialPersistence::UntilDelete
        }
    }

    struct RestoreDefaultStore;

    impl Drop for RestoreDefaultStore {
        fn drop(&mut self) {
            keyring_core::unset_default_store();
        }
    }

    static OS_DELETES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    #[test]
    fn os_write_failure_stores_the_file_and_clears_the_os_entry() {
        use secrecy::ExposeSecret;
        use std::sync::atomic::Ordering;

        let _restore = RestoreDefaultStore;
        OS_DELETES.store(0, Ordering::SeqCst);
        ensure_os_store();
        keyring_core::set_default_store(std::sync::Arc::new(FailStore));

        let tmp = tempfile::tempdir().unwrap();
        let store = CredentialStore::new(tmp.path()).unwrap();
        store.store_secret_key("ABCD1234", b"secret").unwrap();
        assert!(store.secret_key_path("ABCD1234").exists());
        assert!(OS_DELETES.load(Ordering::SeqCst) >= 1);
        let retrieved = store.get_secret_key("ABCD1234").unwrap();
        assert_eq!(retrieved.expose_secret().as_slice(), b"secret");
    }
}
