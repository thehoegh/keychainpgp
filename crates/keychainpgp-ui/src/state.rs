//! Application state management.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use keychainpgp_core::SequoiaEngine;
use keychainpgp_keys::Keyring;
use secrecy::SecretBox;
use zeroize::Zeroizing;

use crate::passphrase_cache::PassphraseCache;

/// Default passphrase cache TTL in seconds (10 minutes).
const DEFAULT_CACHE_TTL: u64 = 600;

/// Detect portable mode by looking for a `.portable` marker file next to the executable.
///
/// Returns `Some(data_dir)` if portable mode is detected, where `data_dir` is
/// `{exe_dir}/data/`. Returns `None` for normal (installed) mode.
#[cfg(desktop)]
pub fn detect_portable_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let exe_dir = exe.parent()?;
    if exe_dir.join(".portable").exists() {
        Some(exe_dir.join("data"))
    } else {
        None
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
type ClipboardClear = keychainpgp_clipboard::clear::ClearHandle;
#[cfg(any(target_os = "android", target_os = "ios"))]
type ClipboardClear = tokio::sync::watch::Sender<bool>;

/// Shared application state managed by Tauri.
pub struct AppState {
    pub engine: SequoiaEngine,
    pub keyring: Mutex<Keyring>,
    pub passphrase_cache: Mutex<PassphraseCache>,
    /// Whether OPSEC mode is currently active.
    pub opsec_mode: AtomicBool,
    /// Whether closing the window hides to system tray instead of quitting.
    pub close_to_tray: AtomicBool,
    /// In OPSEC mode, secret keys live here (RAM only), not in OS credential store.
    /// Maps fingerprint → secret key bytes (auto-zeroized on drop).
    pub opsec_secret_keys: Mutex<HashMap<String, Zeroizing<Vec<u8>>>>,
    /// Revocation certificates created during an OPSEC session. Not written to disk.
    pub opsec_revocation_certs: Mutex<HashMap<String, Zeroizing<Vec<u8>>>>,
    /// A clipboard clear that should still run if the window quits first.
    pub clipboard_clear: Mutex<Option<ClipboardClear>>,
    /// Whether the app is running in portable mode (.portable marker detected).
    pub portable: bool,
    /// In portable mode, the data directory next to the executable.
    pub portable_dir: Option<PathBuf>,
}

impl AppState {
    /// Initialize the application state using platform-default data directory.
    #[cfg(desktop)]
    pub fn initialize() -> Result<Self, Box<dyn std::error::Error>> {
        let engine = SequoiaEngine::new();
        let keyring = Keyring::open_default().map_err(|e| {
            tracing::error!("failed to open keyring: {e}");
            e
        })?;

        Ok(Self {
            engine,
            keyring: Mutex::new(keyring),
            passphrase_cache: Mutex::new(PassphraseCache::new(DEFAULT_CACHE_TTL)),
            opsec_mode: AtomicBool::new(false),
            close_to_tray: AtomicBool::new(false),
            opsec_secret_keys: Mutex::new(HashMap::new()),
            opsec_revocation_certs: Mutex::new(HashMap::new()),
            clipboard_clear: Mutex::new(None),
            portable: false,
            portable_dir: None,
        })
    }

    /// Initialize the application state using an explicit data directory.
    ///
    /// On mobile, `directories::ProjectDirs` does not work, so we use
    /// the app data dir provided by Tauri.
    #[allow(dead_code)] // Used on mobile via cfg(mobile)
    pub fn initialize_with_dir(data_dir: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let engine = SequoiaEngine::new();
        let keyring = Keyring::open_at(data_dir).map_err(|e| {
            tracing::error!("failed to open keyring at {}: {e}", data_dir.display());
            e
        })?;

        Ok(Self {
            engine,
            keyring: Mutex::new(keyring),
            passphrase_cache: Mutex::new(PassphraseCache::new(DEFAULT_CACHE_TTL)),
            opsec_mode: AtomicBool::new(false),
            close_to_tray: AtomicBool::new(false),
            opsec_secret_keys: Mutex::new(HashMap::new()),
            opsec_revocation_certs: Mutex::new(HashMap::new()),
            clipboard_clear: Mutex::new(None),
            portable: false,
            portable_dir: None,
        })
    }

    /// Secret key for `fingerprint`.
    ///
    /// While OPSEC is on this reads only the session map. It does not open a
    /// secret that was already stored on disk.
    pub fn secret_for(&self, fingerprint: &str) -> Result<SecretBox<Vec<u8>>, String> {
        if self.opsec_mode.load(Ordering::SeqCst) {
            let keys = self
                .opsec_secret_keys
                .lock()
                .map_err(|e| format!("Internal error: {e}"))?;
            let secret = keys.get(fingerprint).ok_or_else(|| {
                "No private key for this fingerprint is loaded in the OPSEC session.".to_string()
            })?;
            return Ok(SecretBox::new(Box::new(secret.to_vec())));
        }
        let keyring = self
            .keyring
            .lock()
            .map_err(|e| format!("Internal error: {e}"))?;
        keyring
            .get_secret_key(fingerprint)
            .map_err(|e| e.to_string())
    }

    /// Keep a secret in the OPSEC session map.
    pub fn remember_secret(&self, fingerprint: &str, secret: &[u8]) -> Result<(), String> {
        let mut keys = self
            .opsec_secret_keys
            .lock()
            .map_err(|e| format!("Internal error: {e}"))?;
        keys.insert(fingerprint.to_string(), Zeroizing::new(secret.to_vec()));
        Ok(())
    }

    /// Keep a revocation certificate in the OPSEC session map.
    pub fn remember_revocation(&self, fingerprint: &str, cert: &[u8]) -> Result<(), String> {
        let mut certs = self
            .opsec_revocation_certs
            .lock()
            .map_err(|e| format!("Internal error: {e}"))?;
        certs.insert(fingerprint.to_string(), Zeroizing::new(cert.to_vec()));
        Ok(())
    }

    /// Revocation certificate for `fingerprint`.
    ///
    /// OPSEC reads the session map only. Otherwise the certificate comes from disk.
    pub fn revocation_cert(&self, fingerprint: &str) -> Result<Option<Vec<u8>>, String> {
        if self.opsec_mode.load(Ordering::SeqCst) {
            let certs = self
                .opsec_revocation_certs
                .lock()
                .map_err(|e| format!("Internal error: {e}"))?;
            return Ok(certs.get(fingerprint).map(|cert| cert.to_vec()));
        }
        let keyring = self
            .keyring
            .lock()
            .map_err(|e| format!("Internal error: {e}"))?;
        keyring
            .get_revocation_cert(fingerprint)
            .map_err(|e| e.to_string())
    }

    pub fn clear_session_secrets(&self) {
        self.opsec_secret_keys
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        self.opsec_revocation_certs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }

    /// Drop one key's OPSEC secret and revocation certificate.
    ///
    /// In OPSEC these maps are the only copy. Removing the keyring row without
    /// this leaves the secret in process memory.
    pub fn forget_session_key(&self, fingerprint: &str) {
        self.opsec_secret_keys
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(fingerprint);
        self.opsec_revocation_certs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(fingerprint);
    }

    /// Replace any pending clipboard clear. The exit path runs it immediately.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn arm_clipboard_clear(&self, delay: Duration) {
        let handle = keychainpgp_clipboard::clear::schedule_clear(delay);
        if let Ok(mut slot) = self.clipboard_clear.lock() {
            if let Some(previous) = slot.take() {
                previous.cancel();
            }
            *slot = Some(handle);
        }
    }

    /// Replace any pending clipboard clear. `clear` runs when the delay elapses.
    #[cfg(any(target_os = "android", target_os = "ios"))]
    pub fn arm_clipboard_clear(&self, delay: Duration, clear: impl FnOnce() + Send + 'static) {
        let (cancel, mut cancelled) = tokio::sync::watch::channel(false);
        if let Ok(mut slot) = self.clipboard_clear.lock() {
            if let Some(previous) = slot.take() {
                let _ = previous.send(true);
            }
            *slot = Some(cancel);
        }
        tokio::spawn(async move {
            tokio::select! {
                () = tokio::time::sleep(delay) => clear(),
                _ = cancelled.changed() => {}
            }
        });
    }

    /// Clear the clipboard now if a clear was scheduled.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn clear_armed_clipboard(&self) {
        let pending = self
            .clipboard_clear
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        if pending.is_some() {
            let _ = keychainpgp_clipboard::clear::clear_clipboard();
        }
    }

    /// Cancel a scheduled clear and report whether one was pending.
    #[cfg(any(target_os = "android", target_os = "ios"))]
    pub fn take_clipboard_clear(&self) -> bool {
        self.clipboard_clear
            .lock()
            .ok()
            .and_then(|mut slot| slot.take())
            .is_some()
    }
}
