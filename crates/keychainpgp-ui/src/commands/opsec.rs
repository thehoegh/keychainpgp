//! OPSEC mode commands for hardened operation.

use std::sync::atomic::Ordering;

use keychainpgp_core::types::ArmorHeaders;
#[cfg(desktop)]
use tauri::Manager;
use tauri::{AppHandle, State};
#[cfg(any(target_os = "android", target_os = "ios"))]
use tauri_plugin_clipboard_manager::ClipboardExt;

use crate::state::AppState;

/// Enable OPSEC mode: change window title, strip armor headers, set flag.
#[tauri::command]
pub fn enable_opsec_mode(
    #[allow(unused_variables)] app: AppHandle,
    state: State<'_, AppState>,
    #[allow(unused_variables)] title: Option<String>,
) -> Result<bool, String> {
    state.opsec_mode.store(true, Ordering::SeqCst);
    state
        .engine
        .set_armor_headers(ArmorHeaders::default())
        .map_err(|e| e.to_string())?;

    #[cfg(desktop)]
    {
        let title = title
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| "Notes".into());

        if let Some(window) = app.get_webview_window("main") {
            window
                .set_title(&title)
                .map_err(|e| format!("Failed to set title: {e}"))?;
        }
    }

    tracing::info!("OPSEC mode enabled");
    Ok(false)
}

/// Disable OPSEC mode: restore window title, clear RAM keys.
#[tauri::command]
pub fn disable_opsec_mode(
    #[allow(unused_variables)] app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    state.opsec_mode.store(false, Ordering::SeqCst);
    state.clear_session_secrets();

    #[cfg(desktop)]
    if let Some(window) = app.get_webview_window("main") {
        window
            .set_title("KeychainPGP")
            .map_err(|e| format!("Failed to set title: {e}"))?;
    }

    tracing::info!("OPSEC mode disabled");
    Ok(())
}

/// Panic wipe: immediately zeroize all secrets and close the app.
#[tauri::command]
pub fn panic_wipe(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    tracing::warn!("OPSEC panic wipe triggered");

    state.clear_session_secrets();

    state
        .passphrase_cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear_all();
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    state.clear_armed_clipboard();
    #[cfg(any(target_os = "android", target_os = "ios"))]
    if state.take_clipboard_clear() {
        let _ = app.clipboard().write_text(String::new());
    }

    // Clear clipboard (desktop only)
    #[cfg(desktop)]
    {
        let _ = keychainpgp_clipboard::clear::clear_clipboard();
    }

    // Exit the application
    app.exit(0);

    Ok(())
}

/// Get whether OPSEC mode is currently active.
#[tauri::command]
pub fn get_opsec_status(state: State<'_, AppState>) -> bool {
    state.opsec_mode.load(Ordering::SeqCst)
}
