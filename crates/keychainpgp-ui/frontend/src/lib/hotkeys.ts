/**
 * Hotkey management.
 *
 * - Panic wipe (Ctrl+Shift+P): registered as a GLOBAL shortcut via
 *   tauri-plugin-global-shortcut so it works even when the app is in background.
 * - Encrypt/Decrypt/Sign/Verify: handled as window-scoped keydown events
 *   in App.svelte so they don't intercept system shortcuts.
 */
import { register, unregister } from "@tauri-apps/plugin-global-shortcut";

const PANIC_SHORTCUT = "CmdOrCtrl+Shift+P";
let panicRegistered = false;

export async function registerPanicHotkey(handler: () => void) {
  if (panicRegistered) return;
  try {
    await register(PANIC_SHORTCUT, (event) => {
      if (event.state === "Pressed") handler();
    });
    panicRegistered = true;
  } catch (e) {
    console.warn("Failed to register panic hotkey:", e);
  }
}

export async function unregisterPanicHotkey() {
  if (!panicRegistered) return;
  try {
    await unregister(PANIC_SHORTCUT);
  } catch {
    // ignore
  }
  panicRegistered = false;
}
