# Privacy Policy

**Last updated:** November 30, 2026

KeychainPGP is free, open-source software for OpenPGP encryption. This policy explains what data the software handles and how.

## Core Principle

KeychainPGP is designed to operate entirely offline and locally. It does not collect, transmit, or store any user data on external servers.

## Data Handled Locally

### Cryptographic Keys

Public certificates and key metadata (name, email, trust, alias) are stored in a local SQLite database. On Unix the database file is mode 0600. The database is not encrypted.

Private keys are stored separately:

- On macOS, Windows, and Linux, the app uses the operating system credential store when that store is available: Keychain, Credential Manager, or Secret Service. The stored value is base64.
- If the operating system store is unavailable, the write to it fails, or portable mode is on, the private key is written as base64 to a file in the app data directory. On Unix that file is mode 0600.
- Android has no credential-store backend in this build. Private keys on Android are the base64 files only.

You can export, delete, or revoke keys. Deleting a key removes the private-key file before the database row. If the file cannot be removed, the row stays.

### OPSEC Mode

Keys created or imported while OPSEC is on stay in memory. They are wiped when OPSEC is turned off, when the app exits, or when the panic wipe runs. Revocation certificates created in that session stay in memory as well.

Keys that were already stored on the device are left on disk. They are not read and not deleted while OPSEC is on. Turning OPSEC off drops the in-memory keys from that session. Keys that were already on disk can be used again after OPSEC is off.

OPSEC does not enable a network proxy. A proxy is used only when the proxy setting is on.

### Clipboard Data

While clipboard monitoring is on, the desktop app reads the clipboard continuously so it can tell when a PGP message is copied. Monitoring is a setting. When it is off, the app does not poll the clipboard.

Text you copy from a decrypted message is placed on the clipboard through the app and cleared after the configured delay (30 seconds by default, 10 seconds in OPSEC). That clear is scheduled in the app process, so quitting the window still clears it. Clipboard contents are not sent anywhere by KeychainPGP. The operating system and other clipboard tools may keep their own copies.

### Application Settings

User preferences (language, theme, proxy, clipboard monitoring, and the rest) are stored locally using Tauri's store plugin. Settings stay on the device.

## Network Activity

KeychainPGP does not phone home. There is no telemetry, analytics, crash reporting, or automatic update mechanism.

If you search for, fetch, or upload a key, the request goes to the keyserver or WKD host you selected. When the proxy setting is on, that request uses the proxy URL from settings (the Tor and Lokinet presets use `socks5h://`, so the proxy resolves the name). When the proxy setting is off, the request goes directly. OPSEC does not change this.

Key lookups that return a certificate for a different email address are rejected and not imported.

## Web Application

The browser build runs in WebAssembly in the page. It does not send key material to a server.

Keys are stored in IndexedDB under the origin that served the page. The public copy of this app is published on GitHub Pages at `thehoegh.github.io`. Every other site on that host shares that origin, so other pages there can read this app's IndexedDB, including stored key material. A dedicated hostname is the follow-up. This repository cannot give the web build a private origin.

Secret keys imported or generated in the page are wrapped with an AES-GCM key that lives only in that page's memory and is lost on refresh. The public certificate stored for an imported key does not include the private-key block. The wrapping key is not a substitute for a separate origin.

## Android Backup

The Android app disables system backup and excludes its data directory from cloud backup and device transfer.

## Third-Party Services

KeychainPGP does not integrate with any third-party analytics, advertising, or tracking services.

## Data We Do NOT Collect

- No personal information
- No usage statistics or telemetry
- No crash reports
- No IP addresses collected by KeychainPGP
- No cookies or browser fingerprints
- No encrypted or decrypted message content uploaded to KeychainPGP

A keyserver or proxy you choose can see the request your device sends to it.

## Children's Privacy

KeychainPGP does not collect any data from anyone, including children.

## Changes to This Policy

Changes to this policy will be documented in the project's Git history and release notes. The "Last updated" date above will be revised accordingly.

## Contact

For privacy-related questions, open a private report: **https://github.com/thehoegh/keychainpgp/security/advisories/new**

For general inquiries, open an issue on [GitHub](https://github.com/thehoegh/keychainpgp/issues).
