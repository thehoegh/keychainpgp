# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- `sequoia-openpgp` is 2.5.1 and `curve25519-dalek` is 5.1.0. Symmetric backup decryption applies the standard policy to Argon2 parameters
- Decrypt accepts only a message whose outer layer is encryption. Verify returns the signed literal, and an outer notarization is not treated as authorship
- A configured proxy is used for keyserver and WKD requests. Tor and Lokinet presets use `socks5h://`. WKD imports a certificate only when it binds the looked-up address
- Private keys use the OS credential store on macOS, Windows, and Linux. The base64 file fallback is mode 0600 and is written when that store is unavailable. Android remains file-only
- OPSEC keeps keys created or imported in the session in memory, including sync and backup imports. Keys already stored on disk are left in place and are not read. Clipboard monitoring follows its setting, and a scheduled clipboard clear still runs if the window quits
- Sync no longer puts the passphrase in the QR carousel. A bundle's identity comes from the parsed certificate, and an existing own-key secret is not replaced
- Encryption fails when any selected recipient is revoked or has no usable encryption key. Importing an existing certificate merges it. A local revocation is recorded even when every keyserver upload fails
- The web build stores an imported public certificate without a private-key block. The web app on `thehoegh.github.io` shares IndexedDB with every other site on that origin
- Android backup and device transfer exclude app data. Releases include `SHA256SUMS`. Desktop binaries are unsigned

### Added
- Settings and CLI flags for the armor `Version` and `Comment` headers, including a custom comment
- Compose can attach a public key from the keyring to the end of the message when encrypting
- Local aliases for keys, shown in place of the certificate name and included in search and sync
- Full HKP/VKS keyserver support with machine-readable index parsing
- Multi-server parallel search support (comma-separated URLs)

### Changed
- Armor headers are off by default, and OPSEC mode omits them

### Fixed
- Exporting a binary OpenPGP public key (WKD results and binary key material) re-armors it instead of replacing non-UTF-8 bytes
- Importing or exporting a public key no longer keeps a following private key block from a combined key file
- Attaching a public key while encrypting no longer includes a following private key block
- Broken keyserver search functionality where WKD lookup failures (e.g., for Gmail) would block all results from keyservers
- App hang/database conflict when importing duplicate keys (added manual existence check)
- Clipboard encrypt, decrypt, and sign no longer replace the message when a passphrase is copied into the dialog
- Clipboard encrypt, decrypt, and sign keep the text read for that action when a poll or a second click overlaps the read

### Added (Original)
- Initial project structure with Rust workspace
- `keychainpgp-core`: OpenPGP crypto engine with Sequoia-PGP backend
- `keychainpgp-keys`: Keyring management with SQLite and OS credential storage
- `keychainpgp-clipboard`: Clipboard monitoring, PGP detection, and auto-clear
- `keychainpgp-ui`: Tauri desktop application with Svelte frontend
- `keychainpgp-cli`: Command-line interface
- Support for PGP private key backup to file with security warnings
- Support for revocation certificate export and direct publication to keyservers
