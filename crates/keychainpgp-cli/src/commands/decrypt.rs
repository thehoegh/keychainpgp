use std::io::{self, Read, Write};

use anyhow::{Context, Result};
use keychainpgp_core::SequoiaEngine;
use keychainpgp_keys::Keyring;
use secrecy::ExposeSecret;

pub fn run(passphrase: Option<&str>) -> Result<()> {
    let engine = SequoiaEngine::new();
    let keyring = Keyring::open_default()?;

    // Read ciphertext from stdin (limit to 64 MB to prevent memory exhaustion)
    const MAX_INPUT: u64 = 64 * 1024 * 1024;
    let mut ciphertext = Vec::new();
    io::stdin()
        .take(MAX_INPUT)
        .read_to_end(&mut ciphertext)
        .context("failed to read from stdin")?;

    if ciphertext.is_empty() {
        anyhow::bail!("no input data (stdin was empty)");
    }

    // Find own keys and try each
    let own_keys = keyring
        .list_keys()?
        .into_iter()
        .filter(|k| k.is_own_key)
        .collect::<Vec<_>>();

    if own_keys.is_empty() {
        anyhow::bail!(
            "no private keys found in keyring; generate one with 'keychainpgp generate' first"
        );
    }

    let passphrase_bytes = passphrase.map(|p| p.as_bytes());
    let mut saw_locked = false;
    let mut last_error = None;

    for key_record in &own_keys {
        let secret_key = match keyring.get_secret_key(&key_record.fingerprint) {
            Ok(sk) => sk,
            Err(error) => {
                last_error = Some(error.to_string());
                continue;
            }
        };

        match engine.decrypt_with_secret(&ciphertext, secret_key.expose_secret(), passphrase_bytes)
        {
            Ok(operation) => {
                io::stdout()
                    .write_all(&operation.output)
                    .context("failed to write to stdout")?;
                return Ok(());
            }
            Err(keychainpgp_core::Error::BadPassphrase) => saw_locked = true,
            Err(error) => last_error = Some(error.to_string()),
        }
    }

    if saw_locked && last_error.is_none() {
        anyhow::bail!(if passphrase.is_some() {
            "incorrect passphrase"
        } else {
            "this private key requires a passphrase"
        });
    }
    anyhow::bail!(
        "{}",
        last_error.unwrap_or_else(|| format!(
            "decryption failed: none of the {} private key(s) in the keyring could decrypt this message",
            own_keys.len()
        ))
    )
}
