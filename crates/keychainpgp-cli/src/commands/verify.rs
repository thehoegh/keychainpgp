use std::io::{self, Read, Write};

use anyhow::{Context, Result};
use keychainpgp_core::{CryptoEngine, SequoiaEngine};
use keychainpgp_keys::Keyring;

pub fn run(signer: &str) -> Result<()> {
    let engine = SequoiaEngine::new();
    let keyring = Keyring::open_default()?;

    let query = signer.trim();
    let keys = keyring.list_keys()?;
    let signer_record = if let Some(key) = keys
        .iter()
        .find(|key| key.fingerprint.eq_ignore_ascii_case(query))
    {
        key.clone()
    } else {
        let mut by_email = keys
            .into_iter()
            .filter(|key| {
                key.email
                    .as_deref()
                    .is_some_and(|email| email.eq_ignore_ascii_case(query))
            })
            .collect::<Vec<_>>();
        if by_email.len() != 1 {
            anyhow::bail!("no key found matching '{signer}'");
        }
        by_email.pop().expect("one matching key")
    };

    // Read signed data from stdin (limit to 64 MB to prevent memory exhaustion)
    const MAX_INPUT: u64 = 64 * 1024 * 1024;
    let mut signed_data = Vec::new();
    io::stdin()
        .take(MAX_INPUT)
        .read_to_end(&mut signed_data)
        .context("failed to read from stdin")?;

    let public_key = engine
        .export_public_key_text(&signer_record.pgp_data)
        .context("failed to export signer public key")?;

    match engine.verify(&signed_data, public_key.as_bytes()) {
        Ok(result) => {
            if result.valid {
                let name = signer_record.name.as_deref().unwrap_or("(unknown)");
                eprintln!("Good signature from {name}");
                if let Some(fp) = &result.signer_fingerprint {
                    eprintln!("Fingerprint: {fp}");
                }
                io::stdout()
                    .write_all(&result.content)
                    .context("failed to write signed content")?;
            } else {
                eprintln!("BAD signature: verification failed");
                std::process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("Verification error: {e}");
            std::process::exit(1);
        }
    }

    Ok(())
}
