use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use zerotrace_core::{decrypt_envelope, verify_wiped, AES_256_KEY_LEN};

#[derive(Debug, Parser)]
#[command(name = "zerotrace-cli", version, about = "ZeroTrace kiosk crypto & wipe verification CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Decrypt a `.zt` envelope into mlock'd memory, print SHA-256, and verify volatile zeroization.
    DecryptVerify {
        /// Path to the `.zt` binary envelope (`12B nonce || ct || 16B tag`).
        #[arg(long)]
        input: PathBuf,

        /// 256-bit AES key encoded as 64 hexadecimal characters.
        #[arg(long)]
        key_hex: String,

        /// Optional expected lowercase/uppercase SHA-256 hex digest of decrypted plaintext.
        #[arg(long)]
        expect_sha256: Option<String>,
    },
}

fn decode_key_hex(key_hex: &str) -> Result<Zeroizing<[u8; AES_256_KEY_LEN]>, String> {
    let trimmed = key_hex.trim();
    if trimmed.len() != AES_256_KEY_LEN * 2 {
        return Err(format!(
            "invalid --key-hex length: expected {} hex chars, got {}",
            AES_256_KEY_LEN * 2,
            trimmed.len()
        ));
    }

    let mut raw = Zeroizing::new(
        hex::decode(trimmed).map_err(|e| format!("invalid --key-hex value: {e}"))?,
    );
    let mut key = Zeroizing::new([0u8; AES_256_KEY_LEN]);
    key.copy_from_slice(&raw);
    raw.zeroize();
    Ok(key)
}

fn run_decrypt_verify(
    input: PathBuf,
    mut key_hex: String,
    expect_sha256: Option<String>,
) -> Result<(), String> {
    let key = decode_key_hex(&key_hex);
    key_hex.zeroize();
    let key = key?;

    if let Some(ref expected) = expect_sha256 {
        let trimmed = expected.trim();
        if trimmed.len() != 64 || hex::decode(trimmed).is_err() {
            return Err("invalid --expect-sha256: must be 64 hexadecimal characters".to_string());
        }
    }

    let envelope = fs::read(&input)
        .map_err(|e| format!("failed to read envelope '{}': {e}", input.display()))?;

    let mut plaintext_buf =
        decrypt_envelope(&key, &envelope).map_err(|e| format!("decryption failed: {e}"))?;

    if !plaintext_buf.is_locked() {
        let _ = verify_wiped(&mut plaintext_buf);
        return Err("decrypted buffer is not mlock'd".to_string());
    }

    let digest = Sha256::digest(plaintext_buf.as_slice());
    let actual_sha256 = hex::encode(digest);
    println!("DECRYPTED_SHA256={actual_sha256}");

    let sha_matches = match expect_sha256 {
        Some(ref expected) => actual_sha256.eq_ignore_ascii_case(expected.trim()),
        None => true,
    };

    let wipe_ok = verify_wiped(&mut plaintext_buf);
    if !wipe_ok {
        return Err("volatile wipe verification failed: non-zero byte remains".to_string());
    }
    println!("WIPE_VERIFIED=0x00");

    if !sha_matches {
        return Err(format!(
            "SHA-256 mismatch: expected {}, got {}",
            expect_sha256.as_deref().unwrap_or("").trim().to_ascii_lowercase(),
            actual_sha256
        ));
    }

    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::DecryptVerify {
            input,
            key_hex,
            expect_sha256,
        } => run_decrypt_verify(input, key_hex, expect_sha256),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_decode_key_hex_validation() {
        assert!(decode_key_hex("0001").is_err());
        assert!(decode_key_hex(&"zz".repeat(32)).is_err());
        let valid = decode_key_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
            .expect("valid 64-char hex key");
        assert_eq!(valid[0], 0x00);
        assert_eq!(valid[31], 0x1f);
    }
}
