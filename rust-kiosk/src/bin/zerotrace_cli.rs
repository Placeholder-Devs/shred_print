use std::fs;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use zerotrace_core::{decrypt_envelope, verify_wiped, KioskKeypair, AES_256_KEY_LEN};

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

    /// Day-1 zero-knowledge gate: generate an ephemeral X25519 kiosk key in locked RAM,
    /// print `PK_KIOSK_B64`, read one KWRAP-v1 `wrapped_key_b64` line from stdin, unwrap
    /// `K_doc`, decrypt the envelope, then wipe everything to 0x00.
    Gate {
        /// Path to the `.zt` envelope encrypted under the wrapped `K_doc` (read after
        /// the wrapped key arrives on stdin).
        #[arg(long)]
        input: PathBuf,

        /// Session id used as AES-GCM AAD when the phone wrapped `K_doc`.
        #[arg(long)]
        session_id: String,

        /// Optional expected SHA-256 hex digest of decrypted plaintext.
        #[arg(long)]
        expect_sha256: Option<String>,
    },
}

fn validate_sha256_arg(expect_sha256: &Option<String>) -> Result<(), String> {
    if let Some(ref expected) = expect_sha256 {
        let trimmed = expected.trim();
        if trimmed.len() != 64 || hex::decode(trimmed).is_err() {
            return Err("invalid --expect-sha256: must be 64 hexadecimal characters".to_string());
        }
    }
    Ok(())
}

fn run_gate(input: PathBuf, session_id: String, expect_sha256: Option<String>) -> Result<(), String> {
    validate_sha256_arg(&expect_sha256)?;

    let mut keypair = KioskKeypair::generate().map_err(|e| format!("keygen failed: {e}"))?;
    println!("PK_KIOSK_B64={}", keypair.public_key_b64());
    println!("KEY_PINNED={}", keypair.key_pinned());
    io::stdout().flush().map_err(|e| e.to_string())?;

    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("failed to read wrapped_key_b64 from stdin: {e}"))?;

    let unwrap_res = keypair.unwrap_k_doc_b64(&line, &session_id);
    line.zeroize();
    let mut k_doc = match unwrap_res {
        Ok(k) => k,
        Err(e) => {
            keypair.wipe_secret();
            return Err(format!("unwrap failed: {e}"));
        }
    };
    // The phone writes the envelope only after it has seen pk_kiosk, so read it now.
    let envelope = match fs::read(&input) {
        Ok(e) => e,
        Err(e) => {
            verify_wiped(&mut k_doc);
            keypair.wipe_secret();
            return Err(format!("failed to read envelope '{}': {e}", input.display()));
        }
    };
    let key: &[u8; AES_256_KEY_LEN] = k_doc
        .as_slice()
        .try_into()
        .map_err(|_| "unwrapped K_doc has wrong length".to_string())?;

    let decrypt_res = decrypt_envelope(key, &envelope);
    let mut plaintext = match decrypt_res {
        Ok(p) => p,
        Err(e) => {
            verify_wiped(&mut k_doc);
            keypair.wipe_secret();
            return Err(format!("decryption failed: {e}"));
        }
    };

    let actual_sha256 = hex::encode(Sha256::digest(plaintext.as_slice()));
    println!("DECRYPTED_SHA256={actual_sha256}");
    println!("KDOC_PINNED={}", k_doc.has_os_mlock());
    println!("BUFFER_PINNED={}", plaintext.has_os_mlock());

    let wipe_ok = verify_wiped(&mut plaintext) & verify_wiped(&mut k_doc) & keypair.wipe_secret();
    if !wipe_ok {
        return Err("volatile wipe verification failed: non-zero byte remains".to_string());
    }
    println!("WIPE_VERIFIED=0x00");

    if let Some(expected) = expect_sha256 {
        if !actual_sha256.eq_ignore_ascii_case(expected.trim()) {
            return Err(format!(
                "SHA-256 mismatch: expected {}, got {actual_sha256}",
                expected.trim().to_ascii_lowercase()
            ));
        }
    }
    Ok(())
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

    validate_sha256_arg(&expect_sha256)?;

    let envelope = fs::read(&input)
        .map_err(|e| format!("failed to read envelope '{}': {e}", input.display()))?;

    let mut plaintext_buf =
        decrypt_envelope(&key, &envelope).map_err(|e| format!("decryption failed: {e}"))?;

    let digest = Sha256::digest(plaintext_buf.as_slice());
    let actual_sha256 = hex::encode(digest);
    println!("DECRYPTED_SHA256={actual_sha256}");
    // Honest telemetry: whole documents may exceed OS lock quotas.
    println!("BUFFER_PINNED={}", plaintext_buf.has_os_mlock());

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
        Commands::Gate {
            input,
            session_id,
            expect_sha256,
        } => run_gate(input, session_id, expect_sha256),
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
