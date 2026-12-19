use std::fs;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use zerotrace_core::cognito::{load_credentials, sign_in_password};
use zerotrace_core::ipp::probe_printer_with_plan;
use zerotrace_core::kiosk_flow::{build_http_client, run_kiosk_session, KioskSessionOptions};
use zerotrace_core::{
    decrypt_envelope, verify_wiped, KioskConfig, KioskKeypair, AES_256_KEY_LEN,
    DEFAULT_APPROVAL_TIMEOUT_SECS, DEFAULT_COGNITO_CLIENT_ID, DEFAULT_COGNITO_ENDPOINT,
    DEFAULT_HTTP_BASE_URL, DEFAULT_WS_URL,
};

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

    /// Authenticate the kiosk against Cognito (`USER_PASSWORD_AUTH`) and print `KIOSK_SUB` only.
    Login {
        /// Optional path to credentials file (otherwise uses env vars, `.env`, or `AWS_LOGINS.txt`).
        #[arg(long)]
        credentials_file: Option<PathBuf>,

        /// Override Cognito HTTPS endpoint.
        #[arg(long, default_value = DEFAULT_COGNITO_ENDPOINT)]
        cognito_endpoint: String,

        /// Override Cognito App Client ID.
        #[arg(long, default_value = DEFAULT_COGNITO_CLIENT_ID)]
        cognito_client_id: String,
    },

    /// Probe an IPP port 631 printer (`Get-Printer-Attributes`) and classify its security tier.
    ProbePrinter {
        /// Printer URI (e.g. `ipp://192.168.1.50/ipp/print`).
        #[arg(long)]
        printer: String,

        /// Allow loopback IPP mock servers for local testing (virtual/PDF/file sinks remain blocked).
        #[arg(long)]
        allow_local_mock_ipp: bool,
    },

    /// Run a full end-to-end single-use Shred Print kiosk session.
    Kiosk {
        /// Release pickup code (e.g. `ZT9K2M4P`). Prompts interactively if omitted.
        #[arg(long)]
        code: Option<String>,

        /// Target IPP printer URI (e.g. `ipp://192.168.1.50/ipp/print`).
        #[arg(long)]
        printer: String,

        /// Optional path to credentials file (otherwise uses env vars, `.env`, or `AWS_LOGINS.txt`).
        #[arg(long)]
        credentials_file: Option<PathBuf>,

        /// Approval wait timeout in seconds.
        #[arg(long, default_value_t = DEFAULT_APPROVAL_TIMEOUT_SECS)]
        timeout_secs: u64,

        /// Allow loopback IPP mock servers for local testing (virtual/PDF/file sinks remain blocked).
        #[arg(long)]
        allow_local_mock_ipp: bool,

        /// Fall back to `PrinterClass::Unknown` if the allowlisted printer is unreachable during probe.
        #[arg(long)]
        allow_unknown_printer: bool,

        /// Disable ANSI colors in the RAM status and wipe panels.
        #[arg(long)]
        no_color: bool,

        /// Override HTTP API base URL.
        #[arg(long, default_value = DEFAULT_HTTP_BASE_URL)]
        http_base_url: String,

        /// Override WebSocket API URL.
        #[arg(long, default_value = DEFAULT_WS_URL)]
        ws_url: String,

        /// Override Cognito HTTPS endpoint.
        #[arg(long, default_value = DEFAULT_COGNITO_ENDPOINT)]
        cognito_endpoint: String,

        /// Override Cognito App Client ID.
        #[arg(long, default_value = DEFAULT_COGNITO_CLIENT_ID)]
        cognito_client_id: String,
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

async fn run_login(
    credentials_file: Option<PathBuf>,
    cognito_endpoint: String,
    cognito_client_id: String,
) -> Result<(), String> {
    let creds = load_credentials(credentials_file.as_deref()).map_err(|e| e.to_string())?;
    let http = build_http_client().map_err(|e| e.to_string())?;
    let tokens = sign_in_password(&http, &cognito_endpoint, &cognito_client_id, &creds)
        .await
        .map_err(|e| e.to_string())?;
    drop(creds);
    println!("KIOSK_SUB={}", tokens.sub);
    println!("TOKEN_EXPIRES_AT={}", tokens.expires_at_epoch);
    Ok(())
}

async fn run_probe_printer(printer: String, allow_local_mock_ipp: bool) -> Result<(), String> {
    let http = build_http_client().map_err(|e| e.to_string())?;
    let (info, plan) = probe_printer_with_plan(&http, &printer, allow_local_mock_ipp)
        .await
        .map_err(|e| e.to_string())?;
    println!("PRINTER_NAME={}", info.name);
    println!("PRINTER_CLASS={}", info.class.as_wire_str());
    println!("PRINTER_URI={}", info.uri);
    if let Some(model) = info.make_and_model {
        println!("PRINTER_MODEL={model}");
    }
    println!("SUPPORTED_FORMATS={}", info.supported_formats.join(","));
    match &plan.secure_endpoint {
        Some((_, uri)) => println!("ENCRYPTED_ENDPOINT={uri}"),
        None => println!("ENCRYPTED_ENDPOINT=none"),
    }
    match &plan.raster {
        Some(caps) => println!(
            "RASTER_RENDERING=yes dpi={} srgb_8={} sgray_8={} page={:?}",
            caps.dpi, caps.srgb_8, caps.sgray_8, caps.page
        ),
        None => println!("RASTER_RENDERING=no"),
    }
    Ok(())
}

fn prompt_for_code() -> Result<String, String> {
    print!("Enter pickup code (e.g. ZT9K2M4P): ");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("failed to read pickup code from stdin: {e}"))?;
    let trimmed = line.trim().to_string();
    if trimmed.is_empty() {
        return Err("pickup code must not be empty".to_string());
    }
    Ok(trimmed)
}

#[allow(clippy::too_many_arguments)]
async fn run_kiosk_cmd(
    code: Option<String>,
    printer: String,
    credentials_file: Option<PathBuf>,
    timeout_secs: u64,
    allow_local_mock_ipp: bool,
    allow_unknown_printer: bool,
    no_color: bool,
    http_base_url: String,
    ws_url: String,
    cognito_endpoint: String,
    cognito_client_id: String,
) -> Result<(), String> {
    let resolved_code = match code {
        Some(c) if !c.trim().is_empty() => c,
        _ => prompt_for_code()?,
    };
    let config = KioskConfig {
        http_base_url,
        ws_url,
        cognito_endpoint,
        cognito_client_id,
        printer_uri: printer.clone(),
        approval_timeout_secs: timeout_secs,
        allow_local_mock_ipp,
        allow_unknown_printer,
        ..KioskConfig::default()
    };
    let opts = KioskSessionOptions {
        code: resolved_code,
        printer_uri: printer,
        credentials_file,
        allow_local_mock_ipp,
        allow_unknown_printer,
        use_color: !no_color,
        approval_timeout_secs: timeout_secs,
    };

    let outcome = run_kiosk_session(&config, &opts)
        .await
        .map_err(|e| e.to_string())?;
    println!(
        "PRINT_COMPLETE session_id={} copies={} bytes_sent={} encrypted={} rendered_raster={} printer_confirmed={} verified_zero={} attestation_sent={}",
        outcome.session_id,
        outcome.print_result.copies,
        outcome.print_result.bytes_sent,
        outcome.print_result.encrypted,
        outcome.print_result.rendered_raster,
        outcome.print_result.printer_confirmed,
        outcome.telemetry.verified_zero,
        outcome.attestation_sent
    );
    Ok(())
}

fn run_async<F>(fut: F) -> Result<(), String>
where
    F: std::future::Future<Output = Result<(), String>>,
{
    let rt = tokio::runtime::Runtime::new()
        .map_err(|e| format!("failed to initialize async runtime: {e}"))?;
    rt.block_on(fut)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    // No crash dumps of a process that may hold a decrypted document or key.
    if matches!(cli.command, Commands::Kiosk { .. } | Commands::DecryptVerify { .. } | Commands::Gate { .. }) {
        let report = zerotrace_core::hardening::harden_process();
        eprintln!(
            "HARDENING crash_dumps_disabled={} memory_read_blocked={}",
            report.crash_dumps_disabled, report.memory_read_blocked
        );
    }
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
        Commands::Login {
            credentials_file,
            cognito_endpoint,
            cognito_client_id,
        } => run_async(run_login(
            credentials_file,
            cognito_endpoint,
            cognito_client_id,
        )),
        Commands::ProbePrinter {
            printer,
            allow_local_mock_ipp,
        } => run_async(run_probe_printer(printer, allow_local_mock_ipp)),
        Commands::Kiosk {
            code,
            printer,
            credentials_file,
            timeout_secs,
            allow_local_mock_ipp,
            allow_unknown_printer,
            no_color,
            http_base_url,
            ws_url,
            cognito_endpoint,
            cognito_client_id,
        } => run_async(run_kiosk_cmd(
            code,
            printer,
            credentials_file,
            timeout_secs,
            allow_local_mock_ipp,
            allow_unknown_printer,
            no_color,
            http_base_url,
            ws_url,
            cognito_endpoint,
            cognito_client_id,
        )),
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
