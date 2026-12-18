# ZeroTrace Rust Kiosk Core (`zerotrace-core` & `zerotrace-cli`)

Memory-locked AES-256-GCM decryption, volatile zeroization verification, and printer allowlist enforcement for the ZeroTrace kiosk runtime.

This crate is **strictly decoupled from AWS SDKs** (`aws-sdk-*`, `rusoto`, etc.) so cryptographic plaintext handling and memory-locking guarantees remain small, auditable, and testable offline.

## Modules

- `src/locked_mem.rs` (`LockedBuffer`, `check_memlock_limit`, `get_memlock_limit`, `page_size`):
  - Allocates **page-aligned** buffers rounded up to whole pages, so two secrets never share a page (OS page locks do not nest: unlocking one buffer would otherwise unlock its neighbour).
  - Locks pages with `libc::mlock` (Unix) or `VirtualLock` (Windows; grows the working set with `SetProcessWorkingSetSize` on `ERROR_WORKING_SET_QUOTA` and retries) **before** sensitive data is written.
  - `new_zeroed` / `from_slice` fail if locking fails; `new_zeroed_best_effort` / `from_slice_best_effort` never fail and report the truth via `has_os_mlock()` (honest `key_pinned` / `buffer_pinned` telemetry).
  - `Drop` zeroizes the whole page range **before** unlocking and freeing.
- `src/kwrap.rs` (`KioskKeypair`, `wrap_k_doc`, `wrap_k_doc_with`):
  - KWRAP-v1 (see root README §1b): ephemeral X25519 secret generated straight into a locked buffer; `unwrap_k_doc_b64` derives `K_wrap` (HKDF-SHA256) and decrypts `K_doc` into locked buffers; `wipe_secret()` zeroes and verifies the secret.
  - Rejects low-order sender keys, wrong `session_id` (AAD), tampering, bad version/length.
- `src/crypto.rs` (`decrypt_envelope`):
  - Enforces the frozen Day-1 binary envelope format: `12B nonce || ciphertext || 16B GCM tag` (`>= 28` bytes, empty AAD).
  - Copies ciphertext into a best-effort locked `LockedBuffer` and calls `Aes256Gcm::decrypt_in_place_detached`. Whole documents can exceed OS lock quotas, so report `has_os_mlock()` as `buffer_pinned`.
  - On authentication failure, `LockedBuffer` is zeroized and unlocked in `Drop`.
- `src/wipe.rs` (`verify_wiped`, `verify_all_zero_volatile`):
  - Calls `zeroize::Zeroize::zeroize` and verifies every byte equals `0x00` using `core::ptr::read_volatile` wrapped in `std::hint::black_box` to prevent LLVM dead-store elimination.
- `src/printer.rs` (`printer_allowlist`, `validate_printer_target`, `is_printer_allowed`):
  - Case-insensitively blocks virtual/file/PDF/XPS and loopback destinations (`Print to PDF`, `Microsoft Print to PDF`, `XPS`, `Microsoft XPS Document Writer`, `cups-pdf`, `pdf`, `file://`, `localhost`, `127.0.0.1`, `::1`, `127.0.0.0/8`, `0.0.0.0`, etc.).
  - Allows physical/network printer targets such as `HP_LaserJet_M404` and `ipp://192.168.1.50/ipp/print`.
- `src/cognito.rs`, `src/ws_client.rs`, `src/pickup.rs`, `src/ipp.rs`, `src/wipe_panel.rs`, `src/kiosk_flow.rs` (Day-2 E2E runtime):
  - Pure-Rust (`rustls`, zero `aws-sdk-*`, zero OpenSSL) Cognito `USER_PASSWORD_AUTH` / `REFRESH_TOKEN_AUTH` sign-in (`kiosk_id = sub`).
  - WebSocket pairing (`?role=kiosk&token=<AccessToken>`), `pair`, `kiosk-pubkey`, `key.relayed` wait loop, and `wipe-attestation`.
  - HTTP `POST /v1/sessions/pickup` (`Authorization: Bearer <IdToken>`), in-RAM presigned S3 GET download, KWRAP-v1 unwrap, and locked RAM decryption.
  - Pure-Rust RFC 8010/8011 IPP port 631 `Get-Printer-Attributes` probe & `Print-Job` streaming directly from `LockedBuffer` with hardcoded `copies=1` and zero spool files.
  - Judge-safe redacted pre-wipe status card & post-wipe volatile `00 00 ...` hex-dump panel.

## Arch Linux / Linux `RLIMIT_MEMLOCK` & `CAP_IPC_LOCK` Notes

On this host (BlackArch / Arch Linux derivative), `ulimit -l` and `prlimit --memlock` report:

- `ulimit -l`: `unlimited`
- `MEMLOCK` soft/hard limits: `unlimited` / `unlimited`
- Process `CapEff`: `0000000000000000` (unprivileged; succeeds because `RLIMIT_MEMLOCK` is `unlimited`)

When deploying on hardened Arch Linux hosts or systemd units where `RLIMIT_MEMLOCK` is restricted (commonly `64 KiB` or `8 MiB` by default under PAM/systemd), `libc::mlock` will fail with `ENOMEM` or `EPERM` once locked pages exceed `rlim_cur`. To resolve:

1. **Shell session:**
   ```bash
   ulimit -l unlimited
   ```
2. **Persistent PAM limit (`/etc/security/limits.conf` or `/etc/security/limits.d/99-zerotrace.conf`):**
   ```text
   * soft memlock unlimited
   * hard memlock unlimited
   ```
3. **systemd service unit:**
   ```ini
   [Service]
   LimitMEMLOCK=infinity
   ```
4. **Capability-based locking (Arch Linux without raising global PAM limits):**
   Grant `CAP_IPC_LOCK` to the compiled kiosk binary:
   ```bash
   sudo setcap cap_ipc_lock=+ep target/release/zerotrace-cli
   ```
   Verify with `getcap target/release/zerotrace-cli`.

## Usage

### Run Unit & Integration Tests

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo test
```

### Run `zerotrace-cli decrypt-verify`

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo run -- decrypt-verify \
  --input path/to/envelope.zt \
  --key-hex <64-hex-chars> \
  [--expect-sha256 <64-hex-chars>]
```

Outputs:
```text
DECRYPTED_SHA256=<lowercase-sha256-hex>
BUFFER_PINNED=<true|false>
WIPE_VERIFIED=0x00
```
Exits `0` only if decryption succeeds, `--expect-sha256` (if supplied) matches, and volatile `0x00` wipe verification passes. `BUFFER_PINNED` reports honestly whether the plaintext pages were OS-locked.

### Run `zerotrace-cli gate` (live Day-1 zero-knowledge gate)

```bash
cargo run -- gate --input /tmp/zt_gate.zt --session-id gate-session [--expect-sha256 <hex>]
```

Prints `PK_KIOSK_B64=` and `KEY_PINNED=`, waits for one KWRAP-v1 `wrapped_key_b64` line on stdin, then reads the envelope, unwraps `K_doc`, decrypts, and prints `DECRYPTED_SHA256=`, `KDOC_PINNED=`, `BUFFER_PINNED=`, `WIPE_VERIFIED=0x00`. See the root README for the paired Android command.

### Day-2 Live Kiosk CLI Commands (`login`, `probe-printer`, `kiosk`)

Put your Cognito kiosk credentials in `.env` (gitignored, repo root or `rust-kiosk/.env`):
```text
KIOSK_USERNAME=<cognito-kiosk-username>
KIOSK_PASSWORD=<cognito-kiosk-password>
```

1. **Verify Cognito login (prints `KIOSK_SUB` and expiry only; never prints tokens):**
   ```bash
   cargo run -- login
   ```
2. **Probe an IPP port 631 printer and classify its security tier:**
   ```bash
   cargo run -- probe-printer --printer ipp://192.168.1.50/ipp/print
   ```
3. **Run an end-to-end single-use print session (prompts for `--code` if omitted):**
   ```bash
   cargo run -- kiosk --code ZT9K2M4P --printer ipp://192.168.1.50/ipp/print
   ```
   Optional flags: `--credentials-file <path>`, `--timeout-secs 70`, `--allow-unknown-printer` (falls back to `Unknown` if an allowlisted printer is unreachable during probe), `--allow-local-mock-ipp` (loopback demo IPP sink only; PDF/XPS/file targets remain blocked), `--no-color`.
