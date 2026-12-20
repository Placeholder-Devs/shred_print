# Shred Print / ZeroTrace Rust Kiosk (`zerotrace-core`, `zerotrace-cli` & `shredprint-kiosk`)

Memory-locked AES-256-GCM decryption, KWRAP-v1 X25519 key unwrapping, volatile `0x00` zeroization verification, IPP port 631 `copies=1` printing, printer allowlist enforcement, and the desktop kiosk GUI (`shredprint-kiosk`, behind `--features gui`).

This crate is **strictly decoupled from AWS SDKs** (`aws-sdk-*`, `rusoto`, etc.) so cryptographic plaintext handling and memory-locking guarantees remain small, auditable, and testable offline.

## Prerequisites

- **Rust toolchain:** `rustc` / `cargo` (2021 edition; verified with `rustc 1.99.1`). On Unix, ensure `$HOME/.cargo/bin` is on `PATH`.
- **Linux:** Standard C toolchain/pkg-config libraries. Building `--features gui` uses `eframe`/`egui` (`0.38.1`) with Wayland/X11/OpenGL support. See [Arch Linux / Linux `RLIMIT_MEMLOCK` & `CAP_IPC_LOCK` Notes](#arch-linux--linux-rlimit_memlock--cap_ipc_lock-notes) for memory locking.
- **Windows:**
  - **MSVC toolchain** (Visual Studio Build Tools with C++ workload) works out of the box.
  - **GNU toolchain** (`stable-x86_64-pc-windows-gnu`) requires MinGW's `dlltool` on `PATH` (for example, WinLibs), or `windows-sys` fails with `dlltool.exe: program not found`.

## Modules

- `src/locked_mem.rs` (`LockedBuffer`, `check_memlock_limit`, `get_memlock_limit`, `page_size`):
  - Allocates **page-aligned** buffers rounded up to whole pages, so two secrets never share a page (OS page locks do not nest: unlocking one buffer would otherwise unlock its neighbour).
  - Locks pages with `libc::mlock` (Unix) or `VirtualLock` (Windows; grows the working set with `SetProcessWorkingSetSize` on `ERROR_WORKING_SET_QUOTA` and retries once) **before** sensitive data is written.
  - `new_zeroed` / `from_slice` fail if locking fails; `new_zeroed_best_effort` / `from_slice_best_effort` never fail and report the truth via `has_os_mlock()` (honest `key_pinned` / `buffer_pinned` telemetry).
  - `Drop` zeroizes the whole page range **before** unlocking and freeing.
- `src/kwrap.rs` (`KioskKeypair`, `wrap_k_doc`, `wrap_k_doc_with`):
  - KWRAP-v1 (see docs/TECHNICAL_REFERENCE.md §1b): ephemeral X25519 secret generated straight into a locked buffer; `unwrap_k_doc_b64` derives `K_wrap` (HKDF-SHA256) and decrypts `K_doc` into locked buffers; `wipe_secret()` zeroes and verifies the secret.
  - Rejects low-order sender keys, wrong `session_id` (AAD), tampering, bad version/length.
- `src/crypto.rs` (`decrypt_envelope`):
  - Enforces the frozen Day-1 binary envelope format: `12B nonce || ciphertext || 16B GCM tag` (`>= 28` bytes, empty AAD).
  - Copies ciphertext into a best-effort locked `LockedBuffer` and calls `Aes256Gcm::decrypt_in_place_detached`. Whole documents can exceed OS lock quotas, so report `has_os_mlock()` as `buffer_pinned`.
  - On authentication failure, `LockedBuffer` is zeroized and unlocked in `Drop`.
- `src/wipe.rs` (`verify_wiped`, `verify_all_zero_volatile`):
  - Calls `zeroize::Zeroize::zeroize` and verifies every byte equals `0x00` using `core::ptr::read_volatile` wrapped in `std::hint::black_box` to prevent LLVM dead-store elimination.
- `src/printer.rs` (`printer_allowlist`, `validate_printer_target`, `is_printer_allowed`):
  - Case-insensitively blocks virtual, file, PDF/XPS, OneNote, fax, and loopback/unspecified destinations (see [Printer Blocking, IPP Port 631 & Honest Memory Reporting](#printer-blocking-ipp-port-631--honest-memory-reporting)).
  - Allows physical/network printer targets such as `HP_LaserJet_M404` and `ipp://192.168.1.50/ipp/print`.
- `src/pdf_meta.rs` (`estimate_pdf_pages`):
  - Pure in-RAM PDF page count estimator (`/Type /Page` entries, excluding `/Pages`, `/PageLabel`, `/PageMode`) with zero disk writes or logging.
- `src/cognito.rs`, `src/ws_client.rs`, `src/pickup.rs`, `src/ipp.rs`, `src/wipe_panel.rs`, `src/kiosk_flow.rs` (Day-2 E2E runtime):
  - Pure-Rust (`rustls`, zero `aws-sdk-*`, zero OpenSSL) Cognito `USER_PASSWORD_AUTH` / `REFRESH_TOKEN_AUTH` sign-in (`kiosk_id = sub`).
  - WebSocket pairing (`?role=kiosk&token=<AccessToken>`), `pair`, `kiosk-pubkey`, `key.relayed` wait loop, and `wipe-attestation`.
  - HTTP `POST /v1/sessions/pickup` (`Authorization: Bearer <IdToken>`), in-RAM presigned S3 GET download, KWRAP-v1 unwrap, and locked RAM decryption.
  - Pure-Rust RFC 8010/8011 IPP port 631 `Get-Printer-Attributes` probe & `Print-Job` streaming directly from `LockedBuffer` with hardcoded `copies=1` and zero spool files.
  - Judge-safe redacted pre-wipe status card & post-wipe volatile `00 00 ...` hex-dump panel.
- `src/gui/` (`--features gui`, binary `shredprint-kiosk`):
  - Full-screen `egui`/`eframe` desktop kiosk UI with a dedicated background Tokio worker thread (`src/gui/worker.rs`), non-sensitive persistent settings (`src/gui/config.rs`), and Win32 helpers (`src/gui/win32.rs`: single-instance mutex and screen-capture exclusion).

## `.env` Setup & Credentials

Put your Cognito kiosk credentials in a gitignored `.env` file (repo root or `rust-kiosk/.env`). Use placeholders below — **never commit real credentials, passwords, or tokens**:

```text
KIOSK_USERNAME=<your-kiosk-username>
KIOSK_PASSWORD=<your-kiosk-password>
```

The crate also accepts `ZEROTRACE_KIOSK_USERNAME` / `ZEROTRACE_KIOSK_PASSWORD`.

- **CLI (`zerotrace-cli login`, `zerotrace-cli kiosk`)** loads credentials in this order (`src/cognito.rs`):
  1. Explicit `--credentials-file <path>` (fails immediately if unreadable or invalid).
  2. Environment variables: `ZEROTRACE_KIOSK_USERNAME` + `ZEROTRACE_KIOSK_PASSWORD`, or `KIOSK_USERNAME` + `KIOSK_PASSWORD`.
  3. `.env` auto-discovered in order: `./.env`, `../.env`, `rust-kiosk/.env`.
  4. Optional fallback: `./AWS_LOGINS.txt` or `../AWS_LOGINS.txt` (`Kiosk Username:` / `Kiosk Password:` lines; generic IAM/console lines are ignored).
- **GUI (`shredprint-kiosk`)** pre-fills **only** the kiosk username from `KIOSK_USERNAME` / `ZEROTRACE_KIOSK_USERNAME` (env var or `.env`). It **never** reads `KIOSK_PASSWORD`; the operator types the password into the sign-in screen, where it is held in `Zeroizing<String>` and dropped immediately after sign-in.
- **Persistent GUI settings (`kiosk.json`)** contain only non-sensitive fields (`shop_name`, `printer_uri`, `text_size_pct` clamped to `100` / `125` / `150`, `motion_enabled`, `demo_mode`) — never passwords, tokens, keys, session IDs, or pickup codes:
  - Windows: `%APPDATA%\shredprint\kiosk.json`
  - Unix: `$XDG_CONFIG_HOME/shredprint/kiosk.json` (or `$HOME/.config/shredprint/kiosk.json`)
- **Default backend endpoints** (`src/types.rs`, shared `ap-south-1` `ShredPrintStack` — public non-secret URLs and app client ID; overrideable via CLI flags):
  - HTTP API: `https://qgr8maghtj.execute-api.ap-south-1.amazonaws.com`
  - WebSocket: `wss://dzk34qiod2.execute-api.ap-south-1.amazonaws.com/prod`
  - Cognito endpoint: `https://cognito-idp.ap-south-1.amazonaws.com/`
  - Cognito App Client ID: `6n7nmdq66a8s62qfol0pmaf7q5`

## Desktop GUI (`shredprint-kiosk`, `--features gui`)

### Build & Run

```bash
cargo build --features gui --bin shredprint-kiosk
cargo run --features gui --bin shredprint-kiosk
```

- Opens maximized (default `1366×768`, minimum `1280×720`); press `F11` to toggle fullscreen.
- On Windows, a named single-instance mutex (`Local\ShredPrintKioskSingleInstance`) prevents launching duplicate kiosk windows. On non-Windows hosts this is a no-op with zero disk writes.
- Closing the window while a job is active cancels the job and waits up to 3 seconds for the worker thread to wipe memory and exit.

### Demo Mode (`--demo`)

```bash
cargo run --features gui --bin shredprint-kiosk -- --demo
```

Passing `--demo` (or toggling Demo mode in Settings, stored in `kiosk.json`) enables:
- Top banner: `"Demo mode: printing to local test printer"`.
- `allow_local_mock_ipp = true` so a loopback IPP test sink can be probed/printed to (virtual/PDF/XPS/OneNote/fax/file destinations remain strictly blocked).
- Forced `125%` UI zoom.
- Slower wipe-proof animation (`1200 ms` instead of `600 ms`).
- Screen-capture exclusion turned off (`WDA_NONE` on Windows so demos/recordings can capture the window; outside demo mode Windows requests `WDA_EXCLUDEFROMCAPTURE`, while non-Windows honestly reports capture exclusion as unsupported/`false`).

### Windows Release Build & Cross-Check

On Windows (native MSVC, or GNU with MinGW `dlltool` on `PATH`):

```bash
cargo build --release --features gui --bin shredprint-kiosk
```

Release builds compile with `#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]` so no console window opens.

From Linux, install the Windows target once and run `cargo check` (full cross-linking on GNU additionally requires MinGW's `gcc`/`dlltool` on `PATH`):

```bash
rustup target add x86_64-pc-windows-gnu
cargo check --target x86_64-pc-windows-gnu --features gui --bin shredprint-kiosk
```

(Replace `x86_64-pc-windows-gnu` with `x86_64-pc-windows-msvc` if checking against the MSVC target.)

## Printer Blocking, IPP Port 631 & Honest Memory Reporting

- **Virtual & file-output printer blocking (`src/printer.rs`, `src/ipp.rs`):**
  - Case-insensitively rejects PDF/XPS/OneNote/virtual destinations (`print to pdf`, `microsoft print to pdf`, `microsoft xps document writer`, `cups-pdf`, `pdf`, `xps`, `onenote`, `virtual`, `/dev/null`), exact non-physical names (`fax`, `microsoft fax`, `nul`, `null`, `stdout`, `stderr`), local paths (`/...`, `\\.\...`, `file://`), and non-allowlisted URI schemes.
  - Only `ipp`, `ipps`, `lpd`, `socket`, `http`, `https`, `usb`, and `smb` schemes are allowlisted.
  - Rejects loopback and unspecified hosts/IPs (`localhost`, `*.localhost`, `127.0.0.1`, `127.0.0.0/8`, `::1`, `0.0.0.0`, IPv4-mapped loopback). Even with `--allow-local-mock-ipp` (CLI) or `--demo` (GUI), **only** loopback IPP mock servers are permitted — PDF/XPS/OneNote/virtual/fax/file targets remain blocked.
- **IPP port 631 & hardcoded `copies=1` (`src/ipp.rs`):**
  - Pure-Rust RFC 8010/8011 `Get-Printer-Attributes` probe (5-second timeout) classifies each printer as `Direct RAM-Only IPP`, `Driver-Spooler Mode`, `Commercial Copier / MFP`, or `Unknown`.
  - Default ports: `631` for `ipp`/`ipps`, `80` for `http`, `443` for `https`.
  - `Print-Job` streams decrypted bytes directly from `LockedBuffer` in RAM with zero spool files and always encodes `HARDCODED_COPIES = 1` (`copies=1`).
- **Memory pinning & volatile wipe reporting (`src/locked_mem.rs`, `src/wipe.rs`, `src/kiosk_flow.rs`):**
  - `key_pinned` reports `KioskKeypair::key_pinned()` (real OS lock status of the X25519 private key page).
  - `buffer_pinned` reports `LockedBuffer::has_os_mlock()` (real OS lock status of the decrypted document pages; large documents may exceed OS lock quotas).
  - Both flags are reported **honestly** everywhere (CLI, pre-wipe/post-wipe panels, and GUI) and are never hardcoded to `true`.
  - Wipe verification zeroes buffers with `zeroize::Zeroize` and checks every byte is `0x00` using `core::ptr::read_volatile` wrapped in `std::hint::black_box`.

## Encrypted Printer Link, In-RAM Page Rendering & Crash Dumps

The printer probe (before the pickup code is used) also builds a **print plan** (`ipp::extract_print_plan`). Check what it finds with `zerotrace-cli probe-printer --printer ipp://<ip>/ipp/print` (prints `ENCRYPTED_ENDPOINT=` and `RASTER_RENDERING=` lines; read-only, prints nothing on paper).

- **Encrypted printer link (`ipps://`, Windows):**
  - Configure the printer as plain `ipp://<ip>/ipp/print`. If the printer advertises an `ipps://` endpoint on the **same host** (`printer-uri-supported`), the document is sent over TLS. An endpoint on another host is ignored.
  - Uses Windows SChannel (`native-tls`) for this hop only, because many printers offer only TLS 1.2 RSA/CBC suites that rustls refuses (seen live on an HP Ink Tank Wireless 410). AWS traffic still uses rustls.
  - Printers use self-signed certificates, so the certificate is **not** CA-checked: this stops passive eavesdropping on the shop network, **not** an active attacker impersonating the printer. Its SHA-256 is returned in `PrintJobResult::printer_cert_sha256` (pinning is a possible next step).
  - If the advertised endpoint can't be reached, the kiosk falls back to the configured plain URI **before any document byte is sent** and reports `encrypted = false` (GUI wipe screen: "Printer link: not encrypted"). An explicitly configured `ipps://` URI never falls back. Non-Windows builds have no printer TLS and always report `encrypted = false`.
- **In-RAM page rendering (`src/raster.rs`):**
  - Low-cost printers decode and scale JPEGs on a tiny CPU (minutes per page). When the printer accepts `image/pwg-raster`, a JPEG/PNG is rendered on the kiosk into a ready-to-print one-page PWG Raster (PWG 5102.4) at the printer's resolution (closest to 300 dpi), fitted with 0.25 in margins, EXIF orientation applied, landscape rotated to the portrait page, alpha on white. This also makes PNG printable on printers without `image/png`. About 0.5 s for a full A4 page at 300 dpi (release build).
  - Decoded pixels, scanlines and the encoded page are `LockedBuffer`s (page-locked where the OS allows, zeroized on drop); `PrintJobResult::raster_pinned` reports the real lock status. The JPEG/PNG decoders keep internal working buffers on the normal heap that are not locked or wiped (never written to disk): small for baseline JPEG and PNG, but for a progressive JPEG the whole image's DCT coefficients. `raster_pinned` is `true` only if every buffer the kiosk owns (decoded image, scanlines, page) was locked.
  - PDFs are sent unchanged (no PDF renderer); if rendering fails, the original document is sent as before.
- **Print-Job timeout:** 300 s to connect and send (`ipp::PRINT_JOB_TIMEOUT`), up from 30 s: slow inkjets read the document only as fast as they print.
- **Printer never replies (`printer_confirmed`):** some printers print but never send the `Print-Job` reply (seen live: HP Ink Tank Wireless 410 over TLS). Once the whole document is sent the kiosk waits 2 s, half-closes its side (TCP FIN; on TLS the TCP socket under the session, not a TLS close_notify, so a late reply can still be read), waits 15 s more, then finishes with `printer_confirmed = false`. The first wait is short because that HP also holds back the end of the page until it sees the half-close (it ignores `Content-Length`); with a 30 s wait the page stalled mid-print for 30 s. A printer that closes the connection without a reply is treated the same. The document is still wiped and the wipe attestation still sent; the GUI wipe screen shows "Printer reply: none", the recent-jobs list says "Sent" instead of "Printed", and the CLI prints `printer_confirmed=false`. This only means the whole job was sent, **not** that the printer accepted it or that a page came out. A reply that starts but never finishes is an error.
- **Crash dumps (`src/hardening.rs`):** at start-up `shredprint-kiosk` and the document-handling CLI commands call `harden_process()`. Windows: excludes the executable from Windows Error Reporting for the current user (`WerAddExcludedApplication`, an `HKCU` registry entry) and disables the crash dialog; an admin-configured dump policy could still override it. Linux: `PR_SET_DUMPABLE=0` (also blocks same-user ptrace) and `RLIMIT_CORE=0`. Nothing here stops an administrator from reading process memory.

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
   Verify with `getcap target/release/zerotrace-cli`. (Repeat for `target/release/shredprint-kiosk` if using the GUI binary.)

## Verification Tests

Run from `rust-kiosk/`:

```bash
export PATH="$HOME/.cargo/bin:$PATH"

# Default CLI/core/protocol/mock-E2E test suite (66 passed on Day 3)
cargo test

# Full suite including GUI config, screens, Win32 helpers, worker, and app tests (108 passed on Day 3)
cargo test --features gui
```

To avoid lock contention when building alongside another process, set `CARGO_TARGET_DIR` to a separate directory.

## CLI Usage (`zerotrace-cli`)

### `zerotrace-cli decrypt-verify`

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

### `zerotrace-cli gate` (live Day-1 zero-knowledge gate)

```bash
cargo run -- gate --input /tmp/zt_gate.zt --session-id gate-session [--expect-sha256 <hex>]
```

Prints `PK_KIOSK_B64=` and `KEY_PINNED=`, waits for one KWRAP-v1 `wrapped_key_b64` line on stdin, then reads the envelope, unwraps `K_doc`, decrypts, and prints `DECRYPTED_SHA256=`, `KDOC_PINNED=`, `BUFFER_PINNED=`, `WIPE_VERIFIED=0x00`. See the zero-knowledge gate in docs/TECHNICAL_REFERENCE.md for the paired Android command.

### Day-2 Live Kiosk CLI Commands (`login`, `probe-printer`, `kiosk`)

After setting up `.env` (see [`.env` Setup & Credentials](#env-setup--credentials)):

1. **Verify Cognito login (prints `KIOSK_SUB` and `TOKEN_EXPIRES_AT` only; never prints tokens):**
   ```bash
   cargo run -- login
   ```
   Optional flags: `--credentials-file <path>`, `--cognito-endpoint <url>`, `--cognito-client-id <id>`.
2. **Probe an IPP port 631 printer and classify its security tier:**
   ```bash
   cargo run -- probe-printer --printer ipp://192.168.1.50/ipp/print
   ```
   Optional flag: `--allow-local-mock-ipp` (loopback mock IPP servers only; PDF/XPS/file targets remain blocked).
3. **Run an end-to-end single-use print session (prompts for `--code` if omitted):**
   ```bash
   cargo run -- kiosk --code ZT9K2M4P --printer ipp://192.168.1.50/ipp/print
   ```
   Optional flags: `--credentials-file <path>`, `--timeout-secs 70`, `--allow-unknown-printer` (falls back to `Unknown` if an allowlisted printer is unreachable during probe), `--allow-local-mock-ipp` (loopback demo IPP sink only; PDF/XPS/file targets remain blocked), `--no-color`, `--http-base-url <url>`, `--ws-url <url>`, `--cognito-endpoint <url>`, `--cognito-client-id <id>`.
