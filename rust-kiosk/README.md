# ZeroTrace Rust Kiosk Core (`zerotrace-core` & `zerotrace-cli`)

Memory-locked AES-256-GCM decryption, volatile zeroization verification, and printer allowlist enforcement for the ZeroTrace kiosk runtime.

This crate is **strictly decoupled from AWS SDKs** (`aws-sdk-*`, `rusoto`, etc.) so cryptographic plaintext handling and memory-locking guarantees remain small, auditable, and testable offline.

## Modules

- `src/locked_mem.rs` (`LockedBuffer`, `check_memlock_limit`, `get_memlock_limit`):
  - Allocates fixed-size `Box<[u8]>` buffers (never reallocates after locking) and locks pages into physical RAM via `libc::mlock` **before** sensitive plaintext is written.
  - Implements `zeroize::Zeroize` and wipes memory **before** calling `libc::munlock` in `Drop` (never uses `slice::fill(0)`).
  - Inspects `RLIMIT_MEMLOCK` via `libc::getrlimit` and returns actionable remediation steps if insufficient.
- `src/crypto.rs` (`decrypt_envelope`):
  - Enforces the frozen Day-1 binary envelope format: `12B nonce || ciphertext || 16B GCM tag` (`>= 28` bytes, empty AAD).
  - Copies ciphertext into a pre-locked `LockedBuffer` and calls `Aes256Gcm::decrypt_in_place_detached` so plaintext never touches unlocked heap memory.
  - On authentication failure, `LockedBuffer` is zeroized and unlocked in `Drop`.
- `src/wipe.rs` (`verify_wiped`, `verify_all_zero_volatile`):
  - Calls `zeroize::Zeroize::zeroize` and verifies every byte equals `0x00` using `core::ptr::read_volatile` wrapped in `std::hint::black_box` to prevent LLVM dead-store elimination.
- `src/printer.rs` (`printer_allowlist`, `validate_printer_target`, `is_printer_allowed`):
  - Case-insensitively blocks virtual/file/PDF/XPS and loopback destinations (`Print to PDF`, `Microsoft Print to PDF`, `XPS`, `Microsoft XPS Document Writer`, `cups-pdf`, `pdf`, `file://`, `localhost`, `127.0.0.1`, `::1`, `127.0.0.0/8`, `0.0.0.0`, etc.).
  - Allows physical/network printer targets such as `HP_LaserJet_M404` and `ipp://192.168.1.50/ipp/print`.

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
WIPE_VERIFIED=0x00
```
Exits `0` only if decryption succeeds, `mlock` is active, `--expect-sha256` (if supplied) matches, and volatile `0x00` wipe verification passes.
