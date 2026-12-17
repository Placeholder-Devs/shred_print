# ZeroTrace

Zero-knowledge ephemeral cloud print system: documents are encrypted client-side on Android (`AES-256-GCM`), stored only as ciphertext envelopes in S3, authorized via single-use Cedar policies, and decrypted exclusively inside `mlock`'d Rust RAM before `zeroize` volatile wiping (`0x00`).

---

## Repository Structure

- `infra/` — AWS CDK v2 (Python) stack targeting `ap-south-1` (S3 `vault/` + `ephemeral/`, DynamoDB single table, HTTP + WebSocket API Gateways with `20 req/s` / `40` burst throttling, Docker Lambdas, Cognito User Pool, Amazon Verified Permissions).
- `backend/` — Containerized Python Lambda handlers (`api_fn/`, `ws_router_fn/`) and `moto` unit tests.
- `policies/` — Cedar schema (`schema.cedarschema.json`), `pickup_policy.cedar`, and local `cedarpy` evaluation tests.
- `rust-kiosk/` — Pure `zerotrace-core` library (`libc::mlock`, `aes-gcm`, `zeroize` volatile `0x00` wipe, printer allowlist) and `zerotrace-cli`.
- `android-vault/` — Kotlin Android app + pure-JVM `CryptoEnvelope` (`AES/GCM/NoPadding`) and `VaultApiClient` (`MockWebServer` tested).
- `docs/` — Deterministic cross-language crypto reference vector (`docs/test_vector.json`).
- `scripts/` — Out-of-band AWS Secrets Manager seeding script (`seed_secrets.sh`).

---

## ZeroTrace API & Crypto Contract (`1.0.0-day1`)

**Target Region:** `ap-south-1` (Mumbai)

### 1. Binary Envelope Specification (Byte-Exact)

Every encrypted document (`.zt`) stored in S3 `vault/` or `ephemeral/` MUST conform to this exact binary layout:

```text
+------------------+----------------------------+--------------------+
|  NONCE (12 B)    |     CIPHERTEXT (N B)       |   GCM_TAG (16 B)   |
+------------------+----------------------------+--------------------+
0                  12                          12+N                28+N
```

- **Cipher:** `AES-256-GCM`
- **Key Size:** `256 bits` (`32 bytes`)
- **Nonce / IV Size:** `96 bits` (`12 bytes`), prepended at byte offset `0..12`
- **Authentication Tag Size:** `128 bits` (`16 bytes`), trailing at `12+N..28+N`
- **Minimum Valid Envelope Size:** `28 bytes` (`12 + 0 + 16`)
- **Associated Authenticated Data (AAD):** Empty (`b""` / 0 bytes)
- **Key Discipline:** Generate a fresh cryptographically random 32-byte key AND fresh 12-byte nonce per print pass. Never reuse a `(key, nonce)` pair.

#### Cross-Language Mapping

- **Android JCA (`javax.crypto.Cipher`):**
  - Transformation: `"AES/GCM/NoPadding"`
  - Parameter spec: `GCMParameterSpec(128, nonce)` (where `nonce.size == 12`)
  - `cipher.doFinal(plaintext)` outputs `ciphertext || tag` (last 16 bytes are GCM tag).
  - Caller **MUST prepend** the 12-byte `nonce` to produce `nonce || ciphertext || tag`.
- **Rust (`aes-gcm` crate, `Aes256Gcm`):**
  - Validate `envelope.len() >= 28`.
  - Split at byte 12: `let (nonce_bytes, ct_and_tag) = envelope.split_at(12);`
  - Call `cipher.decrypt(Nonce::from_slice(nonce_bytes), ct_and_tag)`.
  - `aes-gcm` expects `ciphertext || tag` with the 16-byte tag at the end.

#### Deterministic Reference Vector (`docs/test_vector.json`)
`docs/test_vector.json` contains hex-encoded `key_hex`, `nonce_hex`, `plaintext_utf8`, `plaintext_hex`, `ciphertext_and_tag_hex`, and `envelope_hex` (`nonce_hex + ciphertext_and_tag_hex`). Both Android and Rust unit tests assert exact byte-for-byte parity against this file.

---

### 2. Authentication & Dev-Auth Fallback Header

- **Primary Auth:** Cognito User Pool JWT via `Authorization: Bearer <jwt>`.
- **Dev Fallback Header:** When Lambda env var `ALLOW_DEV_AUTH=true` is set, endpoints accept `X-ZeroTrace-Dev-Auth: <user_id>` (non-empty string) to identify the caller. When `ALLOW_DEV_AUTH` is unset or `false`, `X-ZeroTrace-Dev-Auth` is ignored and missing/invalid JWT returns `401 Unauthorized` / `403 Forbidden`.

---

### 3. HTTP API Routes (API Gateway HTTP API v2 -> `ApiFn`)

All JSON request/response bodies use `Content-Type: application/json`. Stage throttling is configured at `rate_limit = 20 req/s`, `burst_limit = 40`.

#### `POST /v1/presign/vault`
Generates a presigned S3 PUT or GET URL scoped strictly to `vault/<user_id>/<doc_id>.zt`.
- **Request:** `{ "user_id": "user-123", "doc_id": "doc-abc", "operation": "PUT", "content_type": "application/octet-stream" }`
- **Response (`200 OK`):** `{ "url": "https://...", "key": "vault/user-123/doc-abc.zt", "operation": "PUT", "expires_in": 300 }`

#### `POST /v1/presign/ephemeral`
Generates a presigned S3 PUT or GET URL scoped strictly to `ephemeral/<session_id>/<job_id>.zt`.
- **Request:** `{ "session_id": "sess-123", "job_id": "job-456", "operation": "PUT", "content_type": "application/octet-stream" }`
- **Response (`200 OK`):** `{ "url": "https://...", "key": "ephemeral/sess-123/job-456.zt", "operation": "PUT", "expires_in": 120 }`

#### `POST /v1/sessions`
Creates a single-use (`max_prints = 1`) print-pass session with TTL.
- **Request:** `{ "owner_id": "user-123", "doc_key": "vault/user-123/doc-abc.zt", "ephemeral_key": "ephemeral/sess-123/job-456.zt", "ttl_seconds": 300, "max_attempts": 5 }`
- **Response (`201 Created`):** `{ "session_id": "...", "code": "ZT9K2M4P", "status": "PENDING", "max_prints": 1, "remaining_prints": 1, "expires_at": 1797500300 }`

#### `POST /v1/sessions/{session_id}/approve`
Owner approves the print pass.
- **Request:** `{ "owner_id": "user-123", "ephemeral_key": "ephemeral/sess-123/job-456.zt" }`
- **Response (`200 OK`):** `{ "session_id": "...", "status": "APPROVED", "owner_approved": true }`
- **Errors:** `403` if caller != `owner_id`; `410` if expired or already consumed/denied.

#### `POST /v1/sessions/{session_id}/deny`
Owner denies the print pass.
- **Request:** `{ "owner_id": "user-123" }`
- **Response (`200 OK`):** `{ "session_id": "...", "status": "DENIED", "owner_approved": false }`

#### `POST /v1/sessions/pickup`
Kiosk submits the short release `code` to obtain a one-time presigned GET URL for the ephemeral ciphertext.
- **Request:** `{ "code": "ZT9K2M4P", "kiosk_id": "kiosk-01" }`
- **Response (`200 OK`):** `{ "session_id": "...", "ephemeral_key": "ephemeral/sess-123/job-456.zt", "ephemeral_get_url": "https://...", "expires_in": 60 }`
- **Error Semantics (Strict):**
  - `403 Forbidden`: Policy deny (`owner_approved != true`, wrong identity, or attempt lockout reached `failed_attempts >= max_attempts`).
  - `410 Gone`: Code/session already consumed (`print_count >= max_prints` where `max_prints == 1`), session `DENIED`, or TTL expired (`now >= expires_at`).
  - `404 Not Found`: Unknown code.
  - `429 Too Many Requests`: API Gateway edge throttling or lockout backoff.

#### `GET /health`
Returns `200 OK` `{ "status": "ok", "service": "zerotrace-api" }`.

---

### 4. WebSocket API Routes & Payloads (`WsRouterFn`)

Route selection expression: `$request.body.action`.

- **`$connect`:** Query params `?session_id=<id>&role=<owner|kiosk>&user_id=<id>`. Stores connection mapping in DynamoDB.
- **`$disconnect`:** Removes `CONN#<connection_id>` and `SESSION#<session_id>`/`CONN#<connection_id>` items from DynamoDB.
- **`pair`:** `{ "action": "pair", "session_id": "...", "code": "...", "kiosk_id": "..." }` -> `{ "event": "session.paired", "session_id": "...", "kiosk_id": "..." }`.
- **`approve`:** `{ "action": "approve", "session_id": "...", "owner_id": "..." }` -> `{ "event": "session.approved", "session_id": "..." }`.
- **`key-relay`:** `{ "action": "key-relay", "session_id": "...", "wrapped_key_b64": "...", "nonce_hex": "..." }` -> relayed transiently in-memory to paired kiosk connection (NEVER written to DDB/S3).
- **`wipe-attestation`:** `{ "action": "wipe-attestation", "session_id": "...", "kiosk_id": "...", "wiped_bytes": 1024, "verified_zero": true, "sha256_hex": "..." }` -> marks session `WIPED` in DDB and pushes `{ "event": "wipe.attested", ... }` to owner.

---

### 5. DynamoDB Single-Table Schema (`ZeroTraceTable`)

- **Partition Key:** `pk` (String) | **Sort Key:** `sk` (String)
- **GSI1:** `GSI1PK` (String), `GSI1SK` (String)
- **TTL Attribute:** `ttl` (Number, Unix epoch seconds) | **Billing Mode:** `PAY_PER_REQUEST`

| Entity | `pk` | `sk` | `GSI1PK` | `GSI1SK` | Key Attributes |
|---|---|---|---|---|---|
| **Session** | `SESSION#<session_id>` | `META` | `CODE#<code>` | `SESSION#<session_id>` | `session_id`, `code`, `owner_id`, `doc_key`, `ephemeral_key`, `status`, `owner_approved`, `max_prints` (`1`), `print_count` (`0\|1`), `failed_attempts`, `max_attempts`, `expires_at`, `ttl` |
| **Code Lookup** | `CODE#<code>` | `SESSION` | — | — | `session_id`, `expires_at`, `ttl` |
| **WS Connection** | `CONN#<connection_id>` | `META` | — | — | `connection_id`, `session_id`, `role`, `user_id`, `ttl` |
| **Session↔Conn** | `SESSION#<session_id>` | `CONN#<connection_id>` | — | — | `connection_id`, `role`, `ttl` |

---

### 6. Cedar Authorization Model (Amazon Verified Permissions)

- **Namespace:** `ZeroTrace`
- **Action:** `ZeroTrace::Action::"PickupPrintJob"`
- **Resource:** `ZeroTrace::PrintSession` (`max_prints == 1`, `print_count < 1`, `owner_approved == true`, `failed_attempts < max_attempts`)
- **Context:** `{ now: Long }` (`context.now < resource.expires_at`)

---

## Verification Commands

```bash
# Rust core (mlock + AES-256-GCM + zeroize + printer allowlist)
cd rust-kiosk && cargo test

# Android crypto & presigned PUT client (requires Java 17)
cd android-vault && JAVA_HOME=/usr/lib/jvm/java-17-openjdk ./gradlew test --no-daemon

# Backend Lambda handlers
infra/.venv/bin/pytest -v backend/api_fn/tests backend/ws_router_fn/tests

# CDK synth (ap-south-1)
cd infra && PATH="$PWD/.venv/bin:$PATH" cdk synth --quiet

# Secret scan
gitleaks detect --source . --verbose
```
