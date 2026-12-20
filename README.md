# Shred Print

**Print a private document at any print shop, leave no copy behind, and get signed proof that it was destroyed.**

[Website](https://main.d2qtfavwhps2oy.amplifyapp.com) · [Demo video](https://youtu.be/T-gUeYoaGgw) · [Android app](https://github.com/Placeholder-Devs/shred_print/releases/download/android-v1.0.0-p0/shred-print-vault.apk) · [Windows kiosk](https://github.com/Placeholder-Devs/shred_print/releases/download/kiosk-v1.0.0-p0/shredprint-kiosk.exe)

[![Watch the 3-minute demo](docs/images/video-thumbnail.jpg)](https://youtu.be/T-gUeYoaGgw)

Shred Print has three parts: an Android app that encrypts the document, a Windows kiosk app that prints it from
locked memory, and an AWS backend that coordinates the print without ever seeing the document or its key. The code
uses the working name *ZeroTrace* (`ZeroTraceStack`, `com.zerotrace.vault`, `zerotrace-core`).

---

## The problem

Most people in India print at a neighbourhood print or xerox shop. The usual way is to WhatsApp the PDF to the
shop's number. That means:

- A stranger gets your phone number, name and profile photo along with a one-page print.
- Bank statements, medical reports and ID cards open full-screen on a counter monitor facing the queue.
- Anyone at the counter can print as many copies as they like.
- Copies stay in the chat, the Downloads folder, the Recycle Bin and the print spooler. Nobody checks, and there is
  no way to prove the file was deleted.

Leaked Aadhaar, PAN and bank PDFs are a direct input to KYC fraud and targeted scam calls.

## How it works

The customer reads out a one-time pickup code such as `ZT PFTNZJ`. The shop never receives a file, a phone number or
a name. One print works like this:

1. **Encrypt on the phone.** The app encrypts the document with a fresh AES-256-GCM key (`K_doc`) and uploads only
   the ciphertext to S3 through a presigned URL. The key stays on the phone. The app shows a pickup code.
2. **Pair at the shop.** The shopkeeper types the code into the kiosk. The kiosk pairs with the phone over a
   WebSocket, creates a one-time X25519 key pair in locked memory and sends only the public key, plus the printer's
   type.
3. **Approve on the phone.** The phone shows **Approve 1 Print** with the printer type, whether the phone is within
   200 m of the registered shop, and a 6-character match code. The kiosk shows the same code. If the codes differ,
   someone swapped the kiosk's key in transit, and the customer taps Deny.
4. **Seal the key.** On approval the phone wraps `K_doc` to the kiosk's public key (KWRAP-v1: X25519, HKDF-SHA256,
   AES-256-GCM, a 93-byte blob) and wipes its own copy. AWS relays the blob but cannot open it.
5. **Print from memory.** The kiosk passes a Cedar policy check, downloads the ciphertext once, then unwraps and
   decrypts it in locked RAM. It sends exactly one copy straight to the printer over IPP. The document is never shown
   on screen and never written to disk.
6. **Wipe and shred.** The kiosk overwrites the document and keys with `0x00`, reads the memory back to confirm, and
   reports the wipe to the phone. Within seconds AWS deletes the cloud copy, revokes the print permission and issues a
   receipt signed with AWS KMS.

If the customer denies, the cloud copy is shredded within seconds. If nobody prints, the code expires after 60 seconds
and the copy is shredded 15 seconds later. A code never works twice.

## See it working

![Approving on the phone, the page coming out of a real printer, and the kiosk after the wipe](docs/images/demo-real.jpg)

From our demo: approving on the phone, the page coming out of a real printer, and the kiosk after the wipe.
The full run is in the [demo video](https://youtu.be/T-gUeYoaGgw).

<details>
<summary>App and kiosk screenshots</summary>
<br>
<table>
<tr>
<td align="center"><img src="web-portal/img/walkthrough/phone-code.webp" width="230" alt="Phone showing the pickup code"><br><sub>Pickup code</sub></td>
<td align="center"><img src="web-portal/img/walkthrough/phone-approve.webp" width="230" alt="Phone asking to approve one print"><br><sub>Approve 1 print</sub></td>
<td align="center"><img src="web-portal/img/walkthrough/phone-receipt.webp" width="230" alt="Phone showing the signed receipt"><br><sub>Receipt</sub></td>
</tr>
</table>
<table>
<tr>
<td align="center"><img src="web-portal/img/walkthrough/kiosk-printing.webp" width="400" alt="Kiosk printing from locked memory"><br><sub>Kiosk printing</sub></td>
<td align="center"><img src="web-portal/img/walkthrough/kiosk-wiped.webp" width="400" alt="Kiosk showing memory overwritten with zeros"><br><sub>Kiosk after the wipe</sub></td>
</tr>
</table>
</details>

## Who can see the document

| | Shop kiosk | AWS cloud | Customer's phone |
|---|---|---|---|
| Readable document | Only in locked memory while printing, then zeros | Never | Yes |
| Key that opens it | Only in locked memory for one print, then zeros | Never (relays a sealed copy) | Until approval, then wiped |
| Encrypted file | Downloaded once for this print | About a minute at most, then shredded | Created here |
| Phone number, name | Never | Sign-in email only | Yes |
| Number of copies | Exactly one, fixed | Allows one, then the code is dead | Approves one |

## Proof of deletion

After every shred, the backend signs a receipt with an AWS KMS key (ECDSA P-256, SHA-256). The receipt keeps two kinds
of facts apart:

- **`cloud_proven`**: what AWS did and can vouch for. The S3 copy was deleted, the print permission was revoked, when,
  why (`PRINTED`, `DENIED` or `TIMEOUT`) and how many objects were removed.
- **`edge_attested`**: what the kiosk reported about its own memory, including whether the key and document buffer
  were really locked in RAM and how many bytes were wiped. AWS cannot see inside the shop's PC, so this part is
  labelled as the kiosk's own report, and the kiosk reports `false` when locking fails.

The receipt can be checked on the web portal, which verifies the signature in the browser against the public key from
`GET /v1/receipts/public-key`. A changed or unverifiable receipt is shown as **Signature INVALID**. The exact format
and the verification steps are in [§7](#7-certificate-of-destruction-split-receipt-kms-signed).

---

## Architecture

![Shred Print AWS architecture](docs/images/architecture.png)

Every AWS service in the stack and what it does. There is also a [detailed version with every arrow
labelled](docs/images/architecture-detailed.png). The simplified flow:

```mermaid
flowchart LR
    phone["Android app"]
    kiosk["Windows kiosk"]
    printer["Printer"]
    portal["Web portal"]
    subgraph aws["AWS ap-south-1"]
        api["HTTP API + ApiFn"]
        ws["WebSocket API + WsRouterFn"]
        avp["Verified Permissions (Cedar)"]
        s3[("S3 ephemeral/ (ciphertext only)")]
        ddb[("DynamoDB")]
        sfn["Step Functions shredder"]
        kms["KMS"]
    end
    phone -- "encrypted upload (presigned URL)" --> s3
    phone -- "create, approve, deny" --> api
    phone <-- "pair, sealed key, wipe report" --> ws
    kiosk <-- "pair, sealed key, wipe report" --> ws
    kiosk -- "pickup" --> api
    api -- "IsAuthorized" --> avp
    kiosk -- "one download (presigned URL)" --> s3
    kiosk -- "IPP, copies=1" --> printer
    api --> ddb
    ws --> ddb
    ddb -- "stream" --> sfn
    sfn -- "delete" --> s3
    sfn -- "sign receipt" --> kms
    portal -- "receipts, shop registration" --> api
```

| Part | Folder | Stack | Main files |
|---|---|---|---|
| Phone app | `android-vault/` | Kotlin, JCA, BouncyCastle | `crypto/CryptoEnvelope.kt` (document encryption), `crypto/KeyWrap.kt` (KWRAP-v1, match code), `receipt/ReceiptVerifier.kt`, `net/GeoDistance.kt` (on-device geofence check) |
| Shop kiosk | `rust-kiosk/` | Rust, egui, Windows | `src/locked_mem.rs` (locked buffers), `src/kwrap.rs` (key unwrap), `src/wipe.rs` (zeroize and read-back), `src/ipp.rs` and `src/printer.rs` (printer checks, copies=1), `src/kiosk_flow.rs`, `src/gui/` |
| API | `backend/api_fn/` | Python 3.12 Lambda | `handler.py` (sessions, presign, atomic single-use pickup), `authz.py` (Cedar check), `receipts.py`, `kiosks.py`, `location.py` |
| Relay | `backend/ws_router_fn/` | Python 3.12 Lambda | `handler.py` (pairing, key relay, wipe attestation) |
| Shredder | `backend/shredder_fn/` | Python 3.12 Lambda, Step Functions | `trigger.py`, `handler.py` (delete and sweep), `receipt.py` (KMS-signed receipt) |
| Infrastructure | `infra/` | AWS CDK (Python) | `zerotrace_stack.py`, `constructs/auth_avp.py` |
| Access policy | `policies/` | Cedar | `pickup_policy.cedar`, `schema.cedarschema.json` |
| Web portal | `web-portal/` | HTML, CSS, JS on Amplify | `js/verify.js` (receipt signature check), `js/auth.js`, `js/shop.js` |
| Test vectors | `docs/` | JSON | `test_vector.json`, `kwrap_test_vector.json`, `receipt_test_vector.json`, `sas_test_vector.json` |

### AWS services

All in `ap-south-1` (Mumbai), all defined in CDK, all pay-per-use.

- **Cognito** for customer, kiosk and shop sign-in. Every request is identified by the token's `sub`, never by an ID
  sent in the request body.
- **API Gateway** (HTTP and WebSocket) and **Lambda** for the API and the key relay, throttled at 20 requests/s.
- **S3** stores ciphertext only. Documents never pass through Lambda or API Gateway.
- **DynamoDB** holds sessions, pickup codes and connections in a single table with TTL.
- **Verified Permissions (Cedar)** permits a pickup only if the owner approved, nothing was printed yet, the code has
  not expired and the attempt limit is not reached. It fails closed: if the check cannot run, nobody prints.
- **Step Functions** runs one shred workflow per session, started from the DynamoDB stream. It waits for print, deny
  or timeout, then deletes the S3 copy and records the proof. Re-runs are safe.
- **KMS** signs receipts. The API can only read the public key; only the shredder can sign.
- **Amazon Location Service** stores each shop's 200 m geofence. The phone downloads it and compares positions on the
  device, so its GPS never reaches AWS.
- **CloudWatch, SNS, SQS, EventBridge, X-Ray and CloudTrail** provide alarms, dead-letter queues, an hourly sweep for
  leftover files, tracing and an S3 audit log.
- **Amplify Hosting** serves the web portal.

## Security design

- No plaintext document or raw key is ever sent to, logged by or stored in AWS. Only ciphertext goes to S3, and only
  the sealed 93-byte key blob goes over the WebSocket.
- Single use is enforced three times: by the Cedar policy, by an atomic DynamoDB conditional write
  (`print_count < max_prints`), and by the shredder deleting the file.
- A 6-character match code (SAS-v1), computed on both devices from the session and the kiosk's public key, lets the
  customer detect a swapped key before approving.
- The kiosk locks its memory (`VirtualLock` on Windows, `mlock` on Linux) and wipes with `zeroize`, then reads the
  memory back. It refuses print-to-PDF, XPS, OneNote, fax, file and loopback printers, and asks Windows to keep its
  window out of screen capture.
- The kiosk reports `key_pinned` and `buffer_pinned` as they really are; they are never hard-coded to `true`.
- Crypto formats are frozen and tested byte for byte across Rust, Kotlin, Python and JavaScript against the vectors in
  `docs/`.
- The web portal keeps sign-in tokens in memory only, renders server data as text only, runs under a strict
  Content-Security-Policy, and never uploads, downloads or prints a document.

## Known limits

- **Paper can be photographed.** Once printed, a dishonest shopkeeper could photograph the page. Planned: an opt-in
  faint "for this purpose only" stamp for ID copies.
- **Some printers keep copies.** Office copiers with hard drives and USB printers that need spooling drivers can
  retain jobs. The kiosk detects the printer type and the phone warns before approval. Planned: a small Raspberry Pi
  bridge for driverless printing.
- **The kiosk's wipe is self-reported.** The receipt says so, and AWS only signs for what AWS did.
- **Shop locations are self-reported** when a shop registers. There is no admin approval yet.

---

## Live deployment

The backend runs as the CloudFormation stack `ShredPrintStack` in `ap-south-1`. These values are public (URLs and a
public app client ID), not secrets:

| Name | Value |
|---|---|
| HTTP API | `https://qgr8maghtj.execute-api.ap-south-1.amazonaws.com` |
| WebSocket API | `wss://dzk34qiod2.execute-api.ap-south-1.amazonaws.com/prod` |
| Cognito user pool | `ap-south-1_VYLpCYh4F` |
| Cognito app client | `6n7nmdq66a8s62qfol0pmaf7q5` (public client, `USER_PASSWORD_AUTH` and SRP) |
| Health check | `GET /health` → `{"status": "ok", "service": "zerotrace-api"}` |

Downloads: the [Android app](https://github.com/Placeholder-Devs/shred_print/releases/download/android-v1.0.0-p0/shred-print-vault.apk) (Android 8.0 or newer) and the [Windows kiosk](https://github.com/Placeholder-Devs/shred_print/releases/download/kiosk-v1.0.0-p0/shredprint-kiosk.exe) (Windows 10/11), both on
[GitHub Releases](https://github.com/Placeholder-Devs/shred_print/releases) with checksums. The kiosk isn't code-signed yet, so if SmartScreen warns, click
*More info → Run anyway*.

## Team

| Name | Role |
|---|---|
| Adhithya | Cloud and infrastructure: AWS CDK, shredder, receipts, hosting |
| Abenanthan P | Policy and web: Cedar pickup check, web portal |
| Abinav | Rust kiosk |
| Abishek S | Android app |

Built for Winter Hacks 2026.

---

# Technical reference

The sections below are the exact contract shared by the phone app, the kiosk and the backend. Section numbers (§1 to
§8) are referenced from comments in the code.

## API and crypto contract (`1.1.0`)

> `1.1.0` aligns with the Flash Paper delta spec: zipped Lambdas, Phone-Only Vault by
> default, KWRAP-v1 zero-knowledge key relay, server-assigned ephemeral keys,
> role-checked WebSocket routes, and the split destruction receipt schema.

**Target Region:** `ap-south-1` (Mumbai)

### 1. Binary Envelope Specification (Byte-Exact)

Every encrypted document (`.zt`) stored in S3 `ephemeral/` (or the optional `vault/`) MUST conform to this exact binary layout:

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

### 1b. KWRAP-v1 Zero-Knowledge Key Wrap (`K_doc` → kiosk)

AWS never sees `K_doc` in the clear. The kiosk generates an **ephemeral X25519 keypair in locked RAM** and sends `pk_kiosk` over the WebSocket; the phone wraps `K_doc` to it:

```text
shared  = X25519(sender_esk, pk_kiosk)              # all-zero output MUST be rejected
salt    = sender_epk || pk_kiosk                     # 64 bytes
K_wrap  = HKDF-SHA256(ikm=shared, salt, info="flashpaper/kwrap/v1", L=32)
ct||tag = AES-256-GCM(K_wrap, nonce(12B random), K_doc(32B), aad=session_id UTF-8)

blob    = 0x01 || sender_epk (32) || nonce (12) || ct (32) || tag (16)     # 93 bytes
wire    = wrapped_key_b64 = base64(blob)   (standard alphabet, padded)
```

- A **fresh** `sender_esk` and nonce are generated for every wrap.
- `session_id` as AAD stops a wrapped key from being replayed into another session.
- Reference vector `docs/kwrap_test_vector.json` (generated by `scripts/gen_kwrap_vector.py` with Python `cryptography`; its X25519 keys are the RFC 7748 §6.1 test keys). Rust and Android tests assert byte-exact parity, and its `k_doc` is the Day-1 `test_vector.json` key so tests chain unwrap → decrypt.
- Rust: `KioskKeypair::generate()`, `public_key_b64()`, `unwrap_k_doc_b64()`, `key_pinned()`, `wipe_secret()`. Android: `KeyWrap.wrapToBase64(pk_kiosk_b64, kDoc, sessionId)`.

---

### 2. Authentication & Dev-Auth Fallback Header

- **Primary Auth:** Cognito User Pool JWT via `Authorization: Bearer <jwt>`.
- **Dev Fallback Header:** When Lambda env var `ALLOW_DEV_AUTH=true` is set, endpoints accept `X-ZeroTrace-Dev-Auth: <user_id>` (non-empty string) to identify the caller. When `ALLOW_DEV_AUTH` is unset or `false`, `X-ZeroTrace-Dev-Auth` is ignored and missing/invalid JWT returns `401 Unauthorized` / `403 Forbidden`.
- **Caller identity = Cognito `sub`.** With `-c allow_dev_auth=false` the stack attaches an API Gateway Cognito JWT authorizer to every route except `/health`; `ApiFn` reads `sub` from the verified claims. Clients MUST send `owner_id` / `user_id` = their `sub` (the Android app decodes it from the ID token), not the username.

---

### 3. HTTP API Routes (API Gateway HTTP API v2 -> `ApiFn`)

All JSON request/response bodies use `Content-Type: application/json`. Stage throttling is configured at `rate_limit = 20 req/s`, `burst_limit = 40`.

#### `POST /v1/presign/vault` — `[OPTIONAL]`, disabled by default
Only routed when deployed with `-c enableCloudVault=true` (otherwise `404 cloud_vault_disabled`). Generates a presigned S3 PUT or GET URL scoped strictly to `vault/<user_id>/<doc_id>.zt`.
- **Request:** `{ "user_id": "user-123", "doc_id": "doc-abc", "operation": "PUT", "content_type": "application/octet-stream" }`
- **Response (`200 OK`):** `{ "url": "https://...", "key": "vault/user-123/doc-abc.zt", "operation": "PUT", "expires_in": 300 }`

#### `POST /v1/presign/ephemeral`
**Owner-only presigned PUT** for the session's ciphertext at `ephemeral/<session_id>/<job_id>.zt`. The server records that key on the session (clients never choose it).
- **Request:** `{ "session_id": "<from POST /v1/sessions>", "job_id": "job-456", "operation": "PUT", "content_type": "application/octet-stream" }`
- **Response (`200 OK`):** `{ "url": "https://...", "key": "ephemeral/<session_id>/job-456.zt", "operation": "PUT", "expires_in": 120 }`
- `expires_in` is at most `120` and never longer than the session's remaining TTL (`expires_at - now`), so an upload cannot land after the shredder has run.
- **Errors:** `403 use_pickup` for `operation: "GET"` (downloads only via single-use pickup); `403` if caller is not the session owner; `404` unknown session; `410` once the session is no longer `PENDING`.

#### `POST /v1/sessions`
Creates a single-use (`max_prints = 1`) print-pass session with TTL. Print flow: **create session → presign ephemeral PUT → upload ciphertext → show code**.
- **Request:** `{ "owner_id": "<caller sub>", "ttl_seconds": 60, "max_attempts": 5 }` — `ttl_seconds` optional (default = CDK context `printTtlSec`, 60); `doc_key` optional (`vault/` only); sending `ephemeral_key` returns `400`.
- **Response (`201 Created`):** `{ "session_id": "...", "code": "ZT9K2M4P", "status": "PENDING", "max_prints": 1, "remaining_prints": 1, "expires_at": 1797500300 }`

#### `POST /v1/sessions/{session_id}/approve`
Owner approves the print pass.
- **Request:** `{ "owner_id": "<caller sub>" }` — optional `ephemeral_key` must be under `ephemeral/<session_id>/` (else `400`).
- **Response (`200 OK`):** `{ "session_id": "...", "status": "APPROVED", "owner_approved": true }`
- **Errors:** `403` if caller != `owner_id`; `410` if expired or already consumed/denied.

#### `POST /v1/sessions/{session_id}/deny`
Owner denies the print pass.
- **Request:** `{ "owner_id": "user-123" }`
- **Response (`200 OK`):** `{ "session_id": "...", "status": "DENIED", "owner_approved": false }`

#### `POST /v1/sessions/pickup`
Kiosk submits the short release `code` to obtain a one-time presigned GET URL for the ephemeral ciphertext.
- **Request:** `{ "code": "ZT9K2M4P", "kiosk_id": "kiosk-01" }` — `kiosk_id` is optional and defaults to the caller; if sent it MUST equal the authenticated caller (`sub`), else `403 wrong_identity`.
- **Response (`200 OK`):** `{ "session_id": "...", "ephemeral_key": "ephemeral/sess-123/job-456.zt", "ephemeral_get_url": "https://...", "expires_in": 60 }`
- **Error Semantics (Strict):**
  - `403 Forbidden`: Policy deny (`owner_approved != true`, wrong identity — including a `kiosk_id` other than the kiosk paired over the WebSocket — or attempt lockout reached `failed_attempts >= max_attempts`).
  - `410 Gone`: Code/session already consumed (`print_count >= max_prints` where `max_prints == 1`), session `DENIED`, or TTL expired (`now >= expires_at`).
  - `404 Not Found`: Unknown code.
  - `429 Too Many Requests`: API Gateway edge throttling or lockout backoff.

#### `GET /v1/sessions/{session_id}/receipt`
**Owner-only** KMS-signed split Certificate of Destruction (§7), available once the shredder has run (§4b).
- **Response (`200 OK`):** the receipt JSON from §7.
- **Errors:** `409 receipt_not_ready` while the session is not shredded yet (retry every 2 s; a print or deny is shredded within seconds, a timeout `expires_at` + 15 s); `403 forbidden` if the caller is not the session owner; `404 not_found` unknown session; `400 invalid_session_id`.
- The receipt is kept 7 days after the shred.

#### `GET /v1/receipts/public-key`
The receipt-signing public key, for verifying `signature_b64`. Any signed-in caller.
- **Response (`200 OK`):** `{ "kms_key_id": "arn:aws:kms:ap-south-1:…", "signing_algorithm": "ECDSA_SHA_256", "public_key_spki_b64": "<base64 DER SubjectPublicKeyInfo, P-256>" }`
- **Errors:** `503 receipts_unavailable` if the stack has no signing key configured.

#### `GET /v1/sessions/{session_id}/geofence`
**Owner-only.** Returns the public circle of the shop **paired** to this session, so the phone checks the distance **on the device** (§4c). The phone's GPS is never sent to AWS. Information only: it never blocks Approve or Deny.
- **Response (`200 OK`):** `{ "status": "FOUND", "kiosk_id": "<sub>", "lat": 12.9756, "lng": 77.6050, "radius_m": 200, "location_source": "SELF_REPORTED" }`, or `{ "status": "UNVERIFIED" }` when no kiosk is paired yet, the kiosk isn't registered, or Location Service is unavailable.
- **Errors:** `400 invalid_session_id`; `403 forbidden` (not the owner); `404 not_found`; `410 session_gone`. Clients show any error as **Location Unverified**.
- The Android app (since `android-v1.0.0-p0`) uses this route. There is no per-kiosk lookup route: the handler has one, but it isn't exposed through API Gateway.

#### `POST /v1/sessions/{session_id}/location` (legacy)
**Deprecated:** kept for older app builds; new clients use `GET .../geofence` above. **Owner-only** location check for the **Approve 1 Print** modal (§4c). Information only: it never blocks Approve or Deny.
- **Request:** `{ "lat": 12.9756, "lng": 77.6050 }` (the phone's GPS fix; numbers, `lat` −90..90, `lng` −180..180).
- **Response (`200 OK`):** `{ "status": "VERIFIED" | "TOO_FAR" | "UNVERIFIED", "distance_m": 140 }`. `VERIFIED` = within the paired kiosk's radius (200 m); `TOO_FAR` = outside it; `UNVERIFIED` (no `distance_m`) = no kiosk paired yet, kiosk not registered, or Location Service unavailable.
- **Errors:** `400 invalid_location` / `invalid_session_id`; `403 forbidden` (not the owner); `404 not_found`; `410 session_gone` (expired, denied or consumed). Clients show any error as **Location Unverified**.
- The coordinates are compared once and then dropped: never logged, stored or returned.

#### `GET /v1/kiosks/me` and `POST /v1/kiosks/me` (shop self-registration)
A shopkeeper registers **their own** kiosk on the web portal (`#/shop`). The kiosk ID is **always the caller's token `sub`**: the kiosk app signs in with the same account, so its pickups are matched to this shop (§4c).
- **`POST` request:** `{ "shop_name": "Test Print Shop", "address": "12 MG Road, Bengaluru", "lat": 12.9756, "lng": 77.6050 }`. `shop_name` 1–80 and `address` 1–200 characters (whitespace collapsed, no control characters); `lat` −90..90, `lng` −180..180 (numbers). A body `kiosk_id` other than the caller's `sub` → `403 wrong_identity`. Calling it again updates the shop and moves its geofence.
- **Response (`200 OK`, both methods):** `{ "registered": true, "kiosk_id": "<sub>", "shop_name", "address", "lat", "lng", "radius_m": 200, "location_source": "SELF_REPORTED", "registered_at", "updated_at" }`. `GET` before registering: `{ "registered": false, "kiosk_id": "<sub>", "radius_m": 200 }`.
- **Errors:** `400 invalid_shop_name` / `invalid_address` / `invalid_location`; `401` not signed in; `503 location_unavailable` (nothing was saved, retry).
- The location is **self-reported by the shop** (no admin approval yet): clients label it that way. Only shop details are stored, no owner phone or ID; nothing is logged but the fact that a shop registered.

#### `GET /health`
Returns `200 OK` `{ "status": "ok", "service": "zerotrace-api" }`.

Browser calls (web portal): the HTTP API answers CORS preflights for the hosted portal's Amplify URL (stack output `WebPortalUrl`) plus the origins in CDK context `portalOrigins` (§8); headers `Authorization`, `Content-Type`; methods `GET`, `POST`.

Web portal hosting: every `cdk deploy` publishes `web-portal/` to Amplify Hosting (no Git connection). The hosted site gets a `config.js` generated from live stack values with `USE_FAKE_DATA: false`; `web-portal/config.js` in the repo stays the copy for local runs.

---

### 4. WebSocket API Routes & Payloads (`WsRouterFn`)

Route selection expression: `$request.body.action`. A connection's **role and session come from the server-side `CONN#` item**, never from message bodies. Key material is relayed in memory only and is **never written to DynamoDB or S3**.

**Flow:** kiosk `pair` (code) → kiosk `kiosk-pubkey` → owner sees printer tier, taps Approve (HTTP approve) → owner `key-relay` (KWRAP-v1 blob) → kiosk `POST /v1/sessions/pickup` → download, unwrap, decrypt, print → kiosk `wipe-attestation`.

- **`$connect`:**
  - **Cognito mode (default, `allow_dev_auth=false`):** every connection MUST pass `&token=<Cognito ACCESS token>` (not the ID token). `WsRouterFn` pins the issuer (this stack's user pool) and `client_id`, verifies the token with Cognito `GetUser`, and the identity is the token's `sub`. Missing/invalid token → `401`; an optional `user_id` that differs from `sub` → `403`.
  - Owner: `?session_id=<id>&role=owner&token=<access token>` — identity must equal the session owner, else `403`.
  - Kiosk: `?role=kiosk&token=<access token>` — kiosks are Cognito users; `kiosk_id` = the kiosk's `sub`. Joins a session only via `pair`.
  - Dev mode only (`allow_dev_auth=true`): `token` is not required and `&user_id=<id>` is self-asserted.
- **`$disconnect`:** removes connection items; a disconnected paired kiosk frees the session for re-pairing.
- **`pair`** (kiosk only, pairs as itself — a `kiosk_id` other than the connection's identity → `403 wrong_identity`): `{ "action": "pair", "code": "ZT9K2M4P", "kiosk_id": "kiosk-01" }` → pushes `{ "event": "session.paired", "session_id": "...", "kiosk_id": "..." }` to owner and kiosk. First kiosk wins (`409 already_paired`); `404` unknown code; `410` expired/denied/consumed.
- **`kiosk-pubkey`** (paired kiosk only): `{ "action": "kiosk-pubkey", "pk_kiosk_b64": "<32B base64>", "printer_class": "Direct RAM-Only IPP" | "Driver-Spooler Mode" | "Commercial Copier / MFP" | "Unknown", "printer_name": "HP M404", "printer_tls_mode": "ipps_pinned" | "ipps_unpinned" | "ipp_plaintext" }` → owner receives `{ "event": "kiosk.pubkey", ... }` for the **Approve 1 Print** modal. `printer_tls_mode` is optional (the kiosk-to-printer link: encrypted with a pinned certificate, encrypted but unpinned, or plaintext); any other value → `400 invalid_printer_tls_mode`; it's forwarded to the owner only when present.
  - **Key check (SAS-v1):** the kiosk's Waiting screen and the phone's Approve dialog both show a 6-character code derived from `session_id` and `pk_kiosk`, so the owner can confirm the backend didn't swap the kiosk key. Computed on each device; the backend is not involved. Exact derivation and test vector: `docs/sas_test_vector.json`.
- **`approve`** (owner only): `{ "action": "approve" }` → kiosk receives `{ "event": "session.approved", "session_id": "..." }`.
- **`key-relay`** (owner only, session must be `APPROVED`/`CONSUMED`): `{ "action": "key-relay", "wrapped_key_b64": "<KWRAP-v1 93B blob>" }` → only the paired kiosk receives `{ "event": "key.relayed", "session_id": "...", "wrapped_key_b64": "..." }`. Non-KWRAP-v1 payloads → `400`; before approval → `409`.
- **`wipe-attestation`** (paired kiosk only): `{ "action": "wipe-attestation", "wiped_bytes": 1024, "verified_zero": true, "key_pinned": true, "buffer_pinned": false, "sha256_hex": "..." }` → session `WIPED` with an `edge_attested` map; owner receives `{ "event": "wipe.attested", ... }`. `sha256_hex` is relayed to the owner but **not stored** (AWS cannot later confirm which document was printed). Denied/pending sessions → `409`.

---

### 4b. Shredder (Step Functions + `ShredderFn`)

One Standard Step Functions execution per session (execution name = `session_id`), started from the table's DynamoDB Stream when the session is created (`ShredTriggerFn`). ApiFn and WsRouterFn don't call it; it reacts to their status writes.

| Trigger | When the S3 copy is deleted | Final `status` | `cloud_proven.shred_reason` |
|---|---|---|---|
| Kiosk `wipe-attestation` | within seconds | `WIPED` | `PRINTED` |
| Owner `POST /v1/sessions/{id}/deny` | within seconds | `DENIED` | `DENIED` |
| Nobody prints or denies | `expires_at` + 15 s (`SHRED_GRACE_SEC`) | `EXPIRED` | `TIMEOUT` |

- The shred deletes every object under `ephemeral/<session_id>/`, checks the prefix is empty, then writes `cloud_proven = { s3_deleted, cedar_revoked, deleted_at, shred_reason, objects_deleted }` on the session item. It is idempotent: a re-run keeps the first `cloud_proven` (`if_not_exists`).
- `EXPIRED` is a new session status: a `PENDING` or `APPROVED` session that timed out. Pickup, pair, approve and presign treat it like an expired session (`410`).
- `shred_task_token` is the Step Functions task token, stored on the session while the workflow waits and removed after the shred. It is not a secret key, but clients never need it.
- After writing `cloud_proven`, `ShredderFn` builds the split receipt (§7), signs it with the stack's KMS key and stores it as `receipt` on the session item, then moves the item's `ttl` to 7 days after the shred so the owner can still fetch it. It is signed once: a re-run never re-signs or replaces it. If KMS fails, the task fails and Step Functions retries the (idempotent) shred.
- The `vault/` lane is never touched by the shredder (its IAM is limited to `ephemeral/*`).

---

### 4c. Location check (Amazon Location Service)

- Each kiosk is registered as a **circular geofence** in the stack's geofence collection (`GeofenceCollectionName` output): ID = the kiosk's Cognito `sub`, centre = the print shop, radius 200 m. Normally the shop registers itself on the portal (`POST /v1/kiosks/me`, §3); `scripts/register_kiosk_location.py` remains as an owner-only fallback.
- **Portal map:** Amazon Location Maps (MapLibre GL JS 6, copied into `web-portal/vendor/`, no CDN). Its API key (`PortalMapKey`) allows only `geo-maps:GetTile` and only from the hosted portal and `http://localhost:8080`; the key value is read at deploy time into the hosted `config.js` and never appears in the CloudFormation template.
- `GET /v1/sessions/{id}/geofence` returns the geofence of the kiosk **paired** to the session (`paired_kiosk_id`); the phone compares its own position with it on the device (great-circle distance), so its GPS never leaves the phone. The legacy `POST /v1/sessions/{id}/location` does the same comparison server-side for older app builds. `ApiFn` may only `geo:GetGeofence` and `geo:PutGeofence`, on this collection only.
- No kiosk paired yet → `UNVERIFIED`, so the phone should check after `session.paired` / `kiosk.pubkey`.

### 4d. Monitoring

- **Dead-letter queues (SQS):** stream records the shred trigger gave up on, shred workflows that ended `FAILED` / `TIMED_OUT` / `ABORTED` (EventBridge rule), and undeliverable sweep runs.
- **Hourly sweep (EventBridge → `ShredderFn` `{"action": "sweep"}`, no retries, DLQ):** deletes `ephemeral/<id>/` objects whose session item is gone or that expired more than 15 min ago. It never writes `cloud_proven` or a receipt, and never touches `vault/`.
- **Alarms → SNS `AlertsTopic`:** any DLQ message, any Lambda error, any failed workflow. **Dashboard** (`DashboardUrl` output): sessions shredded by reason, wipe-to-shred seconds, Cedar denies, workflows, Lambda errors, DLQ depth, orphans swept. Custom metrics are CloudWatch EMF log lines with counts only (no IDs).
- **X-Ray** tracing on every Lambda and the shred workflow.
- **CloudTrail S3 data events** (`EphemeralDataEventsTrail`): every upload, download and delete under `ephemeral/` is logged by AWS itself to `AuditTrailBucketName` (30-day expiry, log file validation on, no management events). For later audit only: CloudTrail delivers 5–15 minutes late, so the live demo proves deletion with S3 `NoSuchKey`, the Step Functions graph, the KMS receipt and CloudWatch.

---

### 5. DynamoDB Single-Table Schema (`ZeroTraceTable`)

- **Partition Key:** `pk` (String) | **Sort Key:** `sk` (String)
- **GSI1:** `GSI1PK` (String), `GSI1SK` (String)
- **TTL Attribute:** `ttl` (Number, Unix epoch seconds) | **Billing Mode:** `PAY_PER_REQUEST`

| Entity | `pk` | `sk` | `GSI1PK` | `GSI1SK` | Key Attributes |
|---|---|---|---|---|---|
| **Session** | `SESSION#<session_id>` | `META` | `CODE#<code>` | `SESSION#<session_id>` | `session_id`, `code`, `owner_id`, `doc_key`, `ephemeral_key`, `status`, `owner_approved`, `max_prints` (`1`), `print_count` (`0\|1`), `failed_attempts`, `max_attempts`, `expires_at`, `ttl`, `paired_connection_id`, `paired_kiosk_id`, `edge_attested`, `cloud_proven`, `shred_task_token`, `receipt` |
| **Code Lookup** | `CODE#<code>` | `SESSION` | — | — | `session_id`, `expires_at`, `ttl` |
| **WS Connection** | `CONN#<connection_id>` | `META` | — | — | `connection_id`, `session_id`, `role`, `user_id`, `ttl` |
| **Session↔Conn** | `SESSION#<session_id>` | `CONN#<connection_id>` | — | — | `connection_id`, `role`, `ttl` |
| **Shop (kiosk profile)** | `KIOSK#<kiosk sub>` | `PROFILE` | — | — | `kiosk_id`, `shop_name`, `address`, `lat`, `lng`, `radius_m`, `location_source` (`SELF_REPORTED`), `registered_at`, `updated_at` (no `ttl`) |

---

### 6. Cedar Authorization Model (Amazon Verified Permissions)

- **Namespace:** `ZeroTrace`
- **Action:** `ZeroTrace::Action::"PickupPrintJob"`
- **Resource:** `ZeroTrace::PrintSession` (`max_prints == 1`, `print_count < 1`, `owner_approved == true`, `failed_attempts < max_attempts`)
- **Context:** `{ now: Long }` (`context.now < resource.expires_at`)

---

### 7. Certificate of Destruction (split receipt, KMS-signed)

KMS can only vouch for what AWS itself did. The receipt therefore never claims cloud proof of what happened in an untrusted shop PC's RAM:

```json
{
  "receipt_version": "1",
  "session_id": "…",
  "cloud_proven": {
    "s3_deleted": true,
    "cedar_revoked": true,
    "deleted_at": 1797500123,
    "shred_reason": "PRINTED",
    "objects_deleted": 1
  },
  "edge_attested": {
    "kiosk_id": "kiosk-01",
    "kiosk_wipe_reported": true,
    "key_pinned": true,
    "buffer_pinned": false,
    "wiped_bytes": 1024,
    "attested_at": 1797500120
  },
  "kms_key_id": "arn:aws:kms:ap-south-1:…",
  "signing_algorithm": "ECDSA_SHA_256",
  "signature_b64": "…"
}
```

- `cloud_proven` = what AWS did (copied from the session, §4b). `shred_reason` is `PRINTED`, `DENIED` or `TIMEOUT`.
- `edge_attested` = what the kiosk reported in `wipe-attestation`, copied exactly; AWS cannot verify it. It is `null` when nothing was printed (`DENIED`, `TIMEOUT`).
- Every value is an ASCII string, an integer, a boolean or `null` (no decimals). Times are Unix seconds.
- Signed by an asymmetric KMS key (`ECC_NIST_P256`, `ECDSA_SHA_256`, message type `RAW`). Only `ShredderFn` may sign; `ApiFn` may only read the public key.

**Verifying `signature_b64`:**
1. Remove `signature_b64`; serialize the rest as canonical JSON: keys sorted at every level, no whitespace (separators `,` and `:`), UTF-8. Python: `json.dumps(r, sort_keys=True, separators=(",", ":")).encode()`. Build it yourself in other languages: libraries keep their own key order.
2. Verify ECDSA P-256 / SHA-256 over those bytes with `public_key_spki_b64` from `GET /v1/receipts/public-key`. `signature_b64` is base64 of a **DER** signature.
   - Android/JCA: `KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))`, `Signature.getInstance("SHA256withECDSA")` (accepts DER).
   - Browser WebCrypto: `importKey("spki", …, {name: "ECDSA", namedCurve: "P-256"})`, `verify({name: "ECDSA", hash: "SHA-256"})`. WebCrypto expects raw `r || s` (64 bytes): convert DER to raw first (drop a leading `0x00` from `r`/`s`, left-pad each to 32 bytes).

**Test vector:** `docs/receipt_test_vector.json` is a sample receipt signed with a throwaway **test** key (not the live key), with its `public_key_spki_b64` and the exact `canonical_json` bytes. Client tests should verify it.

---

### 8. CDK Context Flags

| Flag | Default | Effect |
|---|---|---|
| `allow_dev_auth` | `false` (in `cdk.json`) | `false` attaches the Cognito JWT authorizer to HTTP routes, requires a verified Cognito access token on WebSocket `$connect`, and ignores `X-ZeroTrace-Dev-Auth`. Pass `-c allow_dev_auth=true` only for local/dev stacks. |
| `printTtlSec` | `60` | Default print-session TTL (`DEFAULT_PRINT_TTL_SEC`). |
| `enableCloudVault` | `false` | `true` routes `POST /v1/presign/vault` (`[OPTIONAL]` cloud backup). |
| `portalOrigins` | `http://localhost:8080` | Comma-separated browser origins allowed by CORS on the HTTP API, on top of the hosted portal URL (always allowed). |
| `kioskDownloadUrl` | *(empty)* | `https://` link the hosted portal's kiosk page offers as the download. Empty = "Download coming soon". |
| `alarmEmail` | *(unset)* | Email subscribed to the alerts topic (also read from env `SHREDPRINT_ALARM_EMAIL`). Never commit an address. Unset = no subscriber, so pass it on every deploy that should keep it. |

No `reserved_concurrent_executions` or provisioned concurrency anywhere (fresh accounts cap regional concurrency at 10).

---

## Zero-knowledge gate: kiosk and phone crypto without AWS

```bash
# Terminal 1 — kiosk: prints PK_KIOSK_B64, then waits for the wrapped key on stdin
cd rust-kiosk && cargo run -q -- gate --input /tmp/zt_gate.zt --session-id gate-session \
  --expect-sha256 $(sha256sum ../android-vault/app/src/test/resources/sample.pdf | cut -d' ' -f1)

# Terminal 2 — phone crypto: encrypts sample.pdf, wraps K_doc to the kiosk key
cd android-vault && ZT_GATE_PK_KIOSK_B64=<PK_KIOSK_B64 from terminal 1> \
  ./gradlew :app:testDebugUnitTest --tests '*KeyWrapTest.writesLiveGate*' --rerun
cat /tmp/zt_gate.wrapped.b64   # paste this line into terminal 1

# Terminal 1 then prints DECRYPTED_SHA256=<match>, KEY_PINNED/KDOC_PINNED/BUFFER_PINNED, WIPE_VERIFIED=0x00
```
