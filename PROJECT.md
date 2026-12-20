# Shred Print

**Print a private document at any print shop, leave no copy behind, and get signed proof that it was destroyed.**

Built for Winter Hacks 2026. The code still uses the working name *ZeroTrace* (`ZeroTraceStack`,
`com.zerotrace.vault`, `zerotrace-core`).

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

## What Shred Print does instead

The customer reads out a one-time pickup code such as `ZT PFTNZJ`. The shop never receives a file, a phone number or
a name. One print works like this:

1. **Encrypt on the phone.** The Android app encrypts the document with a fresh AES-256-GCM key (`K_doc`) and uploads
   only the ciphertext to S3 through a presigned URL. The key stays on the phone. The app shows a pickup code.
2. **Pair at the shop.** The shopkeeper types the code into the Windows kiosk app. The kiosk pairs with the phone over
   a WebSocket, creates a one-time X25519 key pair in locked memory and sends only the public key, plus the printer's
   type.
3. **Approve on the phone.** The phone shows **Approve 1 Print** with the printer type, whether the phone is within
   200 m of the registered shop, and a 6-character match code. The kiosk shows the same code. If the codes differ,
   someone swapped the kiosk's key in transit, and the customer taps Deny.
4. **Seal the key.** On approval the phone wraps `K_doc` to the kiosk's public key (KWRAP-v1: X25519, HKDF-SHA256,
   AES-256-GCM, a 93-byte blob) and wipes its own copy. AWS relays the blob but cannot open it.
5. **Print from memory.** The kiosk passes a Cedar policy check, downloads the ciphertext once, then unwraps and
   decrypts it in locked RAM. It sends exactly one copy straight to the printer over IPP. The document is never
   shown on screen and never written to disk.
6. **Wipe and shred.** The kiosk overwrites the document and keys with `0x00`, reads the memory back to confirm, and
   reports the wipe to the phone. Within seconds AWS deletes the cloud copy, revokes the print permission and issues a
   receipt signed with AWS KMS.

If the customer denies, the cloud copy is shredded within seconds. If nobody prints, the code expires after 60
seconds and the copy is shredded 15 seconds later. A code never works twice.

## Who can see the document

| | Shop kiosk | AWS cloud | Customer's phone |
|---|---|---|---|
| Readable document | Only in locked memory while printing, then zeros | Never | Yes |
| Key that opens it | Only in locked memory for one print, then zeros | Never (relays a sealed copy) | Until approval, then wiped |
| Encrypted file | Downloaded once for this print | About a minute at most, then shredded | Created here |
| Phone number, name | Never | Sign-in email only | Yes |
| Number of copies | Exactly one, fixed | Allows one, then the code is dead | Approves one |

## Proof of deletion

After every shred, the backend signs a receipt with an AWS KMS key (ECDSA P-256, SHA-256). The receipt keeps two
kinds of facts apart:

- **`cloud_proven`**: what AWS did and can vouch for. The S3 copy was deleted, the print permission was revoked, when,
  why (`PRINTED`, `DENIED` or `TIMEOUT`) and how many objects were removed.
- **`edge_attested`**: what the kiosk reported about its own memory. That includes whether the key and document
  buffer were really locked in RAM and how many bytes were wiped. AWS cannot see inside the shop's PC, so this part is
  labelled as the kiosk's own report, and the kiosk reports `false` when locking fails.

Anyone can check a receipt on the web portal. The signature is verified in the browser with the public key from
`GET /v1/receipts/public-key`. A changed or unverifiable receipt is shown as **Signature INVALID** in red.

## How it is built

| Part | Folder | Stack | Job |
|---|---|---|---|
| Phone app | `android-vault/` | Kotlin, JCA, BouncyCastle | Encrypt, upload, approve or deny, wrap the key, show the receipt |
| Shop kiosk | `rust-kiosk/` | Rust, egui, Windows | Pair, decrypt in locked memory, print over IPP, wipe, attest |
| Backend | `backend/`, `infra/` | Python 3.12 Lambdas, AWS CDK | Sessions, presigned URLs, WebSocket relay, shredder, receipts |
| Access policy | `policies/` | Cedar on Amazon Verified Permissions | Decides every pickup |
| Web portal | `web-portal/` | Plain HTML, CSS, JS on Amplify | Check receipts, register a shop, download the kiosk and app |
| Test vectors | `docs/` | JSON | Byte-exact samples shared by the Rust, Kotlin, Python and JS tests |

AWS services, all in `ap-south-1` (Mumbai), all defined in CDK and pay-per-use:

- **Cognito** for customer, kiosk and shop sign-in. Every request is identified by the token's `sub`, never by an ID
  sent in the request body.
- **API Gateway** (HTTP and WebSocket) and **Lambda** for the API and the key relay, throttled at 20 requests/s.
- **S3** stores ciphertext only. Documents never pass through Lambda or API Gateway.
- **DynamoDB** holds sessions, pickup codes and connections in a single table with TTL.
- **Verified Permissions (Cedar)** permits a pickup only if the owner approved, nothing was printed yet, the code has
  not expired and the attempt limit is not reached. It fails closed: if the check cannot run, nobody prints.
- **Step Functions** runs one shred workflow per session, triggered from the DynamoDB stream. It waits for print, deny
  or timeout, then deletes the S3 copy and writes the proof. Re-runs are safe.
- **KMS** signs receipts. The API can read the public key, and only the shredder can sign.
- **Amazon Location Service** stores each shop's 200 m geofence. The phone downloads it and compares positions on the
  device, so its GPS never reaches AWS.
- **CloudWatch, SNS, SQS, EventBridge, X-Ray and CloudTrail** provide alarms, dead-letter queues, an hourly sweep for
  leftover files, tracing and an S3 audit log.
- **Amplify Hosting** serves the web portal.

## Security rules the code enforces

- No plaintext document or raw key is ever sent to, logged by or stored in AWS. Only ciphertext goes to S3, and only
  the sealed 93-byte key blob goes over the WebSocket.
- Single use is checked three times: by the Cedar policy, by an atomic DynamoDB conditional write (`print_count < 1`),
  and by the shredder deleting the file.
- The kiosk locks its memory (`VirtualLock` on Windows, `mlock` on Linux) and wipes with `zeroize`. It refuses
  print-to-PDF, XPS, OneNote, fax and file printers, and asks Windows to keep its window out of screen capture.
- Crypto formats are frozen and tested byte for byte across Rust, Kotlin, Python and JavaScript against the vectors in
  `docs/`.
- The web portal keeps sign-in tokens in memory only, renders server data as text only and runs under a strict
  Content-Security-Policy. It never uploads, downloads or prints a document.

## Honest limits

- **Paper can be photographed.** Once printed, a dishonest shopkeeper could photograph the page. Planned: an opt-in
  faint "for this purpose only" stamp for ID copies.
- **Some printers keep copies.** Office copiers with hard drives and USB printers that need spooling drivers can
  retain jobs. Today the kiosk detects the printer type and the phone warns before approval. Planned: a small
  Raspberry Pi bridge for driverless printing.
- **The kiosk's wipe is self-reported.** The receipt says so, and AWS only signs for what AWS did.
- **Shop locations are self-reported** when a shop registers. There is no admin approval yet.

## Status

- Live end to end on the shared AWS backend. The team's live checks (print, deny, timeout, reused code) passed 27 of 27.
- CI (`.github/workflows/ci.yml`) runs the Python, web portal, Rust (Windows, GUI) and Android tests on every pull
  request. All four pass on `main`.
- Downloads: the Android app from the portal, and the Windows kiosk from the GitHub release `kiosk-v1.0.0`.

For the full API and crypto contract, see [`README.md`](README.md). For team setup, see
[`TEAM_SETUP.md`](TEAM_SETUP.md).

## Team

| Name | Role |
|---|---|
| Adhithya | Cloud and infrastructure (AWS CDK, shredder, receipts, hosting) |
| Abenanthan P | Policy and web (Cedar pickup check, web portal) |
| Abinav | Rust kiosk |
| Abishek S | Android app |
