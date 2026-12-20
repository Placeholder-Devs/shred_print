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

1. **Encrypt on the phone.** The app encrypts the document with a new AES-256-GCM key and uploads only the encrypted
   file to S3. The key stays on the phone. The app shows a pickup code.
2. **Pair at the shop.** The shopkeeper types the code into the kiosk app, which pairs with the phone and creates a
   one-time key of its own in locked memory.
3. **Approve on the phone.** The phone shows **Approve 1 Print** with the printer type, whether the customer is at
   the registered shop, and a 6-character match code. The kiosk shows the same code. If they differ, someone swapped
   a key in transit, and the customer taps Deny.
4. **Seal the key.** On approval the phone seals its key so that only this kiosk can open it, once, and wipes its own
   copy. AWS passes the sealed key along but cannot open it.
5. **Print from memory.** After a Cedar policy check, the kiosk downloads the encrypted file once and decrypts it in
   locked RAM. It sends exactly one copy straight to the printer. The document is never shown on screen and never
   written to disk.
6. **Wipe and shred.** The kiosk overwrites the document and keys with zeros, checks that the memory really is zero,
   and reports the wipe. Within seconds AWS deletes the cloud copy, revokes the print permission and issues a receipt
   signed with AWS KMS.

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

After every shred, AWS signs a receipt with a KMS key. The receipt keeps two kinds of facts apart:

- **Proven by AWS:** the cloud copy was deleted and the print permission was revoked, when, and why (printed, denied
  or timed out).
- **Reported by the kiosk:** the kiosk's own account of its memory: that it was wiped, how many bytes, and whether
  the key and document really stayed in locked RAM. AWS can't see inside the shop's PC, so this part is labelled as
  the kiosk's report, never as proof.

Anyone can check a receipt on the website, which verifies the signature right in the browser. A changed receipt shows
up as **Signature INVALID**. The exact format is in the [technical reference](docs/TECHNICAL_REFERENCE.md#7-certificate-of-destruction-split-receipt-kms-signed).

---

## Architecture

![Shred Print AWS architecture](docs/images/architecture.png)

Every AWS service in the stack and what it does. There is also a [detailed version with every arrow
labelled](docs/images/architecture-detailed.png).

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

## Try it

- **Website:** [main.d2qtfavwhps2oy.amplifyapp.com](https://main.d2qtfavwhps2oy.amplifyapp.com). Make an account,
  check a receipt, or register a shop on the map.
- **Customers:** install the [Android app](https://github.com/Placeholder-Devs/shred_print/releases/download/android-v1.0.0-p0/shred-print-vault.apk) (Android 8.0 or newer) and sign in with the same account.
- **Print shops:** download the [Windows kiosk](https://github.com/Placeholder-Devs/shred_print/releases/download/kiosk-v1.0.0-p0/shredprint-kiosk.exe) (Windows 10/11), sign in, and pick a network printer. The kiosk
  isn't code-signed yet, so if SmartScreen warns, click *More info → Run anyway*.

Both downloads are on [GitHub Releases](https://github.com/Placeholder-Devs/shred_print/releases) with checksums.

## Team

| Name | Role |
|---|---|
| Adhithya | Cloud and infrastructure: AWS CDK, shredder, receipts, hosting |
| Abenanthan P | Policy and web: Cedar pickup check, web portal |
| Abinav | Rust kiosk |
| Abishek S | Android app |

Built for Winter Hacks 2026.

---

## Going deeper

The [technical reference](docs/TECHNICAL_REFERENCE.md) has everything a developer needs: the live endpoints, a map of the code, the exact
encryption and key-sealing formats, every API route and WebSocket message, the database layout, the Cedar policy
model and the signed receipt format.
