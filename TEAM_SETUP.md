# Shred Print — Team Setup (read this first)

> **For teammates:** after `git pull`, give this whole file to your AI coding assistant and say:
> *"Read TEAM_SETUP.md, remember the values and rules in it for this project, and set up my part."*
>
> **For AI assistants:** this file is the team's shared setup. Store the values in §2 and the rules in §1 as
> project facts. Where this file and older docs disagree, this file is newer (written 2026-12-18, hackathon Day 2).

---

## 1. Rules

- The project is called **Shred Print**. The code still says "ZeroTrace" (`ZeroTraceStack` class,
  `com.zerotrace.vault`, `zerotrace-core`, `X-ZeroTrace-Dev-Auth`). **Do not rename** those on your own: renames
  are a team decision. Use "Shred Print" / `shredprint` for anything new.
- **Never deploy to the shared team backend** (§2, `-c stage=shared`). Only its owner deploys it, from `main`.
  Want an infra change? Test it in **your own personal stack** (§6), then open a PR.
- Never commit secrets, AWS keys, passwords, tokens, `.env`, `outputs.json`, or real personal documents.
  Test only with fake/mock documents.
- `README.md` holds the frozen API & crypto contract. If you change an endpoint or message, update the README in
  the same PR and tell the team.
- Don't commit before checking with the team who else is editing the same file (see §7 for who owns what).

---

## 2. Shared live backend (team integration + demo)

Deployed in AWS **`ap-south-1` (Mumbai)**, stack **`ShredPrintStack`**. These values are **not secrets** (public
URLs and a public app client ID).

| Name | Value |
|---|---|
| Region | `ap-south-1` |
| HTTP API base URL | `https://qgr8maghtj.execute-api.ap-south-1.amazonaws.com` |
| WebSocket URL | `wss://dzk34qiod2.execute-api.ap-south-1.amazonaws.com/prod` |
| Cognito User Pool ID | `ap-south-1_VYLpCYh4F` |
| Cognito App Client ID | `6n7nmdq66a8s62qfol0pmaf7q5` (public client, no secret, `USER_PASSWORD_AUTH` + SRP) |
| Health check | `GET https://qgr8maghtj.execute-api.ap-south-1.amazonaws.com/health` → `{"status": "ok", ...}` |

Verified live on 2026-12-18: full flow (create session → presign → S3 upload → WS pair → kiosk pubkey → approve
→ KWRAP-v1 key relay → pickup → download → decrypt → replay blocked → wipe attestation) passed 24/24 checks with
real Cognito accounts.

**Live since 2026-12-18 ~22:50 IST** (verified 27/27 live checks: print, deny, timeout, replay):
- **Shredder (Step Functions):** the S3 copy under `ephemeral/<session_id>/` is deleted automatically: a few
  seconds after the kiosk's `wipe-attestation` (print) or the owner's Deny, or **TTL + 15 s** after the session
  expires unused. The session then shows status `WIPED` / `DENIED` / `EXPIRED` and gets a `cloud_proven` map
  (`s3_deleted`, `cedar_revoked`, `deleted_at`, `shred_reason`, `objects_deleted`). A code can't be picked up after
  it is shredded (`410`).
- **Cedar check before pickup** (Verified Permissions). It fails closed: if AVP can't be reached, pickup returns
  `403 policy_unavailable`; retry in a few seconds.

**Live since 2026-12-19 (Day 3):**
- **KMS-signed split receipt:** `GET /v1/sessions/{id}/receipt` (owner only, `409` until shredded) and
  `GET /v1/receipts/public-key`. Sample for client tests: `docs/receipt_test_vector.json`; how to verify: README §7.
- **CORS** on the HTTP API for the web portal (`http://localhost:8080` for local dev).
- **Location check:** `POST /v1/sessions/{id}/location` → `VERIFIED` / `TOO_FAR` / `UNVERIFIED` (README §3, §4c).
  A kiosk shows `UNVERIFIED` until its location is registered (ask Adhithya).
- **Monitoring:** dead-letter queues, hourly leftover sweep, alarms → SNS, CloudWatch dashboard, X-Ray (README §4d).
- **Kiosk GUI** (`shredprint-kiosk`, `--features gui`): see `rust-kiosk/README.md`.

- **Web portal on Amplify:** `WebPortalUrl` in `outputs.json`. Real sign-in and real receipts (the hosted `config.js` is
  generated at deploy time with `USE_FAKE_DATA: false`). Its URL is already allowed by CORS.
- **Shop self-registration:** shops sign up and register on the portal (`#/shop`: sign up → email code → map pin or
  coordinates → saved). The kiosk then signs in with that same account and pickups there get `VERIFIED` / `TOO_FAR`.
  Routes `GET` / `POST /v1/kiosks/me` (README §3). Location is self-reported (no admin approval yet).
- **CloudTrail S3 data events** for `ephemeral/` (audit log, 5–15 min delay; not for the live demo).
- **Portal is one page with one sign-in** (top bar). The Android test APK is downloadable from `#/app`
  (`web-portal/downloads/shred-print-vault.apk`); the kiosk `.exe` from `#/kiosk` (GitHub Release `kiosk-v1.0.0`).
- **CI** (`.github/workflows/ci.yml`): every PR runs Python, portal, Rust (Windows + GUI) and Android tests.

---

## 3. Authentication — what changed (breaking)

**Dev auth is OFF** on the shared backend. The `X-ZeroTrace-Dev-Auth` header no longer works (→ `401`).

| Where | What to send |
|---|---|
| HTTP API (all routes except `/health`) | `Authorization: Bearer <Cognito ID token>` (this is what the Android app sends; verified live) |
| WebSocket `$connect` | query `?token=<Cognito ACCESS token>` — **not** the ID token (→ `401`) |
| Identity | always the token's **`sub`**. Send `owner_id` / `user_id` / `kiosk_id` = your `sub`, never a username |

Other contract changes in this push:
- Owner WS connect: `wss://...prod?session_id=<id>&role=owner&token=<access token>`
- Kiosk WS connect: `wss://...prod?role=kiosk&token=<access token>`. **Kiosks are Cognito users**; a kiosk's
  `kiosk_id` is its `sub`. `pair` with any other `kiosk_id` → `403 wrong_identity`.
- `POST /v1/sessions/pickup`: `kiosk_id` is optional (defaults to the caller); if sent it must equal the caller's
  `sub`, else `403 wrong_identity`.
- Presigned S3 URLs are now regional (`<bucket>.s3.ap-south-1.amazonaws.com`). Upload with exactly the
  `Content-Type` you asked for in presign (`application/octet-stream`).

---

## 4. Get your own login (no AWS access needed)

Anyone can create an account on the shared pool. Needs the AWS CLI v2 only, **no AWS credentials**. Use a real
email you can read (a 6-digit code is sent to it). Make one account per person, plus one per kiosk (M3).

```bash
# 1. Sign up (password: 8+ chars with an uppercase letter, a lowercase letter and a number)
aws cognito-idp sign-up --region ap-south-1 \
  --client-id 6n7nmdq66a8s62qfol0pmaf7q5 \
  --username <pick-a-username> --password '<password>' \
  --user-attributes Name=email,Value=<your-email>

# 2. Confirm with the code from the email
aws cognito-idp confirm-sign-up --region ap-south-1 \
  --client-id 6n7nmdq66a8s62qfol0pmaf7q5 \
  --username <same-username> --confirmation-code <code>

# 3. Get tokens (valid ~1 hour; repeat when expired)
aws cognito-idp initiate-auth --region ap-south-1 \
  --client-id 6n7nmdq66a8s62qfol0pmaf7q5 --auth-flow USER_PASSWORD_AUTH \
  --auth-parameters USERNAME=<username>,PASSWORD='<password>'
#   -> AuthenticationResult.IdToken     : HTTP  "Authorization: Bearer ..."
#   -> AuthenticationResult.AccessToken : WebSocket "?token=..."
#   your sub = the "sub" claim inside either token (base64url-decode the middle part)
```

Quick test: `curl -X POST <HTTP URL>/v1/sessions -H "Authorization: Bearer <IdToken>" -H "Content-Type: application/json" -d '{"owner_id":"<sub>","ttl_seconds":120}'` → `201` with a `code`.

Keep passwords and tokens out of Git, chats and screenshots.

---

## 5. Local dev setup

**Python (backend + CDK), Python 3.12:**
```bash
python -m venv infra/.venv
# Linux/macOS: source infra/.venv/bin/activate   Windows: infra\.venv\Scripts\activate
pip install -r infra/requirements.txt moto pytest cedarpy cryptography
pytest -q backend/api_fn/tests backend/ws_router_fn/tests backend/shredder_fn/tests infra/tests policies/tests   # expect 117 passed
```
The test dependencies are not in `infra/requirements.txt` yet; install them as above.

**Rust kiosk:** `cd rust-kiosk && cargo test` (all pass; add `--features gui` to include the GUI tests).
- Windows: the MSVC toolchain (Visual Studio Build Tools, C++ workload) works out of the box. With the GNU
  toolchain (`stable-x86_64-pc-windows-gnu`) you also need MinGW's `dlltool` on PATH (e.g. WinLibs), or
  `windows-sys` fails with "dlltool.exe: program not found".

**Android:** Java 17 + Android SDK (platform 36, build-tools 35). `cd android-vault && ./gradlew test`.

**CDK CLI:** Node 20+, `npm i -g aws-cdk`. **Windows:** `cdk.json` runs `python3 app.py`, which doesn't exist on
Windows — add `--app "python app.py"` to every `cdk synth/diff/deploy`.

---

## 6. Deploying a personal test copy (M1/M2 infra work)

The team shares **one AWS account** (owner's, `ap-south-1`). Each teammate has their own console login there
(username + temporary password shared privately by the owner; change it at first sign-in and **turn on MFA**:
console → your name, top right → Security credentials → Assign MFA). No access keys: the CLI uses browser sign-in.

The stack name depends on `-c stage=...`, so personal deploys can never overwrite the shared backend:

| Command flag | Stack | Who |
|---|---|---|
| `-c stage=shared` | `ShredPrintStack` (the shared live backend in §2) | **owner only**, from `main` |
| `-c stage=<yourname>` e.g. `-c stage=abinav` | `ShredPrintStack-abinav` (your test copy) | you |
| *(no stage flag)* | `ShredPrintStack-dev-<your-OS-username>` (safety net) | — |

```bash
aws login                              # browser sign-in with YOUR console login (AWS CLI 2.32+)
aws configure set region ap-south-1
cd infra
cdk deploy -c stage=<yourname> --outputs-file ../outputs.json     # Windows: add --app "python app.py"
cdk deploy -c stage=<yourname> --hotswap-fallback                 # later: fast Lambda-code-only updates
cdk destroy -c stage=<yourname>                                   # when done
```
- The account is already bootstrapped; don't run `cdk bootstrap`.
- Your test copy is fully separate: its own URLs (in your `outputs.json`) and its **own Cognito pool**, so a
  login made on the shared pool (§4) doesn't work there. Sign up again against your copy's client ID.
- Dev auth is off by default. For your own test copy only, you may add `-c allow_dev_auth=true` (then the
  `X-ZeroTrace-Dev-Auth: <id>` header and WS `?user_id=` work without Cognito). Never with `stage=shared`.
- Each idle copy costs ~$0 (pay-per-request), but destroy it when you're done.
- If the CLI fails with clock/token errors, your PC clock is off (common on Linux/Windows dual-boot): sync the
  system time first.
- Python scripts using `aws login` credentials need `pip install "botocore[crt]"`.
- You have admin rights: don't create resources by hand in the console ("ClickOps"), don't touch billing or other
  people's logins, never create access keys.

---

## 7. Who owns what (to avoid merge conflicts)

| Member | Owns (edit freely) | Coordinate before touching |
|---|---|---|
| M1 Cloud/IaC | `infra/zerotrace_stack.py`, new `backend/shredder_fn/` | `backend/api_fn/handler.py` (shared with M2) |
| M2 Policy/Web | `infra/constructs/`, `policies/`, `web-portal/`, `scripts/seed_secrets.sh` | `infra/zerotrace_stack.py` (add new constructs as separate files, M1 wires them in) |
| M3 Rust kiosk | `rust-kiosk/` | — |
| M4 Android | `android-vault/` | — |
| Everyone | — | `README.md` contract: small separate PR, tell the team |

Work on a branch per task, pull/rebase `main` daily, keep PRs small.

### Next steps per role (Day 3, Sat Dec 19)
Day 2 is done and merged: Android sign-in + Approve 1 Print + key relay (M4), Rust kiosk end-to-end (M3),
Step Functions shredder (M1, live), Cedar check before pickup (M2, live).
- **M4 Android:** show the destruction receipt (`cloud_proven` / `edge_attested`) once M1's receipt route lands.
  `OwnerWebSocketClientTest` had a test bug (it read the URL from the server-side listener, which has no query
  string); it now reads `server.takeRequest().requestUrl`. Pull and re-run `./gradlew test`.
- **M3 Rust kiosk:** egui kiosk app (`shredprint-kiosk`, behind a `gui` feature). Spec: `SHREDPRINT_KIOSK_GUI_SPEC.md`
  (sent separately). Must-haves by Sat 8 PM.
- **M1:** KMS-signed split receipts + receipt route, CloudWatch dashboard/alarms, SQS DLQs, EventBridge orphan
  sweep, X-Ray, CloudTrail S3 data events, SSE-KMS; one clean deploy.
- **M2:** Location Service geofence, SNS receipts/alarms, Amplify portal (audit vault, browser fallback, kiosk download).
- **Everyone, Sat ~8–9 PM:** chaos tests together (deny, timeout, replay, wrong kiosk, printer off).
