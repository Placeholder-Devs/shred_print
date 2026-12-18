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

**Not built yet (Day 2+):** Step Functions shredder (uploaded ciphertext is NOT auto-deleted yet), Cedar
`IsAuthorized` in pickup, KMS receipts, Location geofence, SNS, Amplify portal.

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
pytest -q backend/api_fn/tests backend/ws_router_fn/tests infra/tests policies/tests   # expect 34 passed
```
The test dependencies are not in `infra/requirements.txt` yet; install them as above.

**Rust kiosk:** `cd rust-kiosk && cargo test` (expect 16 passed).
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

### Next steps per role (Day 2)
- **M4 Android:** in `android-vault/app/build.gradle.kts` set `API_BASE_URL` to the HTTP URL (§2, no trailing
  slash needed), `COGNITO_CLIENT_ID` to the App Client ID, and `USE_DEV_AUTH_HEADER` to `false`, or switch the
  in-app toggle to Cognito and type them in. Sign in with an account from §4. Next: Approve 1 Print modal
  (`FLAG_KEEP_SCREEN_ON`, printer-tier warning), `KeyWrap.wrapToBase64(pk_kiosk_b64, kDoc, sessionId)` → WS
  `key-relay` (WS needs the **access** token).
- **M3 Rust kiosk:** create a kiosk account (§4). Sign in via Cognito `InitiateAuth` (`USER_PASSWORD_AUTH`), connect
  WS with `?role=kiosk&token=<access token>`, `pair` with the code, send `kiosk-pubkey`, wait for `key.relayed`,
  `POST /v1/sessions/pickup` with `Authorization: Bearer <id token>`, download, unwrap/decrypt, IPP print, wipe,
  `wipe-attestation`.
- **M1:** Step Functions `waitForTaskToken` + idempotent `ShredderFn` (delete `ephemeral/` on print/deny/timeout).
- **M2:** Cedar `IsAuthorized` in pickup/retry (`POLICY_STORE_ID` env + IAM grant already on `ApiFn`).
