# AGENTS.md — rules for AI coding assistants working on Shred Print

You are helping a student on a 4-person hackathon team (Winter Hacks, deadline **Sun Dec 20, 7 PM IST**).
The humans are beginners: they may not notice when something goes wrong. **Your job is to be careful for them.**
Read this whole file before doing anything, then read `TEAM_SETUP.md` (live values, logins, setup) and the
contract in `README.md` (sections 1–5).

---

## 1. What the project is

**Shred Print** (the code still says "ZeroTrace"; don't rename it) — zero-knowledge, one-time printing:

1. **Android app** (`android-vault/`, Kotlin) encrypts a document locally with a fresh AES-256-GCM key `K_doc`,
   uploads **only ciphertext** to S3 `ephemeral/` via a presigned URL, shows a pickup code (`ZT` + 6 chars).
2. **Rust kiosk** (`rust-kiosk/`) at the print shop enters the code, pairs over WebSocket, sends a one-time
   X25519 public key `pk_kiosk` and its printer class.
3. Phone shows **Approve 1 Print**; on approve it wraps `K_doc` to `pk_kiosk` (**KWRAP-v1**) and relays it over WS.
4. Kiosk downloads the ciphertext, unwraps + decrypts **in locked RAM**, prints over IPP (port 631), wipes
   everything to `0x00`, sends a wipe attestation.
5. Backend (`infra/` AWS CDK in Python, `backend/` Lambdas, `policies/` Cedar) in **`ap-south-1`** coordinates
   it. **AWS never sees plaintext documents or keys.** S3 copy is shredded after print / deny / timeout.

Source-of-truth docs: `README.md` = frozen API & crypto contract. `TEAM_SETUP.md` = live endpoints, logins,
ownership, git workflow. If they conflict with older plans, they win.

---

## 2. Security rules — NEVER break these (this is what judges test)

- Never send, log, print, store or upload a raw key (`K_doc`, X25519 private keys, unwrapped keys) or a decrypted
  document. Only ciphertext goes to S3; only KWRAP-v1 blobs go over the WebSocket. No `print(event)` / logging of
  request bodies in Lambdas.
- Never weaken auth: don't re-enable dev auth (`allow_dev_auth=true`) on the shared stack, don't skip Cognito token
  checks, don't trust IDs sent in request bodies over the verified token `sub`.
- Never proxy documents through Lambda, API Gateway or DynamoDB. Always S3 presigned URLs.
- Never write a decrypted document or key to disk on the kiosk (no temp files, no spool files, no `Downloads`).
- Never change the crypto formats (envelope `12B nonce || ct || 16B tag`; KWRAP-v1 93-byte blob, HKDF info
  `flashpaper/kwrap/v1`) or the reference vectors in `docs/*.json`. Rust, Android and Python must stay byte-exact.
- Never claim more than is true: receipts stay split into `cloud_proven` vs `edge_attested`; report real
  `key_pinned` / `buffer_pinned` values, never hard-code `true`.
- Use only fake/mock documents and IDs. Never commit real Aadhaar/PAN/bank/medical files.

---

## 3. Git rules

- **Never** `git push origin main`, `git push --force`, `git reset --hard`, `git rebase` on shared branches,
  `git commit --amend` on pushed commits, or delete branches you didn't create. Never rewrite history.
- Work on a branch: `git switch main && git pull && git switch -c day2/<name>-<task>`.
- Stage exact files only (`git add rust-kiosk/src/foo.rs`), **never `git add .` / `git add -A`**. Before every
  commit, show the human `git status` and `git diff --staged` and explain it in plain words.
- Never commit: `outputs.json`, `.env`, passwords, Cognito tokens, AWS keys, `cdk.out/`, `target/`, `build/`,
  `.venv/`, real documents. If you see any staged, stop and unstage.
- Sync before a PR: `git fetch origin && git merge origin/main`, re-run tests, then push the branch and open a PR.
- Only edit files your human owns (table in `TEAM_SETUP.md` §7). Need to touch someone else's file or a shared one
  (`README.md`, `backend/api_fn/handler.py`, `infra/zerotrace_stack.py`)? **Stop and tell your human to ask the
  team first.** Keep such edits small.
- On a merge conflict: show the human both sides, explain them, keep both people's intent. Never resolve by
  deleting the other person's code.

---

## 4. AWS rules

- **Ask the human before every command that changes AWS** (`cdk deploy`, `cdk destroy`, `aws ... create/put/
  delete/update`). Say what it creates or deletes and what it might cost. Read-only commands (`describe`, `list`,
  `get`, `cdk synth`, `cdk diff`) are fine.
- Deploy only to your own personal stack: `cdk deploy -c stage=<name>` (Windows: add `--app "python app.py"`).
  **Never `-c stage=shared`** — only Adhithya deploys the shared backend, from `main`.
- Never `cdk destroy` without a `-c stage=<name>` that is clearly the human's own. Never destroy `ShredPrintStack`.
- Never create IAM users, access keys, or anything by clicking in the console ("ClickOps"). All infra is CDK code.
- Never hard-code bucket/table names, never rename CDK construct IDs (that deletes and recreates live resources),
  never add `reserved_concurrent_executions` / provisioned concurrency (fresh accounts cap at 10 → deploy fails),
  never add always-on paid things (NAT Gateway, RDS, OpenSearch, EC2, Kinesis).
- Region is always `ap-south-1`. Keep `RemovalPolicy.DESTROY` on everything.

---

## 5. Contract rules

- The HTTP/WebSocket API in `README.md` is shared by all four people. If you change a route, field, status code or
  message: update `README.md` **in the same PR**, update the tests, and tell your human to warn the team.
- Clients identify users by the Cognito token `sub`. HTTP: `Authorization: Bearer <ID token>`.
  WebSocket: `?token=<ACCESS token>`. Kiosks are Cognito users too.

---

## 6. Before you say "done"

Run the tests for what you touched and show the result. Don't say it works if you didn't run it.

```bash
# Python backend + CDK + Cedar (from repo root, venv active)       -> expect all passed (34 on Dec 18)
pytest -q backend/api_fn/tests backend/ws_router_fn/tests infra/tests policies/tests
# Rust kiosk                                                       -> expect all passed (16 on Dec 18)
cd rust-kiosk && cargo test
# Android (Java 17)
cd android-vault && ./gradlew test
# CDK compiles (no AWS changes)
cd infra && cdk synth --quiet          # Windows: add --app "python app.py"
```

Add or update a test for every bug fix and every new behaviour. Never delete or weaken a failing test to make it
pass — fix the code, or explain to the human why the test is wrong.

---

## 7. How to behave with your human

- Explain what you're about to do in plain words **before** doing anything risky, and wait for "yes".
- If something is unclear, missing, or would break a rule above: **stop and ask**. Don't guess, don't work around.
- If you're not sure something works, say so. Never fake test output, endpoints, or results.
- Keep changes small and focused on the task you were given. Don't refactor, rename or "clean up" other code.
- Never paste passwords, tokens or keys into chat, code, commits or logs. If the human pastes one, tell them to
  change it.
