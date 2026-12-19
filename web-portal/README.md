# Shred Print web portal

Plain static site (HTML + CSS + JS). No build step, no server code, nothing to install.
Host the `web-portal/` folder as-is (the `tests/` and this README can be left out).

| Page | What it does |
|---|---|
| `index.html` | Home: how Shred Print works, links to the other pages |
| `audit.html` | Sign in (Cognito), enter a session ID, show its signed deletion receipt and check the signature in the browser |
| `kiosk.html` | What the kiosk is, Windows requirements, download button |
| `shop.html` | Shop sign-up (email code, then signed in automatically) and shop registration: name, address, Amazon Location map pin or typed coordinates (`POST /v1/kiosks/me`) |

No document is uploaded, downloaded or printed anywhere in the portal. Browser printing is left out on
purpose: it goes through the OS print spooler, which can write the document to disk.

## Settings: `config.js` (the only file to edit)

| Setting | Meaning |
|---|---|
| `API_URL`, `USER_POOL_ID`, `CLIENT_ID`, `REGION` | Shared backend (TEAM_SETUP.md §2). Public values. |
| `USE_FAKE_DATA` | `true`: the audit page uses built-in sample receipts and never calls the API. `false`: real sign-in and real receipts. |
| `KIOSK_DOWNLOAD_URL` | `https://` link to the kiosk app download. Empty = "Download coming soon". |
| `MAP_STYLE_URL`, `MAP_API_KEY` | Amazon Location map for `shop.html`. The hosted site gets the key at deploy time; empty locally = coordinate boxes only, no map. |

Fake sample session IDs (when `USE_FAKE_DATA` is `true`): `test-vector` (real test signature → valid),
`test-tampered` (one value changed → INVALID), `test-session-1` (signature `AAAA` → INVALID),
`test-denied`, `test-timeout`, `test-pending` (409), `test-forbidden` (403); anything else → 404.

## Run locally

```bash
cd web-portal
python -m http.server 8080
# open http://localhost:8080
```

The API allows browser calls from the hosted Amplify URL (automatic) and from the origins in CDK context
`portalOrigins` (default `http://localhost:8080`). Every `cdk deploy` publishes this folder to Amplify with a
generated `config.js` (real data); this repo's `config.js` stays the local copy.
The site must be served over `https` (or `localhost`): the browser only offers WebCrypto there.

## Security notes

- Tokens are kept in memory only (no localStorage/sessionStorage/cookies) and never logged.
  Reloading or leaving the audit page signs you out.
- Receipt values are written with `textContent` only. Each page has a Content-Security-Policy:
  scripts and styles only from the site itself; network calls only to `*.amazonaws.com`.
- The signature check never hides a failure: anything it cannot verify is shown as a red "Signature INVALID".
- `cloud_proven` ("Proven by AWS") and `edge_attested` ("Reported by the kiosk, not verified by AWS")
  are always shown as separate sections; `false` is shown as "No".

## Tests

```bash
node --test "web-portal/tests/*.test.cjs"   # from the repo root; Node 20+, no packages
```

They check the browser's canonical JSON against `docs/receipt_test_vector.json` byte for byte and verify
its signature (valid), plus tampered and malformed signatures (invalid).
