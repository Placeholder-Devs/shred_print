# Shred Print web portal

Plain static site (HTML + CSS + JS). No build step, no server code, nothing to install.
Host the `web-portal/` folder as-is (the `tests/` and this README can be left out).

**One page, one sign-in.** `index.html` is the whole portal. Sections switch with `#/name` links, so the page
never reloads and the in-memory sign-in survives moving around. The top bar has **Sign in** / **Create account**
(or your name and **Sign out**) on every section.

| Section | What it does |
|---|---|
| `#/home` | The problem (printing via WhatsApp today), how a print works (real screenshots), who can see what, honest limits; after sign-in, shortcuts to My receipts and My shop |
| `#/tech` | Under the hood, for developers and judges: step-through architecture diagram, problems 07–18 with where each fix lives in the code, byte formats, built vs planned |
| `#/signin`, `#/signup`, `#/confirm` | One account for everyone: sign in, or sign up → 6-digit email code → signed in automatically |
| `#/receipts` | Enter a session ID, show its signed deletion receipt and check the signature in the browser (needs sign-in) |
| `#/shop` | Register or edit your shop: name, address, Amazon Location map pin or typed coordinates (`POST /v1/kiosks/me`, needs sign-in) |
| `#/kiosk` | What the kiosk is, Windows requirements, download button |
| `#/app` | Android app download (`downloads/shred-print-vault.apk`, test build) with its SHA-256 |

`audit.html`, `shop.html` and `kiosk.html` only forward old links to their section.

Animations live in `js/explainer.js` (scroll fade-ins, count-ups, the diagram stepper). The content is readable without it, and nothing moves when the OS "reduce motion" setting is on. Every claim on `#/home` and `#/tech` was checked against the code; features that are not built yet are labelled **Planned**. Keep it that way when editing.

No document is uploaded, downloaded or printed anywhere in the portal (the only downloads are the two apps). Browser printing is left out on
purpose: it goes through the OS print spooler, which can write the document to disk.

## Settings: `config.js` (the only file to edit)

| Setting | Meaning |
|---|---|
| `API_URL`, `USER_POOL_ID`, `CLIENT_ID`, `REGION` | Shared backend (docs/TECHNICAL_REFERENCE.md, "Live deployment"). Public values. |
| `USE_FAKE_DATA` | `true`: the audit page uses built-in sample receipts and never calls the API. `false`: real sign-in and real receipts. |
| `KIOSK_DOWNLOAD_URL` | `https://` link to the kiosk app download. Empty = "Download coming soon". |
| `MAP_STYLE_URL`, `MAP_API_KEY` | Amazon Location map for `#/shop`. The hosted site gets the key at deploy time; empty locally = coordinate boxes only, no map. |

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

- Tokens are kept in memory only (no localStorage/sessionStorage/cookies) and never logged. Switching sections
  keeps you signed in; reloading or closing the tab signs you out, on purpose. A sign-up password is kept in
  memory only until the automatic sign-in right after the email code, then dropped.
- Every server value is written with `textContent` only. Content-Security-Policy: scripts, styles and the map's
  web worker only from the site itself (MapLibre is copied into `vendor/`, no CDN); network calls only to
  `*.amazonaws.com`.
- The signature check never hides a failure: anything it cannot verify is shown as a red "Signature INVALID".
- `cloud_proven` ("Proven by AWS") and `edge_attested` ("Reported by the kiosk, not verified by AWS")
  are always shown as separate sections; `false` is shown as "No".

## Tests

```bash
node --test "web-portal/tests/*.test.cjs"   # from the repo root; Node 20+, no packages
```

`router.test.cjs` checks section routing, `shop-form.test.cjs` the shop and sign-up checks and the map circle.
`verify.test.cjs` checks the browser's canonical JSON against `docs/receipt_test_vector.json` byte for byte and verify
its signature (valid), plus tampered and malformed signatures (invalid).
