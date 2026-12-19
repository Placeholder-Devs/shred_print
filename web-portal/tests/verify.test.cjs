// Tests for js/verify.js (the browser receipt signature check).
// Run from the repo root:  node --test "web-portal/tests/*.test.cjs"
// Uses Node's built-in WebCrypto: no packages to install.
"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const verify = require("../js/verify.js");

const vector = JSON.parse(
  fs.readFileSync(path.join(__dirname, "..", "..", "docs", "receipt_test_vector.json"), "utf8")
);
const KEY = {
  kms_key_id: vector.receipt.kms_key_id,
  signing_algorithm: "ECDSA_SHA_256",
  public_key_spki_b64: vector.public_key_spki_b64,
};

function receipt() {
  return structuredClone(vector.receipt);
}

test("canonical JSON matches the backend's bytes exactly", () => {
  const bytes = verify.canonicalBytes(receipt());
  assert.equal(new TextDecoder().decode(bytes), vector.canonical_json);
});

test("canonical JSON sorts keys at every level and has no spaces", () => {
  assert.equal(verify.canonicalJson({ b: { d: 1, c: [3, { z: null, a: true }] }, a: "x" }),
    '{"a":"x","b":{"c":[3,{"a":true,"z":null}],"d":1}}');
});

test("canonical JSON escapes non-ASCII like Python ensure_ascii", () => {
  // json.dumps({"b": "é😀", "a": "q\"\n"}, sort_keys=True, separators=(",", ":"))
  assert.equal(verify.canonicalJson({ b: "é😀", a: 'q"\n' }), '{"a":"q\\"\\n","b":"\\u00e9\\ud83d\\ude00"}');
});

test("canonical JSON refuses non-integer numbers", () => {
  assert.throws(() => verify.canonicalJson({ a: 1.5 }));
});

test("the signed test receipt is VALID", async () => {
  const result = await verify.verifyReceipt(receipt(), KEY);
  assert.equal(result.valid, true, result.reason);
});

test("changing any value makes it INVALID", async () => {
  const r = receipt();
  r.edge_attested.wiped_bytes = 999999;
  assert.equal((await verify.verifyReceipt(r, KEY)).valid, false);

  const r2 = receipt();
  r2.cloud_proven.s3_deleted = false;
  assert.equal((await verify.verifyReceipt(r2, KEY)).valid, false);
});

test("the plan's fake signature AAAA is INVALID (not an error)", async () => {
  const r = receipt();
  r.signature_b64 = "AAAA";
  const result = await verify.verifyReceipt(r, KEY);
  assert.equal(result.valid, false);
  assert.match(result.reason, /could not be checked/);
});

test("missing signature, wrong algorithm or other key are INVALID", async () => {
  const noSig = receipt();
  delete noSig.signature_b64;
  assert.equal((await verify.verifyReceipt(noSig, KEY)).valid, false);

  const alg = receipt();
  alg.signing_algorithm = "RSASSA_PSS_SHA_256";
  assert.equal((await verify.verifyReceipt(alg, KEY)).valid, false);

  const otherKey = Object.assign({}, KEY, { kms_key_id: "arn:aws:kms:ap-south-1:000000000000:key/other" });
  assert.equal((await verify.verifyReceipt(receipt(), otherKey)).valid, false);

  assert.equal((await verify.verifyReceipt(receipt(), null)).valid, false);
});

test("DER to raw r||s strips the 0x00 sign byte and pads to 32 bytes", () => {
  const der = verify.base64ToBytes(vector.receipt.signature_b64);
  const raw = verify.derToRaw(der);
  assert.equal(raw.length, 64);
  // This vector's r is 33 DER bytes (leading 0x00); s is 32 bytes.
  assert.equal(der[3], 0x21);

  // Short integers get left-padded: r = 0x01, s = 0x02.
  const tiny = verify.derToRaw(Uint8Array.from([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]));
  assert.equal(tiny[31], 1);
  assert.equal(tiny[63], 2);
  assert.ok(tiny.slice(0, 31).every((b) => b === 0));
});

test("malformed DER is rejected", () => {
  assert.throws(() => verify.derToRaw(Uint8Array.from([0x31, 0x00])));
  assert.throws(() => verify.derToRaw(Uint8Array.from([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01])));
  const tooLong = new Uint8Array(2 + 2 + 33 + 3);
  tooLong.set([0x30, tooLong.length - 2, 0x02, 33, 0x7f]);
  tooLong.set([0x02, 0x01, 0x01], 2 + 2 + 33);
  assert.throws(() => verify.derToRaw(tooLong));
});
