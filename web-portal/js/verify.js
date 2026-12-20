// Receipt signature check (docs/TECHNICAL_REFERENCE.md section 7), in the browser with WebCrypto.
//
// 1. Remove signature_b64, write the rest as canonical JSON: keys sorted A->Z at
//    every level, no spaces, UTF-8. Must match the backend byte for byte:
//    Python json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=True).
// 2. signature_b64 is a DER ECDSA signature; WebCrypto wants raw r||s (64 bytes).
// 3. Verify ECDSA P-256 / SHA-256 with the SPKI public key from the API.
//
// Works in the browser (window.ShredVerify) and in Node for the tests (module.exports).
(function (root) {
  "use strict";

  const SIGNING_ALGORITHM = "ECDSA_SHA_256";

  // JSON string exactly like Python's ensure_ascii=True: non-ASCII -> \uXXXX (lowercase hex).
  function canonicalString(s) {
    return JSON.stringify(s).replace(/[\u007f-\uffff]/g, function (c) {
      const code = c.charCodeAt(0);
      if (code === 0x7f) return c; // DEL is ASCII: Python leaves it as is
      return "\\u" + code.toString(16).padStart(4, "0");
    });
  }

  function canonicalJson(value) {
    if (value === null) return "null";
    if (value === true) return "true";
    if (value === false) return "false";
    if (typeof value === "number") {
      // Receipts only hold whole numbers; anything else could serialize differently.
      if (!Number.isSafeInteger(value)) {
        throw new Error("receipt contains a non-integer number");
      }
      return String(value);
    }
    if (typeof value === "string") return canonicalString(value);
    if (Array.isArray(value)) {
      return "[" + value.map(canonicalJson).join(",") + "]";
    }
    if (typeof value === "object") {
      // Default sort = UTF-16 code unit order = Python's order for these keys.
      const keys = Object.keys(value).sort();
      return (
        "{" +
        keys
          .map(function (k) {
            return canonicalString(k) + ":" + canonicalJson(value[k]);
          })
          .join(",") +
        "}"
      );
    }
    throw new Error("receipt contains an unsupported value");
  }

  // The exact bytes the backend signed: everything except signature_b64.
  function canonicalBytes(receipt) {
    const unsigned = {};
    Object.keys(receipt).forEach(function (k) {
      if (k !== "signature_b64") unsigned[k] = receipt[k];
    });
    return new TextEncoder().encode(canonicalJson(unsigned));
  }

  function base64ToBytes(b64) {
    if (typeof b64 !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length % 4 !== 0) {
      throw new Error("not valid base64");
    }
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  // DER ECDSA signature -> raw r||s, each left-padded to 32 bytes (P-256).
  // Strict: anything malformed throws, and the caller reports INVALID.
  function derToRaw(der) {
    let pos = 0;
    function readByte() {
      if (pos >= der.length) throw new Error("signature is truncated");
      return der[pos++];
    }
    function readLength() {
      const first = readByte();
      if (first < 0x80) return first;
      if (first === 0x81) {
        const len = readByte();
        if (len < 0x80) throw new Error("signature length is not minimal DER");
        return len;
      }
      throw new Error("signature length is not supported");
    }
    function readInteger() {
      if (readByte() !== 0x02) throw new Error("signature is not DER (expected INTEGER)");
      const len = readLength();
      if (len === 0 || pos + len > der.length) throw new Error("signature integer is truncated");
      let bytes = der.slice(pos, pos + len);
      pos += len;
      if (bytes[0] & 0x80) throw new Error("signature integer is negative");
      while (bytes.length > 1 && bytes[0] === 0x00) bytes = bytes.slice(1);
      if (bytes.length > 32) throw new Error("signature integer is too long for P-256");
      const padded = new Uint8Array(32);
      padded.set(bytes, 32 - bytes.length);
      return padded;
    }

    if (readByte() !== 0x30) throw new Error("signature is not DER (expected SEQUENCE)");
    const seqLen = readLength();
    if (pos + seqLen !== der.length) throw new Error("signature has a wrong length");
    const r = readInteger();
    const s = readInteger();
    if (pos !== der.length) throw new Error("signature has extra bytes");
    const raw = new Uint8Array(64);
    raw.set(r, 0);
    raw.set(s, 32);
    return raw;
  }

  // Returns { valid: boolean, reason: string }. Never throws: every problem is INVALID.
  async function verifyReceipt(receipt, publicKey) {
    try {
      if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
        return { valid: false, reason: "The receipt is not a JSON object." };
      }
      if (typeof receipt.signature_b64 !== "string" || !receipt.signature_b64) {
        return { valid: false, reason: "The receipt has no signature." };
      }
      if (receipt.signing_algorithm !== SIGNING_ALGORITHM) {
        return { valid: false, reason: "Unexpected signing algorithm: " + String(receipt.signing_algorithm) };
      }
      if (!publicKey || typeof publicKey.public_key_spki_b64 !== "string") {
        return { valid: false, reason: "No public key to check against." };
      }
      if (publicKey.kms_key_id && receipt.kms_key_id !== publicKey.kms_key_id) {
        return { valid: false, reason: "The receipt names a different signing key than the server's key." };
      }

      const subtle = root.crypto && root.crypto.subtle;
      if (!subtle) {
        return { valid: false, reason: "This browser cannot check signatures (open the page over https or localhost)." };
      }
      const key = await subtle.importKey(
        "spki",
        base64ToBytes(publicKey.public_key_spki_b64),
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"]
      );
      const raw = derToRaw(base64ToBytes(receipt.signature_b64));
      const ok = await subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        key,
        raw,
        canonicalBytes(receipt)
      );
      return ok
        ? { valid: true, reason: "Signed by the Shred Print key and unchanged since signing." }
        : { valid: false, reason: "The signature does not match this receipt: it was changed or signed by another key." };
    } catch (e) {
      return { valid: false, reason: "The signature could not be checked: " + (e && e.message ? e.message : "unknown error") + "." };
    }
  }

  const api = Object.freeze({
    canonicalJson: canonicalJson,
    canonicalBytes: canonicalBytes,
    derToRaw: derToRaw,
    base64ToBytes: base64ToBytes,
    verifyReceipt: verifyReceipt,
  });

  root.ShredVerify = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
