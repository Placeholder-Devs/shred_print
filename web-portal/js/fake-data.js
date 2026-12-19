// Fake receipts for building and demos (used only when USE_FAKE_DATA is true).
// All IDs are fake. The "test-vector" receipt and its key are copied from
// docs/receipt_test_vector.json: signed with a throwaway TEST key, not the live key.
(function () {
  "use strict";

  const TEST_VECTOR_KEY = {
    kms_key_id: "arn:aws:kms:ap-south-1:000000000000:key/test-only-not-a-real-key",
    signing_algorithm: "ECDSA_SHA_256",
    public_key_spki_b64:
      "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEX2VfciqyWbwZgQ7NHrOUT24s1YRxWS4pAPnEOZJAGZTsL3PJsJa0gnUOaUXZt4OtptB3l0dRYseLI+Rrl9c1yg==",
  };

  function testVectorReceipt() {
    return {
      receipt_version: "1",
      session_id: "test-vector",
      cloud_proven: {
        s3_deleted: true,
        cedar_revoked: true,
        deleted_at: 1797500123,
        shred_reason: "PRINTED",
        objects_deleted: 1,
      },
      edge_attested: {
        kiosk_id: "kiosk-test",
        kiosk_wipe_reported: true,
        key_pinned: true,
        buffer_pinned: false,
        wiped_bytes: 1024,
        attested_at: 1797500120,
      },
      kms_key_id: TEST_VECTOR_KEY.kms_key_id,
      signing_algorithm: "ECDSA_SHA_256",
      signature_b64:
        "MEUCIQC26y2q5xWTWy0DMXdliPKGBmdgByXjY2MT7eNeQv3oewIgGBOdBBGL6PlCMmw79wGbfJ2a2bLfKpdsE73GvmZ95Mg=",
    };
  }

  // The real sample is signed with session_id "test-session-1"; we show it under
  // the friendlier ID "test-vector" but must sign-check the original bytes.
  function signedSample() {
    const r = testVectorReceipt();
    r.session_id = "test-session-1";
    return r;
  }

  const SCENARIOS = {
    // Real test signature -> must show "Signature valid".
    "test-vector": function () {
      return { status: 200, body: signedSample() };
    },
    // Same receipt with one number changed -> must show "Signature INVALID".
    "test-tampered": function () {
      const r = signedSample();
      r.edge_attested.wiped_bytes = 999999;
      return { status: 200, body: r };
    },
    // The fake receipt from the Day 3 plan (signature "AAAA") -> INVALID.
    "test-session-1": function () {
      return {
        status: 200,
        body: {
          receipt_version: "1",
          session_id: "test-session-1",
          cloud_proven: {
            s3_deleted: true,
            cedar_revoked: true,
            deleted_at: 1797500123,
            shred_reason: "PRINTED",
            objects_deleted: 1,
          },
          edge_attested: {
            kiosk_id: "kiosk-test",
            kiosk_wipe_reported: true,
            key_pinned: true,
            buffer_pinned: false,
            wiped_bytes: 1024,
            attested_at: 1797500120,
          },
          kms_key_id: TEST_VECTOR_KEY.kms_key_id,
          signing_algorithm: "ECDSA_SHA_256",
          signature_b64: "AAAA",
        },
      };
    },
    // Owner denied: never printed, so no kiosk report.
    "test-denied": function () {
      return {
        status: 200,
        body: {
          receipt_version: "1",
          session_id: "test-denied",
          cloud_proven: {
            s3_deleted: true,
            cedar_revoked: true,
            deleted_at: 1797500200,
            shred_reason: "DENIED",
            objects_deleted: 1,
          },
          edge_attested: null,
          kms_key_id: TEST_VECTOR_KEY.kms_key_id,
          signing_algorithm: "ECDSA_SHA_256",
          signature_b64: "AAAA",
        },
      };
    },
    // Expired unused; also shows a false value from AWS (must read "No").
    "test-timeout": function () {
      return {
        status: 200,
        body: {
          receipt_version: "1",
          session_id: "test-timeout",
          cloud_proven: {
            s3_deleted: false,
            cedar_revoked: true,
            deleted_at: 1797500300,
            shred_reason: "TIMEOUT",
            objects_deleted: 0,
          },
          edge_attested: null,
          kms_key_id: TEST_VECTOR_KEY.kms_key_id,
          signing_algorithm: "ECDSA_SHA_256",
          signature_b64: "AAAA",
        },
      };
    },
    "test-pending": function () {
      return { status: 409, body: { error: "receipt_not_ready", message: "Session is not shredded yet; retry shortly" } };
    },
    "test-forbidden": function () {
      return { status: 403, body: { error: "forbidden", message: "Only the session owner may read its receipt" } };
    },
  };

  window.ShredFakeData = Object.freeze({
    ids: Object.keys(SCENARIOS),
    publicKey: function () {
      return Object.assign({}, TEST_VECTOR_KEY);
    },
    receipt: function (sessionId) {
      const make = SCENARIOS[sessionId];
      return make ? make() : { status: 404, body: { error: "not_found", message: "Session not found" } };
    },
  });
})();
