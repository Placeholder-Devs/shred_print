// Deletion audit page: sign in, enter a session ID, show its signed receipt.
// Every value from the server is shown with textContent (never innerHTML).
(function () {
  "use strict";

  const cfg = window.SHRED_PRINT_CONFIG;
  const auth = window.ShredAuth;
  const verify = window.ShredVerify;
  const fake = window.ShredFakeData;
  const FAKE = cfg.USE_FAKE_DATA === true;
  const SESSION_ID_RE = /^[A-Za-z0-9._-]{1,128}$/; // same rule as the backend

  const $ = function (id) {
    return document.getElementById(id);
  };

  let skippedSignIn = false; // fake mode only
  let lookupCounter = 0; // ignore answers to older lookups
  let cachedPublicKey = null;

  // ------------------------------------------------------------------ helpers

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function setStatus(kind, text) {
    const box = $("lookup-status");
    box.hidden = !text;
    box.className = "notice" + (kind ? " notice--" + kind : "");
    box.textContent = text || "";
  }

  function yesNo(value) {
    if (value === true) return "Yes";
    if (value === false) return "No";
    if (value === undefined) return "Not in receipt";
    return JSON.stringify(value); // shown exactly as received
  }

  function plain(value) {
    if (value === undefined) return "Not in receipt";
    if (value === null) return "null";
    if (typeof value === "string" || typeof value === "number") return String(value);
    return JSON.stringify(value);
  }

  function when(seconds) {
    if (seconds === undefined) return "Not in receipt";
    if (typeof seconds !== "number" || !Number.isFinite(seconds)) return plain(seconds);
    const local = new Date(seconds * 1000).toLocaleString(undefined, {
      dateStyle: "medium",
      timeStyle: "medium",
    });
    return local + "  (Unix " + seconds + ")";
  }

  const REASONS = {
    PRINTED: "Printed, then shredded",
    DENIED: "Owner denied, shredded",
    TIMEOUT: "Expired unused, shredded",
  };

  function reasonText(code) {
    if (code === undefined) return "Not in receipt";
    return REASONS[code] || "Unknown reason: " + plain(code);
  }

  function row(list, label, value, flag) {
    const dt = el("dt", null, label);
    const dd = el("dd", flag === false ? "value value--no" : "value", value);
    list.appendChild(dt);
    list.appendChild(dd);
  }

  // ------------------------------------------------------------------ API

  async function apiGet(path) {
    const header = auth.authHeader();
    if (!header) {
      showSignedOut("Your sign-in has expired. Please sign in again.");
      throw new Error("signed out");
    }
    let resp;
    try {
      resp = await fetch(cfg.API_URL + path, {
        method: "GET",
        headers: { Authorization: header },
        cache: "no-store",
        credentials: "omit",
        referrerPolicy: "no-referrer",
      });
    } catch (_e) {
      return { status: 0, body: null };
    }
    let body = null;
    try {
      body = await resp.json();
    } catch (_e) {
      /* non-JSON body */
    }
    if (resp.status === 401) {
      auth.signOut();
      showSignedOut("Your sign-in has expired. Please sign in again.");
    }
    return { status: resp.status, body: body };
  }

  async function getPublicKey() {
    if (FAKE) return fake.publicKey();
    if (cachedPublicKey) return cachedPublicKey;
    const res = await apiGet("/v1/receipts/public-key");
    if (res.status === 200 && res.body && typeof res.body.public_key_spki_b64 === "string") {
      cachedPublicKey = res.body;
      return cachedPublicKey;
    }
    return null;
  }

  async function getReceipt(sessionId) {
    if (FAKE) {
      // Small delay so the loading state is visible, like a real request.
      await new Promise(function (r) {
        setTimeout(r, 250);
      });
      return fake.receipt(sessionId);
    }
    return apiGet("/v1/sessions/" + encodeURIComponent(sessionId) + "/receipt");
  }

  // ------------------------------------------------------------------ rendering

  function renderSignature(box, result) {
    box.textContent = "";
    box.className = "signature " + (result.valid ? "signature--valid" : "signature--invalid");
    box.appendChild(el("p", "signature__title", result.valid ? "Signature valid" : "Signature INVALID"));
    box.appendChild(el("p", "signature__reason", result.reason));
    if (!result.valid) {
      box.appendChild(
        el("p", "signature__reason", "Do not trust the values below: they are not proven to come from Shred Print.")
      );
    }
  }

  function renderReceipt(receipt) {
    const out = $("receipt");
    out.textContent = "";

    const head = el("div", "receipt__head");
    const cp = receipt.cloud_proven && typeof receipt.cloud_proven === "object" ? receipt.cloud_proven : {};
    head.appendChild(el("h2", "receipt__title", reasonText(cp.shred_reason)));
    head.appendChild(el("p", "receipt__meta", "Session " + plain(receipt.session_id)));
    out.appendChild(head);

    // Signature first, so a failure is the first thing anyone sees.
    const sig = el("div", "signature signature--checking");
    sig.setAttribute("role", "status");
    sig.appendChild(el("p", "signature__title", "Checking signature…"));
    out.appendChild(sig);

    // 1. Proven by AWS
    const cloud = el("section", "panel panel--cloud");
    cloud.setAttribute("aria-labelledby", "cloud-title");
    const cloudTitle = el("h3", "panel__title", "Proven by AWS (signed)");
    cloudTitle.id = "cloud-title";
    cloud.appendChild(cloudTitle);
    cloud.appendChild(
      el("p", "panel__note", "What AWS itself did to your document's encrypted copy. Covered by the signature.")
    );
    const cloudList = el("dl", "facts");
    row(cloudList, "Encrypted copy deleted from storage", yesNo(cp.s3_deleted), cp.s3_deleted);
    row(cloudList, "Print permission revoked", yesNo(cp.cedar_revoked), cp.cedar_revoked);
    row(cloudList, "Why it was shredded", reasonText(cp.shred_reason));
    row(cloudList, "Files deleted", plain(cp.objects_deleted));
    row(cloudList, "Deleted at", when(cp.deleted_at));
    cloud.appendChild(cloudList);
    out.appendChild(cloud);

    // 2. Reported by the kiosk
    const edge = el("section", "panel panel--edge");
    edge.setAttribute("aria-labelledby", "edge-title");
    const edgeTitle = el("h3", "panel__title", "Reported by the kiosk, not verified by AWS");
    edgeTitle.id = "edge-title";
    edge.appendChild(edgeTitle);
    edge.appendChild(
      el(
        "p",
        "panel__note",
        "The print-shop computer says this happened in its memory. AWS cannot see inside that computer, so this is the kiosk's own report."
      )
    );
    const ea = receipt.edge_attested;
    if (ea === null || ea === undefined) {
      edge.appendChild(el("p", "panel__empty", "Not printed, no kiosk report."));
    } else if (typeof ea !== "object") {
      edge.appendChild(el("p", "panel__empty", "Unexpected value: " + plain(ea)));
    } else {
      const edgeList = el("dl", "facts");
      row(edgeList, "Kiosk ID", plain(ea.kiosk_id));
      row(edgeList, "Kiosk says it wiped its memory", yesNo(ea.kiosk_wipe_reported), ea.kiosk_wipe_reported);
      row(edgeList, "Key was kept in locked memory", yesNo(ea.key_pinned), ea.key_pinned);
      row(edgeList, "Document was kept in locked memory", yesNo(ea.buffer_pinned), ea.buffer_pinned);
      row(edgeList, "Bytes wiped", plain(ea.wiped_bytes));
      row(edgeList, "Reported at", when(ea.attested_at));
      edge.appendChild(edgeList);
    }
    out.appendChild(edge);

    // 3. Signing details + raw receipt
    const tech = el("details", "raw");
    tech.appendChild(el("summary", null, "Technical details (signing key and raw receipt)"));
    const techList = el("dl", "facts");
    row(techList, "Receipt version", plain(receipt.receipt_version));
    row(techList, "Signing key", plain(receipt.kms_key_id));
    row(techList, "Algorithm", plain(receipt.signing_algorithm));
    tech.appendChild(techList);
    tech.appendChild(el("pre", "raw__json", JSON.stringify(receipt, null, 2)));
    out.appendChild(tech);

    out.hidden = false;
    return sig;
  }

  // ------------------------------------------------------------------ flow

  async function lookup(sessionId) {
    const myTurn = ++lookupCounter;
    $("receipt").hidden = true;
    $("receipt").textContent = "";
    $("retry-btn").hidden = true;
    setStatus("info", "Looking up session " + sessionId + "…");
    $("lookup-btn").disabled = true;

    let res;
    try {
      res = await getReceipt(sessionId);
    } catch (_e) {
      return; // signed out; message already shown
    } finally {
      if (myTurn === lookupCounter) $("lookup-btn").disabled = false;
    }
    if (myTurn !== lookupCounter) return;

    switch (res.status) {
      case 200:
        break;
      case 409:
        setStatus("warn", "Not shredded yet, try again in a few seconds.");
        $("retry-btn").hidden = false;
        return;
      case 403:
        setStatus("error", "Only the owner can see this receipt.");
        return;
      case 404:
        setStatus("error", "No such session.");
        return;
      case 400:
        setStatus("error", "That does not look like a valid session ID.");
        return;
      case 401:
        return; // signed out; message already shown
      case 0:
        setStatus("error", "Could not reach the server. Check your internet connection and try again.");
        return;
      default:
        setStatus("error", "Something went wrong (HTTP " + res.status + "). Try again in a moment.");
        return;
    }

    const receipt = res.body;
    if (!receipt || typeof receipt !== "object") {
      setStatus("error", "The server sent a receipt that could not be read.");
      return;
    }
    setStatus(null, "");
    const sigBox = renderReceipt(receipt);

    let result;
    const key = await getPublicKey().catch(function () {
      return null;
    });
    if (myTurn !== lookupCounter) return;
    if (!key) {
      result = { valid: false, reason: "Could not get the Shred Print public key, so the signature was not checked." };
    } else {
      result = await verify.verifyReceipt(receipt, key);
    }
    if (myTurn !== lookupCounter) return;
    renderSignature(sigBox, result);
  }

  function showSignedOut(message) {
    $("signin-section").hidden = false;
    $("lookup-section").hidden = true;
    $("user-bar").hidden = true;
    $("receipt").hidden = true;
    $("receipt").textContent = "";
    setStatus(null, "");
    const err = $("signin-error");
    err.hidden = !message;
    err.textContent = message || "";
  }

  function showSignedIn() {
    $("signin-section").hidden = true;
    $("lookup-section").hidden = false;
    $("user-bar").hidden = false;
    $("user-name").textContent = auth.currentUser() || "Fake data mode (not signed in)";
    $("session-id").focus();
  }

  function init() {
    if (FAKE) {
      $("fake-banner").hidden = false;
      $("fake-ids").textContent = fake.ids.join(", ");
      $("fake-help").hidden = false;
      $("skip-signin").hidden = false;
    }

    auth.onChange(function (signedIn) {
      if (signedIn) showSignedIn();
      else if (!skippedSignIn) showSignedOut("");
    });

    $("signin-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const user = $("username").value.trim();
      const pwField = $("password");
      const err = $("signin-error");
      err.hidden = true;
      if (!user || !pwField.value) {
        err.textContent = "Enter your username and password.";
        err.hidden = false;
        return;
      }
      $("signin-btn").disabled = true;
      $("signin-btn").textContent = "Signing in…";
      try {
        await auth.signIn(user, pwField.value);
      } catch (e) {
        err.textContent = e.message;
        err.hidden = false;
      } finally {
        pwField.value = ""; // never keep the password around
        $("signin-btn").disabled = false;
        $("signin-btn").textContent = "Sign in";
      }
    });

    $("skip-signin").addEventListener("click", function () {
      skippedSignIn = true;
      showSignedIn();
    });

    $("signout-btn").addEventListener("click", function () {
      skippedSignIn = false;
      lookupCounter++;
      auth.signOut();
      showSignedOut("You are signed out.");
    });

    $("lookup-form").addEventListener("submit", function (ev) {
      ev.preventDefault();
      const id = $("session-id").value.trim();
      if (!SESSION_ID_RE.test(id)) {
        setStatus("error", "A session ID uses only letters, numbers, dots, dashes and underscores (up to 128).");
        return;
      }
      lookup(id);
    });

    $("retry-btn").addEventListener("click", function () {
      const id = $("session-id").value.trim();
      if (SESSION_ID_RE.test(id)) lookup(id);
    });

    showSignedOut("");
  }

  document.addEventListener("DOMContentLoaded", init);
})();
