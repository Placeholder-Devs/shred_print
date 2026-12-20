// Shop registration helpers with no DOM or network: input checks that match the
// backend (docs/TECHNICAL_REFERENCE.md §3, POST /v1/kiosks/me) and the 200 m circle drawn on the map.
//
// Works in the browser (window.ShredShopForm) and in Node for the tests (module.exports).
(function (root) {
  "use strict";

  const SHOP_NAME_MAX = 80;
  const ADDRESS_MAX = 200;
  const RADIUS_M = 200;
  const USERNAME_RE = /^[A-Za-z0-9._-]{3,64}$/;
  const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  const CODE_RE = /^[0-9]{6}$/;
  const CONTROL_RE = /\p{C}/u; // control / format / unassigned characters, as the backend refuses

  // Same tidy-up as the backend: collapse every run of whitespace to one space.
  function tidy(value) {
    return String(value == null ? "" : value).split(/\s+/).filter(Boolean).join(" ");
  }

  function checkText(value, max, label) {
    const text = tidy(value);
    if (!text) return { value: null, error: label + " is required." };
    if (text.length > max) return { value: null, error: label + " must be at most " + max + " characters." };
    if (CONTROL_RE.test(text)) return { value: null, error: label + " contains characters that are not allowed." };
    return { value: text, error: null };
  }

  // A coordinate typed by a person: "12.9756" or "12,9756" (comma decimal) is fine.
  function parseCoord(raw, limit) {
    const text = String(raw == null ? "" : raw).trim().replace(",", ".");
    if (!/^[+-]?(\d+(\.\d*)?|\.\d+)$/.test(text)) return null;
    const n = Number(text);
    if (!Number.isFinite(n) || Math.abs(n) > limit) return null;
    return n;
  }

  // "12.9756, 77.6050" as copied from Google Maps -> {lat, lng} or null.
  function parsePair(raw) {
    const parts = String(raw == null ? "" : raw).trim().split(/[\s,;]+/).filter(Boolean);
    if (parts.length !== 2) return null;
    const lat = parseCoord(parts[0], 90);
    const lng = parseCoord(parts[1], 180);
    return lat === null || lng === null ? null : { lat: lat, lng: lng };
  }

  // Returns { ok, errors: {field: text}, body } where body is ready to POST.
  function validateShop(input) {
    const errors = {};
    const name = checkText(input.shop_name, SHOP_NAME_MAX, "Shop name");
    if (name.error) errors.shop_name = name.error;
    const address = checkText(input.address, ADDRESS_MAX, "Address");
    if (address.error) errors.address = address.error;
    const lat = parseCoord(input.lat, 90);
    if (lat === null) errors.lat = "Latitude must be a number from -90 to 90.";
    const lng = parseCoord(input.lng, 180);
    if (lng === null) errors.lng = "Longitude must be a number from -180 to 180.";
    const ok = Object.keys(errors).length === 0;
    return {
      ok: ok,
      errors: errors,
      body: ok ? { shop_name: name.value, address: address.value, lat: round7(lat), lng: round7(lng) } : null,
    };
  }

  function round7(n) {
    return Math.round(n * 1e7) / 1e7;
  }

  // Cognito sign-up checks, matching the user pool's rules (docs/TECHNICAL_REFERENCE.md §8 / auth construct):
  // usernames are not email addresses (email is a separate sign-in alias), and
  // passwords need 8+ characters with upper case, lower case and a digit.
  function validateSignUp(input) {
    const errors = {};
    if (!USERNAME_RE.test(String(input.username || ""))) {
      errors.username = "Username: 3-64 letters, digits, dots, dashes or underscores (not your email).";
    }
    if (!EMAIL_RE.test(String(input.email || "").trim())) errors.email = "Enter a valid email address.";
    const pw = String(input.password || "");
    if (pw.length < 8 || !/[a-z]/.test(pw) || !/[A-Z]/.test(pw) || !/[0-9]/.test(pw)) {
      errors.password = "Password: at least 8 characters, with upper case, lower case and a digit.";
    }
    return { ok: Object.keys(errors).length === 0, errors: errors };
  }

  function validCode(code) {
    return CODE_RE.test(String(code || "").trim());
  }

  // A closed GeoJSON ring approximating a circle of radiusM metres around (lat, lng).
  function circleRing(lat, lng, radiusM, steps) {
    const n = steps || 64;
    const earth = 6371008.8;
    const dLat = (radiusM / earth) * (180 / Math.PI);
    const dLng = dLat / Math.cos((lat * Math.PI) / 180);
    const ring = [];
    for (let i = 0; i <= n; i++) {
      const a = (2 * Math.PI * (i % n)) / n;
      ring.push([lng + dLng * Math.cos(a), lat + dLat * Math.sin(a)]);
    }
    return ring;
  }

  const api = Object.freeze({
    RADIUS_M: RADIUS_M,
    SHOP_NAME_MAX: SHOP_NAME_MAX,
    ADDRESS_MAX: ADDRESS_MAX,
    tidy: tidy,
    parseCoord: parseCoord,
    parsePair: parsePair,
    validateShop: validateShop,
    validateSignUp: validateSignUp,
    validCode: validCode,
    circleRing: circleRing,
  });

  root.ShredShopForm = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
