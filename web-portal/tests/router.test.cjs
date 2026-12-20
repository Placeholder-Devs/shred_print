// Tests for js/router.js (single-page section routing).
// Run from the repo root:  node --test "web-portal/tests/*.test.cjs"
"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

const router = require("../js/router.js");

test("hashes map to sections", () => {
  assert.equal(router.parse("#/receipts"), "receipts");
  assert.equal(router.parse("#shop"), "shop");
  assert.equal(router.parse("#/KIOSK"), "kiosk");
  assert.equal(router.parse("#/app?x=1"), "app");
  assert.equal(router.parse("#/signup/extra"), "signup");
  assert.equal(router.parse("#/tech"), "tech");
});

test("unknown or empty hashes go home", () => {
  for (const h of ["", "#", "#/", "#/nope", "#/../receipts", "javascript:alert(1)", null, undefined]) {
    assert.equal(router.parse(h), "home", String(h));
  }
});

test("hrefs are always one of ours", () => {
  assert.equal(router.href("shop"), "#/shop");
  assert.equal(router.href("evil"), "#/home");
});

test("only receipts and shop need sign-in; account screens are known", () => {
  assert.equal(router.needsSignIn("receipts"), true);
  assert.equal(router.needsSignIn("shop"), true);
  for (const s of ["home", "tech", "kiosk", "app", "signin", "signup", "confirm"]) assert.equal(router.needsSignIn(s), false, s);
  assert.equal(router.isAccount("signin"), true);
  assert.equal(router.isAccount("confirm"), true);
  assert.equal(router.isAccount("shop"), false);
});
