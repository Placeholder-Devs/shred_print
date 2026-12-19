// Tests for js/shop-form.js (shop registration checks + map circle).
// Run from the repo root:  node --test "web-portal/tests/*.test.cjs"
"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

const form = require("../js/shop-form.js");

const GOOD = { shop_name: "Test Print Shop", address: "12 MG Road, Bengaluru", lat: "12.9756", lng: "77.6050" };

test("a good shop gives the exact body the backend expects", () => {
  const r = form.validateShop(GOOD);
  assert.equal(r.ok, true);
  assert.deepEqual(r.body, { shop_name: "Test Print Shop", address: "12 MG Road, Bengaluru", lat: 12.9756, lng: 77.605 });
});

test("whitespace is tidied like the backend does", () => {
  const r = form.validateShop({ ...GOOD, shop_name: "  Test \n Print   Shop ", address: "12\tMG Road" });
  assert.equal(r.body.shop_name, "Test Print Shop");
  assert.equal(r.body.address, "12 MG Road");
});

test("bad shop names and addresses are refused", () => {
  for (const bad of ["", "   ", "x".repeat(81), "Shop\u200bName"]) {
    assert.ok(form.validateShop({ ...GOOD, shop_name: bad }).errors.shop_name, JSON.stringify(bad));
  }
  assert.ok(form.validateShop({ ...GOOD, address: "y".repeat(201) }).errors.address);
  assert.equal(form.validateShop({ ...GOOD, shop_name: "x".repeat(80) }).ok, true);
});

test("coordinates: ranges, comma decimals, junk", () => {
  assert.equal(form.parseCoord("12,9756", 90), 12.9756);
  assert.equal(form.parseCoord("-33.5", 90), -33.5);
  assert.equal(form.parseCoord("91", 90), null);
  assert.equal(form.parseCoord("12.97N", 90), null);
  assert.equal(form.parseCoord("", 90), null);
  assert.equal(form.parseCoord("1e3", 180), null);
  assert.ok(form.validateShop({ ...GOOD, lat: "abc" }).errors.lat);
  assert.ok(form.validateShop({ ...GOOD, lng: "-181" }).errors.lng);
  assert.equal(form.validateShop({ ...GOOD, lat: "12.123456789" }).body.lat, 12.1234568, "rounded to 7 places");
});

test("a Google Maps pair fills both boxes", () => {
  assert.deepEqual(form.parsePair("12.9756, 77.6050"), { lat: 12.9756, lng: 77.605 });
  assert.deepEqual(form.parsePair("12.9756 77.6050"), { lat: 12.9756, lng: 77.605 });
  assert.equal(form.parsePair("12.9756"), null);
  assert.equal(form.parsePair("95, 77"), null);
});

test("sign-up checks match the user pool rules", () => {
  const ok = { username: "test.shop-01", email: "shop@example.com", password: "Abcdefg1" };
  assert.equal(form.validateSignUp(ok).ok, true);
  assert.ok(form.validateSignUp({ ...ok, username: "shop@example.com" }).errors.username, "username is not an email");
  assert.ok(form.validateSignUp({ ...ok, username: "ab" }).errors.username);
  assert.ok(form.validateSignUp({ ...ok, email: "not-an-email" }).errors.email);
  for (const pw of ["Abcdef1", "abcdefg1", "ABCDEFG1", "Abcdefgh"]) {
    assert.ok(form.validateSignUp({ ...ok, password: pw }).errors.password, pw);
  }
  assert.equal(form.validCode("123456"), true);
  assert.equal(form.validCode("12345"), false);
  assert.equal(form.validCode("12a456"), false);
});

test("the map circle is a closed ring about 200 m from the centre", () => {
  const lat = 12.9756;
  const lng = 77.605;
  const ring = form.circleRing(lat, lng, form.RADIUS_M, 32);
  assert.equal(ring.length, 33);
  assert.deepEqual(ring[0], ring[ring.length - 1]);
  const toRad = Math.PI / 180;
  for (const [x, y] of ring) {
    const dLat = (y - lat) * toRad;
    const dLng = (x - lng) * toRad;
    const a = Math.sin(dLat / 2) ** 2 + Math.cos(lat * toRad) * Math.cos(y * toRad) * Math.sin(dLng / 2) ** 2;
    const d = 2 * 6371008.8 * Math.asin(Math.sqrt(a));
    assert.ok(Math.abs(d - 200) < 1, "distance " + d);
  }
});
