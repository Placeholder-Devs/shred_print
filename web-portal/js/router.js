// Section routing for the single-page portal: "#/receipts" -> "receipts".
// Hash links never reload the page, so the in-memory sign-in survives navigation.
//
// Works in the browser (window.ShredRouter) and in Node for the tests (module.exports).
(function (root) {
  "use strict";

  const SECTIONS = ["home", "tech", "receipts", "shop", "kiosk", "app", "signin", "signup", "confirm"];
  const NEEDS_SIGN_IN = ["receipts", "shop"];
  const ACCOUNT = ["signin", "signup", "confirm"];

  // "#/shop" or "#shop" -> "shop"; anything unknown -> "home".
  function parse(hash) {
    const name = String(hash || "").replace(/^#\/?/, "").split(/[/?]/)[0].toLowerCase();
    return SECTIONS.indexOf(name) >= 0 ? name : "home";
  }

  function href(section) {
    return "#/" + (SECTIONS.indexOf(section) >= 0 ? section : "home");
  }

  const api = Object.freeze({
    SECTIONS: SECTIONS,
    parse: parse,
    href: href,
    needsSignIn: function (section) {
      return NEEDS_SIGN_IN.indexOf(section) >= 0;
    },
    isAccount: function (section) {
      return ACCOUNT.indexOf(section) >= 0;
    },
  });

  root.ShredRouter = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
