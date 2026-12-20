// The single-page portal: switches sections with "#/name" links (no page loads, so the
// in-memory sign-in survives), runs the one top-bar sign-in / sign-up, and shows each
// section's signed-in or signed-out parts.
//
// Security rules: the password is sent only to Cognito, kept in memory only between
// sign-up and the automatic sign-in, then dropped. Nothing is stored in the browser.
(function () {
  "use strict";

  const session = window.ShredSession;
  const signup = window.ShredSignup;
  const router = window.ShredRouter;
  const form = window.ShredShopForm;
  const FAKE = session.FAKE;

  const $ = function (id) {
    return document.getElementById(id);
  };

  let pending = null; // { username, password } between sign-up and its first sign-in
  let returnTo = "home"; // section to open after signing in

  function setNotice(id, kind, text) {
    const box = $(id);
    box.hidden = !text;
    box.className = "notice" + (kind ? " notice--" + kind : "");
    box.textContent = text || "";
  }

  function busy(button, on, label) {
    button.disabled = on;
    button.textContent = label;
  }

  // ------------------------------------------------------------------ signed-in state

  function applySession() {
    const on = session.isSignedIn();
    const user = session.currentUser() || "";
    $("auth-signed-out").hidden = on;
    $("auth-signed-in").hidden = !on;
    $("header-user").textContent = user;
    $("header-user").title = user ? "Signed in as " + user : "";
    $("home-signed-in").hidden = !on;
    $("home-user").textContent = user;
    document.querySelectorAll("[data-signed-in]").forEach(function (el) {
      el.hidden = !on;
    });
    document.querySelectorAll("[data-signed-out]").forEach(function (el) {
      el.hidden = on;
    });
  }

  // ------------------------------------------------------------------ routing

  function go(section) {
    if (location.hash === router.href(section)) render();
    else location.hash = router.href(section);
  }

  function render() {
    let section = router.parse(location.hash);
    // Already signed in: account screens make no sense, go where the user was heading.
    if (router.isAccount(section) && session.isSignedIn()) section = returnTo || "home";
    if (section === "confirm" && !pending) section = "signup";

    document.querySelectorAll(".view").forEach(function (v) {
      v.hidden = v.getAttribute("data-view") !== section;
    });
    document.querySelectorAll("[data-nav]").forEach(function (a) {
      if (a.getAttribute("data-nav") === section) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    });
    const heading = document.querySelector('[data-view="' + section + '"] h1');
    if (heading) heading.focus({ preventScroll: true });
    window.scrollTo(0, 0);

    if (section === "shop" && window.ShredShop) window.ShredShop.onShow();
    if (section === "signin") $("username").focus();
    if (section === "signup") $("su-username").focus();
    if (section === "confirm") $("code").focus();
  }

  // ------------------------------------------------------------------ sign in

  async function onSignIn(ev) {
    ev.preventDefault();
    const user = $("username").value.trim();
    const pw = $("password");
    setNotice("signin-error", "error", "");
    if (!user || !pw.value) {
      setNotice("signin-error", "error", "Enter your username and password.");
      return;
    }
    busy($("signin-btn"), true, "Signing in…");
    try {
      await session.signIn(user, pw.value);
      pw.value = "";
      setNotice("global-status", null, "");
      go(returnTo || "home");
    } catch (e) {
      setNotice("signin-error", "error", e.message);
    } finally {
      pw.value = ""; // never keep the password around
      busy($("signin-btn"), false, "Sign in");
    }
  }

  // ------------------------------------------------------------------ sign up + confirm

  async function onSignUp(ev) {
    ev.preventDefault();
    const input = {
      username: $("su-username").value.trim(),
      email: $("su-email").value.trim(),
      password: $("su-password").value,
    };
    const check = form.validateSignUp(input);
    if (!check.ok) {
      setNotice("signup-error", "error", Object.values(check.errors).join(" "));
      return;
    }
    setNotice("signup-error", "error", "");
    busy($("signup-btn"), true, "Creating account…");
    try {
      let destination = "";
      if (!FAKE) destination = (await signup.signUp(input.username, input.email, input.password)).destination;
      pending = { username: input.username, password: input.password };
      $("su-password").value = "";
      $("confirm-hint").textContent = destination
        ? "We sent a 6-digit code to " + destination + "."
        : "We sent a 6-digit code to your email.";
      setNotice("confirm-error", "error", "");
      setNotice("confirm-info", "info", "");
      $("code").value = "";
      go("confirm");
    } catch (e) {
      setNotice("signup-error", "error", e.message);
    } finally {
      busy($("signup-btn"), false, "Create account");
    }
  }

  async function onConfirm(ev) {
    ev.preventDefault();
    const code = $("code").value.trim();
    if (!form.validCode(code)) {
      setNotice("confirm-error", "error", "Enter the 6-digit code from the email.");
      return;
    }
    if (!pending) {
      go("signin");
      return;
    }
    setNotice("confirm-error", "error", "");
    busy($("confirm-btn"), true, "Confirming…");
    try {
      if (!FAKE) await signup.confirm(pending.username, code);
      const creds = pending;
      pending = null; // the password is dropped as soon as it has been used once
      try {
        await session.signIn(creds.username, creds.password);
      } catch (_e) {
        $("username").value = creds.username;
        setNotice("signin-error", "info", "Your account is confirmed. Sign in to continue.");
        go("signin");
        return;
      }
      setNotice("global-status", "info", "Account created. You are signed in.");
      go(returnTo || "home");
    } catch (e) {
      setNotice("confirm-error", "error", e.message);
    } finally {
      busy($("confirm-btn"), false, "Confirm and sign in");
    }
  }

  async function onResend() {
    if (!pending) return;
    setNotice("confirm-error", "error", "");
    try {
      const dest = FAKE ? "" : await signup.resend(pending.username);
      setNotice("confirm-info", "info", "A new code was sent" + (dest ? " to " + dest : "") + ".");
    } catch (e) {
      setNotice("confirm-error", "error", e.message);
    }
  }

  // ------------------------------------------------------------------ init

  function init() {
    $("fake-banner").hidden = !FAKE;
    $("signin-form").addEventListener("submit", onSignIn);
    $("signup-form").addEventListener("submit", onSignUp);
    $("confirm-form").addEventListener("submit", onConfirm);
    $("resend-btn").addEventListener("click", onResend);
    $("signout-btn").addEventListener("click", function () {
      pending = null;
      session.signOut();
      setNotice("global-status", "info", "You are signed out.");
      go("home");
    });

    // "Sign in" buttons inside a section remember where to come back to.
    document.querySelectorAll("[data-return]").forEach(function (a) {
      a.addEventListener("click", function () {
        returnTo = a.getAttribute("data-return");
      });
    });
    // The top-bar buttons come back to the section that is open now.
    ["header-signin", "header-signup"].forEach(function (id) {
      $(id).addEventListener("click", function () {
        const here = router.parse(location.hash);
        returnTo = router.isAccount(here) ? returnTo : here;
      });
    });

    let wasSignedIn = session.isSignedIn();
    session.onChange(function (on) {
      applySession();
      // Token ran out (or was refused) while using a signed-in section.
      if (wasSignedIn && !on && router.needsSignIn(router.parse(location.hash))) {
        setNotice("global-status", "warn", "Your sign-in has expired. Please sign in again.");
      }
      wasSignedIn = on;
      if (on && router.parse(location.hash) === "shop" && window.ShredShop) window.ShredShop.onShow();
    });

    window.addEventListener("hashchange", function () {
      const section = router.parse(location.hash);
      if (!router.isAccount(section)) setNotice("global-status", null, "");
      render();
    });

    applySession();
    render();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
