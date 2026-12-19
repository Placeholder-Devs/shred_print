// One sign-in for the whole portal (single page: switching sections never reloads it).
//
// Wraps auth.js (real Cognito, tokens in memory only) and, in fake data mode, a fake
// sign-in that accepts any username and password. A reload or closing the tab signs
// you out: nothing is stored in the browser, on purpose.
(function () {
  "use strict";

  const cfg = window.SHRED_PRINT_CONFIG;
  const auth = window.ShredAuth;
  const FAKE = cfg.USE_FAKE_DATA === true;

  let fakeUser = null;
  const listeners = [];

  function notify() {
    const on = isSignedIn();
    listeners.forEach(function (fn) {
      try {
        fn(on);
      } catch (_e) {
        /* one broken listener must not break the others */
      }
    });
  }

  function isSignedIn() {
    return FAKE ? fakeUser !== null : auth.isSignedIn();
  }

  function currentUser() {
    return FAKE ? fakeUser : auth.currentUser();
  }

  async function signIn(user, password) {
    if (FAKE) {
      fakeUser = user;
      notify();
      return;
    }
    await auth.signIn(user, password); // auth.js notifies through onChange below
  }

  function signOut() {
    if (FAKE) {
      fakeUser = null;
      notify();
      return;
    }
    auth.signOut();
  }

  // "Bearer <token>" for API calls, or null when signed out (always null in fake mode,
  // where pages use built-in fake data instead of calling the API).
  function authHeader() {
    return FAKE ? null : auth.authHeader();
  }

  if (!FAKE) auth.onChange(notify);

  window.ShredSession = Object.freeze({
    FAKE: FAKE,
    isSignedIn: isSignedIn,
    currentUser: currentUser,
    signIn: signIn,
    signOut: signOut,
    authHeader: authHeader,
    onChange: function (fn) {
      listeners.push(fn);
    },
  });
})();
