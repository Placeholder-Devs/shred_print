// Cognito sign-in from the browser (USER_PASSWORD_AUTH).
//
// Security rules:
// - Tokens live ONLY in this closure's memory: no localStorage, sessionStorage
//   or cookies. Reloading or leaving the page signs you out, on purpose.
// - Tokens and passwords are never logged or shown.
// - Signing out (or the token expiring) simply drops them.
(function () {
  "use strict";

  const cfg = window.SHRED_PRINT_CONFIG;
  const COGNITO_URL = "https://cognito-idp." + cfg.REGION + ".amazonaws.com/";

  let idToken = null;
  let expiresAtMs = 0;
  let username = null;
  let expiryTimer = null;
  const listeners = [];

  function notify() {
    listeners.forEach(function (fn) {
      try {
        fn(isSignedIn());
      } catch (_e) {
        /* a broken listener must not break sign-in */
      }
    });
  }

  function isSignedIn() {
    return idToken !== null && Date.now() < expiresAtMs;
  }

  function signOut() {
    idToken = null;
    expiresAtMs = 0;
    username = null;
    if (expiryTimer) {
      clearTimeout(expiryTimer);
      expiryTimer = null;
    }
    notify();
  }

  // Friendly text for Cognito error types. Never echoes the password.
  function describeCognitoError(type) {
    switch (type) {
      case "NotAuthorizedException":
        return "Wrong username or password.";
      case "UserNotFoundException":
        return "Wrong username or password.";
      case "UserNotConfirmedException":
        return "This account is not confirmed yet. Confirm it with the code from your email first.";
      case "PasswordResetRequiredException":
        return "This account needs a password reset before it can sign in.";
      case "TooManyRequestsException":
      case "LimitExceededException":
        return "Too many attempts. Wait a minute and try again.";
      default:
        return "Sign-in failed (" + (type || "unknown error") + ").";
    }
  }

  async function signIn(user, password) {
    signOut();
    let resp;
    try {
      resp = await fetch(COGNITO_URL, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-amz-json-1.1",
          "X-Amz-Target": "AWSCognitoIdentityProviderService.InitiateAuth",
        },
        body: JSON.stringify({
          AuthFlow: "USER_PASSWORD_AUTH",
          ClientId: cfg.CLIENT_ID,
          AuthParameters: { USERNAME: user, PASSWORD: password },
        }),
        cache: "no-store",
        credentials: "omit",
        referrerPolicy: "no-referrer",
      });
    } catch (_e) {
      throw new Error("Could not reach the sign-in service. Check your internet connection.");
    }

    let data = {};
    try {
      data = await resp.json();
    } catch (_e) {
      /* empty or non-JSON body */
    }

    if (!resp.ok) {
      const type = String(data.__type || "").split("#").pop();
      throw new Error(describeCognitoError(type));
    }
    if (data.ChallengeName) {
      // e.g. NEW_PASSWORD_REQUIRED for admin-created accounts.
      throw new Error(
        "This account needs an extra step (" + data.ChallengeName + ") that the portal does not support. Ask the team lead."
      );
    }
    const result = data.AuthenticationResult || {};
    if (typeof result.IdToken !== "string" || !result.IdToken) {
      throw new Error("Sign-in failed: no token returned.");
    }

    idToken = result.IdToken;
    const lifetimeSec = Number(result.ExpiresIn) > 0 ? Number(result.ExpiresIn) : 3600;
    // Drop the token a minute early so a request never goes out with an expired one.
    expiresAtMs = Date.now() + Math.max(lifetimeSec - 60, 30) * 1000;
    username = user;
    expiryTimer = setTimeout(signOut, expiresAtMs - Date.now());
    notify();
  }

  // Authorization header for API calls, or null when signed out.
  function authHeader() {
    if (!isSignedIn()) {
      if (idToken !== null) signOut();
      return null;
    }
    return "Bearer " + idToken;
  }

  window.ShredAuth = Object.freeze({
    signIn: signIn,
    signOut: signOut,
    isSignedIn: isSignedIn,
    authHeader: authHeader,
    currentUser: function () {
      return isSignedIn() ? username : null;
    },
    onChange: function (fn) {
      listeners.push(fn);
    },
  });
})();
