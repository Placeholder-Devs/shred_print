// Cognito self sign-up from the browser (SignUp, ConfirmSignUp, ResendConfirmationCode).
//
// Security rules (same as auth.js):
// - The password is sent only to Cognito, never logged, never stored. The page keeps
//   it in memory just long enough to sign in right after the email code is accepted.
// - No localStorage, sessionStorage or cookies.
(function () {
  "use strict";

  const cfg = window.SHRED_PRINT_CONFIG;
  const COGNITO_URL = "https://cognito-idp." + cfg.REGION + ".amazonaws.com/";

  function describe(type) {
    switch (type) {
      case "UsernameExistsException":
        return "That username is taken. Pick another, or sign in if it is yours.";
      case "InvalidPasswordException":
        return "The password is too weak: at least 8 characters, with upper case, lower case and a digit.";
      case "InvalidParameterException":
        return "Check the username and email. The username must not be an email address.";
      case "CodeMismatchException":
        return "That code is wrong. Check the latest email and try again.";
      case "ExpiredCodeException":
        return "That code has expired. Send a new one.";
      case "NotAuthorizedException":
        return "This account is already confirmed. Sign in instead.";
      case "UserNotFoundException":
        return "No sign-up is waiting for that username.";
      case "TooManyRequestsException":
      case "LimitExceededException":
      case "TooManyFailedAttemptsException":
        return "Too many attempts. Wait a few minutes and try again.";
      case "CodeDeliveryFailureException":
        return "The email could not be sent. Check the address and try again.";
      default:
        return "Something went wrong (" + (type || "unknown error") + ").";
    }
  }

  async function call(target, payload) {
    let resp;
    try {
      resp = await fetch(COGNITO_URL, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-amz-json-1.1",
          "X-Amz-Target": "AWSCognitoIdentityProviderService." + target,
        },
        body: JSON.stringify(payload),
        cache: "no-store",
        credentials: "omit",
        referrerPolicy: "no-referrer",
      });
    } catch (_e) {
      throw new Error("Could not reach the sign-up service. Check your internet connection.");
    }
    let data = {};
    try {
      data = await resp.json();
    } catch (_e) {
      /* empty body */
    }
    if (!resp.ok) {
      throw new Error(describe(String(data.__type || "").split("#").pop()));
    }
    return data;
  }

  // Returns { confirmed: boolean, destination: "a***@g***" or "" }.
  async function signUp(username, email, password) {
    const data = await call("SignUp", {
      ClientId: cfg.CLIENT_ID,
      Username: username,
      Password: password,
      UserAttributes: [{ Name: "email", Value: email }],
    });
    const delivery = data.CodeDeliveryDetails || {};
    return { confirmed: data.UserConfirmed === true, destination: String(delivery.Destination || "") };
  }

  async function confirm(username, code) {
    await call("ConfirmSignUp", { ClientId: cfg.CLIENT_ID, Username: username, ConfirmationCode: code });
  }

  async function resend(username) {
    const data = await call("ResendConfirmationCode", { ClientId: cfg.CLIENT_ID, Username: username });
    const delivery = data.CodeDeliveryDetails || {};
    return String(delivery.Destination || "");
  }

  window.ShredSignup = Object.freeze({ signUp: signUp, confirm: confirm, resend: resend });
})();
