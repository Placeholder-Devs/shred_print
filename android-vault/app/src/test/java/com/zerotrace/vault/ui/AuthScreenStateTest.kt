package com.zerotrace.vault.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AuthScreenStateTest {

    @Test
    fun transitionsCoverSignInSignUpConfirmAndBack() {
        val initial = AuthScreenState()
        assertEquals(AuthScreenMode.SIGN_IN, initial.mode)
        assertFalse(initial.hasPendingPassword)

        val signUp = initial.toSignUp()
        assertEquals(AuthScreenMode.SIGN_UP, signUp.mode)
        assertEquals("", signUp.pendingUsername)
        assertNull(signUp.maskedDestination)

        val confirm = signUp.toConfirmEmail("  alice  ", "a***@g***.com", hasPassword = true)
        assertEquals(AuthScreenMode.CONFIRM_EMAIL, confirm.mode)
        assertEquals("alice", confirm.pendingUsername)
        assertEquals("a***@g***.com", confirm.maskedDestination)
        assertTrue(confirm.hasPendingPassword)

        val backToSignIn = confirm.toSignIn()
        assertEquals(AuthScreenMode.SIGN_IN, backToSignIn.mode)
        assertEquals("alice", backToSignIn.pendingUsername)
        assertNull(backToSignIn.maskedDestination)
        assertFalse(backToSignIn.hasPendingPassword)
    }

    @Test
    fun userNotConfirmedMovesToConfirmWithoutPendingPassword() {
        val confirm = AuthScreenState().onUserNotConfirmedDuringSignIn("  bob ")
        assertEquals(AuthScreenMode.CONFIRM_EMAIL, confirm.mode)
        assertEquals("bob", confirm.pendingUsername)
        assertNull(confirm.maskedDestination)
        assertFalse(confirm.hasPendingPassword)

        val resent = confirm.onResendSucceeded("b***@e***.com")
        assertEquals("b***@e***.com", resent.maskedDestination)
        assertEquals("b***@e***.com", resent.onResendSucceeded("   ").maskedDestination)

        val afterConfirm = resent.afterConfirmWithoutAutoSignIn()
        assertEquals(AuthScreenMode.SIGN_IN, afterConfirm.mode)
        assertEquals("bob", afterConfirm.pendingUsername)
        assertNull(afterConfirm.maskedDestination)
        assertFalse(afterConfirm.hasPendingPassword)
    }

    @Test
    fun mapsAllKnownCognitoErrorTypes() {
        assertEquals(AuthErrorKind.USERNAME_EXISTS, AuthErrorKind.fromCognitoErrorType("UsernameExistsException"))
        assertEquals(AuthErrorKind.INVALID_PASSWORD, AuthErrorKind.fromCognitoErrorType("InvalidPasswordException"))
        assertEquals(AuthErrorKind.INVALID_PARAMETER, AuthErrorKind.fromCognitoErrorType("InvalidParameterException"))
        assertEquals(AuthErrorKind.CODE_MISMATCH, AuthErrorKind.fromCognitoErrorType("CodeMismatchException"))
        assertEquals(AuthErrorKind.EXPIRED_CODE, AuthErrorKind.fromCognitoErrorType("ExpiredCodeException"))
        assertEquals(AuthErrorKind.USER_NOT_CONFIRMED, AuthErrorKind.fromCognitoErrorType("UserNotConfirmedException"))
        assertEquals(AuthErrorKind.NOT_AUTHORIZED, AuthErrorKind.fromCognitoErrorType("NotAuthorizedException"))
        assertEquals(AuthErrorKind.USER_NOT_FOUND, AuthErrorKind.fromCognitoErrorType("UserNotFoundException"))
        assertEquals(AuthErrorKind.RATE_LIMITED, AuthErrorKind.fromCognitoErrorType("TooManyRequestsException"))
        assertEquals(AuthErrorKind.RATE_LIMITED, AuthErrorKind.fromCognitoErrorType("LimitExceededException"))
        assertEquals(AuthErrorKind.RATE_LIMITED, AuthErrorKind.fromCognitoErrorType("TooManyFailedAttemptsException"))
        assertEquals(AuthErrorKind.CODE_DELIVERY_FAILURE, AuthErrorKind.fromCognitoErrorType("CodeDeliveryFailureException"))
        assertEquals(AuthErrorKind.GENERIC_REFUSED, AuthErrorKind.fromCognitoErrorType(null))
        assertEquals(AuthErrorKind.GENERIC_REFUSED, AuthErrorKind.fromCognitoErrorType("SomethingElse"))
    }
}
