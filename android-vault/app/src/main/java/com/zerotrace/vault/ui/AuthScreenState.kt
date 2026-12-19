package com.zerotrace.vault.ui

/** Modes shown inside the signed-out card in `MainActivity`. */
enum class AuthScreenMode {
    SIGN_IN,
    SIGN_UP,
    CONFIRM_EMAIL
}

/** Plain-English error categories mapped from Cognito `__type` error codes. */
enum class AuthErrorKind {
    USERNAME_EXISTS,
    INVALID_PASSWORD,
    INVALID_PARAMETER,
    CODE_MISMATCH,
    EXPIRED_CODE,
    USER_NOT_CONFIRMED,
    NOT_AUTHORIZED,
    USER_NOT_FOUND,
    RATE_LIMITED,
    CODE_DELIVERY_FAILURE,
    GENERIC_REFUSED;

    companion object {
        fun fromCognitoErrorType(errorType: String?): AuthErrorKind = when (errorType) {
            "UsernameExistsException" -> USERNAME_EXISTS
            "InvalidPasswordException" -> INVALID_PASSWORD
            "InvalidParameterException" -> INVALID_PARAMETER
            "CodeMismatchException" -> CODE_MISMATCH
            "ExpiredCodeException" -> EXPIRED_CODE
            "UserNotConfirmedException" -> USER_NOT_CONFIRMED
            "NotAuthorizedException" -> NOT_AUTHORIZED
            "UserNotFoundException" -> USER_NOT_FOUND
            "TooManyRequestsException",
            "LimitExceededException",
            "TooManyFailedAttemptsException" -> RATE_LIMITED
            "CodeDeliveryFailureException" -> CODE_DELIVERY_FAILURE
            else -> GENERIC_REFUSED
        }
    }
}

/**
 * Pure-JVM state model for signed-out authentication screen transitions.
 *
 * Passwords are intentionally NOT stored in this data class so they can never be
 * exposed through `toString()`, equality checks, or retained state copies.
 */
data class AuthScreenState(
    val mode: AuthScreenMode = AuthScreenMode.SIGN_IN,
    val pendingUsername: String = "",
    val maskedDestination: String? = null,
    val hasPendingPassword: Boolean = false
) {
    fun toSignIn(prefillUsername: String = pendingUsername): AuthScreenState = AuthScreenState(
        mode = AuthScreenMode.SIGN_IN,
        pendingUsername = prefillUsername.trim(),
        maskedDestination = null,
        hasPendingPassword = false
    )

    fun toSignUp(): AuthScreenState = AuthScreenState(
        mode = AuthScreenMode.SIGN_UP,
        pendingUsername = "",
        maskedDestination = null,
        hasPendingPassword = false
    )

    fun toConfirmEmail(
        username: String,
        destination: String?,
        hasPassword: Boolean
    ): AuthScreenState = AuthScreenState(
        mode = AuthScreenMode.CONFIRM_EMAIL,
        pendingUsername = username.trim(),
        maskedDestination = destination?.trim()?.takeIf { it.isNotEmpty() },
        hasPendingPassword = hasPassword
    )

    fun onUserNotConfirmedDuringSignIn(username: String): AuthScreenState =
        toConfirmEmail(username = username, destination = null, hasPassword = false)

    fun onResendSucceeded(destination: String?): AuthScreenState = copy(
        maskedDestination = destination?.trim()?.takeIf { it.isNotEmpty() } ?: maskedDestination
    )

    /**
     * Transition after `ConfirmSignUp` succeeds. When [hasPendingPassword] is false,
     * the caller has no in-memory password to auto-sign-in and should show the sign-in
     * screen with [pendingUsername] prefilled.
     */
    fun afterConfirmWithoutAutoSignIn(): AuthScreenState =
        toSignIn(prefillUsername = pendingUsername)
}
