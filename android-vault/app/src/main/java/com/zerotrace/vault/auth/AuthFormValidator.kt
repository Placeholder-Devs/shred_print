package com.zerotrace.vault.auth

enum class UsernameError { INVALID }

enum class EmailError { INVALID }

enum class PasswordError { TOO_WEAK }

enum class CodeError { INVALID }

data class SignUpValidationResult(
    val usernameError: UsernameError? = null,
    val emailError: EmailError? = null,
    val passwordError: PasswordError? = null
) {
    val isValid: Boolean
        get() = usernameError == null && emailError == null && passwordError == null
}

/**
 * Pure-JVM validation rules matching `web-portal/js/shop-form.js` and the Cognito user pool policy.
 *
 * - Username is checked unmodified (rejects spaces and `@`/email addresses).
 * - Email is trimmed before checking.
 * - Password is never trimmed; requires 8+ chars with ASCII lower, upper, and digit.
 * - Confirmation code is trimmed before checking 6 ASCII digits.
 */
object AuthFormValidator {
    val USERNAME_RE = Regex("^[A-Za-z0-9._-]{3,64}$")
    val EMAIL_RE = Regex("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$")
    val CODE_RE = Regex("^[0-9]{6}$")

    private val LOWER_RE = Regex("[a-z]")
    private val UPPER_RE = Regex("[A-Z]")
    private val DIGIT_RE = Regex("[0-9]")

    fun validateUsername(username: String): UsernameError? =
        if (USERNAME_RE.matches(username)) null else UsernameError.INVALID

    fun validateEmail(email: String): EmailError? =
        if (EMAIL_RE.matches(email.trim())) null else EmailError.INVALID

    fun validatePassword(password: String): PasswordError? =
        if (
            password.length >= 8 &&
            LOWER_RE.containsMatchIn(password) &&
            UPPER_RE.containsMatchIn(password) &&
            DIGIT_RE.containsMatchIn(password)
        ) {
            null
        } else {
            PasswordError.TOO_WEAK
        }

    fun validateConfirmationCode(code: String): CodeError? =
        if (CODE_RE.matches(code.trim())) null else CodeError.INVALID

    fun validateSignUp(
        username: String,
        email: String,
        password: String
    ): SignUpValidationResult = SignUpValidationResult(
        usernameError = validateUsername(username),
        emailError = validateEmail(email),
        passwordError = validatePassword(password)
    )
}
