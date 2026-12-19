package com.zerotrace.vault.auth

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AuthFormValidatorTest {

    @Test
    fun validateUsernameAcceptsValidAndRejectsEdgeCases() {
        assertNull(AuthFormValidator.validateUsername("abc"))
        assertNull(AuthFormValidator.validateUsername("a".repeat(64)))
        assertNull(AuthFormValidator.validateUsername("alice.dev-1_test"))

        assertEquals(UsernameError.INVALID, AuthFormValidator.validateUsername(""))
        assertEquals(UsernameError.INVALID, AuthFormValidator.validateUsername("ab"))
        assertEquals(UsernameError.INVALID, AuthFormValidator.validateUsername("a".repeat(65)))
        assertEquals(UsernameError.INVALID, AuthFormValidator.validateUsername("alice@example.com"))
        assertEquals(UsernameError.INVALID, AuthFormValidator.validateUsername("alice smith"))
        assertEquals(UsernameError.INVALID, AuthFormValidator.validateUsername(" alice"))
        assertEquals(UsernameError.INVALID, AuthFormValidator.validateUsername("alice "))
        assertEquals(UsernameError.INVALID, AuthFormValidator.validateUsername("alice\n"))
    }

    @Test
    fun validateEmailTrimsAndChecksBasicStructure() {
        assertNull(AuthFormValidator.validateEmail("alice@example.com"))
        assertNull(AuthFormValidator.validateEmail("  alice.test+1@sub.example.co  "))

        assertEquals(EmailError.INVALID, AuthFormValidator.validateEmail(""))
        assertEquals(EmailError.INVALID, AuthFormValidator.validateEmail("   "))
        assertEquals(EmailError.INVALID, AuthFormValidator.validateEmail("alice.example.com"))
        assertEquals(EmailError.INVALID, AuthFormValidator.validateEmail("alice@localhost"))
        assertEquals(EmailError.INVALID, AuthFormValidator.validateEmail("alice smith@example.com"))
        assertEquals(EmailError.INVALID, AuthFormValidator.validateEmail("a@b@c.com"))
    }

    @Test
    fun validatePasswordChecksLengthAndCharacterClasses() {
        assertNull(AuthFormValidator.validatePassword("Passw0rd"))
        assertNull(AuthFormValidator.validatePassword(" Ab1xxxx"))

        assertEquals(PasswordError.TOO_WEAK, AuthFormValidator.validatePassword(""))
        assertEquals(PasswordError.TOO_WEAK, AuthFormValidator.validatePassword("Pa1w0rd")) // 7 chars
        assertEquals(PasswordError.TOO_WEAK, AuthFormValidator.validatePassword("password1")) // no upper
        assertEquals(PasswordError.TOO_WEAK, AuthFormValidator.validatePassword("PASSWORD1")) // no lower
        assertEquals(PasswordError.TOO_WEAK, AuthFormValidator.validatePassword("Password!")) // no digit
    }

    @Test
    fun validateConfirmationCodeAcceptsSixDigitsWithSurroundingWhitespace() {
        assertNull(AuthFormValidator.validateConfirmationCode("123456"))
        assertNull(AuthFormValidator.validateConfirmationCode(" 004291\n"))

        assertEquals(CodeError.INVALID, AuthFormValidator.validateConfirmationCode(""))
        assertEquals(CodeError.INVALID, AuthFormValidator.validateConfirmationCode("12345"))
        assertEquals(CodeError.INVALID, AuthFormValidator.validateConfirmationCode("1234567"))
        assertEquals(CodeError.INVALID, AuthFormValidator.validateConfirmationCode("12345a"))
        assertEquals(CodeError.INVALID, AuthFormValidator.validateConfirmationCode("123 456"))
    }

    @Test
    fun validateSignUpAggregatesFieldErrors() {
        val valid = AuthFormValidator.validateSignUp("alice_01", " alice@example.com ", "Passw0rd!")
        assertTrue(valid.isValid)
        assertNull(valid.usernameError)
        assertNull(valid.emailError)
        assertNull(valid.passwordError)

        val invalid = AuthFormValidator.validateSignUp("alice@example.com", "bad-email", "weak")
        assertFalse(invalid.isValid)
        assertEquals(UsernameError.INVALID, invalid.usernameError)
        assertEquals(EmailError.INVALID, invalid.emailError)
        assertEquals(PasswordError.TOO_WEAK, invalid.passwordError)
    }
}
