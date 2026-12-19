package com.zerotrace.vault

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.OpenableColumns
import android.text.format.DateFormat
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.ColorRes
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.google.android.material.button.MaterialButton
import com.google.android.material.progressindicator.LinearProgressIndicator
import com.google.android.material.textfield.TextInputEditText
import com.zerotrace.vault.auth.AuthFormValidator
import com.zerotrace.vault.auth.CodeError
import com.zerotrace.vault.auth.CognitoAuthClient
import com.zerotrace.vault.auth.EmailError
import com.zerotrace.vault.auth.PasswordError
import com.zerotrace.vault.auth.UsernameError
import com.zerotrace.vault.crypto.CryptoEnvelope
import com.zerotrace.vault.crypto.KeyWrap
import com.zerotrace.vault.net.HttpLocationVerifier
import com.zerotrace.vault.net.LocationDisplay
import com.zerotrace.vault.net.LocationResult
import com.zerotrace.vault.net.LocationStatus
import com.zerotrace.vault.net.LocationVerifier
import com.zerotrace.vault.net.OwnerWebSocketClient
import com.zerotrace.vault.net.VaultApiClient
import com.zerotrace.vault.ui.AuthErrorKind
import com.zerotrace.vault.ui.AuthScreenMode
import com.zerotrace.vault.ui.AuthScreenState
import com.zerotrace.vault.ui.FlowPhase
import com.zerotrace.vault.ui.FlowProblem
import com.zerotrace.vault.ui.PrintFlowState
import com.zerotrace.vault.ui.PrintStep
import com.zerotrace.vault.ui.PrinterPolicy
import com.zerotrace.vault.ui.StepVisual
import com.zerotrace.vault.ui.ThemeViews
import com.zerotrace.vault.ui.Tone
import java.util.Date
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {

    private val executor = Executors.newSingleThreadExecutor()

    // Signed out
    private lateinit var layoutSignedOut: View
    private lateinit var layoutAuthSignIn: View
    private lateinit var editCognitoUsername: TextInputEditText
    private lateinit var editCognitoPassword: TextInputEditText
    private lateinit var textSignInMessage: TextView
    private lateinit var btnSignIn: MaterialButton
    private lateinit var btnGoToSignUp: MaterialButton

    private lateinit var layoutAuthSignUp: View
    private lateinit var editSignUpUsername: TextInputEditText
    private lateinit var editSignUpEmail: TextInputEditText
    private lateinit var editSignUpPassword: TextInputEditText
    private lateinit var textSignUpMessage: TextView
    private lateinit var btnSignUp: MaterialButton
    private lateinit var btnSignUpToSignIn: MaterialButton

    private lateinit var layoutAuthConfirm: View
    private lateinit var textConfirmSubtitle: TextView
    private lateinit var editConfirmCode: TextInputEditText
    private lateinit var textConfirmMessage: TextView
    private lateinit var btnConfirmSignUp: MaterialButton
    private lateinit var btnResendCode: MaterialButton
    private lateinit var btnConfirmBackToSignIn: MaterialButton

    private var authState = AuthScreenState()
    // Held in memory only between SignUp and ConfirmSignUp auto-sign-in; wiped immediately after.
    private var pendingSignUpPassword: CharArray? = null
    private var authGeneration: Int = 0
    private var authBusy: Boolean = false

    // Signed in
    private lateinit var layoutSignedIn: View
    private lateinit var textSignedInAs: TextView
    private lateinit var btnSignOut: MaterialButton
    private lateinit var layoutSteps: LinearLayout
    private lateinit var textBanner: TextView
    private lateinit var cardFlow: LinearLayout
    private lateinit var textCardTitle: TextView
    private lateinit var textCardBody: TextView
    private lateinit var textSelectedDoc: TextView
    private lateinit var textCode: TextView
    private lateinit var textCodeExpires: TextView
    private lateinit var progressFlow: LinearProgressIndicator
    private lateinit var textDetail: TextView
    private lateinit var btnPrimary: MaterialButton
    private lateinit var btnSecondary: MaterialButton

    private val stepCircles = mutableListOf<TextView>()
    private val stepLabels = mutableListOf<TextView>()

    private var activeSession: CognitoAuthClient.AuthSession? = null

    // What the screen shows. Driven only by real events (file picked, pass created,
    // session.paired, kiosk.pubkey, approve/deny, wipe.attested, expiry).
    private var flow = PrintFlowState()
    private var bannerMessage: String? = null
    private var bannerTone: Tone = Tone.BAD
    private var detailMessage: String? = null
    private var pickupCode: String? = null
    private var codeExpiresAtEpochSec: Long? = null
    private var wipeVerifiedZero: Boolean? = null
    // Session of the current/last print pass, kept for the "View receipt" button.
    private var receiptSessionId: String? = null
    // True once the code expired after approval without a wipe report from the kiosk.
    private var printOverdue: Boolean = false

    // One-time K_doc for the current print pass. Kept in memory only until the owner
    // approves (KeyWrap.wrapToBase64(pk_kiosk, key, sessionId) -> WS key-relay),
    // then wiped. Never persisted.
    private var pendingPass: CryptoEnvelope.EncryptedPass? = null
    private var pendingSessionId: String? = null
    private var ownerWsClient: OwnerWebSocketClient? = null
    // Bumped whenever the owner WebSocket is replaced or closed, so late callbacks
    // from an old connection can never change the current screen.
    private var wsGeneration: Int = 0
    private var approveDialog: AlertDialog? = null
    private var selectedUri: Uri? = null
    private var selectedDisplayName: String = ""
    private val mainHandler = Handler(Looper.getMainLooper())
    private var receiptExpiryRunnable: Runnable? = null
    private var pendingLocationPermissionCallback: ((Boolean) -> Unit)? = null
    private var activeLocationListener: LocationListener? = null

    // FINE and COARSE together: Android 12+ drops a FINE-only request without asking.
    private val requestLocationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { results: Map<String, Boolean> ->
        val callback = pendingLocationPermissionCallback
        pendingLocationPermissionCallback = null
        callback?.invoke(results.values.any { it })
    }

    private fun hasPermission(permission: String): Boolean =
        ContextCompat.checkSelfPermission(this, permission) == PackageManager.PERMISSION_GRANTED

    // Storage Access Framework ACTION_OPEN_DOCUMENT picker for PDF and images
    private val openDocumentLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null && flow.canChooseFile) {
            selectedUri = uri
            selectedDisplayName = queryDisplayName(uri)
            bannerMessage = null
            flow = PrintFlowState(FlowPhase.FILE_READY)
            render()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        val paper = ContextCompat.getColor(this, R.color.paper)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.light(paper, paper),
            navigationBarStyle = SystemBarStyle.light(paper, paper)
        )
        setContentView(R.layout.activity_main)

        val root = findViewById<View>(R.id.rootScroll)
        ViewCompat.setOnApplyWindowInsetsListener(root) { v, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.ime()
            )
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }

        layoutSignedOut = findViewById(R.id.layoutSignedOut)
        layoutAuthSignIn = findViewById(R.id.layoutAuthSignIn)
        editCognitoUsername = findViewById(R.id.editCognitoUsername)
        editCognitoPassword = findViewById(R.id.editCognitoPassword)
        textSignInMessage = findViewById(R.id.textSignInMessage)
        btnSignIn = findViewById(R.id.btnSignIn)
        btnGoToSignUp = findViewById(R.id.btnGoToSignUp)

        layoutAuthSignUp = findViewById(R.id.layoutAuthSignUp)
        editSignUpUsername = findViewById(R.id.editSignUpUsername)
        editSignUpEmail = findViewById(R.id.editSignUpEmail)
        editSignUpPassword = findViewById(R.id.editSignUpPassword)
        textSignUpMessage = findViewById(R.id.textSignUpMessage)
        btnSignUp = findViewById(R.id.btnSignUp)
        btnSignUpToSignIn = findViewById(R.id.btnSignUpToSignIn)

        layoutAuthConfirm = findViewById(R.id.layoutAuthConfirm)
        textConfirmSubtitle = findViewById(R.id.textConfirmSubtitle)
        editConfirmCode = findViewById(R.id.editConfirmCode)
        textConfirmMessage = findViewById(R.id.textConfirmMessage)
        btnConfirmSignUp = findViewById(R.id.btnConfirmSignUp)
        btnResendCode = findViewById(R.id.btnResendCode)
        btnConfirmBackToSignIn = findViewById(R.id.btnConfirmBackToSignIn)

        layoutSignedIn = findViewById(R.id.layoutSignedIn)
        textSignedInAs = findViewById(R.id.textSignedInAs)
        btnSignOut = findViewById(R.id.btnSignOut)
        layoutSteps = findViewById(R.id.layoutSteps)
        textBanner = findViewById(R.id.textBanner)
        cardFlow = findViewById(R.id.cardFlow)
        textCardTitle = findViewById(R.id.textCardTitle)
        textCardBody = findViewById(R.id.textCardBody)
        textSelectedDoc = findViewById(R.id.textSelectedDoc)
        textCode = findViewById(R.id.textCode)
        textCodeExpires = findViewById(R.id.textCodeExpires)
        progressFlow = findViewById(R.id.progressFlow)
        textDetail = findViewById(R.id.textDetail)
        btnPrimary = findViewById(R.id.btnPrimary)
        btnSecondary = findViewById(R.id.btnSecondary)

        buildStepBar()

        btnSignIn.setOnClickListener { handleSignIn() }
        editCognitoPassword.setOnEditorActionListener { _, actionId, _ ->
            if (actionId == EditorInfo.IME_ACTION_DONE) {
                handleSignIn()
                true
            } else {
                false
            }
        }
        btnGoToSignUp.setOnClickListener { switchToSignUp() }
        btnSignUp.setOnClickListener { handleSignUp() }
        editSignUpPassword.setOnEditorActionListener { _, actionId, _ ->
            if (actionId == EditorInfo.IME_ACTION_DONE) {
                handleSignUp()
                true
            } else {
                false
            }
        }
        btnSignUpToSignIn.setOnClickListener { switchToSignIn(clearBanners = true) }
        btnConfirmSignUp.setOnClickListener { handleConfirmSignUp() }
        editConfirmCode.setOnEditorActionListener { _, actionId, _ ->
            if (actionId == EditorInfo.IME_ACTION_DONE) {
                handleConfirmSignUp()
                true
            } else {
                false
            }
        }
        btnResendCode.setOnClickListener { handleResendCode() }
        btnConfirmBackToSignIn.setOnClickListener { switchToSignIn(clearBanners = true) }
        btnSignOut.setOnClickListener { handleSignOut() }

        render()
    }

    // ---------------------------------------------------------------- sign in / up / out

    private fun clearPendingSignUpPassword() {
        pendingSignUpPassword?.fill('\u0000')
        pendingSignUpPassword = null
    }

    private fun clearAuthInputs() {
        editCognitoPassword.setText("")
        editSignUpPassword.setText("")
        editConfirmCode.setText("")
    }

    private fun clearAuthBanners() {
        textSignInMessage.visibility = View.GONE
        textSignUpMessage.visibility = View.GONE
        textConfirmMessage.visibility = View.GONE
    }

    private fun setAuthBusy(busy: Boolean) {
        authBusy = busy
        btnSignIn.isEnabled = !busy
        btnGoToSignUp.isEnabled = !busy
        btnSignUp.isEnabled = !busy
        btnSignUpToSignIn.isEnabled = !busy
        btnConfirmSignUp.isEnabled = !busy
        btnResendCode.isEnabled = !busy
        btnConfirmBackToSignIn.isEnabled = !busy
        if (!busy) {
            btnSignIn.text = getString(R.string.btn_sign_in)
            btnSignUp.text = getString(R.string.btn_create_account)
            btnConfirmSignUp.text = getString(R.string.btn_confirm_and_sign_in)
            btnResendCode.text = getString(R.string.btn_resend_code)
        }
    }

    private fun switchToSignUp() {
        if (authBusy) return
        authGeneration++
        clearPendingSignUpPassword()
        clearAuthInputs()
        clearAuthBanners()
        authState = authState.toSignUp()
        render()
    }

    private fun switchToSignIn(prefillUsername: String = authState.pendingUsername, clearBanners: Boolean = false) {
        if (authBusy) return
        authGeneration++
        clearPendingSignUpPassword()
        clearAuthInputs()
        if (clearBanners) clearAuthBanners()
        authState = authState.toSignIn(prefillUsername)
        if (authState.pendingUsername.isNotEmpty()) {
            editCognitoUsername.setText(authState.pendingUsername)
        }
        render()
    }

    private fun handleSignIn() {
        if (authBusy) return
        // Cognito sign-in only. Dev auth (X-ZeroTrace-Dev-Auth) is off on the shared backend.
        val username = editCognitoUsername.text?.toString()?.trim().orEmpty()
        val password = editCognitoPassword.text?.toString().orEmpty()
        if (username.isEmpty() || password.isEmpty()) {
            ThemeViews.showBanner(textSignInMessage, getString(R.string.sign_in_missing), Tone.BAD)
            return
        }

        val authClient = CognitoAuthClient(region = BuildConfig.COGNITO_REGION)
        val gen = ++authGeneration
        textSignInMessage.visibility = View.GONE
        setAuthBusy(true)
        btnSignIn.text = getString(R.string.signing_in)

        executor.execute {
            try {
                val session = authClient.signInWithCognito(
                    BuildConfig.COGNITO_CLIENT_ID,
                    username,
                    password
                )
                runOnUiThread {
                    if (gen != authGeneration) return@runOnUiThread
                    activeSession = session
                    clearPendingSignUpPassword()
                    clearAuthInputs()
                    clearAuthBanners()
                    authState = AuthScreenState()
                    setAuthBusy(false)
                    resetFlow()
                    render()
                }
            } catch (e: Exception) {
                runOnUiThread {
                    if (gen != authGeneration) return@runOnUiThread
                    activeSession = null
                    setAuthBusy(false)
                    if (e is CognitoAuthClient.AuthException && e.errorType == "UserNotConfirmedException") {
                        clearPendingSignUpPassword()
                        clearAuthInputs()
                        clearAuthBanners()
                        authState = authState.onUserNotConfirmedDuringSignIn(username)
                        ThemeViews.showBanner(
                            textConfirmMessage,
                            getString(R.string.error_user_not_confirmed),
                            Tone.INFO
                        )
                        render()
                        return@runOnUiThread
                    }
                    ThemeViews.showBanner(
                        textSignInMessage,
                        getString(R.string.sign_in_failed, reasonFor(e)),
                        Tone.BAD
                    )
                    render()
                }
            }
        }
    }

    private fun handleSignUp() {
        if (authBusy) return
        val username = editSignUpUsername.text?.toString()?.trim().orEmpty()
        val email = editSignUpEmail.text?.toString()?.trim().orEmpty()
        val password = editSignUpPassword.text?.toString().orEmpty()

        val validation = AuthFormValidator.validateSignUp(username, email, password)
        if (!validation.isValid) {
            val messageRes = when {
                validation.usernameError == UsernameError.INVALID -> R.string.validation_username_invalid
                validation.emailError == EmailError.INVALID -> R.string.validation_email_invalid
                validation.passwordError == PasswordError.TOO_WEAK -> R.string.validation_password_weak
                else -> R.string.error_invalid_parameter
            }
            ThemeViews.showBanner(textSignUpMessage, getString(messageRes), Tone.BAD)
            return
        }

        val authClient = CognitoAuthClient(region = BuildConfig.COGNITO_REGION)
        val gen = ++authGeneration
        textSignUpMessage.visibility = View.GONE
        setAuthBusy(true)
        btnSignUp.text = getString(R.string.creating_account)

        executor.execute {
            try {
                val result = authClient.signUpWithCognito(
                    BuildConfig.COGNITO_CLIENT_ID,
                    username,
                    email,
                    password
                )
                if (result.userConfirmed) {
                    val session = authClient.signInWithCognito(
                        BuildConfig.COGNITO_CLIENT_ID,
                        username,
                        password
                    )
                    runOnUiThread {
                        if (gen != authGeneration) return@runOnUiThread
                        activeSession = session
                        clearPendingSignUpPassword()
                        clearAuthInputs()
                        clearAuthBanners()
                        authState = AuthScreenState()
                        setAuthBusy(false)
                        resetFlow()
                        render()
                    }
                    return@execute
                }
                val pwChars = password.toCharArray()
                runOnUiThread {
                    if (gen != authGeneration) {
                        pwChars.fill('\u0000')
                        return@runOnUiThread
                    }
                    clearPendingSignUpPassword()
                    pendingSignUpPassword = pwChars
                    editSignUpPassword.setText("")
                    editConfirmCode.setText("")
                    clearAuthBanners()
                    authState = authState.toConfirmEmail(
                        username = username,
                        destination = result.destination,
                        hasPassword = true
                    )
                    setAuthBusy(false)
                    render()
                }
            } catch (e: Exception) {
                runOnUiThread {
                    if (gen != authGeneration) return@runOnUiThread
                    setAuthBusy(false)
                    ThemeViews.showBanner(textSignUpMessage, authErrorMessage(e, forConfirm = false), Tone.BAD)
                    render()
                }
            }
        }
    }

    private fun handleConfirmSignUp() {
        if (authBusy) return
        val code = editConfirmCode.text?.toString()?.trim().orEmpty()
        if (AuthFormValidator.validateConfirmationCode(code) == CodeError.INVALID) {
            ThemeViews.showBanner(textConfirmMessage, getString(R.string.validation_code_invalid), Tone.BAD)
            return
        }
        val username = authState.pendingUsername
        if (username.isEmpty()) {
            switchToSignIn(clearBanners = true)
            return
        }

        val authClient = CognitoAuthClient(region = BuildConfig.COGNITO_REGION)
        val gen = ++authGeneration
        // Take ownership of the temporary password array and wipe it in finally.
        val pwChars = pendingSignUpPassword
        pendingSignUpPassword = null
        textConfirmMessage.visibility = View.GONE
        setAuthBusy(true)
        btnConfirmSignUp.text = getString(R.string.confirming_account)

        executor.execute {
            var session: CognitoAuthClient.AuthSession? = null
            var confirmSucceeded = false
            var autoSignInFailed = false
            var confirmError: Exception? = null
            try {
                authClient.confirmSignUp(BuildConfig.COGNITO_CLIENT_ID, username, code)
                confirmSucceeded = true
                if (pwChars != null) {
                    val tempPassword = String(pwChars)
                    try {
                        session = authClient.signInWithCognito(
                            BuildConfig.COGNITO_CLIENT_ID,
                            username,
                            tempPassword
                        )
                    } catch (_: Exception) {
                        autoSignInFailed = true
                    }
                }
            } catch (e: Exception) {
                confirmError = e
            } finally {
                if (confirmSucceeded || pwChars == null) {
                    pwChars?.fill('\u0000')
                }
            }

            runOnUiThread {
                if (gen != authGeneration) {
                    pwChars?.fill('\u0000')
                    return@runOnUiThread
                }
                setAuthBusy(false)
                if (!confirmSucceeded) {
                    // Keep pending password only while user retries a mistyped/expired code.
                    if (pwChars != null) pendingSignUpPassword = pwChars
                    ThemeViews.showBanner(
                        textConfirmMessage,
                        authErrorMessage(confirmError ?: IllegalStateException(), forConfirm = true),
                        Tone.BAD
                    )
                    render()
                    return@runOnUiThread
                }
                if (session != null) {
                    activeSession = session
                    clearPendingSignUpPassword()
                    clearAuthInputs()
                    clearAuthBanners()
                    authState = AuthScreenState()
                    resetFlow()
                    render()
                } else {
                    clearPendingSignUpPassword()
                    clearAuthInputs()
                    clearAuthBanners()
                    authState = authState.afterConfirmWithoutAutoSignIn()
                    editCognitoUsername.setText(authState.pendingUsername)
                    ThemeViews.showBanner(
                        textSignInMessage,
                        getString(R.string.account_confirmed_sign_in),
                        if (autoSignInFailed) Tone.INFO else Tone.OK
                    )
                    render()
                }
            }
        }
    }

    private fun handleResendCode() {
        if (authBusy) return
        val username = authState.pendingUsername
        if (username.isEmpty()) {
            switchToSignIn(clearBanners = true)
            return
        }

        val authClient = CognitoAuthClient(region = BuildConfig.COGNITO_REGION)
        val gen = ++authGeneration
        textConfirmMessage.visibility = View.GONE
        setAuthBusy(true)
        btnResendCode.text = getString(R.string.resending_code)

        executor.execute {
            try {
                val dest = authClient.resendConfirmationCode(BuildConfig.COGNITO_CLIENT_ID, username)
                runOnUiThread {
                    if (gen != authGeneration) return@runOnUiThread
                    authState = authState.onResendSucceeded(dest)
                    setAuthBusy(false)
                    val msg = if (!dest.isNullOrBlank()) {
                        getString(R.string.code_resent_with_dest, dest)
                    } else {
                        getString(R.string.code_resent_generic)
                    }
                    ThemeViews.showBanner(textConfirmMessage, msg, Tone.OK)
                    render()
                }
            } catch (e: Exception) {
                runOnUiThread {
                    if (gen != authGeneration) return@runOnUiThread
                    setAuthBusy(false)
                    ThemeViews.showBanner(textConfirmMessage, authErrorMessage(e, forConfirm = true), Tone.BAD)
                    render()
                }
            }
        }
    }

    private fun authErrorMessage(e: Exception, forConfirm: Boolean): String = when (e) {
        is CognitoAuthClient.AuthException -> when (AuthErrorKind.fromCognitoErrorType(e.errorType)) {
            AuthErrorKind.USERNAME_EXISTS -> getString(R.string.error_username_exists)
            AuthErrorKind.INVALID_PASSWORD -> getString(R.string.error_invalid_password)
            AuthErrorKind.INVALID_PARAMETER -> getString(R.string.error_invalid_parameter)
            AuthErrorKind.CODE_MISMATCH -> getString(R.string.error_code_mismatch)
            AuthErrorKind.EXPIRED_CODE -> getString(R.string.error_expired_code)
            AuthErrorKind.USER_NOT_CONFIRMED -> getString(R.string.error_user_not_confirmed)
            AuthErrorKind.NOT_AUTHORIZED -> getString(
                if (forConfirm) R.string.error_not_authorized_confirm else R.string.error_wrong_login
            )
            AuthErrorKind.USER_NOT_FOUND -> getString(
                if (forConfirm) R.string.error_user_not_found_confirm else R.string.error_wrong_login
            )
            AuthErrorKind.RATE_LIMITED -> getString(R.string.error_rate_limited)
            AuthErrorKind.CODE_DELIVERY_FAILURE -> getString(R.string.error_code_delivery_failure)
            AuthErrorKind.GENERIC_REFUSED -> getString(R.string.error_sign_in_refused)
        }
        is java.io.IOException -> getString(R.string.error_network)
        else -> getString(R.string.error_unknown)
    }

    /**
     * Short, plain reason for the user. Never shows raw server bodies: an S3 error body can
     * echo the presigned URL's signed query (incl. the session token), Cognito bodies are noise.
     */
    private fun reasonFor(e: Exception): String = when (e) {
        is CognitoAuthClient.AuthException -> authErrorMessage(e, forConfirm = false)
        is VaultApiClient.VaultApiException -> getString(R.string.error_http, e.statusCode)
        is java.io.IOException -> getString(R.string.error_network)
        else -> e.message?.takeIf { it.isNotBlank() } ?: getString(R.string.error_unknown)
    }

    private fun handleSignOut() {
        authGeneration++
        resetFlow()
        activeSession = null
        clearPendingSignUpPassword()
        clearAuthInputs()
        clearAuthBanners()
        authState = AuthScreenState()
        setAuthBusy(false)
        render()
    }

    // ---------------------------------------------------------------- flow actions

    private fun launchPicker() {
        if (!flow.canChooseFile) return
        openDocumentLauncher.launch(arrayOf("application/pdf", "image/*"))
    }

    private fun scrubSensitiveUiText() {
        if (::textSelectedDoc.isInitialized) textSelectedDoc.text = ""
        if (::textCode.isInitialized) textCode.text = ""
        if (::textCodeExpires.isInitialized) textCodeExpires.text = ""
        if (::textDetail.isInitialized) textDetail.text = ""
        if (::textBanner.isInitialized) textBanner.text = ""
        if (::textSignedInAs.isInitialized) textSignedInAs.text = ""
    }

    /** Wipes everything from the current pass and goes back to "Choose a document". */
    private fun resetFlow() {
        clearPendingPass()
        selectedUri = null
        selectedDisplayName = ""
        pickupCode = null
        codeExpiresAtEpochSec = null
        wipeVerifiedZero = null
        receiptSessionId = null
        printOverdue = false
        bannerMessage = null
        detailMessage = null
        scrubSensitiveUiText()
        flow = PrintFlowState()
    }

    private fun startOver() {
        resetFlow()
        render()
    }

    /** Cancels a code that has not been used yet. K_doc is wiped, so the code can never print. */
    private fun cancelCode() {
        clearPendingPass()
        pickupCode = null
        codeExpiresAtEpochSec = null
        receiptSessionId = null
        bannerMessage = null
        detailMessage = null
        flow = PrintFlowState(if (selectedUri != null) FlowPhase.FILE_READY else FlowPhase.CHOOSE_FILE)
        render()
    }

    private fun handleEncryptAndUpload() {
        val session = activeSession ?: return
        val uri = selectedUri ?: return
        val apiBaseUrl = BuildConfig.API_BASE_URL.trim()

        clearPendingPass()
        bannerMessage = null
        detailMessage = null
        flow = flow.advanceTo(FlowPhase.CREATING)
        render()

        executor.execute {
            var plaintext: ByteArray? = null
            var encrypted: CryptoEnvelope.EncryptedPass? = null
            try {
                plaintext = contentResolver.openInputStream(uri)?.use { it.readBytes() }
                    ?: throw IllegalStateException("Unable to open the selected file")

                // Clean Print default: the original bytes are encrypted unmodified.
                encrypted = CryptoEnvelope.encrypt(plaintext)
                CryptoEnvelope.wipe(plaintext)
                plaintext = null

                val authConfig = VaultApiClient.AuthConfig(
                    useDevAuthHeader = session.isDevAuth,
                    devUserId = if (session.isDevAuth) session.userId else null,
                    jwtToken = session.idToken ?: session.accessToken
                )
                val pass = VaultApiClient(baseUrl = apiBaseUrl).createPrintPass(
                    ownerId = session.userId,
                    ciphertextEnvelope = encrypted.envelope,
                    auth = authConfig
                )
                // Ciphertext is uploaded; drop our copy but keep K_doc for approval.
                CryptoEnvelope.wipe(encrypted.envelope)
                val heldPass = encrypted
                encrypted = null

                runOnUiThread {
                    if (activeSession !== session || flow.phase != FlowPhase.CREATING) {
                        // Signed out or started over while uploading: drop the key.
                        heldPass?.wipeAll()
                        return@runOnUiThread
                    }
                    pendingPass = heldPass
                    pendingSessionId = pass.sessionId
                    receiptSessionId = pass.sessionId
                    pickupCode = pass.code
                    codeExpiresAtEpochSec = pass.expiresAt
                    flow = flow.advanceTo(FlowPhase.WAITING_FOR_KIOSK)
                    render()
                    connectOwnerWebSocket(pass.sessionId, session)
                    scheduleReceiptExpiryTimer(pass.sessionId, pass.expiresAt)
                }
            } catch (e: Exception) {
                CryptoEnvelope.wipe(plaintext)
                encrypted?.wipeAll()
                runOnUiThread {
                    if (flow.phase != FlowPhase.CREATING) return@runOnUiThread
                    bannerMessage = getString(R.string.upload_failed, reasonFor(e))
                    bannerTone = Tone.BAD
                    flow = PrintFlowState(FlowPhase.FILE_READY)
                    render()
                }
            }
        }
    }

    private fun failFlow(message: String?) {
        if (flow.isFinished) return
        clearPendingPass()
        selectedUri = null
        selectedDisplayName = ""
        if (::textSelectedDoc.isInitialized) textSelectedDoc.text = ""
        bannerMessage = message
        bannerTone = Tone.BAD
        flow = flow.fail(FlowProblem.FAILED)
        render()
    }

    private fun connectOwnerWebSocket(sessionId: String, session: CognitoAuthClient.AuthSession) {
        val accessToken = session.accessToken?.takeIf { it.isNotBlank() } ?: run {
            failFlow(getString(R.string.ws_needs_sign_in))
            return
        }
        ownerWsClient?.close()
        val generation = ++wsGeneration
        fun isCurrent() = generation == wsGeneration

        val wsClient = OwnerWebSocketClient(
            wsBaseUrl = BuildConfig.WS_URL,
            sessionId = sessionId,
            accessToken = accessToken,
            listener = object : OwnerWebSocketClient.Listener {
                override fun onConnected() {
                    runOnUiThread {
                        if (!isCurrent() || flow.isFinished) return@runOnUiThread
                        detailMessage = if (flow.phase == FlowPhase.WAITING_FOR_KIOSK) {
                            getString(R.string.ws_connected)
                        } else {
                            null
                        }
                        render()
                    }
                }

                override fun onSessionPaired(event: OwnerWebSocketClient.SessionPairedEvent) {
                    runOnUiThread {
                        if (!isCurrent()) return@runOnUiThread
                        detailMessage = null
                        flow = flow.advanceTo(FlowPhase.PAIRED)
                        render()
                    }
                }

                override fun onKioskPubkey(event: OwnerWebSocketClient.KioskPubkeyEvent) {
                    runOnUiThread {
                        if (!isCurrent() || flow.isFinished) return@runOnUiThread
                        // Only ask once, before approval. After approval K_doc is already wiped.
                        if (flow.phase.ordinal > FlowPhase.PAIRED.ordinal) return@runOnUiThread
                        detailMessage = null
                        flow = flow.advanceTo(FlowPhase.PAIRED)
                        render()
                        showApprovePrintDialog(event)
                    }
                }

                override fun onWipeAttested(event: OwnerWebSocketClient.WipeAttestedEvent) {
                    runOnUiThread {
                        if (!isCurrent()) return@runOnUiThread
                        cancelReceiptExpiryTimer()
                        wsGeneration++
                        ownerWsClient?.close()
                        ownerWsClient = null
                        pendingPass?.wipeAll()
                        pendingPass = null
                        pendingSessionId = null
                        selectedUri = null
                        selectedDisplayName = ""
                        if (::textSelectedDoc.isInitialized) textSelectedDoc.text = ""
                        wipeVerifiedZero = event.verifiedZero
                        detailMessage = null
                        flow = flow.advanceTo(FlowPhase.WIPED)
                        render()
                    }
                }

                override fun onRejected(statusCode: Int, message: String) {
                    runOnUiThread {
                        if (!isCurrent() || flow.isFinished) return@runOnUiThread
                        failFlow(PrintFlowState.rejectionMessage(statusCode))
                    }
                }

                override fun onReconnecting(attempt: Int, delayMs: Long) {
                    runOnUiThread {
                        if (!isCurrent() || flow.isFinished) return@runOnUiThread
                        detailMessage = getString(R.string.ws_reconnecting)
                        render()
                    }
                }

                override fun onError(message: String) {
                    runOnUiThread {
                        if (!isCurrent() || flow.isFinished) return@runOnUiThread
                        detailMessage = getString(R.string.ws_problem)
                        render()
                    }
                }
            }
        )
        ownerWsClient = wsClient
        wsClient.connect()
    }

    // ---------------------------------------------------------------- approve dialog

    private fun showApprovePrintDialog(
        event: OwnerWebSocketClient.KioskPubkeyEvent,
        locationVerifierOverride: LocationVerifier? = null
    ) {
        approveDialog?.dismiss()
        val dialogView = layoutInflater.inflate(R.layout.dialog_approve_print, null)
        val textPrinterName = dialogView.findViewById<TextView>(R.id.textPrinterName)
        val textPrinterClass = dialogView.findViewById<TextView>(R.id.textPrinterClass)
        val textPrinterTlsStatus = dialogView.findViewById<TextView>(R.id.textPrinterTlsStatus)
        val textLocationStatus = dialogView.findViewById<TextView>(R.id.textLocationStatus)
        val textPrinterWarning = dialogView.findViewById<TextView>(R.id.textPrinterWarning)
        val textSasCode = dialogView.findViewById<TextView>(R.id.textSasCode)
        val btnApprove = dialogView.findViewById<MaterialButton>(R.id.btnApprovePrint)
        val btnDeny = dialogView.findViewById<MaterialButton>(R.id.btnDenyPrint)

        textPrinterName.text = getString(R.string.approve_printer, event.printerName)
        textPrinterClass.text = getString(R.string.approve_class, event.printerClass)
        val (tlsTextRes, tlsTone) = when (event.printerTlsMode) {
            "ipps_pinned" -> R.string.approve_tls_ipps_pinned to Tone.OK
            "ipps_unpinned" -> R.string.approve_tls_ipps_unpinned to Tone.WARN
            "ipp_plaintext" -> R.string.approve_tls_ipp_plaintext to Tone.WARN
            else -> R.string.approve_tls_unknown to Tone.NEUTRAL
        }
        textPrinterTlsStatus.text = getString(tlsTextRes)
        ThemeViews.applyTone(textPrinterTlsStatus, tlsTone)
        textLocationStatus.text = getString(R.string.checking_location)
        ThemeViews.applyTone(textLocationStatus, Tone.NEUTRAL)

        // Visual SAS bound to (session_id, pk_kiosk) lets the owner detect active MITM key swaps.
        val sasCode = pendingSessionId?.let { sid ->
            try {
                KeyWrap.deriveSasFromBase64(sid, event.pkKioskB64)
            } catch (_: Exception) {
                null
            }
        }
        if (sasCode != null) {
            textSasCode.text = sasCode
            textSasCode.textSize = 28f
            textSasCode.setTextColor(color(R.color.ink))
            btnApprove.isEnabled = true
        } else {
            textSasCode.text = getString(R.string.approve_sas_unavailable)
            textSasCode.textSize = 14f
            textSasCode.setTextColor(color(R.color.bad))
            btnApprove.isEnabled = false
        }

        val warning = PrinterPolicy.warningMessage(event.printerClass)
        if (warning != null) {
            ThemeViews.showBanner(textPrinterWarning, warning, Tone.WARN)
        } else {
            textPrinterWarning.visibility = View.GONE
        }

        val dialog = AlertDialog.Builder(this)
            .setView(dialogView)
            .setCancelable(false)
            .create()

        btnApprove.setOnClickListener {
            btnApprove.isEnabled = false
            btnDeny.isEnabled = false
            stopLocationUpdates()
            handleApprovePrint(event, dialog)
        }
        btnDeny.setOnClickListener {
            btnApprove.isEnabled = false
            btnDeny.isEnabled = false
            stopLocationUpdates()
            handleDenyPrint(dialog)
        }
        dialog.setOnDismissListener {
            // onDismiss is delivered later via a Handler; if a newer dialog replaced this one
            // (repeated kiosk.pubkey), don't stop the newer dialog's location check.
            if (approveDialog == null || approveDialog === dialog) {
                stopLocationUpdates()
                pendingLocationPermissionCallback = null
            }
        }

        dialog.show()
        dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        approveDialog = dialog

        startModalLocationCheck(textLocationStatus, dialog, locationVerifierOverride)
    }

    private fun startModalLocationCheck(
        textLocationStatus: TextView,
        dialog: AlertDialog,
        locationVerifierOverride: LocationVerifier?
    ) {
        val granted = hasPermission(Manifest.permission.ACCESS_FINE_LOCATION) ||
            hasPermission(Manifest.permission.ACCESS_COARSE_LOCATION)

        if (granted) {
            fetchDeviceLocationAndVerify(textLocationStatus, dialog, locationVerifierOverride)
            return
        }

        textLocationStatus.text = getString(R.string.requesting_location)
        pendingLocationPermissionCallback = { isGranted ->
            if (!dialog.isShowing) {
                // Modal already closed by Approve/Deny.
            } else if (isGranted) {
                fetchDeviceLocationAndVerify(textLocationStatus, dialog, locationVerifierOverride)
            } else {
                applyLocationResult(textLocationStatus, LocationResult(LocationStatus.UNVERIFIED, null))
            }
        }
        requestLocationPermissionLauncher.launch(
            arrayOf(
                Manifest.permission.ACCESS_FINE_LOCATION,
                Manifest.permission.ACCESS_COARSE_LOCATION
            )
        )
    }

    @SuppressLint("MissingPermission")
    private fun fetchDeviceLocationAndVerify(
        textLocationStatus: TextView,
        dialog: AlertDialog,
        locationVerifierOverride: LocationVerifier?
    ) {
        if (locationVerifierOverride != null) {
            submitLocationVerification(0.0, 0.0, textLocationStatus, dialog, locationVerifierOverride)
            return
        }

        val lm = getSystemService(Context.LOCATION_SERVICE) as? LocationManager
        if (lm == null) {
            applyLocationResult(textLocationStatus, LocationResult(LocationStatus.UNVERIFIED, null))
            return
        }

        // With only "approximate" (COARSE) granted, the GPS provider throws SecurityException,
        // so try each provider on its own and fall back to the network provider.
        val fine = hasPermission(Manifest.permission.ACCESS_FINE_LOCATION)
        fun lastKnownFrom(provider: String): Location? = try {
            lm.getLastKnownLocation(provider)
        } catch (_: Exception) {
            null
        }
        val lastKnown = (if (fine) lastKnownFrom(LocationManager.GPS_PROVIDER) else null)
            ?: lastKnownFrom(LocationManager.NETWORK_PROVIDER)

        if (lastKnown != null) {
            submitLocationVerification(
                lastKnown.latitude,
                lastKnown.longitude,
                textLocationStatus,
                dialog,
                null
            )
            return
        }

        val provider = when {
            fine && lm.isProviderEnabled(LocationManager.GPS_PROVIDER) -> LocationManager.GPS_PROVIDER
            lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER) -> LocationManager.NETWORK_PROVIDER
            else -> null
        }

        if (provider == null) {
            applyLocationResult(textLocationStatus, LocationResult(LocationStatus.UNVERIFIED, null))
            return
        }

        var completed = false
        val timeoutRunnable = Runnable {
            if (!completed) {
                completed = true
                stopLocationUpdates()
                if (dialog.isShowing) {
                    applyLocationResult(
                        textLocationStatus,
                        LocationResult(LocationStatus.UNVERIFIED, null)
                    )
                }
            }
        }

        val listener = object : LocationListener {
            override fun onLocationChanged(location: Location) {
                if (completed) return
                completed = true
                mainHandler.removeCallbacks(timeoutRunnable)
                stopLocationUpdates()
                if (dialog.isShowing) {
                    submitLocationVerification(
                        location.latitude,
                        location.longitude,
                        textLocationStatus,
                        dialog,
                        null
                    )
                }
            }

            override fun onProviderDisabled(provider: String) {}
            override fun onProviderEnabled(provider: String) {}
            @Deprecated("Deprecated in Java")
            override fun onStatusChanged(provider: String?, status: Int, extras: Bundle?) {}
        }

        activeLocationListener = listener
        try {
            lm.requestLocationUpdates(provider, 0L, 0f, listener, Looper.getMainLooper())
            mainHandler.postDelayed(timeoutRunnable, 3_000L)
        } catch (_: Exception) {
            stopLocationUpdates()
            applyLocationResult(textLocationStatus, LocationResult(LocationStatus.UNVERIFIED, null))
        }
    }

    private fun submitLocationVerification(
        lat: Double,
        lng: Double,
        textLocationStatus: TextView,
        dialog: AlertDialog,
        locationVerifierOverride: LocationVerifier?
    ) {
        val session = activeSession
        val sessionId = pendingSessionId
        val apiBaseUrl = BuildConfig.API_BASE_URL.trim()

        // HttpLocationVerifier fetches only the shop's public geofence and evaluates Haversine
        // distance locally on this device; user lat/lng are never sent over the network.
        val verifier: LocationVerifier = locationVerifierOverride ?: run {
            if (session == null || sessionId == null || apiBaseUrl.isEmpty()) {
                applyLocationResult(textLocationStatus, LocationResult(LocationStatus.UNVERIFIED, null))
                return
            }
            HttpLocationVerifier(baseUrl = apiBaseUrl)
        }

        val auth = if (session != null) {
            VaultApiClient.AuthConfig(
                useDevAuthHeader = session.isDevAuth,
                devUserId = if (session.isDevAuth) session.userId else null,
                jwtToken = session.idToken ?: session.accessToken
            )
        } else {
            VaultApiClient.AuthConfig(useDevAuthHeader = true, devUserId = "debug-fake")
        }

        executor.execute {
            val result = verifier.verifyLocation(
                sessionId = sessionId ?: "debug-session",
                lat = lat,
                lng = lng,
                auth = auth
            )
            runOnUiThread {
                if (dialog.isShowing) {
                    applyLocationResult(textLocationStatus, result)
                }
            }
        }
    }

    private fun applyLocationResult(textLocationStatus: TextView, result: LocationResult) {
        textLocationStatus.text = LocationDisplay.formatStatusText(result)
        val tone = when (result.status) {
            LocationStatus.VERIFIED -> Tone.OK
            LocationStatus.TOO_FAR -> Tone.BAD
            LocationStatus.UNVERIFIED -> Tone.NEUTRAL
        }
        ThemeViews.applyTone(textLocationStatus, tone)
    }

    private fun stopLocationUpdates() {
        val listener = activeLocationListener ?: return
        activeLocationListener = null
        val lm = getSystemService(Context.LOCATION_SERVICE) as? LocationManager
        try {
            lm?.removeUpdates(listener)
        } catch (_: Exception) {
        }
    }

    private fun handleApprovePrint(
        event: OwnerWebSocketClient.KioskPubkeyEvent,
        dialog: AlertDialog
    ) {
        val session = activeSession
        val pass = pendingPass
        val sessionId = pendingSessionId
        val wsClient = ownerWsClient
        val apiBaseUrl = BuildConfig.API_BASE_URL.trim()

        if (session == null || pass == null || sessionId == null || wsClient == null || apiBaseUrl.isEmpty()) {
            approveDialog = null
            dialog.dismiss()
            failFlow(getString(R.string.approve_failed, "this print pass is no longer active"))
            return
        }

        flow = flow.advanceTo(FlowPhase.APPROVING)
        detailMessage = null
        render()

        executor.execute {
            try {
                val authConfig = VaultApiClient.AuthConfig(
                    useDevAuthHeader = session.isDevAuth,
                    devUserId = if (session.isDevAuth) session.userId else null,
                    jwtToken = session.idToken ?: session.accessToken
                )
                VaultApiClient(baseUrl = apiBaseUrl).approveSession(
                    sessionId = sessionId,
                    request = VaultApiClient.ApproveSessionRequest(owner_id = session.userId),
                    auth = authConfig
                )
                val wrappedKeyB64 = KeyWrap.wrapToBase64(event.pkKioskB64, pass.key, sessionId)
                val sent = wsClient.sendKeyRelay(wrappedKeyB64)
                if (!sent) {
                    throw IllegalStateException("not connected to the kiosk")
                }
                pass.wipeAll()
                runOnUiThread {
                    if (pendingPass === pass) pendingPass = null
                    approveDialog = null
                    dialog.dismiss()
                    if (receiptSessionId == sessionId) {
                        flow = flow.advanceTo(FlowPhase.PRINTING)
                        render()
                    }
                }
            } catch (e: Exception) {
                pass.wipeAll()
                runOnUiThread {
                    if (pendingPass === pass) pendingPass = null
                    approveDialog = null
                    dialog.dismiss()
                    if (receiptSessionId == sessionId) {
                        failFlow(getString(R.string.approve_failed, reasonFor(e)))
                    }
                }
            }
        }
    }

    private fun handleDenyPrint(dialog: AlertDialog) {
        val session = activeSession
        val sessionId = pendingSessionId
        val apiBaseUrl = BuildConfig.API_BASE_URL.trim()

        // Wipe K_doc immediately before the network call.
        pendingPass?.wipeAll()
        pendingPass = null
        approveDialog = null
        dialog.dismiss()
        clearPendingPass()
        selectedUri = null
        selectedDisplayName = ""
        if (::textSelectedDoc.isInitialized) textSelectedDoc.text = ""
        bannerMessage = null
        bannerTone = Tone.WARN
        flow = flow.fail(FlowProblem.DENIED)
        render()

        executor.execute {
            var denyError: String? = null
            if (session != null && sessionId != null && apiBaseUrl.isNotEmpty()) {
                try {
                    val authConfig = VaultApiClient.AuthConfig(
                        useDevAuthHeader = session.isDevAuth,
                        devUserId = if (session.isDevAuth) session.userId else null,
                        jwtToken = session.idToken ?: session.accessToken
                    )
                    VaultApiClient(baseUrl = apiBaseUrl).denySession(
                        sessionId = sessionId,
                        request = VaultApiClient.DenySessionRequest(owner_id = session.userId),
                        auth = authConfig
                    )
                } catch (e: Exception) {
                    denyError = reasonFor(e)
                }
            }
            runOnUiThread {
                if (denyError != null && receiptSessionId == sessionId &&
                    flow.problem == FlowProblem.DENIED
                ) {
                    bannerMessage = getString(R.string.deny_request_failed, denyError)
                    bannerTone = Tone.WARN
                    render()
                }
            }
        }
    }

    // ---------------------------------------------------------------- expiry + receipt

    private fun scheduleReceiptExpiryTimer(sessionId: String, expiresAtEpochSec: Long) {
        cancelReceiptExpiryTimer()
        val targetMs = (expiresAtEpochSec + 15L) * 1_000L
        val delayMs = (targetMs - System.currentTimeMillis()).coerceAtLeast(0L)
        val runnable = Runnable {
            receiptExpiryRunnable = null
            if (receiptSessionId != sessionId) return@Runnable
            val next = flow.onCodeExpired()
            if (next !== flow) {
                // The code ran out unused: wipe K_doc and close the WebSocket.
                clearPendingPass()
                selectedUri = null
                selectedDisplayName = ""
                if (::textSelectedDoc.isInitialized) textSelectedDoc.text = ""
                flow = next
                render()
            } else if (!flow.isFinished && flow.phase.ordinal >= FlowPhase.APPROVING.ordinal) {
                // Approved but no wipe report yet. K_doc is already wiped; keep listening
                // for wipe.attested, but give the user a way out instead of waiting forever.
                printOverdue = true
                render()
            }
        }
        receiptExpiryRunnable = runnable
        mainHandler.postDelayed(runnable, delayMs)
    }

    private fun cancelReceiptExpiryTimer() {
        receiptExpiryRunnable?.let { mainHandler.removeCallbacks(it) }
        receiptExpiryRunnable = null
    }

    private fun openReceipt() {
        val sessionId = receiptSessionId ?: return
        val session = activeSession ?: return
        val intent = ReceiptActivity.createIntent(
            context = this,
            baseUrl = BuildConfig.API_BASE_URL.trim(),
            sessionId = sessionId,
            useDevAuth = session.isDevAuth,
            devUserId = if (session.isDevAuth) session.userId else null,
            jwtToken = session.idToken ?: session.accessToken
        )
        startActivity(intent)
    }

    private fun clearPendingPass() {
        cancelReceiptExpiryTimer()
        stopLocationUpdates()
        approveDialog?.dismiss()
        approveDialog = null
        wsGeneration++
        ownerWsClient?.close()
        ownerWsClient = null
        pendingPass?.wipeAll()
        pendingPass = null
        pendingSessionId = null
    }

    // ---------------------------------------------------------------- rendering

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    private fun color(@ColorRes res: Int): Int = ContextCompat.getColor(this, res)

    private fun buildStepBar() {
        layoutSteps.removeAllViews()
        stepCircles.clear()
        stepLabels.clear()
        for (step in PrintStep.values()) {
            val column = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER_HORIZONTAL
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val circle = TextView(this).apply {
                layoutParams = LinearLayout.LayoutParams(dp(30), dp(30))
                gravity = Gravity.CENTER
                textSize = 13f
                typeface = Typeface.DEFAULT_BOLD
                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            }
            val label = TextView(this).apply {
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = dp(6) }
                gravity = Gravity.CENTER
                textSize = 11.5f
                maxLines = 1
                text = step.label
            }
            column.addView(circle)
            column.addView(label)
            layoutSteps.addView(column)
            stepCircles.add(circle)
            stepLabels.add(label)
        }
    }

    private fun oval(@ColorRes fill: Int, @ColorRes stroke: Int?, strokeDp: Int = 1): GradientDrawable {
        return GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(color(fill))
            if (stroke != null) setStroke(dp(strokeDp).coerceAtLeast(1), color(stroke))
        }
    }

    private fun renderSteps() {
        flow.stepVisuals().forEachIndexed { index, visual ->
            val circle = stepCircles[index]
            val label = stepLabels[index]
            val number = (index + 1).toString()
            when (visual) {
                StepVisual.DONE -> {
                    circle.background = oval(R.color.ok, null)
                    circle.text = "\u2713"
                    circle.setTextColor(color(R.color.white))
                    label.setTextColor(color(R.color.ok))
                    label.typeface = Typeface.DEFAULT
                }
                StepVisual.CURRENT -> {
                    circle.background = oval(R.color.mag_bg, R.color.mag, 2)
                    circle.text = number
                    circle.setTextColor(color(R.color.mag))
                    label.setTextColor(color(R.color.ink))
                    label.typeface = Typeface.DEFAULT_BOLD
                }
                StepVisual.FUTURE -> {
                    circle.background = oval(R.color.card, R.color.line)
                    circle.text = number
                    circle.setTextColor(color(R.color.ink2))
                    label.setTextColor(color(R.color.ink2))
                    label.typeface = Typeface.DEFAULT
                }
                StepVisual.STOPPED -> {
                    circle.background = oval(R.color.bad_bg, R.color.bad, 2)
                    circle.text = "!"
                    circle.setTextColor(color(R.color.bad))
                    label.setTextColor(color(R.color.bad))
                    label.typeface = Typeface.DEFAULT_BOLD
                }
            }
            val stateWord = when (visual) {
                StepVisual.DONE -> "done"
                StepVisual.CURRENT -> "now"
                StepVisual.FUTURE -> "not yet"
                StepVisual.STOPPED -> "stopped"
            }
            (circle.parent as? View)?.contentDescription = "${PrintStep.values()[index].label}: $stateWord"
        }
    }

    private fun setPrimary(textRes: Int, onClick: () -> Unit) {
        btnPrimary.text = getString(textRes)
        btnPrimary.isEnabled = true
        btnPrimary.setOnClickListener { onClick() }
        btnPrimary.visibility = View.VISIBLE
    }

    private fun setSecondary(textRes: Int, onClick: () -> Unit) {
        btnSecondary.text = getString(textRes)
        btnSecondary.setOnClickListener { onClick() }
        btnSecondary.visibility = View.VISIBLE
    }

    private fun showDetail(message: String?) {
        if (message.isNullOrBlank()) {
            textDetail.visibility = View.GONE
        } else {
            textDetail.text = message
            textDetail.background = null
            textDetail.setPadding(0, 0, 0, 0)
            textDetail.setTextColor(color(R.color.ink2))
            textDetail.visibility = View.VISIBLE
        }
    }

    private fun render() {
        val session = activeSession
        layoutSignedOut.visibility = if (session == null) View.VISIBLE else View.GONE
        layoutSignedIn.visibility = if (session == null) View.GONE else View.VISIBLE
        if (session == null) {
            layoutAuthSignIn.visibility = if (authState.mode == AuthScreenMode.SIGN_IN) View.VISIBLE else View.GONE
            layoutAuthSignUp.visibility = if (authState.mode == AuthScreenMode.SIGN_UP) View.VISIBLE else View.GONE
            layoutAuthConfirm.visibility = if (authState.mode == AuthScreenMode.CONFIRM_EMAIL) View.VISIBLE else View.GONE
            if (authState.mode == AuthScreenMode.CONFIRM_EMAIL) {
                val dest = authState.maskedDestination
                textConfirmSubtitle.text = if (!dest.isNullOrBlank()) {
                    getString(R.string.confirm_body_with_dest, dest)
                } else {
                    getString(R.string.confirm_body_generic)
                }
            }
            return
        }

        textSignedInAs.text = getString(R.string.signed_in_as, session.username)
        // While the key is being wrapped on the worker thread, signing out would wipe K_doc
        // under it. It is wiped by the approve path itself a moment later.
        btnSignOut.isEnabled = flow.phase != FlowPhase.APPROVING || flow.isFinished
        renderSteps()

        // Reset the card to a plain state, then fill in what this phase needs.
        cardFlow.setBackgroundResource(R.drawable.bg_card)
        textCardTitle.setTextColor(color(R.color.ink))
        textCardBody.visibility = View.VISIBLE
        textSelectedDoc.visibility = View.GONE
        textCode.visibility = View.GONE
        textCodeExpires.visibility = View.GONE
        progressFlow.visibility = View.GONE
        textDetail.visibility = View.GONE
        btnPrimary.visibility = View.GONE
        btnSecondary.visibility = View.GONE
        textSelectedDoc.text = selectedDisplayName

        val problem = flow.problem
        if (problem != null) {
            val (titleRes, defaultBanner, tone) = when (problem) {
                FlowProblem.DENIED -> Triple(R.string.denied_title, getString(R.string.denied_banner), Tone.WARN)
                FlowProblem.EXPIRED -> Triple(R.string.expired_title, getString(R.string.expired_banner), Tone.WARN)
                FlowProblem.FAILED -> Triple(R.string.failed_title, null, Tone.BAD)
            }
            ThemeViews.showBanner(textBanner, bannerMessage ?: defaultBanner, tone)
            textCardTitle.text = getString(titleRes)
            textCardBody.visibility = View.GONE
            setPrimary(R.string.btn_start_over) { startOver() }
            if (problem != FlowProblem.FAILED && receiptSessionId != null) {
                setSecondary(R.string.btn_view_receipt) { openReceipt() }
            }
            return
        }

        ThemeViews.showBanner(textBanner, bannerMessage, bannerTone)

        when (flow.phase) {
            FlowPhase.CHOOSE_FILE -> {
                textCardTitle.text = getString(R.string.choose_title)
                textCardBody.text = getString(R.string.choose_body)
                setPrimary(R.string.btn_choose_file) { launchPicker() }
            }
            FlowPhase.FILE_READY -> {
                textCardTitle.text = getString(R.string.ready_title)
                textCardBody.text = getString(R.string.ready_body)
                textSelectedDoc.visibility = View.VISIBLE
                setPrimary(R.string.btn_create_code) { handleEncryptAndUpload() }
                setSecondary(R.string.btn_change_file) { launchPicker() }
            }
            FlowPhase.CREATING -> {
                textCardTitle.text = getString(R.string.creating_title)
                textCardBody.text = getString(R.string.creating_body)
                textSelectedDoc.visibility = View.VISIBLE
                progressFlow.visibility = View.VISIBLE
            }
            FlowPhase.WAITING_FOR_KIOSK -> {
                textCardTitle.text = getString(R.string.code_title)
                textCardBody.text = getString(R.string.code_body)
                pickupCode?.let {
                    textCode.text = PrintFlowState.formatCode(it)
                    textCode.visibility = View.VISIBLE
                }
                codeExpiresAtEpochSec?.let {
                    val time = DateFormat.getTimeFormat(this).format(Date(it * 1_000L))
                    textCodeExpires.text = getString(R.string.code_expires, time)
                    textCodeExpires.visibility = View.VISIBLE
                }
                progressFlow.visibility = View.VISIBLE
                showDetail(detailMessage ?: getString(R.string.waiting_for_kiosk))
                setSecondary(R.string.btn_cancel) { cancelCode() }
            }
            FlowPhase.PAIRED -> {
                textCardTitle.text = getString(R.string.paired_title)
                textCardBody.text = getString(R.string.paired_body)
                progressFlow.visibility = View.VISIBLE
                showDetail(detailMessage ?: getString(R.string.paired_detail))
            }
            FlowPhase.APPROVING -> {
                textCardTitle.text = getString(R.string.approving_title)
                textCardBody.text = getString(R.string.approving_body)
                progressFlow.visibility = View.VISIBLE
                showDetail(detailMessage)
            }
            FlowPhase.PRINTING -> {
                textCardTitle.text = getString(R.string.printing_title)
                textCardBody.text = getString(R.string.printing_body)
                progressFlow.visibility = View.VISIBLE
                if (printOverdue) {
                    showDetail(getString(R.string.printing_overdue))
                    setPrimary(R.string.btn_view_receipt) { openReceipt() }
                    setSecondary(R.string.btn_start_over) { startOver() }
                } else {
                    showDetail(detailMessage ?: getString(R.string.printing_detail))
                }
            }
            FlowPhase.WIPED -> {
                cardFlow.background = ThemeViews.rounded(this, R.color.ok_bg, R.color.ok)
                textCardTitle.setTextColor(color(R.color.ok))
                textCardTitle.text = getString(R.string.wiped_title)
                textCardBody.text = getString(R.string.wiped_body)
                // Report the kiosk's real verified_zero value; never claim more than it said.
                val verifiedZero = wipeVerifiedZero
                if (verifiedZero != null) {
                    textDetail.text = getString(
                        if (verifiedZero) R.string.wiped_check_ok else R.string.wiped_check_unconfirmed
                    )
                    textDetail.setTextColor(color(if (verifiedZero) R.color.ok else R.color.warn))
                    textDetail.background = ThemeViews.rounded(this, R.color.card, R.color.line)
                    textDetail.setPadding(dp(12), dp(10), dp(12), dp(10))
                    textDetail.visibility = View.VISIBLE
                }
                setPrimary(R.string.btn_view_receipt) { openReceipt() }
                setSecondary(R.string.btn_print_another) { startOver() }
            }
        }
    }

    private fun queryDisplayName(uri: Uri): String {
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (idx >= 0 && cursor.moveToFirst()) {
                return cursor.getString(idx) ?: "document"
            }
        }
        return uri.lastPathSegment ?: "document"
    }

    override fun onDestroy() {
        super.onDestroy()
        authGeneration++
        selectedDisplayName = ""
        selectedUri = null
        pickupCode = null
        codeExpiresAtEpochSec = null
        receiptSessionId = null
        scrubSensitiveUiText()
        clearPendingSignUpPassword()
        clearAuthInputs()
        clearPendingPass()
        executor.shutdownNow()
    }
}
