package com.zerotrace.vault

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Color
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.OpenableColumns
import android.view.View
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.google.android.material.button.MaterialButton
import com.google.android.material.materialswitch.MaterialSwitch
import com.google.android.material.textfield.TextInputEditText
import com.google.android.material.textfield.TextInputLayout
import com.zerotrace.vault.auth.CognitoAuthClient
import com.zerotrace.vault.crypto.CryptoEnvelope
import com.zerotrace.vault.crypto.KeyWrap
import com.zerotrace.vault.net.FakeLocationVerifier
import com.zerotrace.vault.net.HttpLocationVerifier
import com.zerotrace.vault.net.LocationDisplay
import com.zerotrace.vault.net.LocationResult
import com.zerotrace.vault.net.LocationStatus
import com.zerotrace.vault.net.LocationVerifier
import com.zerotrace.vault.net.OwnerWebSocketClient
import com.zerotrace.vault.net.VaultApiClient
import com.zerotrace.vault.ui.PrinterPolicy
import java.security.MessageDigest
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {

    private val executor = Executors.newSingleThreadExecutor()

    private lateinit var switchDevAuth: MaterialSwitch
    private lateinit var layoutDevUserId: TextInputLayout
    private lateinit var layoutCognitoFields: LinearLayout
    private lateinit var editDevUserId: TextInputEditText
    private lateinit var editCognitoClientId: TextInputEditText
    private lateinit var editCognitoUsername: TextInputEditText
    private lateinit var editCognitoPassword: TextInputEditText
    private lateinit var editApiBaseUrl: TextInputEditText
    private lateinit var btnSignIn: MaterialButton
    private lateinit var btnPickDoc: MaterialButton
    private lateinit var btnEncryptUpload: MaterialButton
    private lateinit var textSelectedDoc: TextView
    private lateinit var textStatus: TextView

    private var activeSession: CognitoAuthClient.AuthSession? = null

    // One-time K_doc for the current print pass. Kept in memory only until the owner
    // approves (Day 2: KeyWrap.wrapToBase64(pk_kiosk, key, sessionId) -> WS key-relay),
    // then wiped. Never persisted.
    private var pendingPass: CryptoEnvelope.EncryptedPass? = null
    private var pendingSessionId: String? = null
    private var ownerWsClient: OwnerWebSocketClient? = null
    private var approveDialog: AlertDialog? = null
    private var selectedUri: Uri? = null
    private var selectedDisplayName: String = "document"
    private val mainHandler = Handler(Looper.getMainLooper())
    private var receiptExpiryRunnable: Runnable? = null
    private var receiptOpenedForSessionId: String? = null
    private var pendingLocationPermissionCallback: ((Boolean) -> Unit)? = null
    private var activeLocationListener: LocationListener? = null
    private var debugLocationStateIndex: Int = 0

    private val requestLocationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted: Boolean ->
        val callback = pendingLocationPermissionCallback
        pendingLocationPermissionCallback = null
        callback?.invoke(granted)
    }

    // Storage Access Framework ACTION_OPEN_DOCUMENT picker for PDF and images
    private val openDocumentLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            selectedUri = uri
            selectedDisplayName = queryDisplayName(uri)
            textSelectedDoc.text = "Selected: $selectedDisplayName ($uri)"
            updateUploadButtonState()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        switchDevAuth = findViewById(R.id.switchDevAuth)
        layoutDevUserId = findViewById(R.id.layoutDevUserId)
        layoutCognitoFields = findViewById(R.id.layoutCognitoFields)
        editDevUserId = findViewById(R.id.editDevUserId)
        editCognitoClientId = findViewById(R.id.editCognitoClientId)
        editCognitoUsername = findViewById(R.id.editCognitoUsername)
        editCognitoPassword = findViewById(R.id.editCognitoPassword)
        editApiBaseUrl = findViewById(R.id.editApiBaseUrl)
        btnSignIn = findViewById(R.id.btnSignIn)
        btnPickDoc = findViewById(R.id.btnPickDoc)
        btnEncryptUpload = findViewById(R.id.btnEncryptUpload)
        textSelectedDoc = findViewById(R.id.textSelectedDoc)
        textStatus = findViewById(R.id.textStatus)

        editApiBaseUrl.setText(BuildConfig.API_BASE_URL)
        editCognitoClientId.setText(BuildConfig.COGNITO_CLIENT_ID)

        // Default Slip Rule state from BuildConfig.USE_DEV_AUTH_HEADER
        switchDevAuth.isChecked = BuildConfig.USE_DEV_AUTH_HEADER
        applyAuthModeVisibility(switchDevAuth.isChecked)

        switchDevAuth.setOnCheckedChangeListener { _, isChecked ->
            activeSession = null
            applyAuthModeVisibility(isChecked)
            updateUploadButtonState()
            setStatus(
                if (isChecked) {
                    "Mode: Slip Rule Dev Auth (X-ZeroTrace-Dev-Auth). Tap Sign In."
                } else {
                    "Mode: Cognito JWT Auth. Enter credentials and tap Sign In."
                }
            )
        }

        btnSignIn.setOnClickListener { handleSignIn() }
        btnPickDoc.setOnClickListener {
            openDocumentLauncher.launch(arrayOf("application/pdf", "image/*"))
        }
        btnEncryptUpload.setOnClickListener { handleEncryptAndUpload() }

        if (BuildConfig.DEBUG) {
            val btnDebugFakeReceipt = findViewById<MaterialButton>(R.id.btnDebugFakeReceipt)
            val btnDebugFakeApprove = findViewById<MaterialButton>(R.id.btnDebugFakeApprove)
            btnDebugFakeReceipt.visibility = View.VISIBLE
            btnDebugFakeApprove.visibility = View.VISIBLE
            btnDebugFakeReceipt.setOnClickListener {
                startActivity(ReceiptActivity.createDebugFakeIntent(this))
            }
            btnDebugFakeApprove.setOnClickListener {
                val fakeStates = listOf(
                    LocationResult(LocationStatus.VERIFIED, 45),
                    LocationResult(LocationStatus.TOO_FAR, 1450),
                    LocationResult(LocationStatus.UNVERIFIED, null)
                )
                val nextResult = fakeStates[debugLocationStateIndex % fakeStates.size]
                debugLocationStateIndex += 1
                showApprovePrintDialog(
                    event = OwnerWebSocketClient.KioskPubkeyEvent(
                        pkKioskB64 = "AAAA",
                        printerClass = "Driver-Spooler Mode",
                        printerName = "Debug Fake Printer"
                    ),
                    locationVerifierOverride = FakeLocationVerifier(nextResult),
                    isFakeModal = true
                )
            }
        }
    }

    private fun applyAuthModeVisibility(useDevAuth: Boolean) {
        layoutDevUserId.visibility = if (useDevAuth) View.VISIBLE else View.GONE
        layoutCognitoFields.visibility = if (useDevAuth) View.GONE else View.VISIBLE
    }

    private fun handleSignIn() {
        val useDevAuth = switchDevAuth.isChecked
        val authClient = CognitoAuthClient(region = BuildConfig.COGNITO_REGION)

        if (useDevAuth) {
            val devUserId = editDevUserId.text?.toString().orEmpty()
            try {
                activeSession = authClient.signInWithSlipRuleDevAuth(devUserId)
                setStatus("Signed in via Slip Rule Dev Auth as '${activeSession?.userId}'.")
                updateUploadButtonState()
            } catch (e: Exception) {
                setStatus("Sign-in failed: ${e.message}")
            }
            return
        }

        val clientId = editCognitoClientId.text?.toString().orEmpty()
        val username = editCognitoUsername.text?.toString().orEmpty()
        val password = editCognitoPassword.text?.toString().orEmpty()

        setStatus("Authenticating against Cognito (${BuildConfig.COGNITO_REGION})...")
        executor.execute {
            try {
                val session = authClient.signInWithCognito(clientId, username, password)
                runOnUiThread {
                    activeSession = session
                    updateUploadButtonState()
                    setStatus("Signed in via Cognito JWT as '${session.username}' (sub ${session.userId}).")
                }
            } catch (e: Exception) {
                runOnUiThread {
                    activeSession = null
                    updateUploadButtonState()
                    setStatus("Cognito sign-in failed: ${e.message}")
                }
            }
        }
    }

    private fun handleEncryptAndUpload() {
        val session = activeSession ?: run {
            setStatus("Error: Sign in first.")
            return
        }
        val uri = selectedUri ?: run {
            setStatus("Error: Pick a PDF or image first.")
            return
        }
        val apiBaseUrl = editApiBaseUrl.text?.toString()?.trim().orEmpty()
        if (apiBaseUrl.isEmpty()) {
            setStatus("Error: API Base URL is required.")
            return
        }

        btnEncryptUpload.isEnabled = false
        clearPendingPass()
        setStatus("Encrypting with a one-time AES-256-GCM key and uploading ciphertext to S3 ephemeral/...")

        executor.execute {
            var plaintext: ByteArray? = null
            var encrypted: CryptoEnvelope.EncryptedPass? = null
            try {
                plaintext = contentResolver.openInputStream(uri)?.use { it.readBytes() }
                    ?: throw IllegalStateException("Unable to open selected document URI")

                // Clean Print default: the original bytes are encrypted unmodified.
                val plaintextSha256 = sha256Hex(plaintext)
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
                    pendingPass = heldPass
                    pendingSessionId = pass.sessionId
                    receiptOpenedForSessionId = null
                    updateUploadButtonState()
                    setStatus(
                        "Print Pass ready (phone-only vault, nothing stored in vault/).\n" +
                            "Code: ${pass.code}\n" +
                            "Expires at (epoch s): ${pass.expiresAt}\n" +
                            "Ephemeral key: ${pass.ephemeralKey}\n" +
                            "Ciphertext Bytes: ${pass.uploadedBytes}\n" +
                            "Plaintext SHA-256: $plaintextSha256\n" +
                            "K_doc held in memory until you approve the print."
                    )
                    connectOwnerWebSocket(pass.sessionId, session)
                    scheduleReceiptExpiryTimer(pass.sessionId, pass.expiresAt)
                }
            } catch (e: Exception) {
                CryptoEnvelope.wipe(plaintext)
                encrypted?.wipeAll()
                runOnUiThread {
                    updateUploadButtonState()
                    setStatus("Print Pass failed: ${e.message}")
                }
            }
        }
    }

    private fun connectOwnerWebSocket(sessionId: String, session: CognitoAuthClient.AuthSession) {
        val accessToken = session.accessToken?.takeIf { it.isNotBlank() } ?: run {
            appendStatus("WebSocket not started: Cognito access token is required.")
            return
        }
        ownerWsClient?.close()
        val wsClient = OwnerWebSocketClient(
            wsBaseUrl = BuildConfig.WS_URL,
            sessionId = sessionId,
            accessToken = accessToken,
            listener = object : OwnerWebSocketClient.Listener {
                override fun onConnected() {
                    runOnUiThread {
                        appendStatus("WebSocket connected. Waiting for kiosk to pair...")
                    }
                }

                override fun onSessionPaired(event: OwnerWebSocketClient.SessionPairedEvent) {
                    runOnUiThread {
                        appendStatus("Kiosk paired (${event.kioskId}). Waiting for kiosk public key...")
                    }
                }

                override fun onKioskPubkey(event: OwnerWebSocketClient.KioskPubkeyEvent) {
                    runOnUiThread {
                        appendStatus("Kiosk public key received (${event.printerName} — ${event.printerClass}).")
                        showApprovePrintDialog(event)
                    }
                }

                override fun onWipeAttested(event: OwnerWebSocketClient.WipeAttestedEvent) {
                    runOnUiThread {
                        val completedSessionId = pendingSessionId
                        appendStatus(event.toStatusText())
                        ownerWsClient?.close()
                        ownerWsClient = null
                        pendingSessionId = null
                        if (completedSessionId != null) {
                            openReceiptForSession(completedSessionId)
                        }
                    }
                }

                override fun onRejected(statusCode: Int, message: String) {
                    runOnUiThread {
                        appendStatus(message)
                    }
                }

                override fun onReconnecting(attempt: Int, delayMs: Long) {
                    runOnUiThread {
                        appendStatus("WebSocket disconnected; reconnecting (attempt $attempt in ${delayMs}ms)...")
                    }
                }

                override fun onError(message: String) {
                    runOnUiThread {
                        appendStatus("WebSocket error: $message")
                    }
                }
            }
        )
        ownerWsClient = wsClient
        wsClient.connect()
    }

    private fun showApprovePrintDialog(
        event: OwnerWebSocketClient.KioskPubkeyEvent,
        locationVerifierOverride: LocationVerifier? = null,
        isFakeModal: Boolean = false
    ) {
        approveDialog?.dismiss()
        val dialogView = layoutInflater.inflate(R.layout.dialog_approve_print, null)
        val textPrinterName = dialogView.findViewById<TextView>(R.id.textPrinterName)
        val textPrinterClass = dialogView.findViewById<TextView>(R.id.textPrinterClass)
        val textLocationStatus = dialogView.findViewById<TextView>(R.id.textLocationStatus)
        val textPrinterWarning = dialogView.findViewById<TextView>(R.id.textPrinterWarning)
        val btnApprove = dialogView.findViewById<MaterialButton>(R.id.btnApprovePrint)
        val btnDeny = dialogView.findViewById<MaterialButton>(R.id.btnDenyPrint)

        textPrinterName.text = "Printer: ${event.printerName}"
        textPrinterClass.text = "Class: ${event.printerClass}"

        val warning = PrinterPolicy.warningMessage(event.printerClass)
        if (warning != null) {
            textPrinterWarning.text = warning
            textPrinterWarning.visibility = View.VISIBLE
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
            if (isFakeModal) {
                approveDialog = null
                dialog.dismiss()
                Toast.makeText(this, "Fake modal: no action taken", Toast.LENGTH_SHORT).show()
            } else {
                handleApprovePrint(event, dialog)
            }
        }
        btnDeny.setOnClickListener {
            btnApprove.isEnabled = false
            btnDeny.isEnabled = false
            stopLocationUpdates()
            if (isFakeModal) {
                approveDialog = null
                dialog.dismiss()
                Toast.makeText(this, "Fake modal: no action taken", Toast.LENGTH_SHORT).show()
            } else {
                handleDenyPrint(dialog)
            }
        }
        dialog.setOnDismissListener {
            stopLocationUpdates()
            pendingLocationPermissionCallback = null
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
        val granted = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.ACCESS_FINE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED

        if (granted) {
            fetchDeviceLocationAndVerify(textLocationStatus, dialog, locationVerifierOverride)
            return
        }

        textLocationStatus.text = "Requesting location permission..."
        pendingLocationPermissionCallback = { isGranted ->
            if (!dialog.isShowing) {
                // Modal already closed by Approve/Deny.
            } else if (isGranted) {
                fetchDeviceLocationAndVerify(textLocationStatus, dialog, locationVerifierOverride)
            } else {
                applyLocationResult(textLocationStatus, LocationResult(LocationStatus.UNVERIFIED, null))
            }
        }
        requestLocationPermissionLauncher.launch(Manifest.permission.ACCESS_FINE_LOCATION)
    }

    @SuppressLint("MissingPermission")
    private fun fetchDeviceLocationAndVerify(
        textLocationStatus: TextView,
        dialog: AlertDialog,
        locationVerifierOverride: LocationVerifier?
    ) {
        if (locationVerifierOverride != null) {
            // In debug fake mode, still test permission gate above, then verify with fake coordinates.
            submitLocationVerification(0.0, 0.0, textLocationStatus, dialog, locationVerifierOverride)
            return
        }

        val lm = getSystemService(Context.LOCATION_SERVICE) as? LocationManager
        if (lm == null) {
            applyLocationResult(textLocationStatus, LocationResult(LocationStatus.UNVERIFIED, null))
            return
        }

        val lastKnown = try {
            lm.getLastKnownLocation(LocationManager.GPS_PROVIDER)
                ?: lm.getLastKnownLocation(LocationManager.NETWORK_PROVIDER)
        } catch (_: Exception) {
            null
        }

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
            lm.isProviderEnabled(LocationManager.GPS_PROVIDER) -> LocationManager.GPS_PROVIDER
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
        val apiBaseUrl = editApiBaseUrl.text?.toString()?.trim().orEmpty()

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
        when (result.status) {
            LocationStatus.VERIFIED -> {
                textLocationStatus.setBackgroundColor(Color.parseColor("#DCFCE7"))
                textLocationStatus.setTextColor(Color.parseColor("#166534"))
            }
            LocationStatus.TOO_FAR -> {
                textLocationStatus.setBackgroundColor(Color.parseColor("#FEE2E2"))
                textLocationStatus.setTextColor(Color.parseColor("#991B1B"))
            }
            LocationStatus.UNVERIFIED -> {
                textLocationStatus.setBackgroundColor(Color.parseColor("#E2E8F0"))
                textLocationStatus.setTextColor(Color.parseColor("#334155"))
            }
        }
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
        val apiBaseUrl = editApiBaseUrl.text?.toString()?.trim().orEmpty()

        if (session == null || pass == null || sessionId == null || wsClient == null || apiBaseUrl.isEmpty()) {
            dialog.dismiss()
            appendStatus("Approve failed: missing active session or print pass.")
            return
        }

        appendStatus("Approving print pass and relaying wrapped key...")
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
                    throw IllegalStateException("WebSocket is not connected; unable to send key-relay.")
                }
                pass.wipeAll()
                runOnUiThread {
                    pendingPass = null
                    approveDialog = null
                    dialog.dismiss()
                    appendStatus(
                        "Approved print for ${event.printerName} and relayed KWRAP-v1 key. " +
                            "K_doc wiped from memory. Waiting for kiosk wipe attestation..."
                    )
                }
            } catch (e: Exception) {
                pass.wipeAll()
                runOnUiThread {
                    pendingPass = null
                    approveDialog = null
                    dialog.dismiss()
                    appendStatus("Approve failed: ${e.message}. K_doc wiped.")
                }
            }
        }
    }

    private fun handleDenyPrint(dialog: AlertDialog) {
        val session = activeSession
        val sessionId = pendingSessionId
        val apiBaseUrl = editApiBaseUrl.text?.toString()?.trim().orEmpty()

        // Wipe K_doc immediately before network call.
        pendingPass?.wipeAll()
        pendingPass = null
        approveDialog = null
        dialog.dismiss()
        appendStatus("Denying print pass and wiping K_doc...")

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
                    denyError = e.message
                }
            }
            runOnUiThread {
                clearPendingPass()
                if (denyError == null) {
                    appendStatus("Print denied. K_doc wiped and WebSocket closed.")
                } else {
                    appendStatus("Print deny request failed ($denyError). K_doc wiped and WebSocket closed.")
                }
                if (sessionId != null) {
                    openReceiptForSession(sessionId)
                }
            }
        }
    }

    private fun scheduleReceiptExpiryTimer(sessionId: String, expiresAtEpochSec: Long) {
        cancelReceiptExpiryTimer()
        val targetMs = (expiresAtEpochSec + 15L) * 1_000L
        val delayMs = (targetMs - System.currentTimeMillis()).coerceAtLeast(0L)
        val runnable = Runnable {
            openReceiptForSession(sessionId)
        }
        receiptExpiryRunnable = runnable
        mainHandler.postDelayed(runnable, delayMs)
    }

    private fun cancelReceiptExpiryTimer() {
        receiptExpiryRunnable?.let { mainHandler.removeCallbacks(it) }
        receiptExpiryRunnable = null
    }

    private fun openReceiptForSession(sessionId: String) {
        if (receiptOpenedForSessionId == sessionId) return
        val session = activeSession ?: return
        val apiBaseUrl = editApiBaseUrl.text?.toString()?.trim().orEmpty()
        if (apiBaseUrl.isEmpty()) return

        receiptOpenedForSessionId = sessionId
        cancelReceiptExpiryTimer()
        val intent = ReceiptActivity.createIntent(
            context = this,
            baseUrl = apiBaseUrl,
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
        ownerWsClient?.close()
        ownerWsClient = null
        pendingPass?.wipeAll()
        pendingPass = null
        pendingSessionId = null
    }

    private fun updateUploadButtonState() {
        btnEncryptUpload.isEnabled = activeSession != null && selectedUri != null
    }

    private fun setStatus(message: String) {
        textStatus.text = message
    }

    private fun appendStatus(line: String) {
        val current = textStatus.text?.toString().orEmpty()
        textStatus.text = if (current.isBlank()) line else "$current\n$line"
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

    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return CryptoEnvelope.toHex(digest)
    }

    override fun onDestroy() {
        super.onDestroy()
        clearPendingPass()
        executor.shutdownNow()
    }
}
