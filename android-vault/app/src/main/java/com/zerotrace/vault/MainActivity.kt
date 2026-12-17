package com.zerotrace.vault

import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.view.View
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.button.MaterialButton
import com.google.android.material.materialswitch.MaterialSwitch
import com.google.android.material.textfield.TextInputEditText
import com.google.android.material.textfield.TextInputLayout
import com.zerotrace.vault.auth.CognitoAuthClient
import com.zerotrace.vault.crypto.CryptoEnvelope
import com.zerotrace.vault.net.VaultApiClient
import java.security.MessageDigest
import java.util.UUID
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
    private var selectedUri: Uri? = null
    private var selectedDisplayName: String = "document"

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
                    setStatus("Signed in via Cognito JWT as '${session.userId}'.")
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
        setStatus("Reading document, encrypting with AES-256-GCM, and uploading to S3 vault/...")

        executor.execute {
            var plaintext: ByteArray? = null
            var encrypted: CryptoEnvelope.EncryptedPass? = null
            try {
                plaintext = contentResolver.openInputStream(uri)?.use { it.readBytes() }
                    ?: throw IllegalStateException("Unable to open selected document URI")

                val plaintextSha256 = sha256Hex(plaintext)
                encrypted = CryptoEnvelope.encrypt(plaintext)
                val envelope = encrypted.envelope
                // Wipe raw plaintext from memory immediately after encryption
                CryptoEnvelope.wipe(plaintext)
                plaintext = null

                val docId = "doc-${UUID.randomUUID().toString().take(8)}"
                val authConfig = VaultApiClient.AuthConfig(
                    useDevAuthHeader = session.isDevAuth,
                    devUserId = if (session.isDevAuth) session.userId else null,
                    jwtToken = session.idToken ?: session.accessToken
                )
                val apiClient = VaultApiClient(baseUrl = apiBaseUrl)
                val result = apiClient.uploadEncryptedDocumentToVault(
                    userId = session.userId,
                    docId = docId,
                    ciphertextEnvelope = envelope,
                    auth = authConfig
                )

                val nonceHex = encrypted.nonceHex
                // Wipe ephemeral print-pass key once upload is complete
                encrypted.wipeAll()

                runOnUiThread {
                    updateUploadButtonState()
                    setStatus(
                        "Uploaded to S3 Vault!\n" +
                            "Key: ${result.key}\n" +
                            "PUT Status: ${result.putStatusCode}\n" +
                            "Ciphertext Bytes: ${result.uploadedBytes}\n" +
                            "Plaintext SHA-256: $plaintextSha256\n" +
                            "Nonce: $nonceHex"
                    )
                }
            } catch (e: Exception) {
                CryptoEnvelope.wipe(plaintext)
                encrypted?.wipeAll()
                runOnUiThread {
                    updateUploadButtonState()
                    setStatus("Encrypt/Upload failed: ${e.message}")
                }
            }
        }
    }

    private fun updateUploadButtonState() {
        btnEncryptUpload.isEnabled = activeSession != null && selectedUri != null
    }

    private fun setStatus(message: String) {
        textStatus.text = message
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
        executor.shutdownNow()
    }
}
