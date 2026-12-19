package com.zerotrace.vault

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.google.android.material.button.MaterialButton
import com.zerotrace.vault.net.ReceiptApiClient
import com.zerotrace.vault.net.VaultApiClient
import com.zerotrace.vault.receipt.DebugFakeReceiptData
import com.zerotrace.vault.receipt.DestructionReceipt
import com.zerotrace.vault.receipt.ReceiptFormatter
import com.zerotrace.vault.receipt.ReceiptParser
import com.zerotrace.vault.receipt.ReceiptVerifier
import com.zerotrace.vault.ui.ThemeViews
import com.zerotrace.vault.ui.Tone
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class ReceiptActivity : AppCompatActivity() {

    private val executor = Executors.newSingleThreadExecutor()
    private val destroyed = AtomicBoolean(false)

    private lateinit var textReceiptSessionId: TextView
    private lateinit var textSignatureBanner: TextView
    private lateinit var textReceiptError: TextView
    private lateinit var btnRetryReceipt: MaterialButton
    private lateinit var layoutReceiptSections: LinearLayout

    private lateinit var textCloudS3Deleted: TextView
    private lateinit var textCloudCedarRevoked: TextView
    private lateinit var textCloudDeletedAt: TextView
    private lateinit var textCloudShredReason: TextView
    private lateinit var textCloudObjectsDeleted: TextView

    private lateinit var textEdgeEmpty: TextView
    private lateinit var layoutEdgeFields: LinearLayout
    private lateinit var textEdgeKioskId: TextView
    private lateinit var textEdgeWipeReported: TextView
    private lateinit var textEdgeKeyPinned: TextView
    private lateinit var textEdgeBufferPinned: TextView
    private lateinit var textEdgeWipedBytes: TextView
    private lateinit var textEdgeAttestedAt: TextView
    private lateinit var btnCloseReceipt: MaterialButton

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
        setContentView(R.layout.activity_receipt)
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.rootReceiptScroll)) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }

        textReceiptSessionId = findViewById(R.id.textReceiptSessionId)
        textSignatureBanner = findViewById(R.id.textSignatureBanner)
        textReceiptError = findViewById(R.id.textReceiptError)
        btnRetryReceipt = findViewById(R.id.btnRetryReceipt)
        layoutReceiptSections = findViewById(R.id.layoutReceiptSections)

        textCloudS3Deleted = findViewById(R.id.textCloudS3Deleted)
        textCloudCedarRevoked = findViewById(R.id.textCloudCedarRevoked)
        textCloudDeletedAt = findViewById(R.id.textCloudDeletedAt)
        textCloudShredReason = findViewById(R.id.textCloudShredReason)
        textCloudObjectsDeleted = findViewById(R.id.textCloudObjectsDeleted)

        textEdgeEmpty = findViewById(R.id.textEdgeEmpty)
        layoutEdgeFields = findViewById(R.id.layoutEdgeFields)
        textEdgeKioskId = findViewById(R.id.textEdgeKioskId)
        textEdgeWipeReported = findViewById(R.id.textEdgeWipeReported)
        textEdgeKeyPinned = findViewById(R.id.textEdgeKeyPinned)
        textEdgeBufferPinned = findViewById(R.id.textEdgeBufferPinned)
        textEdgeWipedBytes = findViewById(R.id.textEdgeWipedBytes)
        textEdgeAttestedAt = findViewById(R.id.textEdgeAttestedAt)
        btnCloseReceipt = findViewById(R.id.btnCloseReceipt)

        btnCloseReceipt.setOnClickListener { finish() }
        btnRetryReceipt.setOnClickListener { loadReceipt() }

        loadReceipt()
    }

    private fun loadReceipt() {
        val isDebugFake = BuildConfig.DEBUG && intent.getBooleanExtra(EXTRA_DEBUG_FAKE_MODE, false)
        if (isDebugFake) {
            val receipt = ReceiptParser.parse(DebugFakeReceiptData.FAKE_RECEIPT_JSON)
            val verification = ReceiptVerifier.verifyReceiptSignature(
                receipt.rawJson,
                DebugFakeReceiptData.FAKE_PUBLIC_KEY_SPKI_B64
            )
            renderReceipt(receipt, verification.status)
            return
        }

        val baseUrl = intent.getStringExtra(EXTRA_BASE_URL).orEmpty()
        val sessionId = intent.getStringExtra(EXTRA_SESSION_ID).orEmpty()
        val useDevAuth = intent.getBooleanExtra(EXTRA_USE_DEV_AUTH, false)
        val devUserId = intent.getStringExtra(EXTRA_DEV_USER_ID)
        val jwtToken = intent.getStringExtra(EXTRA_JWT_TOKEN)

        if (baseUrl.isBlank() || sessionId.isBlank()) {
            showError("Missing session or API URL.", showRetry = false)
            return
        }

        textReceiptSessionId.text = "Session: $sessionId"
        textSignatureBanner.text = "Waiting for destruction receipt..."
        ThemeViews.applyTone(textSignatureBanner, Tone.NEUTRAL)
        textReceiptError.visibility = View.GONE
        btnRetryReceipt.visibility = View.GONE
        layoutReceiptSections.visibility = View.GONE

        executor.execute {
            val auth = VaultApiClient.AuthConfig(
                useDevAuthHeader = useDevAuth,
                devUserId = devUserId,
                jwtToken = jwtToken
            )
            val client = ReceiptApiClient(baseUrl = baseUrl)
            when (val result = client.fetchReceiptWithRetry(
                sessionId = sessionId,
                auth = auth,
                isCancelled = { destroyed.get() }
            )) {
                is ReceiptApiClient.ReceiptFetchResult.Success -> {
                    val pubKeySpki = try {
                        client.getPublicKey(auth).publicKeySpkiB64
                    } catch (_: Exception) {
                        null
                    }
                    val sigStatus = ReceiptVerifier.verifyReceiptSignature(
                        result.receipt.rawJson,
                        pubKeySpki
                    ).status
                    runOnUiThread {
                        if (!destroyed.get()) {
                            renderReceipt(result.receipt, sigStatus)
                        }
                    }
                }
                is ReceiptApiClient.ReceiptFetchResult.NotReadyTimeout -> {
                    runOnUiThread {
                        if (!destroyed.get()) {
                            showError("Receipt not ready yet", showRetry = true)
                        }
                    }
                }
                is ReceiptApiClient.ReceiptFetchResult.Error -> {
                    runOnUiThread {
                        if (!destroyed.get()) {
                            showError(result.message, showRetry = false)
                        }
                    }
                }
            }
        }
    }

    private fun showError(message: String, showRetry: Boolean) {
        layoutReceiptSections.visibility = View.GONE
        textSignatureBanner.text = "Receipt unavailable"
        ThemeViews.applyTone(textSignatureBanner, Tone.BAD)
        textReceiptError.text = message
        textReceiptError.visibility = View.VISIBLE
        btnRetryReceipt.visibility = if (showRetry) View.VISIBLE else View.GONE
    }

    private fun renderReceipt(
        receipt: DestructionReceipt,
        signatureStatus: ReceiptVerifier.SignatureStatus
    ) {
        textReceiptError.visibility = View.GONE
        btnRetryReceipt.visibility = View.GONE
        layoutReceiptSections.visibility = View.VISIBLE
        textReceiptSessionId.text = "Session: ${receipt.sessionId}"

        when (signatureStatus) {
            ReceiptVerifier.SignatureStatus.VALID -> {
                textSignatureBanner.text = "Signature valid"
                ThemeViews.applyTone(textSignatureBanner, Tone.OK)
            }
            ReceiptVerifier.SignatureStatus.INVALID -> {
                textSignatureBanner.text = "Signature INVALID"
                ThemeViews.applyTone(textSignatureBanner, Tone.BAD)
            }
            ReceiptVerifier.SignatureStatus.UNCHECKED -> {
                textSignatureBanner.text = "Signature could not be checked"
                ThemeViews.applyTone(textSignatureBanner, Tone.WARN)
            }
        }

        val cp = receipt.cloudProven
        textCloudS3Deleted.text = "S3 ciphertext deleted: ${ReceiptFormatter.formatBoolean(cp.s3Deleted)}"
        textCloudCedarRevoked.text = "Cedar policy revoked: ${ReceiptFormatter.formatBoolean(cp.cedarRevoked)}"
        textCloudDeletedAt.text = "Deleted at: ${ReceiptFormatter.formatEpochSecondsLocal(cp.deletedAt)}"
        textCloudShredReason.text = "Shred reason: ${ReceiptFormatter.formatShredReason(cp.shredReason)}"
        textCloudObjectsDeleted.text = "Objects deleted: ${cp.objectsDeleted}"

        val ea = receipt.edgeAttested
        if (ea == null) {
            textEdgeEmpty.visibility = View.VISIBLE
            layoutEdgeFields.visibility = View.GONE
        } else {
            textEdgeEmpty.visibility = View.GONE
            layoutEdgeFields.visibility = View.VISIBLE
            textEdgeKioskId.text = "Kiosk ID: ${ea.kioskId}"
            textEdgeWipeReported.text =
                "Kiosk wipe reported: ${ReceiptFormatter.formatBoolean(ea.kioskWipeReported)}"
            textEdgeKeyPinned.text = "Key pinned: ${ReceiptFormatter.formatBoolean(ea.keyPinned)}"
            textEdgeBufferPinned.text = "Buffer pinned: ${ReceiptFormatter.formatBoolean(ea.bufferPinned)}"
            textEdgeWipedBytes.text = "Wiped bytes: ${ea.wipedBytes}"
            textEdgeAttestedAt.text = "Attested at: ${ReceiptFormatter.formatEpochSecondsLocal(ea.attestedAt)}"
        }
    }

    override fun onDestroy() {
        destroyed.set(true)
        super.onDestroy()
        executor.shutdownNow()
    }

    companion object {
        private const val EXTRA_BASE_URL = "extra_base_url"
        private const val EXTRA_SESSION_ID = "extra_session_id"
        private const val EXTRA_USE_DEV_AUTH = "extra_use_dev_auth"
        private const val EXTRA_DEV_USER_ID = "extra_dev_user_id"
        private const val EXTRA_JWT_TOKEN = "extra_jwt_token"
        private const val EXTRA_DEBUG_FAKE_MODE = "extra_debug_fake_mode"

        fun createIntent(
            context: Context,
            baseUrl: String,
            sessionId: String,
            useDevAuth: Boolean,
            devUserId: String?,
            jwtToken: String?
        ): Intent {
            return Intent(context, ReceiptActivity::class.java).apply {
                putExtra(EXTRA_BASE_URL, baseUrl)
                putExtra(EXTRA_SESSION_ID, sessionId)
                putExtra(EXTRA_USE_DEV_AUTH, useDevAuth)
                putExtra(EXTRA_DEV_USER_ID, devUserId)
                putExtra(EXTRA_JWT_TOKEN, jwtToken)
            }
        }

        fun createDebugFakeIntent(context: Context): Intent {
            return Intent(context, ReceiptActivity::class.java).apply {
                putExtra(EXTRA_DEBUG_FAKE_MODE, true)
            }
        }
    }
}
