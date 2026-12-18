package com.zerotrace.vault.ui

/**
 * Pure-JVM printer-tier warning policy for the Approve 1 Print modal.
 */
object PrinterPolicy {
    const val DIRECT_RAM_ONLY_IPP = "Direct RAM-Only IPP"

    fun requiresWarning(printerClass: String): Boolean {
        return printerClass.trim() != DIRECT_RAM_ONLY_IPP
    }

    fun warningMessage(printerClass: String): String? {
        if (!requiresWarning(printerClass)) return null
        val label = printerClass.trim().ifEmpty { "Unknown" }
        return "WARNING: '$label' is not Direct RAM-Only IPP. " +
            "This printer may spool or retain document data outside volatile RAM."
    }
}
