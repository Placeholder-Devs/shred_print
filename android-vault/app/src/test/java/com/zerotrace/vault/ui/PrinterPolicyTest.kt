package com.zerotrace.vault.ui

import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PrinterPolicyTest {

    @Test
    fun directRamOnlyIppHasNoWarning() {
        assertFalse(PrinterPolicy.requiresWarning("Direct RAM-Only IPP"))
        assertNull(PrinterPolicy.warningMessage("Direct RAM-Only IPP"))
    }

    @Test
    fun nonDirectPrinterClassesRequireClearWarning() {
        for (cls in listOf("Driver-Spooler Mode", "Commercial Copier / MFP", "Unknown", "")) {
            assertTrue("Expected warning for $cls", PrinterPolicy.requiresWarning(cls))
            val msg = PrinterPolicy.warningMessage(cls)
            assertNotNull(msg)
            assertTrue(msg!!.contains("WARNING"))
            assertTrue(msg.contains("not Direct RAM-Only IPP"))
        }
    }
}
