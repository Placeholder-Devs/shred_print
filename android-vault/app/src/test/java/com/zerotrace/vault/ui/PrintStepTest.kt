package com.zerotrace.vault.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class PrintStepTest {

    private val d = StepVisual.DONE
    private val c = StepVisual.CURRENT
    private val f = StepVisual.FUTURE
    private val s = StepVisual.STOPPED

    @Test
    fun stepLabelsMirrorKioskWithFileFirst() {
        assertEquals(
            listOf("File", "Code", "Paired", "Approved", "Printing", "Wiped"),
            PrintStep.values().map { it.label }
        )
    }

    @Test
    fun visualsFollowTheFlowOrder() {
        assertEquals(listOf(c, f, f, f, f, f), PrintFlowState(FlowPhase.CHOOSE_FILE).stepVisuals())
        assertEquals(listOf(c, f, f, f, f, f), PrintFlowState(FlowPhase.FILE_READY).stepVisuals())
        assertEquals(listOf(d, c, f, f, f, f), PrintFlowState(FlowPhase.CREATING).stepVisuals())
        assertEquals(listOf(d, c, f, f, f, f), PrintFlowState(FlowPhase.WAITING_FOR_KIOSK).stepVisuals())
        assertEquals(listOf(d, d, c, f, f, f), PrintFlowState(FlowPhase.PAIRED).stepVisuals())
        assertEquals(listOf(d, d, d, c, f, f), PrintFlowState(FlowPhase.APPROVING).stepVisuals())
        assertEquals(listOf(d, d, d, d, c, f), PrintFlowState(FlowPhase.PRINTING).stepVisuals())
        assertEquals(listOf(d, d, d, d, d, d), PrintFlowState(FlowPhase.WIPED).stepVisuals())
    }

    @Test
    fun problemMarksTheCurrentStepAsStopped() {
        val denied = PrintFlowState(FlowPhase.PAIRED).fail(FlowProblem.DENIED)
        assertEquals(FlowProblem.DENIED, denied.problem)
        assertTrue(denied.isFinished)
        assertEquals(listOf(d, d, s, f, f, f), denied.stepVisuals())
    }

    @Test
    fun flowNeverMovesBackwards() {
        val paired = PrintFlowState(FlowPhase.WAITING_FOR_KIOSK).advanceTo(FlowPhase.PAIRED)
        assertEquals(FlowPhase.PAIRED, paired.phase)
        // A reconnect or repeated event must not move the flow back.
        assertSame(paired, paired.advanceTo(FlowPhase.WAITING_FOR_KIOSK))
        assertSame(paired, paired.advanceTo(FlowPhase.PAIRED))
    }

    @Test
    fun finishedFlowIgnoresLateEvents() {
        val wiped = PrintFlowState(FlowPhase.PRINTING).advanceTo(FlowPhase.WIPED)
        assertTrue(wiped.isFinished)
        assertSame(wiped, wiped.fail(FlowProblem.FAILED))
        assertNull(wiped.problem)

        val denied = PrintFlowState(FlowPhase.PAIRED).fail(FlowProblem.DENIED)
        assertSame(denied, denied.advanceTo(FlowPhase.PRINTING))
        assertSame(denied, denied.fail(FlowProblem.EXPIRED))
    }

    @Test
    fun codeExpiryOnlyStopsTheFlowBeforeApproval() {
        assertEquals(
            FlowProblem.EXPIRED,
            PrintFlowState(FlowPhase.WAITING_FOR_KIOSK).onCodeExpired().problem
        )
        assertEquals(FlowProblem.EXPIRED, PrintFlowState(FlowPhase.PAIRED).onCodeExpired().problem)
        val printing = PrintFlowState(FlowPhase.PRINTING)
        assertSame(printing, printing.onCodeExpired())
        val approving = PrintFlowState(FlowPhase.APPROVING)
        assertSame(approving, approving.onCodeExpired())
    }

    @Test
    fun fileCanOnlyBeChosenBeforeTheCodeIsCreated() {
        assertTrue(PrintFlowState(FlowPhase.CHOOSE_FILE).canChooseFile)
        assertTrue(PrintFlowState(FlowPhase.FILE_READY).canChooseFile)
        assertFalse(PrintFlowState(FlowPhase.CREATING).canChooseFile)
        assertFalse(PrintFlowState(FlowPhase.FILE_READY).fail(FlowProblem.FAILED).canChooseFile)
    }

    @Test
    fun pickupCodeIsSplitAfterPrefix() {
        assertEquals("ZT AB12CD", PrintFlowState.formatCode("ZTAB12CD"))
        assertEquals("ZT AB12CD", PrintFlowState.formatCode(" ztab12cd "))
        assertEquals("AB12CD", PrintFlowState.formatCode("AB12CD"))
    }

    @Test
    fun rejectionMessagesArePlainWords() {
        assertTrue(PrintFlowState.rejectionMessage(401).contains("sign in again"))
        assertTrue(PrintFlowState.rejectionMessage(410).contains("expired"))
        assertTrue(PrintFlowState.rejectionMessage(403).contains("different account"))
    }
}
