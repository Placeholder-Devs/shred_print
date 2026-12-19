package com.zerotrace.vault.ui

/**
 * Pure-JVM model of the phone's print flow, mirroring the kiosk step bar
 * (Code -> Paired -> Approved -> Printing -> Wiped) with one extra first step
 * on the phone for choosing the file.
 */
enum class PrintStep(val label: String) {
    FILE("File"),
    CODE("Code"),
    PAIRED("Paired"),
    APPROVED("Approved"),
    PRINTING("Printing"),
    WIPED("Wiped")
}

/** How one step in the step bar is drawn. */
enum class StepVisual { DONE, CURRENT, FUTURE, STOPPED }

/** Where the phone is in the flow. Order matters: the flow only moves forward. */
enum class FlowPhase(val activeStep: PrintStep) {
    CHOOSE_FILE(PrintStep.FILE),
    FILE_READY(PrintStep.FILE),
    CREATING(PrintStep.CODE),
    WAITING_FOR_KIOSK(PrintStep.CODE),
    PAIRED(PrintStep.PAIRED),
    APPROVING(PrintStep.APPROVED),
    PRINTING(PrintStep.PRINTING),
    WIPED(PrintStep.WIPED)
}

/** Why a flow stopped before the document was printed and wiped. */
enum class FlowProblem { DENIED, EXPIRED, FAILED }

data class PrintFlowState(
    val phase: FlowPhase = FlowPhase.CHOOSE_FILE,
    val problem: FlowProblem? = null
) {
    /** True once nothing more can happen in this flow (printed+wiped, denied, expired or failed). */
    val isFinished: Boolean
        get() = phase == FlowPhase.WIPED || problem != null

    /**
     * Moves forward to [next]. Late or repeated events (e.g. a reconnect after pairing)
     * never move the flow backwards, and nothing changes once the flow is finished.
     */
    fun advanceTo(next: FlowPhase): PrintFlowState {
        if (isFinished || next.ordinal <= phase.ordinal) return this
        return copy(phase = next)
    }

    /** Stops the flow with [reason], unless it is already finished. */
    fun fail(reason: FlowProblem): PrintFlowState {
        if (isFinished) return this
        return copy(problem = reason)
    }

    /**
     * The pickup code ran out. Only counts while the kiosk has not been approved yet:
     * after approval the phone keeps waiting for the kiosk's wipe report.
     */
    fun onCodeExpired(): PrintFlowState {
        if (phase.ordinal >= FlowPhase.APPROVING.ordinal) return this
        return fail(FlowProblem.EXPIRED)
    }

    /** True while the user may still pick or change the document. */
    val canChooseFile: Boolean
        get() = problem == null && phase.ordinal <= FlowPhase.FILE_READY.ordinal

    /** One visual per [PrintStep], in order. */
    fun stepVisuals(): List<StepVisual> {
        if (phase == FlowPhase.WIPED && problem == null) {
            return PrintStep.values().map { StepVisual.DONE }
        }
        val active = phase.activeStep.ordinal
        return PrintStep.values().map { step ->
            when {
                step.ordinal < active -> StepVisual.DONE
                step.ordinal == active -> if (problem != null) StepVisual.STOPPED else StepVisual.CURRENT
                else -> StepVisual.FUTURE
            }
        }
    }

    companion object {
        /** Shows a pickup code as "ZT AB12CD" so it is easy to read out and type on the kiosk. */
        fun formatCode(code: String): String {
            val trimmed = code.trim().uppercase()
            return if (trimmed.length > 2 && trimmed.startsWith("ZT")) {
                "ZT " + trimmed.substring(2)
            } else {
                trimmed
            }
        }

        /** Plain-words text for a WebSocket rejection (401/403/410) shown to the user. */
        fun rejectionMessage(statusCode: Int): String = when (statusCode) {
            401 -> "Your sign-in has expired. Sign out, sign in again and start over."
            403 -> "This print belongs to a different account."
            410 -> "This code has expired or was already used."
            else -> "The connection to Shred Print was refused."
        }
    }
}
