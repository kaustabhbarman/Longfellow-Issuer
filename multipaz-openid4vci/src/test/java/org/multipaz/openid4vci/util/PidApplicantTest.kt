package org.multipaz.openid4vci.util

import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture
import org.multipaz.openid4vci.pidApplicant

class PidApplicantTest : IssuerUnitTestFixture<PidApplicant>() {
    override fun createSubject() = pidApplicant()

    @Test
    fun cborRoundTripPreservesValues() {
        assertEquals(subject, PidApplicant.fromCbor(subject.toCbor()))
    }
}
