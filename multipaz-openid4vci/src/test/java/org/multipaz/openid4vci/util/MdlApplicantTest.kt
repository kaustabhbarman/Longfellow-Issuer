package org.multipaz.openid4vci.util

import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture
import org.multipaz.openid4vci.mdlApplicant

class MdlApplicantTest : IssuerUnitTestFixture<MdlApplicant>() {
    override fun createSubject() = mdlApplicant()

    @Test
    fun cborRoundTripPreservesValues() {
        assertEquals(subject, MdlApplicant.fromCbor(subject.toCbor()))
    }
}
