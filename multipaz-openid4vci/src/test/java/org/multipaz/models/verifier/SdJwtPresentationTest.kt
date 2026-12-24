package org.multipaz.verifier

import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture

class SdJwtPresentationTest : IssuerUnitTestFixture<Openid4VpVerifierModel.SdJwtPresentation>() {
    override fun createSubject() = Openid4VpVerifierModel.SdJwtPresentation("test-presentation")

    @Test
    fun exposesCompactSerialization() {
        assertEquals("test-presentation", subject.compactSerialization)
    }
}
