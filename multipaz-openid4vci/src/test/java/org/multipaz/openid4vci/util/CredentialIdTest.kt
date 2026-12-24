package org.multipaz.openid4vci.util

import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture

class CredentialIdTest : IssuerUnitTestFixture<CredentialId>() {
    override fun createSubject() = CredentialId("test-bucket", 7)

    @Test
    fun cborRoundTripPreservesValues() {
        assertEquals(subject, CredentialId.fromCbor(subject.toCbor()))
    }
}
