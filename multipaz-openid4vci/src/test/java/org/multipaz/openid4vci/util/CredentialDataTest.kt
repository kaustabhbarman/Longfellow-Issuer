package org.multipaz.openid4vci.util

import kotlin.time.Instant
import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture

class CredentialDataTest : IssuerUnitTestFixture<IssuanceState.CredentialData>() {
    override fun createSubject() = IssuanceState.CredentialData("test", 7, Instant.DISTANT_FUTURE)

    @Test
    fun idUsesStoredBucketAndIndex() {
        assertEquals(CredentialId("test", 7), subject.id)
    }

    @Test
    fun cborRoundTripPreservesCredentialReference() {
        assertEquals(subject, CredentialData_fromDataItem(subject.toDataItem()))
    }
}
