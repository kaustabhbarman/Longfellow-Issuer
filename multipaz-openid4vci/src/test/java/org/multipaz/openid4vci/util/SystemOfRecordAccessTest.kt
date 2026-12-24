package org.multipaz.openid4vci.util

import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture
import kotlin.time.Instant

class SystemOfRecordAccessTest : IssuerUnitTestFixture<SystemOfRecordAccess>() {
    override fun createSubject() = SystemOfRecordAccess("synthetic-token", Instant.parse("2030-01-01T00:00:00Z"), null)

    @Test
    fun cborRoundTripPreservesValues() {
        assertEquals(subject, SystemOfRecordAccess.fromCbor(subject.toCbor()))
    }
}
