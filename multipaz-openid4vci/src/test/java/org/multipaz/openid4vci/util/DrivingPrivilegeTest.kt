package org.multipaz.openid4vci.util

import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture

class DrivingPrivilegeTest : IssuerUnitTestFixture<DrivingPrivilege>() {
    override fun createSubject() = DrivingPrivilege("B", "2024-01-02", "2034-01-02")

    @Test
    fun cborRoundTripPreservesValues() {
        assertEquals(subject, DrivingPrivilege.fromCbor(subject.toCbor()))
    }
}
