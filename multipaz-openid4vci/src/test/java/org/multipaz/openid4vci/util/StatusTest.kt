package org.multipaz.openid4vci.util

import kotlin.test.assertFailsWith
import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture

class StatusTest : IssuerUnitTestFixture<List<CredentialState.Status>>() {
    override fun createSubject() = CredentialState.Status.entries

    @Test
    fun decodeAcceptsDefinedByteAndJsonRepresentations() {
        assertEquals(subject, listOf(0, 1, 2).map { CredentialState.Status.decode(it.toByte()) })
        assertEquals(subject, listOf("valid", "invalid", "suspended").map { CredentialState.Status.decode(it) })
    }

    @Test
    fun decodeRejectsUnknownRepresentations() {
        assertFailsWith<IllegalArgumentException> { CredentialState.Status.decode(3.toByte()) }
        assertFailsWith<IllegalArgumentException> { CredentialState.Status.decode("unknown") }
    }
}
