package org.multipaz.openid4vci.util

import kotlinx.coroutines.test.runTest
import kotlin.test.assertFailsWith
import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture
import org.multipaz.openid4vci.pidApplicant
import org.multipaz.openid4vci.withIssuerEnvironment

class PidApplicantRepositoryTest : IssuerUnitTestFixture<PidApplicantRepository>() {
    override fun createSubject() = PidApplicantRepository

    @Test
    fun createAndGetRoundTripApplicant() = runTest {
        withIssuerEnvironment {
            val original = pidApplicant()
            val id = subject.create(original)

            assertEquals(original, subject.get(id))
        }
    }

    @Test
    fun updateReplacesStoredApplicant() = runTest {
        withIssuerEnvironment {
            val original = pidApplicant()
            val id = subject.create(original)
            val updated = original.copy(familyName = "Updated")

            subject.update(id, updated)

            assertEquals(updated, subject.get(id))
        }
    }

    @Test
    fun getRejectsUnknownApplicant() = runTest {
        withIssuerEnvironment {
            assertFailsWith<IllegalStateException> { subject.get("unknown") }
        }
    }
}
