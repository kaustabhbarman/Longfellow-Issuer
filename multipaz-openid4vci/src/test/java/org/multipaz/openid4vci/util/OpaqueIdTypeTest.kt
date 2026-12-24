package org.multipaz.openid4vci.util

import kotlinx.coroutines.test.runTest
import kotlin.test.assertFailsWith
import kotlin.time.Duration.Companion.minutes
import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture
import org.multipaz.openid4vci.withIssuerEnvironment

class OpaqueIdTypeTest : IssuerUnitTestFixture<OpaqueIdType>() {
    override fun createSubject() = OpaqueIdType.ACCESS_TOKEN

    @Test
    fun codeRoundTripsForMatchingPurpose() = runTest {
        withIssuerEnvironment {
            val code = idToCode(subject, "test-session", 1.minutes)

            assertEquals("test-session", codeToId(subject, code))
        }
    }

    @Test
    fun accessTokenCodeIsRejectedAsRefreshToken() = runTest {
        withIssuerEnvironment {
            val code = idToCode(subject, "test-session", 1.minutes)

            assertFailsWith<IllegalArgumentException> { codeToId(OpaqueIdType.REFRESH_TOKEN, code) }
        }
    }
}
