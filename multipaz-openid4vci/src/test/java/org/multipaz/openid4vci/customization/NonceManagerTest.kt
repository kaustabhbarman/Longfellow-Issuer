package org.multipaz.openid4vci.customization

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertSame
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture
import org.multipaz.openid4vci.withIssuerEnvironment

class NonceManagerTest : IssuerUnitTestFixture<NonceManager>() {
    override fun createSubject(): NonceManager = object : NonceManager by NonceManagerDefault {}

    @Test
    fun getResolvesInjectedImplementation() = runTest {
        withIssuerEnvironment(initialize = { add(NonceManager::class, subject) }) {
            assertSame(subject, NonceManager.get())
        }
    }

    @Test
    fun getDefaultsToStandardImplementation() = runTest {
        withIssuerEnvironment {
            assertSame(NonceManagerDefault, NonceManager.get())
        }
    }
}
