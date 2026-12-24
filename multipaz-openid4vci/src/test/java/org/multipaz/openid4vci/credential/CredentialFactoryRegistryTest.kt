package org.multipaz.openid4vci.credential

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture

class CredentialFactoryRegistryTest : IssuerUnitTestFixture<CredentialFactoryRegistry>() {
    override fun createSubject() = CredentialFactoryRegistry(
        listOf(TestFactory("first", "shared"), TestFactory("second", "shared"), TestFactory("third", "other"))
    )

    @Test
    fun indexesFactoriesByIdAndDeduplicatesScopes() {
        assertEquals(setOf("first", "second", "third"), subject.byId.keys)
        assertEquals("second", subject.byId.getValue("second").configurationId)
        assertEquals(setOf("shared", "other"), subject.supportedScopes)
    }

    @Test
    fun initializeCallsEveryRegisteredFactory() = runTest {
        subject.initialize()

        assertEquals(listOf(1, 1, 1), subject.byId.values.map { (it as TestFactory).initializationCount })
    }
}
