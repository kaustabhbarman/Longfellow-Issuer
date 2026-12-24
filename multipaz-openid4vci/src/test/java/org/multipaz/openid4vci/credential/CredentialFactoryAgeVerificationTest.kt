package org.multipaz.openid4vci.credential

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture
import org.multipaz.openid4vci.withIssuerEnvironment

class CredentialFactoryAgeVerificationTest : IssuerUnitTestFixture<CredentialFactoryAgeVerification>() {
    override fun createSubject() = CredentialFactoryAgeVerification()

    @Test
    fun advertisesConfigurationId() {
        assertEquals("mDoc-AgeVerification", subject.configurationId)
    }

    @Test
    fun mintProducesVerifiableCredentialWithMappedClaim() = runTest {
        withIssuerEnvironment {
            val claims = subject.assertMdoc(testHolderKey())

            assertEquals(true, claims.getValue("age_over_18").dataElementValue.asBoolean)
        }
    }

}
