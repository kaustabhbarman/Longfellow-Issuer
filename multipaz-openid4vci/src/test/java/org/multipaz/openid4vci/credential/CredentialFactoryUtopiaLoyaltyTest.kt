package org.multipaz.openid4vci.credential

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture
import org.multipaz.openid4vci.withIssuerEnvironment

class CredentialFactoryUtopiaLoyaltyTest : IssuerUnitTestFixture<CredentialFactoryUtopiaLoyalty>() {
    override fun createSubject() = CredentialFactoryUtopiaLoyalty()

    @Test
    fun advertisesConfigurationId() {
        assertEquals("utopia_wholesale", subject.configurationId)
    }

    @Test
    fun mintProducesVerifiableCredentialWithMappedClaim() = runTest {
        withIssuerEnvironment {
            val claims = subject.assertMdoc(testHolderKey())

            assertEquals("MEM-123", claims.getValue("membership_number").dataElementValue.asTstr)
        }
    }

}
