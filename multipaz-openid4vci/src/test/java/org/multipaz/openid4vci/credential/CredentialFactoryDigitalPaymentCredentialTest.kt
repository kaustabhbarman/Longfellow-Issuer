package org.multipaz.openid4vci.credential

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture
import org.multipaz.openid4vci.withIssuerEnvironment

class CredentialFactoryDigitalPaymentCredentialTest : IssuerUnitTestFixture<CredentialFactoryDigitalPaymentCredential>() {
    override fun createSubject() = CredentialFactoryDigitalPaymentCredential()

    @Test
    fun advertisesConfigurationId() {
        assertEquals("payment_sca_mdoc", subject.configurationId)
    }

    @Test
    fun mintProducesVerifiableCredentialWithMappedClaim() = runTest {
        withIssuerEnvironment {
            val claims = subject.assertMdoc(testHolderKey())

            assertEquals("****4567", claims.getValue("masked_account_reference").dataElementValue.asTstr)
        }
    }

    @Test
    fun displayUsesConfiguredTitle() = runTest {
        withIssuerEnvironment("""credential_payment={"title":"Card {masked_account_reference}"}""") {
            assertEquals("Card ****4567", subject.display(credentialRecord()).title)
        }
    }

}
