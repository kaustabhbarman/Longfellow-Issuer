package org.multipaz.openid4vci.credential

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture
import org.multipaz.openid4vci.withIssuerEnvironment
import org.multipaz.openid4vci.TEST_ISSUER_URL
import org.multipaz.openid4vci.util.CredentialState
import org.multipaz.revocation.RevocationStatus

class CredentialFactoryMdlTest : IssuerUnitTestFixture<CredentialFactoryMdl>() {
    override fun createSubject() = CredentialFactoryMdl()

    @Test
    fun advertisesConfigurationId() {
        assertEquals("mDL", subject.configurationId)
    }

    @Test
    fun mintProducesVerifiableCredentialWithMappedClaim() = runTest {
        withIssuerEnvironment {
            val claims = subject.assertMdoc(
                testHolderKey(),
                RevocationStatus.IdentifierList(
                    CredentialState.indexToIdentifier(7),
                    "$TEST_ISSUER_URL/identifier_list/test-bucket",
                    null
                )
            )

            assertEquals("DL-123", claims.getValue("document_number").dataElementValue.asTstr)
        }
    }

    @Test
    fun displayUsesConfiguredTitle() = runTest {
        withIssuerEnvironment("""credential_mdl={"title":"Card {core.given_name}"}""") {
            assertEquals("Card Ada", subject.display(credentialRecord()).title)
        }
    }

}
