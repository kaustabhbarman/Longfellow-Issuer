package org.multipaz.openid4vci.credential

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture
import org.multipaz.openid4vci.withIssuerEnvironment

class CredentialFactoryMdocPidTest : IssuerUnitTestFixture<CredentialFactoryMdocPid>() {
    override fun createSubject() = CredentialFactoryMdocPid()

    @Test
    fun advertisesConfigurationId() {
        assertEquals("pid_mdoc", subject.configurationId)
    }

    @Test
    fun mintProducesVerifiableCredentialWithMappedClaim() = runTest {
        withIssuerEnvironment {
            val claims = subject.assertMdoc(testHolderKey())

            assertEquals("Ada", claims.getValue("given_name").dataElementValue.asTstr)
        }
    }

    @Test
    fun displayUsesConfiguredTitle() = runTest {
        withIssuerEnvironment("""credential_pid={"title":"Card {core.given_name}"}""") {
            assertEquals("Card Ada", subject.display(credentialRecord()).title)
        }
    }

}
