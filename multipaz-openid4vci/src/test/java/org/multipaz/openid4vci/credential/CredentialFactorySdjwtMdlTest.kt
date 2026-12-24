package org.multipaz.openid4vci.credential

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture
import org.multipaz.openid4vci.withIssuerEnvironment
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.assertFailsWith

class CredentialFactorySdjwtMdlTest : IssuerUnitTestFixture<CredentialFactorySdjwtMdl>() {
    override fun createSubject() = CredentialFactorySdjwtMdl()

    @Test
    fun advertisesConfigurationId() {
        assertEquals("mDL_sd_jwt", subject.configurationId)
    }

    @Test
    fun mintProducesVerifiableCredentialWithMappedClaim() = runTest {
        withIssuerEnvironment {
            val claims = subject.assertSdJwt(testHolderKey())

            assertEquals("DL-123", claims.getValue("document_number").jsonPrimitive.content)
        }
    }

    @Test
    fun displayUsesConfiguredTitle() = runTest {
        withIssuerEnvironment("""credential_mdl={"title":"Card {core.given_name}"}""") {
            assertEquals("Card Ada", subject.display(credentialRecord()).title)
        }
    }

    @Test
    fun mintRejectsIncompatibleHolderKey() = runTest {
        withIssuerEnvironment {
            assertFailsWith<IllegalStateException> {
                subject.mint(credentialRecord(), null, testCredentialId)
            }
        }
    }

}
