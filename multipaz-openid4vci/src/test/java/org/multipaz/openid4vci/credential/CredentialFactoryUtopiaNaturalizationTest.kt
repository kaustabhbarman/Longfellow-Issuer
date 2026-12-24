package org.multipaz.openid4vci.credential

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture
import org.multipaz.openid4vci.withIssuerEnvironment
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.assertFailsWith

class CredentialFactoryUtopiaNaturalizationTest : IssuerUnitTestFixture<CredentialFactoryUtopiaNaturalization>() {
    override fun createSubject() = CredentialFactoryUtopiaNaturalization()

    @Test
    fun advertisesConfigurationId() {
        assertEquals("utopia_naturalization", subject.configurationId)
    }

    @Test
    fun mintProducesVerifiableCredentialWithMappedClaim() = runTest {
        withIssuerEnvironment {
            val claims = subject.assertSdJwt(testHolderKey())

            assertEquals("Example", claims.getValue("family_name").jsonPrimitive.content)
        }
    }

    @Test
    fun displayUsesConfiguredTitle() = runTest {
        withIssuerEnvironment("""credential_naturalization={"title":"Card {core.given_name}"}""") {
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
