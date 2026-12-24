package org.multipaz.openid4vci.credential

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture
import org.multipaz.openid4vci.withIssuerEnvironment
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.assertFailsWith

class CredentialFactoryUtopiaMovieTicketTest : IssuerUnitTestFixture<CredentialFactoryUtopiaMovieTicket>() {
    override fun createSubject() = CredentialFactoryUtopiaMovieTicket()

    @Test
    fun advertisesConfigurationId() {
        assertEquals("utopia_movie_ticket", subject.configurationId)
    }

    @Test
    fun mintProducesVerifiableCredentialWithMappedClaim() = runTest {
        withIssuerEnvironment {
            val claims = subject.assertSdJwt(null)

            assertEquals("Example Movie", claims.getValue("movie_title").jsonPrimitive.content)
        }
    }

    @Test
    fun mintRejectsIncompatibleHolderKey() = runTest {
        withIssuerEnvironment {
            assertFailsWith<IllegalStateException> {
                subject.mint(credentialRecord(), testHolderKey(), testCredentialId)
            }
        }
    }

}
