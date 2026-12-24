package org.multipaz.openid4vci.customization

import kotlinx.coroutines.test.runTest
import kotlin.test.assertFailsWith
import org.junit.Assert.assertNull
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture
import org.multipaz.openid4vci.withIssuerEnvironment
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.webtoken.ChallengeInvalidException

class NonceManagerDefaultTest : IssuerUnitTestFixture<NonceManagerDefault>() {
    override fun createSubject() = NonceManagerDefault

    @Test
    fun challengeReturnsConsumableAuthorizationAndClientAttestationNonces() = runTest {
        withIssuerEnvironment {
            val nonces = subject.challenge()
            val authorizationNonce = checkNotNull(nonces.dpopNonce)
            val attestationNonce = checkNotNull(nonces.clientAttestationNonce)

            subject.checkAndConsumeAuthorizationDPoPNonce(authorizationNonce)
            subject.checkAndConsumeClientAttestationNonce(attestationNonce)

            assertFailsWith<ChallengeInvalidException> {
                subject.checkAndConsumeAuthorizationDPoPNonce(authorizationNonce)
            }
        }
    }

    @Test
    fun cNonceReturnsSingleUseCredentialAndResourceNonces() = runTest {
        withIssuerEnvironment {
            val nonces = subject.cNonce()
            val credentialNonce = checkNotNull(nonces.credentialNonce)
            assertNull(nonces.clientAttestationNonce)
            subject.checkAndConsumeResourceDPoPNonce(checkNotNull(nonces.dpopNonce))
            subject.checkAndConsumeCredentialNonce(credentialNonce)

            assertFailsWith<InvalidRequestException> {
                subject.checkAndConsumeCredentialNonce(credentialNonce)
            }
        }
    }

    @Test
    fun disabledAttestationChallengeIsOmittedFromTokenAndParResponses() = runTest {
        withIssuerEnvironment("use_client_attestation_challenge=false") {
            assertNull(subject.token().clientAttestationNonce)
            assertNull(subject.pushedAuthorizationRequest().clientAttestationNonce)
            assertFailsWith<InvalidRequestException> { subject.challenge() }
        }
    }

    @Test
    fun credentialNonceResponseUsesResourceServerDpop() = runTest {
        withIssuerEnvironment {
            val nonces = subject.credential()

            assertNull(nonces.credentialNonce)
            assertNull(nonces.clientAttestationNonce)
            subject.checkAndConsumeResourceDPoPNonce(checkNotNull(nonces.dpopNonce))
        }
    }
}
