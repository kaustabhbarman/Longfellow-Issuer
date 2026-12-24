package org.multipaz.openid4vci.util

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlin.test.assertFailsWith
import kotlin.time.Clock
import kotlin.time.Duration.Companion.hours
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture
import org.multipaz.openid4vci.credential.CredentialFactorySdjwtPid
import org.multipaz.openid4vci.withIssuerEnvironment
import org.multipaz.provisioning.CredentialFormat

class CredentialStateTest : IssuerUnitTestFixture<CredentialState>() {
    override fun createSubject() = CredentialState(
        "test-session", "test-key", CredentialFormat.SdJwt("urn:example:credential"),
        Clock.System.now(), Clock.System.now() + 1.hours
    )

    @Test
    fun allocatedCredentialCanBeUpdatedAndRetrieved() = runTest {
        withIssuerEnvironment {
            val signingKey = CredentialFactorySdjwtPid().getSigningKey()
            val id = CredentialState.createCredentialId(subject.format, signingKey.certChain.certificates.first())

            CredentialState.updateCredential(id, subject)
            val stored = checkNotNull(CredentialState.getCredentialState(id))

            assertEquals(subject.issuanceStateId, stored.issuanceStateId)
            assertEquals(subject.keyId, stored.keyId)
            assertEquals(subject.format, stored.format)
            assertEquals(subject.creation, stored.creation)
            assertEquals(subject.expiration, stored.expiration)
        }
    }

    @Test
    fun statusListingTracksSuspensionAndRestoration() = runTest {
        withIssuerEnvironment {
            val id = CredentialId("test-bucket", 7)
            assertEquals(CredentialState.Status.VALID, CredentialState.getCredentialStatus(id))

            CredentialState.setCredentialStatus(id, CredentialState.Status.SUSPENDED, subject.expiration)

            assertEquals(CredentialState.Status.SUSPENDED, CredentialState.getCredentialStatus(id))
            assertEquals(listOf(7 to CredentialState.Status.SUSPENDED), CredentialState.listNonValidCredentials(id.bucket))
            assertTrue(CredentialState.listNonValidCredentials("other-bucket").isEmpty())

            CredentialState.setCredentialStatus(id, CredentialState.Status.VALID, subject.expiration)

            assertEquals(CredentialState.Status.VALID, CredentialState.getCredentialStatus(id))
            assertTrue(CredentialState.listNonValidCredentials(id.bucket).isEmpty())
        }
    }

    @Test
    fun indexToIdentifierEncodesSingleByteIndexAndRejectsNegativeIndex() {
        assertEquals(ByteString(byteArrayOf(7)), CredentialState.indexToIdentifier(7))
        assertFailsWith<IllegalArgumentException> { CredentialState.indexToIdentifier(-1) }
    }
}
