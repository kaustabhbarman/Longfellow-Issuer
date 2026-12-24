package org.multipaz.openid4vci.credential

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.multipaz.cbor.DataItem
import org.multipaz.crypto.EcPublicKey
import org.multipaz.openid4vci.IssuerUnitTestFixture
import org.multipaz.openid4vci.credential.CredentialFactory.Companion.DEFAULT_PROOF_SIGNING_ALGORITHMS
import org.multipaz.openid4vci.util.CredentialId
import org.multipaz.openid4vci.withIssuerEnvironment
import org.multipaz.provisioning.CredentialFormat
import org.multipaz.server.enrollment.ServerIdentity
import org.multipaz.server.enrollment.getServerIdentity

class CredentialFactoryTest : IssuerUnitTestFixture<CredentialFactory>() {
    override fun createSubject(): CredentialFactory = TestFactory("test", "scope")

    @Test
    fun defaultDisplayIsAbsentAndInitializationIsSupported() = runTest {
        subject.initialize()

        assertNull(subject.display(credentialRecord()))
    }

    @Test
    fun defaultSigningKeyComesFromIssuerIdentity() = runTest {
        withIssuerEnvironment {
            assertEquals(
                getServerIdentity(ServerIdentity.CREDENTIAL_SIGNING).publicKey,
                subject.getSigningKey().publicKey
            )
        }
    }
}

internal class TestFactory(
    override val configurationId: String,
    override val scope: String
) : CredentialFactory {
    override val format = CredentialFormat.SdJwt("urn:example:credential")
    override val proofSigningAlgorithms = DEFAULT_PROOF_SIGNING_ALGORITHMS
    override val cryptographicBindingMethods = listOf("jwk")
    override val name = "Test credential"
    override val logo: String? = null
    var initializationCount = 0
        private set

    override suspend fun initialize() {
        initializationCount += 1
    }

    override suspend fun mint(
        systemOfRecordData: DataItem,
        authenticationKey: EcPublicKey?,
        credentialId: CredentialId
    ): MintedCredential = error("Mint is outside this fixture's contract")
}
