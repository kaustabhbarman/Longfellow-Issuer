package org.multipaz.verifier

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.util.getReaderIdentity
import org.multipaz.openid4vci.withIssuerEnvironment

class ReaderIdentityTest {
    @Test
    fun cborRoundTripPreservesReaderKeyAndCertificateChain() = runTest {
        withIssuerEnvironment {
            val subject = getReaderIdentity()
            val decoded = Openid4VpVerifierModel.ReaderIdentity.fromCbor(subject.toCbor())

            assertEquals(subject.privateKey.publicKey, decoded.privateKey.publicKey)
            assertEquals(subject.certificateChain.certificates, decoded.certificateChain.certificates)
        }
    }
}
