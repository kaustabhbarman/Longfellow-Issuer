package org.multipaz.openid4vci.customization

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture

class NoncesTest : IssuerUnitTestFixture<NonceManager.Nonces>() {
    override fun createSubject() = NonceManager.Nonces(credentialNonce = "test-credential-nonce")

    @Test
    fun omittedNonceKindsAreAbsent() {
        assertNull(subject.dpopNonce)
        assertNull(subject.clientAttestationNonce)
        assertEquals("test-credential-nonce", subject.credentialNonce)
    }
}
