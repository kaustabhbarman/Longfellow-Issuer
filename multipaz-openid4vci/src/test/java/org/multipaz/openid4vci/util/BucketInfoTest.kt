package org.multipaz.openid4vci.util

import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve

class BucketInfoTest {
    private var fixture: CredentialState.BucketInfo? = null

    @Before
    fun setUp() = runTest {
        fixture = CredentialState.BucketInfo("mso_mdoc", Crypto.createEcPrivateKey(EcCurve.P256).publicKey)
    }

    @After
    fun tearDown() {
        fixture = null
    }

    @Test
    fun cborRoundTripPreservesFormatAndKey() {
        val subject = checkNotNull(fixture)

        assertEquals(subject, CredentialState.BucketInfo.fromCbor(subject.toCbor()))
    }
}
