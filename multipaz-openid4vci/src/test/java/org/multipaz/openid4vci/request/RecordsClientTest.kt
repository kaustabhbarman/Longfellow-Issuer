package org.multipaz.openid4vci.request

import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertSame
import org.junit.Before
import org.junit.Test
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve

class RecordsClientTest {
    private var fixture: RecordsClient? = null

    @Before
    fun setUp() = runTest {
        fixture = RecordsClient(AsymmetricKey.anonymous(Crypto.createEcPrivateKey(EcCurve.P256)))
    }

    @After
    fun tearDown() {
        fixture = null
    }

    @Test
    fun copyRetainsConfiguredSigningKey() {
        val subject = checkNotNull(fixture)

        assertSame(subject.signingKey, subject.copy().signingKey)
    }
}
