package org.multipaz.openid4vci.request

import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Before
import org.junit.Test
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey

class KeyAndIdTest {
    private var fixture: Pair<EcPublicKey, Any>? = null

    @Before
    fun setUp() = runTest {
        val key = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val constructor = Class.forName("org.multipaz.openid4vci.request.KeyAndId")
            .getDeclaredConstructor(EcPublicKey::class.java, String::class.java)
        fixture = key to constructor.apply { isAccessible = true }.newInstance(key, "test-key-id")
    }

    @After
    fun tearDown() {
        fixture = null
    }

    @Test
    fun associatesHolderKeyWithItsIdentifier() {
        val (key, subject) = checkNotNull(fixture)
        val getKey = subject.javaClass.getDeclaredMethod("getKey").apply { isAccessible = true }
        val getId = subject.javaClass.getDeclaredMethod("getId").apply { isAccessible = true }

        assertSame(key, getKey.invoke(subject))
        assertEquals("test-key-id", getId.invoke(subject))
    }
}
