package org.multipaz.openid4vci.credential

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Before
import org.junit.Test
import kotlin.time.Instant

class MintedCredentialTest {
    private val encodedCredential = "test-encoded-credential"
    private val creation = Instant.parse("2026-01-01T00:00:00Z")
    private val expiration = Instant.parse("2026-01-31T00:00:00Z")

    private var fixture: MintedCredential? = null
    private val mintedCredential: MintedCredential
        get() = checkNotNull(fixture)

    @Before
    fun setUp() {
        fixture = MintedCredential(encodedCredential, creation, expiration)
    }

    @After
    fun tearDown() {
        fixture = null
    }

    @Test
    fun constructorPreservesCredentialAndTimestamps() {
        assertEquals(encodedCredential, mintedCredential.credential)
        assertEquals(creation, mintedCredential.creation)
        assertEquals(expiration, mintedCredential.expiration)
    }

    @Test
    fun componentsReturnValuesInConstructorOrder() {
        val (credentialValue, createdAt, expiresAt) = mintedCredential

        assertEquals(encodedCredential, credentialValue)
        assertEquals(creation, createdAt)
        assertEquals(expiration, expiresAt)
    }

    @Test
    fun copyUpdatesSelectedPropertyAndPreservesOriginal() {
        val updatedExpiration = Instant.parse("2026-02-01T00:00:00Z")
        val copy = mintedCredential.copy(expiration = updatedExpiration)

        assertEquals(encodedCredential, copy.credential)
        assertEquals(creation, copy.creation)
        assertEquals(updatedExpiration, copy.expiration)
        assertEquals(expiration, mintedCredential.expiration)
    }

    @Test
    fun equalsUsesAllThreeProperties() {
        assertEquals(MintedCredential(encodedCredential, creation, expiration), mintedCredential)
        assertNotEquals(mintedCredential, mintedCredential.copy(credential = "different-credential"))
        assertNotEquals(
            mintedCredential,
            mintedCredential.copy(creation = Instant.parse("2026-01-02T00:00:00Z"))
        )
        assertNotEquals(
            mintedCredential,
            mintedCredential.copy(expiration = Instant.parse("2026-02-01T00:00:00Z"))
        )
    }

    @Test
    fun equalInstancesHaveEqualHashCodes() {
        val equivalent = MintedCredential(encodedCredential, creation, expiration)

        assertEquals(equivalent.hashCode(), mintedCredential.hashCode())
    }
}
