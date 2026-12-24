package org.multipaz.openid4vci.credential

import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture
import org.multipaz.openid4vci.withIssuerEnvironment

class CredentialDisplayTest : IssuerUnitTestFixture<CredentialDisplay>() {
    override fun createSubject() = CredentialDisplay("Fixture title", null)

    @Test
    fun constructorExposesTitleAndOptionalArtwork() {
        assertEquals("Fixture title", subject.title)
        assertNull(subject.cardArtUrl)
    }

    @Test
    fun createUsesDefaultTitleWhenConfigurationIsMissing() = runTest {
        withIssuerEnvironment {
            val result = CredentialDisplay.create(credentialRecord(), "test_missing_display")

            assertEquals("Untitled", result.title)
            assertNull(result.cardArtUrl)
        }
    }

    @Test
    fun cardArtRequiresContentAndCanRenderBlankCanvas() = runTest {
        assertNull(CredentialDisplay.cardArt(credentialRecord(), buildJsonObject {}))
        val config = Json.parseToJsonElement("""{"width":16,"height":10,"content":[]}""").jsonObject
        val canvas = checkNotNull(CredentialDisplay.cardArt(credentialRecord(), config))

        assertTrue(canvas.toDataUrl().startsWith("data:image/"))
    }
}
