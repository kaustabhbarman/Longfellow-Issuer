package org.multipaz.verifier

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import kotlin.test.assertIs
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.JsonWebEncryption
import org.multipaz.documenttype.JsonCannedRequest
import org.multipaz.documenttype.SingleDocumentCannedRequest
import org.multipaz.openid4vci.TEST_ISSUER_URL
import org.multipaz.openid4vci.util.getReaderIdentity
import org.multipaz.openid4vci.withIssuerEnvironment
import org.multipaz.util.fromBase64Url

class Openid4VpVerifierModelTest {
    private var fixture: Openid4VpVerifierModel? = null
    private val subject get() = checkNotNull(fixture)
    private val responseUri = "$TEST_ISSUER_URL/openid4vp_response"

    @Before
    fun setUp() = runTest {
        fixture = Openid4VpVerifierModel(
            clientId = "test-client",
            nonce = ByteString(byteArrayOf(1, 2, 3)),
            ephemeralPrivateKey = Crypto.createEcPrivateKey(EcCurve.P256)
        )
    }

    @After
    fun tearDown() {
        fixture = null
    }

    @Test
    fun makeRequestEncodesSdJwtQueryAndRecordsRequestedFormat() = runTest {
        withIssuerEnvironment {
            val request = SingleDocumentCannedRequest(
                id = "pid",
                displayName = "Test PID",
                mdocRequest = null,
                jsonRequest = JsonCannedRequest("urn:example:pid", emptyList())
            )

            val jwt = subject.makeRequest(
                state = "test-state",
                responseMode = "direct_post.jwt",
                requests = mapOf("pid" to request),
                readerIdentity = getReaderIdentity(),
                responseUri = responseUri
            )

            val body = Json.parseToJsonElement(jwt.split('.')[1].fromBase64Url().decodeToString()).jsonObject
            assertEquals("test-state", body.getValue("state").jsonPrimitive.content)
            assertEquals(responseUri, body.getValue("response_uri").jsonPrimitive.content)
            val query = body.getValue("dcql_query").jsonObject.getValue("credentials").jsonArray.single().jsonObject
            assertEquals("pid", query.getValue("id").jsonPrimitive.content)
            assertEquals("dc+sd-jwt", query.getValue("format").jsonPrimitive.content)
            assertEquals(mapOf("pid" to "dc+sd-jwt"), subject.requestedFormats)
        }
    }

    @Test
    fun processResponseParsesEncryptedSdJwtPresentation() = runTest {
        subject.requestedFormats["pid"] = "dc+sd-jwt"
        val payload = buildJsonObject {
            putJsonObject("vp_token") { put("pid", "test-compact-serialization") }
        }
        val encrypted = JsonWebEncryption.encrypt(
            payload,
            subject.ephemeralPrivateKey.publicKey,
            Algorithm.A128GCM,
            apu = ByteString(byteArrayOf(4, 5, 6)),
            apv = subject.nonce
        )

        val presentation = assertIs<Openid4VpVerifierModel.SdJwtPresentation>(
            subject.processResponse(responseUri, encrypted).getValue("pid")
        )

        assertEquals("test-compact-serialization", presentation.compactSerialization)
    }

    @Test
    fun cborRoundTripPreservesRequestContext() {
        subject.requestedFormats["pid"] = "dc+sd-jwt"
        val decoded = Openid4VpVerifierModel_fromDataItem(subject.toDataItem())

        assertEquals(subject.clientId, decoded.clientId)
        assertEquals(subject.nonce, decoded.nonce)
        assertEquals(subject.ephemeralPrivateKey.publicKey, decoded.ephemeralPrivateKey.publicKey)
        assertEquals(subject.requestedFormats, decoded.requestedFormats)
    }
}
