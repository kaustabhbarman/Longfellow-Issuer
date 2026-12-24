package org.multipaz.openid4vci.credential

import kotlinx.datetime.LocalDate
import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertEquals
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.putCborMap
import org.multipaz.cbor.toDataItemFullDate
import org.multipaz.cose.Cose
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey
import org.multipaz.mdoc.issuersigned.IssuerNamespaces
import org.multipaz.mdoc.issuersigned.IssuerSignedItem
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.openid4vci.TEST_ISSUER_URL
import org.multipaz.openid4vci.util.CredentialId
import org.multipaz.provisioning.CredentialFormat
import org.multipaz.revocation.RevocationStatus
import org.multipaz.sdjwt.SdJwt
import org.multipaz.util.fromBase64Url

internal val testCredentialId = CredentialId("test-bucket", 7)

internal fun credentialRecord() = buildCborMap {
    putCborMap("core") {
        put("given_name", "Ada")
        put("family_name", "Example")
        put("birth_date", LocalDate.parse("1990-02-03").toDataItemFullDate())
        put("portrait", Bstr(byteArrayOf(1, 2, 3)))
        put("utopia_id_number", "PID-123")
    }
    putCborMap("records") {
        putCborMap("mDL") {
            putCborMap("") {
                put("document_number", "DL-123")
                put("issuing_country", "UT")
            }
        }
        putCborMap("payment") {
            putCborMap("") { put("account_number", "01234567") }
        }
        putCborMap("movie") {
            putCborMap("") { put("movie_title", "Example Movie") }
        }
        putCborMap("naturalization") { putCborMap("") {} }
        putCborMap("wholesale") {
            putCborMap("") { put("membership_number", "MEM-123") }
        }
    }
}

internal suspend fun testHolderKey() = Crypto.createEcPrivateKey(EcCurve.P256).publicKey

internal suspend fun CredentialFactory.assertMdoc(
    holderKey: EcPublicKey,
    revocationStatus: RevocationStatus = testStatusList
): Map<String, IssuerSignedItem> {
    val credential = mint(credentialRecord(), holderKey, testCredentialId)
    val issuerSigned = Cbor.decode(credential.credential.fromBase64Url())
    val issuerAuth = issuerSigned["issuerAuth"].asCoseSign1
    val signingKey = getSigningKey()
    Cose.coseSign1Check(signingKey.publicKey, null, issuerAuth, signingKey.algorithm)
    val mso = MobileSecurityObject.fromDataItem(Cbor.decode(checkNotNull(issuerAuth.payload)).asTaggedEncodedCbor)
    val namespaces = IssuerNamespaces.fromDataItem(issuerSigned["nameSpaces"])

    assertEquals((format as CredentialFormat.Mdoc).docType, mso.docType)
    assertEquals(holderKey, mso.deviceKey)
    assertEquals(credential.creation, mso.validFrom)
    assertEquals(credential.expiration, mso.validUntil)
    assertEquals(revocationStatus, mso.revocationStatus)
    assertEquals(mso.valueDigests, namespaces.getValueDigests(mso.digestAlgorithm))
    return namespaces.data.values.flatMap { it.entries }.associate { it.key to it.value }
}

internal suspend fun CredentialFactory.assertSdJwt(holderKey: EcPublicKey?): JsonObject {
    val credential = mint(credentialRecord(), holderKey, testCredentialId)
    val decoded = SdJwt.fromCompactSerialization(credential.credential)

    assertEquals((format as CredentialFormat.SdJwt).vct, decoded.credentialType)
    assertEquals(TEST_ISSUER_URL, decoded.issuer)
    assertEquals(holderKey, decoded.kbKey)
    assertEquals(credential.creation.epochSeconds, decoded.validFrom?.epochSeconds)
    assertEquals(credential.expiration.epochSeconds, decoded.validUntil?.epochSeconds)
    assertEquals(testStatusList, decoded.revocationStatus)
    return decoded.verify(getSigningKey().publicKey)
}

private val testStatusList = RevocationStatus.StatusList(7, "$TEST_ISSUER_URL/status_list/test-bucket", null)
