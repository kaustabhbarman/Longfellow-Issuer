package org.multipaz.verifier

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.cbor.buildCborMap
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.openid4vci.IssuerUnitTestFixture

class MdocPresentationTest : IssuerUnitTestFixture<Openid4VpVerifierModel.MdocPresentation>() {
    override fun createSubject() = runBlocking {
        val data = buildCborMap {
            put("version", "1.0")
            put("status", DeviceResponse.STATUS_OK)
        }
        Openid4VpVerifierModel.MdocPresentation(DeviceResponse.fromDataItem(data))
    }

    @Test
    fun exposesParsedDeviceResponse() {
        assertEquals("1.0", subject.deviceResponse.version)
        assertEquals(DeviceResponse.STATUS_OK, subject.deviceResponse.status)
    }
}
