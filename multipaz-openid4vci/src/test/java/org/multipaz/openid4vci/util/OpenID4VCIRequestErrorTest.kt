package org.multipaz.openid4vci.util

import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture

class OpenID4VCIRequestErrorTest : IssuerUnitTestFixture<OpenID4VCIRequestError>() {
    override fun createSubject() = OpenID4VCIRequestError("invalid_request", "Missing scope")

    @Test
    fun preservesProtocolErrorFieldsAndExceptionMessage() {
        assertEquals("invalid_request", subject.code)
        assertEquals("Missing scope", subject.description)
        assertEquals("Error: invalid_request, Missing scope", subject.message)
    }
}
