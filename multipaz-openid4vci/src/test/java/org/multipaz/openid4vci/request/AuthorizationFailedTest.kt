package org.multipaz.openid4vci.request

import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture

class AuthorizationFailedTest : IssuerUnitTestFixture<Exception>() {
    override fun createSubject(): Exception {
        val constructor = Class.forName("org.multipaz.openid4vci.request.AuthorizationFailed")
            .asSubclass(Exception::class.java)
            .getDeclaredConstructor()
        return constructor.apply { isAccessible = true }.newInstance()
    }

    @Test
    fun carriesTheAuthorizationFailureMessage() {
        assertEquals("Authorization failed", subject.message)
    }
}
