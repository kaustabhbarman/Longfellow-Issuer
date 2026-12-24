package org.multipaz.openid4vci.request

import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture

class AdminCookieInvalidTest : IssuerUnitTestFixture<AdminCookieInvalid>() {
    override fun createSubject() = AdminCookieInvalid()

    @Test
    fun invalidAdminCookieCanBeCaughtByType() {
        assertSame(subject, assertThrows(AdminCookieInvalid::class.java) { throw subject })
    }
}
