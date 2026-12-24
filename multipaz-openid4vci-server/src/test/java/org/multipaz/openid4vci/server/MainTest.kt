package org.multipaz.openid4vci.server

import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test
import org.multipaz.server.common.ServerConfiguration

class MainTest {
    private var checkConfiguration: Method? = null

    @Before
    fun setUp() {
        checkConfiguration = Class.forName(Main::class.java.name + "\$Companion")
            .getDeclaredMethod("checkConfiguration", ServerConfiguration::class.java)
            .apply { isAccessible = true }
    }

    @After
    fun tearDown() {
        checkConfiguration?.isAccessible = false
        checkConfiguration = null
    }

    @Test
    fun configurationRejectsDisablingBothAuthenticationMethods() {
        val failure = assertThrows(InvocationTargetException::class.java) {
            validateConfiguration(assertion = false, attestation = false)
        }

        assertEquals(IllegalArgumentException::class.java, failure.cause?.javaClass)
        assertEquals("No client authentication methods supported", failure.cause?.message)
    }

    @Test
    fun configurationAcceptsEitherAuthenticationMethod() {
        validateConfiguration(assertion = true, attestation = false)
        validateConfiguration(assertion = false, attestation = true)
    }

    private fun validateConfiguration(assertion: Boolean, attestation: Boolean) {
        val configuration = ServerConfiguration(arrayOf(
            "-param", "support_client_assertion=$assertion",
            "-param", "support_client_attestation=$attestation"
        ))
        checkNotNull(checkConfiguration).invoke(Main.Companion, configuration)
    }
}
