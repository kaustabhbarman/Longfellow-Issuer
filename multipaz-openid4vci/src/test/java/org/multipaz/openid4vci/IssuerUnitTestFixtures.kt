package org.multipaz.openid4vci

import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import org.junit.After
import org.junit.Before
import org.multipaz.openid4vci.util.DrivingPrivilege
import org.multipaz.openid4vci.util.MdlApplicant
import org.multipaz.openid4vci.util.PidApplicant
import org.multipaz.server.common.ServerConfiguration
import org.multipaz.server.common.ServerEnvironment
import org.multipaz.server.common.ServerEnvironmentInitializer

abstract class IssuerUnitTestFixture<T : Any> {
    private var fixture: T? = null
    protected val subject: T get() = checkNotNull(fixture)

    protected abstract fun createSubject(): T

    @Before
    fun setUp() {
        fixture = createSubject()
    }

    @After
    fun tearDown() {
        fixture = null
    }
}

internal const val TEST_ISSUER_URL = "https://issuer.example.test"

internal suspend fun <T> withIssuerEnvironment(
    vararg parameters: String,
    initialize: suspend ServerEnvironmentInitializer.() -> Unit = {},
    block: suspend () -> T
): T {
    val args = (listOf("base_url=$TEST_ISSUER_URL", "database_engine=ephemeral") + parameters)
        .flatMap { listOf("-param", it) }
    val environment = ServerEnvironment.create(ServerConfiguration(args.toTypedArray()), initialize)
    return withContext(environment.await()) { block() }
}

internal fun mdlApplicant() = MdlApplicant(
    givenName = "Ada",
    familyName = "Example",
    birthDate = "1990-02-03",
    portrait = ByteString(byteArrayOf(1, 2, 3)),
    documentNumber = "DL-123",
    issueDate = "2024-01-02",
    expiryDate = "2034-01-02",
    issuingAuthority = "Test Authority",
    issuingCountry = "UT",
    drivingPrivileges = listOf(DrivingPrivilege("B", "2024-01-02", "2034-01-02"))
)

internal fun pidApplicant() = PidApplicant(
    givenName = "Ada",
    familyName = "Example",
    birthDate = "1990-02-03",
    personalIdNumber = "PID-123",
    portrait = ByteString(byteArrayOf(1, 2, 3)),
    residentCity = "Example City",
    nationality = "UT"
)
