package org.multipaz.openid4vci.util

import kotlinx.coroutines.test.runTest
import kotlin.time.Clock
import kotlin.time.Duration.Companion.hours
import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.openid4vci.IssuerUnitTestFixture
import org.multipaz.openid4vci.withIssuerEnvironment

class IssuanceStateTest : IssuerUnitTestFixture<IssuanceState>() {
    override fun createSubject() = IssuanceState(
        clientId = "test-client",
        scope = "core",
        clientAttestationKey = null,
        dpopKey = null,
        redirectUri = null,
        codeChallenge = null,
        configurationId = "pid_mdoc"
    )

    @Test
    fun createUpdateGetAndListPreserveSessionState() = runTest {
        withIssuerEnvironment {
            val expiry = Clock.System.now() + 1.hours
            val id = IssuanceState.createIssuanceState(subject, expiry)
            assertEquals(subject, IssuanceState.getIssuanceState(id))

            subject.applicantId = "test-applicant"
            IssuanceState.updateIssuanceState(id, subject, null)

            assertEquals(listOf(id to subject), IssuanceState.listIssuanceStates())
        }
    }

    @Test
    fun purgeExpiredCredentialsRetainsOnlyUnexpiredEntries() {
        val now = Clock.System.now()
        val expired = IssuanceState.CredentialData("test", 0, now - 1.hours)
        val active = IssuanceState.CredentialData("test", 1, now + 1.hours)
        subject.credentials.addAll(listOf(expired, active))

        subject.purgeExpiredCredentials()

        assertEquals(listOf(active), subject.credentials)
    }
}
