/*
 * Copyright 2026 NeroSH
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.guardian.api

/**
 * End-to-end verified-email auth: challenge, present credential, receive tokens, plus the defences —
 * nonce replay, unknown/expired nonce, wrong audience, non-Gmail fallback, and the rule that a
 * credential-provisioned account cannot be logged into with a password.
 */

import com.guardian.api.verifiedemail.SdJwtFixture
import io.ktor.client.HttpClient
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.testing.testApplication
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/** Challenge -> present credential -> tokens, plus the replay and password-fallback defences. */
class VerifiedEmailFlowTest {
    @TempDir lateinit var tmp: Path

    private val fixture = SdJwtFixture()

    private fun config(nonceTtlMinutes: Long = 5) =
        testConfig(tmp.resolve("test.db").toString()).copy(
            dcApiClientId = SdJwtFixture.AUDIENCE,
            verifiedEmailNonceTtlMinutes = nonceTtlMinutes,
        )

    /** Wraps a raw SD-JWT the way Credential Manager's `credentialJson` does. */
    private fun credentialResponse(presentation: String): String =
        """{"vp_token":{"user_info_query":[${Json.encodeToString(String.serializer(), presentation)}]}}"""

    private suspend fun HttpClient.challenge(): String =
        post("/auth/verified-email/challenge").bodyAsText().asJson().str("nonce")

    private suspend fun HttpClient.present(presentation: String, nonce: String) =
        post("/auth/verified-email") {
            contentType(ContentType.Application.Json)
            setBody(
                Json.encodeToString(
                    VerifiedEmailRequest.serializer(),
                    VerifiedEmailRequest(credentialResponse(presentation), nonce),
                ),
            )
        }

    @Test
    fun `verified credential provisions a family and signs in again on return`() = testApplication {
        val config = config()
        application {
            val db = initDatabase(config.dbPath)
            guardianModule(config, db, Services(config, db, fixture.jwkSource()))
        }
        val client = createClient { }

        val nonce = client.challenge()
        assertTrue(nonce.isNotBlank())

        val first = client.present(fixture.presentation(nonce = nonce), nonce)
        assertEquals(HttpStatusCode.Created, first.status)
        val tokens = first.bodyAsText().asJson()
        assertTrue(tokens.str("accessToken").isNotBlank())
        assertTrue(tokens.str("refreshToken").isNotBlank())

        // Same person returns: existing account, so 200 rather than 201, and a fresh token pair.
        val secondNonce = client.challenge()
        val second = client.present(fixture.presentation(nonce = secondNonce), secondNonce)
        assertEquals(HttpStatusCode.OK, second.status)
        assertNotEquals(tokens.str("refreshToken"), second.bodyAsText().asJson().str("refreshToken"))
    }

    @Test
    fun `a nonce cannot be replayed`() = testApplication {
        val config = config()
        application {
            val db = initDatabase(config.dbPath)
            guardianModule(config, db, Services(config, db, fixture.jwkSource()))
        }
        val client = createClient { }

        val nonce = client.challenge()
        val presentation = fixture.presentation(nonce = nonce)
        assertEquals(HttpStatusCode.Created, client.present(presentation, nonce).status)

        // Replaying the exact captured response must fail — this is the attack the server-issued
        // nonce exists to stop.
        val replay = client.present(presentation, nonce)
        assertEquals(HttpStatusCode.UnprocessableEntity, replay.status)
        assertEquals("nonce_already_used", replay.bodyAsText().asJson().str("error"))
    }

    @Test
    fun `an unknown nonce is rejected`() = testApplication {
        val config = config()
        application {
            val db = initDatabase(config.dbPath)
            guardianModule(config, db, Services(config, db, fixture.jwkSource()))
        }
        val client = createClient { }

        val response = client.present(fixture.presentation(nonce = "never-issued"), "never-issued")
        assertEquals(HttpStatusCode.UnprocessableEntity, response.status)
        assertEquals("unknown_nonce", response.bodyAsText().asJson().str("error"))
    }

    @Test
    fun `an expired nonce is rejected`() = testApplication {
        val config = config(nonceTtlMinutes = 0)
        application {
            val db = initDatabase(config.dbPath)
            guardianModule(config, db, Services(config, db, fixture.jwkSource()))
        }
        val client = createClient { }

        val nonce = client.challenge()
        val response = client.present(fixture.presentation(nonce = nonce), nonce)
        assertEquals(HttpStatusCode.UnprocessableEntity, response.status)
        assertEquals("nonce_expired", response.bodyAsText().asJson().str("error"))
    }

    @Test
    fun `a credential bound to another audience is rejected`() = testApplication {
        val config = config()
        application {
            val db = initDatabase(config.dbPath)
            guardianModule(config, db, Services(config, db, fixture.jwkSource()))
        }
        val client = createClient { }

        val nonce = client.challenge()
        val presentation = fixture.presentation(nonce = nonce, audience = "android:apk-key-hash:other-app")

        val response = client.present(presentation, nonce)
        assertEquals(HttpStatusCode.Unauthorized, response.status)
        assertEquals("invalid_credential", response.bodyAsText().asJson().str("error"))
    }

    @Test
    fun `a non-gmail address falls back instead of provisioning`() = testApplication {
        val config = config()
        application {
            val db = initDatabase(config.dbPath)
            guardianModule(config, db, Services(config, db, fixture.jwkSource()))
        }
        val client = createClient { }

        val nonce = client.challenge()
        val presentation = fixture.presentation(
            nonce = nonce,
            disclosedClaims = SdJwtFixture.defaultClaims(email = "parent@outlook.com"),
        )

        val response = client.present(presentation, nonce)
        assertEquals(HttpStatusCode.UnprocessableEntity, response.status)
        assertEquals("verification_insufficient", response.bodyAsText().asJson().str("error"))
    }

    @Test
    fun `a credential-provisioned account cannot be logged into with a password`() = testApplication {
        val config = config()
        application {
            val db = initDatabase(config.dbPath)
            guardianModule(config, db, Services(config, db, fixture.jwkSource()))
        }
        val client = createClient { }

        val nonce = client.challenge()
        client.present(fixture.presentation(nonce = nonce), nonce)

        // The account has a null password hash; the password path must reject it rather than blow up.
        val login = client.post("/auth/login") {
            contentType(ContentType.Application.Json)
            setBody("""{"email":"jane.doe@gmail.com","password":"anything-at-all"}""")
        }
        assertEquals(HttpStatusCode.Unauthorized, login.status)
    }
}
