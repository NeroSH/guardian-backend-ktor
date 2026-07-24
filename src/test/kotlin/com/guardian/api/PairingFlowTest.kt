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
 * End-to-end pairing test: a parent registers, mints a code, a child redeems it, refresh rotates the
 * device tokens, and a second redemption of the same code is rejected as single-use.
 */

import io.ktor.client.request.*
import io.ktor.http.*
import io.ktor.server.testing.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** register parent -> mint code -> child redeems -> refresh rotates -> code is single-use. */
class PairingFlowTest {
    @TempDir
    lateinit var tmp: Path

    @Test
    fun `full pairing flow issues and rotates device tokens`() = testApplication {
        val config = testConfig(tmp.resolve("test.db").toString())
        application { guardianModule(config, initDatabase(config.dbPath)) }
        val client = createClient { }

        val parentAccess = client.registerParent("mom@example.com")
        assertTrue(parentAccess.isNotBlank())

        val code = client.mintCode(parentAccess)
        val device = client.redeem(code)
        val deviceRefresh = device.str("refreshToken")
        assertTrue(device.str("deviceId").isNotBlank())
        assertTrue(device.str("accessToken").isNotBlank())

        // Refresh rotates the device token pair.
        val refreshed = client.post("/auth/refresh") {
            contentType(ContentType.Application.Json)
            setBody("""{"refreshToken":"$deviceRefresh"}""")
        }
        assertEquals(HttpStatusCode.OK, refreshed.status)

        // The pairing code is single-use -> second redemption is rejected (422).
        val second = client.post("/devices/register") {
            contentType(ContentType.Application.Json)
            setBody("""{"pairingCode":"$code"}""")
        }
        assertEquals(HttpStatusCode.UnprocessableEntity, second.status)
    }
}
