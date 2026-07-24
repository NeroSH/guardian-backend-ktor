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
 * Verifies that policy edits persist, the version bumps monotonically on each write, and a stale
 * edit (wrong expectedVersion) is rejected with HTTP 409.
 */

import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.server.testing.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path
import kotlin.test.assertEquals

/** Policy edits persist, version bumps monotonically, and a stale write is rejected with 409. */
class PolicyPersistenceTest {
    @TempDir
    lateinit var tmp: Path

    @Test
    fun `policy edits persist, version bumps, stale write is rejected`() = testApplication {
        val config = testConfig(tmp.resolve("test.db").toString())
        application { guardianModule(config, initDatabase(config.dbPath)) }
        val client = createClient { }

        val token = client.registerParent("dad@example.com")

        val initial = client.get("/sync/policy?sinceVersion=-1") { bearerAuth(token) }.bodyAsText().asJson()
        assertEquals("0", initial["version"]!!.toString())

        val body = """{"appRules":[{"packageName":"com.game","dailyQuotaMs":3600000}],"devicePaused":false}"""
        val applied = client.post("/sync/policy?expectedVersion=0") {
            bearerAuth(token)
            contentType(ContentType.Application.Json)
            setBody(body)
        }.bodyAsText().asJson()
        assertEquals("1", applied["version"]!!.toString())

        val reread = client.get("/sync/policy?sinceVersion=-1") { bearerAuth(token) }.bodyAsText().asJson()
        assertEquals("1", reread["version"]!!.toString())

        // Stale write (expectedVersion still 0) -> 409.
        val stale = client.post("/sync/policy?expectedVersion=0") {
            bearerAuth(token)
            contentType(ContentType.Application.Json)
            setBody(body)
        }
        assertEquals(HttpStatusCode.Conflict, stale.status)
    }
}
