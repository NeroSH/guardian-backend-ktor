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
 * Verifies that usage ingest is idempotent by client event id (a re-posted batch stores one row) and
 * that a tamper event becomes a family-scoped parent alert that can be acknowledged.
 */

import io.ktor.client.request.bearerAuth
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.testing.testApplication
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.jetbrains.exposed.v1.core.eq
import org.jetbrains.exposed.v1.jdbc.selectAll
import org.jetbrains.exposed.v1.jdbc.transactions.transaction
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Usage stored idempotently; a tamper event becomes an acknowledgeable, family-scoped parent alert. */
class TelemetryPersistenceTest {
    @TempDir lateinit var tmp: Path

    @Test
    fun `usage is idempotent and tamper becomes an ackable alert`() = testApplication {
        val config = testConfig(tmp.resolve("test.db").toString())
        val db = initDatabase(config.dbPath)
        application { guardianModule(config, db) }
        val client = createClient { }

        val parent = client.registerParent("telemetry@example.com")
        val device = client.redeem(client.mintCode(parent))
        val deviceToken = device.str("accessToken")

        // Usage idempotency: post the same eventId twice -> exactly one row.
        val eventId = "evt-telemetry-1"
        val batch = """{"schemaVersion":1,"events":[
            {"eventId":"$eventId","packageName":"com.game","startTs":1000,"endTs":2000,
             "foregroundMs":1000,"localDay":"2026-07-18","bootId":"boot-1"}]}"""
        repeat(2) {
            val r = client.post("/sync/usage") {
                bearerAuth(deviceToken)
                contentType(ContentType.Application.Json)
                setBody(batch)
            }
            assertEquals(HttpStatusCode.OK, r.status)
        }
        val rows = transaction(db) { UsageEvents.selectAll().where { UsageEvents.eventId eq eventId }.count() }
        assertEquals(1L, rows)

        // Tamper -> parent alert -> ack.
        val evt = client.post("/sync/event") {
            bearerAuth(deviceToken)
            contentType(ContentType.Application.Json)
            setBody("""{"kind":"CLOCK_TAMPER","data":{"skewMs":"99999"}}""")
        }
        assertEquals(HttpStatusCode.NoContent, evt.status)

        val alerts = Json.parseToJsonElement(
            client.get("/alerts") { bearerAuth(parent) }.bodyAsText(),
        ).jsonArray
        val tamper = alerts.first { it.jsonObject["kind"]!!.jsonPrimitive.content == "CLOCK_TAMPER" }.jsonObject
        val alertId = tamper["id"]!!.jsonPrimitive.content

        val ack = client.post("/alerts/$alertId/ack") { bearerAuth(parent) }
        assertEquals(HttpStatusCode.NoContent, ack.status)

        val unacked = Json.parseToJsonElement(
            client.get("/alerts?unacknowledgedOnly=true") { bearerAuth(parent) }.bodyAsText(),
        ).jsonArray
        assertTrue(unacked.none { it.jsonObject["id"]!!.jsonPrimitive.content == alertId })
    }
}
