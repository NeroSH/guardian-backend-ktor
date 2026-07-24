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

package com.guardian.api.routes

/**
 * HTTP routes under `/sync`: the signed policy pull (GET and QUERY, for parents and devices), the
 * parent policy edit with optimistic-lock 409 handling, idempotent device usage ingest, and
 * tamper/heartbeat event recording.
 */

import com.guardian.api.*
import com.guardian.api.sync.PolicySigner
import io.ktor.http.*
import io.ktor.server.auth.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import org.slf4j.Logger
import org.slf4j.MarkerFactory

// encodeDefaults so the signed body is complete + stable (client verifies over the exact bytes).
private val policyJson = Json { encodeDefaults = true }

context(log: Logger)
fun Route.syncRoutes(services: Services) {
    val syncMarker = MarkerFactory.getMarker("SyncMarker")

    suspend fun RoutingContext.querySyncPolicy() {
        val principal = call.principal<TokenSubject>()!!
        val since = call.request.queryParameters["sinceVersion"]?.toLongOrNull() ?: 0L

        val current = call.async { services.policyService.currentVersion(principal.familyId) }.await()
        log.debug(syncMarker, "/sync/policy?sinceVersion=$since -> local=$current")
        if (current <= since) return call.respond(HttpStatusCode.NotModified)

        val snapshot = call.async { services.policyService.snapshot(principal.familyId) }.await()
        val json = policyJson.encodeToString(PolicySnapshotDto.serializer(), snapshot)
        call.response.headers.append(PolicySigner.SIGNATURE_HEADER, services.policySigner.sign(json.toByteArray()))
        call.respondText(json, ContentType.Application.Json)
    }
    authenticate("parent", "device") {
        // Signed policy pull. Body is a pre-serialized JSON string signed over its exact bytes.
        //
        // Spelled out as route(path, method) + handle rather than the shorter `query("/sync/policy")`
        // — the two are the same thing (Route.query is defined as exactly this), but IDEA's Ktor
        // plugin only recognises route/handle/get/post/put/head/patch/delete/options/webSocket, so
        // the `query` builder leaves this endpoint invisible in the Endpoints tool window.
        route("/sync/policy", HttpMethod.Query) {
            handle { querySyncPolicy() }
        }

        // Signed policy pull. Body is a pre-serialized JSON string signed over its exact bytes.
        get("/sync/policy") {
            querySyncPolicy()
        }
    }

    authenticate("parent") {
        // Parent edit. Optimistic lock; a stale write returns 409 WITH the current snapshot as body.
        post("/sync/policy") {
            val principal = call.principal<TokenSubject>()!!
            val expected = call.request.queryParameters["expectedVersion"]?.toLongOrNull() ?: 0L
            val edit = call.receive<PolicyEditDto>()
            try {
                // withContext, not call.async: a failing async child also cancels the call's job, so
                // the conflict escaped to the engine as a 500 even though it was caught here — the
                // documented "409 with the current snapshot" never actually reached the client.
                val snap = withContext(Dispatchers.IO) {
                    services.policyService.apply(principal.familyId, expected, edit)
                }
                call.respond(snap)
            } catch (_: PolicyConflictException) {
                val snap = call.async { services.policyService.snapshot(principal.familyId) }.await()
                call.respond(HttpStatusCode.Conflict, snap)
            }
        }
    }

    authenticate("device") {
        // Telemetry ingest — idempotent by client eventId.
        post("/sync/usage") {
            val principal = call.principal<TokenSubject>()!!
            val batch = call.receive<UsageBatchDto>()
            val accepted = call.async { services.usageIngest.ingest(principal.deviceId, batch.events) }.await()
            call.respond(UsageAckDto(accepted))
        }

        // Tamper / heartbeat events — free-form {kind, data}.
        post("/sync/event") {
            val principal = call.principal<TokenSubject>()!!
            val body = call.receive<JsonObject>()
            val kind = (body["kind"] as? JsonPrimitive)?.contentOrNull ?: "unknown"
            call.launch {
                services.eventIngest.record(principal.deviceId, kind, body.toString())
                log.debug(syncMarker, "/sync/event eventIngest is recorded")
            }
            call.respond(HttpStatusCode.NoContent)
        }
    }
}
