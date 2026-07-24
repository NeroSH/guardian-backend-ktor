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
 * Parent-authenticated HTTP routes for tamper alerts: `GET /alerts` to list and
 * `POST /alerts/{id}/ack` to acknowledge, mapping the service's [com.guardian.api.alerts.AckResult]
 * to HTTP status codes.
 */

import com.guardian.api.ErrorResponse
import com.guardian.api.Services
import com.guardian.api.TokenSubject
import com.guardian.api.alerts.AckResult
import io.ktor.http.HttpStatusCode
import io.ktor.server.auth.authenticate
import io.ktor.server.auth.principal
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.withContext
import java.util.UUID

fun Route.alertRoutes(services: Services) = authenticate("parent") {

    get("/alerts") {
        val principal = call.principal<TokenSubject>()!!
        val unacknowledgedOnly = call.request.queryParameters["unacknowledgedOnly"]?.toBoolean() ?: false

        val alerts = call.async(Dispatchers.IO) {
            services.alertService.list(principal.familyId, unacknowledgedOnly)
        }.await()
        call.respond(alerts)
    }

    post("/alerts/{id}/ack") {
        val principal = call.principal<TokenSubject>()!!
        val id = call.parameters["id"]?.let { runCatching { UUID.fromString(it) }.getOrNull() }
            ?: return@post call.respond(HttpStatusCode.BadRequest, ErrorResponse("bad_id"))

        when (withContext(Dispatchers.IO) { services.alertService.acknowledge(principal.familyId, id) }) {
            AckResult.OK -> call.respond(HttpStatusCode.NoContent)
            AckResult.NOT_FOUND -> call.respond(HttpStatusCode.NotFound)
            AckResult.FORBIDDEN -> call.respond(HttpStatusCode.Forbidden)
        }
    }
}
