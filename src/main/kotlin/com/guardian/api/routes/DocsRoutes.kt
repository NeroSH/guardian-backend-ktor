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
 * Serves the bundled OpenAPI spec: interactive Swagger UI at `/swagger` and the raw document at
 * `/openapi.yaml`. Deliberately unauthenticated — the contract holds no secrets.
 */

import com.guardian.api.ErrorResponse
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.server.plugins.swagger.swaggerUI
import io.ktor.server.response.respond
import io.ktor.server.response.respondText
import io.ktor.server.routing.Routing
import io.ktor.server.routing.get

/** Bundled in `src/main/resources`, so the spec ships inside the fat jar. */
private const val SPEC_RESOURCE = "openapi/documentation.yaml"

/**
 * Interactive API docs. Deliberately unauthenticated: the spec describes the contract, it contains no
 * secrets, and requiring a token to read it would defeat the point during pairing/debugging. Put it
 * behind the ingress if a deployment needs it private.
 */
fun Routing.docsRoutes() {
    // Swagger UI at /swagger. Note it loads the Swagger UI assets from a CDN, so the browser
    // rendering the page needs internet access; the API itself does not.
    swaggerUI(path = "swagger", swaggerFile = SPEC_RESOURCE) {
        // Ktor 3.5.1 defaults to 5.31.0, which predates Swagger UI's OpenAPI 3.2.0 support. The spec
        // needs 3.2.0 for the `query` path-item field on /sync/policy, so pin a build that renders it.
        version = "5.32.11"
    }

    // The raw spec, for client codegen and for anyone who prefers their own viewer.
    get("/openapi.yaml") {
        val spec = call.application.environment.classLoader
            .getResourceAsStream(SPEC_RESOURCE)
            ?.bufferedReader()
            ?.use { it.readText() }
        if (spec == null) {
            call.respond(HttpStatusCode.NotFound, ErrorResponse("spec_not_bundled"))
        } else {
            call.respondText(spec, ContentType.parse("application/yaml"))
        }
    }
}
