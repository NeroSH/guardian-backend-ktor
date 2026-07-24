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

package com.guardian.api.plugins

/**
 * Centralised error handling. Installs the Ktor StatusPages plugin that translates the app's domain
 * exceptions into HTTP status codes and uniform [com.guardian.api.ErrorResponse] bodies.
 */

import com.guardian.api.BadCredentialsException
import com.guardian.api.CredentialInsufficientException
import com.guardian.api.CredentialInvalidException
import com.guardian.api.EmailTakenException
import com.guardian.api.ErrorResponse
import com.guardian.api.InvalidRefreshException
import com.guardian.api.NonceInvalidException
import com.guardian.api.PairingCodeInvalidException
import com.guardian.api.TokenTheftException
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.Application
import io.ktor.server.application.install
import io.ktor.server.plugins.statuspages.StatusPages
import io.ktor.server.response.respond

/**
 * Maps domain exceptions to HTTP statuses (replaces Spring @ExceptionHandler). NOTE:
 * [com.guardian.api.PolicyConflictException] is intentionally NOT handled here — the /sync/policy route catches it so
 * the 409 body can carry the current snapshot.
 */
fun Application.installGuardianStatusPages() {
    install(StatusPages) {
        exception<EmailTakenException> { call, e ->
            call.respond(HttpStatusCode.Conflict, ErrorResponse(e.message ?: "conflict"))
        }
        exception<BadCredentialsException> { call, e ->
            call.respond(HttpStatusCode.Unauthorized, ErrorResponse(e.message ?: "unauthorized"))
        }
        exception<InvalidRefreshException> { call, e ->
            call.respond(HttpStatusCode.Unauthorized, ErrorResponse(e.message ?: "unauthorized"))
        }
        exception<TokenTheftException> { call, _ ->
            call.respond(HttpStatusCode.Forbidden, ErrorResponse("reauth_required"))
        }
        exception<PairingCodeInvalidException> { call, e ->
            call.respond(HttpStatusCode.UnprocessableEntity, ErrorResponse(e.message ?: "invalid_code"))
        }
        exception<NonceInvalidException> { call, e ->
            call.respond(HttpStatusCode.UnprocessableEntity, ErrorResponse(e.message ?: "invalid_nonce"))
        }
        // Deliberately terse: a caller probing the credential path learns only that it was rejected.
        exception<CredentialInvalidException> { call, _ ->
            call.respond(HttpStatusCode.Unauthorized, ErrorResponse("invalid_credential"))
        }
        // Not an attack — tells the client to fall back to email + password.
        exception<CredentialInsufficientException> { call, e ->
            call.respond(
                HttpStatusCode.UnprocessableEntity,
                ErrorResponse("verification_insufficient", reason = e.message ?: ""),
            )
        }
    }
}
