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
 * HTTP routes under `/auth`: password register/login/refresh, plus the OTP-less verified-email flow
 * (`/auth/verified-email/challenge` to mint a nonce and `/auth/verified-email` to present a Digital
 * Credential). All security-relevant work happens server-side.
 */

import com.guardian.api.ErrorResponse
import com.guardian.api.NonceChallengeResponse
import com.guardian.api.RegisterRequest
import com.guardian.api.LoginRequest
import com.guardian.api.RefreshRequest
import com.guardian.api.Services
import com.guardian.api.TokenResponse
import com.guardian.api.VerifiedEmailRequest
import io.ktor.http.HttpStatusCode
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.post
import io.ktor.server.routing.route
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.slf4j.Logger

context(log: Logger)
fun Route.authRoutes(services: Services) = route("/auth") {

    post("/register") {
        val req = call.receive<RegisterRequest>()
        if (req.email.isBlank() || req.password.length < 8) {
            return@post call.respond(HttpStatusCode.BadRequest, ErrorResponse("invalid_email_or_password"))
        }
        val pair = withContext(Dispatchers.IO) { services.authService.registerParent(req.email, req.password) }
        call.respond(HttpStatusCode.Created, TokenResponse(pair.accessToken, pair.refreshToken))
    }

    post("/login") {
        val req = call.receive<LoginRequest>()
        val pair = withContext(Dispatchers.IO) { services.authService.login(req.email, req.password) }
        call.respond(TokenResponse(pair.accessToken, pair.refreshToken))
    }

    post("/refresh") {
        val req = call.receive<RefreshRequest>()
        val pair = withContext(Dispatchers.IO) { services.authService.refresh(req.refreshToken) }
        call.respond(TokenResponse(pair.accessToken, pair.refreshToken))
    }

    // --- OTP-less sign-up/sign-in via a verified email Digital Credential ---

    /** Mints the single-use nonce the client must embed in its OpenID4VP request. */
    post("/verified-email/challenge") {
        val challenge = withContext(Dispatchers.IO) { services.verifiedEmailService.issueChallenge() }
        call.respond(NonceChallengeResponse(challenge.nonce, challenge.expiresAt.toString()))
    }

    /**
     * Verifies the presented credential and signs the parent in, provisioning a family on first use.
     * Everything security-relevant happens server-side: the client's own parse of the SD-JWT is for
     * display only and is never trusted here.
     */
    post("/verified-email") {
        val req = call.receive<VerifiedEmailRequest>()
        if (req.responseJson.isBlank() || req.nonce.isBlank()) {
            return@post call.respond(HttpStatusCode.BadRequest, ErrorResponse("missing_credential_or_nonce"))
        }
        val result = withContext(Dispatchers.IO) {
            services.verifiedEmailService.authenticate(req.responseJson, req.nonce)
        }
        call.respond(
            if (result.created) HttpStatusCode.Created else HttpStatusCode.OK,
            TokenResponse(result.tokens.accessToken, result.tokens.refreshToken),
        )
    }
}
