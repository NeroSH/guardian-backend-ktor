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
 * Ktor authentication wiring. Installs the two named JWT providers — `"parent"` and `"device"` —
 * that share one HS384 verifier and enforce the caller's role, rebuilding a [com.guardian.api.TokenSubject] principal
 * from the validated token.
 */

import com.auth0.jwt.JWT
import com.auth0.jwt.algorithms.Algorithm
import com.guardian.api.AppConfig
import com.guardian.api.ErrorResponse
import com.guardian.api.Role
import com.guardian.api.TokenSubject
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.auth.*
import io.ktor.server.auth.jwt.*
import io.ktor.server.response.*
import java.util.*

/**
 * Two named JWT providers sharing one verifier: "parent" and "device". Role is enforced in `validate`
 * (returning null = 401 via the challenge). HS384 matches the original jjwt token algorithm.
 */
fun Application.installGuardianAuth(config: AppConfig) {
    val algorithm = Algorithm.HMAC384(config.jwtSecret)
    val verifier = JWT.require(algorithm).build()

    fun JWTCredential.toSubject(): TokenSubject? = runCatching {
        TokenSubject(
            subjectId = UUID.fromString(payload.subject),
            familyId = UUID.fromString(payload.getClaim("familyId").asString()),
            role = Role.valueOf(payload.getClaim("role").asString()),
            deviceId = payload.getClaim("deviceId").asString()?.let(UUID::fromString),
        )
    }.getOrNull()

    install(Authentication) {
        jwt("parent") {
            verifier(verifier)
            validate { cred -> cred.toSubject()?.takeIf { it.role == Role.PARENT } }
            challenge { _, _ -> call.respond(HttpStatusCode.Unauthorized, ErrorResponse("unauthorized")) }
        }
        jwt("device") {
            verifier(verifier)
            validate { cred -> cred.toSubject()?.takeIf { it.role == Role.DEVICE } }
            challenge { _, _ -> call.respond(HttpStatusCode.Unauthorized, ErrorResponse("unauthorized")) }
        }
    }
}
