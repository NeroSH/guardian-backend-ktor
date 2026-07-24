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

package com.guardian.api.auth

/**
 * Mints short-lived, HS384-signed access tokens from a [com.guardian.api.TokenSubject]. Verification
 * of these tokens is performed by the Ktor JWT plugin using the same secret and algorithm.
 */

import com.auth0.jwt.JWT
import com.auth0.jwt.algorithms.Algorithm
import com.guardian.api.TokenSubject
import java.time.Instant
import java.time.temporal.ChronoUnit

/**
 * Issues short-lived HS384 access tokens (matches the original jjwt behavior: a >=48-byte secret
 * selected HS384). Verification is performed by the Ktor JWT plugin using the same algorithm.
 */
class JwtService(
    secret: String,
    private val accessTtlMinutes: Long,
) {
    private val algorithm: Algorithm = Algorithm.HMAC384(secret)

    fun issueAccess(subject: TokenSubject): String {
        val now = Instant.now()
        return JWT.create()
            .withSubject(subject.subjectId.toString())
            .withClaim("familyId", subject.familyId.toString())
            .withClaim("role", subject.role.name)
            .apply { subject.deviceId?.let { withClaim("deviceId", it.toString()) } }
            .withIssuedAt(now)
            .withExpiresAt(now.plus(accessTtlMinutes, ChronoUnit.MINUTES))
            .sign(algorithm)
    }
}
