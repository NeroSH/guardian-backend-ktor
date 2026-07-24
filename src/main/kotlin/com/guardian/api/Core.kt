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
 * Core domain primitives shared across the app: the authentication principal [TokenSubject] carried
 * in the JWT, and the hierarchy of domain exceptions that [com.guardian.api.plugins.installGuardianStatusPages] maps to HTTP
 * status codes.
 */

import java.util.UUID

/**
 * Access-token subject: identity + family scope + role, carried in the JWT and rebuilt per request.
 * Also serves as the Ktor authentication principal (Ktor 3 dropped the `Principal` marker interface).
 */
data class TokenSubject(
    val subjectId: UUID,
    val familyId: UUID,
    val role: Role,
    val deviceId: UUID?,
)

// --- Domain exceptions -> HTTP status (mapped in StatusPages, except policy-conflict which needs a body) ---
class EmailTakenException(message: String) : RuntimeException(message)
class BadCredentialsException(message: String) : RuntimeException(message)
class InvalidRefreshException(message: String) : RuntimeException(message)
class TokenTheftException(message: String) : RuntimeException(message)
class PairingCodeInvalidException(message: String) : RuntimeException(message)
class PolicyConflictException(message: String) : RuntimeException(message)

/** Challenge nonce unknown, expired, or already consumed. */
class NonceInvalidException(message: String) : RuntimeException(message)

/** The presented verifiable credential failed cryptographic or policy validation. */
class CredentialInvalidException(message: String) : RuntimeException(message)

/**
 * The credential verified, but its claims are not strong enough to provision an account on their own
 * (e.g. a non-Gmail address, which Google verified at account creation but carries no freshness
 * claim). Distinct from [CredentialInvalidException] so the client can fall back to the password
 * flow instead of treating it as an attack.
 */
class CredentialInsufficientException(message: String) : RuntimeException(message)
