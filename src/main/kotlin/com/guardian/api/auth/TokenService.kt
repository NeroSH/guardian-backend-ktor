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
 * Issues and rotates access + refresh token pairs. Refresh tokens are opaque and stored only as
 * SHA-256 hashes; each rotation revokes the presented token and mints a new one, and replaying an
 * already-revoked token is treated as theft.
 */

import com.guardian.api.InvalidRefreshException
import com.guardian.api.RefreshTokens
import com.guardian.api.Role
import com.guardian.api.TokenSubject
import com.guardian.api.TokenTheftException
import org.jetbrains.exposed.v1.core.*
import org.jetbrains.exposed.v1.jdbc.Database
import org.jetbrains.exposed.v1.jdbc.insert
import org.jetbrains.exposed.v1.jdbc.selectAll
import org.jetbrains.exposed.v1.jdbc.transactions.transaction
import org.jetbrains.exposed.v1.jdbc.update
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.HexFormat
import java.util.UUID

/** Access + refresh pair handed to a client. Refresh is opaque; only its hash is stored. */
data class TokenPair(val accessToken: String, val refreshToken: String, val subjectId: UUID)

/**
 * Issues access+refresh pairs and rotates refresh tokens. Rotation: each refresh revokes the used
 * row and issues a new one. Presenting an already-revoked-but-known token is treated as theft.
 */
class TokenService(
    private val jwtService: JwtService,
    private val db: Database,
) {
    private val random = SecureRandom()

    fun issue(subjectId: UUID, familyId: UUID, role: Role, deviceId: UUID?): TokenPair {
        val access = jwtService.issueAccess(TokenSubject(subjectId, familyId, role, deviceId))
        val raw = randomToken()
        transaction(db) { insertRefresh(raw, subjectId, role, familyId) }
        return TokenPair(access, raw, subjectId)
    }

    fun rotate(rawRefresh: String): TokenPair = transaction(db) {
        val hash = sha256(rawRefresh)
        val row = RefreshTokens.selectAll().where { RefreshTokens.tokenHash eq hash }.singleOrNull()
            ?: throw InvalidRefreshException("Unknown refresh token")

        if (row[RefreshTokens.revokedAt] != null) {
            // A revoked token being replayed => the chain is compromised. Caller should force re-auth.
            throw TokenTheftException("Refresh token reuse detected")
        }
        if (!row[RefreshTokens.expiresAt].isAfter(Instant.now())) {
            throw InvalidRefreshException("Refresh token expired")
        }

        RefreshTokens.update({ RefreshTokens.id eq row[RefreshTokens.id] }) {
            it[revokedAt] = Instant.now() // rotate: burn the old one
        }

        val role = row[RefreshTokens.subjectRole]
        val subjectId = UUID.fromString(row[RefreshTokens.subjectId])
        val familyId = UUID.fromString(row[RefreshTokens.familyId])
        val deviceId = if (role == Role.DEVICE) subjectId else null

        val access = jwtService.issueAccess(TokenSubject(subjectId, familyId, role, deviceId))
        val raw = randomToken()
        insertRefresh(raw, subjectId, role, familyId)
        TokenPair(access, raw, subjectId)
    }

    /** Must be called within an open transaction. */
    private fun insertRefresh(raw: String, subjectId: UUID, role: Role, familyId: UUID) {
        RefreshTokens.insert {
            it[id] = UUID.randomUUID().toString()
            it[tokenHash] = sha256(raw)
            it[RefreshTokens.subjectId] = subjectId.toString()
            it[subjectRole] = role
            it[RefreshTokens.familyId] = familyId.toString()
            it[expiresAt] = Instant.now().plus(REFRESH_TTL_DAYS, ChronoUnit.DAYS)
            it[revokedAt] = null
        }
    }

    private fun randomToken(): String {
        val bytes = ByteArray(32).also(random::nextBytes)
        return HexFormat.of().formatHex(bytes)
    }

    private fun sha256(value: String): String =
        HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.toByteArray()))

    private companion object {
        const val REFRESH_TTL_DAYS = 90L
    }
}
