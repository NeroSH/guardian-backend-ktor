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

package com.guardian.api.verifiedemail

/**
 * Orchestrates OTP-less parent authentication from a verified email credential: mints and consumes
 * single-use nonces, unwraps the OpenID4VP `vp_token`, delegates crypto to [SdJwtVerifier] and claim
 * checks to [VerifiedEmailPolicy], then finds or provisions the parent account and issues tokens.
 */

import com.guardian.api.CredentialInvalidException
import com.guardian.api.Families
import com.guardian.api.NonceInvalidException
import com.guardian.api.Role
import com.guardian.api.Users
import com.guardian.api.VerificationNonces
import com.guardian.api.auth.TokenPair
import com.guardian.api.auth.TokenService
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive
import org.jetbrains.exposed.v1.core.eq
import org.jetbrains.exposed.v1.jdbc.Database
import org.jetbrains.exposed.v1.jdbc.insert
import org.jetbrains.exposed.v1.jdbc.selectAll
import org.jetbrains.exposed.v1.jdbc.transactions.transaction
import org.jetbrains.exposed.v1.jdbc.update
import java.security.SecureRandom
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.HexFormat
import java.util.UUID

/** A server-issued challenge the client must feed to the Digital Credentials request. */
data class NonceChallenge(val nonce: String, val expiresAt: Instant)

/** Outcome of a verified-email authentication: tokens, plus whether this provisioned a new family. */
data class VerifiedEmailResult(val tokens: TokenPair, val created: Boolean)

/**
 * OTP-less parent authentication from a verified email credential.
 *
 * The nonce is minted here rather than on the client: a client-generated nonce proves nothing,
 * because a captured response would carry a nonce the server has no way to recognise as stale.
 */
class VerifiedEmailService(
    private val verifier: SdJwtVerifier,
    private val tokenService: TokenService,
    private val db: Database,
    private val nonceTtlMinutes: Long,
) {
    private val random = SecureRandom()
    private val json = Json { ignoreUnknownKeys = true }

    fun issueChallenge(): NonceChallenge {
        val nonce = HexFormat.of().formatHex(ByteArray(32).also(random::nextBytes))
        val expiresAt = Instant.now().plus(nonceTtlMinutes, ChronoUnit.MINUTES)
        transaction(db) {
            VerificationNonces.insert {
                it[id] = UUID.randomUUID().toString()
                it[VerificationNonces.nonce] = nonce
                it[createdAt] = Instant.now()
                it[VerificationNonces.expiresAt] = expiresAt
                it[consumedAt] = null
            }
        }
        return NonceChallenge(nonce, expiresAt)
    }

    fun authenticate(responseJson: String, nonce: String): VerifiedEmailResult {
        // Burn the nonce first, before any verification work. A challenge is spent by being used,
        // not by succeeding — otherwise a failed attempt leaves it live for another try.
        consumeNonce(nonce)

        val presentation = extractPresentation(responseJson)
        val claims = verifier.verify(presentation, nonce)
        val identity = VerifiedEmailPolicy.evaluate(claims)

        return findOrCreateParent(identity)
    }

    private fun consumeNonce(nonce: String) = transaction(db) {
        val row = VerificationNonces.selectAll()
            .where { VerificationNonces.nonce eq nonce }
            .singleOrNull()
            ?: throw NonceInvalidException("unknown_nonce")

        if (row[VerificationNonces.consumedAt] != null) throw NonceInvalidException("nonce_already_used")
        if (!row[VerificationNonces.expiresAt].isAfter(Instant.now())) {
            throw NonceInvalidException("nonce_expired")
        }

        VerificationNonces.update({ VerificationNonces.id eq row[VerificationNonces.id] }) {
            it[consumedAt] = Instant.now()
        }
    }

    /** Pulls the raw SD-JWT out of the OpenID4VP `vp_token` wrapper the Credential Manager returns. */
    private fun extractPresentation(responseJson: String): String {
        val root = runCatching { json.parseToJsonElement(responseJson) as JsonObject }
            .getOrElse { throw CredentialInvalidException("Response is not a JSON object") }
        val vpToken = root["vp_token"] as? JsonObject
            ?: throw CredentialInvalidException("Response has no vp_token")

        // Keyed by the dcql_query credential id the client sent; take the single entry rather than
        // hardcoding the name, so a client-side rename cannot silently break this.
        val entry = vpToken.values.firstOrNull() as? JsonArray
            ?: throw CredentialInvalidException("vp_token holds no presentation")
        return entry.firstOrNull()?.jsonPrimitive?.contentOrNull
            ?: throw CredentialInvalidException("vp_token entry is empty")
    }

    private fun findOrCreateParent(identity: VerifiedIdentity): VerifiedEmailResult {
        data class Resolved(val userId: UUID, val familyId: UUID, val role: Role, val created: Boolean)

        val resolved = transaction(db) {
            val existing = Users.selectAll().where { Users.email eq identity.email }.singleOrNull()
            if (existing != null) {
                // The credential proves control of the address, so this doubles as sign-in for an
                // account originally created with a password.
                Users.update({ Users.id eq existing[Users.id] }) { it[emailVerified] = true }
                return@transaction Resolved(
                    userId = UUID.fromString(existing[Users.id]),
                    familyId = UUID.fromString(existing[Users.familyId]),
                    role = existing[Users.role],
                    created = false,
                )
            }

            val uid = UUID.randomUUID()
            val fid = UUID.randomUUID()
            Families.insert {
                it[id] = fid.toString()
                it[name] = "${identity.displayName ?: identity.email}'s family"
                it[ownerUserId] = uid.toString()
                it[createdAt] = Instant.now()
            }
            Users.insert {
                it[id] = uid.toString()
                it[email] = identity.email
                it[passwordHash] = null // no password: this account signs in by credential only
                it[emailVerified] = true
                it[role] = Role.PARENT
                it[familyId] = fid.toString()
                it[createdAt] = Instant.now()
            }
            Resolved(uid, fid, Role.PARENT, created = true)
        }

        val tokens = tokenService.issue(resolved.userId, resolved.familyId, resolved.role, deviceId = null)
        return VerifiedEmailResult(tokens, resolved.created)
    }
}
