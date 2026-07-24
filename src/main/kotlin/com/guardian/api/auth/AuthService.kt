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
 * Email/password authentication for parents: registration (which creates the owning family),
 * BCrypt-verified login, and refresh-token rotation. Credential-only accounts (null password hash)
 * are rejected from the password path without leaking their existence.
 */

import at.favre.lib.crypto.bcrypt.BCrypt
import com.guardian.api.BadCredentialsException
import com.guardian.api.EmailTakenException
import com.guardian.api.Families
import com.guardian.api.Role
import com.guardian.api.Users
import org.jetbrains.exposed.v1.core.*
import org.jetbrains.exposed.v1.jdbc.Database
import org.jetbrains.exposed.v1.jdbc.insert
import org.jetbrains.exposed.v1.jdbc.selectAll
import org.jetbrains.exposed.v1.jdbc.transactions.transaction
import java.time.Instant
import java.util.UUID

class AuthService(
    private val tokenService: TokenService,
    private val db: Database,
) {
    private val hasher = BCrypt.withDefaults()
    private val verifier = BCrypt.verifyer()

    /** Register a parent: creates a new family owned by that parent, returns a token pair. */
    fun registerParent(email: String, password: String): TokenPair {
        val normalized = email.trim().lowercase()
        val (userId, familyId) = transaction(db) {
            val taken = Users.selectAll().where { Users.email eq normalized }.any()
            if (taken) throw EmailTakenException("Email already registered")

            val uid = UUID.randomUUID()
            val fid = UUID.randomUUID()
            Families.insert {
                it[id] = fid.toString()
                it[name] = "$normalized's family"
                it[ownerUserId] = uid.toString()
                it[createdAt] = Instant.now()
            }
            Users.insert {
                it[id] = uid.toString()
                it[Users.email] = normalized
                it[passwordHash] = hasher.hashToString(12, password.toCharArray())
                it[role] = Role.PARENT
                it[Users.familyId] = fid.toString()
                it[createdAt] = Instant.now()
            }
            uid to fid
        }
        return tokenService.issue(userId, familyId, Role.PARENT, deviceId = null)
    }

    fun login(email: String, password: String): TokenPair {
        val row = transaction(db) {
            Users.selectAll().where { Users.email eq email.trim().lowercase() }.singleOrNull()
        } ?: throw BadCredentialsException("Invalid email or password")

        // Accounts provisioned from a verified-email credential have no password hash. They must not
        // be loggable-into by password — and the error is the generic one so this path cannot be used
        // to enumerate which accounts are credential-only.
        val hash = row[Users.passwordHash] ?: throw BadCredentialsException("Invalid email or password")

        val ok = verifier.verify(password.toCharArray(), hash).verified
        if (!ok) throw BadCredentialsException("Invalid email or password")

        return tokenService.issue(
            UUID.fromString(row[Users.id]),
            UUID.fromString(row[Users.familyId]),
            row[Users.role],
            deviceId = null,
        )
    }

    fun refresh(rawRefresh: String): TokenPair = tokenService.rotate(rawRefresh)
}
