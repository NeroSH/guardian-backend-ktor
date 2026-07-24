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

package com.guardian.api.pairing

/**
 * Device pairing. A parent mints a short-lived, single-use pairing code bound to their family; a
 * child redeems it to register a device and receive a device-scoped token pair. Also lists a
 * family's devices and updates a device's FCM token.
 */

import com.guardian.api.DeviceDto
import com.guardian.api.Devices
import com.guardian.api.PairingCodeInvalidException
import com.guardian.api.PairingCodes
import com.guardian.api.Role
import com.guardian.api.auth.TokenPair
import com.guardian.api.auth.TokenService
import com.guardian.api.sync.PolicySigner
import org.jetbrains.exposed.v1.core.*
import org.jetbrains.exposed.v1.jdbc.Database
import org.jetbrains.exposed.v1.jdbc.insert
import org.jetbrains.exposed.v1.jdbc.selectAll
import org.jetbrains.exposed.v1.jdbc.transactions.transaction
import org.jetbrains.exposed.v1.jdbc.update
import java.security.SecureRandom
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.UUID

data class IssuedCode(val code: String, val expiresAt: Instant)
data class PairedDevice(val deviceId: UUID, val familyId: UUID, val tokens: TokenPair, val serverPublicKey: String)

/**
 * Parent mints a short-lived, single-use pairing code bound to their family; the child redeems it to
 * register a device and receive a device-scoped token pair. The code is the only credential a child
 * presents before it has a token, so it is short (TTL) and single-use.
 */
class PairingService(
    private val db: Database,
    private val tokenService: TokenService,
    private val policySigner: PolicySigner,
    private val codeTtlMinutes: Long,
) {
    private val random = SecureRandom()

    fun createCode(familyId: UUID, createdByUserId: UUID): IssuedCode {
        val code = generateCode()
        val expiresAt = Instant.now().plus(codeTtlMinutes, ChronoUnit.MINUTES)
        transaction(db) {
            PairingCodes.insert {
                it[id] = UUID.randomUUID().toString()
                it[PairingCodes.code] = code
                it[PairingCodes.familyId] = familyId.toString()
                it[PairingCodes.createdByUserId] = createdByUserId.toString()
                it[PairingCodes.expiresAt] = expiresAt
                it[redeemedAt] = null
                it[redeemedByDeviceId] = null
            }
        }
        return IssuedCode(code, expiresAt)
    }

    fun redeem(code: String, model: String?, oem: String?, fcmToken: String?): PairedDevice {
        val (deviceId, familyId) = transaction(db) {
            val row = PairingCodes.selectAll().where { PairingCodes.code eq code.trim().uppercase() }.singleOrNull()
                ?: throw PairingCodeInvalidException("Invalid pairing code")

            val redeemed = row[PairingCodes.redeemedAt] != null
            val expired = !row[PairingCodes.expiresAt].isAfter(Instant.now())
            if (redeemed || expired) throw PairingCodeInvalidException("Code expired or already used")

            val fid = UUID.fromString(row[PairingCodes.familyId])
            val did = UUID.randomUUID()
            Devices.insert {
                it[id] = did.toString()
                it[Devices.familyId] = fid.toString()
                it[Devices.model] = model
                it[Devices.oem] = oem
                it[Devices.fcmToken] = fcmToken
                it[lastSeenAt] = null
                it[createdAt] = Instant.now()
            }
            PairingCodes.update({ PairingCodes.id eq row[PairingCodes.id] }) {
                it[redeemedAt] = Instant.now()
                it[redeemedByDeviceId] = did.toString()
            }
            did to fid
        }

        val tokens = tokenService.issue(deviceId, familyId, Role.DEVICE, deviceId = deviceId)
        return PairedDevice(deviceId, familyId, tokens, policySigner.publicKeyBase64())
    }

    /** Devices paired to a family, newest first. Never exposes the FCM token. */
    fun listDevices(familyId: UUID): List<DeviceDto> = transaction(db) {
        Devices.selectAll().where { Devices.familyId eq familyId.toString() }
            .orderBy(Devices.createdAt to SortOrder.DESC)
            .map {
                DeviceDto(
                    id = it[Devices.id],
                    childUserId = it[Devices.childUserId],
                    model = it[Devices.model],
                    oem = it[Devices.oem],
                    lastSeenAt = it[Devices.lastSeenAt]?.toString(),
                    createdAt = it[Devices.createdAt].toString(),
                )
            }
    }

    fun updateFcmToken(deviceId: UUID, fcmToken: String) {
        transaction(db) {
            Devices.update({ Devices.id eq deviceId.toString() }) { it[Devices.fcmToken] = fcmToken }
        }
    }

    /** 8 chars from an unambiguous alphabet (no 0/O/1/I). ~40 bits — fine for a 10-minute single-use code. */
    private fun generateCode(): String =
        (1..CODE_LEN).map { ALPHABET[random.nextInt(ALPHABET.length)] }.joinToString("")

    private companion object {
        const val ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        const val CODE_LEN = 8
    }
}
