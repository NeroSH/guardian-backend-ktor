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

package com.guardian.api.sync

/**
 * Family policy and telemetry persistence. [PolicyService] is a versioned, optimistically-locked,
 * whole-document policy store that pokes devices on change; [UsageIngestService] appends usage
 * idempotently by client event id; [EventIngestService] records tamper/heartbeat events as alerts.
 */

import com.guardian.api.AppRuleDto
import com.guardian.api.CategoryRuleDto
import com.guardian.api.Devices
import com.guardian.api.FamilyPolicy
import com.guardian.api.PolicyAppRules
import com.guardian.api.PolicyBonus
import com.guardian.api.PolicyCategoryRules
import com.guardian.api.PolicyConflictException
import com.guardian.api.PolicyEditDto
import com.guardian.api.PolicySchedules
import com.guardian.api.PolicySnapshotDto
import com.guardian.api.ScheduleDto
import com.guardian.api.TamperEvents
import com.guardian.api.UsageEventDto
import com.guardian.api.UsageEvents
import com.guardian.api.push.PushService
import org.jetbrains.exposed.v1.core.*
import org.jetbrains.exposed.v1.jdbc.Database
import org.jetbrains.exposed.v1.jdbc.batchInsert
import org.jetbrains.exposed.v1.jdbc.deleteWhere
import org.jetbrains.exposed.v1.jdbc.insert
import org.jetbrains.exposed.v1.jdbc.selectAll
import org.jetbrains.exposed.v1.jdbc.transactions.transaction
import org.jetbrains.exposed.v1.jdbc.update
import java.time.Instant
import java.util.UUID

/**
 * Exposed-backed policy store. Single logical writer per family (the parent) => whole-document
 * Last-Write-Wins is correct, no CRDT. Concurrency is caught twice: the client's expectedVersion vs
 * the stored policyVersion, and an optimistic compare-and-set on lockVersion. UUIDs are stored as
 * strings (see Db.kt).
 */
class PolicyService(
    private val db: Database,
    private val pushService: PushService,
) {
    fun currentVersion(familyId: UUID): Long = transaction(db) {
        val fid = familyId.toString()
        FamilyPolicy.selectAll().where { FamilyPolicy.familyId eq fid }
            .singleOrNull()?.get(FamilyPolicy.policyVersion) ?: 0L
    }

    fun snapshot(familyId: UUID): PolicySnapshotDto = transaction(db) { snapshotInTx(familyId.toString()) }

    /**
     * Seeds a default policy for a family on first child-device registration. Idempotent: if a policy
     * already exists (e.g. a second child device pairs into the same family), it is left untouched.
     */
    fun newPolicy(familyId: UUID): PolicySnapshotDto {
        val exists = transaction(db) {
            FamilyPolicy.selectAll().where { FamilyPolicy.familyId eq familyId.toString() }.any()
        }
        if (exists) return snapshot(familyId)
        return try {
            apply(familyId = familyId, expectedVersion = 0L, edit = PolicyEditDto())
        } catch (_: PolicyConflictException) {
            // Lost a race with a concurrent first-registration; the other write created it.
            snapshot(familyId)
        }
    }

    fun apply(familyId: UUID, expectedVersion: Long, edit: PolicyEditDto): PolicySnapshotDto = transaction(db) {
        val fid = familyId.toString()
        val row = FamilyPolicy.selectAll().where { FamilyPolicy.familyId eq fid }.singleOrNull()
        val currentVersion = row?.get(FamilyPolicy.policyVersion) ?: 0L
        val currentLock = row?.get(FamilyPolicy.lockVersion) ?: 0L
        if (currentVersion != expectedVersion) {
            throw PolicyConflictException("Stale policy: expected $expectedVersion, have $currentVersion")
        }

        // Full-state replace.
        PolicyAppRules.deleteWhere { PolicyAppRules.familyId eq fid }
        PolicyCategoryRules.deleteWhere { PolicyCategoryRules.familyId eq fid }
        PolicySchedules.deleteWhere { PolicySchedules.familyId eq fid }
        PolicyBonus.deleteWhere { PolicyBonus.familyId eq fid }

        PolicyAppRules.batchInsert(edit.appRules) { r ->
            this[PolicyAppRules.id] = UUID.randomUUID().toString()
            this[PolicyAppRules.familyId] = fid
            this[PolicyAppRules.packageName] = r.packageName
            this[PolicyAppRules.dailyQuotaMs] = r.dailyQuotaMs
            this[PolicyAppRules.hardBlocked] = r.hardBlocked
        }
        PolicyCategoryRules.batchInsert(edit.categoryRules) { r ->
            this[PolicyCategoryRules.id] = UUID.randomUUID().toString()
            this[PolicyCategoryRules.familyId] = fid
            this[PolicyCategoryRules.category] = r.category
            this[PolicyCategoryRules.dailyQuotaMs] = r.dailyQuotaMs
            this[PolicyCategoryRules.hardBlocked] = r.hardBlocked
        }
        PolicySchedules.batchInsert(edit.schedules) { s ->
            this[PolicySchedules.id] = UUID.randomUUID().toString()
            this[PolicySchedules.familyId] = fid
            this[PolicySchedules.dayMask] = s.dayMask
            this[PolicySchedules.startMin] = s.startMin
            this[PolicySchedules.endMin] = s.endMin
        }
        PolicyBonus.batchInsert(edit.bonusMs.entries) { (pkg, ms) ->
            this[PolicyBonus.id] = UUID.randomUUID().toString()
            this[PolicyBonus.familyId] = fid
            this[PolicyBonus.packageName] = pkg
            this[PolicyBonus.bonusMs] = ms
        }

        val paused = edit.devicePaused ?: false
        if (row == null) {
            FamilyPolicy.insert {
                it[FamilyPolicy.familyId] = fid
                it[policyVersion] = 1
                it[devicePaused] = paused
                it[lockVersion] = 1
            }
        } else {
            val updated = FamilyPolicy.update({
                (FamilyPolicy.familyId eq fid) and (FamilyPolicy.lockVersion eq currentLock)
            }) {
                it[policyVersion] = currentVersion + 1
                it[devicePaused] = paused
                it[lockVersion] = currentLock + 1
            }
            if (updated == 0) throw PolicyConflictException("Concurrent policy write")
        }

        pushService.pokeFamily(familyId, type = "policy_stale", policyVersion = currentVersion + 1)
        snapshotInTx(fid)
    }

    /** Must be called within an open transaction. [fid] is the family UUID as a string. */
    private fun snapshotInTx(fid: String): PolicySnapshotDto {
        val policyRow = FamilyPolicy.selectAll().where { FamilyPolicy.familyId eq fid }.singleOrNull()
        return PolicySnapshotDto(
            version = policyRow?.get(FamilyPolicy.policyVersion) ?: 0L,
            devicePaused = policyRow?.get(FamilyPolicy.devicePaused) ?: false,
            appRules = PolicyAppRules.selectAll().where { PolicyAppRules.familyId eq fid }
                .map { AppRuleDto(it[PolicyAppRules.packageName], it[PolicyAppRules.dailyQuotaMs], it[PolicyAppRules.hardBlocked]) },
            categoryRules = PolicyCategoryRules.selectAll().where { PolicyCategoryRules.familyId eq fid }
                .map { CategoryRuleDto(it[PolicyCategoryRules.category], it[PolicyCategoryRules.dailyQuotaMs], it[PolicyCategoryRules.hardBlocked]) },
            schedules = PolicySchedules.selectAll().where { PolicySchedules.familyId eq fid }
                .map { ScheduleDto(it[PolicySchedules.id], it[PolicySchedules.dayMask], it[PolicySchedules.startMin], it[PolicySchedules.endMin]) },
            bonusMs = PolicyBonus.selectAll().where { PolicyBonus.familyId eq fid }
                .associate { it[PolicyBonus.packageName] to it[PolicyBonus.bonusMs] },
            whitelist = DEFAULT_WHITELIST,
            categories = DEFAULT_CATEGORIES,
        )
    }

    private companion object {
        val DEFAULT_WHITELIST = listOf(
            "com.android.dialer",
            "com.google.android.dialer",
            "com.android.settings",
            "com.guardian",
        )
        val DEFAULT_CATEGORIES = mapOf(
            "com.google.android.youtube" to "video",
            "com.netflix.mediaclient" to "video",
            "com.instagram.android" to "social",
            "com.zhiliaoapp.musically" to "social", // TikTok
            "com.snapchat.android" to "social",
            "com.facebook.katana" to "social",
            "com.whatsapp" to "social",
            "com.discord" to "social",
            "com.roblox.client" to "games",
            "com.supercell.clashofclans" to "games",
            "com.mojang.minecraftpe" to "games",
            "com.epicgames.fortnite" to "games",
        )
    }
}

/**
 * Append-only usage ingest. Idempotent by client eventId (the PK): a retried batch re-inserts nothing.
 * Also refreshes the device's last-seen timestamp (dead-man-switch input).
 */
class UsageIngestService(private val db: Database) {
    fun ingest(deviceId: UUID?, events: List<UsageEventDto>): List<String> {
        val incomingIds = events.map { it.eventId }
        if (deviceId == null || events.isEmpty()) return incomingIds

        val did = deviceId.toString()
        transaction(db) {
            val existing = UsageEvents.selectAll().where { UsageEvents.eventId inList incomingIds }
                .map { it[UsageEvents.eventId] }.toSet()
            val toSave = events.filter { it.eventId !in existing }
            UsageEvents.batchInsert(toSave) { e ->
                this[UsageEvents.eventId] = e.eventId
                this[UsageEvents.deviceId] = did
                this[UsageEvents.packageName] = e.packageName
                this[UsageEvents.startTs] = e.startTs
                this[UsageEvents.endTs] = e.endTs
                this[UsageEvents.foregroundMs] = e.foregroundMs
                this[UsageEvents.localDay] = e.localDay
                this[UsageEvents.bootId] = e.bootId
                this[UsageEvents.receivedAt] = Instant.now()
            }
            Devices.update({ Devices.id eq did }) { it[lastSeenAt] = Instant.now() }
        }
        // Idempotent: everything sent is acknowledged (already-present ids included).
        return incomingIds
    }
}

/** Persists tamper/heartbeat events as parent-visible alerts, scoped to the device's family. */
class EventIngestService(private val db: Database) {
    fun record(deviceId: UUID?, kind: String, payload: String) {
        val did = deviceId?.toString() ?: return
        transaction(db) {
            // Print SQL directly to standard output
            addLogger(Slf4jSqlDebugLogger)
            val familyId = Devices.selectAll().where { Devices.id eq did }.singleOrNull()?.get(Devices.familyId)
                ?: return@transaction
            TamperEvents.insert {
                it[id] = UUID.randomUUID().toString()
                it[TamperEvents.familyId] = familyId
                it[TamperEvents.deviceId] = did
                it[TamperEvents.kind] = kind
                it[TamperEvents.payload] = payload
                it[createdAt] = Instant.now()
                it[acknowledged] = false
            }
        }
    }
}
