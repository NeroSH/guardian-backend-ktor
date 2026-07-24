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

package com.guardian.api.alerts

/**
 * Parent-facing tamper alerts. Lists a family's alerts (optionally only unacknowledged) and
 * acknowledges one, enforcing that a parent can only ever touch their own family's alerts.
 */

import com.guardian.api.AlertDto
import com.guardian.api.TamperEvents
import org.jetbrains.exposed.v1.core.*
import org.jetbrains.exposed.v1.jdbc.Database
import org.jetbrains.exposed.v1.jdbc.selectAll
import org.jetbrains.exposed.v1.jdbc.transactions.transaction
import org.jetbrains.exposed.v1.jdbc.update
import java.util.UUID

/** Result of an acknowledge attempt — the route maps this to an HTTP status. */
enum class AckResult { OK, NOT_FOUND, FORBIDDEN }

/** Parent-facing tamper alerts, strictly family-scoped. */
class AlertService(private val db: Database) {

    fun list(familyId: UUID, unacknowledgedOnly: Boolean): List<AlertDto> = transaction(db) {
        val fid = familyId.toString()
        val query = if (unacknowledgedOnly) {
            TamperEvents.selectAll().where { (TamperEvents.familyId eq fid) and (TamperEvents.acknowledged eq false) }
        } else {
            TamperEvents.selectAll().where { TamperEvents.familyId eq fid }
        }
        query.orderBy(TamperEvents.createdAt to SortOrder.DESC).map {
            AlertDto(
                id = it[TamperEvents.id],
                deviceId = it[TamperEvents.deviceId],
                kind = it[TamperEvents.kind],
                payload = it[TamperEvents.payload],
                createdAt = it[TamperEvents.createdAt].toString(),
                acknowledged = it[TamperEvents.acknowledged],
            )
        }
    }

    fun acknowledge(familyId: UUID, id: UUID): AckResult = transaction(db) {
        val idStr = id.toString()
        val row = TamperEvents.selectAll().where { TamperEvents.id eq idStr }.singleOrNull()
            ?: return@transaction AckResult.NOT_FOUND
        // Never let a parent touch another family's alert.
        if (row[TamperEvents.familyId] != familyId.toString()) return@transaction AckResult.FORBIDDEN
        TamperEvents.update({ TamperEvents.id eq idStr }) { it[acknowledged] = true }
        AckResult.OK
    }
}
