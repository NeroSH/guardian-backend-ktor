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
 * Persistence schema and bootstrap. Declares every Exposed [org.jetbrains.exposed.v1.core.Table]
 * (users, families, devices, pairing codes, refresh tokens, verification nonces, policy tables, and
 * telemetry) and [initDatabase], which opens the HikariCP-pooled connection and creates missing
 * tables/columns.
 */

import com.zaxxer.hikari.HikariConfig
import com.zaxxer.hikari.HikariDataSource
import org.jetbrains.exposed.v1.core.Table
import org.jetbrains.exposed.v1.javatime.timestamp
import org.jetbrains.exposed.v1.jdbc.Database
import org.jetbrains.exposed.v1.jdbc.transactions.TransactionManager
import org.jetbrains.exposed.v1.jdbc.transactions.transaction
import org.jetbrains.exposed.v1.migration.jdbc.MigrationUtils
import java.sql.Connection

/** Roles carried in the JWT and stored on users/devices/refresh tokens. */
enum class Role { PARENT, CHILD, DEVICE }

// UUIDs are stored as varchar(36) so the code keeps using java.util.UUID (Exposed 1.x uuid() maps to
// the experimental kotlin.uuid.Uuid). Convert with UUID.toString() on write, UUID.fromString() on read.
private const val UUID_LEN = 36

object Users : Table("users") {
    val id = varchar("id", UUID_LEN)
    val email = varchar("email", 255).uniqueIndex()

    // Null for accounts provisioned from a verified-email credential — those users have no password
    // and must never pass /auth/login. See AuthService.login.
    val passwordHash = varchar("password_hash", 100).nullable()
    val emailVerified = bool("email_verified").default(false)
    val role = enumerationByName<Role>("role", 16)
    val familyId = varchar("family_id", UUID_LEN)
    val createdAt = timestamp("created_at")
    override val primaryKey = PrimaryKey(id)
}

object Families : Table("families") {
    val id = varchar("id", UUID_LEN)
    val name = varchar("name", 255)
    val ownerUserId = varchar("owner_user_id", UUID_LEN)
    val createdAt = timestamp("created_at")
    override val primaryKey = PrimaryKey(id)
}

object Devices : Table("devices") {
    val id = varchar("id", UUID_LEN)
    val familyId = varchar("family_id", UUID_LEN)
    val childUserId = varchar("child_user_id", UUID_LEN).nullable()
    val model = varchar("model", 128).nullable()
    val oem = varchar("oem", 128).nullable()
    val fcmToken = varchar("fcm_token", 512).nullable()
    val lastSeenAt = timestamp("last_seen_at").nullable()
    val createdAt = timestamp("created_at")
    override val primaryKey = PrimaryKey(id)
}

object PairingCodes : Table("pairing_codes") {
    val id = varchar("id", UUID_LEN)
    val code = varchar("code", 32).uniqueIndex()
    val familyId = varchar("family_id", UUID_LEN)
    val createdByUserId = varchar("created_by_user_id", UUID_LEN)
    val expiresAt = timestamp("expires_at")
    val redeemedAt = timestamp("redeemed_at").nullable()
    val redeemedByDeviceId = varchar("redeemed_by_device_id", UUID_LEN).nullable()
    override val primaryKey = PrimaryKey(id)
}

object RefreshTokens : Table("refresh_tokens") {
    val id = varchar("id", UUID_LEN)
    val tokenHash = varchar("token_hash", 64).uniqueIndex()
    val subjectId = varchar("subject_id", UUID_LEN)
    val subjectRole = enumerationByName<Role>("subject_role", 16)
    val familyId = varchar("family_id", UUID_LEN)
    val expiresAt = timestamp("expires_at")
    val revokedAt = timestamp("revoked_at").nullable()
    override val primaryKey = PrimaryKey(id)
}

/**
 * Single-use challenges for the verified-email flow. The server mints the nonce so a replayed
 * credential response can be detected — a client-generated nonce would be indistinguishable from a
 * captured one. Rows are consumed (not deleted) so reuse is an explicit rejection, not a miss.
 */
object VerificationNonces : Table("verification_nonces") {
    val id = varchar("id", UUID_LEN)
    val nonce = varchar("nonce", 64).uniqueIndex()
    val createdAt = timestamp("created_at")
    val expiresAt = timestamp("expires_at")
    val consumedAt = timestamp("consumed_at").nullable()
    override val primaryKey = PrimaryKey(id)
}

object FamilyPolicy : Table("family_policy") {
    val familyId = varchar("family_id", UUID_LEN)
    val policyVersion = long("policy_version").default(0)
    val devicePaused = bool("device_paused").default(false)
    val lockVersion = long("lock_version").default(0) // optimistic CAS, was JPA @Version
    override val primaryKey = PrimaryKey(familyId)
}

object PolicyAppRules : Table("policy_app_rules") {
    val id = varchar("id", UUID_LEN)
    val familyId = varchar("family_id", UUID_LEN).index()
    val packageName = varchar("package_name", 255)
    val dailyQuotaMs = long("daily_quota_ms")
    val hardBlocked = bool("hard_blocked").default(false)
    override val primaryKey = PrimaryKey(id)
}

object PolicyCategoryRules : Table("policy_category_rules") {
    val id = varchar("id", UUID_LEN)
    val familyId = varchar("family_id", UUID_LEN).index()
    val category = varchar("category", 64)
    val dailyQuotaMs = long("daily_quota_ms")
    val hardBlocked = bool("hard_blocked").default(false)
    override val primaryKey = PrimaryKey(id)
}

object PolicySchedules : Table("policy_schedules") {
    val id = varchar("id", UUID_LEN)
    val familyId = varchar("family_id", UUID_LEN).index()
    val dayMask = integer("day_mask")
    val startMin = integer("start_min")
    val endMin = integer("end_min")
    override val primaryKey = PrimaryKey(id)
}

object PolicyBonus : Table("policy_bonus") {
    val id = varchar("id", UUID_LEN)
    val familyId = varchar("family_id", UUID_LEN).index()
    val packageName = varchar("package_name", 255)
    val bonusMs = long("bonus_ms")
    override val primaryKey = PrimaryKey(id)
}

object UsageEvents : Table("usage_events") {
    val eventId = varchar("event_id", 64) // client ULID/UUID — idempotency key
    val deviceId = varchar("device_id", UUID_LEN).index()
    val packageName = varchar("package_name", 255)
    val startTs = long("start_ts")
    val endTs = long("end_ts")
    val foregroundMs = long("foreground_ms")
    val localDay = varchar("local_day", 16)
    val bootId = varchar("boot_id", 64)
    val receivedAt = timestamp("received_at")
    override val primaryKey = PrimaryKey(eventId)
}

object TamperEvents : Table("tamper_events") {
    val id = varchar("id", UUID_LEN)
    val familyId = varchar("family_id", UUID_LEN).index()
    val deviceId = varchar("device_id", UUID_LEN).nullable()
    val kind = varchar("kind", 64)
    val payload = text("payload")
    val createdAt = timestamp("created_at")
    val acknowledged = bool("acknowledged").default(false)
    override val primaryKey = PrimaryKey(id)
}

private val ALL_TABLES = arrayOf(
    Users, Families, Devices, PairingCodes, RefreshTokens, VerificationNonces,
    FamilyPolicy, PolicyAppRules, PolicyCategoryRules, PolicySchedules, PolicyBonus,
    UsageEvents, TamperEvents,
)

/**
 * Connect to SQLite and create the schema. Pool size 1 serializes all access (SQLite is single-writer),
 * WAL + busy_timeout eliminate SQLITE_BUSY, and SERIALIZABLE is the only isolation SQLite accepts.
 */
fun initDatabase(dbPath: String): Database {
    val ds = HikariDataSource(
        HikariConfig().apply {
            // Honors dbPath — hardcoding it here silently defeated the @TempDir isolation the
            // tests set up, so every test shared one database.
            jdbcUrl = "jdbc:h2:$dbPath;DB_CLOSE_DELAY=-1"
            driverClassName = "org.h2.Driver"
            maximumPoolSize = 10
            isAutoCommit = false
            transactionIsolation = "TRANSACTION_REPEATABLE_READ"
            validate()
        },
    )

    val db = Database.connect(ds)
    TransactionManager.manager.defaultIsolationLevel = Connection.TRANSACTION_SERIALIZABLE

    // createMissingTablesAndColumns, not create: an existing dev DB predates users.email_verified and
    // the verification_nonces table, and plain create() never ALTERs.
    transaction(db) { MigrationUtils.statementsRequiredForDatabaseMigration(*ALL_TABLES, withLogs = true) }
    return db
}
