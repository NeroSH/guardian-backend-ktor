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
 * Serializable data-transfer objects that define the HTTP wire contract: the error envelope plus the
 * request/response bodies for the auth, verified-email, pairing, policy, telemetry, and alert
 * endpoints.
 */

import kotlinx.serialization.Serializable

// --- errors ---
/**
 * Uniform error envelope. Replaces the raw `mapOf("error" to …)` bodies these endpoints used to
 * respond with: identical JSON on the wire (`explicitNulls = false` drops a null [reason]), but a
 * declared type, so the OpenAPI `Error` schema and the IDE's Ktor analysis both resolve it.
 */
@Serializable data class ErrorResponse(val error: String, val reason: String? = null)

// --- auth ---
@Serializable data class RegisterRequest(val email: String, val password: String)
@Serializable data class LoginRequest(val email: String, val password: String)
@Serializable data class RefreshRequest(val refreshToken: String)
@Serializable data class TokenResponse(val accessToken: String, val refreshToken: String)

// --- verified email (Digital Credentials / OpenID4VP) ---
@Serializable data class NonceChallengeResponse(val nonce: String, val expiresAt: String)
/** [responseJson] is the raw `credential.credentialJson` from Credential Manager, unmodified. */
@Serializable data class VerifiedEmailRequest(val responseJson: String, val nonce: String)

// --- pairing / devices ---
@Serializable data class PairingCodeResponse(val code: String, val expiresAt: String)
@Serializable data class RegisterDeviceRequest(
    val pairingCode: String,
    val model: String? = null,
    val oem: String? = null,
    val fcmToken: String? = null,
)
@Serializable data class DeviceTokenResponse(
    val deviceId: String,
    val accessToken: String,
    val refreshToken: String,
    val serverPublicKey: String,
)
@Serializable data class FcmTokenRequest(val fcmToken: String)
@Serializable data class DeviceDto(
    val id: String,
    val childUserId: String? = null,
    val model: String? = null,
    val oem: String? = null,
    val lastSeenAt: String? = null,
    val createdAt: String,
)

// --- policy ---
@Serializable data class AppRuleDto(val packageName: String, val dailyQuotaMs: Long, val hardBlocked: Boolean = false)
@Serializable data class CategoryRuleDto(val category: String, val dailyQuotaMs: Long, val hardBlocked: Boolean = false)
@Serializable data class ScheduleDto(val id: String, val dayMask: Int, val startMin: Int, val endMin: Int)

@Serializable data class PolicySnapshotDto(
    val version: Long,
    val devicePaused: Boolean,
    val appRules: List<AppRuleDto>,
    val categoryRules: List<CategoryRuleDto>,
    val schedules: List<ScheduleDto>,
    val bonusMs: Map<String, Long>,
    val whitelist: List<String>,
    val categories: Map<String, String> = emptyMap(),
)

@Serializable data class PolicyEditDto(
    val appRules: List<AppRuleDto> = emptyList(),
    val categoryRules: List<CategoryRuleDto> = emptyList(),
    val schedules: List<ScheduleDto> = emptyList(),
    val devicePaused: Boolean? = null,
    val bonusMs: Map<String, Long> = emptyMap(),
)

// --- telemetry ---
@Serializable data class UsageEventDto(
    val eventId: String,
    val packageName: String,
    val startTs: Long,
    val endTs: Long,
    val foregroundMs: Long,
    val localDay: String,
    val bootId: String,
)
@Serializable data class UsageBatchDto(val schemaVersion: Int, val events: List<UsageEventDto>)
@Serializable data class UsageAckDto(val accepted: List<String>)

// --- alerts ---
@Serializable data class AlertDto(
    val id: String,
    val deviceId: String? = null,
    val kind: String,
    val payload: String,
    val createdAt: String,
    val acknowledged: Boolean,
)
