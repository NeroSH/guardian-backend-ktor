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

package com.guardian.api.push

/**
 * Firebase Cloud Messaging "poke" delivery. Sends data-only messages ({type, policyVersion}) to a
 * family's child devices so they fetch the authoritative policy over TLS. Falls back to logging when
 * no service-account credentials are configured, so the app runs without Firebase in local dev.
 */

import com.google.auth.oauth2.GoogleCredentials
import com.google.firebase.FirebaseApp
import com.google.firebase.FirebaseOptions
import com.google.firebase.messaging.AndroidConfig
import com.google.firebase.messaging.FirebaseMessaging
import com.google.firebase.messaging.Message
import com.guardian.api.Devices
import org.jetbrains.exposed.v1.core.*
import org.jetbrains.exposed.v1.jdbc.Database
import org.jetbrains.exposed.v1.jdbc.selectAll
import org.jetbrains.exposed.v1.jdbc.transactions.transaction
import org.slf4j.LoggerFactory
import java.io.FileInputStream
import java.util.UUID

/**
 * Sends "poke" data messages to a family's child devices. FCM is a doorbell, never a payload — the
 * message carries only {type, policyVersion}; the child fetches the authoritative policy over TLS.
 *
 * Real sending requires a Firebase service-account JSON at [credentialsPath]. When absent (local
 * dev), this logs instead of sending, so the whole system runs without Firebase.
 */
class PushService(
    private val db: Database,
    credentialsPath: String,
) {
    private val log = LoggerFactory.getLogger(PushService::class.java)
    private var messaging: FirebaseMessaging? = null
    private val androidConfig by lazy {
        AndroidConfig.builder()
            .setPriority(AndroidConfig.Priority.HIGH)
            .build()
    }

    init {
        if (credentialsPath.isBlank()) {
            log.warn("FCM disabled (no GUARDIAN_FCM_CREDENTIALS). Pokes will be logged, not sent.")
        } else {
            runCatching {
                val options = FirebaseOptions.builder()
                    .setCredentials(GoogleCredentials.fromStream(FileInputStream(credentialsPath)))
                    .build()
                val app = if (FirebaseApp.getApps().isEmpty()) FirebaseApp.initializeApp(options) else FirebaseApp.getInstance()
                messaging = FirebaseMessaging.getInstance(app)
                log.info("FCM push enabled.")
            }.onFailure { log.error("Failed to init FirebaseApp from '$credentialsPath'; pokes will be logged.", it) }
        }
    }

    /** Poke every child device in [familyId] to fetch policy version [policyVersion]. */
    fun pokeFamily(familyId: UUID, type: String, policyVersion: Long) {
        val fm = messaging
        val fid = familyId.toString()
        val tokens = transaction(db) {
            Devices.selectAll().where { Devices.familyId eq fid }.mapNotNull { it[Devices.fcmToken] }
        }
        log.debug("pokeFamily: '{}', tokens: {}", fid, tokens)
        if (tokens.isEmpty()) return

        if (fm == null) {
            log.info("[poke:log-only] family={} type={} version={} devices={}", familyId, type, policyVersion, tokens.size)
            return
        }
        tokens.forEach { token ->
            val message = Message.builder()
                .setToken(token)
                .setAndroidConfig(androidConfig)
                .putData("type", type)
                .putData("policyVersion", policyVersion.toString())
                .build()
            runCatching {
                fm.send(message)
                log.info("""Firebase message sent {"type": "$type", "policyVersion": "$policyVersion"}""")
            }.onFailure { log.warn("FCM send failed for a token (stale?): {}", it.message) }
        }
    }
}