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

package com.guardian.api.routes

/**
 * HTTP routes for pairing and devices: parent-authenticated code minting and device listing, the
 * unauthenticated device-registration redemption (the code is the credential), and device-scoped
 * FCM-token updates. First registration seeds a default policy for the family.
 */

import com.guardian.api.DeviceTokenResponse
import com.guardian.api.FcmTokenRequest
import com.guardian.api.PairingCodeResponse
import com.guardian.api.RegisterDeviceRequest
import com.guardian.api.Services
import com.guardian.api.TokenSubject
import io.ktor.http.HttpStatusCode
import io.ktor.server.auth.authenticate
import io.ktor.server.auth.principal
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

fun Route.pairingRoutes(services: Services) {

    authenticate("parent") {
        // Parent mints a pairing code (rendered as a QR for the child to scan).
        post("/pairing/codes") {
            val principal = call.principal<TokenSubject>()!!
            val issued = withContext(Dispatchers.IO) {
                services.pairingService.createCode(principal.familyId, principal.subjectId)
            }
            call.respond(PairingCodeResponse(issued.code, issued.expiresAt.toString()))
        }

        // Parent lists the child devices paired to their family.
        get("/devices") {
            val principal = call.principal<TokenSubject>()!!
            val devices = withContext(Dispatchers.IO) {
                services.pairingService.listDevices(principal.familyId)
            }
            call.respond(devices)
        }
    }

    // Child redeems the code — unauthenticated (the code IS the credential).
    post("/devices/register") {
        val req = call.receive<RegisterDeviceRequest>()
        val paired = withContext(Dispatchers.IO) {
            val device = services.pairingService.redeem(req.pairingCode, req.model, req.oem, req.fcmToken)
            // Seed a default policy for the family on first child-device registration (idempotent).
            services.policyService.newPolicy(device.familyId)
            device
        }
        call.respond(
            DeviceTokenResponse(
                deviceId = paired.deviceId.toString(),
                accessToken = paired.tokens.accessToken,
                refreshToken = paired.tokens.refreshToken,
                serverPublicKey = paired.serverPublicKey,
            ),
        )
    }

    authenticate("device") {
        post("/devices/fcm-token") {
            val principal = call.principal<TokenSubject>()!!
            val req = call.receive<FcmTokenRequest>()
            principal.deviceId?.let {
                withContext(Dispatchers.IO) { services.pairingService.updateFcmToken(it, req.fcmToken) }
            }
            call.respond(HttpStatusCode.NoContent)
        }
    }
}
