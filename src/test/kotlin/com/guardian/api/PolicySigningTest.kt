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
 * Verifies that a pulled policy carries an `X-Policy-Signature` that validates (SHA256withRSA)
 * against the public key the device pinned at pairing, over the exact response bytes.
 */

import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.server.testing.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.*
import kotlin.test.assertTrue

/** A pulled policy carries an X-Policy-Signature that verifies over the exact bytes (SHA256withRSA). */
class PolicySigningTest {
    @TempDir
    lateinit var tmp: Path

    @Test
    fun `pulled policy signature verifies against the pinned public key`() = testApplication {
        val config = testConfig(tmp.resolve("test.db").toString())
        application { guardianModule(config, initDatabase(config.dbPath)) }
        val client = createClient { }

        val parent = client.registerParent("sig@example.com")
        val code = client.mintCode(parent)
        val device = client.redeem(code)
        val deviceToken = device.str("accessToken")
        val publicKeyB64 = device.str("serverPublicKey")

        // Create a policy so there's something newer than version 0.
        client.post("/sync/policy?expectedVersion=0") {
            bearerAuth(parent)
            contentType(ContentType.Application.Json)
            setBody("""{"appRules":[{"packageName":"com.game","dailyQuotaMs":3600000}]}""")
        }

        val resp = client.get("/sync/policy?sinceVersion=0") { bearerAuth(deviceToken) }
        val bodyBytes = resp.bodyAsText().toByteArray()
        val signatureB64 = resp.headers["X-Policy-Signature"]!!

        val publicKey = KeyFactory.getInstance("RSA")
            .generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(publicKeyB64)))
        val ok = Signature.getInstance("SHA256withRSA").run {
            initVerify(publicKey)
            update(bodyBytes)
            verify(Base64.getDecoder().decode(signatureB64))
        }
        assertTrue(ok, "policy signature must verify against the pinned public key")
    }
}
