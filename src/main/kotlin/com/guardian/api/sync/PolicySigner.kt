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
 * Signs policy documents (SHA256withRSA) so a child can verify authenticity fail-closed as
 * defense-in-depth beyond TLS. The RSA keypair is derived deterministically from a seed, and the
 * child pins the public key at pairing (TOFU).
 */

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.util.Base64

/**
 * Signs policy documents so the child can verify authenticity fail-closed (defense-in-depth beyond
 * TLS). The RSA keypair is derived deterministically from [seed] via a seeded DRBG, stable across
 * restarts without persisting a key file. The child pins the public key at pairing (TOFU).
 *
 * DEV ONLY: set GUARDIAN_SIGNING_SEED to a strong secret / KMS-managed keypair in production.
 */
class PolicySigner(seed: String) {
    private val keyPair: KeyPair = run {
        val rng = SecureRandom.getInstance("SHA1PRNG").apply { setSeed(seed.toByteArray()) }
        KeyPairGenerator.getInstance("RSA").apply { initialize(2048, rng) }.generateKeyPair()
    }

    /** Base64 signature (SHA256withRSA) over the exact bytes the server sends. */
    fun sign(bytes: ByteArray): String {
        val signature = Signature.getInstance("SHA256withRSA")
        signature.initSign(keyPair.private)
        signature.update(bytes)
        return Base64.getEncoder().encodeToString(signature.sign())
    }

    /** X.509 (SubjectPublicKeyInfo) public key, base64 — pinned by the child. */
    fun publicKeyBase64(): String = Base64.getEncoder().encodeToString(keyPair.public.encoded)

    companion object {
        const val SIGNATURE_HEADER = "X-Policy-Signature"
    }
}
