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

package com.guardian.api.verifiedemail

/**
 * Test fixture that mints SD-JWT VC presentations locally, standing in for Google's issuer. Every
 * knob a test needs to break (issuer, audience, nonce, claims, timestamps, signing/confirmation
 * keys, key binding) is a parameter, so each defence can be exercised independently.
 */

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jose.jwk.source.ImmutableJWKSet
import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.proc.SecurityContext
import com.nimbusds.jose.util.Base64URL
import com.nimbusds.jose.util.JSONArrayUtils
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.util.Date

/**
 * Mints SD-JWT VC presentations locally so the verifier can be tested without Google's issuer.
 * Every knob a test needs to break is a parameter — the point is to assert that each individual
 * defect is caught, not just that the happy path passes.
 */
class SdJwtFixture(
    val issuerKey: ECKey = ECKeyGenerator(Curve.P_256).keyID("issuer-1").generate(),
    val holderKey: ECKey = ECKeyGenerator(Curve.P_256).keyID("holder-1").generate(),
) {
    private val random = SecureRandom()

    fun jwkSource(): JWKSource<SecurityContext> = ImmutableJWKSet(JWKSet(issuerKey.toPublicJWK()))

    fun presentation(
        nonce: String,
        audience: String = AUDIENCE,
        disclosedClaims: Map<String, Any> = defaultClaims(),
        issuer: String = ISSUER,
        vct: String = "UserInfoCredential",
        exp: Instant = Instant.now().plusSeconds(3600),
        iat: Instant = Instant.now(),
        kbIat: Instant = Instant.now(),
        confirmationKey: ECKey = holderKey,
        signingKey: ECKey = issuerKey,
        includeKeyBinding: Boolean = true,
    ): String {
        val disclosures = disclosedClaims.map { (name, value) -> encodeDisclosure(name, value) }
        val digests = disclosures.map { digest(it) }

        val claims = JWTClaimsSet.Builder()
            .issuer(issuer)
            .claim("vct", vct)
            .expirationTime(Date.from(exp))
            .issueTime(Date.from(iat))
            .claim("_sd", digests)
            .claim("_sd_alg", "sha-256")
            .claim("cnf", mapOf("jwk" to confirmationKey.toPublicJWK().toJSONObject()))
            .build()

        val issuerJwt = SignedJWT(
            JWSHeader.Builder(JWSAlgorithm.ES256)
                .keyID(signingKey.keyID)
                .type(JOSEObjectType("dc+sd-jwt"))
                .build(),
            claims,
        ).apply { sign(ECDSASigner(signingKey)) }.serialize()

        val segment = buildString {
            append(issuerJwt)
            disclosures.forEach { append('~').append(it) }
            append('~')
        }
        if (!includeKeyBinding) return segment

        return segment + keyBindingJwt(nonce, audience, segment, kbIat)
    }

    private fun keyBindingJwt(nonce: String, audience: String, segment: String, iat: Instant): String {
        val claims = JWTClaimsSet.Builder()
            .claim("nonce", nonce)
            .audience(audience)
            .issueTime(Date.from(iat))
            .claim("sd_hash", digest(segment))
            .build()
        return SignedJWT(
            JWSHeader.Builder(JWSAlgorithm.ES256).type(JOSEObjectType("kb+jwt")).build(),
            claims,
        ).apply { sign(ECDSASigner(holderKey)) }.serialize()
    }

    private fun encodeDisclosure(name: String, value: Any): String {
        val salt = Base64URL.encode(ByteArray(16).also(random::nextBytes)).toString()
        return Base64URL.encode(JSONArrayUtils.toJSONString(listOf(salt, name, value))).toString()
    }

    private fun digest(value: String): String =
        Base64URL.encode(
            MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.US_ASCII)),
        ).toString()

    companion object {
        const val ISSUER = "https://verifiablecredentials-pa.googleapis.com"
        const val AUDIENCE = "android:apk-key-hash:test"

        fun defaultClaims(
            email: String = "jane.doe@gmail.com",
            emailVerified: Boolean = true,
            hd: String = "",
        ): Map<String, Any> = mapOf(
            "email" to email,
            "email_verified" to emailVerified,
            "name" to "Jane Doe",
            "hd" to hd,
        )
    }
}
