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
 * Cryptographic verification of SD-JWT VC presentations (IETF SD-JWT / OpenID4VP) from Android's
 * Digital Credentials API. Proves both issuer authenticity (signature + `_sd` digests) and presenter
 * identity (the key-binding JWT over the server nonce and this exact presentation). Pure: no DB, no
 * HTTP; the JWKS is injected for testability.
 */

import com.guardian.api.CredentialInvalidException
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.crypto.factories.DefaultJWSVerifierFactory
import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jose.jwk.KeyConverter
import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.proc.JWSVerificationKeySelector
import com.nimbusds.jose.proc.SecurityContext
import com.nimbusds.jose.util.Base64URL
import com.nimbusds.jose.util.JSONArrayUtils
import com.nimbusds.jose.util.JSONObjectUtils
import com.nimbusds.jwt.SignedJWT
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant

/**
 * Verifies an SD-JWT VC presentation (IETF SD-JWT / OpenID4VP) as returned by Android's Digital
 * Credentials API.
 *
 * A presentation looks like `<issuer-jwt>~<disclosure>~<disclosure>~<kb-jwt>`. Verification is two
 * independent proofs, and both are required:
 *
 *  - **Authenticity** — the issuer JWT is signed by Google's credential issuer, and every disclosed
 *    claim's digest is present in the signed `_sd` array. This proves nobody edited the claims.
 *  - **Presenter identity** — the key-binding JWT is signed by the key the issuer committed to in
 *    `cnf.jwk`, over our server-issued nonce and a hash of this exact presentation. This proves the
 *    response was produced by the device the credential was issued to, for this specific challenge,
 *    and was not captured from another session.
 *
 * Everything here is pure: no DB, no HTTP framework. The JWKS is injected as a [JWKSource] so tests
 * can supply a local key set instead of reaching the network.
 */
class SdJwtVerifier(
    private val expectedIssuer: String,
    private val expectedAudience: String,
    jwkSource: JWKSource<SecurityContext>,
    private val expectedVct: String = "UserInfoCredential",
    private val maxKeyBindingAge: Duration = Duration.ofMinutes(10),
    private val clock: () -> Instant = Instant::now,
) {
    private val verifierFactory = DefaultJWSVerifierFactory()
    private val issuerKeySelector = JWSVerificationKeySelector(SUPPORTED_ALGS, jwkSource)

    /**
     * @param presentation raw SD-JWT presentation string
     * @param expectedNonce the nonce this server minted for this challenge
     * @return the verified claim set, issuer-signed claims merged with the disclosed ones
     * @throws CredentialInvalidException on any structural, cryptographic, or freshness failure
     */
    fun verify(presentation: String, expectedNonce: String): Map<String, Any> {
        val parts = presentation.split('~')
        if (parts.size < 2) invalid("Malformed SD-JWT presentation")

        val issuerJwt = parts.first()
        val keyBindingJwt = parts.last()
        val disclosures = parts.subList(1, parts.size - 1)
        if (keyBindingJwt.isBlank()) {
            // Trailing `~` with nothing after it: an issuance, not a presentation. Without key
            // binding we cannot tell who is presenting, so this is never acceptable here.
            invalid("Presentation has no key-binding JWT")
        }

        val issuerClaims = verifyIssuerSignature(issuerJwt)
        verifyIssuerClaims(issuerClaims)

        val claims = mergeDisclosures(issuerClaims, disclosures)

        // sd_hash covers the issuer JWT and the disclosures actually presented, terminated by `~`.
        val presentedSegment = presentation.substring(0, presentation.length - keyBindingJwt.length)
        verifyKeyBinding(keyBindingJwt, issuerClaims, expectedNonce, presentedSegment)

        return claims
    }

    private fun verifyIssuerSignature(issuerJwt: String): Map<String, Any> {
        val signed = runCatching { SignedJWT.parse(issuerJwt) }
            .getOrElse { invalid("Issuer JWT is not a valid JWS") }

        val keys = runCatching { issuerKeySelector.selectJWSKeys(signed.header, null) }
            .getOrElse { invalid("Could not resolve issuer signing keys") }
        if (keys.isEmpty()) invalid("No issuer key matches kid=${signed.header.keyID}")

        val verified = keys.any { key ->
            runCatching { signed.verify(verifierFactory.createJWSVerifier(signed.header, key)) }
                .getOrDefault(false)
        }
        if (!verified) invalid("Issuer signature verification failed")

        return signed.payload.toJSONObject()
    }

    private fun verifyIssuerClaims(claims: Map<String, Any>) {
        if (claims["iss"] != expectedIssuer) invalid("Unexpected credential issuer")
        if (claims["vct"] != expectedVct) invalid("Unexpected credential type")

        val sdAlg = claims["_sd_alg"] as? String ?: DEFAULT_SD_ALG
        if (!sdAlg.equals(DEFAULT_SD_ALG, ignoreCase = true)) invalid("Unsupported _sd_alg: $sdAlg")

        val now = clock()
        (claims["exp"] as? Number)?.let {
            if (Instant.ofEpochSecond(it.toLong()) <= now) invalid("Credential has expired")
        } ?: invalid("Credential has no exp")
        (claims["iat"] as? Number)?.let {
            // Small leeway for clock skew; a credential issued "in the future" is a red flag.
            if (Instant.ofEpochSecond(it.toLong()) > now.plus(CLOCK_SKEW)) invalid("Credential iat is in the future")
        } ?: invalid("Credential has no iat")
    }

    /**
     * Recomputes each disclosure's digest and requires it to appear in the signed `_sd` array, then
     * folds the disclosed name/value into the claim set. A disclosure whose digest is absent means
     * the presentation was tampered with; an unused `_sd` digest just means that claim was withheld,
     * which is the whole point of selective disclosure and is fine.
     */
    private fun mergeDisclosures(issuerClaims: Map<String, Any>, disclosures: List<String>): Map<String, Any> {
        @Suppress("UNCHECKED_CAST")
        val sdDigests = (issuerClaims["_sd"] as? List<Any>)?.map { it.toString() }?.toSet().orEmpty()

        val merged = issuerClaims.toMutableMap()
        merged.remove("_sd")
        merged.remove("_sd_alg")

        val seenDigests = mutableSetOf<String>()
        for (disclosure in disclosures) {
            if (disclosure.isBlank()) continue

            val digest = base64UrlSha256(disclosure.toByteArray(Charsets.US_ASCII))
            if (digest !in sdDigests) invalid("Disclosure does not match any _sd digest")
            if (!seenDigests.add(digest)) invalid("Duplicate disclosure")

            val decoded = runCatching { JSONArrayUtils.parse(Base64URL(disclosure).decodeToString()) }
                .getOrElse { invalid("Disclosure is not a valid JSON array") }
            // [salt, name, value]. The two-element form discloses an array element, which this
            // credential type does not use — reject rather than silently drop it.
            if (decoded.size != 3) invalid("Unsupported disclosure shape")

            val name = decoded[1] as? String ?: invalid("Disclosure claim name is not a string")
            if (name in merged) invalid("Disclosure would overwrite an issuer claim: $name")
            merged[name] = decoded[2]
        }
        return merged
    }

    private fun verifyKeyBinding(
        keyBindingJwt: String,
        issuerClaims: Map<String, Any>,
        expectedNonce: String,
        presentedSegment: String,
    ) {
        val confirmationKey = confirmationKey(issuerClaims)

        val signed = runCatching { SignedJWT.parse(keyBindingJwt) }
            .getOrElse { invalid("Key-binding JWT is not a valid JWS") }
        if (signed.header.algorithm !in SUPPORTED_ALGS) invalid("Unsupported key-binding algorithm")

        val publicKey = runCatching { KeyConverter.toJavaKeys(listOf(confirmationKey)).first() }
            .getOrElse { invalid("Unusable confirmation key") }
        val verified = runCatching {
            signed.verify(verifierFactory.createJWSVerifier(signed.header, publicKey))
        }.getOrDefault(false)
        if (!verified) invalid("Key-binding signature verification failed")

        val kb = signed.payload.toJSONObject()

        // Constant-time compare: the nonce is a secret-ish value and this is an equality oracle.
        val nonce = kb["nonce"] as? String ?: invalid("Key-binding JWT has no nonce")
        if (!MessageDigest.isEqual(nonce.toByteArray(), expectedNonce.toByteArray())) {
            invalid("Key-binding nonce does not match the issued challenge")
        }

        val audience = kb["aud"] as? String ?: invalid("Key-binding JWT has no aud")
        if (audience != expectedAudience) invalid("Key-binding audience does not match this verifier")

        val sdHash = kb["sd_hash"] as? String ?: invalid("Key-binding JWT has no sd_hash")
        val expectedSdHash = base64UrlSha256(presentedSegment.toByteArray(Charsets.US_ASCII))
        if (!MessageDigest.isEqual(sdHash.toByteArray(), expectedSdHash.toByteArray())) {
            invalid("sd_hash does not cover this presentation")
        }

        val issuedAt = (kb["iat"] as? Number)?.let { Instant.ofEpochSecond(it.toLong()) }
            ?: invalid("Key-binding JWT has no iat")
        val now = clock()
        if (issuedAt > now.plus(CLOCK_SKEW)) invalid("Key-binding iat is in the future")
        if (issuedAt < now.minus(maxKeyBindingAge)) invalid("Key-binding JWT is stale")
    }

    private fun confirmationKey(issuerClaims: Map<String, Any>): JWK {
        val cnf = runCatching { JSONObjectUtils.getJSONObject(issuerClaims, "cnf") }.getOrNull()
            ?: invalid("Credential has no cnf")
        val jwk = runCatching { JSONObjectUtils.getJSONObject(cnf, "jwk") }.getOrNull()
            ?: invalid("Credential cnf has no jwk")
        return runCatching { JWK.parse(jwk) }.getOrElse { invalid("Credential cnf.jwk is not a valid JWK") }
    }

    private fun base64UrlSha256(bytes: ByteArray): String =
        Base64URL.encode(MessageDigest.getInstance("SHA-256").digest(bytes)).toString()

    private fun invalid(message: String): Nothing = throw CredentialInvalidException(message)

    private companion object {
        val SUPPORTED_ALGS: Set<JWSAlgorithm> = setOf(JWSAlgorithm.ES256, JWSAlgorithm.RS256)
        val CLOCK_SKEW: Duration = Duration.ofMinutes(2)
        const val DEFAULT_SD_ALG = "sha-256"
    }
}
