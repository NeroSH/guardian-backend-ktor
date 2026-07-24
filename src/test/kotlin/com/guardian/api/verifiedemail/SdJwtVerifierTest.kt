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
 * Unit tests for [SdJwtVerifier] and [VerifiedEmailPolicy]. Each negative case pins one specific
 * defence — swapped disclosures, unknown signer, wrong issuer/type/nonce/audience, expired or stale
 * tokens, missing key binding — so a regression that weakens any check fails loudly here.
 */

import com.guardian.api.CredentialInsufficientException
import com.guardian.api.CredentialInvalidException
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import org.junit.jupiter.api.Test
import java.time.Instant
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Each negative case pins one specific defence. If any of these starts passing, an attacker with a
 * captured or edited credential response gets an account.
 */
class SdJwtVerifierTest {

    private val fixture = SdJwtFixture()
    private val nonce = "e7c3f0a1b2".repeat(4)

    private fun verifier(clock: () -> Instant = Instant::now) = SdJwtVerifier(
        expectedIssuer = SdJwtFixture.ISSUER,
        expectedAudience = SdJwtFixture.AUDIENCE,
        jwkSource = fixture.jwkSource(),
        clock = clock,
    )

    @Test
    fun `verifies a well-formed presentation and returns disclosed claims`() {
        val claims = verifier().verify(fixture.presentation(nonce = nonce), nonce)

        assertEquals("jane.doe@gmail.com", claims["email"])
        assertEquals(true, claims["email_verified"])
        assertEquals("Jane Doe", claims["name"])
        assertEquals(SdJwtFixture.ISSUER, claims["iss"])
        // The selective-disclosure machinery itself must not leak into the caller's claim set.
        assertTrue("_sd" !in claims && "_sd_alg" !in claims)
    }

    @Test
    fun `rejects disclosures swapped in under a signed issuer JWT`() {
        // Keep the genuine, signed issuer JWT but attach disclosures claiming a different email.
        // Their digests are absent from the signed _sd array, which is exactly what _sd is for.
        val genuine = fixture.presentation(nonce = nonce)
        val forged = fixture.presentation(
            nonce = nonce,
            disclosedClaims = SdJwtFixture.defaultClaims(email = "attacker@gmail.com"),
        )
        val spliced = genuine.substringBefore('~') + "~" + forged.substringAfter('~')

        assertFailsWith<CredentialInvalidException> { verifier().verify(spliced, nonce) }
    }

    @Test
    fun `rejects a credential signed by an unknown key`() {
        val foreignKey = ECKeyGenerator(Curve.P_256).keyID("issuer-1").generate()
        val presentation = fixture.presentation(nonce = nonce, signingKey = foreignKey)

        assertFailsWith<CredentialInvalidException> { verifier().verify(presentation, nonce) }
    }

    @Test
    fun `rejects an unexpected issuer`() {
        val presentation = fixture.presentation(nonce = nonce, issuer = "https://evil.example.com")

        assertFailsWith<CredentialInvalidException> { verifier().verify(presentation, nonce) }
    }

    @Test
    fun `rejects an unexpected credential type`() {
        val presentation = fixture.presentation(nonce = nonce, vct = "SomeOtherCredential")

        assertFailsWith<CredentialInvalidException> { verifier().verify(presentation, nonce) }
    }

    @Test
    fun `rejects an expired credential`() {
        val presentation = fixture.presentation(
            nonce = nonce,
            iat = Instant.now().minusSeconds(7200),
            exp = Instant.now().minusSeconds(60),
        )

        assertFailsWith<CredentialInvalidException> { verifier().verify(presentation, nonce) }
    }

    @Test
    fun `rejects a presentation bound to a different nonce`() {
        val presentation = fixture.presentation(nonce = "a-different-challenge")

        assertFailsWith<CredentialInvalidException> { verifier().verify(presentation, nonce) }
    }

    @Test
    fun `rejects a presentation bound to a different audience`() {
        val presentation = fixture.presentation(nonce = nonce, audience = "android:apk-key-hash:other-app")

        assertFailsWith<CredentialInvalidException> { verifier().verify(presentation, nonce) }
    }

    @Test
    fun `rejects a key binding signed by a key the issuer did not commit to`() {
        // cnf carries someone else's public key, so the KB-JWT signature will not check out.
        val otherKey = ECKeyGenerator(Curve.P_256).keyID("someone-else").generate()
        val presentation = fixture.presentation(nonce = nonce, confirmationKey = otherKey)

        assertFailsWith<CredentialInvalidException> { verifier().verify(presentation, nonce) }
    }

    @Test
    fun `rejects a presentation with no key binding at all`() {
        val presentation = fixture.presentation(nonce = nonce, includeKeyBinding = false)

        assertFailsWith<CredentialInvalidException> { verifier().verify(presentation, nonce) }
    }

    @Test
    fun `rejects a stale key binding`() {
        val presentation = fixture.presentation(nonce = nonce, kbIat = Instant.now().minusSeconds(3600))

        assertFailsWith<CredentialInvalidException> { verifier().verify(presentation, nonce) }
    }

    @Test
    fun `policy rejects an unverified email`() {
        val presentation = fixture.presentation(
            nonce = nonce,
            disclosedClaims = SdJwtFixture.defaultClaims(emailVerified = false),
        )
        val claims = verifier().verify(presentation, nonce)

        assertFailsWith<CredentialInvalidException> { VerifiedEmailPolicy.evaluate(claims) }
    }

    @Test
    fun `policy rejects a hosted-domain account`() {
        val presentation = fixture.presentation(
            nonce = nonce,
            disclosedClaims = SdJwtFixture.defaultClaims(email = "user@corp.com", hd = "corp.com"),
        )
        val claims = verifier().verify(presentation, nonce)

        assertFailsWith<CredentialInvalidException> { VerifiedEmailPolicy.evaluate(claims) }
    }

    @Test
    fun `policy treats a non-gmail address as insufficient rather than invalid`() {
        val presentation = fixture.presentation(
            nonce = nonce,
            disclosedClaims = SdJwtFixture.defaultClaims(email = "user@outlook.com"),
        )
        val claims = verifier().verify(presentation, nonce)

        // Distinct from CredentialInvalidException: the client should fall back to a password, not
        // be told the credential was bogus.
        assertFailsWith<CredentialInsufficientException> { VerifiedEmailPolicy.evaluate(claims) }
    }

    @Test
    fun `policy normalises the email`() {
        val presentation = fixture.presentation(
            nonce = nonce,
            disclosedClaims = SdJwtFixture.defaultClaims(email = "  Jane.Doe@Gmail.com  "),
        )
        val identity = VerifiedEmailPolicy.evaluate(verifier().verify(presentation, nonce))

        assertEquals("jane.doe@gmail.com", identity.email)
    }
}
