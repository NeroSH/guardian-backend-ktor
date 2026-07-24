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
 * Claim policy applied after [SdJwtVerifier] has proven a credential authentic. Decides whether the
 * verified claims are strong enough to provision an account — requiring a verified, non-hosted-domain
 * Gmail address — and distinguishes "insufficient" (fall back to password) from "invalid".
 */

import com.guardian.api.CredentialInsufficientException
import com.guardian.api.CredentialInvalidException

/** The subset of a verified UserInfoCredential this app acts on. */
data class VerifiedIdentity(
    val email: String,
    val displayName: String?,
)

/**
 * Claim policy applied after [SdJwtVerifier] has proven the credential is authentic. Cryptographic
 * validity is not the same as "good enough to create an account with", so this is a separate step.
 */
object VerifiedEmailPolicy {

    fun evaluate(claims: Map<String, Any>): VerifiedIdentity {
        val email = (claims["email"] as? String)?.trim()?.lowercase()
        if (email.isNullOrBlank()) throw CredentialInvalidException("Credential discloses no email")

        if (claims["email_verified"] != true) {
            throw CredentialInvalidException("Credential does not assert email_verified")
        }

        // Google does not issue verifiable credentials for Workspace accounts, so a non-empty `hd`
        // should not be reachable. If it ever is, the credential is not what we think it is.
        val hd = claims["hd"] as? String
        if (!hd.isNullOrBlank()) {
            throw CredentialInvalidException("Hosted-domain accounts are not supported")
        }

        // For non-Gmail addresses Google verified the address when the account was created and
        // publishes no freshness claim — the user may have lost control of it since. Not enough to
        // provision an account by itself; the caller falls back to the password flow.
        if (!email.endsWith(GMAIL_SUFFIX)) {
            throw CredentialInsufficientException("no_freshness_claim_for_non_gmail_address")
        }

        return VerifiedIdentity(
            email = email,
            displayName = (claims["name"] as? String)?.takeIf { it.isNotBlank() },
        )
    }

    private const val GMAIL_SUFFIX = "@gmail.com"
}
