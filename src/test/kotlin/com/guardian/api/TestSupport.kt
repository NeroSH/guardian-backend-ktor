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
 * Shared test helpers: an all-default [AppConfig] pointing at an isolated temp database, JSON parsing
 * shortcuts, and HttpClient extensions for the common register/mint-code/redeem flows.
 */

import io.ktor.client.HttpClient
import io.ktor.client.request.bearerAuth
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.contentType
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** Test config with all-default env, overriding the SQLite path to an isolated temp file. */
fun testConfig(dbPath: String): AppConfig = AppConfig.fromEnv { null }.copy(dbPath = dbPath)

fun String.asJson(): JsonObject = Json.parseToJsonElement(this).jsonObject
fun JsonObject.str(key: String): String = this[key]!!.jsonPrimitive.content

/** Register a parent, return its access token. */
suspend fun HttpClient.registerParent(email: String): String =
    post("/auth/register") {
        contentType(ContentType.Application.Json)
        setBody("""{"email":"$email","password":"supersecret"}""")
    }.bodyAsText().asJson().str("accessToken")

/** Mint a pairing code with a parent token. */
suspend fun HttpClient.mintCode(parentAccess: String): String =
    post("/pairing/codes") { bearerAuth(parentAccess) }.bodyAsText().asJson().str("code")

/** Redeem a pairing code; returns the full device-token response object. */
suspend fun HttpClient.redeem(code: String): JsonObject =
    post("/devices/register") {
        contentType(ContentType.Application.Json)
        setBody("""{"pairingCode":"$code","model":"Pixel 8","oem":"Google"}""")
    }.bodyAsText().asJson()
