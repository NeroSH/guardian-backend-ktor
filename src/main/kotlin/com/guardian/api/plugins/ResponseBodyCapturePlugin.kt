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

package com.guardian.api.plugins

/**
 * Ktor plugin that captures outgoing response bodies and headers into call attributes so the
 * [io.ktor.server.plugins.calllogging.CallLogging] formatter can include them in its log line.
 */

import com.guardian.api.util.asString
import io.ktor.http.content.*
import io.ktor.server.application.*
import io.ktor.server.application.hooks.*
import io.ktor.util.*
import io.ktor.utils.io.*

// 1. Create a key to store the response body inside the call attributes
val ResponseBodyKey = AttributeKey<String>("ResponseBodyKey")
val ResponseHeadersKey = AttributeKey<String>("ResponseHeadersKey")

// 2. Build a custom plugin to capture outgoing response bodies
val ResponseBodyCapturePlugin = createApplicationPlugin(name = "ResponseBodyCapturePlugin") {
    on(ResponseBodyReadyForSend) { call, content ->
        call.attributes.put(ResponseHeadersKey, content.headers.asString("<-- "))

        // Only attempt to read text/JSON outgoing data
        if (content is OutgoingContent.ByteArrayContent || content is OutgoingContent.ReadChannelContent) {
            val bytes = when (content) {
                is OutgoingContent.ByteArrayContent -> content.bytes()
                is OutgoingContent.ReadChannelContent -> {
                    val channel = content.readFrom()
                    val byteArray = ByteArray(channel.availableForRead)
                    channel.readAvailable(byteArray)
                    byteArray
                }
                else -> null
            }

            bytes?.let {
                val bodyString = String(it, Charsets.UTF_8)
                // Cache the body string in attributes for CallLogging to pick up later
                call.attributes.put(ResponseBodyKey, bodyString)
            }
        }
    }
}