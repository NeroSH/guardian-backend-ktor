package com.guardian.api

import com.guardian.api.alerts.AlertService
import com.guardian.api.auth.AuthService
import com.guardian.api.auth.JwtService
import com.guardian.api.auth.TokenService
import com.guardian.api.pairing.PairingService
import com.guardian.api.plugins.ResponseBodyCapturePlugin
import com.guardian.api.plugins.ResponseBodyKey
import com.guardian.api.plugins.installGuardianAuth
import com.guardian.api.plugins.installGuardianStatusPages
import com.guardian.api.push.PushService
import com.guardian.api.routes.*
import com.guardian.api.sync.EventIngestService
import com.guardian.api.sync.PolicyService
import com.guardian.api.sync.PolicySigner
import com.guardian.api.sync.UsageIngestService
import com.guardian.api.util.asString
import com.guardian.api.verifiedemail.SdJwtVerifier
import com.guardian.api.verifiedemail.VerifiedEmailService
import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.jwk.source.JWKSourceBuilder
import com.nimbusds.jose.proc.SecurityContext
import io.ktor.serialization.kotlinx.json.*
import io.ktor.server.application.*
import io.ktor.server.engine.*
import io.ktor.server.netty.*
import io.ktor.server.plugins.calllogging.*
import io.ktor.server.plugins.contentnegotiation.*
import io.ktor.server.plugins.doublereceive.*
import io.ktor.server.request.*
import io.ktor.server.routing.*
import io.ktor.util.*
import kotlinx.serialization.json.Json
import org.jetbrains.exposed.v1.jdbc.Database
import org.slf4j.LoggerFactory
import org.slf4j.event.Level
import java.net.URI

/** All config from env with dev defaults. Override anything real via environment variables. */
data class AppConfig(
    val host: String,
    val port: Int,
    val loggingEnabled: Boolean,
    val jwtSecret: String,
    val accessTtlMinutes: Long,
    val pairingCodeTtlMinutes: Long,
    val signingSeed: String,
    val fcmCredentialsPath: String,
    val dbPath: String,
    val vcIssuer: String,
    val vcJwksUrl: String,
    /**
     * Must equal the `aud` inside the key-binding JWT. For the Digital Credentials API this is the
     * app's origin string, `android:apk-key-hash:<base64url-sha256-of-signing-cert>` — so it is
     * build-specific and MUST be set per environment; the dev default only matches a debug build.
     */
    val dcApiClientId: String,
    val verifiedEmailNonceTtlMinutes: Long,
) {
    companion object {
        fun fromEnv(env: (String) -> String? = System::getenv) = AppConfig(
            host = env("HOST") ?: "0.0.0.0",
            port = env("PORT")?.toInt() ?: 8080,
            loggingEnabled = true,
            jwtSecret = env("GUARDIAN_JWT_SECRET") ?: "change-me-dev-secret-at-least-256-bits-long-000000",
            accessTtlMinutes = env("GUARDIAN_ACCESS_TTL_MINUTES")?.toLong() ?: 60,
            pairingCodeTtlMinutes = env("GUARDIAN_PAIRING_CODE_TTL_MINUTES")?.toLong() ?: 10,
            signingSeed = env("GUARDIAN_SIGNING_SEED") ?: "dev-signing-seed-change-me-0000000000",
            fcmCredentialsPath = env("GUARDIAN_FCM_CREDENTIALS") ?: "guardianapp-app.json",
            dbPath = env("GUARDIAN_DB_PATH") ?: "./data/guardian_db", // unchanged default location
            vcIssuer = env("GUARDIAN_VC_ISSUER") ?: "https://verifiablecredentials-pa.googleapis.com",
            vcJwksUrl = env("GUARDIAN_VC_JWKS_URL")
                ?: "https://verifiablecredentials-pa.googleapis.com/.well-known/vc-public-jwks",
            dcApiClientId = env("GUARDIAN_DC_CLIENT_ID") ?: "android:apk-key-hash:change-me",
            verifiedEmailNonceTtlMinutes = env("GUARDIAN_VERIFIED_EMAIL_NONCE_TTL_MINUTES")?.toLong() ?: 5,
        )
    }
}

/** Manual DI graph — a plain constructor tree, no framework needed at this size. */
class Services(
    config: AppConfig,
    db: Database,
    /** Injectable so tests can supply a local key set instead of fetching Google's JWKS. */
    jwkSource: JWKSource<SecurityContext> = JWKSourceBuilder
        .create<SecurityContext>(URI(config.vcJwksUrl).toURL())
        .build(),
) {
    val jwtService = JwtService(config.jwtSecret, config.accessTtlMinutes)
    val tokenService = TokenService(jwtService, db)
    val authService = AuthService(tokenService, db)
    val verifiedEmailService = VerifiedEmailService(
        verifier = SdJwtVerifier(
            expectedIssuer = config.vcIssuer,
            expectedAudience = config.dcApiClientId,
            jwkSource = jwkSource,
        ),
        tokenService = tokenService,
        db = db,
        nonceTtlMinutes = config.verifiedEmailNonceTtlMinutes,
    )
    val policySigner = PolicySigner(config.signingSeed)
    val pushService = PushService(db, config.fcmCredentialsPath)
    val policyService = PolicyService(db, pushService)
    val pairingService = PairingService(db, tokenService, policySigner, config.pairingCodeTtlMinutes)
    val usageIngest = UsageIngestService(db)
    val eventIngest = EventIngestService(db)
    val alertService = AlertService(db)
}

fun main() {
    val config = AppConfig.fromEnv()
    val db = initDatabase(config.dbPath)
    embeddedServer(Netty, host = config.host, port = config.port) {
        guardianModule(config, db)
    }.start(wait = true)
}

private val RequestBodyKey = AttributeKey<String>("AppRequestBodyKey")

/** Module wiring — Authentication must be installed before routing uses authenticate {}. */
fun Application.guardianModule(config: AppConfig, db: Database, services: Services = Services(config, db)) {
    install(ContentNegotiation) { json(Json { ignoreUnknownKeys = true; explicitNulls = false }) }
    install(DoubleReceive)
    install(ResponseBodyCapturePlugin)

    intercept(ApplicationCallPipeline.Monitoring) {
        try {
            // Read body asynchronously and save it to attributes
            val body = call.receive<String>()
            call.attributes.put(RequestBodyKey, body)
        } catch (_: Exception) {
            call.attributes.put(RequestBodyKey, "[Unable to read body]")
        }
    }

    // Custom Logging output
    if (config.loggingEnabled) install(CallLogging) {
        level = Level.INFO

        // Log both headers and request body
        format { call ->
            buildString {
                val status = call.response.status() ?: "Unhandled"
                val method = call.request.httpMethod.value
                val path = call.request.uri
                append("<-- $method $status $path")
                appendLine()

                // Extract specific headers or join all
                val headers = call.request.headers.asString("--> ")
                append(headers)
                appendLine()

                val requestBody: String? = call.attributes.getOrNull(RequestBodyKey)
                if (!requestBody.isNullOrBlank()) {
                    append("--> Request Body Start:\n$requestBody\n--> Body End")
                    appendLine()
                }

                appendLine()

                call.response.headers.allValues().asString("<-- ").let {
                    append(it)
                    appendLine()
                }
                call.attributes.getOrNull(ResponseBodyKey)?.let {
                    append("<-- Response Body Start:\n$it\n<-- Body End")
                }
            }
        }
    }

    installGuardianAuth(config)
    installGuardianStatusPages()
    val logger = LoggerFactory.getLogger(Application::class.java)

    routing {
        docsRoutes()

        context(logger) {
            authRoutes(services)
        }
        context(logger) {
            pairingRoutes(services)
        }
        context(logger) {
            syncRoutes(services)
        }
        context(logger) {
            alertRoutes(services)
        }
    }
}
