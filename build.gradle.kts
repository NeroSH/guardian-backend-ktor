plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.ktor) // applies application plugin + Ktor BOM + fat-jar tasks
}

group = "com.guardian"
version = "0.2.0"

application {
    mainClass.set("com.guardian.api.MainKt")
}

repositories { mavenCentral() }

dependencies {
    // Ktor server — versions supplied by the Ktor Gradle plugin's BOM (3.5.1)
    implementation(libs.ktor.server.core)
    implementation(libs.ktor.server.netty)
    implementation(libs.ktor.server.content.negotiation)
    implementation(libs.ktor.serialization.kotlinx.json)
    implementation(libs.ktor.server.auth)
    implementation(libs.ktor.server.auth.jwt) // brings com.auth0:java-jwt
    implementation(libs.ktor.server.status.pages)
    implementation(libs.ktor.server.call.logging)
    implementation(libs.ktor.server.double.receive)
    implementation(libs.ktor.server.swagger) // serves Swagger UI over src/main/resources/openapi/documentation.yaml

    implementation(libs.kotlinx.serialization.json)

    // Persistence: Exposed + SQLite (lightweight, replaces Postgres/H2)
    implementation(libs.exposed.core)
    implementation(libs.exposed.migration.jdbc)
    implementation(libs.exposed.java.time)
//    implementation(libs.sqlite.jdbc)
    implementation(libs.h2database)
    implementation(libs.hikaricp)

    // Crypto / push
    implementation(libs.bcrypt)
    implementation(libs.nimbus.jose.jwt) // JWS verification + JWKS for SD-JWT credential validation
    implementation(libs.firebase.admin)

    // Logging
    implementation(libs.logback.classic)

    // Tests
    testImplementation(libs.ktor.server.test.host)
    testImplementation(libs.ktor.client.content.negotiation)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(kotlin("test-junit5"))
}

kotlin {
    jvmToolchain(17)
    compilerOptions {
        freeCompilerArgs.add("-Xcontext-parameters")
    }
}

tasks.withType<Test> { useJUnitPlatform() }
