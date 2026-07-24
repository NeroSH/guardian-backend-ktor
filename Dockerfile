# Variant A: prebuilt Alpine JRE. Simple, rock-solid, ~200MB.
# Build:  docker build -t guardian:jre -f Dockerfile .

# ---- build ----
FROM eclipse-temurin:17-jdk-alpine AS build
WORKDIR /src
COPY gradlew settings.gradle.kts build.gradle.kts ./
COPY gradle ./gradle
RUN ./gradlew --no-daemon dependencies || true   # warm dep cache (best-effort)
COPY src ./src
RUN ./gradlew --no-daemon buildFatJar

# ---- run ----
FROM eclipse-temurin:17-jre-alpine
WORKDIR /app
RUN addgroup -S app && adduser -S app -G app && mkdir -p /app/data && chown -R app:app /app
COPY --from=build /src/build/libs/*-all.jar /app/app.jar
USER app
EXPOSE 8080
ENV HOST=0.0.0.0 PORT=8080
ENTRYPOINT ["java","-jar","/app/app.jar"]
