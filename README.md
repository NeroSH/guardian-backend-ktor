# Guardian Backend — Ktor + Exposed + H2

Backend for **Guardian**, a parental screen-time / device-management service. A parent registers,
creating a family; pairs a child's Android device with a short-lived code; and defines a **policy** —
per-app and per-category daily quotas, hard blocks, time-of-day schedules, bonus time, and a global
pause. Each paired child device pulls the (cryptographically signed) policy, reports app-usage
telemetry, and raises tamper alerts; the server sends an FCM "poke" when the policy changes so
devices refetch promptly. Parents can also onboard OTP-less with a verified Google email via the
Digital Credentials API (SD-JWT verifiable credential).

Tech stack: **Ktor** (server), **JetBrains Exposed** (DB
access), and **H2** (embedded, file-backed — replaces the Spring backend's in-memory H2 / Postgres).

Clients:
- [Android Application GitHUB](https://github.com/NeroSH/guardian-android.git)

## Run

```bash
./run.sh                 # http://localhost:8080, H2 file at ./data/guardian_db
PORT=9090 ./run.sh
```

Env (all optional, dev defaults): `GUARDIAN_JWT_SECRET`, `GUARDIAN_SIGNING_SEED`,
`GUARDIAN_FCM_CREDENTIALS`, `GUARDIAN_ACCESS_TTL_MINUTES`, `GUARDIAN_PAIRING_CODE_TTL_MINUTES`,
`GUARDIAN_DB_PATH`.

## Credentials / secrets

Secrets are **not committed** — see `.gitignore`. Provide your own:

- **Firebase service account** — download a service-account JSON from the Firebase console and point
  `GUARDIAN_FCM_CREDENTIALS` at it (docker-compose mounts it as `guardianapp-app.json`). Without it, pushes are logged,
  not sent. Never commit this file; if one leaks, rotate the key in the console.
- **`GUARDIAN_JWT_SECRET`** (HS384 access-token signing, ≥48 bytes) and **`GUARDIAN_SIGNING_SEED`**
  (policy-signing keypair) fall back to insecure `change-me` dev defaults. Set real values for any real deployment.

## Docker

```bash
docker build -t guardian:jre .          # prebuilt Alpine JRE image (~200MB)
docker compose up --build               # build + run on :8080
```

`docker-compose.yml` mounts `./data` for H2 persistence and `./guardianapp-app.json` as the FCM creds (read-only,
never baked into the image). Set `GUARDIAN_JWT_SECRET` and `GUARDIAN_SIGNING_SEED`
in the environment first — compose fails fast if either is unset.

## Test

```bash
./gradlew test
```

Five `testApplication` integration tests (each on an isolated `@TempDir` H2 file): pairing/auth flow,
policy persistence + version bump + 409, policy-signing round-trip, telemetry idempotency +
tamper→alert→ack, and the verified-email flow (challenge → present → tokens, plus replay and
password-fallback defences). Plus `SdJwtVerifierTest`, a pure unit test that pins each individual
SD-JWT verification defence.

## API docs

The full OpenAPI spec lives at `src/main/resources/openapi/documentation.yaml` and ships inside the jar. It targets
**OpenAPI 3.2.0** — the first version whose Path Item Object has a `query` field, which `/sync/policy` needs. Tooling
pinned to 3.0/3.1 may reject the document, and the Swagger UI build is pinned in `DocsRoutes.kt` to one new enough to
render 3.2.0.

With the server running:

- **Swagger UI** — <http://localhost:8080/swagger> (loads its assets from unpkg, so the *browser*
  needs internet; the API itself does not)
- **Raw spec** — <http://localhost:8080/openapi.yaml>, for client codegen

Both are unauthenticated: the spec is the contract and holds no secrets. Put them behind the ingress if a deployment
needs them private. Use Swagger UI's **Authorize** button to paste an `accessToken` —
`parentAuth` for parent-role endpoints, `deviceAuth` for device-role ones.

Nothing generates or verifies the spec, so keep it in step with the routes when you change a handler.

## Endpoints (unchanged from the Spring backend)

| Method | Path                                                    | Auth                       | Purpose                                                                |
|--------|---------------------------------------------------------|----------------------------|------------------------------------------------------------------------|
| POST   | `/auth/register` `/auth/login` `/auth/refresh`          | —                          | parent auth + rotating refresh                                         |
| POST   | `/auth/verified-email/challenge` `/auth/verified-email` | —                          | OTP-less sign-in via a verified-email Digital Credential               |
| POST   | `/pairing/codes`                                        | parent                     | mint a pairing code                                                    |
| GET    | `/devices`                                              | parent                     | list the family's paired child devices                                 |
| POST   | `/devices/register`                                     | — (code is the credential) | redeem code → device tokens + pinned public key                        |
| POST   | `/devices/fcm-token`                                    | device                     | update FCM token                                                       |
| GET    | `/sync/policy?sinceVersion`                             | parent/device              | signed policy pull (`X-Policy-Signature`), 304 if not newer            |
| QUERY  | `/sync/policy?sinceVersion`                             | parent/device              | same handler as the GET; body ignored, param still in the query string |
| POST   | `/sync/policy?expectedVersion`                          | parent                     | optimistic edit, 409 (with snapshot) on stale                          |
| POST   | `/sync/usage`                                           | device                     | idempotent usage ingest                                                |
| POST   | `/sync/event`                                           | device                     | tamper/heartbeat event                                                 |
| GET    | `/alerts?unacknowledgedOnly`                            | parent                     | list tamper alerts                                                     |
| POST   | `/alerts/{id}/ack`                                      | parent                     | acknowledge an alert                                                   |

## Stack notes

- **Ktor 3.5.1** `embeddedServer(Netty)`; manual DI (`Services`), no Spring context.
- **Exposed 1.3.1** (`org.jetbrains.exposed.v1.*`) SQL-DSL, no DAO. Blocking JDBC wrapped in
  `withContext(Dispatchers.IO) { transaction(db) { … } }`.
- **H2 2.2.224** (embedded) via HikariCP 7.1.0, file-backed (`jdbc:h2:./data/guardian_db;DB_CLOSE_DELAY=-1`), so data
  persists across restarts. Exposed's default transaction isolation is set to SERIALIZABLE. Schema is created/migrated
  at startup with `createMissingTablesAndColumns`.
- **Auth**: `com.auth0:java-jwt` HS384 (matches the original jjwt tokens); two named JWT providers (`parent`, `device`)
  with role checks in `validate`.
- **BCrypt**: `at.favre.lib:bcrypt` (verifies the Spring `$2a$` hashes).
- **Policy signing** (`PolicySigner`, RSA/SHA256withRSA) and **FCM push** (`firebase-admin`, no-op/log without
  credentials) are unchanged pure-JVM.
- Optimistic concurrency on `family_policy`: `expectedVersion` check + a `lockVersion` compare-and-set (replaces JPA
  `@Version`).

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Every source file carries the standard Apache header; see the
`LICENSE` file at the project root for the full terms.
