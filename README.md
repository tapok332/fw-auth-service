# fw-auth-service

[← FoodWise platform overview](https://github.com/tapok332/foodwise-platform)

> Identity and token management for the FoodWise marketplace. Issues JWTs, owns refresh-token lifecycle, and broadcasts new accounts to downstream services via Kafka.

![Java](https://img.shields.io/badge/Java-25-orange)
![Spring Boot](https://img.shields.io/badge/Spring%20Boot-4.0.5-brightgreen)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-blue)
![Kafka](https://img.shields.io/badge/Kafka-3.9%20KRaft-black)
![Port](https://img.shields.io/badge/port-8081-lightgrey)

---

## Overview

`fw-auth-service` is the single source of truth for user identity across the FoodWise platform. It handles credential-based registration and login, Google and Apple Sign-In, and stateful refresh-token rotation backed by PostgreSQL. Tokens are split across two transports (ADR 0013): the short-lived access token is returned in the JSON body, while the refresh token travels only in an `HttpOnly; SameSite=Strict; Path=/auth` cookie that browser scripts can never read. After issuing a token pair, the service publishes a `user.created` event so that `fw-profile-service` can provision the user profile without a synchronous dependency. All other services are stateless consumers of the `X-User-Id` / `X-User-Roles` headers that Spring Cloud Gateway injects after validating the access token — they never call auth-service on the hot path.

The service runs on port `8081` and is reachable at `/auth/**` through the gateway on port `8080`. Internal identity-lookup endpoints (`/internal/**`) are gated by a shared secret header (`X-Internal-Token`) and are not exposed through the gateway.

---

## Engineering Highlights

- **Refresh token in an httpOnly cookie, never in the response body (ADR 0013).** `RefreshTokenCookieFactory` emits `Set-Cookie: refreshToken=…; HttpOnly; Secure; SameSite=Strict; Path=/auth; Max-Age=<remaining TTL>` on every token-issuing endpoint, and the wire DTO (`AuthTokenResponse`) carries only the access token. An XSS payload on the frontend therefore cannot exfiltrate the 30-day credential. `Path=/auth` + `SameSite=Strict` double as the CSRF defence for the cookie-based refresh/logout endpoints. Locked by `AuthControllerTest`.

- **Refresh-token rotation with SHA-256 storage.** On every `/auth/refresh-token` call the old token is immediately revoked and a new pair is issued. Only the SHA-256 hex digest of the raw token is persisted in `refresh_tokens.token`, so a DB read does not expose a live credential. See `AuthService.java:159–182` and `AuthService.java:254`.

- **Timing-safe login against user enumeration.** A stable dummy bcrypt hash (`ENUMERATION_GUARD_HASH`) is compared on every login attempt, including ones where the email does not exist. This makes the response time identical for an unknown email and a wrong password, closing the timing side-channel that leaked account existence. Verified by a dedicated test (`AuthServiceTest.java:153–203`) that asserts both branches throw the same HTTP 401 with the same message.

- **BCrypt password hashing.** `SecurityConfig.java:69` wires `BCryptPasswordEncoder` as the `PasswordEncoder` bean. Passwords are never stored in any recoverable form; OAuth-only accounts have no password column value at all.

- **Transactional Outbox for `user.created`.** The Kafka publish goes through `OutboxPublisher` (from `fw-common`), which writes to the `outbox_events` table inside the same transaction as the `users` insert. A separate relay job publishes from the outbox to Kafka, guaranteeing at-least-once delivery even if the broker is temporarily unavailable. `KafkaConfig.java:35` configures the producer with `enable.idempotence=true`, `acks=all`, and a transactional prefix `auth-tx-`.

- **Google and Apple Sign-In with account linking.** `GoogleOAuthService.java` verifies ID tokens using the official `google-api-client` library. `AppleOAuthService.java` fetches Apple's JWKS from `https://appleid.apple.com/auth/keys`, reconstructs `RSAPublicKey` objects, and validates the JWT signature — no third-party Apple library required. Both services support linking: if the OAuth email matches an existing password-based account, the provider ID is attached rather than a duplicate account being created (`AuthService.java:111–125`, `AuthService.java:136–141`).

- **Apple private-relay email handling.** When Apple hides the user's email, the service synthesises `{appleId}@privaterelay.appleid.com` as the stored address so the account row always has a non-null email (`AuthService.java:142–148`). Covered by `AuthServiceTest.java:324–339`.

- **Scheduled cleanup of expired tokens.** `RefreshTokenCleanupJob.java` runs every six hours (`0 0 */6 * * *`) to delete expired or revoked rows from `refresh_tokens`, keeping the table bounded without manual maintenance.

- **Internal contract — no envelope, no field leak.** `GET /internal/users/{userId}` returns a plain `InternalUserInfoDto` (id, email, isActive only). Auth-internal fields — `password`, `authorities`, `googleId`, `appleId` — are never serialised in the response. Enforced by `InternalAuthControllerTest.java:52–71`.

- **Database credentials via env with dev-defaults.** All secrets are injected through `${SPRING_DATASOURCE_*}` / `${JWT_SECRET_*}` / `${INTERNAL_SERVICE_SECRET}` environment variables. Dev-mode defaults (localhost PostgreSQL) allow `./gradlew bootRun` with no `.env` file.

- **Virtual threads enabled.** `spring.threads.virtual.enabled: true` in `application.yml` delegates Tomcat request handling to JDK 21+ virtual threads, allowing high concurrency with a minimal thread-pool footprint.

---

## API

All `/auth/**` endpoints are public at the gateway. `/auth/refresh-token` and `/auth/logout` authenticate by possession of the httpOnly refresh cookie rather than a Bearer token — a client whose access token already expired must still be able to log out. `/internal/**` requires the `X-Internal-Token: ${INTERNAL_SERVICE_SECRET}` header and is not routed through the gateway.

Every token-issuing endpoint returns `{ accessToken: { tokenValue, expDate } }` in the body and sets the refresh cookie; the refresh token never appears in JSON.

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `POST` | `/auth/register` | Public | Create a new account with email + password. Returns access token + refresh cookie. `201 Created`. |
| `POST` | `/auth/login` | Public | Email/password login. Returns identical `401` for unknown email and wrong password (no enumeration). |
| `POST` | `/auth/google` | Public | Login or register with a Google ID token. Links to an existing account if the email matches. |
| `POST` | `/auth/apple` | Public | Login or register with an Apple identity token. Handles private-relay emails. |
| `POST` | `/auth/refresh-token` | Refresh cookie | Rotate the token pair. No request body — reads the httpOnly cookie; `401` without it. Old token revoked, new cookie set. |
| `POST` | `/auth/logout` | Refresh cookie (optional) | Revoke the refresh token and expire its cookie (`Max-Age=0`). Idempotent `204 No Content` even without a cookie. |
| `GET` | `/internal/users/{userId}` | X-Internal-Token | Identity lookup for inter-service calls. Returns `InternalUserInfoDto` (no envelope). |
| `GET` | `/internal/validate-token` | X-Internal-Token | Liveness probe for token validity; gateway validates the JWT before forwarding. |
| `GET` | `/actuator/health` | Public | Kubernetes liveness / readiness probe. |

---

## Events

| Direction | Topic | Payload | When |
|-----------|-------|---------|------|
| **Produced** | `user.created` | `UserCreatedPayload { userId, email, name }` | On successful `register`, `loginWithGoogle` (new account), or `loginWithApple` (new account). Published via Outbox; not emitted when an existing account links a new OAuth provider. |

The event flows to `fw-profile-service`, which creates the user profile automatically. The topic name is the constant `EventTopics.USER_CREATED` defined in `fw-common`.

---

## Token Flow

```mermaid
sequenceDiagram
    participant Client
    participant Gateway (8080)
    participant auth-service (8081)
    participant DB (refresh_tokens)

    Client->>Gateway (8080): POST /auth/login {email, password}
    Gateway (8080)->>auth-service (8081): forward (no JWT check — public path)
    auth-service (8081)->>auth-service (8081): bcrypt verify (both branches run)
    auth-service (8081)->>DB (refresh_tokens): INSERT token=sha256(refreshJwt), revoked=false
    auth-service (8081)-->>Client: 200 {accessToken} + Set-Cookie: refreshToken (HttpOnly, SameSite=Strict, Path=/auth)

    Note over Client: access token expires (15 min) — browser attaches the cookie automatically

    Client->>Gateway (8080): POST /auth/refresh-token (cookie, no body)
    Gateway (8080)->>auth-service (8081): forward
    auth-service (8081)->>DB (refresh_tokens): find by sha256(token) WHERE revoked=false
    auth-service (8081)->>DB (refresh_tokens): UPDATE revoked=true  (rotation)
    auth-service (8081)->>DB (refresh_tokens): INSERT new token
    auth-service (8081)-->>Client: 200 {new accessToken} + Set-Cookie: new refreshToken

    Note over Client: logout

    Client->>Gateway (8080): POST /auth/logout (cookie, no body)
    Gateway (8080)->>auth-service (8081): forward
    auth-service (8081)->>DB (refresh_tokens): UPDATE revoked=true
    auth-service (8081)-->>Client: 204 + Set-Cookie: refreshToken= (Max-Age=0)
```

---

## Data Model

All tables live in the `public` schema of the `foodwise_auth` PostgreSQL database. Schema is managed by Flyway (`V1__create_auth_tables.sql`).

| Table | Purpose |
|-------|---------|
| `users` | Primary identity record. Columns: `id` (UUID PK), `email` (unique), `password` (nullable — absent for OAuth-only accounts), `google_id`, `apple_id`, `authorities` (JSONB — roles + grants), `is_active`, `created_at`, `updated_at`. |
| `refresh_tokens` | Active and revoked refresh tokens. Stores the SHA-256 hex digest of the raw token, expiry timestamp, and a `revoked` flag. Cascade-deletes on user removal. |
| `roles` | Reference table seeded with `B2C`, `B2B`, `ADMIN`. Not used for runtime authorization (authorities are stored as JSONB on the user row); retained for administrative tooling. |
| `user_roles` | Join table linking users to role rows (composite PK). |
| `password_reset_tokens` | One-time tokens for future password-reset flow (table exists, endpoint not yet implemented). |
| `outbox_events` | Transactional outbox for Kafka publishes (`user.created`). Relay marks rows `published=true` after broker acknowledgement. |
| `processed_events` | Idempotency log for consumed events (deduplicate by `event_id`). |

---

## Configuration

| Variable | Default (dev) | Required in prod | Purpose |
|----------|--------------|-----------------|---------|
| `SPRING_DATASOURCE_URL` | `jdbc:postgresql://localhost:5432/foodwise_auth` | Yes | PostgreSQL JDBC URL |
| `SPRING_DATASOURCE_USERNAME` | `tapok332` | Yes | DB user |
| `SPRING_DATASOURCE_PASSWORD` | `admin` | Yes | DB password |
| `SPRING_KAFKA_BOOTSTRAP_SERVERS` | `localhost:9092` | Yes | Kafka broker list |
| `JWT_SECRET_ACCESS` | — (no default) | Yes | HS signing key for access tokens (15 min TTL) |
| `JWT_SECRET_REFRESH` | — (no default) | Yes | HS signing key for refresh tokens (30 day TTL) |
| `INTERNAL_SERVICE_SECRET` | — (no default) | Yes | Shared secret for `X-Internal-Token` header |
| `OAUTH_GOOGLE_CLIENT_ID` | *(empty)* | For Google Sign-In | Google OAuth 2.0 client ID. Without it, all Google tokens are rejected with a warning at startup. |
| `OAUTH_APPLE_CLIENT_ID` | *(empty)* | For Apple Sign-In | Apple service ID. Without it, audience check is skipped (tokens pass). |
| `AUTH_COOKIE_SECURE` | `false` | Yes (`true`) | `Secure` attribute on the refresh cookie. `false` only for plain-http local dev; any https deployment must set `true`. |
| `SWAGGER_ENABLED` | `false` | No | Set `true` in dev/staging to expose `/swagger-ui.html` and `/v3/api-docs`. |

See `.env.example` in the platform repository for the full template.

---

## Running

### Full stack

Start the entire platform (PostgreSQL, Kafka, all services) from the repository root:

```bash
docker compose up -d
```

The gateway is available at `http://localhost:8080`. Refer to the [platform README](https://github.com/tapok332/foodwise-platform) for first-time setup and seed data instructions.

### Standalone

Requires a running PostgreSQL instance on `localhost:5432` with a `foodwise_auth` database, and Kafka on `localhost:9092`. Dev-defaults for DB credentials are pre-configured. JWT secrets and the internal secret must be provided:

```bash
export JWT_SECRET_ACCESS=<at-least-32-char-secret>
export JWT_SECRET_REFRESH=<at-least-32-char-secret>
export INTERNAL_SERVICE_SECRET=<shared-secret>

./gradlew :fw-auth-service:bootRun
```

Swagger UI (dev only):

```bash
SWAGGER_ENABLED=true ./gradlew :fw-auth-service:bootRun
# http://localhost:8081/swagger-ui.html
```

---

## Testing

```bash
./gradlew :fw-auth-service:test
```

| Test class | Type | What it covers |
|-----------|------|----------------|
| `AuthServiceTest` | Unit (Mockito, no Spring context) | Registration, email login (success / wrong password / unknown email), user-enumeration timing parity, `ENUMERATION_GUARD_HASH` validity, Google OAuth (existing / new / link), Apple OAuth (existing / new / link / hidden email), refresh-token rotation, invalid-token rejection. |
| `AuthControllerTest` | Controller slice (standalone MockMvc) | ADR 0013 transport contract: refresh token never in the JSON body; cookie attributes (`HttpOnly`, `SameSite=Strict`, `Path=/auth`, 30-day `Max-Age`, no `Secure` in dev config); `/auth/refresh-token` reads the cookie and rotates it, `401` without it; `/auth/logout` revokes + expires the cookie and stays idempotent without one. |
| `InternalAuthControllerTest` | Controller slice (standalone MockMvc) | `GET /internal/users/{id}` returns plain `InternalUserInfoDto` with no envelope; forbidden fields (`password`, `authorities`, `googleId`, `appleId`) absent; `USER_NOT_FOUND` maps to HTTP 404; `GET /internal/validate-token` returns `{valid: true}`. |
| `SecurityConfigTest` | Metadata smoke test | `@EnableMethodSecurity` annotation is present on `SecurityConfig` — guards against silent removal during refactoring. |

There are no integration tests using Testcontainers in this service at present; the Kafka producer path is covered by the outbox contract in `fw-common` tests.

