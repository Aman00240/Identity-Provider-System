# OAuth 2.1 Identity Provider System

A centralized authentication server that manages user accounts, logins, and secure sessions for external applications—the same core infrastructure behind services like Auth0, Okta, or "Sign in with Google."

**The problem it solves:** When multiple apps or backend services each manage their own user passwords and login logic, security becomes inconsistent and every app becomes a target for credential leaks. This project isolates authentication into a single dedicated backend. External applications send users here to sign in and receive cryptographically signed tokens proving the user's identity, so those applications never handle or store raw passwords.

## Scope & Protocol Compliance

Implemented:

- **Authorization Code Grant + Mandatory PKCE (`S256`)** — RFC 6749 / RFC 7636 / OAuth 2.1 draft. `plain` challenges and non-PKCE authorization requests are rejected (`422`).
- **Asymmetric Access Tokens (`RS256`)** — Signed with an RSA private key, carrying `sub`, `aud`, `azp`, `iat`, `exp`, and a `kid` header for key lookup via `/.well-known/jwks.json`.
- **Refresh Token Rotation & Reuse Detection** — Single-use opaque refresh tokens stored as SHA-256 digests and grouped by `family_id`.
- **Token Revocation** — `POST /auth/revoke` (RFC 7009).

## Architecture & Security Invariants

- **Single-use authorization codes:** Authorization codes and their bound `code_challenge`, `client_id`, and `redirect_uri` are stored in Redis with a 300-second TTL and consumed atomically via `GETDEL`. Concurrent or replayed exchanges fail deterministically.
- **PKCE verification:** `/auth/token` computes `BASE64URL(SHA256(code_verifier))` and compares it against the Redis-stored `code_challenge` using `secrets.compare_digest`.
- **Refresh token theft containment:** Raw refresh tokens are never persisted; PostgreSQL stores only `SHA-256(token)`. Replaying a previously rotated or revoked token invalidates every token sharing that `family_id` and returns `400 invalid_grant`.
- **Redirect URI validation:** Exact-match validation against the client's registered `redirect_uris` runs on both `GET /auth/authorize` and `POST /auth/login` to block open redirects.
- **Audience isolation:** Access tokens include both the requesting `client_id` and `idp-api` in `aud`, plus `azp` for the authorized party. Protected IdP routes (`/users/me`) verify signature via the RSA public key and enforce `aud` validation.

## HTTP Contract

| Endpoint                     | Auth                          | Notes                                                                                                           |
| :--------------------------- | :---------------------------- | :-------------------------------------------------------------------------------------------------------------- |
| `POST /users/register`       | None                          | Creates user with `bcrypt`-hashed password (`201`, or `400` on duplicate email).                                |
| `GET /users/me`              | `Bearer <access_token>`       | Verifies `RS256` signature, expiration, and `aud`.                                                              |
| `POST /clients/register`     | None                          | Registers `client_id`, `bcrypt`-hashed `client_secret`, and allowed `redirect_uris`.                            |
| `GET /auth/authorize`        | None                          | Validates `response_type=code`, `client_id`, `redirect_uri`, and `code_challenge` (`S256`); renders login HTML. |
| `POST /auth/login`           | User credentials              | Authenticates user, stores auth code in Redis, returns `302` to `redirect_uri?code=...&state=...`.              |
| `POST /auth/token`           | `client_id` + `client_secret` | Supports `grant_type=authorization_code` (requires `code_verifier`) and `grant_type=refresh_token`.             |
| `POST /auth/revoke`          | `client_id` + `client_secret` | Revokes the token's `family_id`.                                                                                |
| `GET /.well-known/jwks.json` | None                          | Returns active RSA public key JWK with `kid`, `kty`, `use`, `alg`, `n`, `e`.                                    |

## Local Operation

### Prerequisites

- Docker & Docker Compose
- `openssl`

### 1. Generate Signing Keys

```bash
mkdir -p certs
openssl genrsa -out certs/private.pem 2048
openssl rsa -in certs/private.pem -pubout -out certs/public.pem
```

### 2. Environment Configuration

Create `.env` in the repository root:

| Variable                      | Example                                                 | Purpose                          |
| :---------------------------- | :------------------------------------------------------ | :------------------------------- |
| `POSTGRES_USER`               | `postgres`                                              | PostgreSQL container user        |
| `POSTGRES_PASSWORD`           | `postgres`                                              | PostgreSQL container password    |
| `POSTGRES_DB`                 | `idp_db`                                                | PostgreSQL database name         |
| `DATABASE_URL`                | `postgresql+asyncpg://postgres:postgres@db:5432/idp_db` | Async SQLAlchemy DSN             |
| `REDIS_URL`                   | `redis://redis:6379/0`                                  | Authorization code store         |
| `ALGORITHM`                   | `RS256`                                                 | JWT signing algorithm            |
| `KEY_ID`                      | `idp-key-1`                                             | `kid` header and JWKS identifier |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `30`                                                    | Access token TTL                 |
| `REFRESH_TOKEN_EXPIRE_DAYS`   | `7`                                                     | Refresh token TTL                |

### 3. Boot & Migrate

```bash
docker compose up --build -d
docker compose exec api uv run alembic upgrade head
```

OpenAPI specification is served at `http://localhost:8000/docs`.

### 4. Run Integration Tests

Integration tests (`tests/test_auth_flow.py`) run against live PostgreSQL and Redis containers via `httpx.ASGITransport`, covering JWKS discovery, duplicate registration rejection, full PKCE exchange, single-use code replay, open-redirect rejection, refresh rotation, family reuse revocation, and `/auth/revoke`:

```bash
docker compose exec api uv run pytest -v
```

### Known Production Gaps

These are deliberate trade-offs for local scope and would be required before internet-facing deployment:

- **Key rotation:** Only a single static RSA keypair (`certs/private.pem`) is loaded. Production requires multi-key JWKS publishing with overlapping signing/verification windows and KMS/Secrets Manager storage.
- **Expired token cleanup:** `refresh_tokens` rows are marked `revoked=true` but never pruned; a scheduled job is needed to delete expired rows.
- **Rate limiting & brute-force protection:** `/auth/login`, `/auth/token`, and registration endpoints have no IP/account throttling.
- **User enumeration:** `/users/register` returns `400` on duplicate emails; full enumeration protection requires decoupling registration responses via email verification.
- **Redis hardening:** Local Compose runs Redis without authentication or TLS.
